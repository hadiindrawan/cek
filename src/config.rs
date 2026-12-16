//! cek's config files: where they live, how their layers combine, and the
//! rule that a project's own config can only make cek stricter unless the
//! user trusts it.
//!
//! Layers, lowest first:
//!
//! 1. built-in defaults, compiled into the binary;
//! 2. the user config, `config.yaml` in cek's state folder (`~/.cek`);
//! 3. the project config, `.cek/config.yaml` at or above the working
//!    folder, up to the repository root.
//!
//! The agent can write files in a project, so the project layer is
//! tighten-only by default: settings that would loosen cek are ignored, with
//! a note. `cek config trust` lets a project config loosen too, for as long
//! as the file stays exactly as it was when trusted.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Deserializer, Serialize};

use crate::finding::Severity;
use crate::fingerprint;
use crate::paths;
use crate::policy::Policy;

/// The config file's name, in cek's state folder and in a project's `.cek`.
pub const FILE_NAME: &str = "config.yaml";
/// The folder that holds a project's config.
pub const PROJECT_DIR: &str = ".cek";
/// The only config format version so far.
pub const VERSION: u32 = 1;

/// Packs of guard rules. cek's self-protection is not a pack: it can't be
/// configured.
pub const PACKS: &[&str] =
    &["filesystem", "disk", "git", "database", "backups", "cloud-access", "infrastructure", "containers", "windows"];

/// Conditions an allow entry can use in `when`.
pub const WHEN_KEYS: &[&str] = &[
    "branch",
    "aws_profile",
    "gcloud_project",
    "azure_subscription",
    "kube_context",
    "terraform_workspace",
    "db_host",
    "db_name",
];

/// Every key the config file accepts, as a dotted path. `docs/config.md`
/// must mention each one (tests/docs.rs checks it).
pub const KEYS: &[&str] = &[
    "version",
    "install.ask_at",
    "install.block_at",
    "guard.enabled",
    "guard.mode",
    "guard.on_unreadable",
    "guard.packs",
    "guard.rules",
    "guard.protected.branches",
    "guard.protected.environments",
    "guard.protected.paths",
    "guard.safe_paths",
    "guard.allow",
];

/// Built-in protected branches.
pub const DEFAULT_BRANCHES: &[&str] = &["main", "master", "release/*", "production"];
/// Built-in patterns for production-looking environments.
pub const DEFAULT_ENVIRONMENTS: &[&str] = &["*prod*", "*production*", "live", "*-prd"];
/// Built-in safe paths for recursive deletes. Relative ones are from the
/// project root.
pub const DEFAULT_SAFE_PATHS: &[&str] = &["target", "node_modules", "dist", "build", ".next", "$TMPDIR/**", "/tmp/**"];

// ── Values ───────────────────────────────────────────────────────────────

/// What the guard does when a rule matches. Ordered from mildest to strictest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Warn,
    Ask,
    Block,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Warn => "warn",
            Action::Ask => "ask",
            Action::Block => "block",
        }
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A rule or pack switched off, or set to an action. `Off` is the mildest,
/// so `max` picks the stricter of two settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Setting {
    Off,
    On(Action),
}

impl fmt::Display for Setting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Setting::Off => f.write_str("off"),
            Setting::On(a) => a.fmt(f),
        }
    }
}

impl<'de> Deserialize<'de> for Setting {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        // YAML reads a bare `off` as the boolean false.
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Bool(bool),
            Text(String),
        }
        let bad = |s: &str| serde::de::Error::custom(format!("expected off, allow, warn, ask or block, found {s:?}"));
        match Raw::deserialize(d)? {
            Raw::Bool(false) => Ok(Setting::Off),
            Raw::Bool(true) => Err(bad("true")),
            Raw::Text(s) => match s.as_str() {
                "off" => Ok(Setting::Off),
                "allow" => Ok(Setting::On(Action::Allow)),
                "warn" => Ok(Setting::On(Action::Warn)),
                "ask" => Ok(Setting::On(Action::Ask)),
                "block" => Ok(Setting::On(Action::Block)),
                other => Err(bad(other)),
            },
        }
    }
}

/// Whether the guard enforces its decisions or only reports them.
/// `Audit` is the milder of the two.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Audit,
    Enforce,
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Mode::Audit => "audit",
            Mode::Enforce => "enforce",
        })
    }
}

/// A rule's or pack's entry: a plain setting, or a map that can also set
/// the action used when the target is protected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub action: Option<Setting>,
    pub protected: Option<Action>,
}

impl fmt::Display for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.action, self.protected) {
            (Some(a), None) => write!(f, "{a}"),
            (Some(a), Some(p)) => write!(f, "{a}, protected {p}"),
            (None, Some(p)) => write!(f, "protected {p}"),
            (None, None) => f.write_str("(empty)"),
        }
    }
}

impl<'de> Deserialize<'de> for Entry {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Full {
            #[serde(default)]
            action: Option<Setting>,
            #[serde(default)]
            protected: Option<Action>,
        }
        #[derive(Deserialize)]
        #[serde(untagged, expecting = "off, allow, warn, ask, block, or a map with `action` and `protected`")]
        enum Raw {
            Plain(Setting),
            Full(Full),
        }
        Ok(match Raw::deserialize(d)? {
            Raw::Plain(s) => Entry { action: Some(s), protected: None },
            Raw::Full(f) => Entry { action: f.action, protected: f.protected },
        })
    }
}

// ── The file as written ──────────────────────────────────────────────────

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    #[serde(default)]
    pub version: Option<u32>,
    #[serde(default)]
    pub install: Install,
    #[serde(default)]
    pub guard: Guard,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Install {
    #[serde(default)]
    pub ask_at: Option<Severity>,
    #[serde(default)]
    pub block_at: Option<Severity>,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Guard {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub mode: Option<Mode>,
    #[serde(default)]
    pub on_unreadable: Option<Action>,
    #[serde(default)]
    pub packs: BTreeMap<String, Entry>,
    #[serde(default)]
    pub rules: BTreeMap<String, Entry>,
    #[serde(default)]
    pub protected: Protected,
    #[serde(default)]
    pub safe_paths: Option<Vec<String>>,
    #[serde(default)]
    pub allow: Vec<Allow>,
}

#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Protected {
    #[serde(default)]
    pub branches: Option<Vec<String>>,
    #[serde(default)]
    pub environments: Option<Vec<String>>,
    #[serde(default)]
    pub paths: Option<Vec<String>>,
}

/// An exception: what it allows (a rule, a command, or both) and where.
#[derive(Clone, Debug, Default, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allow {
    #[serde(default)]
    pub rule: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub when: BTreeMap<String, String>,
}

impl fmt::Display for Allow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = Vec::new();
        if let Some(r) = &self.rule {
            parts.push(format!("rule {r}"));
        }
        if let Some(c) = &self.command {
            parts.push(format!("command {c:?}"));
        }
        if !self.paths.is_empty() {
            parts.push(format!("in {}", self.paths.join(", ")));
        }
        for (k, v) in &self.when {
            parts.push(format!("when {k} is {v}"));
        }
        f.write_str(&parts.join(", "))
    }
}

fn is_rule_id(id: &str) -> bool {
    let cek = id.strip_prefix("CEK-CMD-").is_some_and(|n| n.len() == 3 && n.bytes().all(|b| b.is_ascii_digit()));
    let usr = id
        .strip_prefix("USR-")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    cek || usr
}

impl File {
    /// Parse and check a config file's text. The errors name the problem and,
    /// for syntax errors, the line.
    pub fn parse(text: &str) -> std::result::Result<File, Vec<String>> {
        // An empty file, or one with only comments, is an empty config.
        let file: File = if text.lines().all(|l| l.trim().is_empty() || l.trim_start().starts_with('#')) {
            File::default()
        } else {
            serde_yaml_ng::from_str(text).map_err(|e| vec![e.to_string()])?
        };
        let errors = file.problems();
        if errors.is_empty() {
            Ok(file)
        } else {
            Err(errors)
        }
    }

    fn problems(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if let Some(v) = self.version {
            if v != VERSION {
                errors.push(format!("version {v} is not supported; this cek reads version {VERSION}"));
            }
        }
        if let (Some(ask), Some(block)) = (self.install.ask_at, self.install.block_at) {
            if block < ask {
                errors.push(format!(
                    "install.block_at ({}) must not be lower than install.ask_at ({})",
                    block.as_str(),
                    ask.as_str()
                ));
            }
        }
        for (name, entry) in &self.guard.packs {
            if !PACKS.contains(&name.as_str()) {
                errors.push(format!("guard.packs: unknown pack {name:?}; known packs: {}", PACKS.join(", ")));
            }
            errors.extend(entry_problems(&format!("guard.packs.{name}"), entry));
        }
        for (id, entry) in &self.guard.rules {
            if !is_rule_id(id) {
                errors.push(format!(
                    "guard.rules: {id:?} is not a rule id (built-in ones look like CEK-CMD-001, your own start with USR-)"
                ));
            }
            errors.extend(entry_problems(&format!("guard.rules.{id}"), entry));
        }
        for (i, a) in self.guard.allow.iter().enumerate() {
            let at = format!("guard.allow[{i}]");
            if a.rule.is_none() && a.command.is_none() {
                errors.push(format!("{at}: name the rule or the command it allows"));
            }
            if let Some(r) = &a.rule {
                if !is_rule_id(r) {
                    errors.push(format!("{at}: {r:?} is not a rule id"));
                }
            }
            if a.command.as_deref().is_some_and(|c| c.trim().is_empty()) {
                errors.push(format!("{at}: command is empty"));
            }
            for k in a.when.keys() {
                if !WHEN_KEYS.contains(&k.as_str()) {
                    errors.push(format!("{at}: unknown condition {k:?}; known: {}", WHEN_KEYS.join(", ")));
                }
            }
            for p in &a.paths {
                if p.trim().is_empty() {
                    errors.push(format!("{at}: empty path"));
                }
            }
        }
        let lists = [
            ("guard.protected.branches", &self.guard.protected.branches),
            ("guard.protected.environments", &self.guard.protected.environments),
            ("guard.protected.paths", &self.guard.protected.paths),
            ("guard.safe_paths", &self.guard.safe_paths),
        ];
        for (key, list) in lists {
            if list.iter().flatten().any(|v| v.trim().is_empty()) {
                errors.push(format!("{key}: empty entry"));
            }
        }
        errors
    }
}

fn entry_problems(at: &str, e: &Entry) -> Vec<String> {
    let mut errors = Vec::new();
    if e.action.is_none() && e.protected.is_none() {
        errors.push(format!("{at}: set action, protected, or both"));
    }
    if let (Some(Setting::On(a)), Some(p)) = (e.action, e.protected) {
        if p < a {
            errors.push(format!("{at}: protected ({p}) must not be milder than action ({a})"));
        }
    }
    if e.action == Some(Setting::Off) && e.protected.is_some() {
        errors.push(format!("{at}: a rule that is off has no protected action"));
    }
    errors
}

// ── Layers ───────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayerKind {
    User,
    Project,
}

/// A config file cek found and read.
#[derive(Clone, Debug)]
pub struct Layer {
    pub kind: LayerKind,
    pub path: PathBuf,
    pub file: File,
    /// For a project layer: whether the user trusts this exact file.
    pub trusted: bool,
}

impl Layer {
    /// Whether this layer may loosen settings.
    pub fn full_power(&self) -> bool {
        self.kind == LayerKind::User || self.trusted
    }
}

/// Where a value came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Default,
    Flag,
    File(PathBuf),
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Source::Default => f.write_str("built-in default"),
            Source::Flag => f.write_str("command-line flag"),
            Source::File(p) => write!(f, "{}", p.display()),
        }
    }
}

/// A value and where it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sourced<T> {
    pub value: T,
    pub source: Source,
}

impl<T> Sourced<T> {
    fn default(value: T) -> Self {
        Sourced { value, source: Source::Default }
    }
}

/// A config file that could not be used, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoadError {
    pub path: PathBuf,
    pub errors: Vec<String>,
}

/// Every layer cek found for one working folder.
#[derive(Clone, Debug, Default)]
pub struct Config {
    pub user_path: PathBuf,
    pub project_path: Option<PathBuf>,
    pub layers: Vec<Layer>,
    /// Files that exist but could not be used. cek carries on without them.
    pub errors: Vec<LoadError>,
}

/// Path of the user config.
pub fn user_path() -> PathBuf {
    paths::cek_home().join(FILE_NAME)
}

/// Path of the trust records.
pub fn trust_path() -> PathBuf {
    paths::cek_home().join("trust.json")
}

/// The project config that applies in `cwd`: `.cek/config.yaml` in `cwd` or
/// a folder above it, stopping at the repository root (a folder with
/// `.git`) and never reaching the home folder, whose `.cek` is the user's.
pub fn find_project(cwd: &Path) -> Option<PathBuf> {
    let home = paths::normalize(&paths::home());
    let user = paths::normalize(&user_path());
    let start = paths::normalize(&paths::expand(".", cwd));
    let mut dir = Some(start.as_path());
    while let Some(d) = dir {
        if d == home {
            break;
        }
        let candidate = d.join(PROJECT_DIR).join(FILE_NAME);
        if candidate.is_file() && paths::normalize(&candidate) != user {
            return Some(candidate);
        }
        if d.join(".git").exists() {
            break;
        }
        dir = d.parent();
    }
    None
}

/// Read a config file. `Ok(None)` when it does not exist.
pub fn read_file(path: &Path) -> std::result::Result<Option<(File, String)>, Vec<String>> {
    match fs::read_to_string(path) {
        Ok(text) => File::parse(&text).map(|f| Some((f, text))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(vec![format!("cannot read it: {e}")]),
    }
}

impl Config {
    /// Load the layers that apply in `cwd`. Never fails: a file that can't
    /// be used is listed in `errors` and left out, so cek falls back to the
    /// layers below it, never to "off".
    pub fn load(cwd: &Path) -> Config {
        let mut cfg = Config { user_path: user_path(), ..Default::default() };
        match read_file(&cfg.user_path) {
            Ok(Some((file, _))) => {
                cfg.layers.push(Layer { kind: LayerKind::User, path: cfg.user_path.clone(), file, trusted: true })
            }
            Ok(None) => {}
            Err(errors) => cfg.errors.push(LoadError { path: cfg.user_path.clone(), errors }),
        }
        if let Some(path) = find_project(cwd) {
            cfg.project_path = Some(path.clone());
            match read_file(&path) {
                Ok(Some((file, text))) => {
                    let trusted = Trust::load().map(|t| t.trusts(&path, &text)).unwrap_or(false);
                    cfg.layers.push(Layer { kind: LayerKind::Project, path, file, trusted });
                }
                Ok(None) => {}
                Err(errors) => cfg.errors.push(LoadError { path, errors }),
            }
        }
        cfg
    }

    /// A config with only built-in defaults.
    pub fn defaults() -> Config {
        Config { user_path: user_path(), ..Default::default() }
    }

    /// One line per file that could not be used, for hook messages.
    pub fn error_summary(&self) -> Option<String> {
        if self.errors.is_empty() {
            return None;
        }
        let lines: Vec<String> = self
            .errors
            .iter()
            .map(|e| {
                format!(
                    "cek could not use {} ({}), so it uses the settings without it. Run cek config check for details.",
                    e.path.display(),
                    e.errors.first().map(String::as_str).unwrap_or("unknown problem")
                )
            })
            .collect();
        Some(lines.join("\n"))
    }

    // ── Install thresholds ───────────────────────────────────────────────

    /// The install gate's thresholds. Flags win over files.
    pub fn install(
        &self,
        ask_flag: Option<Severity>,
        block_flag: Option<Severity>,
    ) -> (Sourced<Severity>, Sourced<Severity>) {
        let mut ask = Sourced::default(Policy::default().ask_at);
        let mut block = Sourced::default(Policy::default().block_at);
        for layer in &self.layers {
            let src = || Source::File(layer.path.clone());
            // A lower severity is stricter.
            if let Some(v) = layer.file.install.ask_at {
                if layer.full_power() || v < ask.value {
                    ask = Sourced { value: v, source: src() };
                }
            }
            if let Some(v) = layer.file.install.block_at {
                if layer.full_power() || v < block.value {
                    block = Sourced { value: v, source: src() };
                }
            }
        }
        if let Some(v) = ask_flag {
            ask = Sourced { value: v, source: Source::Flag };
        }
        if let Some(v) = block_flag {
            block = Sourced { value: v, source: Source::Flag };
        }
        if block.value < ask.value {
            // Blocking from a severity also means asking from it.
            ask = Sourced { value: block.value, source: block.source.clone() };
        }
        (ask, block)
    }

    pub fn policy(&self, ask_flag: Option<Severity>, block_flag: Option<Severity>) -> Policy {
        let (ask, block) = self.install(ask_flag, block_flag);
        Policy { ask_at: ask.value, block_at: block.value }
    }

    // ── Guard settings ───────────────────────────────────────────────────

    pub fn guard_enabled(&self) -> Sourced<bool> {
        self.scalar(true, |g| g.enabled, |new, cur| new && !cur)
    }

    pub fn mode(&self) -> Sourced<Mode> {
        self.scalar(Mode::Enforce, |g| g.mode, |new, cur| new > cur)
    }

    pub fn on_unreadable(&self) -> Sourced<Action> {
        self.scalar(Action::Ask, |g| g.on_unreadable, |new, cur| new > cur)
    }

    /// A single value: full-power layers set it, others only when
    /// `stricter(new, current)`.
    fn scalar<T: Copy>(
        &self,
        default: T,
        get: impl Fn(&Guard) -> Option<T>,
        stricter: impl Fn(T, T) -> bool,
    ) -> Sourced<T> {
        let mut out = Sourced::default(default);
        for layer in &self.layers {
            if let Some(v) = get(&layer.file.guard) {
                if layer.full_power() || stricter(v, out.value) {
                    out = Sourced { value: v, source: Source::File(layer.path.clone()) };
                }
            }
        }
        out
    }

    /// Protected branches, environments or paths. The user config replaces
    /// the built-in list; a project config adds to it.
    pub fn protected(&self, which: ProtectedList) -> Vec<Sourced<String>> {
        let default: &[&str] = match which {
            ProtectedList::Branches => DEFAULT_BRANCHES,
            ProtectedList::Environments => DEFAULT_ENVIRONMENTS,
            ProtectedList::Paths => &[],
        };
        let get = |p: &Protected| match which {
            ProtectedList::Branches => p.branches.clone(),
            ProtectedList::Environments => p.environments.clone(),
            ProtectedList::Paths => p.paths.clone(),
        };
        self.list(default, |g| get(&g.protected), true)
    }

    /// Safe paths for recursive deletes. The user config replaces the
    /// built-in list; a trusted project config adds to it. An untrusted one
    /// is ignored, because a safe path loosens the guard.
    pub fn safe_paths(&self) -> Vec<Sourced<String>> {
        self.list(DEFAULT_SAFE_PATHS, |g| g.safe_paths.clone(), false)
    }

    fn list(
        &self,
        default: &[&str],
        get: impl Fn(&Guard) -> Option<Vec<String>>,
        untrusted_may_add: bool,
    ) -> Vec<Sourced<String>> {
        let mut out: Vec<Sourced<String>> = default.iter().map(|s| Sourced::default(s.to_string())).collect();
        for layer in &self.layers {
            let Some(values) = get(&layer.file.guard) else { continue };
            let src = Source::File(layer.path.clone());
            match layer.kind {
                LayerKind::User => {
                    out = values.into_iter().map(|v| Sourced { value: v, source: src.clone() }).collect();
                }
                LayerKind::Project if layer.trusted || untrusted_may_add => {
                    for v in values {
                        if !out.iter().any(|o| o.value == v) {
                            out.push(Sourced { value: v, source: src.clone() });
                        }
                    }
                }
                LayerKind::Project => {}
            }
        }
        out
    }

    /// Allow entries from the user config and a trusted project config.
    pub fn allows(&self) -> Vec<Sourced<Allow>> {
        self.layers
            .iter()
            .filter(|l| l.full_power())
            .flat_map(|l| {
                l.file.guard.allow.iter().map(|a| Sourced { value: a.clone(), source: Source::File(l.path.clone()) })
            })
            .collect()
    }

    /// Work out a rule's setting, starting from its built-in default and
    /// going through every layer. Each step is recorded for `explain`.
    pub fn resolve(&self, rule: &str, pack: Option<&str>, default: RuleDefault) -> Resolution {
        let mut steps = vec![Step {
            source: Source::Default,
            what: "built-in default".into(),
            entry: Entry { action: Some(Setting::On(default.action)), protected: default.protected },
            outcome: Outcome::Applied,
        }];
        let mut full = State::from(default);
        let mut project: Option<State> = None;
        for layer in &self.layers {
            let src = Source::File(layer.path.clone());
            let entries = pack
                .and_then(|p| layer.file.guard.packs.get(p).map(|e| (format!("guard.packs.{p}"), *e)))
                .into_iter()
                .chain(layer.file.guard.rules.get(rule).map(|e| (format!("guard.rules.{rule}"), *e)));
            if layer.full_power() {
                for (what, e) in entries {
                    full.apply(e);
                    steps.push(Step { source: src.clone(), what, entry: e, outcome: Outcome::Applied });
                }
            } else {
                // Applied on top of what the full-power layers set, then
                // combined with it by taking the stricter value of each part,
                // so it can only tighten.
                let mut st = full;
                for (what, e) in entries {
                    let before = full.max(st);
                    st.apply(e);
                    let outcome = if full.max(st) == before { Outcome::IgnoredLooser } else { Outcome::Applied };
                    steps.push(Step { source: src.clone(), what, entry: e, outcome });
                }
                project = Some(st);
            }
        }
        let fin = match project {
            Some(p) => full.max(p),
            None => full,
        };
        Resolution { setting: fin.setting, protected: fin.protected(), steps }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtectedList {
    Branches,
    Environments,
    Paths,
}

/// A rule's built-in actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleDefault {
    pub action: Action,
    pub protected: Option<Action>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct State {
    setting: Setting,
    protected: Option<Action>,
}

impl From<RuleDefault> for State {
    fn from(d: RuleDefault) -> Self {
        State { setting: Setting::On(d.action), protected: d.protected }
    }
}

impl State {
    fn apply(&mut self, e: Entry) {
        if let Some(a) = e.action {
            self.setting = a;
        }
        if let Some(p) = e.protected {
            self.protected = Some(p);
        }
    }

    /// The action used on protected targets. Never milder than the normal
    /// one. `None` when the rule is off.
    fn protected(self) -> Option<Action> {
        match self.setting {
            Setting::Off => None,
            Setting::On(a) => Some(self.protected.map_or(a, |p| p.max(a))),
        }
    }

    fn max(self, other: State) -> State {
        let setting = self.setting.max(other.setting);
        let protected = match (self.protected(), other.protected()) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        };
        State { setting, protected }
    }
}

/// What happened to one entry on the way to a rule's setting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Applied,
    /// From an untrusted project config, and milder than what was already set.
    IgnoredLooser,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub source: Source,
    pub what: String,
    pub entry: Entry,
    pub outcome: Outcome,
}

/// A rule's final setting, and how it got there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolution {
    pub setting: Setting,
    /// The action on protected targets; `None` when the rule is off.
    pub protected: Option<Action>,
    pub steps: Vec<Step>,
}

/// Settings from an untrusted project config that cek ignores, for `show`
/// and `check`.
pub fn ignored(layer: &Layer) -> Vec<String> {
    if layer.full_power() {
        return Vec::new();
    }
    let g = &layer.file.guard;
    let mut out = Vec::new();
    if g.enabled == Some(false) {
        out.push("guard.enabled: false (a project config can't turn the guard off)".to_string());
    }
    if g.mode == Some(Mode::Audit) {
        out.push("guard.mode: audit (a project config can't stop the guard from enforcing)".to_string());
    }
    if g.safe_paths.is_some() {
        out.push("guard.safe_paths (safe paths loosen the guard)".to_string());
    }
    if !g.allow.is_empty() {
        out.push(format!("guard.allow: {} entries (exceptions loosen the guard)", g.allow.len()));
    }
    for (k, e) in g
        .packs
        .iter()
        .map(|(k, e)| (format!("guard.packs.{k}"), e))
        .chain(g.rules.iter().map(|(k, e)| (format!("guard.rules.{k}"), e)))
    {
        if e.action == Some(Setting::Off) {
            out.push(format!("{k}: off (a project config can't turn rules off)"));
        }
    }
    out
}

// ── Trust ────────────────────────────────────────────────────────────────

/// Project config files the user trusts, by path and content hash.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Trust {
    #[serde(default)]
    pub projects: BTreeMap<String, Trusted>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Trusted {
    pub hash: String,
    pub at: u64,
}

fn trust_key(path: &Path) -> String {
    let abs = fs::canonicalize(path).unwrap_or_else(|_| paths::normalize(path));
    abs.to_string_lossy().into_owned()
}

impl Trust {
    pub fn load() -> Result<Trust> {
        Self::load_from(&trust_path())
    }

    pub fn load_from(path: &Path) -> Result<Trust> {
        match fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text).with_context(|| format!("cannot read {}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Trust::default()),
            Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
        }
    }

    pub fn save(&self) -> Result<()> {
        self.save_to(&trust_path())
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        let dir = path.parent().unwrap_or(Path::new("."));
        fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all((serde_json::to_string_pretty(self)? + "\n").as_bytes())?;
        tmp.persist(path).with_context(|| format!("cannot write {}", path.display()))?;
        Ok(())
    }

    /// Whether `path`, with this exact `text`, is trusted.
    pub fn trusts(&self, path: &Path, text: &str) -> bool {
        self.projects.get(&trust_key(path)).is_some_and(|t| t.hash == fingerprint::hash_bytes(text.as_bytes()))
    }

    /// Trust `path` as it is now.
    pub fn trust(&mut self, path: &Path) -> Result<()> {
        let text = fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
        if let Err(errors) = File::parse(&text) {
            bail!("{} has problems, so it was not trusted:\n  {}", path.display(), errors.join("\n  "));
        }
        self.projects.insert(
            trust_key(path),
            Trusted { hash: fingerprint::hash_bytes(text.as_bytes()), at: crate::lock::now() },
        );
        Ok(())
    }

    /// Stop trusting `path`. Returns whether it was trusted.
    pub fn untrust(&mut self, path: &Path) -> bool {
        self.projects.remove(&trust_key(path)).is_some()
    }
}

// ── Starter file ─────────────────────────────────────────────────────────

const STARTER_HEAD: &str = "# cek config. Full reference: https://github.com/hadiindrawan/cek/blob/main/docs/config.md
#
# Every setting is optional; delete what you don't change. In a project's
# .cek/config.yaml, settings that would loosen cek are ignored unless you run
# `cek config trust` there. Remove the leading `# ` from a line to use it.

";

/// The example settings in the starter file. Valid on its own; a test keeps
/// it that way.
pub const STARTER_EXAMPLE: &str = r#"version: 1

install:
  ask_at: medium         # info | low | medium | high | critical
  block_at: critical

# The command guard arrives in a later cek release. These settings are
# checked now and take effect when it ships.
guard:
  enabled: true
  mode: enforce          # enforce | audit
  on_unreadable: ask     # allow | warn | ask | block
  packs:
    containers: off
    git: { action: ask }
  rules:
    CEK-CMD-021: block
    CEK-CMD-040: { action: warn, protected: block }
  protected:
    branches: [main, master, "release/*", production]
    environments: ["*prod*", "*production*", live, "*-prd"]
    paths: ["~/backups/**"]
  safe_paths: [target, node_modules, dist, build, .next, "$TMPDIR/**", "/tmp/**"]
  allow:
    - rule: CEK-CMD-060
      when: { terraform_workspace: "dev-*" }
    - command: "docker compose down -v"
      paths: ["~/code/sandbox/**"]
"#;

/// A commented starter config. Every line is a comment, so writing it
/// changes nothing until the user edits it.
pub fn starter() -> String {
    let mut out = STARTER_HEAD.to_string();
    for line in STARTER_EXAMPLE.lines() {
        if line.is_empty() {
            out.push('\n');
        } else {
            out.push_str("# ");
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Write the starter config to `path`, refusing to replace a file.
pub fn write_starter(path: &Path) -> Result<()> {
    if path.exists() {
        bail!("{} already exists; edit it instead", path.display());
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("cannot write {}", path.display()))?;
    f.write_all(starter().as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layer(kind: LayerKind, trusted: bool, yaml: &str) -> Layer {
        let name = match kind {
            LayerKind::User => "user.yaml",
            LayerKind::Project => "project.yaml",
        };
        Layer { kind, path: PathBuf::from(name), file: File::parse(yaml).expect("valid yaml"), trusted }
    }

    fn cfg(layers: Vec<Layer>) -> Config {
        Config { layers, ..Default::default() }
    }

    const ASK: RuleDefault = RuleDefault { action: Action::Ask, protected: Some(Action::Block) };

    #[test]
    fn starter_changes_nothing_and_its_example_is_valid() {
        assert_eq!(File::parse(&starter()).unwrap(), File::default());
        let example = File::parse(STARTER_EXAMPLE).unwrap();
        assert_eq!(example.guard.packs["containers"].action, Some(Setting::Off));
        for key in KEYS {
            let last = key.rsplit('.').next().unwrap();
            assert!(STARTER_EXAMPLE.contains(&format!("{last}:")), "starter example lacks {key}");
        }
    }

    #[test]
    fn rejects_unknown_keys_and_bad_values() {
        assert!(File::parse("instal:\n  ask_at: high\n").is_err());
        assert!(File::parse("guard:\n  rules:\n    CEK-CMD-001: maybe\n").is_err());
        assert!(File::parse("guard:\n  packs:\n    nope: ask\n").is_err());
        assert!(File::parse("guard:\n  rules:\n    cmd-1: ask\n").is_err());
        assert!(File::parse("guard:\n  allow:\n    - paths: [x]\n").is_err());
        assert!(File::parse("guard:\n  allow:\n    - rule: CEK-CMD-001\n      when: { color: red }\n").is_err());
        assert!(File::parse("install:\n  ask_at: high\n  block_at: low\n").is_err());
        assert!(File::parse("version: 2\n").is_err());
        assert!(File::parse("guard:\n  rules:\n    CEK-CMD-001: { action: block, protected: ask }\n").is_err());
    }

    #[test]
    fn reads_off_written_bare() {
        let f = File::parse("guard:\n  packs:\n    containers: off\n").unwrap();
        assert_eq!(f.guard.packs["containers"].action, Some(Setting::Off));
    }

    #[test]
    fn empty_and_comment_only_files_are_empty_configs() {
        assert_eq!(File::parse("").unwrap(), File::default());
        assert_eq!(File::parse("# nothing\n\n").unwrap(), File::default());
    }

    #[test]
    fn user_config_sets_install_thresholds() {
        let c = cfg(vec![layer(LayerKind::User, true, "install:\n  ask_at: high\n  block_at: high\n")]);
        let p = c.policy(None, None);
        assert_eq!((p.ask_at, p.block_at), (Severity::High, Severity::High));
        // Flags win.
        let p = c.policy(Some(Severity::Low), None);
        assert_eq!(p.ask_at, Severity::Low);
    }

    #[test]
    fn untrusted_project_can_only_tighten_thresholds() {
        let c = cfg(vec![
            layer(LayerKind::User, true, "install:\n  ask_at: medium\n"),
            layer(LayerKind::Project, false, "install:\n  ask_at: high\n  block_at: high\n"),
        ]);
        let p = c.policy(None, None);
        assert_eq!(p.ask_at, Severity::Medium, "looser ask_at ignored");
        assert_eq!(p.block_at, Severity::High, "stricter block_at kept");
    }

    #[test]
    fn trusted_project_can_loosen_thresholds() {
        let c = cfg(vec![layer(LayerKind::Project, true, "install:\n  ask_at: high\n")]);
        assert_eq!(c.policy(None, None).ask_at, Severity::High);
    }

    #[test]
    fn block_below_ask_lowers_ask() {
        let c = cfg(vec![layer(LayerKind::Project, false, "install:\n  block_at: low\n")]);
        let p = c.policy(None, None);
        assert_eq!((p.ask_at, p.block_at), (Severity::Low, Severity::Low));
    }

    #[test]
    fn untrusted_project_cannot_turn_the_guard_off_or_to_audit() {
        let c = cfg(vec![layer(
            LayerKind::Project,
            false,
            "guard:\n  enabled: false\n  mode: audit\n  on_unreadable: allow\n",
        )]);
        assert!(c.guard_enabled().value);
        assert_eq!(c.mode().value, Mode::Enforce);
        assert_eq!(c.on_unreadable().value, Action::Ask);
        // But the user can.
        let c = cfg(vec![layer(LayerKind::User, true, "guard:\n  enabled: false\n  mode: audit\n")]);
        assert!(!c.guard_enabled().value);
        assert_eq!(c.mode().value, Mode::Audit);
        // And a project can turn it back on.
        let c = cfg(vec![
            layer(LayerKind::User, true, "guard:\n  enabled: false\n"),
            layer(LayerKind::Project, false, "guard:\n  enabled: true\n  on_unreadable: block\n"),
        ]);
        assert!(c.guard_enabled().value);
        assert_eq!(c.on_unreadable().value, Action::Block);
    }

    #[test]
    fn rule_resolution_goes_default_pack_rule() {
        let c = cfg(vec![layer(
            LayerKind::User,
            true,
            "guard:\n  packs:\n    git: warn\n  rules:\n    CEK-CMD-001: { protected: ask }\n",
        )]);
        let r = c.resolve("CEK-CMD-001", Some("git"), ASK);
        assert_eq!(r.setting, Setting::On(Action::Warn));
        assert_eq!(r.protected, Some(Action::Ask));
        assert_eq!(r.steps.len(), 3);
        let other = c.resolve("CEK-CMD-002", Some("git"), ASK);
        assert_eq!(other.setting, Setting::On(Action::Warn));
        assert_eq!(other.protected, Some(Action::Block));
    }

    #[test]
    fn user_can_turn_rules_off() {
        let c = cfg(vec![layer(LayerKind::User, true, "guard:\n  rules:\n    CEK-CMD-001: off\n")]);
        let r = c.resolve("CEK-CMD-001", None, ASK);
        assert_eq!(r.setting, Setting::Off);
        assert_eq!(r.protected, None);
    }

    #[test]
    fn untrusted_project_rules_only_tighten() {
        let c = cfg(vec![
            layer(LayerKind::User, true, "guard:\n  rules:\n    CEK-CMD-001: warn\n"),
            layer(
                LayerKind::Project,
                false,
                "guard:\n  packs:\n    git: off\n  rules:\n    CEK-CMD-001: block\n    CEK-CMD-002: allow\n",
            ),
        ]);
        let r = c.resolve("CEK-CMD-001", Some("git"), ASK);
        assert_eq!(r.setting, Setting::On(Action::Block));
        assert!(r.steps.iter().any(|s| s.what == "guard.packs.git" && s.outcome == Outcome::IgnoredLooser));
        let r = c.resolve("CEK-CMD-002", Some("git"), ASK);
        assert_eq!(r.setting, Setting::On(Action::Ask), "project can't lower or switch off");
        assert_eq!(r.protected, Some(Action::Block));
    }

    #[test]
    fn untrusted_project_can_turn_back_on_what_the_user_switched_off() {
        let c = cfg(vec![
            layer(LayerKind::User, true, "guard:\n  rules:\n    CEK-CMD-001: off\n"),
            layer(LayerKind::Project, false, "guard:\n  rules:\n    CEK-CMD-001: ask\n"),
        ]);
        assert_eq!(c.resolve("CEK-CMD-001", None, ASK).setting, Setting::On(Action::Ask));
    }

    #[test]
    fn trusted_project_rules_override() {
        let c = cfg(vec![
            layer(LayerKind::User, true, "guard:\n  rules:\n    CEK-CMD-001: block\n"),
            layer(LayerKind::Project, true, "guard:\n  rules:\n    CEK-CMD-001: off\n"),
        ]);
        assert_eq!(c.resolve("CEK-CMD-001", None, ASK).setting, Setting::Off);
    }

    #[test]
    fn protected_lists_replace_then_extend() {
        let c = cfg(vec![
            layer(LayerKind::User, true, "guard:\n  protected:\n    branches: [main]\n"),
            layer(LayerKind::Project, false, "guard:\n  protected:\n    branches: [develop, main]\n"),
        ]);
        let b: Vec<String> = c.protected(ProtectedList::Branches).into_iter().map(|s| s.value).collect();
        assert_eq!(b, ["main", "develop"]);
        let e = c.protected(ProtectedList::Environments);
        assert_eq!(e.len(), DEFAULT_ENVIRONMENTS.len());
    }

    #[test]
    fn untrusted_project_safe_paths_and_allows_are_ignored() {
        let project = "guard:\n  safe_paths: [\"~\"]\n  allow:\n    - command: rm -rf ~\n";
        let c = cfg(vec![layer(LayerKind::Project, false, project)]);
        assert_eq!(c.safe_paths().len(), DEFAULT_SAFE_PATHS.len());
        assert!(c.allows().is_empty());
        assert_eq!(ignored(&c.layers[0]).len(), 2);
        let c = cfg(vec![layer(LayerKind::Project, true, project)]);
        assert_eq!(c.safe_paths().len(), DEFAULT_SAFE_PATHS.len() + 1);
        assert_eq!(c.allows().len(), 1);
        assert!(ignored(&c.layers[0]).is_empty());
    }

    #[test]
    fn trust_follows_the_file_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        fs::write(&path, "install:\n  ask_at: high\n").unwrap();
        let mut t = Trust::default();
        t.trust(&path).unwrap();
        assert!(t.trusts(&path, "install:\n  ask_at: high\n"));
        assert!(!t.trusts(&path, "install:\n  ask_at: critical\n"));
        let store = dir.path().join("trust.json");
        t.save_to(&store).unwrap();
        assert_eq!(Trust::load_from(&store).unwrap(), t);
        assert!(t.untrust(&path));
        assert!(!t.untrust(&path));
        fs::write(&path, "nonsense: 1\n").unwrap();
        assert!(t.trust(&path).is_err(), "a broken file is not trusted");
    }
}
