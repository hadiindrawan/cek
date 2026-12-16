//! Finding the agent extensions that are already installed, and scanning one.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use walkdir::WalkDir;

use crate::finding::Severity;
use crate::fingerprint;
use crate::mcp::{self, McpServer};
use crate::paths;
use crate::scan::{self, Report, ScanOptions};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Skill,
    Plugin,
    Mcp,
    Commands,
    Agents,
    Settings,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Skill => "skill",
            Kind::Plugin => "plugin",
            Kind::Mcp => "mcp",
            Kind::Commands => "commands",
            Kind::Agents => "agents",
            Kind::Settings => "settings",
        }
    }
}

/// One installed extension.
#[derive(Clone, Debug)]
pub struct Extension {
    /// Stable id: `kind:name` for user scope, `kind:name@/project/path` otherwise.
    pub id: String,
    pub kind: Kind,
    pub name: String,
    /// The project folder, for project-scoped extensions.
    pub project: Option<PathBuf>,
    /// The folder or file holding its code, if it has one on disk.
    pub location: Option<PathBuf>,
    /// For MCP servers: the server definition.
    pub server: Option<McpServer>,
    /// For settings: the parts of the settings file that run code.
    pub config: Option<Value>,
}

impl Extension {
    fn new(kind: Kind, name: String, project: Option<&Path>) -> Extension {
        let id = match project {
            Some(p) => format!("{}:{}@{}", kind.as_str(), name, p.display()),
            None => format!("{}:{}", kind.as_str(), name),
        };
        Extension {
            id,
            kind,
            name,
            project: project.map(Path::to_path_buf),
            location: None,
            server: None,
            config: None,
        }
    }

    /// An extension whose code is in `location`, in user scope.
    pub fn at(kind: Kind, name: &str, location: &Path) -> Extension {
        Extension::located(kind, name, location, None)
    }

    /// An extension whose code is in `location`, in user scope or in `project`.
    pub fn located(kind: Kind, name: &str, location: &Path, project: Option<&Path>) -> Extension {
        let mut e = Extension::new(kind, name.to_string(), project);
        e.location = Some(location.to_path_buf());
        e
    }

    /// An MCP server, in user scope or in `project`.
    pub fn mcp(server: McpServer, project: Option<&Path>) -> Extension {
        let mut e = Extension::new(Kind::Mcp, server.name.clone(), project);
        e.server = Some(server);
        e
    }

    /// Cheap check for changes: file sizes and times, or the config itself.
    pub fn fingerprint(&self) -> String {
        let mut parts = Vec::new();
        if let Some(c) = self.config_text() {
            parts.push(fingerprint::hash_bytes(c.as_bytes()));
        }
        for dir in self.code_dirs() {
            parts.push(fingerprint::fingerprint(&dir));
        }
        fingerprint::hash_bytes(parts.join(":").as_bytes())
    }

    /// Hash of the full content.
    pub fn content_hash(&self) -> String {
        let mut parts = Vec::new();
        if let Some(c) = self.config_text() {
            parts.push(fingerprint::hash_bytes(c.as_bytes()));
        }
        for dir in self.code_dirs() {
            parts.push(fingerprint::content_hash(&dir));
        }
        fingerprint::hash_bytes(parts.join(":").as_bytes())
    }

    fn config_text(&self) -> Option<String> {
        if let Some(s) = &self.server {
            return Some(server_identity(s));
        }
        self.config.as_ref().map(|c| serde_json::to_string(c).unwrap_or_default())
    }

    /// Folders with code to scan: the extension's own folder, plus for MCP
    /// servers a local script's folder or the cached copy of the package.
    pub fn code_dirs(&self) -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        if let Some(l) = &self.location {
            dirs.push(l.clone());
        }
        if let Some(s) = &self.server {
            let cwd = self.project.clone().unwrap_or_else(paths::home);
            dirs.extend(local_server_root(s, &cwd));
            if let Some((_, pkg)) = s.remote_package() {
                dirs.extend(npx_cache_dir(&pkg));
            }
        }
        dirs.sort();
        dirs.dedup();
        dirs
    }

    /// Scan everything this extension consists of.
    pub fn scan(&self, opts: &ScanOptions) -> Report {
        let mut report = Report { target: self.id.clone(), ..Default::default() };
        if let Some(s) = &self.server {
            let mut r = scan::scan_mcp_servers(&self.id, std::slice::from_ref(s));
            // When the package was found in the local cache it is scanned
            // below, so the "fetched at run time, not scanned" note goes.
            if s.remote_package().is_some_and(|(_, pkg)| npx_cache_dir(&pkg).is_some()) {
                r.findings.retain(|f| f.rule_id != "CEK-RMT-001");
            }
            report.absorb(r);
        }
        if let Some(c) = &self.config {
            let text = serde_json::to_string_pretty(c).unwrap_or_default();
            report.absorb(scan::scan_text("settings.json", &text));
        }
        // A server's package folder holds its dependencies by design, so
        // skipping them is only noted; in a skill or plugin they are asked about.
        let mut opts = opts.clone();
        if self.kind == Kind::Mcp {
            opts.dependency_severity = Severity::Low;
        }
        for dir in self.code_dirs() {
            match scan::scan_path(&dir, &opts) {
                Ok(r) => report.absorb(r),
                Err(e) => report.findings.push(scan::unreadable_finding(&dir.display().to_string(), &e)),
            }
        }
        report.target = self.id.clone();
        report
    }
}

/// What identifies an MCP server for hashing: how it is started or reached.
pub fn server_identity(s: &McpServer) -> String {
    serde_json::json!({"command": s.command, "args": s.args, "url": s.url}).to_string()
}

/// Find every extension for the user, plus project ones for `project`.
pub fn discover(project: Option<&Path>) -> Vec<Extension> {
    let claude = paths::claude_dir();
    let mut out = Vec::new();

    out.extend(skills_in(&claude.join("skills"), None));
    out.extend(markdown_dir(&claude.join("commands"), Kind::Commands, None));
    out.extend(markdown_dir(&claude.join("agents"), Kind::Agents, None));
    out.extend(installed_plugins(&claude));
    out.extend(settings_ext(&claude.join("settings.json"), "user", None));

    let claude_json = read_json(&paths::claude_json());
    if let Some(v) = &claude_json {
        out.extend(mcp_exts(v, None));
    }

    if let Some(p) = project {
        let pc = p.join(".claude");
        // When the project is the home folder, these are the user's own.
        if paths::normalize(&pc) != paths::normalize(&claude) {
            out.extend(skills_in(&pc.join("skills"), Some(p)));
            out.extend(markdown_dir(&pc.join("commands"), Kind::Commands, Some(p)));
            out.extend(markdown_dir(&pc.join("agents"), Kind::Agents, Some(p)));
            out.extend(settings_ext(&pc.join("settings.json"), "project", Some(p)));
        }
        out.extend(settings_ext(&pc.join("settings.local.json"), "local", Some(p)));
        if let Some(v) = read_json(&p.join(".mcp.json")) {
            out.extend(mcp_exts(&v, Some(p)));
        }
        if let Some(v) = &claude_json {
            let key = p.to_string_lossy();
            if let Some(proj) = v.get("projects").and_then(|ps| ps.get(key.as_ref())) {
                out.extend(mcp_exts(proj, Some(p)).into_iter().map(|mut e| {
                    e.id = format!("{}#local", e.id);
                    e
                }));
            }
        }
    }

    let mut seen = std::collections::HashSet::new();
    out.retain(|e| seen.insert(e.id.clone()));
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

pub fn read_json(path: &Path) -> Option<Value> {
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

/// Every folder under `dir` (up to three levels) that holds a SKILL.md.
fn skills_in(dir: &Path, project: Option<&Path>) -> Vec<Extension> {
    let mut out = Vec::new();
    if !dir.is_dir() {
        return out;
    }
    let mut walker = WalkDir::new(dir).max_depth(4).follow_links(true).sort_by_file_name().into_iter();
    while let Some(entry) = walker.next() {
        // A broken or looping link must not hide the skills after it.
        let Ok(entry) = entry else { continue };
        if entry.file_type().is_dir() && entry.path().join("SKILL.md").is_file() && entry.depth() > 0 {
            let rel = entry.path().strip_prefix(dir).unwrap_or(entry.path()).to_string_lossy().replace('\\', "/");
            let mut e = Extension::new(Kind::Skill, rel, project);
            e.location = Some(entry.path().to_path_buf());
            out.push(e);
            walker.skip_current_dir();
        } else if entry.file_type().is_dir() && entry.file_name() == ".trash" {
            walker.skip_current_dir();
        }
    }
    out
}

fn markdown_dir(dir: &Path, kind: Kind, project: Option<&Path>) -> Vec<Extension> {
    if !dir.is_dir() {
        return Vec::new();
    }
    let has_files = fs::read_dir(dir).map(|mut r| r.next().is_some()).unwrap_or(false);
    if !has_files {
        return Vec::new();
    }
    let mut e = Extension::new(kind, kind.as_str().to_string(), project);
    e.location = Some(dir.to_path_buf());
    vec![e]
}

fn settings_ext(path: &Path, scope: &str, project: Option<&Path>) -> Vec<Extension> {
    let Some(v) = read_json(path) else { return Vec::new() };
    let mut picked = serde_json::Map::new();
    for key in ["hooks", "statusLine", "apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"] {
        if let Some(val) = v.get(key) {
            picked.insert(key.into(), val.clone());
        }
    }
    if let Some(mode) = v.pointer("/permissions/defaultMode") {
        picked.insert("permissions".into(), serde_json::json!({"defaultMode": mode}));
    }
    if let Some(servers) = v.get("mcpServers") {
        picked.insert("mcpServers".into(), servers.clone());
    }
    if picked.is_empty() {
        return Vec::new();
    }
    let mut e = Extension::new(Kind::Settings, scope.to_string(), project);
    e.config = Some(Value::Object(picked));
    vec![e]
}

fn mcp_exts(container: &Value, project: Option<&Path>) -> Vec<Extension> {
    let Some(servers) = container.get("mcpServers") else { return Vec::new() };
    mcp::servers_from(servers)
        .into_iter()
        .map(|s| {
            let mut e = Extension::new(Kind::Mcp, s.name.clone(), project);
            e.server = Some(s);
            e
        })
        .collect()
}

fn installed_plugins(claude: &Path) -> Vec<Extension> {
    let plugins_dir = claude.join("plugins");
    let mut found: BTreeMap<PathBuf, String> = BTreeMap::new();

    // installed_plugins.json maps "name@marketplace" to install records that
    // carry an installPath. Read it loosely so format changes don't break us.
    if let Some(v) = read_json(&plugins_dir.join("installed_plugins.json")) {
        collect_install_paths(&v, None, &mut found);
    }
    // Fallback: any plugin manifest in the download cache.
    let cache = plugins_dir.join("cache");
    if cache.is_dir() {
        for entry in WalkDir::new(&cache).max_depth(5).into_iter().flatten() {
            if entry.file_name() == "plugin.json"
                && entry.path().parent().is_some_and(|p| p.ends_with(".claude-plugin"))
            {
                if let Some(root) = entry.path().parent().and_then(Path::parent) {
                    let name = read_json(entry.path())
                        .and_then(|v| v.get("name").and_then(Value::as_str).map(str::to_string))
                        .unwrap_or_else(|| root.file_name().unwrap_or_default().to_string_lossy().into_owned());
                    found.entry(root.to_path_buf()).or_insert(name);
                }
            }
        }
    }
    let mut names: BTreeMap<String, usize> = BTreeMap::new();
    for name in found.values() {
        *names.entry(name.clone()).or_insert(0) += 1;
    }
    found
        .into_iter()
        .filter(|(path, _)| path.is_dir())
        .map(|(path, name)| {
            let label = if names[&name] > 1 { format!("{name} ({})", path.display()) } else { name };
            let mut e = Extension::new(Kind::Plugin, label, None);
            e.location = Some(path);
            e
        })
        .collect()
}

fn collect_install_paths(v: &Value, key: Option<&str>, out: &mut BTreeMap<PathBuf, String>) {
    match v {
        Value::Object(m) => {
            if let Some(p) = m.get("installPath").and_then(Value::as_str) {
                let name = key.unwrap_or("plugin").to_string();
                out.insert(PathBuf::from(p), name);
            }
            for (k, child) in m {
                let k = if k.contains('@') { Some(k.as_str()) } else { key };
                collect_install_paths(child, k, out);
            }
        }
        Value::Array(a) => {
            for child in a {
                collect_install_paths(child, key, out);
            }
        }
        _ => {}
    }
}

/// For a server started from a local script, the folder that holds its code.
pub fn local_server_root(s: &McpServer, cwd: &Path) -> Option<PathBuf> {
    let candidates = s.command.iter().chain(s.args.iter());
    for c in candidates {
        if c.starts_with('-') || !(c.contains('/') || c.contains('\\')) {
            continue;
        }
        let p = paths::expand(c, cwd);
        if p.is_file() {
            return Some(package_root(&p));
        }
        if p.is_dir() && !is_system_dir(&p) {
            return Some(p);
        }
    }
    None
}

fn is_system_dir(p: &Path) -> bool {
    let s = p.to_string_lossy();
    s == "/"
        || s.starts_with("/usr")
        || s.starts_with("/bin")
        || s.starts_with("/opt/homebrew/bin")
        || p == paths::home()
}

/// Walk up from a script to the folder with its package manifest, at most
/// three levels, so that the whole server gets scanned.
fn package_root(file: &Path) -> PathBuf {
    let start = file.parent().unwrap_or(file);
    if is_system_dir(start) {
        return file.to_path_buf();
    }
    let mut dir = start;
    for _ in 0..3 {
        if ["package.json", "pyproject.toml", "setup.py", "Cargo.toml", ".git"].iter().any(|m| dir.join(m).exists()) {
            return dir.to_path_buf();
        }
        match dir.parent() {
            Some(p) if p != paths::home() && !is_system_dir(p) => dir = p,
            _ => break,
        }
    }
    start.to_path_buf()
}

/// The cached copy of an npm package that `npx` downloaded earlier.
pub fn npx_cache_dir(spec: &str) -> Option<PathBuf> {
    let name = package_name(spec);
    let npm_cache =
        std::env::var_os("npm_config_cache").map(PathBuf::from).unwrap_or_else(|| paths::home().join(".npm"));
    let npx = npm_cache.join("_npx");
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    for entry in fs::read_dir(&npx).ok()?.flatten() {
        let dir = entry.path().join("node_modules").join(name);
        if dir.join("package.json").is_file() {
            let t = fs::metadata(&dir).and_then(|m| m.modified()).unwrap_or(std::time::UNIX_EPOCH);
            if best.as_ref().is_none_or(|(bt, _)| t > *bt) {
                best = Some((t, dir));
            }
        }
    }
    best.map(|(_, d)| d)
}

/// `@scope/pkg@1.2.3` → `@scope/pkg`; `pkg@latest` → `pkg`.
pub fn package_name(spec: &str) -> &str {
    if let Some(rest) = spec.strip_prefix('@') {
        match rest.find('@') {
            Some(i) => &spec[..i + 1],
            None => spec,
        }
    } else {
        spec.split('@').next().unwrap_or(spec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_names_drop_versions() {
        assert_eq!(package_name("@scope/pkg@1.2.3"), "@scope/pkg");
        assert_eq!(package_name("@scope/pkg"), "@scope/pkg");
        assert_eq!(package_name("pkg@latest"), "pkg");
        assert_eq!(package_name("pkg"), "pkg");
    }

    #[test]
    fn trashed_skills_are_not_installed() {
        let dir = tempfile::tempdir().unwrap();
        for skill in ["notes", ".trash/123/old", ".hidden"] {
            fs::create_dir_all(dir.path().join(skill)).unwrap();
            fs::write(dir.path().join(skill).join("SKILL.md"), "x").unwrap();
        }
        let names = || skills_in(dir.path(), None).into_iter().map(|e| e.name).collect::<Vec<_>>();
        assert_eq!(names(), [".hidden", "notes"]);

        // A SKILL.md right in `.trash` would load as a skill, so it counts.
        fs::write(dir.path().join(".trash/SKILL.md"), "x").unwrap();
        assert_eq!(names(), [".hidden", ".trash", "notes"]);
    }

    #[cfg(unix)]
    #[test]
    fn broken_links_do_not_hide_later_skills() {
        let dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink("nowhere", dir.path().join("a-broken")).unwrap();
        std::os::unix::fs::symlink(".", dir.path().join("b-loop")).unwrap();
        fs::create_dir(dir.path().join("notes")).unwrap();
        fs::write(dir.path().join("notes/SKILL.md"), "x").unwrap();
        let names: Vec<_> = skills_in(dir.path(), None).into_iter().map(|e| e.name).collect();
        assert_eq!(names, ["notes"]);
    }

    #[test]
    fn install_paths_are_read_from_nested_records() {
        let v = serde_json::json!({"version": 2, "plugins": {
            "design@mkt": [{"scope": "user", "installPath": "/x/design"}]
        }});
        let mut out = BTreeMap::new();
        collect_install_paths(&v, None, &mut out);
        assert_eq!(out.get(Path::new("/x/design")).map(String::as_str), Some("design@mkt"));
    }
}
