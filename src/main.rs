use std::io::{IsTerminal, Read};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use serde_json::Value;

use cek::config::{self, Config, LayerKind, Outcome, ProtectedList, RuleDefault, Setting, Trust};
use cek::discover;
use cek::finding::Severity;
use cek::hook;
use cek::install;
use cek::lock::{self, Lock, Status};
use cek::paths;
use cek::policy::{Decision, Policy};
use cek::report::{self, Format};
use cek::scan::{self, ScanOptions};
use cek::setup;

/// cek checks AI agent extensions (skills, plugins, MCP servers) before they
/// are installed. It works offline and never sends anything anywhere.
#[derive(Parser)]
#[command(name = "cek", version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Args, Clone, Copy)]
struct PolicyArgs {
    /// Hold installs for a question from this severity up
    /// (default: from the config file, else medium).
    #[arg(long, value_enum)]
    ask_at: Option<Severity>,
    /// Block installs from this severity up
    /// (default: from the config file, else critical).
    #[arg(long, value_enum)]
    block_at: Option<Severity>,
}

impl PolicyArgs {
    fn policy(self, cfg: &Config) -> Result<Policy> {
        if let (Some(ask), Some(block)) = (self.ask_at, self.block_at) {
            if block < ask {
                bail!("--block-at must not be lower than --ask-at");
            }
        }
        Ok(cfg.policy(self.ask_at, self.block_at))
    }
}

/// Load the config that applies in the current folder, and warn on
/// standard error about files that could not be used.
fn load_config() -> Config {
    let cwd = std::env::current_dir().unwrap_or_else(|_| paths::home());
    let cfg = Config::load(&cwd);
    if let Some(summary) = cfg.error_summary() {
        eprintln!("{summary}");
    }
    cfg
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan a folder or file and show what it reads, where it sends data and what it runs.
    Scan {
        /// The skill, plugin or MCP server folder (or one file) to scan.
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long, short, value_enum, default_value_t = Format::Text)]
        format: Format,
        /// Exit with 1 when any finding is at or above this severity,
        /// instead of exiting by the decision.
        #[arg(long, value_enum)]
        fail_on: Option<Severity>,
        /// Also scan bundled dependency folders such as node_modules.
        #[arg(long)]
        deep: bool,
        #[command(flatten)]
        policy: PolicyArgs,
    },
    /// Run as a Claude Code hook (reads the event from standard input).
    Hook {
        #[arg(value_enum)]
        event: HookEvent,
        #[command(flatten)]
        policy: PolicyArgs,
    },
    /// Add cek's hooks to Claude Code and record what is installed now.
    Init {
        /// The settings file to change (default: Claude Code's user settings).
        #[arg(long)]
        settings: Option<PathBuf>,
        /// Remove cek's hooks instead.
        #[arg(long)]
        uninstall: bool,
        /// Show the new settings without writing them.
        #[arg(long)]
        dry_run: bool,
    },
    /// Show whether the hooks are on and what waits for review.
    Status,
    /// Show the findings for extensions that wait for review.
    Review {
        /// Only this extension (name or id).
        name: Option<String>,
    },
    /// Accept an extension that waits for review.
    Approve {
        /// Names or ids, as `cek review` shows them.
        names: Vec<String>,
        /// Accept everything that waits for review.
        #[arg(long, conflicts_with = "names")]
        all: bool,
    },
    /// Show, check, explain or trust cek's config files.
    Config {
        #[command(subcommand)]
        what: ConfigCmd,
    },
    /// Install a skill, plugin or MCP server, with a scan first.
    Install {
        #[command(subcommand)]
        what: InstallCmd,
        /// Say yes to installs that need review (blocked ones still stop).
        #[arg(long, short, global = true)]
        yes: bool,
        /// Install even when cek would block it.
        #[arg(long, global = true)]
        force: bool,
        #[command(flatten)]
        policy: PolicyArgs,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Show the settings in effect here and where each one comes from.
    Show {
        /// Look from this folder instead of the current one.
        #[arg(long)]
        cwd: Option<PathBuf>,
    },
    /// Check every config file that applies here; exits 1 on problems.
    Check {
        #[arg(long)]
        cwd: Option<PathBuf>,
    },
    /// Explain how a guard rule's setting is worked out.
    Explain {
        /// The rule id, a guard rule (CEK-CMD-…) or one of your own (USR-…).
        rule: String,
        /// The pack the rule belongs to, so pack settings count too.
        #[arg(long)]
        pack: Option<String>,
        #[arg(long)]
        cwd: Option<PathBuf>,
    },
    /// Write a commented starter config (yours, or this project's with --project).
    Init {
        #[arg(long)]
        project: bool,
    },
    /// Let this project's config loosen settings, as the file is now.
    Trust {
        #[arg(long)]
        cwd: Option<PathBuf>,
    },
    /// Stop trusting this project's config.
    Untrust {
        #[arg(long)]
        cwd: Option<PathBuf>,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum HookEvent {
    PreToolUse,
    PostToolUse,
    SessionStart,
}

#[derive(Subcommand)]
enum InstallCmd {
    /// A skill folder, or a git repository that holds one.
    Skill {
        /// A local folder or a git URL.
        source: String,
        /// The skill's folder inside the source, for repos with several skills.
        #[arg(long)]
        path: Option<String>,
        /// The name to install it under.
        #[arg(long)]
        name: Option<String>,
        /// Install into this project's .claude/skills instead of your own.
        #[arg(long)]
        project: bool,
    },
    /// A Claude Code plugin, as name@marketplace.
    Plugin {
        id: String,
        /// user, project or local.
        #[arg(long, short)]
        scope: Option<String>,
    },
    /// An MCP server: cek install mcp <name> -- <command> [args...] or <url>.
    Mcp {
        name: String,
        /// local, project or user.
        #[arg(long, short)]
        scope: Option<String>,
        /// stdio, sse or http.
        #[arg(long, short)]
        transport: Option<String>,
        /// Environment variables, KEY=value.
        #[arg(long = "env", short = 'e')]
        env: Vec<String>,
        /// Headers for remote servers.
        #[arg(long = "header", short = 'H')]
        headers: Vec<String>,
        /// The command and its arguments, or the URL.
        #[arg(last = true, required = true)]
        target: Vec<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            eprintln!("cek: {e:#}");
            ExitCode::from(3)
        }
    }
}

fn color() -> bool {
    std::env::var_os("NO_COLOR").is_none() && std::io::stdout().is_terminal()
}

fn run(cli: Cli) -> Result<u8> {
    match cli.command {
        Cmd::Scan { path, format, fail_on, deep, policy } => {
            let policy = policy.policy(&load_config())?;
            let opts = ScanOptions { include_dependencies: deep, ..Default::default() };
            if !path.exists() {
                bail!("{} does not exist", path.display());
            }
            let report = scan::scan_path(&path, &opts)?;
            let decision = policy.decide(&report);
            print!("{}", report::render(&report, decision, format, format == Format::Text && color()));
            Ok(match fail_on {
                Some(s) => u8::from(report.count_at_least(s) > 0),
                None => match decision {
                    Decision::Allow => 0,
                    Decision::Ask => 1,
                    Decision::Block => 2,
                },
            })
        }
        Cmd::Hook { event, policy } => Ok(run_hook(event, policy)),
        Cmd::Init { settings, uninstall, dry_run } => init(settings, uninstall, dry_run),
        Cmd::Status => status(),
        Cmd::Review { name } => review(name.as_deref()),
        Cmd::Approve { names, all } => approve(&names, all),
        Cmd::Config { what } => config_cmd(what),
        Cmd::Install { what, yes, force, policy } => {
            let opts = install::Options {
                yes,
                force,
                policy: policy.policy(&load_config())?,
                scan: ScanOptions::default(),
                lock_path: lock::default_path(),
                color: color(),
            };
            let code = match what {
                InstallCmd::Skill { source, path, name, project } => {
                    let cwd = std::env::current_dir()?;
                    install::skill(&source, path.as_deref(), name.as_deref(), project.then_some(cwd.as_path()), &opts)?
                }
                InstallCmd::Plugin { id, scope } => install::plugin(&id, scope.as_deref(), &opts)?,
                InstallCmd::Mcp { name, scope, transport, env, headers, target } => {
                    let spec = install::McpSpec { name, scope, transport, env, headers, target };
                    install::mcp(&spec, &opts)?
                }
            };
            Ok(code as u8)
        }
    }
}

/// Hooks always exit 0 and never stop the agent because of cek's own errors:
/// they print a note instead and let Claude Code carry on.
fn run_hook(event: HookEvent, policy: PolicyArgs) -> u8 {
    let result = (|| -> Result<Option<Value>> {
        let mut raw = String::new();
        std::io::stdin().read_to_string(&mut raw).context("cannot read the hook input")?;
        let input: Value = serde_json::from_str(&raw).context("the hook input is not JSON")?;
        let cwd = input
            .get("cwd")
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .or_else(|| std::env::current_dir().ok())
            .unwrap_or_else(paths::home);
        let cfg = Config::load(&cwd);
        let policy = policy.policy(&cfg)?;
        let opts = ScanOptions::default();
        let lock_path = lock::default_path();
        match event {
            HookEvent::PreToolUse => Ok(hook::pre_tool_use(&input, &policy, &opts, &lock_path)),
            HookEvent::PostToolUse => hook::post_tool_use(&input, &lock_path).map(|()| None),
            HookEvent::SessionStart => {
                let out = hook::session_start(&input, &policy, &opts, &lock_path)?;
                // Say once per session when a config file could not be used.
                Ok(match (out, cfg.error_summary()) {
                    (out, None) => out,
                    (None, Some(note)) => Some(serde_json::json!({ "systemMessage": note })),
                    (Some(mut out), Some(note)) => {
                        let msg = match out.get("systemMessage").and_then(Value::as_str) {
                            Some(m) => format!("{note}\n{m}"),
                            None => note,
                        };
                        out["systemMessage"] = Value::String(msg);
                        Some(out)
                    }
                })
            }
        }
    })();
    match result {
        Ok(Some(out)) => println!("{out}"),
        Ok(None) => {}
        Err(e) => println!(
            "{}",
            serde_json::json!({ "systemMessage": format!("cek could not check this ({e:#}), so it was not checked.") })
        ),
    }
    0
}

fn init(settings: Option<PathBuf>, uninstall: bool, dry_run: bool) -> Result<u8> {
    let path = settings.unwrap_or_else(|| paths::claude_dir().join("settings.json"));
    let mut value = setup::read_settings(&path)?;
    if uninstall {
        let n = setup::remove_hooks(&mut value);
        if dry_run {
            println!("{}", serde_json::to_string_pretty(&value)?);
        } else if n > 0 {
            setup::write_settings(&path, &value)?;
            println!("Removed cek's hooks from {}.", path.display());
        } else {
            println!("cek's hooks were not in {}.", path.display());
        }
        return Ok(0);
    }
    let exe = std::env::current_exe().context("cannot find cek's own path")?;
    // On Windows, canonical paths start with \\?\, which shells do not expect.
    #[cfg(not(windows))]
    let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
    setup::add_hooks(&mut value, &exe, "")?;
    if dry_run {
        println!("{}", serde_json::to_string_pretty(&value)?);
        return Ok(0);
    }
    let backup = setup::write_settings(&path, &value)?;
    println!("Added cek's hooks to {}.", path.display());
    if let Some(b) = backup {
        println!("The previous file is saved as {}.", b.display());
    }

    // Record what is installed now, so later changes stand out.
    let lock_path = lock::default_path();
    let mut lock = Lock::load(&lock_path)?.unwrap_or_default();
    let exts = discover::discover(None);
    let checked = lock::check(&mut lock, &exts, None, &load_config().policy(None, None), &ScanOptions::default());
    lock.save(&lock_path)?;
    let flagged = checked.iter().filter(|c| matches!(c.status, Status::Flagged { .. } | Status::StillPending)).count();
    println!("Checked {} installed extensions; {flagged} need review.", checked.len());
    if flagged > 0 {
        println!("Run cek review to see them.");
    }
    println!("Start a new Claude Code session for the hooks to take effect.");
    Ok(0)
}

fn status() -> Result<u8> {
    let settings_path = paths::claude_dir().join("settings.json");
    let on = setup::read_settings(&settings_path).map(|v| setup::hooks_installed(&v)).unwrap_or(false);
    println!("cek {}", env!("CARGO_PKG_VERSION"));
    println!("hooks:    {} ({})", if on { "on" } else { "off, run cek init" }, settings_path.display());
    let lock_path = lock::default_path();
    match Lock::load(&lock_path)? {
        None => println!("lockfile: none yet ({})", lock_path.display()),
        Some(l) => {
            let pending = l.extensions.values().filter(|e| e.pending.is_some()).count();
            println!("lockfile: {} ({} extensions tracked)", lock_path.display(), l.extensions.len());
            println!("review:   {pending} waiting");
        }
    }
    Ok(0)
}

fn review(name: Option<&str>) -> Result<u8> {
    let lock_path = lock::default_path();
    let Some(lock) = Lock::load(&lock_path)? else {
        println!("Nothing recorded yet. Run cek init first.");
        return Ok(0);
    };
    let wanted: Option<Vec<String>> = name.map(|n| lock.resolve(n));
    let pending: Vec<_> = lock
        .extensions
        .iter()
        .filter(|(id, e)| e.pending.is_some() && wanted.as_ref().is_none_or(|w| w.contains(id)))
        .collect();
    if pending.is_empty() {
        println!("Nothing waits for review.");
        return Ok(0);
    }
    let cwd = std::env::current_dir().ok();
    let installed = discover::discover(cwd.as_deref());
    let color = color();
    let policy = load_config().policy(None, None);
    for (id, entry) in &pending {
        let snap = entry.pending.as_ref().expect("filtered above");
        match installed.iter().find(|e| &e.id == *id) {
            Some(ext) => {
                let mut r = ext.scan(&ScanOptions::default());
                r.target = (*id).clone();
                print!("{}", report::text(&r, policy.decide(&r), color));
            }
            None => {
                println!("cek review {id}");
                for reason in &snap.reasons {
                    println!("  - {reason}");
                }
                for l in report::label_lines(&snap.label) {
                    println!("  {l}");
                }
            }
        }
        if let Some(loc) = &entry.location {
            println!("  location: {}", loc.display());
        }
        println!("  accept it with: cek approve {}\n", shell_words::quote(id));
    }
    Ok(1)
}

fn approve(names: &[String], all: bool) -> Result<u8> {
    let lock_path = lock::default_path();
    let Some(mut lock) = Lock::load(&lock_path)? else {
        bail!("nothing recorded yet; run cek init first");
    };
    let ids: Vec<String> = if all {
        lock.extensions.iter().filter(|(_, e)| e.pending.is_some()).map(|(id, _)| id.clone()).collect()
    } else {
        if names.is_empty() {
            bail!("name what to approve, or pass --all");
        }
        let mut ids = Vec::new();
        for n in names {
            match lock.resolve(n).as_slice() {
                [] => bail!("cek does not track {n}; see cek review"),
                [one] => ids.push(one.clone()),
                many => bail!("{n} matches several extensions: {}", many.join(", ")),
            }
        }
        ids
    };
    let mut done = 0;
    for id in &ids {
        if lock.approve(id) {
            println!("Approved {id}.");
            done += 1;
        } else {
            println!("{id} was not waiting for review.");
        }
    }
    if done > 0 {
        lock.save(&lock_path)?;
    }
    Ok(0)
}

fn config_cwd(cwd: Option<PathBuf>) -> Result<PathBuf> {
    match cwd {
        Some(c) if c.is_dir() => Ok(c),
        Some(c) => bail!("{} is not a folder", c.display()),
        None => Ok(std::env::current_dir()?),
    }
}

fn config_cmd(what: ConfigCmd) -> Result<u8> {
    match what {
        ConfigCmd::Show { cwd } => {
            let cfg = Config::load(&config_cwd(cwd)?);
            print!("{}", show_config(&cfg));
            Ok(0)
        }
        ConfigCmd::Check { cwd } => {
            let cwd = config_cwd(cwd)?;
            let cfg = Config::load(&cwd);
            let mut bad = false;
            let files = std::iter::once((LayerKind::User, cfg.user_path.clone()))
                .chain(cfg.project_path.clone().map(|p| (LayerKind::Project, p)));
            for (kind, path) in files {
                let name = if kind == LayerKind::User { "user" } else { "project" };
                if let Some(e) = cfg.errors.iter().find(|e| e.path == path) {
                    bad = true;
                    println!("{name}: {}: problems", path.display());
                    for msg in &e.errors {
                        println!("  - {msg}");
                    }
                } else if let Some(layer) = cfg.layers.iter().find(|l| l.path == path) {
                    println!("{name}: {}: ok", path.display());
                    for note in config::ignored(layer) {
                        println!("  ignored, the project config is not trusted: {note}");
                    }
                } else {
                    println!("{name}: {}: not found (built-in defaults apply)", path.display());
                }
            }
            if cfg.project_path.is_none() {
                println!("project: no .cek/config.yaml here or above, up to the repository root");
            }
            Ok(u8::from(bad))
        }
        ConfigCmd::Explain { rule, pack, cwd } => {
            if let Some(p) = &pack {
                if !config::PACKS.contains(&p.as_str()) {
                    bail!("unknown pack {p:?}; known packs: {}", config::PACKS.join(", "));
                }
            }
            let cfg = Config::load(&config_cwd(cwd)?);
            // Guard rules and their built-in defaults arrive with the guard;
            // until then, explain from "ask", the guard's usual default.
            let default = RuleDefault { action: config::Action::Ask, protected: None };
            let r = cfg.resolve(&rule, pack.as_deref(), default);
            println!("{rule}{}", pack.as_deref().map(|p| format!(" (pack {p})")).unwrap_or_default());
            println!("  built-in default: not defined yet; guard rules arrive in a later release, so ask is assumed");
            for step in r.steps.iter().skip(1) {
                let note = match step.outcome {
                    Outcome::Applied => String::new(),
                    Outcome::IgnoredLooser => {
                        " (ignored: an untrusted project config can only make rules stricter)".into()
                    }
                };
                println!("  {}: {} = {}{note}", step.source, step.what, step.entry);
            }
            let result = match (r.setting, r.protected) {
                (Setting::Off, _) => "off".to_string(),
                (s, Some(p)) if Setting::On(p) != s => format!("{s}, protected {p}"),
                (s, _) => s.to_string(),
            };
            println!("  result: {result}");
            Ok(0)
        }
        ConfigCmd::Init { project } => {
            let path = if project {
                std::env::current_dir()?.join(config::PROJECT_DIR).join(config::FILE_NAME)
            } else {
                config::user_path()
            };
            config::write_starter(&path)?;
            println!("Wrote a starter config to {}. Every line starts commented out.", path.display());
            Ok(0)
        }
        ConfigCmd::Trust { cwd } => {
            let cwd = config_cwd(cwd)?;
            let Some(path) = config::find_project(&cwd) else {
                bail!("no .cek/config.yaml here or above, up to the repository root");
            };
            let mut trust = Trust::load()?;
            trust.trust(&path)?;
            trust.save()?;
            println!("Trusted {}. It can now loosen settings, until the file changes.", path.display());
            Ok(0)
        }
        ConfigCmd::Untrust { cwd } => {
            let cwd = config_cwd(cwd)?;
            let Some(path) = config::find_project(&cwd) else {
                bail!("no .cek/config.yaml here or above, up to the repository root");
            };
            let mut trust = Trust::load()?;
            if trust.untrust(&path) {
                trust.save()?;
                println!("{} is no longer trusted; it can only make settings stricter.", path.display());
            } else {
                println!("{} was not trusted.", path.display());
            }
            Ok(0)
        }
    }
}

fn show_config(cfg: &Config) -> String {
    use std::fmt::Write as _;
    let mut o = String::new();
    let _ = writeln!(o, "files:");
    let user_state = if cfg.errors.iter().any(|e| e.path == cfg.user_path) {
        "has problems, not used; run cek config check"
    } else if cfg.layers.iter().any(|l| l.kind == LayerKind::User) {
        "used"
    } else {
        "not found"
    };
    let _ = writeln!(o, "  user     {} ({user_state})", cfg.user_path.display());
    match &cfg.project_path {
        None => {
            let _ = writeln!(o, "  project  none here or above, up to the repository root");
        }
        Some(p) => {
            let state = match cfg.layers.iter().find(|l| &l.path == p) {
                None => "has problems, not used; run cek config check",
                Some(l) if l.trusted => "used, trusted",
                Some(_) => "used, not trusted: it can only make settings stricter",
            };
            let _ = writeln!(o, "  project  {} ({state})", p.display());
        }
    }
    let (ask, block) = cfg.install(None, None);
    let _ = writeln!(o, "\ninstall:");
    let _ = writeln!(o, "  ask_at         {:<10} {}", ask.value.as_str(), ask.source);
    let _ = writeln!(o, "  block_at       {:<10} {}", block.value.as_str(), block.source);
    let _ = writeln!(o, "\nguard (checked now; the guard itself arrives in a later release):");
    let en = cfg.guard_enabled();
    let _ = writeln!(o, "  enabled        {:<10} {}", en.value, en.source);
    let mode = cfg.mode();
    let _ = writeln!(o, "  mode           {:<10} {}", mode.value.to_string(), mode.source);
    let un = cfg.on_unreadable();
    let _ = writeln!(o, "  on_unreadable  {:<10} {}", un.value.as_str(), un.source);
    let lists = [
        ("protected.branches", cfg.protected(ProtectedList::Branches)),
        ("protected.environments", cfg.protected(ProtectedList::Environments)),
        ("protected.paths", cfg.protected(ProtectedList::Paths)),
        ("safe_paths", cfg.safe_paths()),
    ];
    for (name, values) in lists {
        if values.is_empty() {
            let _ = writeln!(o, "  {name}: none");
            continue;
        }
        let _ = writeln!(o, "  {name}:");
        for v in values {
            let _ = writeln!(o, "    {:<24} {}", v.value, v.source);
        }
    }
    for layer in &cfg.layers {
        let g = &layer.file.guard;
        for (k, e) in g
            .packs
            .iter()
            .map(|(k, e)| (format!("packs.{k}"), e))
            .chain(g.rules.iter().map(|(k, e)| (format!("rules.{k}"), e)))
        {
            let _ = writeln!(o, "  {k} = {e}   {}", layer.path.display());
        }
    }
    let allows = cfg.allows();
    if !allows.is_empty() {
        let _ = writeln!(o, "  allow:");
        for a in allows {
            let _ = writeln!(o, "    {}   {}", a.value, a.source);
        }
    }
    let ignored: Vec<String> = cfg.layers.iter().flat_map(config::ignored).collect();
    if !ignored.is_empty() {
        let _ = writeln!(o, "\nignored, because the project config is not trusted (cek config trust):");
        for i in ignored {
            let _ = writeln!(o, "  - {i}");
        }
    }
    o
}
