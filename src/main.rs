use std::io::{IsTerminal, Read};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use serde_json::Value;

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
    /// Hold installs for a question from this severity up.
    #[arg(long, value_enum, default_value_t = Severity::Medium)]
    ask_at: Severity,
    /// Block installs from this severity up.
    #[arg(long, value_enum, default_value_t = Severity::Critical)]
    block_at: Severity,
}

impl PolicyArgs {
    fn policy(self) -> Result<Policy> {
        if self.block_at < self.ask_at {
            bail!("--block-at must not be lower than --ask-at");
        }
        Ok(Policy { ask_at: self.ask_at, block_at: self.block_at })
    }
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
            let policy = policy.policy()?;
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
        Cmd::Install { what, yes, force, policy } => {
            let opts = install::Options {
                yes,
                force,
                policy: policy.policy()?,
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
        let policy = policy.policy()?;
        let mut raw = String::new();
        std::io::stdin().read_to_string(&mut raw).context("cannot read the hook input")?;
        let input: Value = serde_json::from_str(&raw).context("the hook input is not JSON")?;
        let opts = ScanOptions::default();
        let lock_path = lock::default_path();
        match event {
            HookEvent::PreToolUse => Ok(hook::pre_tool_use(&input, &policy, &opts, &lock_path)),
            HookEvent::PostToolUse => hook::post_tool_use(&input, &lock_path).map(|()| None),
            HookEvent::SessionStart => hook::session_start(&input, &policy, &opts, &lock_path),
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
    let checked = lock::check(&mut lock, &exts, None, &Policy::default(), &ScanOptions::default());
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
    for (id, entry) in &pending {
        let snap = entry.pending.as_ref().expect("filtered above");
        match installed.iter().find(|e| &e.id == *id) {
            Some(ext) => {
                let mut r = ext.scan(&ScanOptions::default());
                r.target = (*id).clone();
                print!("{}", report::text(&r, Policy::default().decide(&r), color));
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
