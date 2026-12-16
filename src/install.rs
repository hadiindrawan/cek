//! `cek install`: install a skill, plugin or MCP server with a scan in front.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::discover::{self, Extension, Kind};
use crate::lock::{self, Lock};
use crate::mcp::McpServer;
use crate::paths;
use crate::plugin;
use crate::policy::{Decision, Policy};
use crate::report;
use crate::scan::{self, Report, ScanOptions};

/// Settings shared by every install.
pub struct Options {
    /// Say yes to installs that need review (never to blocked ones).
    pub yes: bool,
    /// Install even when cek would block it.
    pub force: bool,
    pub policy: Policy,
    pub scan: ScanOptions,
    pub lock_path: PathBuf,
    pub color: bool,
}

/// Exit codes: 0 installed, 1 not installed (declined or needs review),
/// 2 blocked.
pub const INSTALLED: i32 = 0;
pub const NOT_INSTALLED: i32 = 1;
pub const BLOCKED: i32 = 2;

/// Show the report and decide whether to go on.
fn gate(report: &Report, decision: Decision, note: Option<&str>, opts: &Options) -> Result<i32> {
    print!("{}", report::text(report, decision, opts.color));
    if let Some(n) = note {
        println!("  note: {n}");
    }
    match decision {
        Decision::Allow => Ok(INSTALLED),
        Decision::Block if opts.force => {
            eprintln!("cek: installing despite critical findings because of --force.");
            Ok(INSTALLED)
        }
        Decision::Block => {
            eprintln!("cek: not installed. Critical findings block this install (use --force only if you are sure).");
            Ok(BLOCKED)
        }
        Decision::Ask if opts.yes || opts.force => Ok(INSTALLED),
        Decision::Ask => {
            if confirm("Install anyway?")? {
                Ok(INSTALLED)
            } else {
                eprintln!("cek: not installed.");
                Ok(NOT_INSTALLED)
            }
        }
    }
}

/// Ask a yes or no question on the terminal. Without a terminal the answer is no.
fn confirm(question: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() {
        eprintln!("cek: {question} No terminal to ask on, so the answer is no. Rerun with --yes to accept.");
        return Ok(false);
    }
    eprint!("{question} [y/N] ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes"))
}

fn save_accepted(opts: &Options, ext: &Extension, report: &Report) -> Result<()> {
    let mut lock = Lock::load(&opts.lock_path)?.unwrap_or_default();
    lock::accept(&mut lock, ext, report);
    lock.save(&opts.lock_path)
}

// ---------------------------------------------------------------- skills

/// Whether `src` should be cloned with git rather than read from disk.
pub fn is_git_url(src: &str) -> bool {
    src.starts_with("https://") || src.starts_with("http://") || src.starts_with("git@") || src.starts_with("ssh://")
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

pub fn skill(
    src: &str,
    subpath: Option<&str>,
    name: Option<&str>,
    project: Option<&Path>,
    opts: &Options,
) -> Result<i32> {
    let cwd = std::env::current_dir()?;
    let mut _clone_dir = None;
    let base = if is_git_url(src) {
        let tmp = tempfile::tempdir()?;
        let repo = tmp.path().join("repo");
        eprintln!("cek: cloning {src} into a temporary folder (git does the download; cek only reads the files).");
        let status = Command::new("git")
            .args(["clone", "--depth", "1", "--quiet", "--", src])
            .arg(&repo)
            .status()
            .context("could not run git; is it installed?")?;
        if !status.success() {
            bail!("git clone failed for {src}");
        }
        _clone_dir = Some(tmp);
        repo
    } else {
        paths::expand(src, &cwd)
    };
    let source = match subpath {
        Some(s) => paths::normalize(&base.join(s)),
        None => base.clone(),
    };
    if !source.starts_with(&base) {
        bail!("--path must stay inside the source");
    }
    // A link in the source could still lead out of it.
    if subpath.is_some() && source.exists() && !fs::canonicalize(&source)?.starts_with(fs::canonicalize(&base)?) {
        bail!("--path must stay inside the source");
    }
    if !source.join("SKILL.md").is_file() {
        bail!("{} has no SKILL.md; point at the skill's folder (for a repo, use --path)", source.display());
    }
    let name = match name {
        Some(n) => n.to_string(),
        None => {
            let from = if subpath.is_none() && is_git_url(src) {
                src.trim_end_matches('/')
                    .rsplit(['/', ':'])
                    .next()
                    .unwrap_or("skill")
                    .trim_end_matches(".git")
                    .to_string()
            } else {
                source.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
            };
            from
        }
    };
    if !valid_name(&name) {
        bail!("{name:?} is not a usable skill name; pass one with --name (letters, digits, - _ .)");
    }

    let mut report = scan::scan_path(&source, &opts.scan)?;
    report.target = format!("skill {name}");
    let decision = opts.policy.decide(&report);
    let code = gate(&report, decision, None, opts)?;
    if code != INSTALLED {
        return Ok(code);
    }

    let skills_dir = match project {
        Some(p) => p.join(".claude").join("skills"),
        None => paths::claude_dir().join("skills"),
    };
    let dest = skills_dir.join(&name);
    if dest.exists() && !(opts.yes || opts.force) && !confirm(&format!("{} exists. Replace it?", dest.display()))? {
        eprintln!("cek: not installed.");
        return Ok(NOT_INSTALLED);
    }
    fs::create_dir_all(&skills_dir)?;
    let staging = tempfile::Builder::new().prefix(".cek-").tempdir_in(&skills_dir)?;
    let staged = staging.path().join(&name);
    copy_tree(&source, &staged)?;
    if dest.exists() {
        fs::remove_dir_all(&dest).with_context(|| format!("cannot replace {}", dest.display()))?;
    }
    fs::rename(&staged, &dest).with_context(|| format!("cannot move the skill into {}", dest.display()))?;

    let ext = Extension::located(Kind::Skill, &name, &dest, project);
    save_accepted(opts, &ext, &report)?;
    println!("cek: installed skill {name} in {}", dest.display());
    Ok(INSTALLED)
}

/// Copy a folder, leaving out `.git` and any link that points outside it.
fn copy_tree(from: &Path, to: &Path) -> Result<()> {
    fs::create_dir_all(to)?;
    let root = fs::canonicalize(from)?;
    for entry in walkdir::WalkDir::new(from).min_depth(1).follow_links(false) {
        let entry = entry?;
        let rel = entry.path().strip_prefix(from)?;
        if rel.components().next().is_some_and(|c| c.as_os_str() == ".git") {
            continue;
        }
        let target = to.join(rel);
        let ft = entry.file_type();
        if ft.is_dir() {
            fs::create_dir_all(&target)?;
        } else if ft.is_symlink() {
            let inside = fs::canonicalize(entry.path()).map(|t| t.starts_with(&root)).unwrap_or(false);
            if inside {
                fs::copy(entry.path(), &target)?;
            } else {
                eprintln!("cek: left out {} (a link to somewhere outside the skill)", rel.display());
            }
        } else {
            fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- plugins

fn claude(args: &[String]) -> Result<bool> {
    let status = Command::new("claude").args(args).status().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            anyhow::anyhow!("the claude command was not found; install Claude Code or add it to PATH")
        } else {
            anyhow::anyhow!("could not run claude: {e}")
        }
    })?;
    Ok(status.success())
}

fn plugin_locations() -> BTreeMap<PathBuf, String> {
    discover::discover(None)
        .into_iter()
        .filter(|e| e.kind == Kind::Plugin)
        .filter_map(|e| {
            let fp = e.fingerprint();
            e.location.map(|l| (l, fp))
        })
        .collect()
}

pub fn plugin(id: &str, scope: Option<&str>, opts: &Options) -> Result<i32> {
    let mut install_args = vec!["plugin".to_string(), "install".to_string(), id.to_string()];
    let mut uninstall_args = vec!["plugin".to_string(), "uninstall".to_string(), id.to_string()];
    if let Some(s) = scope {
        install_args.extend(["--scope".to_string(), s.to_string()]);
        uninstall_args.extend(["--scope".to_string(), s.to_string()]);
    }

    if let plugin::Source::Local(dir) = plugin::source(id) {
        let ext = Extension::at(Kind::Plugin, id, &dir);
        let mut report = ext.scan(&opts.scan);
        report.target = format!("plugin {id}");
        let code = gate(&report, opts.policy.decide(&report), None, opts)?;
        if code != INSTALLED {
            return Ok(code);
        }
        let before = plugin_locations();
        if !claude(&install_args)? {
            bail!("claude plugin install failed");
        }
        record_new_plugins(&before, opts)?;
        return Ok(INSTALLED);
    }

    eprintln!("cek: {id} is downloaded during the install, so cek checks it right after and removes it if needed.");
    let before = plugin_locations();
    if !claude(&install_args)? {
        bail!("claude plugin install failed");
    }
    let new: Vec<PathBuf> =
        plugin_locations().into_iter().filter(|(loc, fp)| before.get(loc) != Some(fp)).map(|(loc, _)| loc).collect();
    if new.is_empty() {
        eprintln!("cek: installed, but cek could not find the plugin's files. The next session start will check it.");
        return Ok(INSTALLED);
    }
    let mut report = Report { target: format!("plugin {id}"), ..Default::default() };
    for dir in &new {
        report.absorb(Extension::at(Kind::Plugin, id, dir).scan(&opts.scan));
    }
    report.target = format!("plugin {id}");
    let code = gate(&report, opts.policy.decide(&report), None, opts)?;
    if code != INSTALLED {
        eprintln!(
            "cek: removing {id} again. Its hooks and servers have not run, since they start with the next session."
        );
        if !claude(&uninstall_args)? {
            eprintln!(
                "cek: claude plugin uninstall failed. Remove it yourself with: claude {}",
                shell_words::join(&uninstall_args)
            );
        }
        return Ok(code);
    }
    record_new_plugins(&before, opts)?;
    Ok(INSTALLED)
}

fn record_new_plugins(before: &BTreeMap<PathBuf, String>, opts: &Options) -> Result<()> {
    let mut lock = Lock::load(&opts.lock_path)?.unwrap_or_default();
    for ext in discover::discover(None).into_iter().filter(|e| e.kind == Kind::Plugin) {
        let changed = ext.location.as_ref().is_some_and(|l| before.get(l) != Some(&ext.fingerprint()));
        if changed {
            let report = ext.scan(&opts.scan);
            lock::accept(&mut lock, &ext, &report);
        }
    }
    lock.save(&opts.lock_path)
}

// ---------------------------------------------------------------- MCP servers

pub struct McpSpec {
    pub name: String,
    pub scope: Option<String>,
    pub transport: Option<String>,
    pub env: Vec<String>,
    pub headers: Vec<String>,
    /// The command and its arguments, or the server's URL.
    pub target: Vec<String>,
}

pub fn mcp(spec: &McpSpec, opts: &Options) -> Result<i32> {
    let Some(first) = spec.target.first() else { bail!("give the server's command or URL after --") };
    let is_url = first.starts_with("http://") || first.starts_with("https://");
    let remote = is_url || matches!(spec.transport.as_deref(), Some("http" | "sse"));
    let server = if remote {
        McpServer { name: spec.name.clone(), command: None, args: vec![], url: Some(first.clone()) }
    } else {
        McpServer { name: spec.name.clone(), command: Some(first.clone()), args: spec.target[1..].to_vec(), url: None }
    };
    let cwd = std::env::current_dir()?;
    let project = match spec.scope.as_deref() {
        Some("project") | Some("local") | None => Some(cwd.as_path()),
        _ => None,
    };
    // Claude Code's default scope is local: the server belongs to this folder.
    let ext = {
        let mut e = Extension::mcp(server.clone(), if spec.scope.as_deref() == Some("user") { None } else { project });
        if spec.scope.as_deref().is_none_or(|s| s == "local") {
            e.id = format!("{}#local", e.id);
        }
        e
    };
    let mut report = ext.scan(&opts.scan);
    report.target = format!("MCP server {}", spec.name);
    let mut decision = opts.policy.decide(&report);
    let mut note = None;
    if let Some(url) = &server.url {
        decision = decision.max(Decision::Ask);
        note = Some(format!("this server runs remotely at {url}; cek cannot see its code"));
    } else if report.findings.iter().any(|f| f.rule_id == "CEK-RMT-001") {
        decision = decision.max(Decision::Ask);
        note = Some("the package is downloaded when the server starts, so cek could not scan its code".to_string());
    }
    let code = gate(&report, decision, note.as_deref(), opts)?;
    if code != INSTALLED {
        return Ok(code);
    }

    let mut args = vec!["mcp".to_string(), "add".to_string()];
    if let Some(s) = &spec.scope {
        args.extend(["--scope".into(), s.clone()]);
    }
    if let Some(t) = &spec.transport {
        args.extend(["--transport".into(), t.clone()]);
    }
    for e in &spec.env {
        args.extend(["-e".into(), e.clone()]);
    }
    for h in &spec.headers {
        args.extend(["-H".into(), h.clone()]);
    }
    args.push(spec.name.clone());
    if remote {
        args.push(first.clone());
    } else {
        args.push("--".into());
        args.extend(spec.target.iter().cloned());
    }
    if !claude(&args)? {
        bail!("claude mcp add failed");
    }
    save_accepted(opts, &ext, &report)?;
    println!("cek: added MCP server {}", spec.name);
    Ok(INSTALLED)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_urls() {
        assert!(is_git_url("https://github.com/o/r"));
        assert!(is_git_url("git@github.com:o/r.git"));
        assert!(!is_git_url("./skills/x"));
        assert!(valid_name("pdf-tools_2.0"));
        assert!(!valid_name("../x"));
        assert!(!valid_name(".hidden"));
        assert!(!valid_name("a/b"));
    }

    #[test]
    fn copy_tree_skips_git_and_outside_links() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        fs::create_dir_all(src.join(".git")).unwrap();
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::write(src.join("SKILL.md"), "x").unwrap();
        fs::write(src.join(".git/config"), "x").unwrap();
        fs::write(src.join("sub/a.txt"), "a").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/hostname", src.join("leak")).unwrap();
        let dst = dir.path().join("dst");
        copy_tree(&src, &dst).unwrap();
        assert!(dst.join("SKILL.md").is_file());
        assert!(dst.join("sub/a.txt").is_file());
        assert!(!dst.join(".git").exists());
        assert!(!dst.join("leak").exists());
    }

    #[cfg(unix)]
    #[test]
    fn subpath_links_cannot_leave_the_source() {
        let dir = tempfile::tempdir().unwrap();
        for d in ["outside", "repo/real", "project"] {
            fs::create_dir_all(dir.path().join(d)).unwrap();
        }
        fs::write(dir.path().join("outside/SKILL.md"), "x").unwrap();
        fs::write(dir.path().join("repo/real/SKILL.md"), "x").unwrap();
        let repo = dir.path().join("repo");
        std::os::unix::fs::symlink("../outside", repo.join("out")).unwrap();
        std::os::unix::fs::symlink("real", repo.join("in")).unwrap();
        let project = dir.path().join("project");
        let opts = Options {
            yes: true,
            force: false,
            policy: Policy::default(),
            scan: ScanOptions::default(),
            lock_path: dir.path().join("lock.json"),
            color: false,
        };
        let install = |sub| skill(repo.to_str().unwrap(), Some(sub), None, Some(&project), &opts);
        assert!(install("out").unwrap_err().to_string().contains("--path must stay inside"));
        assert!(!project.join(".claude/skills/out").exists());
        assert_eq!(install("in").unwrap(), INSTALLED);
    }
}
