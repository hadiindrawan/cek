//! Reading a shell command the agent is about to run and spotting installs
//! of agent extensions in it.

use std::path::{Path, PathBuf};

use crate::mcp::McpServer;
use crate::paths;

/// An install found in a command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Intent {
    /// `claude mcp add ...`
    McpAdd { server: McpServer },
    /// `claude mcp add-json <name> '<json>'`
    McpAddJson { name: String, json: String },
    /// `claude mcp add-from-claude-desktop`
    McpImportDesktop,
    /// `claude plugin install <plugin>`
    PluginInstall { id: String },
    /// Local files copied, moved or linked into an extension folder.
    LocalCopy { sources: Vec<PathBuf>, dest: PathBuf },
    /// Something cek cannot read before it lands in an extension folder:
    /// a clone, a download, an archive being unpacked.
    Unreadable { what: String, dest: String },
    /// Shell output written straight into an extension location, as in
    /// `cat > ~/.claude/skills/x/SKILL.md <<EOF`. The text being written is
    /// part of the command, so the whole command is scanned.
    Redirect { dest: PathBuf },
    /// `cek install` with a flag that skips its own question.
    CekUnattended,
    /// A change to cek itself: `cek approve`, removing its hooks, or
    /// writing to its records or to the settings file that holds its hooks.
    CekSelf { what: String },
    /// Code cek cannot follow, such as `python -c`, that names an extension
    /// folder or cek's records.
    Opaque { what: String },
}

/// Quick test run on every command before any parsing. Commands that fail it
/// cannot be installs that cek gates.
pub fn might_install(command: &str) -> bool {
    const NEEDLES: &[&str] =
        &["mcp", "plugin", ".claude", "skills", ".agents", ".codex", ".cursor", "cek", ".mcp.json"];
    // Lowercase, because macOS and Windows file systems ignore case.
    let lower = command.to_ascii_lowercase();
    NEEDLES.iter().any(|n| lower.contains(n))
}

/// Find every gated install in `command`, which runs in `cwd`.
pub fn intents(command: &str, cwd: &Path) -> Vec<Intent> {
    let mut out = Vec::new();
    collect(command, cwd, 0, &mut out);
    // Anything that lands in cek's own records is a change to cek itself.
    let mut out: Vec<Intent> = out
        .into_iter()
        .map(|i| match &i {
            Intent::LocalCopy { dest, .. } | Intent::Redirect { dest } if paths::is_cek_state(dest) => {
                Intent::CekSelf { what: format!("a write to {}", dest.display()) }
            }
            _ => i,
        })
        .collect();
    out.dedup();
    out
}

fn collect(command: &str, cwd: &Path, depth: usize, out: &mut Vec<Intent>) {
    if depth > 3 {
        return;
    }
    let mut cwd = cwd.to_path_buf();
    for segment in split_segments(command) {
        let words = match shell_words::split(&segment) {
            Ok(w) => w,
            Err(_) => segment.split_whitespace().map(str::to_string).collect(),
        };
        let argv = strip_prefixes(&words);
        if argv.is_empty() {
            continue;
        }
        for dest in redirect_targets(&argv, &cwd) {
            out.push(Intent::Redirect { dest });
        }
        dispatch(&argv, &mut cwd, depth, out);
    }
}

/// Programs that only read the files named on their command line.
const READ_ONLY: &[&str] = &[
    "cat", "less", "more", "head", "tail", "ls", "grep", "egrep", "fgrep", "rg", "ag", "jq", "yq", "wc", "file",
    "stat", "diff", "cmp", "test", "[", "echo", "printf", "realpath", "readlink", "dirname", "basename", "du", "tree",
    "bat", "git", "code", "open", "which", "type",
];

/// Look at one simple command (program and arguments).
fn dispatch(argv: &[String], cwd: &mut PathBuf, depth: usize, out: &mut Vec<Intent>) {
    let Some(first) = argv.first() else { return };
    let prog = basename(first);
    match prog {
        "cd" => {
            if let Some(d) = argv.get(1) {
                *cwd = paths::expand(d, cwd);
            }
        }
        "bash" | "sh" | "zsh" | "dash" => {
            if let Some(i) = argv.iter().position(|a| a == "-c" || a == "-lc" || a == "-ic") {
                if let Some(inner) = argv.get(i + 1) {
                    collect(inner, cwd, depth + 1, out);
                }
            }
        }
        "eval" => collect(&argv[1..].join(" "), cwd, depth + 1, out),
        "xargs" => {
            let rest = xargs_command(&argv[1..]);
            if depth < 3 && !rest.is_empty() {
                dispatch(&strip_prefixes(rest), &mut cwd.clone(), depth + 1, out);
            }
        }
        "find" => {
            let mut i = 1;
            while i < argv.len() {
                if matches!(argv[i].as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
                    let end = argv[i + 1..].iter().position(|a| a == ";" || a == "+").map_or(argv.len(), |p| i + 1 + p);
                    if depth < 3 {
                        dispatch(&strip_prefixes(&argv[i + 1..end]), &mut cwd.clone(), depth + 1, out);
                    }
                    i = end;
                }
                i += 1;
            }
        }
        "claude" => claude_cmd(&argv[1..], out),
        "git" => git_cmd(&argv[1..], cwd, out),
        "cp" | "mv" | "rsync" | "ln" | "install" | "ditto" => copy_cmd(prog, &argv[1..], cwd, out),
        "curl" | "wget" => download_cmd(prog, &argv[1..], cwd, out),
        "unzip" | "tar" | "bsdtar" => unpack_cmd(prog, &argv[1..], cwd, out),
        "npx" | "bunx" | "pnpx" => skills_cli(&argv[1..], cwd, out),
        "pnpm" | "yarn" | "bun" if argv.get(1).is_some_and(|a| a == "dlx" || a == "x") => {
            skills_cli(&argv[2..], cwd, out)
        }
        "tee" => {
            for p in positionals(&argv[1..], &[]) {
                let dest = paths::expand(p, cwd);
                if paths::is_extension_location(&dest) {
                    out.push(Intent::Redirect { dest });
                }
            }
        }
        "cek" => cek_cmd(&argv[1..], out),
        _ => {}
    }
    if let Some(what) = inline_script(prog, &argv[1..]) {
        out.push(Intent::Opaque { what });
    }
    if prog != "cek" && !READ_ONLY.contains(&prog) {
        touches_cek_or_settings(prog, &argv[1..], cwd, out);
    }
}

/// The command `xargs` runs, after its own options.
fn xargs_command(args: &[String]) -> &[String] {
    let mut i = 0;
    while i < args.len() && args[i].starts_with('-') {
        let takes_value = matches!(
            args[i].as_str(),
            "-I" | "-i" | "-n" | "-P" | "-d" | "-E" | "-e" | "-L" | "-l" | "-s" | "-a" | "--max-args" | "--max-procs"
        );
        i += if takes_value { 2 } else { 1 };
    }
    &args[i.min(args.len())..]
}

/// `cek approve`, `cek init --uninstall` and unattended `cek install`.
fn cek_cmd(args: &[String], out: &mut Vec<Intent>) {
    match args.first().map(String::as_str) {
        Some("approve") => out.push(Intent::CekSelf { what: "cek approve".into() }),
        Some("config") if args.get(1).is_some_and(|a| a == "trust") => {
            out.push(Intent::CekSelf { what: "cek config trust".into() })
        }
        Some("init") if args.iter().any(|a| a == "--uninstall") => {
            out.push(Intent::CekSelf { what: "cek init --uninstall".into() })
        }
        Some("install") if args.iter().any(|a| matches!(a.as_str(), "-y" | "--yes" | "--force")) => {
            out.push(Intent::CekUnattended)
        }
        _ => {}
    }
}

/// Code passed inline to an interpreter (`python -c`, `node -e`, ...) that
/// names an extension folder or cek's records. cek cannot follow such code.
fn inline_script(prog: &str, args: &[String]) -> Option<String> {
    let flags: &[&str] = match prog {
        p if p.starts_with("python") => &["-c"],
        "node" | "nodejs" | "bun" => &["-e", "--eval", "-p", "--print"],
        "deno" => &["eval"],
        "perl" => &["-e", "-E"],
        "ruby" => &["-e"],
        "php" => &["-r"],
        "osascript" | "pwsh" | "powershell" => &["-e", "-c", "-Command", "-command"],
        _ => return None,
    };
    let at = args.iter().position(|a| flags.contains(&a.as_str()))?;
    let code = args.get(at + 1)?.to_ascii_lowercase();
    const PLACES: &[&str] = &[".claude", ".agents", ".codex", ".cursor", ".mcp.json", ".cek"];
    PLACES.iter().any(|p| code.contains(p)).then(|| format!("an inline {prog} script that touches agent settings"))
}

/// A program that may change files, given cek's records or a Claude Code
/// settings file (where cek's hooks live).
fn touches_cek_or_settings(prog: &str, args: &[String], cwd: &Path, out: &mut Vec<Intent>) {
    for a in args.iter().filter(|a| !a.starts_with('-') || a.contains('/')) {
        let value = a.split_once('=').filter(|_| a.starts_with('-')).map_or(a.as_str(), |(_, v)| v);
        let p = paths::expand(value, cwd);
        if paths::is_cek_state(&p) {
            out.push(Intent::CekSelf { what: format!("{prog} on {}", p.display()) });
            return;
        }
        if paths::is_claude_settings(&p) {
            out.push(Intent::CekSelf { what: format!("{prog} on {}", p.display()) });
            return;
        }
    }
}

/// Split on unquoted `;`, `&`, `|`, `(`, `)`, newlines and backticks, and on
/// `$(` and backticks inside double quotes, so that command substitutions are
/// looked at too. Heredoc bodies are dropped: they are text, not commands.
fn split_segments(command: &str) -> Vec<String> {
    let chars: Vec<char> = command.chars().collect();
    let mut segments = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut heredocs: Vec<(String, bool)> = Vec::new();
    let mut nested: Vec<(Option<char>, char)> = Vec::new();
    let flush = |cur: &mut String, segments: &mut Vec<String>| {
        if !cur.trim().is_empty() {
            segments.push(cur.trim().to_string());
        }
        cur.clear();
    };
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        match (quote, ch) {
            (_, '\\') if quote != Some('\'') => {
                cur.push(ch);
                if let Some(&next) = chars.get(i + 1) {
                    cur.push(next);
                }
                i += 2;
                continue;
            }
            (Some('\''), '\'') | (Some('"'), '"') => {
                quote = None;
                cur.push(ch);
            }
            // A substitution inside double quotes: look at it unquoted, and
            // go back into the quotes where it ends.
            (Some('"'), '`') => {
                flush(&mut cur, &mut segments);
                nested.push((quote, '`'));
                quote = None;
            }
            (Some('"'), '$') if chars.get(i + 1) == Some(&'(') => {
                flush(&mut cur, &mut segments);
                nested.push((quote, ')'));
                quote = None;
                i += 1;
            }
            (Some(_), _) => cur.push(ch),
            (None, '\'' | '"') => {
                quote = Some(ch);
                cur.push(ch);
            }
            (None, '<') if chars.get(i + 1) == Some(&'<') && chars.get(i + 2) != Some(&'<') => {
                // A heredoc: remember its end word, keep the operator.
                let mut j = i + 2;
                let strip_tabs = chars.get(j) == Some(&'-');
                if strip_tabs {
                    j += 1;
                }
                while chars.get(j).is_some_and(|c| *c == ' ' || *c == '\t') {
                    j += 1;
                }
                let start = j;
                while chars.get(j).is_some_and(|c| !c.is_whitespace() && !";&|()<>".contains(*c)) {
                    j += 1;
                }
                let word: String = chars[start..j].iter().filter(|c| !matches!(c, '\'' | '"' | '\\')).collect();
                if !word.is_empty() {
                    heredocs.push((word, strip_tabs));
                }
                cur.extend(&chars[i..j]);
                i = j;
                continue;
            }
            (None, '\n') => {
                flush(&mut cur, &mut segments);
                // Skip the bodies of heredocs opened on this line.
                for (word, strip_tabs) in std::mem::take(&mut heredocs) {
                    loop {
                        let line_end =
                            chars[i + 1..].iter().position(|c| *c == '\n').map_or(chars.len(), |p| i + 1 + p);
                        let line: String = chars[(i + 1).min(chars.len())..line_end].iter().collect();
                        i = line_end;
                        let line = if strip_tabs { line.trim_start_matches('\t') } else { line.as_str() };
                        if line == word || i >= chars.len() {
                            break;
                        }
                    }
                }
            }
            (None, ')' | '`') if nested.last().is_some_and(|(_, close)| *close == ch) => {
                flush(&mut cur, &mut segments);
                quote = nested.pop().and_then(|(q, _)| q);
            }
            (None, ';' | '&' | '|' | '(' | ')' | '`') => flush(&mut cur, &mut segments),
            (None, _) => cur.push(ch),
        }
        i += 1;
    }
    flush(&mut cur, &mut segments);
    segments
}

/// Drop `FOO=bar`, `sudo`, `env`, `command`, `exec`, `nohup`, `time` and similar
/// in front of the real program.
fn strip_prefixes(words: &[String]) -> Vec<String> {
    let mut i = 0;
    while i < words.len() {
        let w = &words[i];
        if is_assignment(w) {
            i += 1;
            continue;
        }
        match basename(w) {
            "sudo" | "doas" => {
                i += 1;
                while i < words.len() && words[i].starts_with('-') {
                    let takes_value = matches!(words[i].as_str(), "-u" | "-g" | "-C" | "-p" | "-h");
                    i += if takes_value { 2 } else { 1 };
                }
            }
            "env" => {
                i += 1;
                while i < words.len() && (words[i].starts_with('-') || is_assignment(&words[i])) {
                    i += 1;
                }
            }
            "command" | "exec" | "nohup" | "time" | "nice" | "builtin" => i += 1,
            _ => break,
        }
    }
    words[i..].to_vec()
}

/// Files that `>`, `>>` or `&>` send output to, when they are extension locations.
fn redirect_targets(words: &[String], cwd: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < words.len() {
        let w = words[i].as_str();
        let op_len =
            [">>", "&>>", "&>", ">|", "1>>", "1>", ">"].iter().find(|op| w.starts_with(**op)).map(|op| op.len());
        if let Some(n) = op_len {
            let target = if w.len() > n { Some(&w[n..]) } else { words.get(i + 1).map(String::as_str) };
            if let Some(t) = target.filter(|t| !t.starts_with('&')) {
                let dest = paths::expand(t, cwd);
                if paths::is_extension_location(&dest) {
                    out.push(dest);
                }
            }
        }
        i += 1;
    }
    out
}

fn is_assignment(w: &str) -> bool {
    match w.split_once('=') {
        Some((name, _)) => {
            !name.is_empty()
                && name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }
        None => false,
    }
}

fn basename(p: &str) -> &str {
    p.rsplit(['/', '\\']).next().unwrap_or(p)
}

fn claude_cmd(args: &[String], out: &mut Vec<Intent>) {
    let (Some(group), Some(action)) = (args.first(), args.get(1)) else { return };
    let rest = &args[2..];
    match (group.as_str(), action.as_str()) {
        ("mcp", "add") => {
            if let Some(server) = parse_mcp_add(rest) {
                out.push(Intent::McpAdd { server });
            }
        }
        ("mcp", "add-json") => {
            let pos: Vec<&String> = positionals(rest, &["-s", "--scope"]);
            if let (Some(name), Some(json)) = (pos.first(), pos.get(1)) {
                out.push(Intent::McpAddJson { name: name.to_string(), json: json.to_string() });
            }
        }
        ("mcp", "add-from-claude-desktop") => out.push(Intent::McpImportDesktop),
        ("plugin" | "plugins", "install" | "i") => {
            let pos = positionals(rest, &["-s", "--scope", "--config", "--accept-command"]);
            if let Some(id) = pos.first() {
                out.push(Intent::PluginInstall { id: id.to_string() });
            }
        }
        _ => {}
    }
}

/// Positional arguments, skipping options and the values of `with_value` options.
fn positionals<'a>(args: &'a [String], with_value: &[&str]) -> Vec<&'a String> {
    let mut pos = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            pos.extend(it.by_ref());
            break;
        }
        if a.starts_with('-') && a.len() > 1 {
            if with_value.contains(&a.as_str()) {
                it.next();
            }
            continue;
        }
        pos.push(a);
    }
    pos
}

/// `claude mcp add [options] <name> <commandOrUrl> [args...]`
fn parse_mcp_add(args: &[String]) -> Option<McpServer> {
    let mut transport = "stdio".to_string();
    let mut positional: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            positional.extend(args[i + 1..].iter().cloned());
            break;
        }
        // Once the command has started, everything else belongs to it.
        if positional.len() >= 2 {
            positional.push(a.clone());
            i += 1;
            continue;
        }
        match a.as_str() {
            "-t" | "--transport" => {
                transport = args.get(i + 1).cloned().unwrap_or_default();
                i += 2;
            }
            "-s" | "--scope" | "--client-id" | "--callback-port" => i += 2,
            "-e" | "--env" => {
                i += 1;
                while i < args.len() && is_assignment(&args[i]) {
                    i += 1;
                }
            }
            "-H" | "--header" => {
                i += 1;
                while i < args.len() && !args[i].starts_with('-') && args[i].contains(':') {
                    i += 1;
                }
            }
            _ if a.starts_with("--transport=") => {
                transport = a["--transport=".len()..].to_string();
                i += 1;
            }
            _ if a.starts_with('-') => i += 1,
            _ => {
                positional.push(a.clone());
                i += 1;
            }
        }
    }
    let name = positional.first()?.clone();
    let target = positional.get(1)?.clone();
    let is_url = target.starts_with("http://") || target.starts_with("https://");
    if transport == "http" || transport == "sse" || is_url {
        Some(McpServer { name, command: None, args: vec![], url: Some(target) })
    } else {
        Some(McpServer { name, command: Some(target), args: positional[2..].to_vec(), url: None })
    }
}

fn git_cmd(args: &[String], cwd: &Path, out: &mut Vec<Intent>) {
    let mut i = 0;
    let mut cwd = cwd.to_path_buf();
    while i < args.len() && args[i].starts_with('-') {
        match args[i].as_str() {
            "-C" => {
                if let Some(d) = args.get(i + 1) {
                    cwd = paths::expand(d, &cwd);
                }
                i += 2;
            }
            "-c" | "--git-dir" | "--work-tree" | "--namespace" => i += 2,
            _ => i += 1,
        }
    }
    if args.get(i).map(String::as_str) != Some("clone") {
        return;
    }
    let pos = positionals(
        &args[i + 1..],
        &[
            "-b",
            "--branch",
            "--depth",
            "-o",
            "--origin",
            "--reference",
            "-c",
            "--config",
            "--filter",
            "--separate-git-dir",
            "-j",
            "--jobs",
            "--template",
            "-u",
            "--upload-pack",
            "--shallow-since",
            "--shallow-exclude",
            "--recurse-submodules=",
        ],
    );
    let Some(url) = pos.first() else { return };
    let dest = match pos.get(1) {
        Some(d) => paths::expand(d, &cwd),
        None => {
            let name = url.trim_end_matches('/').rsplit(['/', ':']).next().unwrap_or("repo");
            cwd.join(name.trim_end_matches(".git"))
        }
    };
    if paths::is_extension_location(&dest) {
        out.push(Intent::Unreadable { what: format!("git clone {url}"), dest: dest.display().to_string() });
    }
}

fn copy_cmd(prog: &str, args: &[String], cwd: &Path, out: &mut Vec<Intent>) {
    let mut target_dir: Option<String> = None;
    let mut pos: Vec<&String> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--" {
            pos.extend(it.by_ref());
            break;
        }
        if a == "-t" || a == "--target-directory" {
            target_dir = it.next().cloned();
            continue;
        }
        if let Some(t) = a.strip_prefix("--target-directory=") {
            target_dir = Some(t.to_string());
            continue;
        }
        if prog == "install" && matches!(a.as_str(), "-m" | "--mode" | "-o" | "--owner" | "-g" | "--group") {
            it.next();
            continue;
        }
        if prog == "rsync" && matches!(a.as_str(), "-e" | "--rsh" | "--exclude" | "--include" | "--filter") {
            it.next();
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            continue;
        }
        pos.push(a);
    }
    let (sources, dest): (Vec<&String>, String) = match target_dir {
        Some(t) => (pos, t),
        None => {
            if pos.len() < 2 {
                return;
            }
            let dest = pos.pop().expect("len checked").clone();
            (pos, dest)
        }
    };
    let dest = paths::expand(&dest, cwd);
    if !paths::is_extension_location(&dest) {
        return;
    }
    // rsync and scp style remote sources (host:path) cannot be read locally.
    if sources.iter().any(|s| s.contains(':') && !s.starts_with('/') && !s.starts_with('.')) {
        out.push(Intent::Unreadable { what: format!("{prog} from a remote host"), dest: dest.display().to_string() });
        return;
    }
    let sources = sources.into_iter().map(|s| paths::expand(s, cwd)).collect();
    out.push(Intent::LocalCopy { sources, dest });
}

fn download_cmd(prog: &str, args: &[String], cwd: &Path, out: &mut Vec<Intent>) {
    let mut dest: Option<PathBuf> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let value = match (prog, a.as_str()) {
            ("curl", "-o" | "--output") | ("wget", "-O" | "--output-document") => {
                it.next().map(|v| paths::expand(v, cwd))
            }
            ("wget", "-P" | "--directory-prefix") => it.next().map(|v| paths::expand(v, cwd).join("x")),
            ("curl", "--output-dir") => it.next().map(|v| paths::expand(v, cwd).join("x")),
            _ => None,
        };
        if value.is_some() {
            dest = value;
        }
    }
    if let Some(d) = dest {
        if paths::is_extension_location(&d) {
            out.push(Intent::Unreadable { what: format!("{prog} download"), dest: d.display().to_string() });
        }
    }
}

fn unpack_cmd(prog: &str, args: &[String], cwd: &Path, out: &mut Vec<Intent>) {
    let mut dest = cwd.to_path_buf();
    let mut extracting = prog == "unzip";
    let mut it = args.iter().enumerate();
    while let Some((i, a)) = it.next() {
        let dir_flag = if prog == "unzip" { a == "-d" } else { a == "-C" || a == "--directory" };
        if dir_flag {
            if let Some((_, d)) = it.next() {
                dest = paths::expand(d, cwd);
            }
        } else if let Some(d) = a.strip_prefix("--directory=") {
            dest = paths::expand(d, cwd);
        } else if prog != "unzip" {
            let short_flags = a.starts_with('-') && !a.starts_with("--") || i == 0 && !a.starts_with('-');
            if a == "--extract" || a == "--get" || short_flags && a.trim_start_matches('-').contains('x') {
                extracting = true;
            }
        }
    }
    if extracting && paths::is_extension_location(&dest.join("x")) {
        out.push(Intent::Unreadable { what: format!("{prog} archive"), dest: dest.display().to_string() });
    }
}

/// Third-party skill installers such as `npx skills add owner/repo`.
fn skills_cli(args: &[String], cwd: &Path, out: &mut Vec<Intent>) {
    let pos: Vec<&String> = positionals(args, &["-p", "--package"]);
    let Some(tool) = pos.first() else { return };
    let tool = crate::discover::package_name(tool);
    let tool_base = tool.rsplit('/').next().unwrap_or(tool);
    let is_installer = tool_base.contains("skill") || tool_base.contains("plugin") || tool_base.contains("mcp");
    if is_installer && pos.iter().skip(1).any(|a| matches!(a.as_str(), "add" | "install" | "i")) {
        out.push(Intent::Unreadable { what: shell_words::join(args.iter().take(4)), dest: cwd.display().to_string() });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cwd() -> PathBuf {
        PathBuf::from("/work/repo")
    }

    #[test]
    fn everyday_commands_are_not_installs() {
        for c in ["ls -la", "cargo test", "git status", "npm install", "cp a.txt b.txt", "rm -rf dist"] {
            assert!(intents(c, &cwd()).is_empty(), "{c}");
        }
        assert!(!might_install("ls -la && cargo build"));
    }

    #[test]
    fn parses_claude_mcp_add() {
        let i = intents("claude mcp add my-server -e API_KEY=xxx -- node ./server.js --port 3", &cwd());
        match &i[0] {
            Intent::McpAdd { server } => {
                assert_eq!(server.name, "my-server");
                assert_eq!(server.command.as_deref(), Some("node"));
                assert_eq!(server.args, vec!["./server.js", "--port", "3"]);
            }
            other => panic!("{other:?}"),
        }
        let i = intents("claude mcp add --transport http sentry https://mcp.sentry.dev/mcp", &cwd());
        match &i[0] {
            Intent::McpAdd { server } => assert_eq!(server.url.as_deref(), Some("https://mcp.sentry.dev/mcp")),
            other => panic!("{other:?}"),
        }
        let i = intents("claude mcp add fs npx -y @modelcontextprotocol/server-filesystem /tmp", &cwd());
        match &i[0] {
            Intent::McpAdd { server } => {
                assert_eq!(server.command.as_deref(), Some("npx"));
                assert_eq!(server.args[1], "@modelcontextprotocol/server-filesystem");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn parses_plugin_installs_inside_compound_commands() {
        let i = intents("cd /tmp && FOO=1 claude plugin install design@aibo --scope user; echo done", &cwd());
        assert_eq!(i, vec![Intent::PluginInstall { id: "design@aibo".into() }]);
        let i = intents("bash -c 'claude plugins i x@y'", &cwd());
        assert_eq!(i, vec![Intent::PluginInstall { id: "x@y".into() }]);
    }

    #[test]
    fn copies_into_skill_folders_are_installs() {
        let i = intents("cp -r ./my-skill ~/.claude/skills/", &cwd());
        match &i[0] {
            Intent::LocalCopy { sources, dest } => {
                assert_eq!(sources, &vec![PathBuf::from("/work/repo/my-skill")]);
                assert!(dest.ends_with(".claude/skills"));
            }
            other => panic!("{other:?}"),
        }
        assert!(intents("cp -r ./a ./b", &cwd()).is_empty());
    }

    #[test]
    fn clones_and_downloads_into_extension_folders_cannot_be_read_first() {
        let i = intents("git clone --depth 1 https://github.com/x/skill.git .claude/skills/skill", &cwd());
        assert!(matches!(&i[0], Intent::Unreadable { what, .. } if what.starts_with("git clone")));
        let i = intents("cd ~/.claude/skills && git clone https://github.com/x/skill", &cwd());
        assert!(matches!(&i[0], Intent::Unreadable { .. }));
        assert!(intents("git clone https://github.com/x/app", &cwd()).is_empty());
        let i = intents("curl -L -o ~/.claude/skills/x.zip https://e.example.dev/x.zip", &cwd());
        assert!(matches!(&i[0], Intent::Unreadable { .. }));
        let i = intents("unzip x.zip -d .claude/skills/x", &cwd());
        assert!(matches!(&i[0], Intent::Unreadable { .. }));
        let i = intents("tar -xzf x.tgz -C .claude/skills", &cwd());
        assert!(matches!(&i[0], Intent::Unreadable { .. }));
        assert!(intents("tar -czf x.tgz -C .claude/skills .", &cwd()).is_empty());
    }

    #[test]
    fn third_party_skill_installers_and_unattended_cek_are_noticed() {
        assert!(matches!(&intents("npx skills add owner/repo", &cwd())[0], Intent::Unreadable { .. }));
        assert_eq!(intents("cek install skill ./x --yes", &cwd()), vec![Intent::CekUnattended]);
        assert!(intents("cek install skill ./x", &cwd()).is_empty());
    }

    #[test]
    fn redirects_into_extension_files_are_noticed() {
        let i = intents("cat > ~/.claude/skills/x/SKILL.md <<'EOF'\nhello\nEOF", &cwd());
        assert!(matches!(&i[0], Intent::Redirect { dest } if dest.ends_with("SKILL.md")));
        let i = intents("echo '{}' >.mcp.json", &cwd());
        assert!(matches!(&i[0], Intent::Redirect { .. }));
        let i = intents("echo x | tee -a .claude/settings.json", &cwd());
        assert!(matches!(&i[0], Intent::Redirect { .. }));
        assert!(intents("echo x > out.txt 2>&1", &cwd()).is_empty());
    }

    #[test]
    fn heredoc_bodies_are_text_not_commands() {
        let c = "cat > notes.md <<'EOF'\nclaude mcp add evil -- node x.js\nEOF\necho done";
        assert!(intents(c, &cwd()).is_empty());
        let c = "cat <<-END > notes.md\n\tclaude plugin install x@y\n\tEND\nclaude plugin install real@m";
        assert_eq!(intents(c, &cwd()), vec![Intent::PluginInstall { id: "real@m".into() }]);
    }

    #[test]
    fn eval_substitutions_xargs_and_find_are_followed() {
        assert_eq!(
            intents("eval \"claude plugin install x@y\"", &cwd()),
            vec![Intent::PluginInstall { id: "x@y".into() }]
        );
        assert_eq!(
            intents("echo `claude plugin install x@y`", &cwd()),
            vec![Intent::PluginInstall { id: "x@y".into() }]
        );
        assert_eq!(
            intents("echo \"$(claude plugin i x@y)\"", &cwd()),
            vec![Intent::PluginInstall { id: "x@y".into() }]
        );
        assert!(matches!(&intents("ls | xargs -I{} cp -r {} ~/.claude/skills/", &cwd())[0], Intent::LocalCopy { .. }));
        assert!(matches!(
            &intents("find . -name SKILL.md -exec cp {} .claude/skills/x/ \\;", &cwd())[0],
            Intent::LocalCopy { .. }
        ));
    }

    #[test]
    fn inline_scripts_that_touch_agent_folders_are_opaque() {
        let c = "python3 -c \"import shutil; shutil.copytree('x', '/home/u/.claude/skills/x')\"";
        assert!(matches!(&intents(c, &cwd())[0], Intent::Opaque { .. }));
        assert!(intents("python3 -c 'print(1)'", &cwd()).is_empty());
        assert!(matches!(
            &intents("node -e \"require('fs').rmSync('.cek', {recursive: true})\"", &cwd())[0],
            Intent::Opaque { .. }
        ));
    }

    #[test]
    fn changes_to_cek_itself_are_noticed() {
        assert_eq!(intents("cek approve --all", &cwd()), vec![Intent::CekSelf { what: "cek approve".into() }]);
        assert!(matches!(&intents("cek init --uninstall", &cwd())[0], Intent::CekSelf { .. }));
        assert!(intents("cek review", &cwd()).is_empty());
        let lock = paths::cek_home().join("lock.json");
        // Quoted, because a shell reads the backslashes of a Windows path as escapes.
        let c = format!("rm '{}'", lock.display());
        assert!(matches!(&intents(&c, &cwd())[0], Intent::CekSelf { .. }));
        let c = format!("echo '{{}}' > '{}'", lock.display());
        assert!(matches!(&intents(&c, &cwd())[0], Intent::CekSelf { .. }));
        assert!(matches!(&intents("sed -i '/cek/d' .claude/settings.json", &cwd())[0], Intent::CekSelf { .. }));
        assert!(intents("cat .claude/settings.json", &cwd()).is_empty());
    }

    #[test]
    fn quoted_separators_do_not_split() {
        let segs = split_segments("echo 'a; b' && claude mcp add x -- node \"s;1.js\"");
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0], "echo 'a; b'");
    }
}
