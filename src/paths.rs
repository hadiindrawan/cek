//! Where things live: the home folder, Claude Code's config, and cek's own
//! state folder. Every location can be moved with an environment variable,
//! which also keeps tests away from the real home folder.

use std::path::{Path, PathBuf};

/// The user's home folder (`HOME`, or `USERPROFILE` on Windows).
pub fn home() -> PathBuf {
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Claude Code's config folder: `CLAUDE_CONFIG_DIR`, or `~/.claude`.
pub fn claude_dir() -> PathBuf {
    match std::env::var_os("CLAUDE_CONFIG_DIR").filter(|d| !d.is_empty()) {
        Some(d) => PathBuf::from(d),
        None => home().join(".claude"),
    }
}

/// Claude Code's main state file, which holds user and local MCP servers.
pub fn claude_json() -> PathBuf {
    match std::env::var_os("CLAUDE_CONFIG_DIR").filter(|d| !d.is_empty()) {
        Some(d) => PathBuf::from(d).join(".claude.json"),
        None => home().join(".claude.json"),
    }
}

/// cek's own state folder: `CEK_HOME`, or `~/.cek`.
pub fn cek_home() -> PathBuf {
    match std::env::var_os("CEK_HOME").filter(|d| !d.is_empty()) {
        Some(d) => PathBuf::from(d),
        None => home().join(".cek"),
    }
}

/// Expand `~` and `$HOME`, and resolve relative paths against `cwd`.
pub fn expand(p: &str, cwd: &Path) -> PathBuf {
    let home = home();
    let expanded = if p == "~" || p == "$HOME" || p == "${HOME}" {
        home
    } else if let Some(rest) = p.strip_prefix("~/") {
        home.join(rest)
    } else if let Some(rest) = p.strip_prefix("$HOME/").or_else(|| p.strip_prefix("${HOME}/")) {
        home.join(rest)
    } else {
        PathBuf::from(p)
    };
    if expanded.is_absolute() {
        expanded
    } else {
        cwd.join(expanded)
    }
}

/// Clean up `.` and `..` without touching the file system.
pub fn normalize(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Normalize a path for comparing locations. On macOS and Windows, whose
/// file systems ignore case, it is also lowercased, so `.Claude/Skills`
/// matches `.claude/skills`.
fn fold(p: &Path) -> PathBuf {
    let n = normalize(p);
    if cfg!(any(target_os = "macos", windows)) {
        PathBuf::from(n.to_string_lossy().to_lowercase())
    } else {
        n
    }
}

/// Whether a path is cek's own state folder or inside it.
pub fn is_cek_state(p: &Path) -> bool {
    fold(p).starts_with(fold(&cek_home()))
}

/// Whether a path is a Claude Code settings file, where cek's hooks live.
pub fn is_claude_settings(p: &Path) -> bool {
    let p = fold(p);
    let Some(name) = p.file_name().map(|n| n.to_string_lossy().into_owned()) else { return false };
    if !is_settings_file(&name) {
        return false;
    }
    let parent = p.parent().unwrap_or(Path::new(""));
    parent == fold(&claude_dir()) || parent.file_name().is_some_and(|d| d == ".claude")
}

/// Whether a path is a place where agent extensions are installed, so that
/// copying or downloading into it counts as an install. cek's own records
/// count too, so that the agent cannot change them unseen.
pub fn is_extension_location(p: &Path) -> bool {
    if is_cek_state(p) {
        return true;
    }
    let p = &fold(p);
    let parts: Vec<String> = p.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
    let claude_dir = fold(&claude_dir());
    if p.starts_with(&claude_dir) {
        let rest: Vec<String> = p
            .strip_prefix(&claude_dir)
            .map(|r| r.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect())
            .unwrap_or_default();
        if let Some(first) = rest.first() {
            if is_extension_subdir(first) || is_settings_file(first) {
                return true;
            }
        }
    }
    for w in parts.windows(2) {
        let (a, b) = (w[0].as_str(), w[1].as_str());
        let hit = match a {
            ".claude" => is_extension_subdir(b) || is_settings_file(b),
            ".agents" | ".codex" => matches!(b, "skills" | "prompts" | "config.toml"),
            ".cursor" => matches!(b, "rules" | "mcp.json"),
            _ => false,
        };
        if hit {
            return true;
        }
    }
    matches!(parts.last().map(String::as_str), Some(".mcp.json" | ".claude.json"))
}

fn is_extension_subdir(name: &str) -> bool {
    matches!(name, "skills" | "plugins" | "commands" | "agents" | "hooks" | "output-styles")
}

fn is_settings_file(name: &str) -> bool {
    matches!(name, "settings.json" | "settings.local.json")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_home_and_relative_paths() {
        let cwd = Path::new("/work");
        assert_eq!(expand("a/b", cwd), PathBuf::from("/work/a/b"));
        assert_eq!(expand("/abs", cwd), PathBuf::from("/abs"));
        assert_eq!(expand("~/x", cwd), home().join("x"));
    }

    #[test]
    fn knows_extension_locations() {
        assert!(is_extension_location(Path::new("/p/.claude/skills/new-skill")));
        assert!(is_extension_location(Path::new("/p/.claude/settings.json")));
        assert!(is_extension_location(Path::new("/p/.mcp.json")));
        assert!(is_extension_location(Path::new("/p/.agents/skills/x")));
        assert!(!is_extension_location(Path::new("/p/src/skills/x")));
        assert!(!is_extension_location(Path::new("/p/.claude/projects/x")));
        assert!(is_extension_location(&cek_home().join("lock.json")));
        assert!(is_claude_settings(Path::new("/p/.claude/settings.local.json")));
        assert!(!is_claude_settings(Path::new("/p/app/settings.json")));
    }

    #[cfg(any(target_os = "macos", windows))]
    #[test]
    fn locations_ignore_case_where_the_file_system_does() {
        assert!(is_extension_location(Path::new("/p/.Claude/Skills/x")));
    }
}
