//! `cek init`: adding cek's hooks to Claude Code's settings, and removing them.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde_json::{json, Map, Value};

/// The tools whose calls can install an extension.
pub const PRE_TOOL_MATCHER: &str = "Bash|Write|Edit|MultiEdit";
const PRE_TOOL_ARGS: &str = "hook pre-tool-use";
const POST_TOOL_ARGS: &str = "hook post-tool-use";
const SESSION_ARGS: &str = "hook session-start";

/// The command line Claude Code runs for a hook.
pub fn hook_command(exe: &Path, args: &str) -> String {
    format!("{} {args}", shell_words::quote(&exe.to_string_lossy()))
}

/// Whether a hook command is one of cek's own.
fn is_ours(command: &str) -> bool {
    let ours = |args: &str| {
        command.find(args).is_some_and(|at| {
            let prog = command[..at].trim().trim_matches(['\'', '"']);
            let name = prog.rsplit(['/', '\\']).next().unwrap_or(prog);
            name == "cek" || name == "cek.exe"
        })
    };
    ours(PRE_TOOL_ARGS) || ours(POST_TOOL_ARGS) || ours(SESSION_ARGS)
}

/// How many of cek's hooks a settings value holds.
pub fn cek_hook_count(settings: &Value) -> usize {
    settings
        .get("hooks")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|h| h.values())
        .filter_map(Value::as_array)
        .flatten()
        .filter_map(|g| g.get("hooks").and_then(Value::as_array))
        .flatten()
        .filter_map(|h| h.get("command").and_then(Value::as_str))
        .filter(|c| is_ours(c))
        .count()
}

/// Remove cek's hooks from settings. Returns how many were removed.
pub fn remove_hooks(settings: &mut Value) -> usize {
    let mut removed = 0;
    let Some(hooks) = settings.get_mut("hooks").and_then(Value::as_object_mut) else { return 0 };
    for (_, groups) in hooks.iter_mut() {
        let Some(groups) = groups.as_array_mut() else { continue };
        for group in groups.iter_mut() {
            if let Some(list) = group.get_mut("hooks").and_then(Value::as_array_mut) {
                let before = list.len();
                list.retain(|h| !h.get("command").and_then(Value::as_str).is_some_and(is_ours));
                removed += before - list.len();
            }
        }
        groups.retain(|g| g.get("hooks").and_then(Value::as_array).is_none_or(|l| !l.is_empty()));
    }
    hooks.retain(|_, groups| groups.as_array().is_none_or(|g| !g.is_empty()));
    if hooks.is_empty() {
        if let Some(obj) = settings.as_object_mut() {
            obj.remove("hooks");
        }
    }
    removed
}

/// Add cek's hooks, replacing any older copies (for example with an old path).
pub fn add_hooks(settings: &mut Value, exe: &Path, extra_args: &str) -> Result<()> {
    if !settings.is_object() {
        bail!("the settings file is not a JSON object");
    }
    remove_hooks(settings);
    let obj = settings.as_object_mut().expect("checked above");
    let hooks = obj.entry("hooks").or_insert_with(|| Value::Object(Map::new()));
    let Some(hooks) = hooks.as_object_mut() else { bail!("\"hooks\" in the settings file is not an object") };
    let args = |base: &str| if extra_args.is_empty() { base.to_string() } else { format!("{base} {extra_args}") };
    push_group(
        hooks,
        "PreToolUse",
        json!({
            "matcher": PRE_TOOL_MATCHER,
            "hooks": [{"type": "command", "command": hook_command(exe, &args(PRE_TOOL_ARGS)), "timeout": 60}],
        }),
    )?;
    push_group(
        hooks,
        "PostToolUse",
        json!({
            "matcher": PRE_TOOL_MATCHER,
            "hooks": [{"type": "command", "command": hook_command(exe, &args(POST_TOOL_ARGS)), "timeout": 30}],
        }),
    )?;
    push_group(
        hooks,
        "SessionStart",
        json!({
            "hooks": [{"type": "command", "command": hook_command(exe, &args(SESSION_ARGS)), "timeout": 120}],
        }),
    )?;
    Ok(())
}

fn push_group(hooks: &mut Map<String, Value>, event: &str, group: Value) -> Result<()> {
    let list = hooks.entry(event).or_insert_with(|| Value::Array(vec![]));
    match list.as_array_mut() {
        Some(a) => {
            a.push(group);
            Ok(())
        }
        None => bail!("hooks.{event} in the settings file is not a list"),
    }
}

/// Whether all of cek's hooks are present.
pub fn hooks_installed(settings: &Value) -> bool {
    let has = |event: &str, args: &str| {
        settings
            .pointer(&format!("/hooks/{event}"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|g| g.get("hooks").and_then(Value::as_array))
            .flatten()
            .filter_map(|h| h.get("command").and_then(Value::as_str))
            .any(|c| is_ours(c) && c.contains(args))
    };
    has("PreToolUse", PRE_TOOL_ARGS) && has("PostToolUse", POST_TOOL_ARGS) && has("SessionStart", SESSION_ARGS)
}

/// Read a settings file; a missing file reads as `{}`.
pub fn read_settings(path: &Path) -> Result<Value> {
    match fs::read_to_string(path) {
        Ok(text) if text.trim().is_empty() => Ok(json!({})),
        Ok(text) => serde_json::from_str(&text).with_context(|| {
            format!("{} is not valid JSON; fix it or pass another file with --settings", path.display())
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(json!({})),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
}

/// Write settings atomically, keeping a copy of the previous file.
/// Returns the backup's path, if one was made.
pub fn write_settings(path: &Path, settings: &Value) -> Result<Option<PathBuf>> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let backup = if path.exists() {
        let b = path.with_extension("json.cek-backup");
        fs::copy(path, &b).with_context(|| format!("cannot back up {}", path.display()))?;
        Some(b)
    } else {
        None
    };
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(serde_json::to_string_pretty(settings)?.as_bytes())?;
    tmp.write_all(b"\n")?;
    tmp.persist(path).with_context(|| format!("cannot write {}", path.display()))?;
    Ok(backup)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adding_twice_keeps_one_copy_and_other_hooks_stay() {
        let mut s = json!({
            "model": "x",
            "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "rtk hook"}]}]}
        });
        let exe = Path::new("/usr/local/bin/cek");
        add_hooks(&mut s, exe, "").unwrap();
        add_hooks(&mut s, Path::new("/new place/cek"), "").unwrap();
        let pre = s["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre.len(), 2, "{s:#}");
        assert_eq!(pre[0]["hooks"][0]["command"], "rtk hook");
        assert_eq!(pre[1]["hooks"][0]["command"], "'/new place/cek' hook pre-tool-use");
        assert!(hooks_installed(&s));

        assert_eq!(cek_hook_count(&s), 3);
        assert_eq!(remove_hooks(&mut s), 3);
        assert!(!hooks_installed(&s));
        assert_eq!(s["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
        assert!(s["hooks"].get("SessionStart").is_none());
        assert!(s["hooks"].get("PostToolUse").is_none());
        assert_eq!(s["model"], "x");
    }

    #[test]
    fn only_cek_commands_count_as_ours() {
        assert!(is_ours("/home/a/.cargo/bin/cek hook pre-tool-use"));
        assert!(is_ours("'C:\\tools\\cek.exe' hook session-start"));
        assert!(!is_ours("/bin/notcek hook pre-tool-use"));
        assert!(!is_ours("cek scan ."));
        assert!(is_ours("cek hook pre-tool-use --ask-at high"));
    }

    #[test]
    fn writes_keep_a_backup() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        assert!(write_settings(&p, &json!({"a": 1})).unwrap().is_none());
        let b = write_settings(&p, &json!({"a": 2})).unwrap().unwrap();
        assert_eq!(read_settings(&b).unwrap()["a"], 1);
        assert_eq!(read_settings(&p).unwrap()["a"], 2);
        assert!(read_settings(&dir.path().join("none.json")).unwrap().as_object().unwrap().is_empty());
    }
}
