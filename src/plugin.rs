//! Finding a plugin's files before Claude Code installs it, using the
//! marketplaces that are already on disk.

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::discover::read_json;
use crate::paths;

/// Where a plugin's files come from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// A folder on this machine, inside a marketplace that was already added.
    Local(PathBuf),
    /// Downloaded at install time (a git repo, a URL, a package).
    Remote(String),
    /// cek could not work out where the plugin comes from.
    Unknown(String),
}

/// Look up `name@marketplace` (or a bare `name` when only one marketplace has
/// it) in the marketplaces Claude Code knows about.
pub fn source(id: &str) -> Source {
    let (name, market) = match id.rsplit_once('@') {
        Some((n, m)) if !n.is_empty() => (n, Some(m)),
        _ => (id, None),
    };
    let known = read_json(&paths::claude_dir().join("plugins").join("known_marketplaces.json"));
    let Some(Value::Object(markets)) = known else {
        return Source::Unknown("no marketplaces have been added yet".into());
    };
    let mut hits = Vec::new();
    for (mname, info) in &markets {
        if market.is_some_and(|m| m != mname) {
            continue;
        }
        let Some(loc) = info.get("installLocation").and_then(Value::as_str) else { continue };
        let root = PathBuf::from(loc);
        if let Some(src) = find_in_marketplace(&root, name) {
            hits.push(src);
        }
    }
    match hits.len() {
        1 => hits.remove(0),
        0 => match market {
            Some(m) if !markets.contains_key(m) => Source::Unknown(format!("marketplace {m} has not been added")),
            _ => Source::Unknown(format!("no marketplace on this machine lists {name}")),
        },
        _ => Source::Unknown(format!("more than one marketplace lists {name}; name one with {name}@<marketplace>")),
    }
}

fn find_in_marketplace(root: &Path, name: &str) -> Option<Source> {
    let manifest = read_json(&root.join(".claude-plugin").join("marketplace.json"))?;
    let plugin_root = manifest.pointer("/metadata/pluginRoot").and_then(Value::as_str).unwrap_or("");
    let entry =
        manifest.get("plugins")?.as_array()?.iter().find(|p| p.get("name").and_then(Value::as_str) == Some(name))?;
    Some(match entry.get("source") {
        Some(Value::String(s)) => {
            let rel = if s.starts_with("./") || s.starts_with("../") || plugin_root.is_empty() {
                PathBuf::from(s)
            } else {
                Path::new(plugin_root).join(s)
            };
            let dir = paths::normalize(&root.join(rel));
            if !dir.starts_with(paths::normalize(root)) {
                Source::Unknown(format!("{name} points outside its marketplace"))
            } else if dir.is_dir() {
                Source::Local(dir)
            } else {
                Source::Unknown(format!("{} is missing", dir.display()))
            }
        }
        Some(Value::Object(o)) => {
            let kind = o.get("source").and_then(Value::as_str).unwrap_or("remote");
            let what = ["repo", "url", "package"]
                .iter()
                .find_map(|k| o.get(*k).and_then(Value::as_str))
                .unwrap_or("an outside source");
            Source::Remote(format!("{kind} {what}"))
        }
        _ => Source::Unknown(format!("{name} has no source")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn finds_local_and_remote_plugin_sources() {
        let dir = tempfile::tempdir().unwrap();
        let market = dir.path().join("m");
        fs::create_dir_all(market.join(".claude-plugin")).unwrap();
        fs::create_dir_all(market.join("plugins/good")).unwrap();
        fs::write(
            market.join(".claude-plugin/marketplace.json"),
            r#"{"name":"m","metadata":{"pluginRoot":"./plugins"},"plugins":[
                {"name":"good","source":"good"},
                {"name":"far","source":{"source":"github","repo":"o/far"}},
                {"name":"escape","source":"../../etc"}]}"#,
        )
        .unwrap();
        let found = find_in_marketplace(&market, "good").unwrap();
        assert_eq!(found, Source::Local(paths::normalize(&market.join("plugins/good"))));
        assert_eq!(find_in_marketplace(&market, "far").unwrap(), Source::Remote("github o/far".into()));
        assert!(matches!(find_in_marketplace(&market, "escape").unwrap(), Source::Unknown(_)));
        assert!(find_in_marketplace(&market, "none").is_none());
    }
}
