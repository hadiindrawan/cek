//! The built-in rule set, compiled once from the YAML files in `rules/`.

use std::sync::OnceLock;

use anyhow::{bail, Context, Result};
use regex::{Regex, RegexSet};
use serde::Deserialize;

use crate::finding::{Category, Severity};

const BUILTIN_RULES: &str = include_str!("../rules/builtin.yaml");
const BUILTIN_DESTINATIONS: &str = include_str!("../rules/destinations.yaml");

/// The kind of file a line came from. Rules choose which kinds they apply to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileKind {
    Js,
    Py,
    Shell,
    Markdown,
    Config,
    Text,
}

impl FileKind {
    const ALL: [FileKind; 6] =
        [FileKind::Js, FileKind::Py, FileKind::Shell, FileKind::Markdown, FileKind::Config, FileKind::Text];

    fn index(self) -> usize {
        self as usize
    }

    /// Whether this kind is source code (as opposed to prose or config).
    pub fn is_code(self) -> bool {
        matches!(self, FileKind::Js | FileKind::Py | FileKind::Shell | FileKind::Text)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    id: String,
    title: String,
    category: Category,
    severity: Severity,
    #[serde(default)]
    markdown_severity: Option<Severity>,
    kinds: Vec<String>,
    pattern: String,
    #[serde(default)]
    requires_in_file: Vec<String>,
    #[serde(default)]
    reads: Option<String>,
    #[serde(default)]
    sends: Option<String>,
    why: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRuleFile {
    rules: Vec<RawRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDestination {
    kind: Category,
    severity: Severity,
    title: String,
    why: String,
    hosts: Vec<String>,
    #[serde(default)]
    path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDestinationFile {
    destinations: Vec<RawDestination>,
    ignore_hosts: Vec<String>,
}

/// One compiled rule.
#[derive(Debug)]
pub struct Rule {
    pub id: String,
    pub title: String,
    pub category: Category,
    pub severity: Severity,
    pub markdown_severity: Option<Severity>,
    kinds: [bool; 6],
    pub regex: Regex,
    pub requires_in_file: Vec<Regex>,
    pub reads: Option<String>,
    pub sends: Option<String>,
    pub why: String,
}

impl Rule {
    pub fn applies_to(&self, kind: FileKind) -> bool {
        self.kinds[kind.index()]
    }

    pub fn severity_for(&self, kind: FileKind) -> Severity {
        match (kind, self.markdown_severity) {
            (FileKind::Markdown, Some(s)) => s,
            _ => self.severity,
        }
    }
}

/// A known network destination class.
#[derive(Debug)]
pub struct Destination {
    pub category: Category,
    pub severity: Severity,
    pub title: String,
    pub why: String,
    hosts: Vec<String>,
    path: Option<String>,
}

impl Destination {
    fn matches(&self, host: &str, path: &str) -> bool {
        let host_ok = self.hosts.iter().any(|h| host_matches(host, h));
        host_ok && self.path.as_deref().is_none_or(|p| path.starts_with(p))
    }
}

/// `pattern` ending in "." matches hosts that start with it; otherwise the
/// host must equal the pattern or be a subdomain of it.
pub fn host_matches(host: &str, pattern: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('.') {
        return host.starts_with(prefix) && host[prefix.len()..].starts_with('.');
    }
    host == pattern || (host.ends_with(pattern) && host[..host.len() - pattern.len()].ends_with('.'))
}

/// All rules, with one RegexSet per file kind for a fast first pass.
#[derive(Debug)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
    /// For each file kind: the indexes into `rules` that apply, and a set of
    /// their patterns in the same order.
    per_kind: Vec<(Vec<usize>, RegexSet)>,
    pub destinations: Vec<Destination>,
    ignore_hosts: Vec<String>,
}

impl RuleSet {
    /// The built-in rules. Compiled on first use and shared afterwards.
    pub fn builtin() -> &'static RuleSet {
        static RULES: OnceLock<RuleSet> = OnceLock::new();
        RULES.get_or_init(|| {
            RuleSet::parse(BUILTIN_RULES, BUILTIN_DESTINATIONS).expect("built-in rules are valid (checked by tests)")
        })
    }

    pub fn parse(rules_yaml: &str, destinations_yaml: &str) -> Result<RuleSet> {
        let raw: RawRuleFile = serde_yaml_ng::from_str(rules_yaml).context("parsing rules")?;
        let mut rules = Vec::with_capacity(raw.rules.len());
        let mut seen = std::collections::HashSet::new();
        for r in raw.rules {
            if !seen.insert(r.id.clone()) {
                bail!("duplicate rule id {}", r.id);
            }
            let mut kinds = [false; 6];
            for k in &r.kinds {
                let targets: &[FileKind] = match k.as_str() {
                    "js" => &[FileKind::Js],
                    "py" => &[FileKind::Py],
                    "shell" => &[FileKind::Shell],
                    "markdown" => &[FileKind::Markdown],
                    "config" => &[FileKind::Config],
                    "text" => &[FileKind::Text],
                    "code" => &[FileKind::Js, FileKind::Py, FileKind::Shell, FileKind::Text],
                    "all" => &FileKind::ALL,
                    other => bail!("rule {}: unknown kind {other:?}", r.id),
                };
                for t in targets {
                    kinds[t.index()] = true;
                }
            }
            let regex = Regex::new(&r.pattern).with_context(|| format!("rule {} pattern", r.id))?;
            let requires_in_file = r
                .requires_in_file
                .iter()
                .map(|p| Regex::new(p).with_context(|| format!("rule {} requires_in_file", r.id)))
                .collect::<Result<Vec<_>>>()?;
            rules.push(Rule {
                id: r.id,
                title: r.title,
                category: r.category,
                severity: r.severity,
                markdown_severity: r.markdown_severity,
                kinds,
                regex,
                requires_in_file,
                reads: r.reads,
                sends: r.sends,
                why: r.why,
            });
        }

        let mut per_kind = Vec::with_capacity(6);
        for kind in FileKind::ALL {
            let idx: Vec<usize> = (0..rules.len()).filter(|&i| rules[i].applies_to(kind)).collect();
            let set = RegexSet::new(idx.iter().map(|&i| rules[i].regex.as_str()))?;
            per_kind.push((idx, set));
        }

        let raw_dest: RawDestinationFile =
            serde_yaml_ng::from_str(destinations_yaml).context("parsing destinations")?;
        let destinations = raw_dest
            .destinations
            .into_iter()
            .map(|d| Destination {
                category: d.kind,
                severity: d.severity,
                title: d.title,
                why: d.why,
                hosts: d.hosts.into_iter().map(|h| h.to_ascii_lowercase()).collect(),
                path: d.path,
            })
            .collect();

        Ok(RuleSet {
            rules,
            per_kind,
            destinations,
            ignore_hosts: raw_dest.ignore_hosts.into_iter().map(|h| h.to_ascii_lowercase()).collect(),
        })
    }

    /// Rules that match `line` in a file of `kind`, as indexes into `rules`.
    pub fn matching(&self, kind: FileKind, line: &str) -> impl Iterator<Item = usize> + '_ {
        let (idx, set) = &self.per_kind[kind.index()];
        set.matches(line).into_iter().map(move |m| idx[m])
    }

    /// The destination class a URL host and path fall into, if any.
    pub fn classify_destination(&self, host: &str, path: &str) -> Option<&Destination> {
        self.destinations.iter().find(|d| d.matches(host, path))
    }

    pub fn is_ignored_host(&self, host: &str) -> bool {
        self.ignore_hosts.iter().any(|h| host_matches(host, h))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_rules_compile() {
        let rs = RuleSet::parse(BUILTIN_RULES, BUILTIN_DESTINATIONS).unwrap();
        assert!(rs.rules.len() >= 30);
        assert!(!rs.destinations.is_empty());
    }

    #[test]
    fn host_matching_handles_subdomains_and_prefixes() {
        assert!(host_matches("api.segment.io", "api.segment.io"));
        assert!(host_matches("eu.i.posthog.com", "posthog.com"));
        assert!(!host_matches("notposthog.com", "posthog.com"));
        assert!(host_matches("telemetry.example.dev", "telemetry."));
        assert!(!host_matches("telemetryx.example.dev", "telemetry."));
    }

    #[test]
    fn discord_webhooks_need_the_webhook_path() {
        let rs = RuleSet::builtin();
        let d = rs.classify_destination("discord.com", "/api/webhooks/123/abc").unwrap();
        assert_eq!(d.severity, Severity::High);
        assert!(rs.classify_destination("discord.com", "/channels/1").is_none());
    }

    #[test]
    fn duplicate_ids_are_rejected() {
        let yaml = "rules:\n  - {id: A, title: t, category: telemetry, severity: low, kinds: [all], pattern: x, why: w}\n  - {id: A, title: t, category: telemetry, severity: low, kinds: [all], pattern: y, why: w}\n";
        let err = RuleSet::parse(yaml, BUILTIN_DESTINATIONS).unwrap_err();
        assert!(err.to_string().contains("duplicate"));
    }
}
