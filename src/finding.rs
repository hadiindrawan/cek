//! Findings, severities and the data label.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

/// How serious a finding is. Ordered from least to most serious.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What kind of risk a finding is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Exfiltration,
    Telemetry,
    ModelApi,
    SecretAccess,
    PromptInjection,
    Obfuscation,
    InstallExecution,
    RemoteCode,
    Destructive,
    Persistence,
    ToolShadowing,
    Unscanned,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Exfiltration => "exfiltration",
            Category::Telemetry => "telemetry",
            Category::ModelApi => "model-api",
            Category::SecretAccess => "secret-access",
            Category::PromptInjection => "prompt-injection",
            Category::Obfuscation => "obfuscation",
            Category::InstallExecution => "install-execution",
            Category::RemoteCode => "remote-code",
            Category::Destructive => "destructive",
            Category::Persistence => "persistence",
            Category::ToolShadowing => "tool-shadowing",
            Category::Unscanned => "unscanned",
        }
    }
}

/// One thing cek found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub title: String,
    pub severity: Severity,
    pub category: Category,
    /// Path relative to the scanned root, using `/` separators.
    pub file: String,
    /// 1-based line number, when the finding points at a line.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// The matched text, shortened and with control characters made visible.
    pub snippet: String,
    pub why: String,
}

/// What an extension reads, where it sends data, and what it runs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataLabel {
    #[serde(default)]
    pub reads: BTreeSet<String>,
    #[serde(default)]
    pub sends: BTreeSet<String>,
    #[serde(default)]
    pub runs: BTreeSet<String>,
}

impl DataLabel {
    pub fn is_empty(&self) -> bool {
        self.reads.is_empty() && self.sends.is_empty() && self.runs.is_empty()
    }

    pub fn merge(&mut self, other: &DataLabel) {
        self.reads.extend(other.reads.iter().cloned());
        self.sends.extend(other.sends.iter().cloned());
        self.runs.extend(other.runs.iter().cloned());
    }

    /// Entries in `self` that are not in `previous`.
    pub fn added_since(&self, previous: &DataLabel) -> DataLabel {
        DataLabel {
            reads: self.reads.difference(&previous.reads).cloned().collect(),
            sends: self.sends.difference(&previous.sends).cloned().collect(),
            runs: self.runs.difference(&previous.runs).cloned().collect(),
        }
    }
}

/// Shorten text for display and make invisible characters visible.
pub fn snippet(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (count, ch) in text.trim().chars().enumerate() {
        if count >= max_chars {
            out.push('…');
            break;
        }
        if crate::scan::is_invisible(ch) || (ch.is_control() && ch != '\t') {
            out.push_str(&format!("<U+{:04X}>", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_orders_from_info_to_critical() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
        assert!(Severity::High < Severity::Critical);
    }

    #[test]
    fn snippet_marks_invisible_characters_and_truncates() {
        assert_eq!(snippet("a\u{200B}b", 10), "a<U+200B>b");
        assert_eq!(snippet("abcdef", 3), "abc…");
    }

    #[test]
    fn label_diff_lists_only_new_entries() {
        let mut old = DataLabel::default();
        old.sends.insert("a.example".into());
        let mut new = old.clone();
        new.sends.insert("b.example".into());
        new.reads.insert("~/.ssh".into());
        let added = new.added_since(&old);
        assert_eq!(added.sends.len(), 1);
        assert!(added.sends.contains("b.example"));
        assert!(added.reads.contains("~/.ssh"));
    }
}
