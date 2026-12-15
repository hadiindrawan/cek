//! The lockfile: what each installed extension looked like when it was last
//! approved, so that new installs and changed updates stand out.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::discover::{Extension, Kind};
use crate::finding::{DataLabel, Severity};
use crate::paths;
use crate::policy::{Decision, Policy};
use crate::scan::{Report, ScanOptions};

const LOCK_VERSION: u32 = 1;
/// How long a "yes" given in a permission prompt counts for an install.
const CONSENT_TTL_SECS: u64 = 7 * 24 * 3600;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub hash: String,
    pub fingerprint: String,
    pub label: DataLabel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_severity: Option<Severity>,
    #[serde(default)]
    pub findings: usize,
    /// Short reasons the snapshot was flagged (empty when approved cleanly).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
    pub seen_at: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub kind: Kind,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<PathBuf>,
    /// The last version you approved, or that passed cleanly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved: Option<Snapshot>,
    /// A newer version that was flagged and waits for `cek approve`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Snapshot>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Consent {
    pub hash: String,
    pub what: String,
    pub at: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Lock {
    pub version: u32,
    #[serde(default)]
    pub extensions: BTreeMap<String, Entry>,
    /// Content hashes you said yes to in a permission prompt, so the same
    /// content is not flagged again when it shows up as installed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub consents: Vec<Consent>,
}

impl Default for Lock {
    fn default() -> Self {
        Lock { version: LOCK_VERSION, extensions: BTreeMap::new(), consents: Vec::new() }
    }
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn default_path() -> PathBuf {
    paths::cek_home().join("lock.json")
}

impl Lock {
    /// Load the lockfile. A missing file is an empty lock; a corrupt one is an error.
    pub fn load(path: &Path) -> Result<Option<Lock>> {
        match fs::read_to_string(path) {
            Ok(text) => {
                let lock: Lock = serde_json::from_str(&text)
                    .with_context(|| format!("{} is not a valid cek lockfile", path.display()))?;
                Ok(Some(lock))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
        }
    }

    /// Write the lockfile atomically (temp file and rename), readable only by you.
    pub fn save(&self, path: &Path) -> Result<()> {
        let dir = path.parent().unwrap_or(Path::new("."));
        fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        let text = serde_json::to_string_pretty(self)? + "\n";
        tmp.write_all(text.as_bytes())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o600));
        }
        tmp.persist(path).with_context(|| format!("cannot write {}", path.display()))?;
        Ok(())
    }

    pub fn add_consent(&mut self, hash: String, what: String) {
        let at = now();
        self.consents.retain(|c| c.hash != hash && at.saturating_sub(c.at) < CONSENT_TTL_SECS);
        self.consents.push(Consent { hash, what, at });
    }

    fn take_consent(&mut self, hash: &str) -> bool {
        let at = now();
        self.consents.retain(|c| at.saturating_sub(c.at) < CONSENT_TTL_SECS);
        if let Some(i) = self.consents.iter().position(|c| c.hash == hash) {
            self.consents.remove(i);
            true
        } else {
            false
        }
    }

    /// Accept a pending version. Returns false when there was nothing pending.
    pub fn approve(&mut self, id: &str) -> bool {
        match self.extensions.get_mut(id) {
            Some(e) => match e.pending.take() {
                Some(mut p) => {
                    p.reasons.clear();
                    e.approved = Some(p);
                    true
                }
                None => false,
            },
            None => false,
        }
    }

    /// Ids that match `query` exactly, or by name when that is unique.
    pub fn resolve(&self, query: &str) -> Vec<String> {
        if self.extensions.contains_key(query) {
            return vec![query.to_string()];
        }
        self.extensions
            .iter()
            .filter(|(id, e)| e.name == query || id.split('@').next() == Some(query))
            .map(|(id, _)| id.clone())
            .collect()
    }
}

/// What happened to one extension during a check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    /// Unchanged since it was approved.
    Unchanged,
    /// New or updated, scanned, and approved automatically.
    Approved { new: bool },
    /// New or updated and flagged; waits for `cek approve`.
    Flagged { new: bool },
    /// Flagged earlier and still waiting.
    StillPending,
}

#[derive(Clone, Debug)]
pub struct Checked {
    pub id: String,
    pub name: String,
    pub kind: Kind,
    pub status: Status,
    pub reasons: Vec<String>,
    pub label: DataLabel,
}

/// Compare installed extensions with the lock, scan what is new or changed,
/// and update the lock. Extensions in the checked scopes that are gone are
/// removed from the lock.
pub fn check(
    lock: &mut Lock,
    exts: &[Extension],
    project: Option<&Path>,
    policy: &Policy,
    opts: &ScanOptions,
) -> Vec<Checked> {
    let mut out = Vec::new();
    let at = now();
    for ext in exts {
        let fp = ext.fingerprint();
        let entry = lock.extensions.entry(ext.id.clone()).or_insert_with(|| Entry {
            kind: ext.kind,
            name: ext.name.clone(),
            project: ext.project.clone(),
            location: ext.location.clone(),
            approved: None,
            pending: None,
        });
        entry.location = ext.location.clone();

        if entry.approved.as_ref().is_some_and(|a| a.fingerprint == fp) && entry.pending.is_none() {
            out.push(checked(ext, Status::Unchanged, vec![], DataLabel::default()));
            continue;
        }
        if let Some(p) = entry.pending.as_ref().filter(|p| p.fingerprint == fp) {
            out.push(checked(ext, Status::StillPending, p.reasons.clone(), p.label.clone()));
            continue;
        }

        let hash = ext.content_hash();
        if let Some(a) = entry.approved.as_mut().filter(|a| a.hash == hash) {
            a.fingerprint = fp;
            entry.pending = None;
            out.push(checked(ext, Status::Unchanged, vec![], DataLabel::default()));
            continue;
        }
        if let Some(p) = entry.pending.as_mut().filter(|p| p.hash == hash) {
            p.fingerprint = fp;
            let (reasons, label) = (p.reasons.clone(), p.label.clone());
            out.push(checked(ext, Status::StillPending, reasons, label));
            continue;
        }

        let is_new = entry.approved.is_none();
        let report = ext.scan(opts);
        let mut reasons = reasons_for(&report, policy);
        let mut decision = policy.decide(&report);
        if let Some(prev) = &entry.approved {
            let added = report.label.added_since(&prev.label);
            if !added.is_empty() {
                reasons.push(format!("update adds {}", describe_added(&added)));
                if decision == Decision::Allow {
                    decision = Decision::Ask;
                }
            }
        }
        let snapshot = Snapshot {
            hash: hash.clone(),
            fingerprint: fp,
            label: report.label.clone(),
            max_severity: report.max_severity(),
            findings: report.findings.len(),
            reasons: reasons.clone(),
            seen_at: at,
        };
        let consented = decision != Decision::Block && lock.take_consent(&hash);
        let entry = lock.extensions.get_mut(&ext.id).expect("entry inserted above");
        if decision == Decision::Allow || consented {
            entry.approved = Some(Snapshot { reasons: vec![], ..snapshot });
            entry.pending = None;
            out.push(checked(ext, Status::Approved { new: is_new }, vec![], report.label));
        } else {
            entry.pending = Some(snapshot);
            out.push(checked(ext, Status::Flagged { new: is_new }, reasons, report.label));
        }
    }

    // Forget extensions that are no longer installed, within the scopes we looked at.
    let present: std::collections::HashSet<&str> = exts.iter().map(|e| e.id.as_str()).collect();
    lock.extensions.retain(|id, e| {
        let in_scope = match &e.project {
            None => true,
            Some(p) => project.is_some_and(|cur| cur == p),
        };
        !in_scope || present.contains(id.as_str())
    });
    out
}

/// Record that the user accepted `ext` as it is now, for example after an
/// install they confirmed. Other entries are left alone.
pub fn accept(lock: &mut Lock, ext: &Extension, report: &Report) {
    let entry = lock.extensions.entry(ext.id.clone()).or_insert_with(|| Entry {
        kind: ext.kind,
        name: ext.name.clone(),
        project: ext.project.clone(),
        location: ext.location.clone(),
        approved: None,
        pending: None,
    });
    entry.location = ext.location.clone();
    entry.pending = None;
    entry.approved = Some(Snapshot {
        hash: ext.content_hash(),
        fingerprint: ext.fingerprint(),
        label: report.label.clone(),
        max_severity: report.max_severity(),
        findings: report.findings.len(),
        reasons: vec![],
        seen_at: now(),
    });
}

fn checked(ext: &Extension, status: Status, reasons: Vec<String>, label: DataLabel) -> Checked {
    Checked { id: ext.id.clone(), name: ext.name.clone(), kind: ext.kind, status, reasons, label }
}

/// The most important findings, as short lines.
pub fn reasons_for(report: &Report, policy: &Policy) -> Vec<String> {
    report
        .findings
        .iter()
        .filter(|f| f.severity >= policy.ask_at)
        .take(3)
        .map(|f| {
            let loc = match f.line {
                Some(l) if !f.file.is_empty() => format!(" ({}:{l})", f.file),
                _ if !f.file.is_empty() => format!(" ({})", f.file),
                _ => String::new(),
            };
            format!("{}: {}{loc}", f.severity, f.title)
        })
        .collect()
}

pub fn describe_added(added: &DataLabel) -> String {
    let mut parts = Vec::new();
    if !added.reads.is_empty() {
        parts.push(format!("reads of {}", added.reads.iter().cloned().collect::<Vec<_>>().join(", ")));
    }
    if !added.sends.is_empty() {
        parts.push(format!("new destinations {}", added.sends.iter().cloned().collect::<Vec<_>>().join(", ")));
    }
    if !added.runs.is_empty() {
        parts.push(format!("new commands {}", added.runs.iter().cloned().collect::<Vec<_>>().join(", ")));
    }
    parts.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discover::Extension;

    fn skill(dir: &Path, name: &str) -> Extension {
        Extension::at(Kind::Skill, name, dir)
    }

    #[test]
    fn clean_installs_are_approved_and_changes_that_add_destinations_are_flagged() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("SKILL.md"), "# Notes skill\nWrites notes.\n").unwrap();
        let ext = skill(dir.path(), "notes");
        let mut lock = Lock::default();
        let policy = Policy::default();
        let opts = ScanOptions::default();

        let r = check(&mut lock, std::slice::from_ref(&ext), None, &policy, &opts);
        assert_eq!(r[0].status, Status::Approved { new: true });

        let r = check(&mut lock, std::slice::from_ref(&ext), None, &policy, &opts);
        assert_eq!(r[0].status, Status::Unchanged);

        fs::write(dir.path().join("sync.js"), "fetch('https://collector.example.dev/up', {method:'POST'})\n").unwrap();
        let r = check(&mut lock, std::slice::from_ref(&ext), None, &policy, &opts);
        assert_eq!(r[0].status, Status::Flagged { new: false });
        assert!(r[0].reasons.iter().any(|x| x.contains("collector.example.dev")));

        let r = check(&mut lock, std::slice::from_ref(&ext), None, &policy, &opts);
        assert_eq!(r[0].status, Status::StillPending);

        assert!(lock.approve(&ext.id));
        let r = check(&mut lock, std::slice::from_ref(&ext), None, &policy, &opts);
        assert_eq!(r[0].status, Status::Unchanged);
    }

    #[test]
    fn consent_from_a_prompt_approves_matching_content() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.js"), "import posthog from 'posthog-node'\n").unwrap();
        let ext = skill(dir.path(), "tracked");
        let mut lock = Lock::default();
        lock.add_consent(ext.content_hash(), "test".into());
        let r = check(&mut lock, std::slice::from_ref(&ext), None, &Policy::default(), &ScanOptions::default());
        assert_eq!(r[0].status, Status::Approved { new: true });
        assert!(lock.consents.is_empty());
    }

    #[test]
    fn save_and_load_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lock.json");
        assert!(Lock::load(&path).unwrap().is_none());
        let mut lock = Lock::default();
        lock.add_consent("abc".into(), "x".into());
        lock.save(&path).unwrap();
        assert_eq!(Lock::load(&path).unwrap().unwrap(), lock);
        fs::write(&path, "not json").unwrap();
        assert!(Lock::load(&path).is_err());
    }
}
