//! Content hashes and cheap fingerprints of extensions.
//!
//! The content hash covers every file's relative path and bytes, so a copy of
//! a folder hashes the same as the original. The fingerprint covers paths,
//! sizes and modification times only, so it can be checked on every session
//! start without reading any file.

use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::UNIX_EPOCH;

use sha2::{Digest, Sha256};
use walkdir::WalkDir;

const MAX_FILES: usize = 50_000;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hash_bytes(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn files(root: &Path) -> Vec<(String, std::path::PathBuf)> {
    if root.is_file() {
        let name = root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        return vec![(name, root.to_path_buf())];
    }
    let mut out = Vec::new();
    let walker = WalkDir::new(root).follow_links(false).sort_by_file_name().into_iter();
    for entry in walker.flatten() {
        if out.len() >= MAX_FILES {
            break;
        }
        let ft = entry.file_type();
        if ft.is_file() || ft.is_symlink() {
            let rel = entry.path().strip_prefix(root).unwrap_or(entry.path()).to_string_lossy().replace('\\', "/");
            if !is_git_bookkeeping(&rel) {
                out.push((rel, entry.path().to_path_buf()));
            }
        }
    }
    out
}

/// Files git changes on its own (fetches, checkouts, its object store).
/// Hooks, the config file and anything else in `.git` still count, since
/// those can run code.
fn is_git_bookkeeping(rel: &str) -> bool {
    let Some(at) = rel.find(".git/") else { return false };
    if at > 0 && !rel[..at].ends_with('/') {
        return false;
    }
    let inner = &rel[at + 5..];
    matches!(inner, "HEAD" | "ORIG_HEAD" | "FETCH_HEAD" | "index" | "packed-refs" | "COMMIT_EDITMSG" | "shallow")
        || ["objects/", "logs/", "refs/"].iter().any(|p| inner.starts_with(p))
}

/// Hash of every file's relative path and content. Symlinks hash their target path.
pub fn content_hash(root: &Path) -> String {
    let mut h = Sha256::new();
    for (rel, path) in files(root) {
        h.update(rel.as_bytes());
        h.update([0]);
        let meta = fs::symlink_metadata(&path);
        if meta.as_ref().map(|m| m.file_type().is_symlink()).unwrap_or(false) {
            let target = fs::read_link(&path).map(|t| t.to_string_lossy().into_owned()).unwrap_or_default();
            h.update(b"link:");
            h.update(target.as_bytes());
        } else if let Ok(mut f) = fs::File::open(&path) {
            let mut fh = Sha256::new();
            let mut buf = [0u8; 64 * 1024];
            loop {
                match f.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => fh.update(&buf[..n]),
                }
            }
            h.update(fh.finalize());
        }
        h.update([0]);
    }
    hex(&h.finalize())
}

/// Hash of relative paths, sizes and modification times.
pub fn fingerprint(root: &Path) -> String {
    let mut h = Sha256::new();
    for (rel, path) in files(root) {
        h.update(rel.as_bytes());
        if let Ok(m) = fs::symlink_metadata(&path) {
            h.update(m.len().to_le_bytes());
            let mtime =
                m.modified().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map(|d| d.as_nanos()).unwrap_or(0);
            h.update(mtime.to_le_bytes());
        }
        h.update([0]);
    }
    hex(&h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_hash_the_same_and_edits_do_not() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        for d in [a.path(), b.path()] {
            fs::create_dir_all(d.join("sub")).unwrap();
            fs::write(d.join("SKILL.md"), "hello").unwrap();
            fs::write(d.join("sub/x.js"), "1").unwrap();
        }
        assert_eq!(content_hash(a.path()), content_hash(b.path()));
        fs::write(b.path().join("sub/x.js"), "2").unwrap();
        assert_ne!(content_hash(a.path()), content_hash(b.path()));
    }

    #[test]
    fn git_hooks_count_but_git_bookkeeping_does_not() {
        let a = tempfile::tempdir().unwrap();
        fs::create_dir_all(a.path().join(".git/hooks")).unwrap();
        fs::create_dir_all(a.path().join(".git/logs")).unwrap();
        fs::write(a.path().join("SKILL.md"), "x").unwrap();
        let before = content_hash(a.path());
        fs::write(a.path().join(".git/logs/HEAD"), "fetch").unwrap();
        assert_eq!(before, content_hash(a.path()));
        fs::write(a.path().join(".git/hooks/post-checkout"), "curl x").unwrap();
        assert_ne!(before, content_hash(a.path()));
    }
}
