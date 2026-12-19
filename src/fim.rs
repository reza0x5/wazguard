use crate::alert::{Msg, fim_alert};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::Duration;

const RULE_ADDED: u32 = 2001;
const RULE_MODIFIED: u32 = 2002;
const RULE_REMOVED: u32 = 2003;

pub enum ChangeKind {
    Added,
    Modified,
    Removed,
}

pub struct Change {
    pub path: PathBuf,
    pub kind: ChangeKind,
    pub detail: String,
}

/// Baseline once, then report added/modified/removed files every interval.
pub fn run(paths: Vec<PathBuf>, interval: Duration, max_files: usize, tx: Sender<Msg>) {
    let mut known = match scan(&paths, max_files) {
        Ok(map) => map,
        Err(e) => {
            eprintln!("fim: baseline scan failed: {e}");
            HashMap::new()
        }
    };
    if known.len() >= max_files {
        eprintln!("fim: max_files ({max_files}) reached, deeper paths are not monitored");
    }
    loop {
        thread::sleep(interval);
        let current = match scan(&paths, max_files) {
            Ok(map) => map,
            Err(e) => {
                eprintln!("fim: scan failed: {e}");
                continue;
            }
        };
        for change in diff(&known, &current) {
            let (severity, rule_id, name) = match change.kind {
                ChangeKind::Added => (7, RULE_ADDED, "File added to monitored path"),
                ChangeKind::Modified => (9, RULE_MODIFIED, "File modified in monitored path"),
                ChangeKind::Removed => (5, RULE_REMOVED, "File removed from monitored path"),
            };
            let alert = fim_alert(severity, rule_id, name, &change.path, change.detail);
            if tx.send(Msg::Alert(alert)).is_err() {
                return; // receiver gone, shut down
            }
        }
        known = current;
    }
}

/// Recursively hash regular files. Symlinks are skipped so a link cannot make
/// the scan escape the configured roots.
pub fn scan(roots: &[PathBuf], max_files: usize) -> io::Result<HashMap<PathBuf, String>> {
    let mut out = HashMap::new();
    let mut stack: Vec<PathBuf> = roots.to_vec();
    while let Some(path) = stack.pop() {
        if out.len() >= max_files {
            break;
        }
        let Ok(md) = fs::symlink_metadata(&path) else {
            continue;
        };
        if md.file_type().is_symlink() {
            continue;
        }
        if md.is_dir() {
            if let Ok(entries) = fs::read_dir(&path) {
                // Sorted so a max_files-capped scan visits the same subset on
                // every run instead of reporting random adds/removes.
                let mut kids: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
                kids.sort();
                kids.reverse();
                stack.extend(kids);
            }
        } else if md.is_file()
            && let Ok(hash) = hash_file(&path)
        {
            out.insert(path, hash);
        }
    }
    Ok(out)
}

pub fn diff(old: &HashMap<PathBuf, String>, new: &HashMap<PathBuf, String>) -> Vec<Change> {
    let mut changes = Vec::new();
    for (path, hash) in new {
        match old.get(path) {
            None => changes.push(Change {
                path: path.clone(),
                kind: ChangeKind::Added,
                detail: format!("sha256 {}", &hash[..16]),
            }),
            Some(old_hash) if old_hash != hash => changes.push(Change {
                path: path.clone(),
                kind: ChangeKind::Modified,
                detail: format!("sha256 {} -> {}", &old_hash[..16], &hash[..16]),
            }),
            Some(_) => {}
        }
    }
    for path in old.keys() {
        if !new.contains_key(path) {
            changes.push(Change {
                path: path.clone(),
                kind: ChangeKind::Removed,
                detail: "no longer present".into(),
            });
        }
    }
    // HashMap order is random; sort so output is stable and diffable.
    changes.sort_by(|a, b| a.path.cmp(&b.path));
    changes
}

fn hash_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    io::copy(&mut file, &mut hasher)?;
    Ok(hex(&hasher.finalize()))
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("wazguard-fim-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn scan_and_diff_detects_all_change_kinds() {
        let dir = temp_dir("diff");
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("keep.txt"), "same").unwrap();
        fs::write(dir.join("change.txt"), "v1").unwrap();
        fs::write(dir.join("gone.txt"), "bye").unwrap();
        fs::write(dir.join("sub/nested.txt"), "deep").unwrap();

        let before = scan(std::slice::from_ref(&dir), 100).unwrap();
        assert_eq!(before.len(), 4);

        fs::write(dir.join("change.txt"), "v2").unwrap();
        fs::remove_file(dir.join("gone.txt")).unwrap();
        fs::write(dir.join("new.txt"), "hi").unwrap();

        let after = scan(std::slice::from_ref(&dir), 100).unwrap();
        let changes = diff(&before, &after);
        let kinds: Vec<(String, &str)> = changes
            .iter()
            .map(|c| {
                let kind = match c.kind {
                    ChangeKind::Added => "added",
                    ChangeKind::Modified => "modified",
                    ChangeKind::Removed => "removed",
                };
                (
                    c.path.file_name().unwrap().to_string_lossy().to_string(),
                    kind,
                )
            })
            .collect();
        assert_eq!(
            kinds,
            vec![
                ("change.txt".to_string(), "modified"),
                ("gone.txt".to_string(), "removed"),
                ("new.txt".to_string(), "added"),
            ]
        );
    }

    #[test]
    fn unchanged_tree_produces_no_changes() {
        let dir = temp_dir("stable");
        fs::write(dir.join("a.txt"), "a").unwrap();
        let before = scan(std::slice::from_ref(&dir), 100).unwrap();
        let after = scan(std::slice::from_ref(&dir), 100).unwrap();
        assert!(diff(&before, &after).is_empty());
    }

    #[test]
    fn max_files_caps_the_scan() {
        let dir = temp_dir("cap");
        for i in 0..10 {
            fs::write(dir.join(format!("f{i}.txt")), "x").unwrap();
        }
        let map = scan(&[dir], 3).unwrap();
        assert_eq!(map.len(), 3);
    }
}
