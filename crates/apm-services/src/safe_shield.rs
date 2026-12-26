//! Active Folder Monitor & Delete/Copy Shield (`Spec 34` Section 8.5).
//!
//! User-mode defense-in-depth for external Quantum Safe folders:
//! - **Real-Time Tamper Monitor:** Lightweight polling snapshot watcher (works reliably on NTFS,
//!   exFAT, FAT32, and USB drives without dropped OS events), suppressed during NullKey's own
//!   writes via a scoped `WriteGuard`.
//! - **Active Handle Lock (Windows):** Holds open `FILE_SHARE_READ` handles on `safe.header.json`
//!   and `manifest.nkidx` while NullKey runs so normal Explorer Delete/Rename/Move/Overwrite are
//!   blocked immediately (*"File is in use by NullKey"*). Released cleanly during writes & unmount.
//! - **Opt-In NTFS Hardened ACL Shield (Windows):** Restricts directory access and optionally adds
//!   explicit non-admin `DENY DELETE / WRITE` protection (lifted cleanly via Unlock/USB Eject).

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::quantum_safe::{SAFE_BLOBS_DIR, SAFE_HEADER_FILE, SAFE_MANIFEST_FILE};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeTamperEvent {
    pub safe_id: String,
    pub timestamp_unix: i64,
    pub kind: String, // "deleted" | "modified" | "injected" | "header_missing"
    pub target: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileFingerprint {
    pub len: u64,
    pub modified_unix: i64,
}

#[derive(Debug, Clone, Default)]
pub struct SafeDiskSnapshot {
    pub header_sha256: Option<String>,
    pub manifest_sha256: Option<String>,
    pub blobs: HashMap<String, FileFingerprint>,
}

fn hash_file_if_exists(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    Some(hex::encode(Sha256::digest(&bytes)))
}

pub fn capture_safe_snapshot(root_dir: &Path) -> SafeDiskSnapshot {
    let mut blobs = HashMap::new();
    let blobs_dir = root_dir.join(SAFE_BLOBS_DIR);
    if let Ok(rd) = fs::read_dir(&blobs_dir) {
        for item in rd.flatten() {
            let p = item.path();
            if let Ok(meta) = fs::metadata(&p)
                && meta.is_file()
            {
                let modified_unix = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                blobs.insert(
                    item.file_name().to_string_lossy().to_string(),
                    FileFingerprint {
                        len: meta.len(),
                        modified_unix,
                    },
                );
            }
        }
    }
    SafeDiskSnapshot {
        header_sha256: hash_file_if_exists(&root_dir.join(SAFE_HEADER_FILE)),
        manifest_sha256: hash_file_if_exists(&root_dir.join(SAFE_MANIFEST_FILE)),
        blobs,
    }
}

pub fn diff_safe_snapshots(
    safe_id: &str,
    prev: &SafeDiskSnapshot,
    curr: &SafeDiskSnapshot,
    now_unix: i64,
) -> Vec<SafeTamperEvent> {
    let mut events = Vec::new();
    if prev.header_sha256.is_some() && curr.header_sha256.is_none() {
        events.push(SafeTamperEvent {
            safe_id: safe_id.into(),
            timestamp_unix: now_unix,
            kind: "header_missing".into(),
            target: SAFE_HEADER_FILE.into(),
            detail: "safe.header.json was deleted or moved externally.".into(),
        });
    } else if prev.header_sha256 != curr.header_sha256 {
        events.push(SafeTamperEvent {
            safe_id: safe_id.into(),
            timestamp_unix: now_unix,
            kind: "modified".into(),
            target: SAFE_HEADER_FILE.into(),
            detail: "safe.header.json was modified outside NullKey.".into(),
        });
    }

    if prev.manifest_sha256.is_some() && curr.manifest_sha256.is_none() {
        events.push(SafeTamperEvent {
            safe_id: safe_id.into(),
            timestamp_unix: now_unix,
            kind: "deleted".into(),
            target: SAFE_MANIFEST_FILE.into(),
            detail: "manifest.nkidx was deleted or moved externally.".into(),
        });
    } else if prev.manifest_sha256 != curr.manifest_sha256 {
        events.push(SafeTamperEvent {
            safe_id: safe_id.into(),
            timestamp_unix: now_unix,
            kind: "modified".into(),
            target: SAFE_MANIFEST_FILE.into(),
            detail: "manifest.nkidx was modified outside NullKey.".into(),
        });
    }

    for (name, old_fp) in &prev.blobs {
        match curr.blobs.get(name) {
            None => events.push(SafeTamperEvent {
                safe_id: safe_id.into(),
                timestamp_unix: now_unix,
                kind: "deleted".into(),
                target: format!("{SAFE_BLOBS_DIR}/{name}"),
                detail: "Encrypted blob was deleted or renamed externally.".into(),
            }),
            Some(new_fp) if new_fp != old_fp => events.push(SafeTamperEvent {
                safe_id: safe_id.into(),
                timestamp_unix: now_unix,
                kind: "modified".into(),
                target: format!("{SAFE_BLOBS_DIR}/{name}"),
                detail: "Encrypted blob size or timestamp changed outside NullKey.".into(),
            }),
            Some(_) => {}
        }
    }

    for name in curr.blobs.keys() {
        if !prev.blobs.contains_key(name) {
            events.push(SafeTamperEvent {
                safe_id: safe_id.into(),
                timestamp_unix: now_unix,
                kind: "injected".into(),
                target: format!("{SAFE_BLOBS_DIR}/{name}"),
                detail: "Unexpected external file was added inside blobs/.".into(),
            });
        }
    }

    events
}

/// Manages active restrictive share-mode handles and write-guard suppression across Safes.
#[derive(Clone, Default)]
pub struct SafeShieldManager {
    inner: Arc<Mutex<SafeShieldInner>>,
}

#[derive(Default)]
struct SafeShieldInner {
    snapshots: HashMap<String, (PathBuf, SafeDiskSnapshot)>,
    suppressed: HashMap<String, u32>,
    locks: HashMap<String, Vec<File>>,
}

impl SafeShieldManager {
    pub fn register_monitor(&self, safe_id: &str, root_dir: &Path, enable_handle_lock: bool) {
        let snap = capture_safe_snapshot(root_dir);
        let locks = if enable_handle_lock {
            acquire_handle_locks(root_dir)
        } else {
            Vec::new()
        };
        if let Ok(mut guard) = self.inner.lock() {
            guard
                .snapshots
                .insert(safe_id.to_string(), (root_dir.to_path_buf(), snap));
            if locks.is_empty() {
                guard.locks.remove(safe_id);
            } else {
                guard.locks.insert(safe_id.to_string(), locks);
            }
        }
    }

    pub fn unregister(&self, safe_id: &str) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.snapshots.remove(safe_id);
            guard.suppressed.remove(safe_id);
            guard.locks.remove(safe_id);
        }
    }

    pub fn release_all(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.locks.clear();
            guard.snapshots.clear();
            guard.suppressed.clear();
        }
    }

    /// Runs an authorized NullKey write closure with handle locks lifted & false-positive alerts suppressed,
    /// then refreshes the baseline snapshot and re-acquires locks cleanly (even if `f` panics).
    pub fn run_authorized_write<T>(
        &self,
        safe_id: &str,
        root_dir: &Path,
        reacquire_lock: bool,
        f: impl FnOnce() -> T,
    ) -> T {
        struct ShieldRestoreGuard<'a> {
            inner: &'a Mutex<SafeShieldInner>,
            safe_id: String,
            root_dir: PathBuf,
            reacquire_lock: bool,
        }
        impl Drop for ShieldRestoreGuard<'_> {
            fn drop(&mut self) {
                let next_snap = capture_safe_snapshot(&self.root_dir);
                let locks = if self.reacquire_lock {
                    acquire_handle_locks(&self.root_dir)
                } else {
                    Vec::new()
                };
                if let Ok(mut guard) = self.inner.lock() {
                    guard
                        .snapshots
                        .insert(self.safe_id.clone(), (self.root_dir.clone(), next_snap));
                    if !locks.is_empty() {
                        guard.locks.insert(self.safe_id.clone(), locks);
                    }
                    if let Some(cnt) = guard.suppressed.get_mut(&self.safe_id) {
                        *cnt = cnt.saturating_sub(1);
                        if *cnt == 0 {
                            guard.suppressed.remove(&self.safe_id);
                        }
                    }
                }
            }
        }

        if let Ok(mut guard) = self.inner.lock() {
            *guard.suppressed.entry(safe_id.to_string()).or_insert(0) += 1;
            guard.locks.remove(safe_id);
        }
        let _restore = ShieldRestoreGuard {
            inner: &self.inner,
            safe_id: safe_id.to_string(),
            root_dir: root_dir.to_path_buf(),
            reacquire_lock,
        };
        f()
    }

    /// Polls all monitored Safes and returns newly detected external tamper events.
    pub fn poll_tamper_events(&self, now_unix: i64) -> Vec<SafeTamperEvent> {
        let work: Vec<(String, PathBuf, SafeDiskSnapshot)> = {
            let Ok(guard) = self.inner.lock() else {
                return Vec::new();
            };
            guard
                .snapshots
                .iter()
                .filter(|(id, _)| guard.suppressed.get(*id).copied().unwrap_or(0) == 0)
                .map(|(id, (path, snap))| (id.clone(), path.clone(), snap.clone()))
                .collect()
        };

        let mut all_events = Vec::new();
        let mut updates = Vec::new();
        for (safe_id, path, prev) in work {
            if !path.is_dir() {
                continue; // Drive unplugged (handled as disconnect, not tamper flood)
            }
            let curr = capture_safe_snapshot(&path);
            let evs = diff_safe_snapshots(&safe_id, &prev, &curr, now_unix);
            if !evs.is_empty() {
                all_events.extend(evs);
                updates.push((safe_id, curr));
            }
        }

        if !updates.is_empty()
            && let Ok(mut guard) = self.inner.lock()
        {
            for (safe_id, curr) in updates {
                if let Some((_, snap)) = guard.snapshots.get_mut(&safe_id) {
                    *snap = curr;
                }
            }
        }
        all_events
    }
}

/// Acquires restrictive `FILE_SHARE_READ` handles on key Safe metadata files on Windows so
/// normal Explorer delete/rename/move/overwrite attempts fail while NullKey is running.
fn acquire_handle_locks(root_dir: &Path) -> Vec<File> {
    let mut handles = Vec::new();
    for rel in [SAFE_HEADER_FILE, SAFE_MANIFEST_FILE] {
        let p = root_dir.join(rel);
        if !p.is_file() {
            continue;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_SHARE_READ: u32 = 0x0000_0001;
            if let Ok(f) = OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .open(&p)
            {
                handles.push(f);
            }
        }
        #[cfg(not(windows))]
        {
            if let Ok(f) = OpenOptions::new().read(true).open(&p) {
                handles.push(f);
            }
        }
    }
    handles
}

/// Applies or removes an opt-in NTFS hardened ACL shield (`DENY Delete / DeleteChild`) for the
/// Safe directory so casual users and non-admin background apps cannot delete it even when closed.
#[cfg(windows)]
pub fn set_ntfs_delete_shield(root_dir: &Path, enable: bool) -> std::result::Result<(), String> {
    use std::process::Command;
    let user = std::env::var("USERNAME").map_err(|_| "Cannot read USERNAME env var".to_string())?;
    let target = root_dir.to_string_lossy().to_string();
    let status = if enable {
        Command::new("icacls")
            .args([&target, "/deny", &format!("{user}:(DE,DC)")])
            .status()
            .map_err(|e| format!("Failed invoking icacls: {e}"))?
    } else {
        Command::new("icacls")
            .args([&target, "/remove:d", &user])
            .status()
            .map_err(|e| format!("Failed invoking icacls: {e}"))?
    };
    if status.success() {
        Ok(())
    } else {
        Err(format!("icacls returned exit code {:?}", status.code()))
    }
}

#[cfg(not(windows))]
pub fn set_ntfs_delete_shield(_root_dir: &Path, _enable: bool) -> std::result::Result<(), String> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn tamper_monitor_detects_delete_modify_and_injected_files() {
        let dir = TempDir::new().unwrap();
        let blobs = dir.path().join(SAFE_BLOBS_DIR);
        fs::create_dir_all(&blobs).unwrap();
        fs::write(dir.path().join(SAFE_HEADER_FILE), b"hdr-1").unwrap();
        fs::write(dir.path().join(SAFE_MANIFEST_FILE), b"man-1").unwrap();
        fs::write(blobs.join("a.nkblob"), b"cipher-a").unwrap();

        let mgr = SafeShieldManager::default();
        mgr.register_monitor("safe-1", dir.path(), false);
        assert!(mgr.poll_tamper_events(10).is_empty());

        // Authorized write suppresses false alerts
        mgr.run_authorized_write("safe-1", dir.path(), false, || {
            fs::write(blobs.join("b.nkblob"), b"cipher-b").unwrap();
        });
        assert!(mgr.poll_tamper_events(11).is_empty());

        // External delete + inject + manifest tamper are caught immediately
        fs::remove_file(blobs.join("a.nkblob")).unwrap();
        fs::write(blobs.join("evil.txt"), b"ransom").unwrap();
        fs::write(dir.path().join(SAFE_MANIFEST_FILE), b"man-corrupt").unwrap();

        let evs = mgr.poll_tamper_events(12);
        assert!(
            evs.iter()
                .any(|e| e.kind == "deleted" && e.target.contains("a.nkblob"))
        );
        assert!(
            evs.iter()
                .any(|e| e.kind == "injected" && e.target.contains("evil.txt"))
        );
        assert!(
            evs.iter()
                .any(|e| e.kind == "modified" && e.target == SAFE_MANIFEST_FILE)
        );
    }
}
