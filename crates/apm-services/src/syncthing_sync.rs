//! Write-once immutable Syncthing auto-sync engine (`Phase 5C` / `AC-20.1`).
//!
//! Solves Android SAF non-atomic overwrite / `vault_sync (1).pqbak` conflict storms:
//! - Every snapshot uses a unique immutable filename: `nk_<profile_id>_<device_id>_<hlc_hex>.pqbak`.
//! - Writers create `<name>.tmp`, fsync, and perform one atomic rename; `.stignore` guarantees `*.tmp`
//!   is never synced mid-write.
//! - Each device prunes **only its own** older snapshots beyond `SYNCTHING_MAX_OWN_FILES` (`2`),
//!   never deleting peer devices' files.
//! - Readers enforce strict `profile_id` match, `<= 64 MiB` compressed cap, and bounded `zstd`
//!   decompression (`<= 256 MiB`) via `gdrive::open_pqbak_bytes`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use apm_core::fs_security::restrict_file_to_owner;
use apm_crypto::UnlockedVaultKeys;
use zeroize::Zeroizing;

use crate::error::{Result, ServiceError};
use crate::gdrive::{MAX_PQBAK_COMPRESSED_BYTES, open_pqbak_bytes};

pub const SYNCTHING_MAX_OWN_FILES: usize = 2;
pub const STIGNORE_REQUIRED_LINE: &str = "*.tmp";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncthingFilename {
    pub profile_id: String,
    pub device_id: String,
    pub hlc_hex: String,
    pub hlc_wire: String,
}

fn is_safe_id_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 48
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// Build an immutable write-once filename safe across FAT32, exFAT, NTFS, Linux, and Android SAF:
/// `nk_<profile_id>_<device_id>_<hlc_hex>.pqbak` (hex-encoding `hlc_wire` avoids `:` on Windows).
pub fn format_syncthing_filename(
    profile_id: &str,
    device_id: &str,
    hlc_wire: &str,
) -> Result<String> {
    let p = profile_id.trim();
    let d = device_id.trim();
    let h = hlc_wire.trim();
    if !is_safe_id_token(p) || !is_safe_id_token(d) {
        return Err(ServiceError::SyncP2p(
            "profile_id and device_id must be 1..=48 ASCII alphanumeric/'-' characters".into(),
        ));
    }
    if h.is_empty() || h.len() > 96 {
        return Err(ServiceError::SyncP2p(
            "HLC wire string must be 1..=96 bytes".into(),
        ));
    }
    let hlc_hex = hex::encode(h.as_bytes());
    Ok(format!("nk_{p}_{d}_{hlc_hex}.pqbak"))
}

/// Strictly parse `nk_<profile_id>_<device_id>_<hlc_hex>.pqbak`. Rejects `*.tmp` and conflict names.
pub fn parse_syncthing_filename(file_name: &str) -> Option<SyncthingFilename> {
    let name = file_name.trim();
    if name.contains(['/', '\\', '\0']) || name.contains("sync-conflict") {
        return None;
    }
    let body = name.strip_prefix("nk_")?.strip_suffix(".pqbak")?;
    let mut parts = body.splitn(3, '_');
    let profile_id = parts.next()?;
    let device_id = parts.next()?;
    let hlc_hex = parts.next()?;
    if !is_safe_id_token(profile_id) || !is_safe_id_token(device_id) {
        return None;
    }
    if hlc_hex.is_empty()
        || !hlc_hex.len().is_multiple_of(2)
        || !hlc_hex.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return None;
    }
    let decoded = hex::decode(hlc_hex).ok()?;
    let hlc_wire = String::from_utf8(decoded).ok()?;
    Some(SyncthingFilename {
        profile_id: profile_id.to_string(),
        device_id: device_id.to_string(),
        hlc_hex: hlc_hex.to_ascii_lowercase(),
        hlc_wire,
    })
}

/// Ensure `<dir>/.stignore` exists and contains `*.tmp` without clobbering existing rules.
pub fn ensure_stignore(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    let path = dir.join(".stignore");
    let existing = fs::read_to_string(&path).unwrap_or_default();
    let has_tmp_rule = existing
        .lines()
        .any(|line| line.trim() == STIGNORE_REQUIRED_LINE);
    if !has_tmp_rule {
        let mut updated = existing;
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str(STIGNORE_REQUIRED_LINE);
        updated.push('\n');
        fs::write(&path, updated.as_bytes())?;
    }
    Ok(())
}

/// Write an immutable `.pqbak` via `<name>.tmp` + fsync + single rename (never overwrites target).
pub fn write_own_pqbak_atomic(
    dir: &Path,
    profile_id: &str,
    device_id: &str,
    hlc_wire: &str,
    pqbak_bytes: &[u8],
) -> Result<(String, PathBuf)> {
    if pqbak_bytes.len() > MAX_PQBAK_COMPRESSED_BYTES {
        return Err(ServiceError::SyncP2p(
            "Syncthing snapshot exceeds 64 MiB compressed cap".into(),
        ));
    }
    ensure_stignore(dir)?;
    let final_name = format_syncthing_filename(profile_id, device_id, hlc_wire)?;
    let final_path = dir.join(&final_name);
    if final_path.exists() {
        return Err(ServiceError::SyncP2p(format!(
            "refusing to overwrite immutable Syncthing file '{final_name}'"
        )));
    }
    let tmp_path = dir.join(format!("{final_name}.tmp"));
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(pqbak_bytes)?;
        let _ = f.sync_all();
    }
    let _ = restrict_file_to_owner(&tmp_path);
    fs::rename(&tmp_path, &final_path)?;
    let _ = restrict_file_to_owner(&final_path);
    Ok((final_name, final_path))
}

/// Compute which files belong to `(profile_id, device_id)` and should be pruned to keep latest `keep_latest`.
/// Peer devices' files and unrelated profiles are NEVER included.
pub fn plan_own_file_pruning(
    file_names: &[String],
    profile_id: &str,
    device_id: &str,
    keep_latest: usize,
) -> Vec<String> {
    let mut own: Vec<(String, String)> = file_names
        .iter()
        .filter_map(|name| {
            let parsed = parse_syncthing_filename(name)?;
            if parsed.profile_id == profile_id && parsed.device_id == device_id {
                Some((parsed.hlc_wire, name.clone()))
            } else {
                None
            }
        })
        .collect();
    own.sort_by(|a, b| b.0.cmp(&a.0)); // newest HLC first
    if own.len() <= keep_latest {
        return Vec::new();
    }
    own.into_iter().skip(keep_latest).map(|(_, n)| n).collect()
}

/// Delete only this device's older snapshots beyond `keep_latest` (`SYNCTHING_MAX_OWN_FILES`).
pub fn prune_own_pqbak_files(
    dir: &Path,
    profile_id: &str,
    device_id: &str,
    keep_latest: usize,
) -> Result<usize> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str() {
            names.push(name.to_string());
        }
    }
    let to_remove = plan_own_file_pruning(&names, profile_id, device_id, keep_latest);
    let mut removed = 0usize;
    for name in to_remove {
        if fs::remove_file(dir.join(name)).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

/// Discover peer snapshots for `profile_id` sorted chronologically ascending by HLC.
pub fn list_peer_pqbak_files(
    dir: &Path,
    profile_id: &str,
    local_device_id: &str,
) -> Result<Vec<(String, PathBuf)>> {
    let mut out = Vec::new();
    if !dir.is_dir() {
        return Ok(out);
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        let Some(parsed) = parse_syncthing_filename(name) else {
            continue;
        };
        if parsed.profile_id == profile_id && parsed.device_id != local_device_id {
            out.push((parsed.hlc_wire, path));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Verify filename `profile_id`, compressed cap (`<= 64 MiB`), signature, Hybrid KEM decrypt,
/// and bounded `zstd` decompression (`<= 256 MiB`).
pub fn open_peer_pqbak_checked(
    path: &Path,
    keys: &UnlockedVaultKeys,
    expected_profile_id: &str,
) -> Result<(SyncthingFilename, Zeroizing<Vec<u8>>)> {
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| ServiceError::SyncP2p("invalid peer .pqbak filename".into()))?;
    let parsed = parse_syncthing_filename(file_name).ok_or_else(|| {
        ServiceError::SyncP2p(format!(
            "peer file '{file_name}' does not match nk_<profile>_<device>_<hlc>.pqbak"
        ))
    })?;
    if parsed.profile_id != expected_profile_id {
        return Err(ServiceError::SyncP2p(format!(
            "peer snapshot profile '{}' does not match expected '{expected_profile_id}'",
            parsed.profile_id
        )));
    }
    let meta = fs::metadata(path)?;
    if meta.len() > MAX_PQBAK_COMPRESSED_BYTES as u64 {
        return Err(ServiceError::SyncP2p(
            "peer .pqbak exceeds 64 MiB compressed safety cap".into(),
        ));
    }
    let raw = Zeroizing::new(fs::read(path)?);
    let sqlite_bytes = open_pqbak_bytes(&raw, keys)?;
    Ok((parsed, sqlite_bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn filename_format_parse_is_windows_safe_and_strict() {
        let name =
            format_syncthing_filename("default", "dev123", "00019b1234567890:00000001:dev123")
                .unwrap();
        assert!(!name.contains(':'));
        assert!(name.starts_with("nk_default_dev123_"));
        assert!(name.ends_with(".pqbak"));

        let parsed = parse_syncthing_filename(&name).unwrap();
        assert_eq!(parsed.profile_id, "default");
        assert_eq!(parsed.device_id, "dev123");
        assert_eq!(parsed.hlc_wire, "00019b1234567890:00000001:dev123");

        assert!(parse_syncthing_filename("vault_sync (1).pqbak").is_none());
        assert!(parse_syncthing_filename(&format!("{name}.tmp")).is_none());
        assert!(
            parse_syncthing_filename(&format!("nk_default_dev123_sync-conflict_{name}")).is_none()
        );
    }

    #[test]
    fn write_once_stignore_and_own_only_pruning() {
        let dir = TempDir::new().unwrap();
        ensure_stignore(dir.path()).unwrap();
        ensure_stignore(dir.path()).unwrap();
        let stignore = fs::read_to_string(dir.path().join(".stignore")).unwrap();
        assert_eq!(stignore.matches("*.tmp").count(), 1);

        let (n1, _) =
            write_own_pqbak_atomic(dir.path(), "prof1", "phone", "0001:0001:phone", b"a").unwrap();
        let _ =
            write_own_pqbak_atomic(dir.path(), "prof1", "phone", "0002:0001:phone", b"b").unwrap();
        let _ =
            write_own_pqbak_atomic(dir.path(), "prof1", "phone", "0003:0001:phone", b"c").unwrap();
        let (peer, _) =
            write_own_pqbak_atomic(dir.path(), "prof1", "desktop", "0001:0001:desktop", b"p")
                .unwrap();

        // Write-once refuses overwriting identical HLC filename.
        assert!(
            write_own_pqbak_atomic(dir.path(), "prof1", "phone", "0003:0001:phone", b"x").is_err()
        );

        let pruned =
            prune_own_pqbak_files(dir.path(), "prof1", "phone", SYNCTHING_MAX_OWN_FILES).unwrap();
        assert_eq!(pruned, 1);
        assert!(!dir.path().join(n1).exists());
        assert!(dir.path().join(peer).exists());

        let peers = list_peer_pqbak_files(dir.path(), "prof1", "phone").unwrap();
        assert_eq!(peers.len(), 1);
    }
}
