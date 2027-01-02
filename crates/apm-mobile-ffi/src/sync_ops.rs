//! `M4 / Phase 4` zero-cloud LAN P2P sync (`nk-lan-p2p v2`) and 1-way `.pqbak` backup/restore.
//!
//! Security properties:
//! - Strictly validates every LAN host IP literal via `validate_lan_host_ip` (no DNS, loopback,
//!   link-local, public, or IPv4-mapped IPv6 addresses).
//! - Staged bootstrap isolates incoming DB + `pepper.key` + ephemeral device signing key inside
//!   `.bootstrap_staging/<uuid>/` (`0600`) until `commit_bootstrap` proves the user knows the
//!   Master Password of the received vault; `discard_bootstrap` zero-overwrites secret files.
//! - `resync_psk` and the mobile device's `HybridSigningKeypair` are sealed under `VaultDEK` via
//!   `XChaCha20-Poly1305` with domain-separated AADs (`nk/v3/paired-resync-psk`,
//!   `nk/v3/p2p-device-signing-sk`).
//! - Paired repeat sync fails closed if a peer is missing or marked `revoked = 1`.
//! - `.pqbak` export/import re-authenticates Master Password, blocks duress sessions, caps input
//!   at `MAX_PQBAK_COMPRESSED_BYTES`, and writes atomically with owner-only permissions.

use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use apm_core::audit_log::append_sealed_audit_event;
use apm_core::auth::VaultSession;
use apm_core::config::AppConfig;
use apm_core::db::Database;
use apm_core::fs_security::{replace_file_safely, restrict_file_to_owner};
use apm_core::local_state::{LocalStateDb, PairedDeviceRecord};
use apm_core::sync_delta::{
    Hlc, SYNC_SCHEMA_VERSION, list_trashed_entries, migrate_db_to_v3_sync_schema,
};
use apm_core::sync_merge::{VaultDeltaBundle, apply_delta_bundle, export_delta_bundle};
use apm_crypto::aead::{xchacha_decrypt, xchacha_encrypt};
use apm_crypto::pqc::HybridSigningKeypair;
use apm_services::gdrive::{
    MAX_PQBAK_COMPRESSED_BYTES, MAX_PQBAK_DECOMPRESSED_BYTES, create_pqbak_bytes,
    restore_vault_from_pqbak_bytes,
};
use apm_services::sync_p2p::{
    BootstrapSecrets, PRE_AEAD_TIMEOUT, QrSyncPayload, SyncCommitEnd, SyncMode,
    run_client_handshake, validate_lan_host_ip,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::time::timeout;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::lifecycle_ops::{config_for_profile, ensure_profile_entry};
use crate::types::{
    BootstrapResultView, MobileError, PairedDeviceView, PqbakMergeResult, SyncOverviewView,
    SyncSummary,
};

const AAD_RESYNC_PSK: &[u8] = b"nk/v3/paired-resync-psk";
const AAD_P2P_SIGNING_SK: &[u8] = b"nk/v3/p2p-device-signing-sk";
const SETTING_PENDING_TWOFA_DOWNGRADE: &str = "pending_twofa_downgrade";
const STAGING_DIR_NAME: &str = ".bootstrap_staging";
const P2P_KEYS_DIR_NAME: &str = "p2p_keys";
const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";
const SYNC_FRAME_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_SNAPSHOT_CHUNKS: u64 = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotChunk {
    seq: u64,
    eof: bool,
    data_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StagedPeerMeta {
    profile_id: String,
    profile_name: String,
    device_label: String,
    desktop_device_id: String,
    server_fp_sha3: String,
    server_mldsa65_vk: Vec<u8>,
    server_ed25519_vk: [u8; 32],
    resync_psk: [u8; 32],
    min_desktop_proto_ver: u32,
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn secret_utf8(bytes: Vec<u8>) -> Result<Zeroizing<String>, MobileError> {
    let raw = Zeroizing::new(bytes);
    let s = std::str::from_utf8(&raw).map_err(|_| MobileError::InvalidInput {
        msg: "secret bytes must be valid UTF-8".into(),
    })?;
    Ok(Zeroizing::new(s.to_string()))
}

fn require_real_pw(
    session: &VaultSession,
    pw_bytes: Vec<u8>,
) -> Result<Zeroizing<String>, MobileError> {
    let pw = secret_utf8(pw_bytes)?;
    if session.is_duress || !session.verify_master_password(&pw)? {
        return Err(MobileError::AuthFailed {
            msg: "current master password is incorrect".into(),
        });
    }
    Ok(pw)
}

fn sanitize_profile_id(profile_id: &str) -> Result<String, MobileError> {
    let clean = profile_id.trim();
    if clean.is_empty()
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(MobileError::InvalidInput {
            msg: "profile_id must be alphanumeric, '_' or '-'".into(),
        });
    }
    Ok(clean.to_string())
}

fn staging_dir_for(app_root: &Path, staging_id: &str) -> Result<PathBuf, MobileError> {
    let parsed = Uuid::parse_str(staging_id.trim()).map_err(|_| MobileError::InvalidInput {
        msg: "invalid bootstrap staging_id".into(),
    })?;
    Ok(app_root.join(STAGING_DIR_NAME).join(parsed.to_string()))
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), MobileError> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| MobileError::Internal {
            msg: format!("failed creating parent dir: {e}"),
        })?;
    }
    let tmp = PathBuf::from(format!("{}.tmp.{}", path.display(), Uuid::new_v4()));
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(|e| MobileError::Internal {
            msg: format!("failed creating temp file: {e}"),
        })?;
        f.write_all(bytes).map_err(|e| MobileError::Internal {
            msg: format!("failed writing temp file: {e}"),
        })?;
        let _ = f.sync_all();
    }
    let _ = restrict_file_to_owner(&tmp);
    replace_file_safely(&tmp, path).map_err(|e| MobileError::Internal {
        msg: format!("failed replacing target file: {e}"),
    })?;
    Ok(())
}

fn wipe_and_remove_file(path: &Path) {
    if let Ok(meta) = std::fs::metadata(path) {
        let len = meta.len().min(1024 * 1024) as usize;
        if len > 0
            && let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(path)
        {
            let zeros = vec![0u8; len];
            let _ = f.write_all(&zeros);
            let _ = f.sync_all();
        }
    }
    let _ = std::fs::remove_file(path);
}

fn seal_resync_psk(dek: &[u8; 32], psk: &[u8; 32]) -> Result<Vec<u8>, MobileError> {
    Ok(xchacha_encrypt(dek, psk, AAD_RESYNC_PSK)?)
}

fn open_resync_psk(dek: &[u8; 32], enc: &[u8]) -> Result<Zeroizing<[u8; 32]>, MobileError> {
    let pt = xchacha_decrypt(dek, enc, AAD_RESYNC_PSK)?;
    if pt.len() != 32 {
        return Err(MobileError::SyncFailed {
            msg: "stored resync PSK has invalid length".into(),
        });
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&pt);
    Ok(out)
}

fn p2p_signing_key_path(app_root: &Path, profile_id: &str) -> Result<PathBuf, MobileError> {
    let clean = sanitize_profile_id(profile_id)?;
    Ok(app_root
        .join(P2P_KEYS_DIR_NAME)
        .join(format!("{clean}.sk.enc")))
}

fn save_device_signing_key(
    app_root: &Path,
    profile_id: &str,
    dek: &[u8; 32],
    kp: &HybridSigningKeypair,
) -> Result<(), MobileError> {
    let raw = kp.to_secret_bytes();
    let enc = xchacha_encrypt(dek, raw.as_slice(), AAD_P2P_SIGNING_SK)?;
    let path = p2p_signing_key_path(app_root, profile_id)?;
    write_private_file(&path, &enc)
}

fn load_or_create_device_signing_key(
    app_root: &Path,
    profile_id: &str,
    dek: &[u8; 32],
) -> Result<HybridSigningKeypair, MobileError> {
    let path = p2p_signing_key_path(app_root, profile_id)?;
    if path.exists() {
        let enc = std::fs::read(&path).map_err(|e| MobileError::Internal {
            msg: format!("failed reading device P2P signing key: {e}"),
        })?;
        let raw = xchacha_decrypt(dek, &enc, AAD_P2P_SIGNING_SK)?;
        return Ok(HybridSigningKeypair::from_secret_bytes(&raw)?);
    }
    let kp = HybridSigningKeypair::generate();
    save_device_signing_key(app_root, profile_id, dek, &kp)?;
    Ok(kp)
}

/// Re-encrypt `p2p_keys/<profile>.sk.enc` and `paired_devices.resync_psk_enc` under `new_dek`
/// immediately after an atomic `FullKeyRotation` so paired sync never breaks or leaks old DEK wraps.
pub(crate) fn rekey_p2p_secrets_for_profile(
    app_root: &Path,
    local_state: &LocalStateDb,
    profile_id: &str,
    old_dek: &[u8; 32],
    new_dek: &[u8; 32],
    new_dek_epoch: u64,
) -> Result<(), MobileError> {
    let sk_path = p2p_signing_key_path(app_root, profile_id)?;
    if sk_path.exists() {
        let enc = std::fs::read(&sk_path).map_err(|e| MobileError::Internal {
            msg: format!("failed reading device P2P signing key for rekey: {e}"),
        })?;
        let raw = xchacha_decrypt(old_dek, &enc, AAD_P2P_SIGNING_SK)?;
        let re_enc = xchacha_encrypt(new_dek, &raw, AAD_P2P_SIGNING_SK)?;
        write_private_file(&sk_path, &re_enc)?;
    }

    let peers = local_state.list_paired_devices(profile_id)?;
    for mut peer in peers {
        if let Ok(psk) = open_resync_psk(old_dek, &peer.resync_psk_enc) {
            peer.resync_psk_enc = seal_resync_psk(new_dek, &psk)?;
            peer.peer_dek_epoch = new_dek_epoch;
            local_state.upsert_paired_device(&peer)?;
        }
    }
    Ok(())
}

async fn connect_validated_lan_hosts(
    hosts: &[String],
    port: u16,
    cancel: &AtomicBool,
) -> Result<TcpStream, MobileError> {
    if port == 0 {
        return Err(MobileError::InvalidInput {
            msg: "LAN port cannot be 0".into(),
        });
    }
    let mut last_err = String::from("no valid LAN host provided");
    for raw in hosts {
        if cancel.load(Ordering::SeqCst) {
            return Err(MobileError::Cancelled);
        }
        let ip = validate_lan_host_ip(raw)?;
        let addr = SocketAddr::new(ip, port);
        match timeout(PRE_AEAD_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => {
                last_err = format!("{addr}: {e}");
            }
            Err(_) => {
                last_err = format!("{addr}: connection timed out");
            }
        }
    }
    Err(MobileError::SyncFailed {
        msg: format!("could not connect to Desktop peer ({last_err})"),
    })
}

fn map_sync_err(err: apm_services::ServiceError, cancel: &AtomicBool) -> MobileError {
    if cancel.load(Ordering::SeqCst) {
        return MobileError::Cancelled;
    }
    err.into()
}

// ==================== SYNC OVERVIEW & PAIRED DEVICES ====================

pub fn get_sync_overview(
    session: &VaultSession,
    local_state: &LocalStateDb,
    profile_id: &str,
) -> Result<SyncOverviewView, MobileError> {
    if session.is_duress {
        return Ok(SyncOverviewView {
            profile_id: profile_id.to_string(),
            paired_count: 0,
            revoked_count: 0,
            last_sync_hlc: None,
            last_sync_at_unix: None,
            trashed_count: 0,
            pending_twofa_downgrade: false,
        });
    }
    let devices = local_state.list_paired_devices(profile_id)?;
    let mut paired_count = 0u32;
    let mut revoked_count = 0u32;
    let mut last_sync_hlc: Option<String> = None;
    let mut last_sync_at_unix: Option<i64> = None;
    for d in devices {
        if d.revoked {
            revoked_count += 1;
        } else {
            paired_count += 1;
            if let Some(ts) = d.last_sync_at_unix
                && last_sync_at_unix.is_none_or(|prev| ts > prev)
            {
                last_sync_at_unix = Some(ts);
                last_sync_hlc = d.last_sync_hlc;
            }
        }
    }
    let trashed_count = list_trashed_entries(&session.db)?.len() as u32;
    let pending_twofa_downgrade = session
        .db
        .get_setting::<bool>(SETTING_PENDING_TWOFA_DOWNGRADE)?
        .unwrap_or(false);
    Ok(SyncOverviewView {
        profile_id: profile_id.to_string(),
        paired_count,
        revoked_count,
        last_sync_hlc,
        last_sync_at_unix,
        trashed_count,
        pending_twofa_downgrade,
    })
}

pub fn list_paired_devices_view(
    session: &VaultSession,
    local_state: &LocalStateDb,
    profile_id: &str,
) -> Result<Vec<PairedDeviceView>, MobileError> {
    if session.is_duress {
        return Ok(Vec::new());
    }
    let rows = local_state.list_paired_devices(profile_id)?;
    Ok(rows
        .into_iter()
        .map(|d| PairedDeviceView {
            device_id: d.device_id,
            profile_id: d.profile_id,
            label: d.label,
            pq_vk_fp_sha3: d.pq_vk_fp_sha3,
            peer_dek_epoch: d.peer_dek_epoch,
            last_sync_hlc: d.last_sync_hlc,
            last_sync_at_unix: d.last_sync_at_unix,
            revoked: d.revoked,
        })
        .collect())
}

pub fn revoke_paired_device(
    session: &VaultSession,
    local_state: &LocalStateDb,
    master_password_bytes: Vec<u8>,
    bio_verified: bool,
    device_id: &str,
) -> Result<bool, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "paired device revocation unavailable in this session".into(),
        });
    }
    if !bio_verified {
        let _ = require_real_pw(session, master_password_bytes)?;
    }
    let clean = device_id.trim();
    if clean.is_empty() {
        return Err(MobileError::InvalidInput {
            msg: "device_id cannot be empty".into(),
        });
    }
    let changed = local_state.revoke_paired_device(clean)?;
    if changed {
        let _ = append_sealed_audit_event(
            &session.db,
            session.dek(),
            "PAIRED_DEVICE_REVOKED",
            "warn",
            &format!("Revoked LAN P2P paired peer {clean}"),
        );
    }
    Ok(changed)
}

// ==================== STAGED QR BOOTSTRAP (`mode = "pair"`) ====================

pub fn bootstrap_profile_from_lan_qr(
    app_root: &Path,
    local_state: &LocalStateDb,
    runtime: &tokio::runtime::Runtime,
    qr_json: &str,
    device_label: &str,
    profile_name: &str,
    cancel: &AtomicBool,
) -> Result<BootstrapResultView, MobileError> {
    let payload: QrSyncPayload =
        serde_json::from_str(qr_json).map_err(|e| MobileError::InvalidInput {
            msg: format!("malformed LAN QR JSON: {e}"),
        })?;
    payload.validate(unix_now())?;
    if payload.mode != SyncMode::Pair {
        return Err(MobileError::InvalidInput {
            msg: "QR payload must have mode='pair' for new device bootstrap".into(),
        });
    }
    let profile_id = sanitize_profile_id(&payload.profile_id)?;
    let psk = payload.decode_psk()?;
    let device_id = local_state.get_or_create_device_id()?;
    let client_signing = HybridSigningKeypair::generate();
    let label_clean = if device_label.trim().is_empty() {
        "Desktop Peer".to_string()
    } else {
        device_label.trim().chars().take(40).collect()
    };
    let prof_name_clean = if profile_name.trim().is_empty() {
        profile_id.clone()
    } else {
        profile_name.trim().chars().take(40).collect()
    };

    let (boot_secrets, snapshot_bytes, srv_fp, srv_mldsa, srv_ed, min_ver) =
        runtime.block_on(async {
            let mut stream =
                connect_validated_lan_hosts(&payload.hosts, payload.port, cancel).await?;
            let mut outcome = run_client_handshake(
                &mut stream,
                SyncMode::Pair,
                &profile_id,
                &payload.fp_sha3,
                &psk,
                &device_id,
                &client_signing,
                cancel,
            )
            .await
            .map_err(|e| map_sync_err(e, cancel))?;

            let secrets: BootstrapSecrets = outcome
                .channel
                .recv_encrypted_json(&mut stream, cancel, SYNC_FRAME_TIMEOUT)
                .await
                .map_err(|e| map_sync_err(e, cancel))?;

            let mut db_buf = Zeroizing::new(Vec::<u8>::new());
            let mut got_eof = false;
            for expected_seq in 0..MAX_SNAPSHOT_CHUNKS {
                let chunk: SnapshotChunk = outcome
                    .channel
                    .recv_encrypted_json(&mut stream, cancel, SYNC_FRAME_TIMEOUT)
                    .await
                    .map_err(|e| map_sync_err(e, cancel))?;
                if chunk.seq != expected_seq {
                    return Err(MobileError::SyncFailed {
                        msg: "out-of-order snapshot chunk during bootstrap".into(),
                    });
                }
                let part = Zeroizing::new(B64.decode(chunk.data_b64.trim()).map_err(|e| {
                    MobileError::SyncFailed {
                        msg: format!("invalid snapshot chunk base64: {e}"),
                    }
                })?);
                if db_buf.len().saturating_add(part.len()) > MAX_PQBAK_DECOMPRESSED_BYTES {
                    return Err(MobileError::SyncFailed {
                        msg: "bootstrap snapshot exceeds 256 MiB safety cap".into(),
                    });
                }
                db_buf.extend_from_slice(&part);
                if chunk.eof {
                    got_eof = true;
                    break;
                }
            }
            if !got_eof || db_buf.is_empty() || !db_buf.starts_with(SQLITE_MAGIC) {
                return Err(MobileError::SyncFailed {
                    msg: "bootstrap snapshot is incomplete or not a valid SQLite vault database"
                        .into(),
                });
            }
            Ok::<_, MobileError>((
                secrets,
                db_buf,
                outcome.server_fp_sha3,
                outcome.server_mldsa65_vk,
                outcome.server_ed25519_vk,
                outcome.min_desktop_proto_ver,
            ))
        })?;

    let staging_id = Uuid::new_v4().to_string();
    let stage_dir = staging_dir_for(app_root, &staging_id)?;
    let staged_db = stage_dir.join("passwords.db");
    let staged_pepper = stage_dir.join("pepper.key");
    let staged_meta = stage_dir.join("peer_meta.json");
    let staged_sk = stage_dir.join("device_signing.sk");

    let write_res = (|| -> Result<(), MobileError> {
        write_private_file(&staged_db, snapshot_bytes.as_slice())?;
        Database::validate_vault_backup(&staged_db)?;
        write_private_file(&staged_pepper, &boot_secrets.pepper_key)?;
        let sk_bytes = client_signing.to_secret_bytes();
        write_private_file(&staged_sk, sk_bytes.as_slice())?;
        let meta = StagedPeerMeta {
            profile_id: profile_id.clone(),
            profile_name: prof_name_clean.clone(),
            device_label: label_clean.clone(),
            desktop_device_id: format!("desktop_{}", &srv_fp[..12.min(srv_fp.len())]),
            server_fp_sha3: srv_fp.clone(),
            server_mldsa65_vk: srv_mldsa,
            server_ed25519_vk: srv_ed,
            resync_psk: boot_secrets.resync_psk,
            min_desktop_proto_ver: min_ver,
        };
        let meta_json =
            Zeroizing::new(
                serde_json::to_vec(&meta).map_err(|e| MobileError::Internal {
                    msg: format!("failed encoding staged peer metadata: {e}"),
                })?,
            );
        write_private_file(&staged_meta, meta_json.as_slice())?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = discard_bootstrap(app_root, &staging_id);
        return Err(err);
    }

    Ok(BootstrapResultView {
        staging_id,
        profile_id,
        server_fp_sha3: srv_fp,
        device_label: label_clean,
        profile_name: prof_name_clean,
        has_pepper_key: true,
        min_desktop_proto_ver: min_ver,
    })
}

pub fn commit_bootstrap(
    app_root: &Path,
    local_state: &LocalStateDb,
    staging_id: &str,
    master_password_bytes: Vec<u8>,
) -> Result<(String, VaultSession), MobileError> {
    let pw = secret_utf8(master_password_bytes)?;
    let stage_dir = staging_dir_for(app_root, staging_id)?;
    let staged_db = stage_dir.join("passwords.db");
    let staged_pepper = stage_dir.join("pepper.key");
    let staged_meta = stage_dir.join("peer_meta.json");
    let staged_sk = stage_dir.join("device_signing.sk");
    if !staged_db.exists() || !staged_pepper.exists() || !staged_meta.exists() {
        return Err(MobileError::NotFound {
            msg: "staged bootstrap session not found or expired".into(),
        });
    }

    let meta_bytes =
        Zeroizing::new(
            std::fs::read(&staged_meta).map_err(|e| MobileError::Internal {
                msg: format!("failed reading staged peer metadata: {e}"),
            })?,
        );
    let meta: StagedPeerMeta =
        serde_json::from_slice(&meta_bytes).map_err(|e| MobileError::Internal {
            msg: format!("corrupt staged peer metadata: {e}"),
        })?;

    // Cryptographically prove the user knows the Master Password of the received DB + pepper.key.
    let staged_cfg = AppConfig::for_db_file(&staged_db);
    let _verify_session = VaultSession::unlock(&staged_cfg, &pw)?;
    drop(_verify_session);

    let profile_id = sanitize_profile_id(&meta.profile_id)?;
    let target_cfg = config_for_profile(app_root, &profile_id);
    if target_cfg.paths.db_path().exists() {
        return Err(MobileError::DuplicateEntry {
            label: format!("profile '{profile_id}' already contains a vault database"),
        });
    }
    ensure_profile_entry(app_root, &profile_id, &meta.profile_name, "#047857")?;
    target_cfg.paths.ensure_dirs()?;

    let db_bytes =
        Zeroizing::new(
            std::fs::read(&staged_db).map_err(|e| MobileError::Internal {
                msg: format!("failed reading staged DB: {e}"),
            })?,
        );
    let pepper_bytes =
        Zeroizing::new(
            std::fs::read(&staged_pepper).map_err(|e| MobileError::Internal {
                msg: format!("failed reading staged pepper.key: {e}"),
            })?,
        );
    write_private_file(&target_cfg.paths.db_path(), db_bytes.as_slice())?;
    write_private_file(&target_cfg.paths.pepper_file(), pepper_bytes.as_slice())?;

    let session = VaultSession::unlock(&target_cfg, &pw)?;
    if session.db.schema_version()? < SYNC_SCHEMA_VERSION {
        let local_dev = local_state.get_or_create_device_id()?;
        migrate_db_to_v3_sync_schema(&session.db, session.dek(), &local_dev)?;
    }

    if staged_sk.exists() {
        let sk_raw =
            Zeroizing::new(
                std::fs::read(&staged_sk).map_err(|e| MobileError::Internal {
                    msg: format!("failed reading staged device signing key: {e}"),
                })?,
            );
        let kp = HybridSigningKeypair::from_secret_bytes(&sk_raw)?;
        save_device_signing_key(app_root, &profile_id, session.dek(), &kp)?;
    }

    let psk_enc = seal_resync_psk(session.dek(), &meta.resync_psk)?;
    local_state.upsert_paired_device(&PairedDeviceRecord {
        device_id: meta.desktop_device_id.clone(),
        profile_id: profile_id.clone(),
        label: meta.device_label,
        pq_vk_fp_sha3: meta.server_fp_sha3,
        mldsa65_vk: meta.server_mldsa65_vk,
        ed25519_vk: meta.server_ed25519_vk.to_vec(),
        mlkem1024_pk: Vec::new(),
        x25519_pk: Vec::new(),
        resync_psk_enc: psk_enc,
        peer_dek_epoch: 1,
        last_sync_hlc: None,
        last_sync_at_unix: Some(unix_now()),
        revoked: false,
    })?;

    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "PAIRED_DEVICE_ADDED",
        "info",
        &format!("Paired Desktop peer {}", meta.desktop_device_id),
    );
    let _ = discard_bootstrap(app_root, staging_id);
    Ok((profile_id, session))
}

pub fn discard_bootstrap(app_root: &Path, staging_id: &str) -> Result<(), MobileError> {
    let stage_dir = staging_dir_for(app_root, staging_id)?;
    for name in [
        "pepper.key",
        "device_signing.sk",
        "peer_meta.json",
        "passwords.db",
    ] {
        let p = stage_dir.join(name);
        if p.exists() {
            wipe_and_remove_file(&p);
        }
    }
    if stage_dir.exists() {
        let _ = std::fs::remove_dir_all(&stage_dir);
    }
    Ok(())
}

// ==================== LAN P2P SYNC (`mode = "sync"` & `mode = "paired"`) ====================

pub fn sync_lan_p2p(
    app_root: &Path,
    session: &VaultSession,
    local_state: &LocalStateDb,
    runtime: &tokio::runtime::Runtime,
    profile_id: &str,
    qr_json: &str,
    cancel: &AtomicBool,
) -> Result<SyncSummary, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "LAN sync is disabled in decoy session".into(),
        });
    }
    let payload: QrSyncPayload =
        serde_json::from_str(qr_json).map_err(|e| MobileError::InvalidInput {
            msg: format!("malformed LAN QR JSON: {e}"),
        })?;
    payload.validate(unix_now())?;
    if payload.mode != SyncMode::Sync {
        return Err(MobileError::InvalidInput {
            msg: "QR payload must have mode='sync' for an unlocked vault".into(),
        });
    }
    if payload.profile_id != profile_id {
        return Err(MobileError::ProfileMismatch {
            msg: format!(
                "QR profile '{}' does not match active profile '{profile_id}'",
                payload.profile_id
            ),
        });
    }
    let psk = payload.decode_psk()?;
    let device_id = local_state.get_or_create_device_id()?;
    let client_signing = load_or_create_device_signing_key(app_root, profile_id, session.dek())?;
    let hlc_now = Hlc::tick_local(None, (unix_now().max(0) as u64) * 1000, &device_id)?.to_wire();
    let outbound_bundle = export_delta_bundle(&session.db, profile_id, &device_id, None, &hlc_now)?;
    let items_sent = outbound_bundle.item_count();

    let (srv_fp, inbound_bundle, commit) = runtime.block_on(async {
        let mut stream = connect_validated_lan_hosts(&payload.hosts, payload.port, cancel).await?;
        let mut outcome = run_client_handshake(
            &mut stream,
            SyncMode::Sync,
            profile_id,
            &payload.fp_sha3,
            &psk,
            &device_id,
            &client_signing,
            cancel,
        )
        .await
        .map_err(|e| map_sync_err(e, cancel))?;

        outcome
            .channel
            .send_encrypted_json(&mut stream, cancel, &outbound_bundle)
            .await
            .map_err(|e| map_sync_err(e, cancel))?;
        let inbound: VaultDeltaBundle = outcome
            .channel
            .recv_encrypted_json(&mut stream, cancel, SYNC_FRAME_TIMEOUT)
            .await
            .map_err(|e| map_sync_err(e, cancel))?;
        let commit: SyncCommitEnd = outcome
            .channel
            .recv_encrypted_json(&mut stream, cancel, SYNC_FRAME_TIMEOUT)
            .await
            .map_err(|e| map_sync_err(e, cancel))?;
        Ok::<_, MobileError>((outcome.server_fp_sha3, inbound, commit))
    })?;

    let apply_rep = apply_delta_bundle(
        &session.db,
        session.dek(),
        profile_id,
        &inbound_bundle,
        &hlc_now,
    )?;
    if apply_rep.skipped_epoch_mismatch {
        return Err(MobileError::RotationConflict {
            msg: "Peer dek_epoch differs from local vault; confirm Full Key Rotation re-pair."
                .into(),
        });
    }
    if !apply_rep.anchor_forks.is_empty() {
        let _ = append_sealed_audit_event(
            &session.db,
            session.dek(),
            "QSAFE_ANCHOR_FORK_BLOCKED",
            "critical",
            &format!(
                "Blocked forked qsafe_anchors during LAN sync: {}",
                apply_rep.anchor_forks.join(", ")
            ),
        );
    }

    let mut adjusted_commit = commit;
    adjusted_commit.items_sent = adjusted_commit.items_sent.max(items_sent);
    adjusted_commit.items_received = apply_rep.items_applied;
    if apply_rep.twofa_downgrade_pending {
        adjusted_commit.status = "twofa_downgrade_pending".into();
    }

    handle_sync_commit(
        session,
        local_state,
        SyncMode::Sync,
        profile_id,
        &format!("desktop_{}", &srv_fp[..12.min(srv_fp.len())]),
        &srv_fp,
        adjusted_commit,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn sync_lan_p2p_paired(
    app_root: &Path,
    session: &VaultSession,
    local_state: &LocalStateDb,
    runtime: &tokio::runtime::Runtime,
    profile_id: &str,
    peer_device_id: &str,
    host: &str,
    port: u16,
    cancel: &AtomicBool,
) -> Result<SyncSummary, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "LAN sync is disabled in decoy session".into(),
        });
    }
    let _ = validate_lan_host_ip(host)?;
    let peers = local_state.list_paired_devices(profile_id)?;
    let peer = peers
        .into_iter()
        .find(|p| p.device_id == peer_device_id.trim())
        .ok_or_else(|| MobileError::NotFound {
            msg: "paired device not found for active profile".into(),
        })?;
    if peer.revoked {
        return Err(MobileError::AuthFailed {
            msg: "paired device has been revoked; pair again with QR".into(),
        });
    }
    let psk = open_resync_psk(session.dek(), &peer.resync_psk_enc)?;
    let device_id = local_state.get_or_create_device_id()?;
    let client_signing = load_or_create_device_signing_key(app_root, profile_id, session.dek())?;
    let hosts = vec![host.trim().to_string()];
    let hlc_now = Hlc::tick_local(None, (unix_now().max(0) as u64) * 1000, &device_id)?.to_wire();
    let outbound_bundle = export_delta_bundle(
        &session.db,
        profile_id,
        &device_id,
        peer.last_sync_hlc.as_deref(),
        &hlc_now,
    )?;
    let items_sent = outbound_bundle.item_count();

    let (srv_fp, inbound_bundle, commit) = runtime.block_on(async {
        let mut stream = connect_validated_lan_hosts(&hosts, port, cancel).await?;
        let mut outcome = run_client_handshake(
            &mut stream,
            SyncMode::Paired,
            profile_id,
            &peer.pq_vk_fp_sha3,
            &psk,
            &device_id,
            &client_signing,
            cancel,
        )
        .await
        .map_err(|e| map_sync_err(e, cancel))?;

        outcome
            .channel
            .send_encrypted_json(&mut stream, cancel, &outbound_bundle)
            .await
            .map_err(|e| map_sync_err(e, cancel))?;
        let inbound: VaultDeltaBundle = outcome
            .channel
            .recv_encrypted_json(&mut stream, cancel, SYNC_FRAME_TIMEOUT)
            .await
            .map_err(|e| map_sync_err(e, cancel))?;
        let commit: SyncCommitEnd = outcome
            .channel
            .recv_encrypted_json(&mut stream, cancel, SYNC_FRAME_TIMEOUT)
            .await
            .map_err(|e| map_sync_err(e, cancel))?;
        Ok::<_, MobileError>((outcome.server_fp_sha3, inbound, commit))
    })?;

    let apply_rep = apply_delta_bundle(
        &session.db,
        session.dek(),
        profile_id,
        &inbound_bundle,
        &hlc_now,
    )?;
    if apply_rep.skipped_epoch_mismatch {
        return Err(MobileError::RotationConflict {
            msg: "Peer dek_epoch differs from local vault; confirm Full Key Rotation re-pair."
                .into(),
        });
    }
    if !apply_rep.anchor_forks.is_empty() {
        let _ = append_sealed_audit_event(
            &session.db,
            session.dek(),
            "QSAFE_ANCHOR_FORK_BLOCKED",
            "critical",
            &format!(
                "Blocked forked qsafe_anchors during paired LAN sync: {}",
                apply_rep.anchor_forks.join(", ")
            ),
        );
    }

    let mut adjusted_commit = commit;
    adjusted_commit.items_sent = adjusted_commit.items_sent.max(items_sent);
    adjusted_commit.items_received = apply_rep.items_applied;
    if apply_rep.twofa_downgrade_pending {
        adjusted_commit.status = "twofa_downgrade_pending".into();
    }

    handle_sync_commit(
        session,
        local_state,
        SyncMode::Paired,
        profile_id,
        &peer.device_id,
        &srv_fp,
        adjusted_commit,
    )
}

fn handle_sync_commit(
    session: &VaultSession,
    local_state: &LocalStateDb,
    mode: SyncMode,
    profile_id: &str,
    peer_device_id: &str,
    srv_fp: &str,
    commit: SyncCommitEnd,
) -> Result<SyncSummary, MobileError> {
    if commit.status == "rotation_conflict" {
        return Err(MobileError::RotationConflict {
            msg: "Desktop performed a Full Key Rotation. Confirm re-pairing to update vault keys."
                .into(),
        });
    }
    let twofa_downgrade = commit.status == "twofa_downgrade_pending";
    if twofa_downgrade {
        let _ = session
            .db
            .save_setting(SETTING_PENDING_TWOFA_DOWNGRADE, &true);
    }

    let now = unix_now();
    if let Ok(mut peers) = local_state.list_paired_devices(profile_id)
        && let Some(p) = peers.iter_mut().find(|d| d.device_id == peer_device_id)
    {
        p.last_sync_hlc = Some(commit.final_hlc.clone());
        p.last_sync_at_unix = Some(now);
        let _ = local_state.upsert_paired_device(p);
    }

    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "LAN_SYNC_COMPLETED",
        "info",
        &format!(
            "LAN P2P {} completed with {} (sent={}, recv={})",
            mode.as_str(),
            peer_device_id,
            commit.items_sent,
            commit.items_received
        ),
    );

    Ok(SyncSummary {
        mode: mode.as_str().to_string(),
        profile_id: profile_id.to_string(),
        peer_device_id: peer_device_id.to_string(),
        server_fp_sha3: srv_fp.to_string(),
        final_hlc: commit.final_hlc,
        items_sent: commit.items_sent,
        items_received: commit.items_received,
        twofa_downgrade_pending: twofa_downgrade,
    })
}

// ==================== 1-WAY `.pqbak` EXPORT / IMPORT / COLD RESTORE ====================

pub fn export_pqbak_file(
    session: &VaultSession,
    master_password_bytes: Vec<u8>,
    bio_verified: bool,
    dest_path: &str,
) -> Result<u64, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: ".pqbak export unavailable in this session".into(),
        });
    }
    if !bio_verified {
        let _ = require_real_pw(session, master_password_bytes)?;
    }
    let trimmed = dest_path.trim();
    if trimmed.is_empty() {
        return Err(MobileError::InvalidInput {
            msg: "destination path cannot be empty".into(),
        });
    }
    let bytes = Zeroizing::new(create_pqbak_bytes(&session.db, session.keys())?);
    write_private_file(&PathBuf::from(trimmed), bytes.as_slice())?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "PQBAK_EXPORTED",
        "info",
        &format!("Exported 1-way .pqbak ({} bytes)", bytes.len()),
    );
    Ok(bytes.len() as u64)
}

pub fn import_pqbak_file(
    cfg: &AppConfig,
    session: &VaultSession,
    master_password_bytes: Vec<u8>,
    src_path: &str,
) -> Result<PqbakMergeResult, MobileError> {
    let _ = require_real_pw(session, master_password_bytes)?;
    let p = PathBuf::from(src_path.trim());
    let meta = std::fs::metadata(&p).map_err(|e| MobileError::NotFound {
        msg: format!("cannot stat .pqbak source: {e}"),
    })?;
    if meta.len() > MAX_PQBAK_COMPRESSED_BYTES as u64 {
        return Err(MobileError::InvalidInput {
            msg: "backup file exceeds 64 MiB compressed safety limit".into(),
        });
    }
    let bytes = Zeroizing::new(std::fs::read(&p).map_err(|e| MobileError::Internal {
        msg: format!("failed reading .pqbak source: {e}"),
    })?);
    let (stats, snapshot) = restore_vault_from_pqbak_bytes(
        &session.db,
        session.keys(),
        &bytes,
        &cfg.paths.backups_dir(),
    )?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "PQBAK_IMPORTED",
        "warn",
        &format!(
            "Restored .pqbak (schema v{}, passwords={})",
            stats.schema_version, stats.passwords
        ),
    );
    Ok(PqbakMergeResult {
        source_kind: "pqbak".into(),
        schema_version: stats.schema_version,
        passwords: stats.passwords as u32,
        notes: stats.notes as u32,
        backup_codes: stats.backup_codes as u32,
        settings: stats.settings as u32,
        pre_restore_snapshot: Some(snapshot.to_string_lossy().into_owned()),
    })
}

pub fn restore_profile_from_pqbak(
    app_root: &Path,
    src_path: &str,
    optional_pepper_path: Option<String>,
    profile_name: &str,
    allow_gdrive_archive: bool,
) -> Result<PqbakMergeResult, MobileError> {
    let p = PathBuf::from(src_path.trim());
    let meta = std::fs::metadata(&p).map_err(|e| MobileError::NotFound {
        msg: format!("cannot stat backup file: {e}"),
    })?;
    if meta.len() > MAX_PQBAK_DECOMPRESSED_BYTES as u64 {
        return Err(MobileError::InvalidInput {
            msg: "backup file exceeds 256 MiB safety limit".into(),
        });
    }
    let bytes = Zeroizing::new(std::fs::read(&p).map_err(|e| MobileError::Internal {
        msg: format!("failed reading backup file: {e}"),
    })?);

    // Cold restore of a `0x04` PQ-encrypted `.pqbak` requires the owning vault keyset (`ML-KEM-1024` SK).
    if !bytes.starts_with(SQLITE_MAGIC) {
        let hint = if allow_gdrive_archive {
            "Unlock or QR-pair with Desktop first, then use Import .pqbak from Settings → Desktop Sync."
        } else {
            "Cold restore without an active session accepts raw SQLite `passwords.db` + `pepper.key`, or enable unlocked `.pqbak` import."
        };
        return Err(MobileError::InvalidInput {
            msg: format!(
                "PQ-sealed `.pqbak` (0x04 envelope) cannot be decrypted cold without the owning vault keyset. {hint}"
            ),
        });
    }

    let pepper_path = optional_pepper_path
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| MobileError::InvalidInput {
            msg: "cold SQLite restore requires the matching device `pepper.key`".into(),
        })?;
    let pepper_bytes =
        Zeroizing::new(
            std::fs::read(&pepper_path).map_err(|e| MobileError::NotFound {
                msg: format!("failed reading pepper.key: {e}"),
            })?,
        );
    if pepper_bytes.is_empty() {
        return Err(MobileError::InvalidInput {
            msg: "pepper.key file is empty".into(),
        });
    }

    let stats = Database::validate_vault_backup(&p)?;
    let profile_id = format!("p_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let name_clean = if profile_name.trim().is_empty() {
        "Restored Vault"
    } else {
        profile_name.trim()
    };
    ensure_profile_entry(app_root, &profile_id, name_clean, "#047857")?;
    let target_cfg = config_for_profile(app_root, &profile_id);
    target_cfg.paths.ensure_dirs()?;
    write_private_file(&target_cfg.paths.db_path(), bytes.as_slice())?;
    write_private_file(&target_cfg.paths.pepper_file(), pepper_bytes.as_slice())?;

    Ok(PqbakMergeResult {
        source_kind: "sqlite".into(),
        schema_version: stats.schema_version,
        passwords: stats.passwords as u32,
        notes: stats.notes as u32,
        backup_codes: stats.backup_codes as u32,
        settings: stats.settings as u32,
        pre_restore_snapshot: None,
    })
}

// ==================== CAMERA-FREE 2-WAY SYNC (SPAKE2 + nk-lan-p2p v2) ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PakeWireClientHello {
    client_pub_b64: String,
    device_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PakeWireServerReply {
    server_pub_b64: String,
    profile_id: String,
    server_fp_sha3: String,
    server_confirm_mac_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PakeWireClientConfirm {
    client_confirm_mac_b64: String,
}

async fn read_pake_frame<T: serde::de::DeserializeOwned>(
    stream: &mut TcpStream,
) -> Result<T, MobileError> {
    use tokio::io::AsyncReadExt;
    let mut len_buf = [0u8; 4];
    timeout(Duration::from_secs(10), stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| MobileError::SyncFailed {
            msg: "PAKE response timeout".into(),
        })?
        .map_err(|e| MobileError::SyncFailed {
            msg: format!("PAKE read failed: {e}"),
        })?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > 16 * 1024 {
        return Err(MobileError::SyncFailed {
            msg: "invalid PAKE frame length".into(),
        });
    }
    let mut buf = vec![0u8; len];
    timeout(Duration::from_secs(10), stream.read_exact(&mut buf))
        .await
        .map_err(|_| MobileError::SyncFailed {
            msg: "PAKE body timeout".into(),
        })?
        .map_err(|e| MobileError::SyncFailed {
            msg: format!("PAKE body read failed: {e}"),
        })?;
    serde_json::from_slice(&buf).map_err(|e| MobileError::SyncFailed {
        msg: format!("invalid PAKE reply JSON: {e}"),
    })
}

async fn write_pake_frame<T: Serialize>(
    stream: &mut TcpStream,
    msg: &T,
) -> Result<(), MobileError> {
    use tokio::io::AsyncWriteExt;
    let body = serde_json::to_vec(msg).map_err(|e| MobileError::Internal {
        msg: format!("PAKE encode failed: {e}"),
    })?;
    let len = (body.len() as u32).to_be_bytes();
    timeout(Duration::from_secs(10), async {
        stream.write_all(&len).await?;
        stream.write_all(&body).await
    })
    .await
    .map_err(|_| MobileError::SyncFailed {
        msg: "PAKE write timeout".into(),
    })?
    .map_err(|e| MobileError::SyncFailed {
        msg: format!("PAKE write failed: {e}"),
    })
}

#[allow(clippy::too_many_arguments)]
pub fn sync_pake_lan_peer(
    app_root: &Path,
    session: &VaultSession,
    local_state: &LocalStateDb,
    runtime: &tokio::runtime::Runtime,
    profile_id: &str,
    host: &str,
    port: u16,
    pairing_code: &str,
    cancel: &AtomicBool,
) -> Result<SyncSummary, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "LAN sync is disabled in decoy session".into(),
        });
    }
    let _ = validate_lan_host_ip(host)?;
    let start = crate::pake_ops::pake_client_start(pairing_code)?;
    let device_id = local_state.get_or_create_device_id()?;
    let client_signing = load_or_create_device_signing_key(app_root, profile_id, session.dek())?;
    let hosts = vec![host.trim().to_string()];
    let hlc_now = Hlc::tick_local(None, (unix_now().max(0) as u64) * 1000, &device_id)?.to_wire();
    let outbound_bundle = export_delta_bundle(&session.db, profile_id, &device_id, None, &hlc_now)?;
    let items_sent = outbound_bundle.item_count();

    let (srv_fp, inbound_bundle, commit) = runtime.block_on(async {
        let mut stream = connect_validated_lan_hosts(&hosts, port, cancel).await?;
        write_pake_frame(
            &mut stream,
            &PakeWireClientHello {
                client_pub_b64: start.public_msg_b64.clone(),
                device_id: device_id.clone(),
            },
        )
        .await?;
        let reply: PakeWireServerReply = read_pake_frame(&mut stream).await?;
        if reply.profile_id != profile_id {
            return Err(MobileError::ProfileMismatch {
                msg: format!(
                    "Desktop profile '{}' does not match active profile '{profile_id}'",
                    reply.profile_id
                ),
            });
        }
        let (psk, _sas, confirm_key) = crate::pake_ops::pake_client_finish_with_key(
            pairing_code,
            &start.public_msg_b64,
            &start.ephemeral_state_b64,
            &reply.server_pub_b64,
        )?;
        let expected_srv = apm_crypto::kdf::hmac_sha3_256(&confirm_key, b"server-confirm")?;
        let got_srv = B64
            .decode(reply.server_confirm_mac_b64.trim())
            .map_err(|_| MobileError::AuthFailed {
                msg: "invalid server confirm MAC base64".into(),
            })?;
        if !apm_crypto::kdf::constant_time_eq(&expected_srv, &got_srv) {
            return Err(MobileError::AuthFailed {
                msg: "Pairing code mismatch — check the 6-digit code shown on Desktop.".into(),
            });
        }
        let cli_mac = apm_crypto::kdf::hmac_sha3_256(&confirm_key, b"client-confirm")?;
        write_pake_frame(
            &mut stream,
            &PakeWireClientConfirm {
                client_confirm_mac_b64: B64.encode(cli_mac),
            },
        )
        .await?;

        let mut outcome = run_client_handshake(
            &mut stream,
            SyncMode::Sync,
            profile_id,
            &reply.server_fp_sha3,
            &psk,
            &device_id,
            &client_signing,
            cancel,
        )
        .await
        .map_err(|e| map_sync_err(e, cancel))?;

        outcome
            .channel
            .send_encrypted_json(&mut stream, cancel, &outbound_bundle)
            .await
            .map_err(|e| map_sync_err(e, cancel))?;
        let inbound: VaultDeltaBundle = outcome
            .channel
            .recv_encrypted_json(&mut stream, cancel, SYNC_FRAME_TIMEOUT)
            .await
            .map_err(|e| map_sync_err(e, cancel))?;
        let commit: SyncCommitEnd = outcome
            .channel
            .recv_encrypted_json(&mut stream, cancel, SYNC_FRAME_TIMEOUT)
            .await
            .map_err(|e| map_sync_err(e, cancel))?;
        Ok::<_, MobileError>((outcome.server_fp_sha3, inbound, commit))
    })?;

    let apply_rep = apply_delta_bundle(
        &session.db,
        session.dek(),
        profile_id,
        &inbound_bundle,
        &hlc_now,
    )?;
    if apply_rep.skipped_epoch_mismatch {
        return Err(MobileError::RotationConflict {
            msg: "Peer dek_epoch differs from local vault; confirm Full Key Rotation re-pair."
                .into(),
        });
    }
    let mut adjusted_commit = commit;
    adjusted_commit.items_sent = adjusted_commit.items_sent.max(items_sent);
    adjusted_commit.items_received = apply_rep.items_applied;
    if apply_rep.twofa_downgrade_pending {
        adjusted_commit.status = "twofa_downgrade_pending".into();
    }
    handle_sync_commit(
        session,
        local_state,
        SyncMode::Sync,
        profile_id,
        &format!("desktop_{}", &srv_fp[..12.min(srv_fp.len())]),
        &srv_fp,
        adjusted_commit,
    )
}
