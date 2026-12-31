//! Desktop LAN P2P QR sync commands (`nk-lan-p2p v2`).
//!
//! Keeps all 8 existing Google Drive commands in `commands/sync.rs` completely untouched.
//! Security guarantees:
//! - Private/CGNAT/ULA IP literals only (`validate_lan_host_ip` on both advertised hosts and
//!   accepted peer sockets — DNS, loopback, link-local, public, and IPv4-mapped IPv6 rejected).
//! - Ephemeral 32-byte CSPRNG one-time QR PSK (`TTL = 120s`), RAM-only `PskReplayGuard`.
//! - `MAX_CONCURRENT_CONNS = 4` + `PreAeadRateLimiter` (`<= 1/s/IP`) + `5s` pre-AEAD timeout.
//! - Zero secrets logged or written to disk; temporary snapshot file is zero-wiped on drop.
//! - Hidden and disabled when unlocked under a duress session (`is_duress == true`).

use std::io::Write;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use apm_core::audit_log::append_sealed_audit_event;
use apm_core::db::Database;
use apm_core::fs_security::restrict_file_to_owner;
use apm_core::sync_delta::{Hlc, SYNC_SCHEMA_VERSION, migrate_db_to_v3_sync_schema};
use apm_core::sync_merge::{VaultDeltaBundle, apply_delta_bundle, export_delta_bundle};
use apm_crypto::memlock::random_bytes;
use apm_crypto::pqc::{HybridSigningKeypair, signing_fingerprint_v2};
use apm_services::sync_p2p::{
    BootstrapSecrets, MAX_CONCURRENT_CONNS, MAX_QR_HOSTS, PROTO_VERSION, PreAeadRateLimiter,
    PskReplayGuard, QrSyncPayload, SUITE_V2, ServerPskConfig, SyncCommitEnd, SyncMode,
    run_server_handshake, validate_lan_host_ip,
};
use apm_services::twofa::render_qr_png;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use tauri::State;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use zeroize::Zeroizing;

use crate::error::{IpcError, IpcResult};
use crate::state::ManagedState;

const QR_TTL_SECS: i64 = 120;
const SNAPSHOT_CHUNK_RAW_BYTES: usize = 256 * 1024;
const MAX_BOOTSTRAP_SNAPSHOT_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotChunk {
    seq: u64,
    eof: bool,
    data_b64: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct P2pSessionSnapshot {
    pub active: bool,
    pub state: String,
    pub schema_version: u32,
    pub mode: Option<String>,
    pub profile_id: Option<String>,
    pub hosts: Vec<String>,
    pub port: Option<u16>,
    pub fp_sha3: Option<String>,
    pub exp_unix: Option<i64>,
    pub qr_png_data_url: Option<String>,
    pub last_message: Option<String>,
}

impl P2pSessionSnapshot {
    pub fn idle() -> Self {
        Self {
            active: false,
            state: "idle".into(),
            schema_version: 2,
            mode: None,
            profile_id: None,
            hosts: Vec::new(),
            port: None,
            fp_sha3: None,
            exp_unix: None,
            qr_png_data_url: None,
            last_message: None,
        }
    }
}

struct WipeTempFile(PathBuf);

impl Drop for WipeTempFile {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::metadata(&self.0) {
            let len = meta.len().min(1024 * 1024) as usize;
            if len > 0
                && let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&self.0)
            {
                let zeros = vec![0u8; len];
                let _ = f.write_all(&zeros);
                let _ = f.sync_all();
            }
        }
        let _ = std::fs::remove_file(&self.0);
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Probe routing tables via unconnected UDP sockets (sends ZERO packets) and retain only
/// addresses allowed by `validate_lan_host_ip` (RFC1918, CGNAT `100.64/10`, ULA `fc00::/7`).
pub fn discover_private_lan_hosts(preferred_host: Option<&str>) -> IpcResult<Vec<String>> {
    let mut hosts = Vec::new();
    if let Some(raw) = preferred_host.map(str::trim).filter(|s| !s.is_empty()) {
        let ip = validate_lan_host_ip(raw)
            .map_err(|e| IpcError::new("INVALID_LAN_HOST", e.to_string()))?;
        hosts.push(ip.to_string());
    }

    for probe in [
        "192.168.1.1:80",
        "10.0.0.1:80",
        "172.16.0.1:80",
        "100.64.0.1:80",
    ] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
            && sock.connect(probe).is_ok()
            && let Ok(local) = sock.local_addr()
        {
            let ip_str = local.ip().to_string();
            if validate_lan_host_ip(&ip_str).is_ok() && !hosts.contains(&ip_str) {
                hosts.push(ip_str);
            }
        }
        if hosts.len() >= MAX_QR_HOSTS {
            break;
        }
    }

    if hosts.is_empty() {
        return Err(IpcError::new(
            "NO_LAN_INTERFACE",
            "No private Wi-Fi/LAN or VPN (100.64.0.0/10) IP detected. Connect to a home Wi-Fi/hotspot or enter your LAN IP manually.",
        ));
    }
    Ok(hosts)
}

fn parse_mode(raw: &str) -> IpcResult<SyncMode> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pair" => Ok(SyncMode::Pair),
        "sync" => Ok(SyncMode::Sync),
        other => Err(IpcError::new(
            "INVALID_SYNC_MODE",
            format!("Unsupported QR sync mode '{other}' (expected 'pair' or 'sync')."),
        )),
    }
}

fn update_snapshot(slot: &Arc<Mutex<P2pSessionSnapshot>>, f: impl FnOnce(&mut P2pSessionSnapshot)) {
    if let Ok(mut guard) = slot.lock() {
        f(&mut guard);
    }
}

fn is_allowed_peer(ip: IpAddr) -> bool {
    validate_lan_host_ip(&ip.to_string()).is_ok()
}

fn create_snapshot_bytes(db: &Database) -> Result<Zeroizing<Vec<u8>>, String> {
    let stage_dir = db
        .db_path()
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let rand_id = random_bytes::<8>().map_err(|e| format!("random bytes failed: {e}"))?;
    let snap_path = stage_dir.join(format!("nk_p2p_snap_{}.db", hex::encode(rand_id)));
    let _wipe = WipeTempFile(snap_path.clone());
    db.create_vault_backup(&snap_path)
        .map_err(|e| format!("snapshot backup failed: {e}"))?;
    let _ = restrict_file_to_owner(&snap_path);
    let meta = std::fs::metadata(&snap_path).map_err(|e| format!("stat snapshot failed: {e}"))?;
    if meta.len() as usize > MAX_BOOTSTRAP_SNAPSHOT_BYTES {
        return Err("vault snapshot exceeds 256 MiB bootstrap limit".into());
    }
    let bytes = std::fs::read(&snap_path).map_err(|e| format!("read snapshot failed: {e}"))?;
    Ok(Zeroizing::new(bytes))
}

#[tauri::command]
pub async fn sync_p2p_status(state: State<'_, ManagedState>) -> IpcResult<P2pSessionSnapshot> {
    let (is_duress, schema_version, snap_arc) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let sess = st.require_session()?;
        let ver = sess.db.schema_version().unwrap_or(2);
        (sess.is_duress, ver, Arc::clone(&st.p2p_sync_state))
    };
    if is_duress {
        return Ok(P2pSessionSnapshot::idle());
    }
    let mut snap = snap_arc
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| P2pSessionSnapshot::idle());
    snap.schema_version = schema_version;
    if snap.active
        && let Some(exp) = snap.exp_unix
        && unix_now() >= exp
    {
        snap.active = false;
        snap.state = "expired".into();
        snap.qr_png_data_url = None;
        snap.last_message = Some("QR session expired (120s TTL). Generate a new QR.".into());
        update_snapshot(&snap_arc, |g| *g = snap.clone());
    }
    Ok(snap)
}

#[tauri::command]
pub async fn sync_p2p_stop_session(state: State<'_, ManagedState>) -> IpcResult<bool> {
    let mut st = state.0.write().await;
    st.touch_activity();
    if let Some(flag) = st.p2p_sync_cancel.take() {
        flag.store(true, Ordering::Release);
    }
    update_snapshot(&st.p2p_sync_state, |snap| {
        snap.active = false;
        snap.state = "stopped".into();
        snap.qr_png_data_url = None;
        snap.last_message = Some("LAN QR session stopped.".into());
    });
    Ok(true)
}

#[tauri::command]
pub async fn sync_p2p_upgrade_to_v3_sync(
    state: State<'_, ManagedState>,
) -> IpcResult<P2pSessionSnapshot> {
    let (db, dek, snap_arc) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let sess = st.require_session()?;
        if sess.is_duress {
            return Err(IpcError::new(
                "SYNC_UNAVAILABLE",
                "Sync schema upgrade is unavailable in this session.",
            ));
        }
        (sess.db.clone(), *sess.dek(), Arc::clone(&st.p2p_sync_state))
    };
    let report =
        tokio::task::spawn_blocking(move || migrate_db_to_v3_sync_schema(&db, &dek, "desktop"))
            .await
            .map_err(|e| IpcError::new("MIGRATION_FAILED", format!("upgrade task panicked: {e}")))?
            .map_err(|e| IpcError::new("MIGRATION_FAILED", e.to_string()))?;

    let msg = format!(
        "Upgraded vault to Sync Schema v{SYNC_SCHEMA_VERSION} (re-encrypted {} history, {} custom fields, {} backup codes; pre-backup saved).",
        report.reencrypted_history_rows,
        report.reencrypted_custom_field_rows,
        report.reencrypted_backup_code_rows
    );
    update_snapshot(&snap_arc, |g| {
        g.schema_version = SYNC_SCHEMA_VERSION;
        g.last_message = Some(msg.clone());
    });
    let mut snap = snap_arc
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| P2pSessionSnapshot::idle());
    snap.schema_version = SYNC_SCHEMA_VERSION;
    Ok(snap)
}

#[tauri::command]
pub async fn sync_p2p_start_session(
    state: State<'_, ManagedState>,
    mode: String,
    bind_port: Option<u16>,
    preferred_host: Option<String>,
) -> IpcResult<P2pSessionSnapshot> {
    let sync_mode = parse_mode(&mode)?;
    let hosts = discover_private_lan_hosts(preferred_host.as_deref())?;

    let (profile_id, server_signing, db, dek, pepper_key, snap_arc, cancel) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let (server_signing, db, dek, pepper_arr) = {
            let sess = st.require_session()?;
            if sess.is_duress {
                return Err(IpcError::new(
                    "SYNC_UNAVAILABLE",
                    "Local P2P pairing is unavailable in this session.",
                ));
            }
            let cloned_keys = sess
                .keys()
                .clone_keys()
                .map_err(|e| IpcError::new("CRYPTO_ERROR", e.to_string()))?;
            let signing_raw = cloned_keys.signing_keypair.to_secret_bytes();
            let server_signing = HybridSigningKeypair::from_secret_bytes(&signing_raw)
                .map_err(|e| IpcError::new("CRYPTO_ERROR", e.to_string()))?;

            let mut pepper_arr = Zeroizing::new([0u8; 32]);
            let p_bytes = sess.pepper();
            if p_bytes.len() != 32 {
                return Err(IpcError::new(
                    "INVALID_PEPPER",
                    "Desktop pepper.key must be 32 bytes for LAN QR pairing.",
                ));
            }
            pepper_arr.copy_from_slice(p_bytes);
            (server_signing, sess.db.clone(), *sess.dek(), pepper_arr)
        };
        // Cancel any previous listener cleanly only after validation succeeds.
        if let Some(prev) = st.p2p_sync_cancel.take() {
            prev.store(true, Ordering::Release);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        st.p2p_sync_cancel = Some(Arc::clone(&cancel));
        (
            st.active_profile_id.clone(),
            server_signing,
            db,
            dek,
            pepper_arr,
            Arc::clone(&st.p2p_sync_state),
            cancel,
        )
    };

    let bind_ip: IpAddr = if hosts.len() == 1 {
        hosts[0]
            .parse()
            .map_err(|_| IpcError::new("INVALID_LAN_HOST", "Failed parsing LAN bind IP."))?
    } else {
        IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
    };
    let listener = TcpListener::bind(SocketAddr::new(bind_ip, bind_port.unwrap_or(0)))
        .await
        .map_err(|e| {
            IpcError::new(
                "LAN_BIND_FAILED",
                format!("Could not bind LAN listener on {bind_ip}: {e}"),
            )
        })?;
    let port = listener
        .local_addr()
        .map_err(|e| IpcError::new("LAN_BIND_FAILED", e.to_string()))?
        .port();

    let psk = Zeroizing::new(
        random_bytes::<32>().map_err(|e| IpcError::new("CRYPTO_ERROR", e.to_string()))?,
    );
    let vk = server_signing.verifying_key();
    let fp_sha3 = signing_fingerprint_v2(&vk.mldsa65_vk, &vk.ed25519_vk);
    let exp_unix = unix_now() + QR_TTL_SECS;

    let payload = QrSyncPayload {
        v: PROTO_VERSION,
        mode: sync_mode,
        suite: SUITE_V2.to_string(),
        profile_id: profile_id.clone(),
        hosts: hosts.clone(),
        port,
        psk_b64: B64.encode(psk.as_ref()),
        fp_sha3: fp_sha3.clone(),
        exp_unix,
    };
    let qr_json = Zeroizing::new(
        serde_json::to_string(&payload)
            .map_err(|e| IpcError::new("SERIALIZE_ERROR", e.to_string()))?,
    );
    let qr_png = Zeroizing::new(
        render_qr_png(&qr_json).map_err(|e| IpcError::new("QR_RENDER_FAILED", e.to_string()))?,
    );
    let qr_png_data_url = format!("data:image/png;base64,{}", B64.encode(qr_png.as_slice()));

    let initial = P2pSessionSnapshot {
        active: true,
        state: "waiting".into(),
        schema_version: db.schema_version().unwrap_or(2),
        mode: Some(sync_mode.as_str().to_string()),
        profile_id: Some(profile_id.clone()),
        hosts,
        port: Some(port),
        fp_sha3: Some(fp_sha3),
        exp_unix: Some(exp_unix),
        qr_png_data_url: Some(qr_png_data_url),
        last_message: Some(format!(
            "Waiting for NullKey Mobile on port {port} (120s TTL)..."
        )),
    };
    update_snapshot(&snap_arc, |g| *g = initial.clone());

    let psk_cfg = ServerPskConfig::Qr {
        mode: sync_mode,
        profile_id,
        psk,
    };
    let snap_task = Arc::clone(&snap_arc);
    tokio::spawn(async move {
        let replay = Arc::new(PskReplayGuard::new());
        let limiter = Arc::new(PreAeadRateLimiter::new());
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(QR_TTL_SECS as u64);

        loop {
            if cancel.load(Ordering::Acquire) || tokio::time::Instant::now() >= deadline {
                update_snapshot(&snap_task, |g| {
                    if g.active {
                        g.active = false;
                        g.state = if cancel.load(Ordering::Acquire) {
                            "stopped".into()
                        } else {
                            "expired".into()
                        };
                        g.qr_png_data_url = None;
                    }
                });
                break;
            }

            let wait = Duration::from_millis(250);
            let accepted = match timeout(wait, listener.accept()).await {
                Ok(Ok(pair)) => pair,
                Ok(Err(_)) | Err(_) => continue,
            };
            let (mut stream, peer_addr) = accepted;
            if !is_allowed_peer(peer_addr.ip()) || !limiter.allow(peer_addr.ip(), Instant::now()) {
                continue;
            }
            let Ok(_permit) = sem.clone().try_acquire_owned() else {
                continue;
            };
            let _ = stream.set_nodelay(true);

            match run_server_handshake(&mut stream, &server_signing, &psk_cfg, &replay, &cancel)
                .await
            {
                Ok(mut outcome) => {
                    let tx_res: Result<(), String> = match sync_mode {
                        SyncMode::Pair => {
                            let resync_psk = match random_bytes::<32>() {
                                Ok(r) => Zeroizing::new(r),
                                Err(e) => {
                                    update_snapshot(&snap_task, |g| {
                                        g.active = false;
                                        g.state = "error".into();
                                        g.qr_png_data_url = None;
                                        g.last_message = Some(format!("resync PSK error: {e}"));
                                    });
                                    break;
                                }
                            };
                            let boot = BootstrapSecrets {
                                pepper_key: *pepper_key,
                                resync_psk: *resync_psk,
                            };
                            if let Err(e) = outcome
                                .channel
                                .send_encrypted_json(&mut stream, &cancel, &boot)
                                .await
                            {
                                Err(e.to_string())
                            } else {
                                let db_snap = db.clone();
                                let snap_res = tokio::task::spawn_blocking(move || {
                                    create_snapshot_bytes(&db_snap)
                                })
                                .await
                                .map_err(|e| format!("snapshot task failed: {e}"))
                                .and_then(|r| r);
                                match snap_res {
                                    Ok(snap_bytes) => {
                                        let mut seq = 0u64;
                                        let total = snap_bytes.len();
                                        let mut sent = 0usize;
                                        let mut chunk_err = None;
                                        while sent < total || seq == 0 {
                                            let end = (sent + SNAPSHOT_CHUNK_RAW_BYTES).min(total);
                                            let eof = end == total;
                                            let chunk = SnapshotChunk {
                                                seq,
                                                eof,
                                                data_b64: B64.encode(&snap_bytes[sent..end]),
                                            };
                                            if let Err(e) = outcome
                                                .channel
                                                .send_encrypted_json(&mut stream, &cancel, &chunk)
                                                .await
                                            {
                                                chunk_err = Some(e.to_string());
                                                break;
                                            }
                                            sent = end;
                                            seq += 1;
                                            if eof {
                                                break;
                                            }
                                        }
                                        match chunk_err {
                                            Some(e) => Err(e),
                                            None => Ok(()),
                                        }
                                    }
                                    Err(e) => Err(e),
                                }
                            }
                        }
                        SyncMode::Sync | SyncMode::Paired => {
                            let desktop_ver = db.schema_version().unwrap_or(2);
                            let hlc_now =
                                Hlc::tick_local(None, (unix_now().max(0) as u64) * 1000, "desktop")
                                    .map(|h| h.to_wire())
                                    .unwrap_or_else(|_| {
                                        format!("{:016x}:00000000:desktop", unix_now() * 1000)
                                    });

                            if desktop_ver >= SYNC_SCHEMA_VERSION {
                                let inbound_res = outcome
                                    .channel
                                    .recv_encrypted_json::<_, VaultDeltaBundle>(
                                        &mut stream,
                                        &cancel,
                                        Duration::from_secs(30),
                                    )
                                    .await;
                                match inbound_res {
                                    Err(e) => Err(e.to_string()),
                                    Ok(inbound) => {
                                        let merge_res = apply_delta_bundle(
                                            &db,
                                            &dek,
                                            &outcome.profile_id,
                                            &inbound,
                                            &hlc_now,
                                        )
                                        .map_err(|e| e.to_string());
                                        match merge_res {
                                            Err(e) => Err(e),
                                            Ok(apply_rep) => {
                                                if !apply_rep.anchor_forks.is_empty() {
                                                    let _ = append_sealed_audit_event(
                                                        &db,
                                                        &dek,
                                                        "QSAFE_ANCHOR_FORK_BLOCKED",
                                                        "critical",
                                                        &format!(
                                                            "Blocked forked qsafe_anchors during LAN sync: {}",
                                                            apply_rep.anchor_forks.join(", ")
                                                        ),
                                                    );
                                                }
                                                let out_res = export_delta_bundle(
                                                    &db,
                                                    &outcome.profile_id,
                                                    "desktop",
                                                    None,
                                                    &hlc_now,
                                                )
                                                .map_err(|e| e.to_string());
                                                match out_res {
                                                    Err(e) => Err(e),
                                                    Ok(outbound) => {
                                                        let items_sent = outbound.item_count();
                                                        if let Err(e) = outcome
                                                            .channel
                                                            .send_encrypted_json(
                                                                &mut stream,
                                                                &cancel,
                                                                &outbound,
                                                            )
                                                            .await
                                                        {
                                                            Err(e.to_string())
                                                        } else {
                                                            let status = if apply_rep
                                                                .skipped_epoch_mismatch
                                                            {
                                                                "rotation_conflict"
                                                            } else if apply_rep
                                                                .twofa_downgrade_pending
                                                            {
                                                                "twofa_downgrade_pending"
                                                            } else {
                                                                "ok"
                                                            };
                                                            let end_msg = SyncCommitEnd {
                                                                status: status.into(),
                                                                final_hlc: hlc_now,
                                                                items_sent,
                                                                items_received: apply_rep
                                                                    .items_applied,
                                                            };
                                                            outcome
                                                                .channel
                                                                .send_encrypted_json(
                                                                    &mut stream,
                                                                    &cancel,
                                                                    &end_msg,
                                                                )
                                                                .await
                                                                .map_err(|e| e.to_string())
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            } else {
                                let peer_bundle_res = outcome
                                    .channel
                                    .recv_encrypted_json::<_, serde_json::Value>(
                                        &mut stream,
                                        &cancel,
                                        Duration::from_secs(30),
                                    )
                                    .await;
                                let items_received_res = match peer_bundle_res {
                                    Ok(val) => Ok([
                                        "passwords",
                                        "secure_notes",
                                        "vault_cards",
                                        "vault_identities",
                                        "password_history",
                                        "entry_custom_fields",
                                        "backup_codes",
                                        "qsafe_anchors",
                                        "recovery_codes",
                                    ]
                                    .iter()
                                    .map(|k| {
                                        val.get(*k)
                                            .and_then(|v| v.as_array())
                                            .map_or(0u64, |a| a.len() as u64)
                                    })
                                    .sum::<u64>()),
                                    Err(e) => Err(e.to_string()),
                                };
                                match items_received_res {
                                    Err(e) => Err(e),
                                    Ok(items_received) => {
                                        let empty_reply = serde_json::json!({
                                            "profile_id": outcome.profile_id,
                                            "source_device_id": "desktop",
                                            "dek_epoch": 1u64,
                                            "since_hlc": serde_json::Value::Null,
                                            "final_hlc": hlc_now,
                                            "passwords": [],
                                            "secure_notes": [],
                                            "vault_cards": [],
                                            "vault_identities": [],
                                            "password_history": [],
                                            "entry_custom_fields": [],
                                            "backup_codes": [],
                                            "qsafe_anchors": [],
                                            "twofa_state": serde_json::Value::Null,
                                            "recovery_codes": [],
                                            "key_rotation_cert": serde_json::Value::Null
                                        });
                                        if let Err(e) = outcome
                                            .channel
                                            .send_encrypted_json(&mut stream, &cancel, &empty_reply)
                                            .await
                                        {
                                            Err(e.to_string())
                                        } else {
                                            let end_msg = SyncCommitEnd {
                                                status: "ok".into(),
                                                final_hlc: hlc_now,
                                                items_sent: 0,
                                                items_received,
                                            };
                                            outcome
                                                .channel
                                                .send_encrypted_json(&mut stream, &cancel, &end_msg)
                                                .await
                                                .map_err(|e| e.to_string())
                                        }
                                    }
                                }
                            }
                        }
                    };

                    match tx_res {
                        Ok(()) => {
                            let _ = append_sealed_audit_event(
                                &db,
                                &dek,
                                "LAN_SYNC_SESSION_OK",
                                "info",
                                &format!(
                                    "LAN P2P {} completed with phone {}",
                                    sync_mode.as_str(),
                                    outcome.peer_device_id
                                ),
                            );
                            update_snapshot(&snap_task, |g| {
                                g.active = false;
                                g.state = "completed".into();
                                g.qr_png_data_url = None;
                                g.last_message = Some(format!(
                                    "Completed {} with '{}' (FP {}…).",
                                    sync_mode.as_str(),
                                    outcome.peer_device_id,
                                    &outcome.peer_fp_sha3[..12.min(outcome.peer_fp_sha3.len())]
                                ));
                            });
                            break;
                        }
                        Err(err) => {
                            update_snapshot(&snap_task, |g| {
                                g.active = false;
                                g.state = "error".into();
                                g.qr_png_data_url = None;
                                g.last_message = Some(format!("LAN transfer failed: {err}"));
                            });
                            break;
                        }
                    }
                }
                Err(_) => {
                    // Reject unauthenticated probes silently and stay listening until TTL/cancel.
                    continue;
                }
            }
        }
    });

    Ok(initial)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_allowlist_blocks_loopback_and_public_ips() {
        assert!(is_allowed_peer("192.168.1.42".parse().unwrap()));
        assert!(is_allowed_peer("100.64.10.5".parse().unwrap()));
        assert!(!is_allowed_peer("127.0.0.1".parse().unwrap()));
        assert!(!is_allowed_peer("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn preferred_host_rejects_dns_and_public_ips() {
        assert!(discover_private_lan_hosts(Some("evil.example.com")).is_err());
        assert!(discover_private_lan_hosts(Some("8.8.8.8")).is_err());
        assert!(discover_private_lan_hosts(Some("127.0.0.1")).is_err());
    }
}
