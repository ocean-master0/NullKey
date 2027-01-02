//! Camera-Free Desktop↔Mobile LAN Sync (`_nullkey._tcp.local.` mDNS + RFC 9382 Ristretto255 SPAKE2)
//! plus Desktop IPC viewers/editors for synced **Passkeys** and **CRDT Tags/Folders**.
//!
//! Zero new external crates — uses locked `curve25519-dalek 5.1.0`, `sha2 0.11.3`, `uuid`, and
//! existing `apm_services::sync_p2p` (`ML-KEM-1024 + X25519` + `XChaCha20-Poly1305`).

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use apm_core::audit_log::append_sealed_audit_event;
use apm_core::sync_delta::{Hlc, SYNC_SCHEMA_VERSION};
use apm_core::sync_merge::{
    AAD_PASSKEY_V1, AAD_TAGS_V1, CTX_PASSKEY_V1, CTX_TAGS_V1, SETTING_PASSKEYS_V1, SETTING_TAGS_V1,
    VaultDeltaBundle, apply_delta_bundle, export_delta_bundle,
};
use apm_crypto::aead::{decrypt_v3_field_b64, encrypt_v3_field_b64};
use apm_crypto::kdf::{constant_time_eq, hkdf_sha3_256, hmac_sha3_256};
use apm_crypto::memlock::random_bytes;
use apm_crypto::pqc::{HybridSigningKeypair, signing_fingerprint_v2};
use apm_services::sync_p2p::{
    MAX_CONCURRENT_CONNS, PreAeadRateLimiter, PskReplayGuard, ServerPskConfig, SyncCommitEnd,
    SyncMode, run_server_handshake, validate_lan_host_ip,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha512};
use tauri::State;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::commands::sync_p2p::discover_private_lan_hosts;
use crate::error::{IpcError, IpcResult};
use crate::state::ManagedState;

const PAKE_CONTEXT_LABEL: &[u8] = b"nullkey-spake2-ristretto255-v1";
const PAKE_TTL_SECS: i64 = 120;
const PAKE_MAX_FRAME: usize = 16 * 1024;
const MDNS_MULTICAST_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const MDNS_PORT: u16 = 5353;

type Key32 = Zeroizing<[u8; 32]>;
type PakeOutputs = (Key32, String, [u8; 32]);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PakeWireClientHello {
    pub client_pub_b64: String,
    pub device_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PakeWireServerReply {
    pub server_pub_b64: String,
    pub profile_id: String,
    pub server_fp_sha3: String,
    pub server_confirm_mac_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PakeWireClientConfirm {
    pub client_confirm_mac_b64: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PakeSessionSnapshot {
    pub active: bool,
    pub state: String,
    pub pairing_code: Option<String>,
    pub sas_code: Option<String>,
    pub profile_id: Option<String>,
    pub hosts: Vec<String>,
    pub port: Option<u16>,
    pub exp_unix: Option<i64>,
    pub mdns_active: bool,
    pub last_message: Option<String>,
}

impl PakeSessionSnapshot {
    pub fn idle() -> Self {
        Self {
            active: false,
            state: "idle".into(),
            pairing_code: None,
            sas_code: None,
            profile_id: None,
            hosts: Vec::new(),
            port: None,
            exp_unix: None,
            mdns_active: false,
            last_message: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredPasskey {
    credential_id_b64: String,
    rp_id: String,
    #[serde(default)]
    rp_name: String,
    #[serde(default)]
    user_handle_b64: String,
    #[serde(default)]
    user_name: String,
    #[serde(default)]
    user_display_name: String,
    alg: i64,
    priv_key_b64: String,
    #[serde(default)]
    sign_count: u32,
    #[serde(default)]
    created_at_unix: i64,
    #[serde(default)]
    last_used_at_unix: i64,
    #[serde(default)]
    deleted: bool,
    #[serde(default)]
    updated_at_unix: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DesktopPasskeySummary {
    pub credential_id_b64: String,
    pub rp_id: String,
    pub rp_name: String,
    pub user_name: String,
    pub user_display_name: String,
    pub algorithm_name: String,
    pub sign_count: u32,
    pub created_at_unix: i64,
    pub last_used_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct TagStore {
    #[serde(default)]
    tags: BTreeMap<String, StoredTag>,
    #[serde(default)]
    assignments: BTreeMap<String, BTreeMap<String, TagEdge>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredTag {
    id: String,
    name: String,
    color_hex: String,
    #[serde(default)]
    parent_id: Option<String>,
    #[serde(default)]
    deleted: bool,
    updated_hlc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TagEdge {
    assigned: bool,
    updated_hlc: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DesktopTagView {
    pub id: String,
    pub name: String,
    pub color_hex: String,
    pub parent_id: Option<String>,
    pub item_count: u32,
    pub updated_hlc: String,
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn generator_point(label: &[u8]) -> RistrettoPoint {
    let digest: [u8; 64] = Sha512::digest(label).into();
    RistrettoPoint::from_uniform_bytes(&digest)
}

fn password_scalar(pairing_code: &str) -> Result<Scalar, String> {
    let norm: String = pairing_code
        .trim()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if norm.chars().count() < 6 {
        return Err("Pairing code must be at least 6 characters/digits.".into());
    }
    let mut h = Sha512::new();
    h.update(b"nullkey-spake2-pw-v1");
    h.update(norm.as_bytes());
    let wide: [u8; 64] = h.finalize().into();
    Ok(Scalar::from_bytes_mod_order_wide(&wide))
}

fn push_lp(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn derive_pake_outputs(
    p_client: &[u8; 32],
    p_server: &[u8; 32],
    shared_k: &[u8; 32],
    w_bytes: &[u8; 32],
) -> Result<PakeOutputs, String> {
    let mut transcript = Zeroizing::new(Vec::with_capacity(256));
    push_lp(&mut transcript, PAKE_CONTEXT_LABEL);
    push_lp(&mut transcript, p_client);
    push_lp(&mut transcript, p_server);
    push_lp(&mut transcript, shared_k);
    push_lp(&mut transcript, w_bytes);
    let tt_digest: [u8; 64] = Sha512::digest(&*transcript).into();

    let psk = hkdf_sha3_256(&tt_digest, None, b"nk-pake-psk-v1").map_err(|e| e.to_string())?;
    let sas_raw = hmac_sha3_256(&*psk, b"nk-pake-sas-v1").map_err(|e| e.to_string())?;
    let sas_num = u32::from_be_bytes([sas_raw[0], sas_raw[1], sas_raw[2], sas_raw[3]]) % 1_000_000;
    let confirm_key =
        hkdf_sha3_256(&tt_digest, None, b"nk-pake-confirm-v1").map_err(|e| e.to_string())?;
    Ok((psk, format!("{sas_num:06}"), *confirm_key))
}

fn server_spake2_exchange(
    pairing_code: &str,
    client_pub_b64: &str,
) -> Result<(String, PakeOutputs), String> {
    let w = password_scalar(pairing_code)?;
    let m = generator_point(b"NullKey-SPAKE2-M-v1");
    let n = generator_point(b"NullKey-SPAKE2-N-v1");
    let y_wide = Zeroizing::new(random_bytes::<64>().map_err(|e| e.to_string())?);
    let y = Scalar::from_bytes_mod_order_wide(&y_wide);
    let pb = (y * RISTRETTO_BASEPOINT_POINT + w * n).compress().0;

    let pa_vec = B64
        .decode(client_pub_b64.trim())
        .map_err(|_| "invalid client PAKE public base64".to_string())?;
    let pa: [u8; 32] = pa_vec
        .as_slice()
        .try_into()
        .map_err(|_| "client PAKE public message must be 32 bytes".to_string())?;
    let p_a = CompressedRistretto(pa)
        .decompress()
        .ok_or_else(|| "invalid client Ristretto255 point".to_string())?;

    let shared = y * (p_a - w * m);
    if shared == RistrettoPoint::default() {
        return Err("degenerate PAKE shared point rejected".into());
    }
    let out = derive_pake_outputs(&pa, &pb, &shared.compress().0, &w.to_bytes())?;
    Ok((B64.encode(pb), out))
}

async fn read_pake_json<T: DeserializeOwned>(stream: &mut TcpStream) -> Result<T, String> {
    let mut len_buf = [0u8; 4];
    timeout(Duration::from_secs(10), stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| "PAKE read timeout".to_string())?
        .map_err(|e| format!("PAKE read failed: {e}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > PAKE_MAX_FRAME {
        return Err("invalid PAKE frame length".into());
    }
    let mut buf = vec![0u8; len];
    timeout(Duration::from_secs(10), stream.read_exact(&mut buf))
        .await
        .map_err(|_| "PAKE body timeout".to_string())?
        .map_err(|e| format!("PAKE body read failed: {e}"))?;
    serde_json::from_slice(&buf).map_err(|e| format!("invalid PAKE JSON: {e}"))
}

async fn write_pake_json<T: Serialize>(stream: &mut TcpStream, msg: &T) -> Result<(), String> {
    let body = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
    let len = (body.len() as u32).to_be_bytes();
    timeout(Duration::from_secs(10), async {
        stream.write_all(&len).await?;
        stream.write_all(&body).await
    })
    .await
    .map_err(|_| "PAKE write timeout".to_string())?
    .map_err(|e| format!("PAKE write failed: {e}"))
}

// ==================== ZERO-DEP mDNS RESPONDER (`_nullkey._tcp.local.`) ====================

fn write_dns_name(buf: &mut Vec<u8>, labels: &[&str]) {
    for lbl in labels {
        let b = lbl.as_bytes();
        buf.push(b.len() as u8);
        buf.extend_from_slice(b);
    }
    buf.push(0);
}

fn build_mdns_announcement(instance: &str, profile_id: &str, ipv4: Ipv4Addr, port: u16) -> Vec<u8> {
    let host_label = format!("nullkey-{}", &instance[..8.min(instance.len())]);
    let mut pkt = Vec::with_capacity(256);
    // DNS Header: response + authoritative, 0 questions, 4 answers
    pkt.extend_from_slice(&[
        0x00, 0x00, 0x84, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
    ]);
    // 1. PTR: _nullkey._tcp.local. -> <instance>._nullkey._tcp.local.
    write_dns_name(&mut pkt, &["_nullkey", "_tcp", "local"]);
    pkt.extend_from_slice(&12u16.to_be_bytes()); // PTR
    pkt.extend_from_slice(&1u16.to_be_bytes()); // IN
    pkt.extend_from_slice(&120u32.to_be_bytes()); // TTL
    let mut rdata = Vec::new();
    write_dns_name(&mut rdata, &[instance, "_nullkey", "_tcp", "local"]);
    pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&rdata);
    // 2. SRV
    write_dns_name(&mut pkt, &[instance, "_nullkey", "_tcp", "local"]);
    pkt.extend_from_slice(&33u16.to_be_bytes()); // SRV
    pkt.extend_from_slice(&0x8001u16.to_be_bytes()); // cache-flush IN
    pkt.extend_from_slice(&120u32.to_be_bytes());
    rdata.clear();
    rdata.extend_from_slice(&0u16.to_be_bytes()); // priority
    rdata.extend_from_slice(&0u16.to_be_bytes()); // weight
    rdata.extend_from_slice(&port.to_be_bytes());
    write_dns_name(&mut rdata, &[&host_label, "local"]);
    pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&rdata);
    // 3. TXT
    write_dns_name(&mut pkt, &[instance, "_nullkey", "_tcp", "local"]);
    pkt.extend_from_slice(&16u16.to_be_bytes()); // TXT
    pkt.extend_from_slice(&0x8001u16.to_be_bytes());
    pkt.extend_from_slice(&120u32.to_be_bytes());
    rdata.clear();
    for kv in [
        "v=2".to_string(),
        format!("profile={profile_id}"),
        "mode=pake".into(),
    ] {
        let b = kv.as_bytes();
        rdata.push(b.len() as u8);
        rdata.extend_from_slice(b);
    }
    pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&rdata);
    // 4. A
    write_dns_name(&mut pkt, &[&host_label, "local"]);
    pkt.extend_from_slice(&1u16.to_be_bytes()); // A
    pkt.extend_from_slice(&0x8001u16.to_be_bytes());
    pkt.extend_from_slice(&120u32.to_be_bytes());
    pkt.extend_from_slice(&4u16.to_be_bytes());
    pkt.extend_from_slice(&ipv4.octets());
    pkt
}

fn spawn_mdns_announcer(
    instance: String,
    profile_id: String,
    ipv4: Ipv4Addr,
    port: u16,
    cancel: Arc<AtomicBool>,
) -> bool {
    let Ok(sock) = UdpSocket::bind(SocketAddrV4::new(ipv4, 0)) else {
        return false;
    };
    let pkt = build_mdns_announcement(&instance, &profile_id, ipv4, port);
    let target = SocketAddrV4::new(MDNS_MULTICAST_V4, MDNS_PORT);
    let _ = sock.send_to(&pkt, target);
    std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(PAKE_TTL_SECS as u64);
        while !cancel.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_secs(3));
            if cancel.load(Ordering::Acquire) {
                break;
            }
            let _ = sock.send_to(&pkt, target);
        }
    });
    true
}

fn update_pake(slot: &Arc<Mutex<PakeSessionSnapshot>>, f: impl FnOnce(&mut PakeSessionSnapshot)) {
    if let Ok(mut g) = slot.lock() {
        f(&mut g);
    }
}

#[tauri::command]
pub async fn sync_p2p_pake_status(
    state: State<'_, ManagedState>,
) -> IpcResult<PakeSessionSnapshot> {
    let (is_duress, slot) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let sess = st.require_session()?;
        (sess.is_duress, Arc::clone(&st.pake_sync_state))
    };
    if is_duress {
        return Ok(PakeSessionSnapshot::idle());
    }
    let mut snap = slot
        .lock()
        .map(|g| g.clone())
        .unwrap_or_else(|_| PakeSessionSnapshot::idle());
    if snap.active
        && let Some(exp) = snap.exp_unix
        && unix_now() >= exp
    {
        snap.active = false;
        snap.state = "expired".into();
        snap.pairing_code = None;
        snap.last_message = Some("Pairing code expired (120s TTL).".into());
        update_pake(&slot, |g| *g = snap.clone());
    }
    Ok(snap)
}

#[tauri::command]
pub async fn sync_p2p_stop_pake_session(state: State<'_, ManagedState>) -> IpcResult<bool> {
    let mut st = state.0.write().await;
    st.touch_activity();
    if let Some(flag) = st.pake_sync_cancel.take() {
        flag.store(true, Ordering::Release);
    }
    update_pake(&st.pake_sync_state, |snap| {
        snap.active = false;
        snap.state = "stopped".into();
        snap.pairing_code = None;
        snap.last_message = Some("Camera-free pairing stopped.".into());
    });
    Ok(true)
}

#[tauri::command]
pub async fn sync_p2p_start_pake_session(
    state: State<'_, ManagedState>,
    preferred_host: Option<String>,
) -> IpcResult<PakeSessionSnapshot> {
    let hosts = discover_private_lan_hosts(preferred_host.as_deref())?;
    let (profile_id, server_signing, db, dek, slot, cancel) = {
        let mut st = state.0.write().await;
        st.touch_activity();
        let (server_signing, db, dek) = {
            let sess = st.require_session()?;
            if sess.is_duress {
                return Err(IpcError::new(
                    "SYNC_UNAVAILABLE",
                    "Camera-free pairing is disabled in decoy session.",
                ));
            }
            if sess.db.schema_version().unwrap_or(2) < SYNC_SCHEMA_VERSION {
                return Err(IpcError::new(
                    "UPGRADE_REQUIRED",
                    "Upgrade vault to Sync Schema v3 first for full bidirectional sync.",
                ));
            }
            let cloned = sess
                .keys()
                .clone_keys()
                .map_err(|e| IpcError::new("CRYPTO_ERROR", e.to_string()))?;
            let sk =
                HybridSigningKeypair::from_secret_bytes(&cloned.signing_keypair.to_secret_bytes())
                    .map_err(|e| IpcError::new("CRYPTO_ERROR", e.to_string()))?;
            (sk, sess.db.clone(), *sess.dek())
        };
        if let Some(prev) = st.pake_sync_cancel.take() {
            prev.store(true, Ordering::Release);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        st.pake_sync_cancel = Some(Arc::clone(&cancel));
        (
            st.active_profile_id.clone(),
            server_signing,
            db,
            dek,
            Arc::clone(&st.pake_sync_state),
            cancel,
        )
    };

    let rand4 = random_bytes::<4>().map_err(|e| IpcError::new("CRYPTO_ERROR", e.to_string()))?;
    let code_num = u32::from_be_bytes(rand4) % 1_000_000;
    let pairing_code = format!("{code_num:06}");

    let bind_ip: IpAddr = hosts[0]
        .parse()
        .map_err(|_| IpcError::new("INVALID_LAN_HOST", "Failed parsing LAN bind IP."))?;
    let listener = TcpListener::bind(SocketAddr::new(bind_ip, 0))
        .await
        .map_err(|e| IpcError::new("LAN_BIND_FAILED", format!("Bind failed: {e}")))?;
    let port = listener
        .local_addr()
        .map_err(|e| IpcError::new("LAN_BIND_FAILED", e.to_string()))?
        .port();

    let mdns_active = match bind_ip {
        IpAddr::V4(v4) => spawn_mdns_announcer(
            format!("NullKey-{}", &profile_id[..profile_id.len().min(12)]),
            profile_id.clone(),
            v4,
            port,
            Arc::clone(&cancel),
        ),
        IpAddr::V6(_) => false,
    };

    let vk = server_signing.verifying_key();
    let fp_sha3 = signing_fingerprint_v2(&vk.mldsa65_vk, &vk.ed25519_vk);
    let exp_unix = unix_now() + PAKE_TTL_SECS;

    let initial = PakeSessionSnapshot {
        active: true,
        state: "waiting".into(),
        pairing_code: Some(pairing_code.clone()),
        sas_code: None,
        profile_id: Some(profile_id.clone()),
        hosts,
        port: Some(port),
        exp_unix: Some(exp_unix),
        mdns_active,
        last_message: Some(format!(
            "Enter code {pairing_code} on NullKey Mobile (mDNS {}).",
            if mdns_active {
                "broadcasting"
            } else {
                "IP manual"
            }
        )),
    };
    update_pake(&slot, |g| *g = initial.clone());

    let slot_task = Arc::clone(&slot);
    tokio::spawn(async move {
        let replay = Arc::new(PskReplayGuard::new());
        let limiter = Arc::new(PreAeadRateLimiter::new());
        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
        let deadline = tokio::time::Instant::now() + Duration::from_secs(PAKE_TTL_SECS as u64);

        loop {
            if cancel.load(Ordering::Acquire) || tokio::time::Instant::now() >= deadline {
                update_pake(&slot_task, |g| {
                    if g.active {
                        g.active = false;
                        g.state = if cancel.load(Ordering::Acquire) {
                            "stopped".into()
                        } else {
                            "expired".into()
                        };
                        g.pairing_code = None;
                    }
                });
                break;
            }
            let accepted = match timeout(Duration::from_millis(250), listener.accept()).await {
                Ok(Ok(pair)) => pair,
                _ => continue,
            };
            let (mut stream, peer_addr) = accepted;
            if validate_lan_host_ip(&peer_addr.ip().to_string()).is_err()
                || !limiter.allow(peer_addr.ip(), Instant::now())
            {
                continue;
            }
            let Ok(_permit) = sem.clone().try_acquire_owned() else {
                continue;
            };
            let _ = stream.set_nodelay(true);

            let res: Result<(String, u64, u64), String> = async {
                let hello: PakeWireClientHello = read_pake_json(&mut stream).await?;
                let (server_pub_b64, (psk, sas_code, confirm_key)) =
                    server_spake2_exchange(&pairing_code, &hello.client_pub_b64)?;
                let srv_mac =
                    hmac_sha3_256(&confirm_key, b"server-confirm").map_err(|e| e.to_string())?;
                write_pake_json(
                    &mut stream,
                    &PakeWireServerReply {
                        server_pub_b64,
                        profile_id: profile_id.clone(),
                        server_fp_sha3: fp_sha3.clone(),
                        server_confirm_mac_b64: B64.encode(srv_mac),
                    },
                )
                .await?;
                let confirm: PakeWireClientConfirm = read_pake_json(&mut stream).await?;
                let expected_cli =
                    hmac_sha3_256(&confirm_key, b"client-confirm").map_err(|e| e.to_string())?;
                let got_cli = B64
                    .decode(confirm.client_confirm_mac_b64.trim())
                    .map_err(|_| "invalid confirm MAC base64".to_string())?;
                if !constant_time_eq(&expected_cli, &got_cli) {
                    return Err("Pairing code mismatch on phone.".into());
                }
                update_pake(&slot_task, |g| g.sas_code = Some(sas_code.clone()));

                let psk_cfg = ServerPskConfig::Qr {
                    mode: SyncMode::Sync,
                    profile_id: profile_id.clone(),
                    psk,
                };
                let mut outcome =
                    run_server_handshake(&mut stream, &server_signing, &psk_cfg, &replay, &cancel)
                        .await
                        .map_err(|e| e.to_string())?;

                let hlc_now = Hlc::tick_local(None, (unix_now().max(0) as u64) * 1000, "desktop")
                    .map(|h| h.to_wire())
                    .unwrap_or_else(|_| format!("{:016x}:00000000:desktop", unix_now() * 1000));

                let inbound: VaultDeltaBundle = outcome
                    .channel
                    .recv_encrypted_json(&mut stream, &cancel, Duration::from_secs(30))
                    .await
                    .map_err(|e| e.to_string())?;
                let apply_rep =
                    apply_delta_bundle(&db, &dek, &outcome.profile_id, &inbound, &hlc_now)
                        .map_err(|e| e.to_string())?;
                let outbound =
                    export_delta_bundle(&db, &outcome.profile_id, "desktop", None, &hlc_now)
                        .map_err(|e| e.to_string())?;
                let sent = outbound.item_count();
                outcome
                    .channel
                    .send_encrypted_json(&mut stream, &cancel, &outbound)
                    .await
                    .map_err(|e| e.to_string())?;
                let status = if apply_rep.skipped_epoch_mismatch {
                    "rotation_conflict"
                } else if apply_rep.twofa_downgrade_pending {
                    "twofa_downgrade_pending"
                } else {
                    "ok"
                };
                outcome
                    .channel
                    .send_encrypted_json(
                        &mut stream,
                        &cancel,
                        &SyncCommitEnd {
                            status: status.into(),
                            final_hlc: hlc_now,
                            items_sent: sent,
                            items_received: apply_rep.items_applied,
                        },
                    )
                    .await
                    .map_err(|e| e.to_string())?;
                Ok((sas_code, sent, apply_rep.items_applied))
            }
            .await;

            match res {
                Ok((sas, sent, recv)) => {
                    let _ = append_sealed_audit_event(
                        &db,
                        &dek,
                        "LAN_PAKE_SYNC_OK",
                        "info",
                        &format!("SPAKE2 2-way sync completed (sent={sent}, recv={recv})"),
                    );
                    update_pake(&slot_task, |g| {
                        g.active = false;
                        g.state = "completed".into();
                        g.pairing_code = None;
                        g.sas_code = Some(sas);
                        g.last_message = Some(format!(
                            "2-way sync complete (sent {sent}, received {recv}) including passkeys & tags."
                        ));
                    });
                    break;
                }
                Err(err) => {
                    update_pake(&slot_task, |g| {
                        g.last_message = Some(format!("Pairing attempt rejected: {err}"));
                    });
                    continue;
                }
            }
        }
    });

    Ok(initial)
}

// ==================== SYNCED PASSKEYS & TAGS IPC (Desktop View / Edit) ====================

fn load_desktop_passkeys(
    db: &apm_core::db::Database,
    dek: &[u8; 32],
) -> IpcResult<Vec<StoredPasskey>> {
    let Some(enc) = db
        .get_setting::<String>(SETTING_PASSKEYS_V1)
        .map_err(|e| IpcError::new("DB_ERROR", e.to_string()))?
    else {
        return Ok(Vec::new());
    };
    let json = decrypt_v3_field_b64(&enc, dek, CTX_PASSKEY_V1, AAD_PASSKEY_V1)
        .map_err(|e| IpcError::new("CRYPTO_ERROR", e.to_string()))?;
    serde_json::from_str(&json).map_err(|e| IpcError::new("PARSE_ERROR", e.to_string()))
}

fn save_desktop_passkeys(
    db: &apm_core::db::Database,
    dek: &[u8; 32],
    list: &[StoredPasskey],
) -> IpcResult<()> {
    let json = Zeroizing::new(
        serde_json::to_string(list).map_err(|e| IpcError::new("SERIALIZE_ERROR", e.to_string()))?,
    );
    let enc = encrypt_v3_field_b64(&json, dek, CTX_PASSKEY_V1, AAD_PASSKEY_V1)
        .map_err(|e| IpcError::new("CRYPTO_ERROR", e.to_string()))?;
    db.save_setting(SETTING_PASSKEYS_V1, &enc)
        .map_err(|e| IpcError::new("DB_ERROR", e.to_string()))
}

#[tauri::command]
pub async fn sync_p2p_list_passkeys(
    state: State<'_, ManagedState>,
) -> IpcResult<Vec<DesktopPasskeySummary>> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let sess = st.require_session()?;
    if sess.is_duress {
        return Ok(Vec::new());
    }
    let mut out: Vec<DesktopPasskeySummary> = load_desktop_passkeys(&sess.db, sess.dek())?
        .into_iter()
        .filter(|p| !p.deleted)
        .map(|p| DesktopPasskeySummary {
            credential_id_b64: p.credential_id_b64,
            rp_id: p.rp_id,
            rp_name: p.rp_name,
            user_name: p.user_name,
            user_display_name: p.user_display_name,
            algorithm_name: match p.alg {
                -7 => "ES256".into(),
                -8 => "EdDSA".into(),
                _ => "UNKNOWN".into(),
            },
            sign_count: p.sign_count,
            created_at_unix: p.created_at_unix,
            last_used_at_unix: p.last_used_at_unix,
        })
        .collect();
    out.sort_by_key(|p| std::cmp::Reverse(p.last_used_at_unix));
    Ok(out)
}

#[tauri::command]
pub async fn sync_p2p_delete_passkey(
    state: State<'_, ManagedState>,
    credential_id_b64: String,
) -> IpcResult<bool> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let sess = st.require_session()?;
    if sess.is_duress {
        return Err(IpcError::new(
            "SYNC_UNAVAILABLE",
            "Unavailable in decoy session.",
        ));
    }
    let mut list = load_desktop_passkeys(&sess.db, sess.dek())?;
    let target = credential_id_b64.trim();
    let mut changed = false;
    let now = unix_now();
    for p in &mut list {
        if p.credential_id_b64 == target && !p.deleted {
            p.deleted = true;
            p.updated_at_unix = now;
            changed = true;
        }
    }
    if changed {
        save_desktop_passkeys(&sess.db, sess.dek(), &list)?;
    }
    Ok(changed)
}

fn load_desktop_tags(db: &apm_core::db::Database, dek: &[u8; 32]) -> IpcResult<TagStore> {
    let Some(enc) = db
        .get_setting::<String>(SETTING_TAGS_V1)
        .map_err(|e| IpcError::new("DB_ERROR", e.to_string()))?
    else {
        return Ok(TagStore::default());
    };
    let json = decrypt_v3_field_b64(&enc, dek, CTX_TAGS_V1, AAD_TAGS_V1)
        .map_err(|e| IpcError::new("CRYPTO_ERROR", e.to_string()))?;
    serde_json::from_str(&json).map_err(|e| IpcError::new("PARSE_ERROR", e.to_string()))
}

fn save_desktop_tags(
    db: &apm_core::db::Database,
    dek: &[u8; 32],
    store: &TagStore,
) -> IpcResult<()> {
    let json = Zeroizing::new(
        serde_json::to_string(store)
            .map_err(|e| IpcError::new("SERIALIZE_ERROR", e.to_string()))?,
    );
    let enc = encrypt_v3_field_b64(&json, dek, CTX_TAGS_V1, AAD_TAGS_V1)
        .map_err(|e| IpcError::new("CRYPTO_ERROR", e.to_string()))?;
    db.save_setting(SETTING_TAGS_V1, &enc)
        .map_err(|e| IpcError::new("DB_ERROR", e.to_string()))
}

fn desktop_hlc(prev: Option<&str>) -> String {
    let now_ms = (unix_now().max(0) as u64) * 1000;
    let prev_hlc = prev.and_then(|s| Hlc::parse(s).ok());
    Hlc::tick_local(prev_hlc.as_ref(), now_ms, "desktop")
        .map(|h| h.to_wire())
        .unwrap_or_else(|_| format!("{now_ms:016x}:00000000:desktop"))
}

#[tauri::command]
pub async fn sync_p2p_list_tags(state: State<'_, ManagedState>) -> IpcResult<Vec<DesktopTagView>> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let sess = st.require_session()?;
    if sess.is_duress {
        return Ok(Vec::new());
    }
    let store = load_desktop_tags(&sess.db, sess.dek())?;
    let mut counts: BTreeMap<&str, u32> = BTreeMap::new();
    for edges in store.assignments.values() {
        for (tid, e) in edges {
            if e.assigned {
                *counts.entry(tid.as_str()).or_insert(0) += 1;
            }
        }
    }
    let mut out: Vec<DesktopTagView> = store
        .tags
        .values()
        .filter(|t| !t.deleted)
        .map(|t| DesktopTagView {
            id: t.id.clone(),
            name: t.name.clone(),
            color_hex: t.color_hex.clone(),
            parent_id: t.parent_id.clone(),
            item_count: counts.get(t.id.as_str()).copied().unwrap_or(0),
            updated_hlc: t.updated_hlc.clone(),
        })
        .collect();
    out.sort_by_key(|t| t.name.to_ascii_lowercase());
    Ok(out)
}

#[tauri::command]
pub async fn sync_p2p_upsert_tag(
    state: State<'_, ManagedState>,
    id: Option<String>,
    name: String,
    color_hex: String,
    parent_id: Option<String>,
) -> IpcResult<DesktopTagView> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let sess = st.require_session()?;
    if sess.is_duress {
        return Err(IpcError::new(
            "SYNC_UNAVAILABLE",
            "Unavailable in decoy session.",
        ));
    }
    let clean_name = name.trim();
    if clean_name.is_empty() || clean_name.chars().count() > 48 {
        return Err(IpcError::new(
            "INVALID_INPUT",
            "Tag name must be 1..=48 characters.",
        ));
    }
    let mut store = load_desktop_tags(&sess.db, sess.dek())?;
    let tag_id = id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| Uuid::new_v4().to_string());
    let clean_parent = parent_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref pid) = clean_parent {
        let mut cur = Some(pid.as_str());
        let mut seen = HashSet::new();
        while let Some(p) = cur {
            if p == tag_id || !seen.insert(p) {
                return Err(IpcError::new(
                    "INVALID_INPUT",
                    "Circular parent folder rejected.",
                ));
            }
            cur = store.tags.get(p).and_then(|t| t.parent_id.as_deref());
        }
    }
    let color = if color_hex.len() == 7
        && color_hex.starts_with('#')
        && color_hex[1..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        color_hex.to_ascii_uppercase()
    } else {
        "#047857".into()
    };
    let hlc = desktop_hlc(store.tags.get(&tag_id).map(|t| t.updated_hlc.as_str()));
    store.tags.insert(
        tag_id.clone(),
        StoredTag {
            id: tag_id.clone(),
            name: clean_name.to_string(),
            color_hex: color.clone(),
            parent_id: clean_parent.clone(),
            deleted: false,
            updated_hlc: hlc.clone(),
        },
    );
    save_desktop_tags(&sess.db, sess.dek(), &store)?;
    Ok(DesktopTagView {
        id: tag_id,
        name: clean_name.to_string(),
        color_hex: color,
        parent_id: clean_parent,
        item_count: 0,
        updated_hlc: hlc,
    })
}

#[tauri::command]
pub async fn sync_p2p_delete_tag(
    state: State<'_, ManagedState>,
    tag_id: String,
) -> IpcResult<bool> {
    let mut st = state.0.write().await;
    st.touch_activity();
    let sess = st.require_session()?;
    if sess.is_duress {
        return Err(IpcError::new(
            "SYNC_UNAVAILABLE",
            "Unavailable in decoy session.",
        ));
    }
    let mut store = load_desktop_tags(&sess.db, sess.dek())?;
    let tid = tag_id.trim();
    let Some(existing) = store.tags.get(tid).cloned() else {
        return Ok(false);
    };
    let hlc = desktop_hlc(Some(&existing.updated_hlc));
    store.tags.insert(
        tid.to_string(),
        StoredTag {
            deleted: true,
            updated_hlc: hlc.clone(),
            ..existing
        },
    );
    for edges in store.assignments.values_mut() {
        if let Some(edge) = edges.get_mut(tid)
            && edge.assigned
        {
            edge.assigned = false;
            edge.updated_hlc = hlc.clone();
        }
    }
    save_desktop_tags(&sess.db, sess.dek(), &store)?;
    Ok(true)
}
