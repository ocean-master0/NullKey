//! Hardened LAN P2P sync wire protocol (`nk-lan-p2p v2`).
//!
//! Security properties matching `06-api-contracts.md` & `08-computation_logic-engine-spec.md`:
//! - Strictly private-CIDR IP literals only (`no DNS`, `<= 8`, rejects loopback/link-local/public).
//! - Constant-time `mac_init` check over `psk` (`qr.psk` or per-device `resync_psk`, NEVER `[0u8; 32]`)
//!   **before** allocating `ML-KEM-1024` / `ML-DSA-65`.
//! - `5s` pre-AEAD read timeout, `<= 1/s/IP` rate limit, max `4` concurrent connections.
//! - Ephemeral hybrid forward secrecy (`ML-KEM-1024 + X25519`, `was_contributory()` on both sides).
//! - Length-prefixed `SHA3-256` transcript `T` known before AEAD (zero chicken-and-egg).
//! - 4 directional `HKDF-SHA3-256` keys (`k_d2p`, `k_p2d`, `k_confirm_d2p`, `k_confirm_p2d`) with
//!   monotonic per-direction sequence numbers bound into XChaCha20-Poly1305 AAD.
//! - Role-separated dual signatures (`"nk-srv-sig-v2" || T`, `"nk-cli-sig-v2" || T`) inside AEAD.
//! - RAM-only `PskReplayGuard` marks `SHA3-256(psk)` consumed **only after** `k_confirm_p2d` passes.
//! - Framed as `u32_be` length prefix (`<= 16 MiB`) with cooperative `cancel: &AtomicBool`.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use apm_crypto::aead::{xchacha_decrypt, xchacha_encrypt};
use apm_crypto::kdf::{constant_time_eq, hkdf_sha3_256, hmac_sha3_256, sha3_256_digest};
use apm_crypto::memlock::random_bytes;
use apm_crypto::pqc::{
    HybridSignature, HybridSigningKeypair, HybridVerifyingKey, ephemeral_hybrid_kem_client_start,
    ephemeral_hybrid_kem_generate, push_length_prefixed, signing_fingerprint_v2,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Result, ServiceError};

pub const PROTO_VERSION: u8 = 2;
pub const MIN_DESKTOP_PROTO_VER: u32 = 3;
pub const SUITE_V2: &str = "mlkem1024-x25519-xchacha20p1305";
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const PRE_AEAD_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_QR_HOSTS: usize = 8;
pub const MAX_CONCURRENT_CONNS: usize = 4;
pub const RATE_LIMIT_PER_IP: Duration = Duration::from_secs(1);
pub const MAX_PAIRED_RESYNC_CANDIDATES: usize = 16;

const ZERO_PSK: [u8; 32] = [0u8; 32];
const LABEL_MAC_INIT: &[u8] = b"nk-init-v2";
const LABEL_SRV_SIG: &[u8] = b"nk-srv-sig-v2";
const LABEL_CLI_SIG: &[u8] = b"nk-cli-sig-v2";
const INFO_K_D2P: &[u8] = b"nk-d2p-v2";
const INFO_K_P2D: &[u8] = b"nk-p2d-v2";
const INFO_CONFIRM_D2P: &[u8] = b"nk-confirm-d2p-v2";
const INFO_CONFIRM_P2D: &[u8] = b"nk-confirm-p2d-v2";
const AAD_D2P_PREFIX: &[u8] = b"nk-frame-d2p-v2";
const AAD_P2D_PREFIX: &[u8] = b"nk-frame-p2d-v2";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SyncMode {
    Pair,
    Sync,
    Paired,
}

impl SyncMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pair => "pair",
            Self::Sync => "sync",
            Self::Paired => "paired",
        }
    }
}

/// Strictly validates a LAN IP literal (no DNS, no IPv6 scope IDs, no loopback/link-local/public).
///
/// Allowed CIDRs: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, `fc00::/7`.
pub fn validate_lan_host_ip(raw: &str) -> Result<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('%') {
        return Err(ServiceError::SyncP2p(format!(
            "invalid LAN host literal (empty or contains scope ID): '{trimmed}'"
        )));
    }
    let ip = IpAddr::from_str(trimmed).map_err(|_| {
        ServiceError::SyncP2p(format!(
            "LAN host must be an IP literal (DNS forbidden): '{trimmed}'"
        ))
    })?;
    let allowed = match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 10
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 100 && (64..=127).contains(&o[1]))
        }
        IpAddr::V6(v6) => {
            if v6.to_ipv4_mapped().is_some() {
                false
            } else {
                (v6.segments()[0] & 0xfe00) == 0xfc00
            }
        }
    };
    if !allowed {
        return Err(ServiceError::SyncP2p(format!(
            "LAN host IP outside allowed private/CGNAT/ULA ranges: {ip}"
        )));
    }
    Ok(ip)
}

/// Temporary QR payload displayed by Desktop for `pair` / `sync` sessions (`TTL <= 120s`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QrSyncPayload {
    pub v: u8,
    pub mode: SyncMode,
    pub suite: String,
    pub profile_id: String,
    pub hosts: Vec<String>,
    pub port: u16,
    pub psk_b64: String,
    pub fp_sha3: String,
    pub exp_unix: i64,
}

impl QrSyncPayload {
    pub fn decode_psk(&self) -> Result<Zeroizing<[u8; 32]>> {
        let bytes = Zeroizing::new(
            B64.decode(self.psk_b64.trim())
                .map_err(|e| ServiceError::SyncP2p(format!("invalid QR PSK base64: {e}")))?,
        );
        if bytes.len() != 32 {
            return Err(ServiceError::SyncP2p(
                "QR PSK must decode to exactly 32 bytes".into(),
            ));
        }
        let mut psk = Zeroizing::new([0u8; 32]);
        psk.copy_from_slice(&bytes);
        if constant_time_eq(psk.as_ref(), &ZERO_PSK) {
            return Err(ServiceError::SyncP2p("all-zero PSK is forbidden".into()));
        }
        Ok(psk)
    }

    pub fn validate(&self, now_unix: i64) -> Result<Vec<IpAddr>> {
        if self.v != PROTO_VERSION {
            return Err(ServiceError::SyncP2p(format!(
                "unsupported nk-lan-p2p version {} (expected {PROTO_VERSION})",
                self.v
            )));
        }
        if self.mode == SyncMode::Paired {
            return Err(ServiceError::SyncP2p(
                "QR payload cannot specify mode='paired' (use paired_devices.resync_psk)".into(),
            ));
        }
        if self.suite != SUITE_V2 {
            return Err(ServiceError::SyncP2p(format!(
                "unsupported cipher suite '{}'",
                self.suite
            )));
        }
        if self.profile_id.trim().is_empty() {
            return Err(ServiceError::SyncP2p(
                "QR profile_id cannot be empty".into(),
            ));
        }
        if self.port == 0 {
            return Err(ServiceError::SyncP2p("QR port cannot be 0".into()));
        }
        if self.hosts.is_empty() || self.hosts.len() > MAX_QR_HOSTS {
            return Err(ServiceError::SyncP2p(format!(
                "QR hosts count must be 1..={MAX_QR_HOSTS}, got {}",
                self.hosts.len()
            )));
        }
        if self.exp_unix <= now_unix {
            return Err(ServiceError::SyncP2p("QR pairing session expired".into()));
        }
        let fp = self.fp_sha3.trim();
        if fp.len() != 64 || !fp.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ServiceError::SyncP2p(
                "QR fp_sha3 must be a 64-character hex SHA3-256 digest".into(),
            ));
        }
        let _ = self.decode_psk()?;
        let mut parsed_hosts = Vec::with_capacity(self.hosts.len());
        for raw in &self.hosts {
            parsed_hosts.push(validate_lan_host_ip(raw)?);
        }
        Ok(parsed_hosts)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientHello {
    pub v: u8,
    pub mode: SyncMode,
    pub suite: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id_hint: Option<String>,
    pub client_nonce: [u8; 32],
    pub phone_ephemeral_x25519_pk: [u8; 32],
    pub mac_init: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerHello {
    pub server_nonce: [u8; 32],
    pub eph_mlkem1024_ek: Vec<u8>,
    pub eph_x25519_pk: [u8; 32],
    pub min_desktop_proto_ver: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientKem {
    pub mlkem1024_ct: Vec<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerIdentityProof {
    pub profile_id: String,
    pub mldsa65_vk: Vec<u8>,
    pub ed25519_vk: [u8; 32],
    pub dual_sig: HybridSignature,
    pub confirm_mac: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientIdentityProof {
    pub device_id: String,
    pub phone_mldsa65_vk: Vec<u8>,
    pub phone_ed25519_vk: [u8; 32],
    pub phone_dual_sig: HybridSignature,
    pub confirm_mac: [u8; 32],
}

/// Sent strictly inside AEAD during initial `mode = "pair"` bootstrap (NEVER `decoy.db`!).
#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct BootstrapSecrets {
    pub pepper_key: [u8; 32],
    pub resync_psk: [u8; 32],
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncCommitEnd {
    pub status: String,
    pub final_hlc: String,
    pub items_sent: u64,
    pub items_received: u64,
}

/// Candidate paired-device entry presented to the server listener during `mode = "paired"`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PairedPeerCandidate {
    #[zeroize(skip)]
    pub device_id: String,
    #[zeroize(skip)]
    pub profile_id: String,
    #[zeroize(skip)]
    pub mldsa65_vk: Vec<u8>,
    #[zeroize(skip)]
    pub ed25519_vk: [u8; 32],
    pub resync_psk: [u8; 32],
}

/// Allowed server PSK resolution mode.
#[derive(Clone)]
pub enum ServerPskConfig {
    /// One-time QR pairing/sync session (`mode = "pair"` or `"sync"`).
    Qr {
        mode: SyncMode,
        profile_id: String,
        psk: Zeroizing<[u8; 32]>,
    },
    /// Repeat sync with already-paired devices (`mode = "paired"`).
    Paired { peers: Vec<PairedPeerCandidate> },
}

/// RAM-only replay guard for one-time QR PSKs (consumed **only after** `k_confirm_p2d` passes).
#[derive(Debug, Default)]
pub struct PskReplayGuard {
    consumed_hashes: Mutex<HashSet<[u8; 32]>>,
}

impl PskReplayGuard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_consumed(&self, psk: &[u8; 32]) -> bool {
        let digest = sha3_256_digest(psk);
        self.consumed_hashes
            .lock()
            .map(|set| set.contains(&digest))
            .unwrap_or(true)
    }

    pub fn mark_consumed(&self, psk: &[u8; 32]) {
        let digest = sha3_256_digest(psk);
        if let Ok(mut set) = self.consumed_hashes.lock() {
            set.insert(digest);
        }
    }
}

/// Simple pre-AEAD per-IP rate limiter (`<= 1/s/IP`).
#[derive(Debug, Default)]
pub struct PreAeadRateLimiter {
    last_seen: Mutex<HashMap<IpAddr, Instant>>,
}

impl PreAeadRateLimiter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn allow(&self, peer_ip: IpAddr, now: Instant) -> bool {
        let Ok(mut map) = self.last_seen.lock() else {
            return false;
        };
        if let Some(prev) = map.get(&peer_ip)
            && now.duration_since(*prev) < RATE_LIMIT_PER_IP
        {
            return false;
        }
        // Keep map bounded if many distinct IPs probe the listener.
        if map.len() > 256 {
            map.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(60));
        }
        map.insert(peer_ip, now);
        true
    }
}

fn ensure_nonzero_psk(psk: &[u8; 32]) -> Result<()> {
    if constant_time_eq(psk, &ZERO_PSK) {
        return Err(ServiceError::SyncP2p("all-zero PSK is forbidden".into()));
    }
    Ok(())
}

/// Compute pre-PQ `ClientHello` authentication MAC:
/// `HMAC-SHA3-256(psk, "nk-init-v2" || LP(v) || LP(mode) || LP(suite) || LP(client_nonce) || LP(phone_eph_x25519_pk))`.
pub fn compute_mac_init(
    psk: &[u8; 32],
    v: u8,
    mode: SyncMode,
    suite: &str,
    client_nonce: &[u8; 32],
    phone_eph_x25519_pk: &[u8; 32],
) -> Result<[u8; 32]> {
    ensure_nonzero_psk(psk)?;
    let mut msg = Vec::with_capacity(128 + suite.len());
    msg.extend_from_slice(LABEL_MAC_INIT);
    push_length_prefixed(&mut msg, &[v]);
    push_length_prefixed(&mut msg, mode.as_str().as_bytes());
    push_length_prefixed(&mut msg, suite.as_bytes());
    push_length_prefixed(&mut msg, client_nonce);
    push_length_prefixed(&mut msg, phone_eph_x25519_pk);
    Ok(hmac_sha3_256(psk, &msg)?)
}

/// Compute canonical length-prefixed `SHA3-256` transcript `T` known on both sides before AEAD.
#[allow(clippy::too_many_arguments)]
pub fn compute_transcript(
    v: u8,
    mode: SyncMode,
    suite: &str,
    profile_id: &str,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    phone_eph_x25519_pk: &[u8; 32],
    server_eph_x25519_pk: &[u8; 32],
    server_eph_mlkem1024_ek: &[u8],
    mlkem1024_ct: &[u8],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(
        128 + suite.len() + profile_id.len() + server_eph_mlkem1024_ek.len() + mlkem1024_ct.len(),
    );
    push_length_prefixed(&mut buf, &[v]);
    push_length_prefixed(&mut buf, mode.as_str().as_bytes());
    push_length_prefixed(&mut buf, suite.as_bytes());
    push_length_prefixed(&mut buf, profile_id.as_bytes());
    push_length_prefixed(&mut buf, client_nonce);
    push_length_prefixed(&mut buf, server_nonce);
    push_length_prefixed(&mut buf, phone_eph_x25519_pk);
    push_length_prefixed(&mut buf, server_eph_x25519_pk);
    push_length_prefixed(&mut buf, server_eph_mlkem1024_ek);
    push_length_prefixed(&mut buf, mlkem1024_ct);
    sha3_256_digest(&buf)
}

fn role_sig_input(label: &[u8], transcript: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(label.len() + 32);
    out.extend_from_slice(label);
    out.extend_from_slice(transcript);
    out
}

fn frame_aad(prefix: &[u8], seq: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(prefix.len() + 8);
    aad.extend_from_slice(prefix);
    aad.extend_from_slice(&seq.to_be_bytes());
    aad
}

/// Established directional AEAD transport state for an authenticated `nk-lan-p2p v2` session.
pub struct SecureChannel {
    send_key: Zeroizing<[u8; 32]>,
    recv_key: Zeroizing<[u8; 32]>,
    send_aad_prefix: &'static [u8],
    recv_aad_prefix: &'static [u8],
    send_seq: u64,
    recv_seq: u64,
}

struct DerivedSessionKeys {
    k_d2p: Zeroizing<[u8; 32]>,
    k_p2d: Zeroizing<[u8; 32]>,
    k_confirm_d2p: Zeroizing<[u8; 32]>,
    k_confirm_p2d: Zeroizing<[u8; 32]>,
}

fn derive_session_keys(
    ss_mlkem: &[u8; 32],
    ss_x25519: &[u8; 32],
    psk: &[u8; 32],
    transcript: &[u8; 32],
) -> Result<DerivedSessionKeys> {
    ensure_nonzero_psk(psk)?;
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    ikm.extend_from_slice(ss_mlkem);
    ikm.extend_from_slice(ss_x25519);
    ikm.extend_from_slice(psk);
    Ok(DerivedSessionKeys {
        k_d2p: hkdf_sha3_256(&ikm, Some(transcript), INFO_K_D2P)?,
        k_p2d: hkdf_sha3_256(&ikm, Some(transcript), INFO_K_P2D)?,
        k_confirm_d2p: hkdf_sha3_256(&ikm, Some(transcript), INFO_CONFIRM_D2P)?,
        k_confirm_p2d: hkdf_sha3_256(&ikm, Some(transcript), INFO_CONFIRM_P2D)?,
    })
}

impl SecureChannel {
    pub fn seal_next(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let aad = frame_aad(self.send_aad_prefix, self.send_seq);
        let ct = xchacha_encrypt(&self.send_key, plaintext, &aad)?;
        self.send_seq = self
            .send_seq
            .checked_add(1)
            .ok_or_else(|| ServiceError::SyncP2p("session send sequence overflow".into()))?;
        Ok(ct)
    }

    pub fn open_next(&mut self, ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let aad = frame_aad(self.recv_aad_prefix, self.recv_seq);
        let pt = xchacha_decrypt(&self.recv_key, ciphertext, &aad)?;
        self.recv_seq = self
            .recv_seq
            .checked_add(1)
            .ok_or_else(|| ServiceError::SyncP2p("session recv sequence overflow".into()))?;
        Ok(pt)
    }

    pub async fn send_encrypted_json<W, T>(
        &mut self,
        writer: &mut W,
        cancel: &AtomicBool,
        value: &T,
    ) -> Result<()>
    where
        W: AsyncWrite + Unpin,
        T: Serialize,
    {
        check_cancelled(cancel)?;
        let raw = Zeroizing::new(
            serde_json::to_vec(value)
                .map_err(|e| ServiceError::SyncP2p(format!("JSON encode failed: {e}")))?,
        );
        let ct = self.seal_next(&raw)?;
        write_frame(writer, &ct).await
    }

    pub async fn recv_encrypted_json<R, T>(
        &mut self,
        reader: &mut R,
        cancel: &AtomicBool,
        frame_timeout: Duration,
    ) -> Result<T>
    where
        R: AsyncRead + Unpin,
        T: DeserializeOwned,
    {
        check_cancelled(cancel)?;
        let ct = read_frame_with_timeout(reader, frame_timeout).await?;
        let pt = self.open_next(&ct)?;
        serde_json::from_slice(&pt)
            .map_err(|e| ServiceError::SyncP2p(format!("JSON decode failed: {e}")))
    }
}

fn check_cancelled(cancel: &AtomicBool) -> Result<()> {
    if cancel.load(Ordering::SeqCst) {
        return Err(ServiceError::SyncP2p("sync session cancelled".into()));
    }
    Ok(())
}

/// Write a `u32_be` length-prefixed frame (`<= 16 MiB`).
pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(ServiceError::SyncP2p(format!(
            "outbound frame exceeds {} byte limit: {}",
            MAX_FRAME_BYTES,
            payload.len()
        )));
    }
    let len_be = (payload.len() as u32).to_be_bytes();
    writer.write_all(&len_be).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Read a `u32_be` length-prefixed frame (`<= 16 MiB`) with a strict timeout.
pub async fn read_frame_with_timeout<R: AsyncRead + Unpin>(
    reader: &mut R,
    limit: Duration,
) -> Result<Vec<u8>> {
    timeout(limit, async {
        let mut len_buf = [0u8; 4];
        reader.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len > MAX_FRAME_BYTES {
            return Err(ServiceError::SyncP2p(format!(
                "inbound frame exceeds {} byte limit: {len}",
                MAX_FRAME_BYTES
            )));
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).await?;
        Ok(buf)
    })
    .await
    .map_err(|_| ServiceError::SyncP2p("timed out waiting for peer frame".into()))?
}

async fn write_json_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<()> {
    let bytes = serde_json::to_vec(value)
        .map_err(|e| ServiceError::SyncP2p(format!("JSON encode failed: {e}")))?;
    write_frame(writer, &bytes).await
}

async fn read_json_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
    limit: Duration,
) -> Result<T> {
    let bytes = read_frame_with_timeout(reader, limit).await?;
    serde_json::from_slice(&bytes)
        .map_err(|e| ServiceError::SyncP2p(format!("JSON decode failed: {e}")))
}

pub struct ServerHandshakeOutcome {
    pub mode: SyncMode,
    pub profile_id: String,
    pub peer_device_id: String,
    pub peer_mldsa65_vk: Vec<u8>,
    pub peer_ed25519_vk: [u8; 32],
    pub peer_fp_sha3: String,
    pub channel: SecureChannel,
}

pub struct ClientHandshakeOutcome {
    pub mode: SyncMode,
    pub profile_id: String,
    pub server_mldsa65_vk: Vec<u8>,
    pub server_ed25519_vk: [u8; 32],
    pub server_fp_sha3: String,
    pub min_desktop_proto_ver: u32,
    pub channel: SecureChannel,
}

struct MatchedServerPsk {
    profile_id: String,
    psk: Zeroizing<[u8; 32]>,
    expected_peer: Option<(String, Vec<u8>, [u8; 32])>,
    is_qr_one_time: bool,
}

fn match_server_psk(hello: &ClientHello, cfg: &ServerPskConfig) -> Result<MatchedServerPsk> {
    match cfg {
        ServerPskConfig::Qr {
            mode,
            profile_id,
            psk,
        } => {
            if *mode == SyncMode::Paired || hello.mode != *mode {
                return Err(ServiceError::SyncP2p(
                    "ClientHello mode does not match active QR session".into(),
                ));
            }
            let expected = compute_mac_init(
                psk,
                hello.v,
                hello.mode,
                &hello.suite,
                &hello.client_nonce,
                &hello.phone_ephemeral_x25519_pk,
            )?;
            if !constant_time_eq(&expected, &hello.mac_init) {
                return Err(ServiceError::SyncP2p(
                    "ClientHello mac_init verification failed".into(),
                ));
            }
            Ok(MatchedServerPsk {
                profile_id: profile_id.clone(),
                psk: psk.clone(),
                expected_peer: None,
                is_qr_one_time: true,
            })
        }
        ServerPskConfig::Paired { peers } => {
            if hello.mode != SyncMode::Paired {
                return Err(ServiceError::SyncP2p(
                    "expected mode='paired' for paired-sync listener".into(),
                ));
            }
            if peers.is_empty() {
                return Err(ServiceError::SyncP2p("no paired devices configured".into()));
            }
            let bounded = &peers[..peers.len().min(MAX_PAIRED_RESYNC_CANDIDATES)];
            // Prefer exact `device_id_hint` first, then scan remaining bounded non-revoked peers.
            let mut matched: Option<&PairedPeerCandidate> = None;
            if let Some(hint) = hello.device_id_hint.as_deref() {
                for peer in bounded {
                    if peer.device_id == hint {
                        let expected = compute_mac_init(
                            &peer.resync_psk,
                            hello.v,
                            hello.mode,
                            &hello.suite,
                            &hello.client_nonce,
                            &hello.phone_ephemeral_x25519_pk,
                        )?;
                        if constant_time_eq(&expected, &hello.mac_init) {
                            matched = Some(peer);
                        }
                    }
                }
            }
            if matched.is_none() {
                for peer in bounded {
                    let expected = compute_mac_init(
                        &peer.resync_psk,
                        hello.v,
                        hello.mode,
                        &hello.suite,
                        &hello.client_nonce,
                        &hello.phone_ephemeral_x25519_pk,
                    )?;
                    if constant_time_eq(&expected, &hello.mac_init) && matched.is_none() {
                        matched = Some(peer);
                    }
                }
            }
            let peer = matched.ok_or_else(|| {
                ServiceError::SyncP2p("ClientHello mac_init matched no paired device".into())
            })?;
            let mut psk = Zeroizing::new([0u8; 32]);
            psk.copy_from_slice(&peer.resync_psk);
            Ok(MatchedServerPsk {
                profile_id: peer.profile_id.clone(),
                psk,
                expected_peer: Some((
                    peer.device_id.clone(),
                    peer.mldsa65_vk.clone(),
                    peer.ed25519_vk,
                )),
                is_qr_one_time: false,
            })
        }
    }
}

/// Execute the Desktop/server side of `nk-lan-p2p v2` over any stream.
pub async fn run_server_handshake<S>(
    stream: &mut S,
    server_signing: &HybridSigningKeypair,
    psk_cfg: &ServerPskConfig,
    replay_guard: &PskReplayGuard,
    cancel: &AtomicBool,
) -> Result<ServerHandshakeOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    check_cancelled(cancel)?;
    let hello: ClientHello = read_json_frame(stream, PRE_AEAD_TIMEOUT).await?;
    check_cancelled(cancel)?;
    if hello.v != PROTO_VERSION {
        return Err(ServiceError::SyncP2p(format!(
            "unsupported ClientHello version {}",
            hello.v
        )));
    }
    if hello.suite != SUITE_V2 {
        return Err(ServiceError::SyncP2p(format!(
            "unsupported ClientHello suite '{}'",
            hello.suite
        )));
    }

    // Verify `mac_init` in constant time BEFORE allocating ML-KEM-1024 / ML-DSA-65.
    let matched = match_server_psk(&hello, psk_cfg)?;
    if matched.is_qr_one_time && replay_guard.is_consumed(&matched.psk) {
        return Err(ServiceError::SyncP2p(
            "QR PSK already consumed by an authenticated session".into(),
        ));
    }

    let server_nonce = random_bytes::<32>()?;
    let eph = ephemeral_hybrid_kem_generate();
    let server_eph_x25519_pk = eph.x25519_pk;
    let server_eph_mlkem1024_ek = eph.mlkem1024_ek.clone();

    let srv_hello = ServerHello {
        server_nonce,
        eph_mlkem1024_ek: server_eph_mlkem1024_ek.clone(),
        eph_x25519_pk: server_eph_x25519_pk,
        min_desktop_proto_ver: MIN_DESKTOP_PROTO_VER,
    };
    write_json_frame(stream, &srv_hello).await?;

    let cli_kem: ClientKem = read_json_frame(stream, PRE_AEAD_TIMEOUT).await?;
    check_cancelled(cancel)?;
    let (ss_mlkem, ss_x25519) =
        eph.finish(&cli_kem.mlkem1024_ct, &hello.phone_ephemeral_x25519_pk)?;

    let transcript = compute_transcript(
        hello.v,
        hello.mode,
        &hello.suite,
        &matched.profile_id,
        &hello.client_nonce,
        &server_nonce,
        &hello.phone_ephemeral_x25519_pk,
        &server_eph_x25519_pk,
        &server_eph_mlkem1024_ek,
        &cli_kem.mlkem1024_ct,
    );
    let keys = derive_session_keys(&ss_mlkem, &ss_x25519, &matched.psk, &transcript)?;
    let mut channel = SecureChannel {
        send_key: keys.k_d2p,
        recv_key: keys.k_p2d,
        send_aad_prefix: AAD_D2P_PREFIX,
        recv_aad_prefix: AAD_P2D_PREFIX,
        send_seq: 0,
        recv_seq: 0,
    };

    let srv_vk = server_signing.verifying_key();
    let srv_sig = server_signing.sign(&role_sig_input(LABEL_SRV_SIG, &transcript))?;
    let srv_confirm = hmac_sha3_256(keys.k_confirm_d2p.as_ref(), &transcript)?;
    let srv_proof = ServerIdentityProof {
        profile_id: matched.profile_id.clone(),
        mldsa65_vk: srv_vk.mldsa65_vk.clone(),
        ed25519_vk: srv_vk.ed25519_vk,
        dual_sig: srv_sig,
        confirm_mac: srv_confirm,
    };
    channel
        .send_encrypted_json(stream, cancel, &srv_proof)
        .await?;

    let cli_proof: ClientIdentityProof = channel
        .recv_encrypted_json(stream, cancel, PRE_AEAD_TIMEOUT)
        .await?;
    let expected_cli_confirm = hmac_sha3_256(keys.k_confirm_p2d.as_ref(), &transcript)?;
    if !constant_time_eq(&expected_cli_confirm, &cli_proof.confirm_mac) {
        return Err(ServiceError::SyncP2p(
            "client transcript confirmation MAC mismatch".into(),
        ));
    }

    if let Some((ref exp_id, ref exp_mldsa, ref exp_ed)) = matched.expected_peer
        && (cli_proof.device_id != *exp_id
            || cli_proof.phone_mldsa65_vk != *exp_mldsa
            || cli_proof.phone_ed25519_vk != *exp_ed)
    {
        return Err(ServiceError::SyncP2p(
            "paired client identity key does not match pinned record".into(),
        ));
    }

    let cli_vk = HybridVerifyingKey {
        mldsa65_vk: cli_proof.phone_mldsa65_vk.clone(),
        ed25519_vk: cli_proof.phone_ed25519_vk,
    };
    cli_vk.verify(
        &role_sig_input(LABEL_CLI_SIG, &transcript),
        &cli_proof.phone_dual_sig,
    )?;

    // Consume one-time QR PSK ONLY after authenticated confirmation succeeds.
    if matched.is_qr_one_time {
        replay_guard.mark_consumed(&matched.psk);
    }

    let peer_fp_sha3 =
        signing_fingerprint_v2(&cli_proof.phone_mldsa65_vk, &cli_proof.phone_ed25519_vk);
    Ok(ServerHandshakeOutcome {
        mode: hello.mode,
        profile_id: matched.profile_id,
        peer_device_id: cli_proof.device_id,
        peer_mldsa65_vk: cli_proof.phone_mldsa65_vk,
        peer_ed25519_vk: cli_proof.phone_ed25519_vk,
        peer_fp_sha3,
        channel,
    })
}

/// Execute the Mobile/client side of `nk-lan-p2p v2` over any stream.
#[allow(clippy::too_many_arguments)]
pub async fn run_client_handshake<S>(
    stream: &mut S,
    mode: SyncMode,
    expected_profile_id: &str,
    expected_server_fp_sha3: &str,
    psk: &[u8; 32],
    device_id: &str,
    client_signing: &HybridSigningKeypair,
    cancel: &AtomicBool,
) -> Result<ClientHandshakeOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    check_cancelled(cancel)?;
    ensure_nonzero_psk(psk)?;

    let client_nonce = random_bytes::<32>()?;
    let cli_eph = ephemeral_hybrid_kem_client_start();
    let phone_eph_x25519_pk = cli_eph.x25519_pk;
    let mac_init = compute_mac_init(
        psk,
        PROTO_VERSION,
        mode,
        SUITE_V2,
        &client_nonce,
        &phone_eph_x25519_pk,
    )?;

    let hello = ClientHello {
        v: PROTO_VERSION,
        mode,
        suite: SUITE_V2.to_string(),
        device_id_hint: if mode == SyncMode::Paired {
            Some(device_id.to_string())
        } else {
            None
        },
        client_nonce,
        phone_ephemeral_x25519_pk: phone_eph_x25519_pk,
        mac_init,
    };
    write_json_frame(stream, &hello).await?;

    let srv_hello: ServerHello = read_json_frame(stream, PRE_AEAD_TIMEOUT).await?;
    check_cancelled(cancel)?;
    let (mlkem_ct, ss_mlkem, ss_x25519) =
        cli_eph.finish(&srv_hello.eph_mlkem1024_ek, &srv_hello.eph_x25519_pk)?;
    write_json_frame(
        stream,
        &ClientKem {
            mlkem1024_ct: mlkem_ct.clone(),
        },
    )
    .await?;

    let transcript = compute_transcript(
        PROTO_VERSION,
        mode,
        SUITE_V2,
        expected_profile_id,
        &client_nonce,
        &srv_hello.server_nonce,
        &phone_eph_x25519_pk,
        &srv_hello.eph_x25519_pk,
        &srv_hello.eph_mlkem1024_ek,
        &mlkem_ct,
    );
    let keys = derive_session_keys(&ss_mlkem, &ss_x25519, psk, &transcript)?;
    let mut channel = SecureChannel {
        send_key: keys.k_p2d,
        recv_key: keys.k_d2p,
        send_aad_prefix: AAD_P2D_PREFIX,
        recv_aad_prefix: AAD_D2P_PREFIX,
        send_seq: 0,
        recv_seq: 0,
    };

    let srv_proof: ServerIdentityProof = channel
        .recv_encrypted_json(stream, cancel, PRE_AEAD_TIMEOUT)
        .await?;
    if srv_proof.profile_id != expected_profile_id {
        return Err(ServiceError::SyncP2p("server profile_id mismatch".into()));
    }
    let expected_srv_confirm = hmac_sha3_256(keys.k_confirm_d2p.as_ref(), &transcript)?;
    if !constant_time_eq(&expected_srv_confirm, &srv_proof.confirm_mac) {
        return Err(ServiceError::SyncP2p(
            "server transcript confirmation MAC mismatch".into(),
        ));
    }
    let server_fp_sha3 = signing_fingerprint_v2(&srv_proof.mldsa65_vk, &srv_proof.ed25519_vk);
    if !constant_time_eq(
        server_fp_sha3.as_bytes(),
        expected_server_fp_sha3
            .trim()
            .to_ascii_lowercase()
            .as_bytes(),
    ) {
        return Err(ServiceError::SyncP2p(
            "server PQ signing fingerprint mismatch".into(),
        ));
    }
    let srv_vk = HybridVerifyingKey {
        mldsa65_vk: srv_proof.mldsa65_vk.clone(),
        ed25519_vk: srv_proof.ed25519_vk,
    };
    srv_vk.verify(
        &role_sig_input(LABEL_SRV_SIG, &transcript),
        &srv_proof.dual_sig,
    )?;

    let cli_vk = client_signing.verifying_key();
    let cli_sig = client_signing.sign(&role_sig_input(LABEL_CLI_SIG, &transcript))?;
    let cli_confirm = hmac_sha3_256(keys.k_confirm_p2d.as_ref(), &transcript)?;
    let cli_proof = ClientIdentityProof {
        device_id: device_id.to_string(),
        phone_mldsa65_vk: cli_vk.mldsa65_vk.clone(),
        phone_ed25519_vk: cli_vk.ed25519_vk,
        phone_dual_sig: cli_sig,
        confirm_mac: cli_confirm,
    };
    channel
        .send_encrypted_json(stream, cancel, &cli_proof)
        .await?;

    Ok(ClientHandshakeOutcome {
        mode,
        profile_id: srv_proof.profile_id,
        server_mldsa65_vk: srv_proof.mldsa65_vk,
        server_ed25519_vk: srv_proof.ed25519_vk,
        server_fp_sha3,
        min_desktop_proto_ver: srv_hello.min_desktop_proto_ver,
        channel,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_host_cidr_allowlist_is_strict() {
        for ok in [
            "10.0.0.1",
            "172.16.0.5",
            "172.31.255.254",
            "192.168.1.42",
            "100.64.0.10",
            "100.127.255.1",
            "fd12:3456:789a::1",
            "fc00::1",
        ] {
            assert!(validate_lan_host_ip(ok).is_ok(), "expected allowed: {ok}");
        }
        for bad in [
            "",
            "nullkey.local",
            "127.0.0.1",
            "0.0.0.0",
            "169.254.1.1",
            "172.15.255.255",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "8.8.8.8",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fe80::1%eth0",
            "::ffff:192.168.1.10",
            "2001:db8::1",
            "ff02::1",
        ] {
            assert!(
                validate_lan_host_ip(bad).is_err(),
                "expected rejected: {bad}"
            );
        }
    }

    #[test]
    fn qr_payload_validation_and_zero_psk_reject() {
        let psk = random_bytes::<32>().unwrap();
        let fp = signing_fingerprint_v2(b"pk1", b"pk2");
        let payload = QrSyncPayload {
            v: PROTO_VERSION,
            mode: SyncMode::Pair,
            suite: SUITE_V2.into(),
            profile_id: "default".into(),
            hosts: vec!["192.168.1.50".into()],
            port: 49152,
            psk_b64: B64.encode(psk),
            fp_sha3: fp.clone(),
            exp_unix: 200,
        };
        assert_eq!(payload.validate(100).unwrap().len(), 1);
        assert!(payload.validate(200).is_err());

        let mut zero = payload.clone();
        zero.psk_b64 = B64.encode(ZERO_PSK);
        assert!(zero.validate(100).is_err());

        let mut paired = payload.clone();
        paired.mode = SyncMode::Paired;
        assert!(paired.validate(100).is_err());

        let mut dns = payload;
        dns.hosts = vec!["desktop.lan".into()];
        assert!(dns.validate(100).is_err());

        assert!(
            compute_mac_init(&ZERO_PSK, 2, SyncMode::Pair, SUITE_V2, &[1; 32], &[2; 32]).is_err()
        );
    }

    #[tokio::test]
    async fn full_duplex_handshake_bootstrap_and_replay_guard() {
        let server_sig = HybridSigningKeypair::generate();
        let client_sig = HybridSigningKeypair::generate();
        let srv_fp = signing_fingerprint_v2(
            &server_sig.verifying_key().mldsa65_vk,
            &server_sig.verifying_key().ed25519_vk,
        );
        let psk = Zeroizing::new(random_bytes::<32>().unwrap());
        let replay = PskReplayGuard::new();
        let cancel = AtomicBool::new(false);

        let (mut srv_io, mut cli_io) = tokio::io::duplex(64 * 1024);
        let psk_cfg = ServerPskConfig::Qr {
            mode: SyncMode::Pair,
            profile_id: "prof-main".into(),
            psk: psk.clone(),
        };

        let (srv_res, cli_res) = tokio::join!(
            run_server_handshake(&mut srv_io, &server_sig, &psk_cfg, &replay, &cancel),
            run_client_handshake(
                &mut cli_io,
                SyncMode::Pair,
                "prof-main",
                &srv_fp,
                &psk,
                "android-01",
                &client_sig,
                &cancel,
            )
        );
        let mut srv = srv_res.expect("server handshake");
        let mut cli = cli_res.expect("client handshake");
        assert!(replay.is_consumed(&psk));
        assert_eq!(srv.peer_device_id, "android-01");
        assert_eq!(cli.min_desktop_proto_ver, MIN_DESKTOP_PROTO_VER);

        let boot = BootstrapSecrets {
            pepper_key: [0x11; 32],
            resync_psk: [0x22; 32],
        };
        let (send_res, recv_res) = tokio::join!(
            srv.channel.send_encrypted_json(&mut srv_io, &cancel, &boot),
            cli.channel.recv_encrypted_json::<_, BootstrapSecrets>(
                &mut cli_io,
                &cancel,
                PRE_AEAD_TIMEOUT
            )
        );
        send_res.unwrap();
        let got = recv_res.unwrap();
        assert_eq!(got.pepper_key, [0x11; 32]);
        assert_eq!(got.resync_psk, [0x22; 32]);

        // Replaying the consumed one-time QR PSK must fail before KEM allocation.
        let (mut srv_io2, mut cli_io2) = tokio::io::duplex(64 * 1024);
        let (srv_res2, _cli_res2) = tokio::join!(
            run_server_handshake(&mut srv_io2, &server_sig, &psk_cfg, &replay, &cancel),
            run_client_handshake(
                &mut cli_io2,
                SyncMode::Pair,
                "prof-main",
                &srv_fp,
                &psk,
                "android-01",
                &client_sig,
                &cancel,
            )
        );
        assert!(srv_res2.is_err());

        // Paired repeat sync using `resync_psk` succeeds without QR.
        let (mut srv_io3, mut cli_io3) = tokio::io::duplex(64 * 1024);
        let paired_cfg = ServerPskConfig::Paired {
            peers: vec![PairedPeerCandidate {
                device_id: "android-01".into(),
                profile_id: "prof-main".into(),
                mldsa65_vk: client_sig.verifying_key().mldsa65_vk.clone(),
                ed25519_vk: client_sig.verifying_key().ed25519_vk,
                resync_psk: [0x22; 32],
            }],
        };
        let (srv_res3, cli_res3) = tokio::join!(
            run_server_handshake(&mut srv_io3, &server_sig, &paired_cfg, &replay, &cancel),
            run_client_handshake(
                &mut cli_io3,
                SyncMode::Paired,
                "prof-main",
                &srv_fp,
                &[0x22; 32],
                "android-01",
                &client_sig,
                &cancel,
            )
        );
        assert!(srv_res3.is_ok());
        assert!(cli_res3.is_ok());
    }

    #[tokio::test]
    async fn oversized_frame_header_rejected() {
        let (mut w, mut r) = tokio::io::duplex(64);
        let bad_len = (MAX_FRAME_BYTES as u32 + 1).to_be_bytes();
        w.write_all(&bad_len).await.unwrap();
        let err = read_frame_with_timeout(&mut r, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("exceeds"));
    }
}
