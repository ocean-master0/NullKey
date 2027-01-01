//! Zero-knowledge ephemeral HTTPS share relay & in-process Quick Share router (`Phase 2` / `Phase 5B`).
//!
//! Security properties:
//! - Never sees plaintext or `#fragment` decryption key (`history.replaceState` strips immediately).
//! - Client-supplied CSPRNG `salt_b64` (`16..=32` bytes), `kdf_mode: "hkdf" | "pbkdf2"`.
//! - Inline HTML viewer (`viewer.html`) renders exact NullKey SVG logo, animated circular OTP
//!   timer, per-field Copy buttons, Eye toggles (`30s` auto-re-mask), Web Worker decryption,
//!   100% `textContent` rendering (zero XSS), strict CSP nonce, and auto-wipe + refresh!
//! - **1-View Auto-Wipe Fix:** Separates ciphertext allowance from live viewing status using a
//!   zero-secret `viewer_token` session slot (`ciphertext_b64` is zeroized immediately at 0 views).
//! - **Independent OTP Expiry + Live Rotation:** `otp_expires_at_unix <= link_expires_at_unix`.
//! - **Anti-DoS & Anti-Griefing:** global share/RAM/payload caps, per-IP create rate limit,
//!   optional API key & SHA-256 PoW, strict `RELAY_TRUSTED_PROXY_CIDRS` (plus optional loopback-only
//!   `trust_cf_connecting_ip` for embedded Quick Tunnel mode), and per-`(IP, share_id)` OTP lockout.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::extract::{ConnectInfo, Path as AxumPath, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{delete, get, patch, post};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

pub const MIN_TTL_SECS: u64 = 60;
pub const MAX_TTL_SECS: u64 = 86_400; // 24h hard cap from created_at!
pub const MIN_OTP_TTL_SECS: u64 = 30;
pub const MIN_VIEWS: u32 = 1;
pub const MAX_VIEWS: u32 = 10;
pub const MAX_CIPHERTEXT_BYTES: usize = 1024 * 1024; // 1 MiB
pub const MAX_PBKDF2_ITERS: u32 = 600_000;
pub const OTP_LOCK_ATTEMPTS: u32 = 5;
pub const OTP_LOCK_SECS: u64 = 600; // 10 min
pub const REVOKE_DRAIN_SECS: i64 = 4; // Keeps revoked status briefly so browsers auto-refresh!
pub const MAX_EVENT_QUEUE: usize = 200;

const VIEWER_HTML_TEMPLATE: &str = include_str!("viewer.html");

type HmacSha256 = Hmac<Sha256>;

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn csprng_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| format!("CSPRNG failed: {e}"))?;
    Ok(out)
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[derive(Debug, Clone)]
pub struct CidrPrefix {
    addr: IpAddr,
    prefix_len: u8,
}

impl CidrPrefix {
    pub fn parse(raw: &str) -> Option<Self> {
        let (ip_s, len_s) = raw.trim().split_once('/')?;
        let addr: IpAddr = ip_s.trim().parse().ok()?;
        let prefix_len: u8 = len_s.trim().parse().ok()?;
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix_len > max {
            return None;
        }
        Some(Self { addr, prefix_len })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(cand)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - self.prefix_len);
                (u32::from(net) & mask) == (u32::from(cand) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(cand)) => {
                if self.prefix_len == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - self.prefix_len);
                (u128::from(net) & mask) == (u128::from(cand) & mask)
            }
            _ => false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RelayConfig {
    pub max_active_shares: usize,
    pub max_ram_bytes: usize,
    pub rate_limit_per_ip_per_min: u32,
    pub trusted_proxy_cidrs: Vec<CidrPrefix>,
    /// Honors `CF-Connecting-IP` strictly when TCP peer is loopback (embedded Quick Tunnel mode!).
    pub trust_cf_connecting_ip: bool,
    pub api_key_sha256: Option<[u8; 32]>,
    pub pow_difficulty_bits: u8,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            max_active_shares: 500,
            max_ram_bytes: 64 * 1024 * 1024,
            rate_limit_per_ip_per_min: 20,
            trusted_proxy_cidrs: Vec::new(),
            trust_cf_connecting_ip: false,
            api_key_sha256: None,
            pow_difficulty_bits: 0,
        }
    }
}

impl RelayConfig {
    pub fn from_env() -> Self {
        let mut cfg = Self::default();
        if let Ok(v) = std::env::var("RELAY_MAX_ACTIVE_SHARES")
            && let Ok(n) = v.parse::<usize>()
        {
            cfg.max_active_shares = n.clamp(1, 100_000);
        }
        if let Ok(v) = std::env::var("RELAY_MAX_RAM_BYTES")
            && let Ok(n) = v.parse::<usize>()
        {
            cfg.max_ram_bytes = n.clamp(1024 * 1024, 2 * 1024 * 1024 * 1024);
        }
        if let Ok(v) = std::env::var("RELAY_RATE_LIMIT_PER_IP")
            && let Ok(n) = v.parse::<u32>()
        {
            cfg.rate_limit_per_ip_per_min = n.clamp(1, 10_000);
        }
        if let Ok(v) = std::env::var("RELAY_TRUSTED_PROXY_CIDRS") {
            cfg.trusted_proxy_cidrs = v.split(',').filter_map(CidrPrefix::parse).collect();
        }
        if let Ok(v) = std::env::var("RELAY_API_KEY_SHA256")
            && let Ok(bytes) = hex::decode(v.trim())
            && bytes.len() == 32
        {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            cfg.api_key_sha256 = Some(arr);
        }
        if let Ok(v) = std::env::var("RELAY_POW_DIFFICULTY")
            && let Ok(n) = v.parse::<u8>()
        {
            cfg.pow_difficulty_bits = n.min(28);
        }
        cfg
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum KdfMode {
    Hkdf,
    Pbkdf2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TombstoneKind {
    ActiveViewing,
    Revoked,
    Expired,
}

/// Zero-secret lifecycle slot kept after final view (until expiry) or briefly (`4s`) after revoke
/// so active browsers immediately detect terminal state and auto-refresh cleanly.
struct ShareTombstone {
    kind: TombstoneKind,
    link_expires_at_unix: i64,
    purge_at_unix: i64,
    views_remaining: u32,
    viewer_token_hashes: HashSet<[u8; 32]>,
}

/// Zero-secret event emitted for embedded Quick Tunnel encrypted activity logs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ShareEvent {
    pub ts_unix: i64,
    pub share_id_short: String,
    pub event_type: String,
    pub status_code: u16,
    pub ip_hash_short: String,
}

/// Snapshot for embedded Quick Share dashboard UI (zero secret material).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShareSnapshot {
    pub state: &'static str,
    pub views_remaining: u32,
    pub otp_expires_at_unix: i64,
    pub link_expires_at_unix: i64,
    pub server_now_unix: i64,
}

/// Input parameters for direct in-process insertion (Phase 3 Quick Tunnel mode).
pub struct DirectShareParams {
    pub share_id: String,
    pub ciphertext_b64: String,
    pub salt_raw: Vec<u8>,
    pub kdf_mode: KdfMode,
    pub iterations: Option<u32>,
    pub otp_hmac: [u8; 32],
    pub admin_token_hash: [u8; 32],
    pub link_ttl_secs: u64,
    pub otp_ttl_secs: u64,
    pub max_views: u32,
}

struct ShareRecord {
    ciphertext_b64: Zeroizing<String>,
    salt_b64: String,
    salt_raw: Vec<u8>,
    kdf_mode: KdfMode,
    iterations: Option<u32>,
    otp_hmac: [u8; 32],
    otp_ttl_secs: u64,
    otp_expires_at_unix: i64,
    admin_token_hash: [u8; 32],
    created_at_unix: i64,
    expires_at_unix: i64,
    views_remaining: u32,
    approx_bytes: usize,
    ip_failures: HashMap<IpAddr, (u32, i64)>,
}

impl Drop for ShareRecord {
    fn drop(&mut self) {
        self.ciphertext_b64.zeroize();
        self.salt_raw.zeroize();
        self.otp_hmac.zeroize();
        self.admin_token_hash.zeroize();
    }
}

struct RelayStore {
    shares: HashMap<String, ShareRecord>,
    tombstones: HashMap<String, ShareTombstone>,
    total_ram_bytes: usize,
    create_hits: HashMap<IpAddr, (u32, Instant)>,
    events: VecDeque<ShareEvent>,
}

#[derive(Clone)]
pub struct RelayState {
    pub config: Arc<RelayConfig>,
    ip_hash_key: [u8; 32],
    store: Arc<Mutex<RelayStore>>,
}

impl RelayState {
    pub fn new(config: RelayConfig) -> Self {
        let ip_hash_key = csprng_bytes::<32>().unwrap_or([0xA5u8; 32]);
        Self {
            config: Arc::new(config),
            ip_hash_key,
            store: Arc::new(Mutex::new(RelayStore {
                shares: HashMap::new(),
                tombstones: HashMap::new(),
                total_ram_bytes: 0,
                create_hits: HashMap::new(),
                events: VecDeque::new(),
            })),
        }
    }

    fn hash_ip_short(&self, ip: Option<IpAddr>) -> String {
        let Some(addr) = ip else {
            return String::new();
        };
        let Ok(mut mac) = HmacSha256::new_from_slice(&self.ip_hash_key) else {
            return String::new();
        };
        mac.update(addr.to_string().as_bytes());
        let bytes = mac.finalize().into_bytes();
        hex::encode(&bytes[..4])
    }

    fn push_event_locked(
        &self,
        st: &mut RelayStore,
        id: &str,
        event: &str,
        status: u16,
        ip: Option<IpAddr>,
    ) {
        if st.events.len() >= MAX_EVENT_QUEUE {
            st.events.pop_front();
        }
        st.events.push_back(ShareEvent {
            ts_unix: unix_now(),
            share_id_short: id.chars().take(8).collect(),
            event_type: event.to_string(),
            status_code: status,
            ip_hash_short: self.hash_ip_short(ip),
        });
    }

    pub fn drain_events(&self) -> Vec<ShareEvent> {
        let Ok(mut st) = self.store.lock() else {
            return Vec::new();
        };
        st.events.drain(..).collect()
    }

    pub fn insert_direct_share(&self, p: DirectShareParams) -> Result<ShareSnapshot, &'static str> {
        if p.ciphertext_b64.len() > MAX_CIPHERTEXT_BYTES {
            return Err("ciphertext exceeds 1 MiB");
        }
        if !(16..=32).contains(&p.salt_raw.len()) {
            return Err("salt must be 16..=32 bytes");
        }
        if !(MIN_TTL_SECS..=MAX_TTL_SECS).contains(&p.link_ttl_secs) {
            return Err("link_ttl_secs out of bounds");
        }
        if !(MIN_VIEWS..=MAX_VIEWS).contains(&p.max_views) {
            return Err("max_views out of bounds");
        }
        let otp_ttl_secs = p.otp_ttl_secs.clamp(MIN_OTP_TTL_SECS, p.link_ttl_secs);
        let now = unix_now();
        let expires_at_unix = now + p.link_ttl_secs as i64;
        let otp_expires_at_unix = (now + otp_ttl_secs as i64).min(expires_at_unix);
        let approx_bytes = p.ciphertext_b64.len() + p.salt_raw.len() * 2 + 256;
        let salt_b64 = B64.encode(&p.salt_raw);

        let Ok(mut st) = self.store.lock() else {
            return Err("lock error");
        };
        if st.shares.len() >= self.config.max_active_shares
            || st.total_ram_bytes.saturating_add(approx_bytes) > self.config.max_ram_bytes
        {
            return Err("relay capacity reached");
        }
        st.total_ram_bytes = st.total_ram_bytes.saturating_add(approx_bytes);
        let id = p.share_id;
        st.tombstones.remove(&id);
        st.shares.insert(
            id.clone(),
            ShareRecord {
                ciphertext_b64: Zeroizing::new(p.ciphertext_b64),
                salt_b64,
                salt_raw: p.salt_raw,
                kdf_mode: p.kdf_mode,
                iterations: p.iterations,
                otp_hmac: p.otp_hmac,
                otp_ttl_secs,
                otp_expires_at_unix,
                admin_token_hash: p.admin_token_hash,
                created_at_unix: now,
                expires_at_unix,
                views_remaining: p.max_views,
                approx_bytes,
                ip_failures: HashMap::new(),
            },
        );
        self.push_event_locked(&mut st, &id, "share_started", 200, None);
        Ok(ShareSnapshot {
            state: "active",
            views_remaining: p.max_views,
            otp_expires_at_unix,
            link_expires_at_unix: expires_at_unix,
            server_now_unix: now,
        })
    }

    pub fn rotate_share_otp_direct(
        &self,
        share_id: &str,
        new_otp_hmac: [u8; 32],
        otp_ttl_secs: Option<u64>,
    ) -> Result<i64, &'static str> {
        let now = unix_now();
        let Ok(mut st) = self.store.lock() else {
            return Err("lock error");
        };
        let Some(rec) = st.shares.get_mut(share_id) else {
            return Err("share unavailable");
        };
        if now >= rec.expires_at_unix || rec.views_remaining == 0 {
            return Err("share ended");
        }
        let next_ttl = otp_ttl_secs
            .unwrap_or(rec.otp_ttl_secs)
            .clamp(MIN_OTP_TTL_SECS, MAX_TTL_SECS);
        rec.otp_hmac = new_otp_hmac;
        rec.otp_ttl_secs = next_ttl;
        rec.otp_expires_at_unix = (now + next_ttl as i64).min(rec.expires_at_unix);
        rec.ip_failures.clear();
        let exp = rec.otp_expires_at_unix;
        self.push_event_locked(&mut st, share_id, "otp_rotated", 200, None);
        Ok(exp)
    }

    /// Immediately zeroizes ciphertext and transitions to `revoked` tombstone for `REVOKE_DRAIN_SECS`
    /// so connected browser tabs receive `state: "revoked"` and auto-refresh cleanly.
    pub fn revoke_share_direct(&self, share_id: &str) -> bool {
        let now = unix_now();
        let Ok(mut st) = self.store.lock() else {
            return false;
        };
        let removed_active = st.shares.remove(share_id);
        let had_tomb = st.tombstones.contains_key(share_id);
        if let Some(rec) = removed_active {
            st.total_ram_bytes = st.total_ram_bytes.saturating_sub(rec.approx_bytes);
            let entry = st
                .tombstones
                .entry(share_id.to_string())
                .or_insert_with(|| ShareTombstone {
                    kind: TombstoneKind::Revoked,
                    link_expires_at_unix: now,
                    purge_at_unix: now + REVOKE_DRAIN_SECS,
                    views_remaining: 0,
                    viewer_token_hashes: HashSet::new(),
                });
            entry.kind = TombstoneKind::Revoked;
            entry.purge_at_unix = now + REVOKE_DRAIN_SECS;
            entry.views_remaining = 0;
            self.push_event_locked(&mut st, share_id, "share_revoked", 204, None);
            true
        } else if let Some(tb) = st.tombstones.get_mut(share_id) {
            tb.kind = TombstoneKind::Revoked;
            tb.purge_at_unix = now + REVOKE_DRAIN_SECS;
            tb.views_remaining = 0;
            self.push_event_locked(&mut st, share_id, "share_revoked", 204, None);
            had_tomb
        } else {
            false
        }
    }

    pub fn purge_share_direct(&self, share_id: &str) {
        if let Ok(mut st) = self.store.lock() {
            if let Some(rec) = st.shares.remove(share_id) {
                st.total_ram_bytes = st.total_ram_bytes.saturating_sub(rec.approx_bytes);
            }
            st.tombstones.remove(share_id);
        }
    }

    pub fn snapshot_share(&self, share_id: &str) -> ShareSnapshot {
        let now = unix_now();
        let Ok(st) = self.store.lock() else {
            return ShareSnapshot {
                state: "unavailable",
                views_remaining: 0,
                otp_expires_at_unix: 0,
                link_expires_at_unix: 0,
                server_now_unix: now,
            };
        };
        if let Some(rec) = st.shares.get(share_id)
            && rec.expires_at_unix > now
            && rec.views_remaining > 0
        {
            return ShareSnapshot {
                state: "active",
                views_remaining: rec.views_remaining,
                otp_expires_at_unix: rec.otp_expires_at_unix,
                link_expires_at_unix: rec.expires_at_unix,
                server_now_unix: now,
            };
        }
        if let Some(tb) = st.tombstones.get(share_id) {
            let s = match tb.kind {
                TombstoneKind::Revoked => "revoked",
                TombstoneKind::Expired => "expired",
                TombstoneKind::ActiveViewing if now < tb.link_expires_at_unix => "active_viewing",
                TombstoneKind::ActiveViewing => "expired",
            };
            return ShareSnapshot {
                state: s,
                views_remaining: tb.views_remaining,
                otp_expires_at_unix: 0,
                link_expires_at_unix: tb.link_expires_at_unix,
                server_now_unix: now,
            };
        }
        ShareSnapshot {
            state: "unavailable",
            views_remaining: 0,
            otp_expires_at_unix: 0,
            link_expires_at_unix: 0,
            server_now_unix: now,
        }
    }

    pub fn sweep_expired(&self) -> usize {
        let now = unix_now();
        let Ok(mut st) = self.store.lock() else {
            return 0;
        };
        let expired: Vec<(String, i64)> = st
            .shares
            .iter()
            .filter(|(_, r)| r.expires_at_unix <= now || r.views_remaining == 0)
            .map(|(k, r)| (k.clone(), r.expires_at_unix))
            .collect();
        let count = expired.len();
        for (id, exp) in expired {
            if let Some(rec) = st.shares.remove(&id) {
                st.total_ram_bytes = st.total_ram_bytes.saturating_sub(rec.approx_bytes);
                if exp <= now
                    && let Some(tb) = st.tombstones.get_mut(&id)
                {
                    tb.kind = TombstoneKind::Expired;
                    tb.purge_at_unix = now + REVOKE_DRAIN_SECS;
                }
            }
        }
        st.tombstones.retain(|_, tb| tb.purge_at_unix > now);
        st.create_hits
            .retain(|_, (_, ts)| ts.elapsed() < Duration::from_secs(120));
        count
    }
}

fn resolve_client_ip(cfg: &RelayConfig, peer_ip: IpAddr, headers: &HeaderMap) -> IpAddr {
    // Embedded Quick Tunnel mode ONLY: trust Cloudflare's edge header from loopback ingress.
    if cfg.trust_cf_connecting_ip
        && peer_ip.is_loopback()
        && let Some(val) = headers
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok())
        && let Ok(parsed) = val.trim().parse::<IpAddr>()
    {
        return parsed;
    }
    let trusted = cfg.trusted_proxy_cidrs.iter().any(|c| c.contains(peer_ip));
    if !trusted {
        return peer_ip;
    }
    if let Some(val) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = val.split(',').next()
        && let Ok(parsed) = first.trim().parse::<IpAddr>()
    {
        return parsed;
    }
    peer_ip
}

fn check_pow_leading_zeros(ciphertext_b64: &str, pow_nonce: Option<&str>, bits: u8) -> bool {
    if bits == 0 {
        return true;
    }
    let Some(nonce) = pow_nonce else {
        return false;
    };
    let mut h = Sha256::new();
    h.update(ciphertext_b64.as_bytes());
    h.update(b":");
    h.update(nonce.as_bytes());
    let digest: [u8; 32] = h.finalize().into();
    let mut remaining = bits;
    for byte in digest {
        if remaining == 0 {
            return true;
        }
        if remaining >= 8 {
            if byte != 0 {
                return false;
            }
            remaining -= 8;
        } else {
            let mask = 0xFFu8 << (8 - remaining);
            return (byte & mask) == 0;
        }
    }
    true
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    let auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    auth.strip_prefix("Bearer ").map(str::trim)
}

#[derive(Deserialize)]
pub struct CreateShareRequest {
    pub ciphertext_b64: String,
    pub salt_b64: String,
    pub kdf_mode: KdfMode,
    #[serde(default)]
    pub iterations: Option<u32>,
    pub otp_hmac_b64: String,
    pub admin_token_hash_b64: String,
    pub ttl_secs: u64,
    #[serde(default)]
    pub otp_ttl_secs: Option<u64>,
    pub max_views: u32,
    #[serde(default)]
    pub pow_nonce: Option<String>,
}

#[derive(Serialize)]
pub struct CreateShareResponse {
    pub share_id: String,
    pub expires_at_unix: i64,
    pub otp_expires_at_unix: i64,
}

#[derive(Serialize)]
pub struct StatusResponse {
    pub status: &'static str,
    pub state: &'static str,
    pub server_now_unix: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub views_remaining: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link_expires_at_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub otp_expires_at_unix: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub otp_ttl_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub otp_expired: Option<bool>,
}

#[derive(Deserialize)]
pub struct VerifyOtpRequest {
    pub otp_code: String,
}

#[derive(Serialize)]
pub struct VerifyOtpResponse {
    pub ciphertext_b64: String,
    pub salt_b64: String,
    pub kdf_mode: KdfMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iterations: Option<u32>,
    pub views_remaining: u32,
    pub viewer_token: String,
    pub link_expires_at_unix: i64,
    pub server_now_unix: i64,
}

#[derive(Deserialize)]
pub struct ExtendRequest {
    pub extra_secs: u64,
}

#[derive(Deserialize)]
pub struct RotateOtpRequest {
    pub otp_hmac_b64: String,
    #[serde(default)]
    pub otp_ttl_secs: Option<u64>,
}

async fn post_create_share(
    State(state): State<RelayState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CreateShareRequest>,
) -> Response {
    if let Some(expected_api_hash) = state.config.api_key_sha256 {
        let presented = extract_bearer(&headers)
            .or_else(|| headers.get("x-api-key").and_then(|v| v.to_str().ok()));
        let ok = presented.is_some_and(|k| ct_eq(&sha256_bytes(k.as_bytes()), &expected_api_hash));
        if !ok {
            return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
        }
    }

    if req.ciphertext_b64.len() > MAX_CIPHERTEXT_BYTES {
        return (StatusCode::PAYLOAD_TOO_LARGE, "ciphertext exceeds 1 MiB").into_response();
    }
    if !(MIN_TTL_SECS..=MAX_TTL_SECS).contains(&req.ttl_secs) {
        return (StatusCode::BAD_REQUEST, "ttl_secs must be 60..=86400").into_response();
    }
    if !(MIN_VIEWS..=MAX_VIEWS).contains(&req.max_views) {
        return (StatusCode::BAD_REQUEST, "max_views must be 1..=10").into_response();
    }
    if req.kdf_mode == KdfMode::Pbkdf2 {
        let iters = req.iterations.unwrap_or(0);
        if iters == 0 || iters > MAX_PBKDF2_ITERS {
            return (
                StatusCode::BAD_REQUEST,
                "pbkdf2 iterations must be 1..=600000",
            )
                .into_response();
        }
    }
    if !check_pow_leading_zeros(
        &req.ciphertext_b64,
        req.pow_nonce.as_deref(),
        state.config.pow_difficulty_bits,
    ) {
        return (StatusCode::BAD_REQUEST, "invalid PoW nonce").into_response();
    }

    let Ok(salt_raw) = B64.decode(req.salt_b64.trim()) else {
        return (StatusCode::BAD_REQUEST, "invalid salt_b64").into_response();
    };
    if !(16..=32).contains(&salt_raw.len()) {
        return (StatusCode::BAD_REQUEST, "salt must be 16..=32 bytes").into_response();
    }
    let Ok(otp_vec) = URL_SAFE_NO_PAD.decode(req.otp_hmac_b64.trim()) else {
        return (StatusCode::BAD_REQUEST, "invalid otp_hmac_b64").into_response();
    };
    let Ok(admin_vec) = URL_SAFE_NO_PAD.decode(req.admin_token_hash_b64.trim()) else {
        return (StatusCode::BAD_REQUEST, "invalid admin_token_hash_b64").into_response();
    };
    if otp_vec.len() != 32 || admin_vec.len() != 32 {
        return (
            StatusCode::BAD_REQUEST,
            "otp_hmac and admin_token_hash must be 32 bytes",
        )
            .into_response();
    }
    let mut otp_hmac = [0u8; 32];
    otp_hmac.copy_from_slice(&otp_vec);
    let mut admin_token_hash = [0u8; 32];
    admin_token_hash.copy_from_slice(&admin_vec);

    let client_ip = resolve_client_ip(&state.config, peer.ip(), &headers);
    let now = unix_now();
    let expires_at_unix = now + req.ttl_secs as i64;
    let otp_ttl_secs = req
        .otp_ttl_secs
        .unwrap_or(req.ttl_secs)
        .clamp(MIN_OTP_TTL_SECS, req.ttl_secs);
    let otp_expires_at_unix = (now + otp_ttl_secs as i64).min(expires_at_unix);
    let approx_bytes = req.ciphertext_b64.len() + req.salt_b64.len() + 256;

    let id_raw = match csprng_bytes::<16>() {
        Ok(b) => b,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "rng error").into_response(),
    };
    let share_id = URL_SAFE_NO_PAD.encode(id_raw);

    let Ok(mut st) = state.store.lock() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "lock error").into_response();
    };
    {
        let now_inst = Instant::now();
        let entry = st.create_hits.entry(client_ip).or_insert((0, now_inst));
        if now_inst.duration_since(entry.1) >= Duration::from_secs(60) {
            *entry = (0, now_inst);
        }
        if entry.0 >= state.config.rate_limit_per_ip_per_min {
            return (StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded").into_response();
        }
        entry.0 += 1;
    }
    if st.shares.len() >= state.config.max_active_shares
        || st.total_ram_bytes.saturating_add(approx_bytes) > state.config.max_ram_bytes
    {
        return (StatusCode::SERVICE_UNAVAILABLE, "relay capacity reached").into_response();
    }

    st.total_ram_bytes = st.total_ram_bytes.saturating_add(approx_bytes);
    st.shares.insert(
        share_id.clone(),
        ShareRecord {
            ciphertext_b64: Zeroizing::new(req.ciphertext_b64),
            salt_b64: req.salt_b64,
            salt_raw,
            kdf_mode: req.kdf_mode,
            iterations: req.iterations,
            otp_hmac,
            otp_ttl_secs,
            otp_expires_at_unix,
            admin_token_hash,
            created_at_unix: now,
            expires_at_unix,
            views_remaining: req.max_views,
            approx_bytes,
            ip_failures: HashMap::new(),
        },
    );

    (
        StatusCode::OK,
        Json(CreateShareResponse {
            share_id,
            expires_at_unix,
            otp_expires_at_unix,
        }),
    )
        .into_response()
}

fn unavailable_status(now: i64) -> StatusResponse {
    StatusResponse {
        status: "unavailable",
        state: "unavailable",
        server_now_unix: now,
        views_remaining: None,
        expires_at_unix: None,
        link_expires_at_unix: None,
        otp_expires_at_unix: None,
        otp_ttl_secs: None,
        otp_expired: None,
    }
}

async fn get_status(
    State(state): State<RelayState>,
    headers: HeaderMap,
    AxumPath(share_id): AxumPath<String>,
) -> Response {
    let now = unix_now();
    let presented_viewer = headers
        .get("x-nullkey-viewer")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| sha256_bytes(s.as_bytes()));

    let body = state
        .store
        .lock()
        .ok()
        .map(|st| {
            // 1) Authenticated viewer session slot keeps reading even after 1-view ciphertext wipe!
            if let Some(tok_hash) = presented_viewer
                && let Some(tb) = st.tombstones.get(&share_id)
                && tb.viewer_token_hashes.contains(&tok_hash)
            {
                let (st_label, link_exp) = match tb.kind {
                    TombstoneKind::Revoked => ("revoked", None),
                    TombstoneKind::Expired => ("expired", None),
                    TombstoneKind::ActiveViewing if now < tb.link_expires_at_unix => {
                        ("active_viewing", Some(tb.link_expires_at_unix))
                    }
                    TombstoneKind::ActiveViewing => ("expired", None),
                };
                return StatusResponse {
                    status: st_label,
                    state: st_label,
                    server_now_unix: now,
                    views_remaining: Some(tb.views_remaining),
                    expires_at_unix: link_exp,
                    link_expires_at_unix: link_exp,
                    otp_expires_at_unix: None,
                    otp_ttl_secs: None,
                    otp_expired: None,
                };
            }

            // 2) Brief revoke drain lets OTP-gate tabs auto-refresh cleanly.
            if let Some(tb) = st.tombstones.get(&share_id)
                && tb.kind == TombstoneKind::Revoked
                && now < tb.purge_at_unix
            {
                return StatusResponse {
                    status: "revoked",
                    state: "revoked",
                    server_now_unix: now,
                    views_remaining: None,
                    expires_at_unix: None,
                    link_expires_at_unix: None,
                    otp_expires_at_unix: None,
                    otp_ttl_secs: None,
                    otp_expired: None,
                };
            }

            // 3) Active unconsumed share.
            if let Some(r) = st.shares.get(&share_id)
                && r.expires_at_unix > now
                && r.views_remaining > 0
            {
                return StatusResponse {
                    status: "active",
                    state: "active",
                    server_now_unix: now,
                    views_remaining: Some(r.views_remaining),
                    expires_at_unix: Some(r.expires_at_unix),
                    link_expires_at_unix: Some(r.expires_at_unix),
                    otp_expires_at_unix: Some(r.otp_expires_at_unix),
                    otp_ttl_secs: Some(r.otp_ttl_secs),
                    otp_expired: Some(now >= r.otp_expires_at_unix),
                };
            }

            unavailable_status(now)
        })
        .unwrap_or_else(|| unavailable_status(now));

    let mut resp = (StatusCode::OK, Json(body)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

async fn post_verify_otp(
    State(state): State<RelayState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    AxumPath(share_id): AxumPath<String>,
    Json(req): Json<VerifyOtpRequest>,
) -> Response {
    let client_ip = resolve_client_ip(&state.config, peer.ip(), &headers);
    let now = unix_now();
    let Ok(mut st) = state.store.lock() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "lock error").into_response();
    };
    let Some(rec) = st.shares.get_mut(&share_id) else {
        state.push_event_locked(
            &mut st,
            &share_id,
            "verify_unavailable",
            410,
            Some(client_ip),
        );
        return (StatusCode::GONE, "share unavailable").into_response();
    };
    if rec.expires_at_unix <= now || rec.views_remaining == 0 {
        let removed = st.shares.remove(&share_id);
        if let Some(r) = removed {
            st.total_ram_bytes = st.total_ram_bytes.saturating_sub(r.approx_bytes);
        }
        state.push_event_locked(&mut st, &share_id, "verify_expired", 410, Some(client_ip));
        return (StatusCode::GONE, "share unavailable").into_response();
    }

    // Per-(IP, share_id) lockout prevents one attacker from blocking the real recipient.
    if let Some((fails, locked_until)) = rec.ip_failures.get(&client_ip)
        && *fails >= OTP_LOCK_ATTEMPTS
        && *locked_until > now
    {
        state.push_event_locked(&mut st, &share_id, "otp_locked_ip", 429, Some(client_ip));
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "too many attempts from this IP",
        )
            .into_response();
    }

    // Separate OTP expiry check (does NOT lock IP or destroy share; waits for live rotation!).
    if now >= rec.otp_expires_at_unix {
        let otp_exp = rec.otp_expires_at_unix;
        let link_exp = rec.expires_at_unix;
        state.push_event_locked(&mut st, &share_id, "otp_expired", 423, Some(client_ip));
        return (
            StatusCode::LOCKED,
            Json(serde_json::json!({
                "error": "otp_expired",
                "otp_expires_at_unix": otp_exp,
                "link_expires_at_unix": link_exp,
                "server_now_unix": now,
            })),
        )
            .into_response();
    }

    let Ok(mut mac) = HmacSha256::new_from_slice(&rec.salt_raw) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "hmac error").into_response();
    };
    mac.update(req.otp_code.trim().as_bytes());
    let computed = mac.finalize().into_bytes();
    if !ct_eq(&computed, &rec.otp_hmac) {
        let entry = rec.ip_failures.entry(client_ip).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(1);
        let locked = entry.0 >= OTP_LOCK_ATTEMPTS;
        if locked {
            entry.1 = now + OTP_LOCK_SECS as i64;
        }
        state.push_event_locked(
            &mut st,
            &share_id,
            if locked {
                "otp_locked_ip"
            } else {
                "otp_failed"
            },
            403,
            Some(client_ip),
        );
        return (StatusCode::FORBIDDEN, "invalid OTP").into_response();
    }

    let viewer_raw = match csprng_bytes::<32>() {
        Ok(b) => b,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "rng error").into_response(),
    };
    let viewer_token = URL_SAFE_NO_PAD.encode(viewer_raw);
    let viewer_hash = sha256_bytes(viewer_token.as_bytes());

    rec.ip_failures.remove(&client_ip);
    rec.views_remaining -= 1;
    let views_remaining = rec.views_remaining;
    let link_expires_at_unix = rec.expires_at_unix;
    let resp = VerifyOtpResponse {
        ciphertext_b64: rec.ciphertext_b64.to_string(),
        salt_b64: rec.salt_b64.clone(),
        kdf_mode: rec.kdf_mode,
        iterations: rec.iterations,
        views_remaining,
        viewer_token,
        link_expires_at_unix,
        server_now_unix: now,
    };

    // Keep zero-secret viewing tombstone alive until link expiry even when ciphertext is dropped!
    let tb = st
        .tombstones
        .entry(share_id.clone())
        .or_insert_with(|| ShareTombstone {
            kind: TombstoneKind::ActiveViewing,
            link_expires_at_unix,
            purge_at_unix: link_expires_at_unix + REVOKE_DRAIN_SECS,
            views_remaining,
            viewer_token_hashes: HashSet::new(),
        });
    tb.kind = TombstoneKind::ActiveViewing;
    tb.link_expires_at_unix = link_expires_at_unix;
    tb.purge_at_unix = link_expires_at_unix + REVOKE_DRAIN_SECS;
    tb.views_remaining = views_remaining;
    if tb.viewer_token_hashes.len() < MAX_VIEWS as usize {
        tb.viewer_token_hashes.insert(viewer_hash);
    }

    if views_remaining == 0
        && let Some(removed) = st.shares.remove(&share_id)
    {
        st.total_ram_bytes = st.total_ram_bytes.saturating_sub(removed.approx_bytes);
    }
    state.push_event_locked(&mut st, &share_id, "view_consumed", 200, Some(client_ip));
    (StatusCode::OK, Json(resp)).into_response()
}

fn verify_admin_bearer(headers: &HeaderMap, expected_hash: &[u8; 32]) -> bool {
    extract_bearer(headers).is_some_and(|tok| ct_eq(&sha256_bytes(tok.as_bytes()), expected_hash))
}

async fn patch_extend(
    State(state): State<RelayState>,
    headers: HeaderMap,
    AxumPath(share_id): AxumPath<String>,
    Json(req): Json<ExtendRequest>,
) -> Response {
    let now = unix_now();
    let Ok(mut st) = state.store.lock() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "lock error").into_response();
    };
    let Some(rec) = st.shares.get_mut(&share_id) else {
        return (StatusCode::GONE, "share unavailable").into_response();
    };
    if !verify_admin_bearer(&headers, &rec.admin_token_hash) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    let hard_cap = rec.created_at_unix + MAX_TTL_SECS as i64;
    if now >= hard_cap {
        return (StatusCode::BAD_REQUEST, "max 24h lifetime reached").into_response();
    }
    let next = rec
        .expires_at_unix
        .max(now)
        .saturating_add(req.extra_secs.min(MAX_TTL_SECS) as i64)
        .min(hard_cap);
    rec.expires_at_unix = next;
    if let Some(tb) = st.tombstones.get_mut(&share_id) {
        tb.link_expires_at_unix = next;
        tb.purge_at_unix = next + REVOKE_DRAIN_SECS;
    }
    (
        StatusCode::OK,
        Json(serde_json::json!({ "expires_at_unix": next })),
    )
        .into_response()
}

async fn patch_rotate_otp(
    State(state): State<RelayState>,
    headers: HeaderMap,
    AxumPath(share_id): AxumPath<String>,
    Json(req): Json<RotateOtpRequest>,
) -> Response {
    let Ok(otp_vec) = URL_SAFE_NO_PAD.decode(req.otp_hmac_b64.trim()) else {
        return (StatusCode::BAD_REQUEST, "invalid otp_hmac_b64").into_response();
    };
    if otp_vec.len() != 32 {
        return (StatusCode::BAD_REQUEST, "otp_hmac must be 32 bytes").into_response();
    }
    let now = unix_now();
    let Ok(mut st) = state.store.lock() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "lock error").into_response();
    };
    let Some(rec) = st.shares.get_mut(&share_id) else {
        return (StatusCode::GONE, "share unavailable").into_response();
    };
    if !verify_admin_bearer(&headers, &rec.admin_token_hash) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    rec.otp_hmac.copy_from_slice(&otp_vec);
    let next_ttl = req
        .otp_ttl_secs
        .unwrap_or(rec.otp_ttl_secs)
        .clamp(MIN_OTP_TTL_SECS, MAX_TTL_SECS);
    rec.otp_ttl_secs = next_ttl;
    rec.otp_expires_at_unix = (now + next_ttl as i64).min(rec.expires_at_unix);
    rec.ip_failures.clear();
    let exp = rec.otp_expires_at_unix;
    (
        StatusCode::OK,
        Json(serde_json::json!({ "rotated": true, "otp_expires_at_unix": exp })),
    )
        .into_response()
}

async fn delete_share(
    State(state): State<RelayState>,
    headers: HeaderMap,
    AxumPath(share_id): AxumPath<String>,
) -> Response {
    let now = unix_now();
    let Ok(mut st) = state.store.lock() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "lock error").into_response();
    };
    let Some(rec) = st.shares.get(&share_id) else {
        return (StatusCode::GONE, "share unavailable").into_response();
    };
    if !verify_admin_bearer(&headers, &rec.admin_token_hash) {
        return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
    }
    if let Some(removed) = st.shares.remove(&share_id) {
        st.total_ram_bytes = st.total_ram_bytes.saturating_sub(removed.approx_bytes);
    }
    let tb = st
        .tombstones
        .entry(share_id)
        .or_insert_with(|| ShareTombstone {
            kind: TombstoneKind::Revoked,
            link_expires_at_unix: now,
            purge_at_unix: now + REVOKE_DRAIN_SECS,
            views_remaining: 0,
            viewer_token_hashes: HashSet::new(),
        });
    tb.kind = TombstoneKind::Revoked;
    tb.purge_at_unix = now + REVOKE_DRAIN_SECS;
    tb.views_remaining = 0;
    StatusCode::NO_CONTENT.into_response()
}

async fn get_share_html(AxumPath(share_id): AxumPath<String>) -> Response {
    let escaped_id: String = share_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let nonce = csprng_bytes::<16>()
        .map(|b| URL_SAFE_NO_PAD.encode(b))
        .unwrap_or_else(|_| "nullkeyfallback0".into());

    let html = VIEWER_HTML_TEMPLATE
        .replace("__SHARE_ID__", &escaped_id)
        .replace("__CSP_NONCE__", &nonce);

    let mut resp = Html(html).into_response();
    let h = resp.headers_mut();
    h.insert(
        "X-Robots-Tag",
        HeaderValue::from_static("noindex, nofollow, noarchive"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert("X-Frame-Options", HeaderValue::from_static("DENY"));
    h.insert(
        "Permissions-Policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), interest-cohort=()"),
    );
    let csp = format!(
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; worker-src blob:; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    );
    if let Ok(val) = HeaderValue::from_str(&csp) {
        h.insert(header::CONTENT_SECURITY_POLICY, val);
    }
    resp
}

pub fn build_router(state: RelayState) -> Router {
    Router::new()
        .route("/v1/shares", post(post_create_share))
        .route("/s/{share_id}", get(get_share_html))
        .route("/status/{share_id}", get(get_status))
        .route("/v1/shares/{share_id}/verify", post(post_verify_otp))
        .route("/v1/shares/{share_id}/extend", patch(patch_extend))
        .route("/v1/shares/{share_id}/otp", patch(patch_rotate_otp))
        .route("/v1/shares/{share_id}", delete(delete_share))
        .with_state(state)
}

/// Bind an ephemeral `127.0.0.1:0` loopback server for embedded Quick Share tunnel mode.
/// Never binds to any LAN or public interface.
pub async fn spawn_loopback_server(
    state: RelayState,
) -> std::io::Result<(u16, tokio::task::JoinHandle<()>)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let app = build_router(state);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    Ok((port, handle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_proxy_cidr_and_loopback_cf_ip_rules() {
        let mut cfg = RelayConfig::default();
        let direct: IpAddr = "203.0.113.10".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        headers.insert("cf-connecting-ip", HeaderValue::from_static("198.51.100.9"));

        assert_eq!(resolve_client_ip(&cfg, direct, &headers), direct);

        // Even with trust_cf_connecting_ip=true, non-loopback peer MUST NOT spoof CF-Connecting-IP.
        cfg.trust_cf_connecting_ip = true;
        assert_eq!(resolve_client_ip(&cfg, direct, &headers), direct);

        // Loopback tunnel ingress trusts CF-Connecting-IP.
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(
            resolve_client_ip(&cfg, loopback, &headers),
            "198.51.100.9".parse::<IpAddr>().unwrap()
        );

        // Trusted proxy CIDR still works for standalone XFF mode.
        cfg.trust_cf_connecting_ip = false;
        cfg.trusted_proxy_cidrs
            .push(CidrPrefix::parse("203.0.113.0/24").unwrap());
        assert_eq!(
            resolve_client_ip(&cfg, direct, &headers),
            "1.2.3.4".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn pow_check_validates_leading_zero_bits() {
        assert!(check_pow_leading_zeros("abc", None, 0));
        assert!(!check_pow_leading_zeros("abc", None, 4));
        let mut found = None;
        for n in 0..10_000u32 {
            let s = n.to_string();
            if check_pow_leading_zeros("abc", Some(&s), 8) {
                found = Some(s);
                break;
            }
        }
        assert!(found.is_some());
    }

    #[tokio::test]
    async fn share_html_ships_nonce_svg_ring_copy_and_no_inner_html() {
        let resp = get_share_html(AxumPath("abc-123".into())).await;
        let csp = resp
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok())
            .unwrap();
        assert!(csp.contains("script-src 'nonce-"));
        assert!(!csp.contains("script-src 'unsafe-inline'"));
        assert_eq!(
            resp.headers()
                .get("X-Robots-Tag")
                .and_then(|v| v.to_str().ok()),
            Some("noindex, nofollow, noarchive")
        );
        let bytes = axum::body::to_bytes(resp.into_body(), 256 * 1024)
            .await
            .unwrap();
        let html = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(html.contains("history.replaceState"));
        assert!(html.contains("new Worker("));
        assert!(html.contains("URL.revokeObjectURL"));
        assert!(html.contains("nullkey.share.bundle.v2"));
        assert!(html.contains("otpRing"));
        assert!(html.contains("X-NullKey-Viewer"));
        assert!(html.contains("window.location.replace"));
        assert!(!html.contains("innerHTML"));
        assert!(!html.contains("__CSP_NONCE__"));
        assert!(!html.contains("__SHARE_ID__"));
    }

    #[tokio::test]
    async fn one_view_keeps_active_viewing_status_and_revoke_drain_fires() {
        let state = RelayState::new(RelayConfig {
            trust_cf_connecting_ip: true,
            ..RelayConfig::default()
        });
        let salt = [0x42u8; 16];
        let mut mac = HmacSha256::new_from_slice(&salt).unwrap();
        mac.update(b"112233");
        let otp_hmac: [u8; 32] = mac.finalize().into_bytes().into();

        state
            .insert_direct_share(DirectShareParams {
                share_id: "qs-one-view".into(),
                ciphertext_b64: B64.encode(b"0123456789012345678901234567"),
                salt_raw: salt.to_vec(),
                kdf_mode: KdfMode::Hkdf,
                iterations: None,
                otp_hmac,
                admin_token_hash: [0x11u8; 32],
                link_ttl_secs: 300,
                otp_ttl_secs: 120,
                max_views: 1,
            })
            .unwrap();

        let loopback: SocketAddr = "127.0.0.1:4444".parse().unwrap();
        let mut cf_hdr = HeaderMap::new();
        cf_hdr.insert("cf-connecting-ip", HeaderValue::from_static("198.51.100.7"));

        let verify = post_verify_otp(
            State(state.clone()),
            ConnectInfo(loopback),
            cf_hdr,
            AxumPath("qs-one-view".into()),
            Json(VerifyOtpRequest {
                otp_code: "112233".into(),
            }),
        )
        .await;
        assert_eq!(verify.status(), StatusCode::OK);
        let body = axum::body::to_bytes(verify.into_body(), 4096)
            .await
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let viewer_tok = parsed["viewer_token"].as_str().unwrap().to_string();
        assert_eq!(parsed["views_remaining"], 0);

        // Second fetch must return 410 (ciphertext wiped!).
        let second = post_verify_otp(
            State(state.clone()),
            ConnectInfo(loopback),
            HeaderMap::new(),
            AxumPath("qs-one-view".into()),
            Json(VerifyOtpRequest {
                otp_code: "112233".into(),
            }),
        )
        .await;
        assert_eq!(second.status(), StatusCode::GONE);

        // Active viewer polling WITH viewer_token still sees `active_viewing`!
        let mut viewer_hdr = HeaderMap::new();
        viewer_hdr.insert(
            "x-nullkey-viewer",
            HeaderValue::from_str(&viewer_tok).unwrap(),
        );
        let st_resp = get_status(
            State(state.clone()),
            viewer_hdr.clone(),
            AxumPath("qs-one-view".into()),
        )
        .await;
        let st_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(st_resp.into_body(), 4096)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(st_json["state"], "active_viewing");

        // Sender taps Stop & Wipe -> immediate `revoked` state during 4s drain!
        assert!(state.revoke_share_direct("qs-one-view"));
        let rev_resp = get_status(
            State(state.clone()),
            viewer_hdr,
            AxumPath("qs-one-view".into()),
        )
        .await;
        let rev_json: serde_json::Value = serde_json::from_slice(
            &axum::body::to_bytes(rev_resp.into_body(), 4096)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(rev_json["state"], "revoked");

        let events = state.drain_events();
        assert!(events.iter().any(|e| e.event_type == "view_consumed"));
        assert!(events.iter().any(|e| e.event_type == "share_revoked"));
        assert!(events.iter().all(|e| !e.ip_hash_short.contains("198.51")));
    }

    #[tokio::test]
    async fn expired_otp_returns_423_and_rotation_re_enables_verify() {
        let state = RelayState::new(RelayConfig::default());
        let salt = [0x24u8; 16];
        let mut mac = HmacSha256::new_from_slice(&salt).unwrap();
        mac.update(b"111111");
        let old_hmac: [u8; 32] = mac.finalize().into_bytes().into();

        state
            .insert_direct_share(DirectShareParams {
                share_id: "qs-otp-rot".into(),
                ciphertext_b64: B64.encode(b"0123456789012345678901234567"),
                salt_raw: salt.to_vec(),
                kdf_mode: KdfMode::Hkdf,
                iterations: None,
                otp_hmac: old_hmac,
                admin_token_hash: [0x22u8; 32],
                link_ttl_secs: 600,
                otp_ttl_secs: 60,
                max_views: 1,
            })
            .unwrap();
        // Force OTP timestamp into the past while link stays live.
        {
            let mut st = state.store.lock().unwrap();
            st.shares.get_mut("qs-otp-rot").unwrap().otp_expires_at_unix = unix_now() - 5;
        }
        let client: SocketAddr = "198.51.100.42:5555".parse().unwrap();
        let locked = post_verify_otp(
            State(state.clone()),
            ConnectInfo(client),
            HeaderMap::new(),
            AxumPath("qs-otp-rot".into()),
            Json(VerifyOtpRequest {
                otp_code: "111111".into(),
            }),
        )
        .await;
        assert_eq!(locked.status(), StatusCode::LOCKED);

        // Rotate OTP -> fresh timer -> verify succeeds!
        let mut mac2 = HmacSha256::new_from_slice(&salt).unwrap();
        mac2.update(b"999888");
        let new_hmac: [u8; 32] = mac2.finalize().into_bytes().into();
        state
            .rotate_share_otp_direct("qs-otp-rot", new_hmac, Some(180))
            .unwrap();

        let ok = post_verify_otp(
            State(state),
            ConnectInfo(client),
            HeaderMap::new(),
            AxumPath("qs-otp-rot".into()),
            Json(VerifyOtpRequest {
                otp_code: "999888".into(),
            }),
        )
        .await;
        assert_eq!(ok.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn per_ip_otp_lockout_extend_cap_and_capacity_503() {
        let cfg = RelayConfig {
            max_active_shares: 1,
            ..RelayConfig::default()
        };
        let state = RelayState::new(cfg);

        let salt = [0x42u8; 16];
        let mut mac = HmacSha256::new_from_slice(&salt).unwrap();
        mac.update(b"123456");
        let otp_hmac = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
        let admin_tok = "super-secret-admin-token";
        let admin_hash = URL_SAFE_NO_PAD.encode(sha256_bytes(admin_tok.as_bytes()));

        let creator: SocketAddr = "198.51.100.1:1234".parse().unwrap();
        let create_resp = post_create_share(
            State(state.clone()),
            ConnectInfo(creator),
            HeaderMap::new(),
            Json(CreateShareRequest {
                ciphertext_b64: B64.encode(b"0123456789012345678901234567"),
                salt_b64: B64.encode(salt),
                kdf_mode: KdfMode::Hkdf,
                iterations: None,
                otp_hmac_b64: otp_hmac.clone(),
                admin_token_hash_b64: admin_hash.clone(),
                ttl_secs: 600,
                otp_ttl_secs: None,
                max_views: 1,
                pow_nonce: None,
            }),
        )
        .await;
        assert_eq!(create_resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(create_resp.into_body(), 4096)
            .await
            .unwrap();
        let created: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let share_id = created["share_id"].as_str().unwrap().to_string();

        let cap_resp = post_create_share(
            State(state.clone()),
            ConnectInfo(creator),
            HeaderMap::new(),
            Json(CreateShareRequest {
                ciphertext_b64: B64.encode(b"0123456789012345678901234567"),
                salt_b64: B64.encode(salt),
                kdf_mode: KdfMode::Hkdf,
                iterations: None,
                otp_hmac_b64: otp_hmac,
                admin_token_hash_b64: admin_hash,
                ttl_secs: 600,
                otp_ttl_secs: None,
                max_views: 1,
                pow_nonce: None,
            }),
        )
        .await;
        assert_eq!(cap_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let mut auth_headers = HeaderMap::new();
        auth_headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {admin_tok}")).unwrap(),
        );
        let ext = patch_extend(
            State(state.clone()),
            auth_headers,
            AxumPath(share_id.clone()),
            Json(ExtendRequest { extra_secs: 90_000 }),
        )
        .await;
        assert_eq!(ext.status(), StatusCode::OK);

        let attacker: SocketAddr = "192.0.2.55:9999".parse().unwrap();
        for _ in 0..OTP_LOCK_ATTEMPTS {
            let r = post_verify_otp(
                State(state.clone()),
                ConnectInfo(attacker),
                HeaderMap::new(),
                AxumPath(share_id.clone()),
                Json(VerifyOtpRequest {
                    otp_code: "000000".into(),
                }),
            )
            .await;
            assert_eq!(r.status(), StatusCode::FORBIDDEN);
        }
        let locked = post_verify_otp(
            State(state.clone()),
            ConnectInfo(attacker),
            HeaderMap::new(),
            AxumPath(share_id.clone()),
            Json(VerifyOtpRequest {
                otp_code: "123456".into(),
            }),
        )
        .await;
        assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);

        let legit: SocketAddr = "198.51.100.77:8888".parse().unwrap();
        let ok = post_verify_otp(
            State(state.clone()),
            ConnectInfo(legit),
            HeaderMap::new(),
            AxumPath(share_id.clone()),
            Json(VerifyOtpRequest {
                otp_code: "123456".into(),
            }),
        )
        .await;
        assert_eq!(ok.status(), StatusCode::OK);

        let gone = post_verify_otp(
            State(state),
            ConnectInfo(legit),
            HeaderMap::new(),
            AxumPath(share_id),
            Json(VerifyOtpRequest {
                otp_code: "123456".into(),
            }),
        )
        .await;
        assert_eq!(gone.status(), StatusCode::GONE);
    }
}
