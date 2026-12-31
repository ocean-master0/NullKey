//! Zero-knowledge ephemeral HTTPS share relay (`Phase 5B` / `06-api-contracts.md` §E).
//!
//! Security properties:
//! - Never sees plaintext or `#fragment` decryption key (`history.replaceState` strips immediately).
//! - Client-supplied CSPRNG `salt_b64` (`16..=32` bytes), `kdf_mode: "hkdf" | "pbkdf2"`.
//! - Inline HTML viewer decrypts strictly inside a **Web Worker** via Web Crypto API.
//! - Anti-DoS: global active-share cap (`503`), global RAM cap (`503`), payload cap (`413`),
//!   per-IP create rate-limit (`429`), optional API-key & SHA-256 PoW, and **strict
//!   `RELAY_TRUSTED_PROXY_CIDRS`** (never trusts arbitrary `X-Forwarded-For`!).
//! - Anti-griefing: per-`(IP, share_id)` OTP lockout (5 bad attempts locks ONLY attacker IP for 10m).
//! - Anti-enumeration: uniform `GET /status/{id}` and uniform `410` on unknown/expired/consumed.
//! - `PATCH /extend` hard-capped at `created_at_unix + 86_400` (24h).

use std::collections::HashMap;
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
pub const MIN_VIEWS: u32 = 1;
pub const MAX_VIEWS: u32 = 10;
pub const MAX_CIPHERTEXT_BYTES: usize = 1024 * 1024; // 1 MiB
pub const MAX_PBKDF2_ITERS: u32 = 600_000;
pub const OTP_LOCK_ATTEMPTS: u32 = 5;
pub const OTP_LOCK_SECS: u64 = 600; // 10 min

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

struct ShareRecord {
    ciphertext_b64: Zeroizing<String>,
    salt_b64: String,
    salt_raw: Vec<u8>,
    kdf_mode: KdfMode,
    iterations: Option<u32>,
    otp_hmac: [u8; 32],
    admin_token_hash: [u8; 32],
    created_at_unix: i64,
    expires_at_unix: i64,
    views_remaining: u32,
    approx_bytes: usize,
    /// Per-`(client_ip, share_id)` failure tracking (anti-griefing!).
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
    total_ram_bytes: usize,
    create_hits: HashMap<IpAddr, (u32, Instant)>,
}

#[derive(Clone)]
pub struct RelayState {
    pub config: Arc<RelayConfig>,
    store: Arc<Mutex<RelayStore>>,
}

impl RelayState {
    pub fn new(config: RelayConfig) -> Self {
        Self {
            config: Arc::new(config),
            store: Arc::new(Mutex::new(RelayStore {
                shares: HashMap::new(),
                total_ram_bytes: 0,
                create_hits: HashMap::new(),
            })),
        }
    }

    pub fn sweep_expired(&self) -> usize {
        let now = unix_now();
        let Ok(mut st) = self.store.lock() else {
            return 0;
        };
        let expired: Vec<String> = st
            .shares
            .iter()
            .filter(|(_, r)| r.expires_at_unix <= now || r.views_remaining == 0)
            .map(|(k, _)| k.clone())
            .collect();
        let count = expired.len();
        for id in expired {
            if let Some(rec) = st.shares.remove(&id) {
                st.total_ram_bytes = st.total_ram_bytes.saturating_sub(rec.approx_bytes);
            }
        }
        st.create_hits
            .retain(|_, (_, ts)| ts.elapsed() < Duration::from_secs(120));
        count
    }
}

fn resolve_client_ip(cfg: &RelayConfig, peer_ip: IpAddr, headers: &HeaderMap) -> IpAddr {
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
    pub max_views: u32,
    #[serde(default)]
    pub pow_nonce: Option<String>,
}

#[derive(Serialize)]
pub struct CreateShareResponse {
    pub share_id: String,
    pub expires_at_unix: i64,
}

#[derive(Serialize)]
pub struct StatusResponse {
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub views_remaining: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at_unix: Option<i64>,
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
}

#[derive(Deserialize)]
pub struct ExtendRequest {
    pub extra_secs: u64,
}

#[derive(Deserialize)]
pub struct RotateOtpRequest {
    pub otp_hmac_b64: String,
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
    let approx_bytes = req.ciphertext_b64.len() + req.salt_b64.len() + 256;

    let id_raw = match csprng_bytes::<16>() {
        Ok(b) => b,
        Err(_) => return (StatusCode::INTERNAL_SERVER_ERROR, "rng error").into_response(),
    };
    let share_id = URL_SAFE_NO_PAD.encode(id_raw);

    let Ok(mut st) = state.store.lock() else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "lock error").into_response();
    };
    // Rate limit per resolved client IP.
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
        }),
    )
        .into_response()
}

async fn get_status(
    State(state): State<RelayState>,
    AxumPath(share_id): AxumPath<String>,
) -> Response {
    let now = unix_now();
    let body = state
        .store
        .lock()
        .ok()
        .and_then(|st| {
            let r = st.shares.get(&share_id)?;
            if r.expires_at_unix <= now || r.views_remaining == 0 {
                return None;
            }
            Some(StatusResponse {
                status: "active",
                views_remaining: Some(r.views_remaining),
                expires_at_unix: Some(r.expires_at_unix),
            })
        })
        .unwrap_or(StatusResponse {
            status: "unavailable",
            views_remaining: None,
            expires_at_unix: None,
        });
    (StatusCode::OK, Json(body)).into_response()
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
        return (StatusCode::GONE, "share unavailable").into_response();
    };
    if rec.expires_at_unix <= now || rec.views_remaining == 0 {
        let removed = st.shares.remove(&share_id);
        if let Some(r) = removed {
            st.total_ram_bytes = st.total_ram_bytes.saturating_sub(r.approx_bytes);
        }
        return (StatusCode::GONE, "share unavailable").into_response();
    }

    // Per-(IP, share_id) lockout prevents one attacker from blocking the real recipient!
    if let Some((fails, locked_until)) = rec.ip_failures.get(&client_ip)
        && *fails >= OTP_LOCK_ATTEMPTS
        && *locked_until > now
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            "too many attempts from this IP",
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
        if entry.0 >= OTP_LOCK_ATTEMPTS {
            entry.1 = now + OTP_LOCK_SECS as i64;
        }
        return (StatusCode::FORBIDDEN, "invalid OTP").into_response();
    }

    rec.ip_failures.remove(&client_ip);
    rec.views_remaining -= 1;
    let resp = VerifyOtpResponse {
        ciphertext_b64: rec.ciphertext_b64.to_string(),
        salt_b64: rec.salt_b64.clone(),
        kdf_mode: rec.kdf_mode,
        iterations: rec.iterations,
        views_remaining: rec.views_remaining,
    };
    if rec.views_remaining == 0
        && let Some(removed) = st.shares.remove(&share_id)
    {
        st.total_ram_bytes = st.total_ram_bytes.saturating_sub(removed.approx_bytes);
    }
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
    rec.ip_failures.clear();
    (StatusCode::OK, Json(serde_json::json!({ "rotated": true }))).into_response()
}

async fn delete_share(
    State(state): State<RelayState>,
    headers: HeaderMap,
    AxumPath(share_id): AxumPath<String>,
) -> Response {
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
    StatusCode::NO_CONTENT.into_response()
}

/// Inline HTML viewer: strips `#fragment` immediately via `history.replaceState` and runs
/// HKDF-SHA256 / PBKDF2-HMAC-SHA256 + AES-256-GCM decryption strictly inside a Web Worker!
async fn get_share_html(AxumPath(share_id): AxumPath<String>) -> Response {
    let escaped_id: String = share_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let html = format!(
        r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<meta name="robots" content="noindex,nofollow,noarchive" />
<meta name="referrer" content="no-referrer" />
<title>NullKey Secure Share</title>
<style>
  body {{ font-family: system-ui, sans-serif; background: #0b1110; color: #ecfdf5; max-width: 520px; margin: 40px auto; padding: 16px; }}
  .card {{ background: #131c1a; border: 1px solid #1f3530; border-radius: 16px; padding: 20px; }}
  input, button {{ width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 10px; margin-top: 10px; font-size: 15px; }}
  input {{ background: #0b1110; color: #ecfdf5; border: 1px solid #2b4741; }}
  button {{ background: #047857; color: #fff; border: none; font-weight: 600; cursor: pointer; }}
  pre {{ white-space: pre-wrap; word-break: break-word; background: #0b1110; padding: 12px; border-radius: 10px; border: 1px solid #2b4741; }}
</style>
</head>
<body>
<div class="card">
  <h2>NullKey Zero-Knowledge Share</h2>
  <p id="status">Checking availability…</p>
  <form id="otpForm" hidden>
    <input id="otpInput" inputmode="numeric" autocomplete="one-time-code" placeholder="Enter 6-digit OTP" required />
    <button type="submit">Verify &amp; Decrypt Locally</button>
  </form>
  <pre id="output" hidden></pre>
</div>
<script>
const shareId = "{escaped_id}";
// Immediately capture & strip #fragment so it never persists in browser history or Referer!
const rawFrag = window.location.hash.startsWith("#") ? window.location.hash.slice(1) : "";
history.replaceState(null, "", window.location.pathname);

const workerSrc = `
function b64ToBytes(b64) {{
  const s = atob(b64); const a = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) a[i] = s.charCodeAt(i);
  return a;
}}
function b64UrlToBytes(u) {{
  const p = u.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(u.length / 4) * 4, "=");
  return b64ToBytes(p);
}}
self.onmessage = async (ev) => {{
  const {{ ctB64, saltB64, kdfMode, iterations, frag }} = ev.data;
  try {{
    const raw = b64ToBytes(ctB64);
    const salt = b64ToBytes(saltB64);
    const nonce = raw.slice(0, 12);
    const ct = raw.slice(12);
    const keyBytes = b64UrlToBytes(frag);
    let aesKey;
    if (kdfMode === "hkdf") {{
      const base = await crypto.subtle.importKey("raw", keyBytes, "HKDF", false, ["deriveKey"]);
      aesKey = await crypto.subtle.deriveKey(
        {{ name: "HKDF", hash: "SHA-256", salt, info: new TextEncoder().encode("nullkey/share-v2") }},
        base,
        {{ name: "AES-GCM", length: 256 }},
        false,
        ["decrypt"]
      );
    }} else {{
      const iters = Math.min(Number(iterations || 600000), 600000);
      const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(frag), "PBKDF2", false, ["deriveKey"]);
      aesKey = await crypto.subtle.deriveKey(
        {{ name: "PBKDF2", hash: "SHA-256", salt, iterations: iters }},
        base,
        {{ name: "AES-GCM", length: 256 }},
        false,
        ["decrypt"]
      );
    }}
    const pt = await crypto.subtle.decrypt({{ name: "AES-GCM", iv: nonce }}, aesKey, ct);
    self.postMessage({{ ok: true, text: new TextDecoder().decode(pt) }});
  }} catch (e) {{
    self.postMessage({{ ok: false, error: "Decryption failed (wrong link fragment or tampered blob)." }});
  }}
}};
`;

const statusEl = document.getElementById("status");
const formEl = document.getElementById("otpForm");
const outEl = document.getElementById("output");

fetch(`/status/${{encodeURIComponent(shareId)}}`)
  .then(r => r.json())
  .then(st => {{
    if (st.status !== "active") {{
      statusEl.textContent = "This share is unavailable or expired.";
      return;
    }}
    statusEl.textContent = `Available (${{st.views_remaining}} view(s) remaining). Enter OTP to decrypt locally.`;
    formEl.hidden = false;
  }})
  .catch(() => {{ statusEl.textContent = "Relay unreachable."; }});

formEl.addEventListener("submit", async (ev) => {{
  ev.preventDefault();
  if (!rawFrag) {{
    statusEl.textContent = "Missing decryption key fragment in URL.";
    return;
  }}
  const otp = document.getElementById("otpInput").value.trim();
  const res = await fetch(`/v1/shares/${{encodeURIComponent(shareId)}}/verify`, {{
    method: "POST",
    headers: {{ "Content-Type": "application/json" }},
    body: JSON.stringify({{ otp_code: otp }}),
  }});
  if (!res.ok) {{
    statusEl.textContent = res.status === 410 ? "Share expired or consumed." : "Invalid OTP or rate-limited.";
    return;
  }}
  const payload = await res.json();
  formEl.hidden = true;
  statusEl.textContent = "Decrypting in isolated Web Worker…";
  const workerUrl = URL.createObjectURL(new Blob([workerSrc], {{ type: "text/javascript" }}));
  const worker = new Worker(workerUrl);
  worker.onmessage = (m) => {{
    worker.terminate();
    URL.revokeObjectURL(workerUrl);
    if (m.data.ok) {{
      statusEl.textContent = "Decrypted locally in your browser.";
      outEl.textContent = m.data.text;
      outEl.hidden = false;
    }} else {{
      statusEl.textContent = m.data.error;
    }}
  }};
  worker.postMessage({{
    ctB64: payload.ciphertext_b64,
    saltB64: payload.salt_b64,
    kdfMode: payload.kdf_mode,
    iterations: payload.iterations,
    frag: rawFrag,
  }});
}});
</script>
</body>
</html>"##
    );
    let mut resp = Html(html).into_response();
    let h = resp.headers_mut();
    h.insert(
        "X-Robots-Tag",
        HeaderValue::from_static("noindex, nofollow, noarchive"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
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
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; script-src 'unsafe-inline' blob:; worker-src blob:; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'",
        ),
    );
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_proxy_cidr_blocks_spoofed_xff() {
        let mut cfg = RelayConfig::default();
        let direct: IpAddr = "203.0.113.10".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        // Without trusted proxy CIDRs, spoofed X-Forwarded-For MUST be ignored!
        assert_eq!(resolve_client_ip(&cfg, direct, &headers), direct);

        // Once proxy CIDR is trusted, first XFF IP is used.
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
    async fn share_html_enforces_worker_replace_state_and_headers() {
        let resp = get_share_html(AxumPath("abc-123".into())).await;
        assert_eq!(
            resp.headers()
                .get("X-Robots-Tag")
                .and_then(|v| v.to_str().ok()),
            Some("noindex, nofollow, noarchive")
        );
        assert_eq!(
            resp.headers()
                .get(header::REFERRER_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some("no-referrer")
        );
        assert_eq!(
            resp.headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let bytes = axum::body::to_bytes(resp.into_body(), 128 * 1024)
            .await
            .unwrap();
        let html = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(html.contains("history.replaceState"));
        assert!(html.contains("new Worker("));
        assert!(html.contains("URL.revokeObjectURL"));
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

        // Global cap reached -> 503.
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
                max_views: 1,
                pow_nonce: None,
            }),
        )
        .await;
        assert_eq!(cap_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Extend beyond +24h clamps cleanly to created_at + 86_400.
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

        // Attacker exhausts 5 wrong OTPs -> locked ONLY for attacker IP!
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

        // Real recipient IP still succeeds cleanly and consumes final view!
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

        // Subsequent verify returns uniform 410 Gone.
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
