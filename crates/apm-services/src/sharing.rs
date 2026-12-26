use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use apm_core::fs_security::{replace_file_safely, restrict_file_to_owner};
use apm_core::logging::{log_security_event, log_sensitive_operation};
use apm_crypto::memlock::{constant_time_eq, random_bytes};
use axum::Router;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::Child;
use tokio::sync::oneshot;
use uuid::Uuid;
use wasm_share::{DEFAULT_SHARE_PBKDF2_ITERATIONS, encrypt_share_blob};
use zeroize::Zeroizing;

use crate::error::{Result, ServiceError};

pub const DEFAULT_SHARING_PORT: u16 = 8000;
pub const MIN_LINK_EXPIRY_SECONDS: u64 = 60; // 1 minute
pub const LINK_EXPIRY_SECONDS: u64 = 1800; // 30 minutes default
pub const MAX_LINK_EXPIRY_SECONDS: u64 = 86_400; // 24 hours max
pub const MIN_OTP_EXPIRY_SECONDS: u64 = 60; // 1 minute
pub const OTP_EXPIRY_SECONDS: u64 = 120; // 2 minutes default (legacy wrapper)
pub const OTP_LOCK_SECONDS: u64 = 600; // 10 minutes after 5 failed attempts
pub const MAX_OTP_ATTEMPTS: u32 = 5;
pub const MAX_ACTIVE_SHARES: usize = 100;
pub const MAX_SHARE_VIEWS: u32 = 10;
pub const MAX_HISTORY_RECORDS: usize = 100;
pub const EXPIRY_SWEEP_INTERVAL_SECS: u64 = 5;
pub const TUNNEL_START_TIMEOUT_SECS: u64 = 25;
pub const MAX_CLOUDFLARED_BYTES: u64 = 128 * 1024 * 1024;
const CLOUDFLARED_RELEASE_API_URL: &str =
    "https://api.github.com/repos/cloudflare/cloudflared/releases/latest";
const CLOUDFLARED_WIN_PREFIX: &str = "https://github.com/cloudflare/cloudflared/releases/download/";

pub static EMBEDDED_WASM_BYTES: &[u8] = include_bytes!("../assets/wasm_share.wasm");

#[derive(Debug, Clone)]
pub struct SharePasswordItem {
    pub website: String,
    pub username: String,
    pub password: String,
    pub notes: String,
}

#[derive(Debug, Clone)]
pub struct ShareNoteItem {
    pub title: String,
    pub content: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OtpExpiryMode {
    MatchLinkExpiry,
    CustomSeconds(u64),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareCreateOptions {
    pub label: Option<String>,
    pub item_summary: Option<String>,
    pub link_expiry_seconds: u64,
    pub otp_expiry_mode: OtpExpiryMode,
    pub max_views: u32,
}

impl Default for ShareCreateOptions {
    fn default() -> Self {
        Self {
            label: None,
            item_summary: None,
            link_expiry_seconds: LINK_EXPIRY_SECONDS,
            otp_expiry_mode: OtpExpiryMode::MatchLinkExpiry,
            max_views: 1,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ShareLifecycleStatus {
    Active,
    OtpExpired,
    OtpLocked,
    Consumed,
    Expired,
    Revoked,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareHistoryEntry {
    pub share_id: String,
    pub label: String,
    pub item_summary: String,
    pub status: ShareLifecycleStatus,
    pub public_available: bool,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub ended_at_unix: Option<i64>,
    pub max_views: u32,
    pub views_used: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareAdminEntryView {
    pub share_id: String,
    pub label: String,
    pub item_summary: String,
    pub status: ShareLifecycleStatus,
    pub public_available: bool,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub remaining_seconds: u64,
    pub otp_remaining_seconds: u64,
    pub lock_remaining_seconds: u64,
    pub max_views: u32,
    pub views_used: u32,
    pub failed_attempts: u32,
    pub link: Option<String>,
    pub otp: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareAdminDashboardView {
    pub running: bool,
    pub active_count: usize,
    pub public_url: Option<String>,
    pub local_url: Option<String>,
    pub active: Vec<ShareAdminEntryView>,
    pub history: Vec<ShareHistoryEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareLinkInfo {
    pub share_id: String,
    pub link: String,
    pub local_link: Option<String>,
    pub public_available: bool,
    pub otp: String,
    pub link_expiry_minutes: u64,
    pub otp_expiry_minutes: u64,
    pub link_expiry_seconds: u64,
    pub otp_expiry_seconds: u64,
    pub expires_at_unix: i64,
    pub max_views: u32,
    pub label: String,
    pub item_summary: String,
}

struct StoredShare {
    encrypted_data: Zeroizing<String>,
    admin_link_cache: Zeroizing<String>,
    label: String,
    item_summary: String,
    public_available: bool,
    created_at_unix: i64,
    created_at: Instant,
    expires_at: Instant,
    expires_at_unix: i64,
    otp_match_link: bool,
    max_views: u32,
    views_used: u32,
}

struct StoredOtp {
    otp: Zeroizing<String>,
    expires_at: Instant,
}

#[derive(Default)]
struct AttemptRecord {
    count: u32,
    locked_until: Option<Instant>,
}

struct ShareStore {
    shares: HashMap<String, StoredShare>,
    otps: HashMap<String, StoredOtp>,
    attempts: HashMap<String, AttemptRecord>,
    history: VecDeque<ShareHistoryEntry>,
    status_poll_window: HashMap<String, (Instant, u32)>,
    pbkdf2_iterations: u32,
}

fn unix_now() -> i64 {
    Utc::now().timestamp()
}

fn sanitize_share_label(raw: Option<&str>) -> String {
    let trimmed = raw.unwrap_or("").trim();
    if trimmed.is_empty() {
        return "Encrypted Share".to_string();
    }
    trimmed.chars().take(60).collect()
}

fn remaining_ms(now: Instant, deadline: Instant) -> u64 {
    if now >= deadline {
        0
    } else {
        deadline
            .duration_since(now)
            .as_millis()
            .min(u64::MAX as u128) as u64
    }
}

fn remaining_secs_ceil(now: Instant, deadline: Instant) -> u64 {
    let ms = remaining_ms(now, deadline);
    if ms == 0 { 0 } else { ms.div_ceil(1000) }
}

impl ShareStore {
    fn new(pbkdf2_iterations: u32) -> Self {
        Self {
            shares: HashMap::new(),
            otps: HashMap::new(),
            attempts: HashMap::new(),
            history: VecDeque::new(),
            status_poll_window: HashMap::new(),
            pbkdf2_iterations,
        }
    }

    fn push_history(&mut self, share: &StoredShare, share_id: &str, status: ShareLifecycleStatus) {
        self.history.push_front(ShareHistoryEntry {
            share_id: share_id.to_string(),
            label: share.label.clone(),
            item_summary: share.item_summary.clone(),
            status,
            public_available: share.public_available,
            created_at_unix: share.created_at_unix,
            expires_at_unix: share.expires_at_unix,
            ended_at_unix: Some(unix_now()),
            max_views: share.max_views,
            views_used: share.views_used,
        });
        while self.history.len() > MAX_HISTORY_RECORDS {
            self.history.pop_back();
        }
    }

    fn finish_share(
        &mut self,
        share_id: &str,
        status: ShareLifecycleStatus,
    ) -> Option<StoredShare> {
        let removed = self.shares.remove(share_id)?;
        self.otps.remove(share_id);
        self.attempts.remove(share_id);
        self.status_poll_window.remove(share_id);
        self.push_history(&removed, share_id, status);
        Some(removed)
    }

    fn cleanup_expired(&mut self, now: Instant) {
        let expired_shares: Vec<String> = self
            .shares
            .iter()
            .filter(|(_, s)| now >= s.expires_at)
            .map(|(k, _)| k.clone())
            .collect();
        for sid in expired_shares {
            self.finish_share(&sid, ShareLifecycleStatus::Expired);
        }

        let expired_otps: Vec<String> = self
            .otps
            .iter()
            .filter(|(_, o)| now >= o.expires_at)
            .map(|(k, _)| k.clone())
            .collect();
        for sid in expired_otps {
            self.otps.remove(&sid);
        }

        let stale_polls: Vec<String> = self
            .status_poll_window
            .iter()
            .filter(|(_, (ts, _))| now.saturating_duration_since(*ts) > Duration::from_secs(60))
            .map(|(k, _)| k.clone())
            .collect();
        for sid in stale_polls {
            self.status_poll_window.remove(&sid);
        }
    }

    /// Reclaim share slots whose OTP already expired (cannot be redeemed anyway) before
    /// enforcing `MAX_ACTIVE_SHARES` capacity (`BUG-060`).
    fn purge_dead_otp_slots(&mut self, now: Instant) {
        let dead: Vec<String> = self
            .shares
            .keys()
            .filter(|sid| !self.otps.get(*sid).is_some_and(|o| now < o.expires_at))
            .cloned()
            .collect();
        for sid in dead {
            self.finish_share(&sid, ShareLifecycleStatus::Expired);
        }
    }

    fn active_redeemable_count(&self, now: Instant) -> usize {
        self.shares
            .iter()
            .filter(|(sid, s)| {
                now < s.expires_at && self.otps.get(*sid).is_some_and(|o| now < o.expires_at)
            })
            .count()
    }

    fn build_admin_entry(
        &self,
        share_id: &str,
        share: &StoredShare,
        now: Instant,
    ) -> ShareAdminEntryView {
        let otp_rec = self.otps.get(share_id).filter(|o| now < o.expires_at);
        let attempt = self.attempts.get(share_id);
        let lock_rem_secs = attempt
            .and_then(|a| a.locked_until)
            .filter(|&u| now < u)
            .map_or(0, |u| remaining_secs_ceil(now, u));
        let failed_attempts = attempt.map_or(0, |a| a.count);

        let status = if lock_rem_secs > 0 {
            ShareLifecycleStatus::OtpLocked
        } else if otp_rec.is_none() {
            ShareLifecycleStatus::OtpExpired
        } else {
            ShareLifecycleStatus::Active
        };

        let redeemable = matches!(status, ShareLifecycleStatus::Active);
        ShareAdminEntryView {
            share_id: share_id.to_string(),
            label: share.label.clone(),
            item_summary: share.item_summary.clone(),
            status,
            public_available: share.public_available,
            created_at_unix: share.created_at_unix,
            expires_at_unix: share.expires_at_unix,
            remaining_seconds: remaining_secs_ceil(now, share.expires_at),
            otp_remaining_seconds: otp_rec.map_or(0, |o| remaining_secs_ceil(now, o.expires_at)),
            lock_remaining_seconds: lock_rem_secs,
            max_views: share.max_views,
            views_used: share.views_used,
            failed_attempts,
            link: Some(share.admin_link_cache.to_string()),
            otp: if redeemable {
                otp_rec.map(|o| o.otp.to_string())
            } else {
                None
            },
        }
    }

    fn allow_status_poll(&mut self, share_id: &str, now: Instant) -> bool {
        let entry = self
            .status_poll_window
            .entry(share_id.to_string())
            .or_insert((now, 0));
        if now.saturating_duration_since(entry.0) >= Duration::from_secs(60) {
            *entry = (now, 1);
            return true;
        }
        if entry.1 >= 45 {
            return false;
        }
        entry.1 += 1;
        true
    }
}

/// Manages localhost-bound `axum` share endpoints, Cloudflare quick tunnel, proactive expiry sweeper, and WASM E2EE HTML.
pub struct SharingService {
    store: Arc<Mutex<ShareStore>>,
    bound_addr: Option<SocketAddr>,
    public_url: Option<String>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    server_task: Option<tokio::task::JoinHandle<()>>,
    sweeper_task: Option<tokio::task::JoinHandle<()>>,
    tunnel_child: Option<Child>,
}

impl Drop for SharingService {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.store.lock() {
            guard.shares.clear();
            guard.otps.clear();
            guard.attempts.clear();
            guard.history.clear();
            guard.status_poll_window.clear();
        }
        if let Some(mut child) = self.tunnel_child.take() {
            let _ = child.start_kill();
        }
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.sweeper_task.take() {
            task.abort();
        }
        if let Some(task) = self.server_task.take() {
            task.abort();
        }
    }
}

impl Default for SharingService {
    fn default() -> Self {
        Self::new()
    }
}

impl SharingService {
    pub fn new() -> Self {
        let iterations = std::env::var("SHARING_PBKDF2_ITERATIONS")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|&v| v >= 1)
            .unwrap_or(DEFAULT_SHARE_PBKDF2_ITERATIONS);
        Self {
            store: Arc::new(Mutex::new(ShareStore::new(iterations))),
            bound_addr: None,
            public_url: None,
            shutdown_tx: None,
            server_task: None,
            sweeper_task: None,
            tunnel_child: None,
        }
    }

    /// Override PBKDF2 iterations (useful in fast automated unit/integration tests while prod keeps `600_000`).
    pub fn with_pbkdf2_iterations(iterations: u32) -> Self {
        let safe_iter = iterations.max(1);
        Self {
            store: Arc::new(Mutex::new(ShareStore::new(safe_iter))),
            bound_addr: None,
            public_url: None,
            shutdown_tx: None,
            server_task: None,
            sweeper_task: None,
            tunnel_child: None,
        }
    }

    pub fn is_running(&self) -> bool {
        self.bound_addr.is_some() && self.shutdown_tx.is_some()
    }

    pub fn bound_addr(&self) -> Option<SocketAddr> {
        self.bound_addr
    }

    pub fn public_url(&self) -> Option<&str> {
        self.public_url.as_deref()
    }

    pub fn active_count(&self) -> usize {
        let now = Instant::now();
        self.store
            .lock()
            .map(|s| s.active_redeemable_count(now))
            .unwrap_or(0)
    }

    pub fn pbkdf2_iterations(&self) -> u32 {
        self.store
            .lock()
            .map(|s| s.pbkdf2_iterations)
            .unwrap_or(DEFAULT_SHARE_PBKDF2_ITERATIONS)
    }

    /// Start local `127.0.0.1:{DEFAULT_SHARING_PORT}` HTTP server and optional global Cloudflare tunnel.
    pub async fn start_service(&mut self, enable_tunnel: bool) -> Result<()> {
        self.start_service_with_options(DEFAULT_SHARING_PORT, enable_tunnel, false)
            .await
    }

    /// Start local HTTP server and (when `enable_tunnel == true`) Cloudflare Quick Tunnel.
    /// When `require_public == true`, fails closed cleanly if global HTTPS URL cannot be obtained.
    pub async fn start_service_with_public(
        &mut self,
        enable_tunnel: bool,
        require_public: bool,
    ) -> Result<()> {
        if self.is_running() && (!enable_tunnel || self.public_url.is_some()) {
            return Ok(());
        }
        if self.is_running() && enable_tunnel && self.public_url.is_none() {
            self.stop_service().await;
        }
        self.start_service_with_options(DEFAULT_SHARING_PORT, enable_tunnel, require_public)
            .await
    }

    /// Start local `127.0.0.1:{port}` HTTP server (`port = 0` lets OS assign a free ephemeral port).
    pub async fn start_service_on_port(&mut self, port: u16, enable_tunnel: bool) -> Result<()> {
        self.start_service_with_options(port, enable_tunnel, false)
            .await
    }

    async fn start_service_with_options(
        &mut self,
        port: u16,
        enable_tunnel: bool,
        require_public: bool,
    ) -> Result<()> {
        if self.is_running() {
            return Ok(());
        }

        let bind_addr = SocketAddr::from(([127, 0, 0, 1], port));
        let listener = TcpListener::bind(bind_addr).await.map_err(|e| {
            ServiceError::Sharing(format!("failed binding sharing server on {bind_addr}: {e}"))
        })?;
        let actual_addr = listener.local_addr()?;

        let app = build_router(Arc::clone(&self.store));
        let (tx, rx) = oneshot::channel::<()>();
        let handle = tokio::spawn(async move {
            let server = axum::serve(listener, app).with_graceful_shutdown(async {
                let _ = rx.await;
            });
            if let Err(err) = server.await {
                tracing::error!(error = %err, "sharing axum server exited with error");
            }
        });

        let sweep_store = Arc::clone(&self.store);
        let sweeper = tokio::spawn(async move {
            let mut interval =
                tokio::time::interval(Duration::from_secs(EXPIRY_SWEEP_INTERVAL_SECS));
            loop {
                interval.tick().await;
                if let Ok(mut guard) = sweep_store.lock() {
                    guard.cleanup_expired(Instant::now());
                } else {
                    break;
                }
            }
        });

        self.bound_addr = Some(actual_addr);
        self.shutdown_tx = Some(tx);
        self.server_task = Some(handle);
        self.sweeper_task = Some(sweeper);
        log_sensitive_operation(
            "Start Sharing Server",
            true,
            &[("addr", &actual_addr.to_string())],
        );

        if enable_tunnel {
            match start_cloudflare_tunnel(actual_addr.port()).await {
                Ok((url, child)) => {
                    self.public_url = Some(url);
                    self.tunnel_child = Some(child);
                }
                Err(err) => {
                    if require_public {
                        self.stop_service().await;
                        return Err(ServiceError::Sharing(err));
                    }
                    tracing::warn!(error = %err, "Cloudflare tunnel unavailable; using localhost URL");
                }
            }
        }

        Ok(())
    }

    /// Stop server, terminate tunnel if running, and purge all shares/OTPs/attempts from RAM.
    pub async fn stop_service(&mut self) {
        if let Ok(mut guard) = self.store.lock() {
            let active_ids: Vec<String> = guard.shares.keys().cloned().collect();
            for sid in active_ids {
                guard.finish_share(&sid, ShareLifecycleStatus::Revoked);
            }
            guard.shares.clear();
            guard.otps.clear();
            guard.attempts.clear();
            guard.status_poll_window.clear();
        }
        if let Some(task) = self.sweeper_task.take() {
            task.abort();
        }
        if let Some(mut child) = self.tunnel_child.take() {
            let _ = child.kill().await;
        }
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.server_task.take() {
            let _ = task.await;
        }
        self.bound_addr = None;
        self.public_url = None;
        log_security_event("Sharing Service Stopped & Purged", &[]);
    }

    /// Create an E2EE one-time share link using legacy defaults (`30m` link / `2m` OTP / `1` view).
    pub async fn create_shared_link(&mut self, secret_text: &str) -> Result<ShareLinkInfo> {
        self.create_shared_link_with_options(
            secret_text,
            ShareCreateOptions {
                label: None,
                item_summary: None,
                link_expiry_seconds: LINK_EXPIRY_SECONDS,
                otp_expiry_mode: OtpExpiryMode::CustomSeconds(OTP_EXPIRY_SECONDS),
                max_views: 1,
            },
        )
        .await
    }

    /// Create an E2EE share link with custom expiry (`1m..=24h`), OTP window mode, max views, and non-secret label.
    pub async fn create_shared_link_with_options(
        &mut self,
        secret_text: &str,
        options: ShareCreateOptions,
    ) -> Result<ShareLinkInfo> {
        if !(MIN_LINK_EXPIRY_SECONDS..=MAX_LINK_EXPIRY_SECONDS)
            .contains(&options.link_expiry_seconds)
        {
            return Err(ServiceError::Sharing(format!(
                "Share expiry must be between {} minute and {} hours.",
                MIN_LINK_EXPIRY_SECONDS / 60,
                MAX_LINK_EXPIRY_SECONDS / 3600
            )));
        }
        let max_views = options.max_views.clamp(1, MAX_SHARE_VIEWS);
        let otp_expiry_seconds = match options.otp_expiry_mode {
            OtpExpiryMode::MatchLinkExpiry => options.link_expiry_seconds,
            OtpExpiryMode::CustomSeconds(s) => s
                .max(MIN_OTP_EXPIRY_SECONDS)
                .min(options.link_expiry_seconds),
        };
        let otp_match_link = matches!(options.otp_expiry_mode, OtpExpiryMode::MatchLinkExpiry);
        let label = sanitize_share_label(options.label.as_deref());
        let item_summary = sanitize_share_label(
            options
                .item_summary
                .as_deref()
                .or(Some("Encrypted Payload")),
        );

        if !self.is_running() {
            self.start_service(false).await?;
        }

        let share_id = Uuid::new_v4().to_string();
        let raw_key = Zeroizing::new(random_bytes::<32>()?);
        let encryption_key = Zeroizing::new(URL_SAFE_NO_PAD.encode(*raw_key));
        let otp = generate_six_digit_otp()?;
        let salt = random_bytes::<16>()?;
        let nonce = random_bytes::<12>()?;

        let iterations = self.pbkdf2_iterations();
        let encrypted_data = Zeroizing::new(
            encrypt_share_blob(secret_text, &encryption_key, &salt, &nonce, iterations)
                .map_err(|e| ServiceError::Sharing(e.to_string()))?,
        );

        let local_port = self
            .bound_addr
            .map(|a| a.port())
            .unwrap_or(DEFAULT_SHARING_PORT);
        let local_base = format!("http://127.0.0.1:{local_port}");
        let (primary_base, public_available) = match &self.public_url {
            Some(pub_url) => (pub_url.clone(), true),
            None => (local_base.clone(), false),
        };

        let link = Zeroizing::new(format!(
            "{primary_base}/view/{share_id}#{}",
            *encryption_key
        ));
        let local_link = if public_available {
            Some(format!("{local_base}/view/{share_id}#{}", *encryption_key))
        } else {
            None
        };

        let now = Instant::now();
        let now_unix = unix_now();
        let expires_at_unix = now_unix + options.link_expiry_seconds as i64;
        {
            let mut guard = self
                .store
                .lock()
                .map_err(|_| ServiceError::Sharing("share store mutex poisoned".into()))?;
            guard.cleanup_expired(now);
            if guard.shares.len() >= MAX_ACTIVE_SHARES {
                guard.purge_dead_otp_slots(now);
            }
            if guard.shares.len() >= MAX_ACTIVE_SHARES {
                log_security_event("Share Capacity Limit Reached", &[]);
                return Err(ServiceError::ShareCapacityReached);
            }
            guard.shares.insert(
                share_id.clone(),
                StoredShare {
                    encrypted_data,
                    admin_link_cache: link.clone(),
                    label: label.clone(),
                    item_summary: item_summary.clone(),
                    public_available,
                    created_at_unix: now_unix,
                    created_at: now,
                    expires_at: now + Duration::from_secs(options.link_expiry_seconds),
                    expires_at_unix,
                    otp_match_link,
                    max_views,
                    views_used: 0,
                },
            );
            guard.otps.insert(
                share_id.clone(),
                StoredOtp {
                    otp: otp.clone(),
                    expires_at: now + Duration::from_secs(otp_expiry_seconds),
                },
            );
        }

        log_sensitive_operation("Create Share Link", true, &[("share_id", &share_id)]);
        Ok(ShareLinkInfo {
            share_id,
            link: link.to_string(),
            local_link,
            public_available,
            otp: otp.to_string(),
            link_expiry_minutes: options.link_expiry_seconds.div_ceil(60),
            otp_expiry_minutes: otp_expiry_seconds.div_ceil(60),
            link_expiry_seconds: options.link_expiry_seconds,
            otp_expiry_seconds,
            expires_at_unix,
            max_views,
            label,
            item_summary,
        })
    }

    /// Snapshot active shares and bounded metadata-only history for the Admin Share Management Panel.
    pub fn list_admin_dashboard(&self) -> ShareAdminDashboardView {
        let now = Instant::now();
        let (active_count, active, history) = match self.store.lock() {
            Ok(mut guard) => {
                guard.cleanup_expired(now);
                let mut active: Vec<ShareAdminEntryView> = guard
                    .shares
                    .iter()
                    .map(|(sid, s)| guard.build_admin_entry(sid, s, now))
                    .collect();
                active.sort_by_key(|a| a.remaining_seconds);
                let count = guard.active_redeemable_count(now);
                let history: Vec<ShareHistoryEntry> = guard.history.iter().cloned().collect();
                (count, active, history)
            }
            Err(_) => (0, Vec::new(), Vec::new()),
        };

        ShareAdminDashboardView {
            running: self.is_running(),
            active_count,
            public_url: self.public_url.clone(),
            local_url: self.bound_addr.map(|a| format!("http://{a}")),
            active,
            history,
        }
    }

    /// Immediately revoke and zeroize a single active share link.
    pub fn revoke_share(&self, share_id: &str) -> bool {
        let Ok(mut guard) = self.store.lock() else {
            return false;
        };
        guard.cleanup_expired(Instant::now());
        if guard
            .finish_share(share_id, ShareLifecycleStatus::Revoked)
            .is_some()
        {
            log_security_event("Share Link Revoked", &[("share_id", share_id)]);
            true
        } else {
            false
        }
    }

    /// Immediately revoke and purge all active share links (tunnel stays alive if needed).
    pub fn revoke_all_shares(&self) -> usize {
        let Ok(mut guard) = self.store.lock() else {
            return 0;
        };
        guard.cleanup_expired(Instant::now());
        let ids: Vec<String> = guard.shares.keys().cloned().collect();
        let count = ids.len();
        for sid in ids {
            guard.finish_share(&sid, ShareLifecycleStatus::Revoked);
        }
        if count > 0 {
            log_security_event("All Active Shares Revoked", &[]);
        }
        count
    }

    /// Extend an active share's expiry timer (clamped to `24h` maximum from creation).
    pub fn extend_share(&self, share_id: &str, add_seconds: u64) -> Result<ShareAdminEntryView> {
        if add_seconds == 0 || add_seconds > MAX_LINK_EXPIRY_SECONDS {
            return Err(ServiceError::Sharing(
                "Extension duration must be between 1 second and 24 hours.".into(),
            ));
        }
        let now = Instant::now();
        let mut guard = self
            .store
            .lock()
            .map_err(|_| ServiceError::Sharing("share store mutex poisoned".into()))?;
        guard.cleanup_expired(now);
        let share = guard
            .shares
            .get_mut(share_id)
            .ok_or_else(|| ServiceError::Sharing("Share link is no longer active.".into()))?;
        let max_deadline = share.created_at + Duration::from_secs(MAX_LINK_EXPIRY_SECONDS);
        let proposed = share.expires_at + Duration::from_secs(add_seconds);
        let new_deadline = proposed.min(max_deadline);
        let actual_added = new_deadline
            .saturating_duration_since(share.expires_at)
            .as_secs();
        share.expires_at = new_deadline;
        share.expires_at_unix += actual_added as i64;
        let match_link = share.otp_match_link;
        if match_link && let Some(otp) = guard.otps.get_mut(share_id) {
            otp.expires_at = new_deadline;
        }
        let view = {
            let s = guard.shares.get(share_id).expect("checked above");
            guard.build_admin_entry(share_id, s, now)
        };
        log_security_event("Share Link Extended", &[("share_id", share_id)]);
        Ok(view)
    }

    /// Rotate a share's 6-digit OTP and clear any expired/locked OTP state without replacing the link.
    pub fn regenerate_otp(&self, share_id: &str) -> Result<ShareAdminEntryView> {
        let now = Instant::now();
        let new_otp = generate_six_digit_otp()?;
        let mut guard = self
            .store
            .lock()
            .map_err(|_| ServiceError::Sharing("share store mutex poisoned".into()))?;
        guard.cleanup_expired(now);
        let (share_expires, match_link) = guard
            .shares
            .get(share_id)
            .map(|s| (s.expires_at, s.otp_match_link))
            .ok_or_else(|| ServiceError::Sharing("Share link is no longer active.".into()))?;
        let otp_deadline = if match_link {
            share_expires
        } else {
            (now + Duration::from_secs(OTP_EXPIRY_SECONDS)).min(share_expires)
        };
        guard.otps.insert(
            share_id.to_string(),
            StoredOtp {
                otp: new_otp,
                expires_at: otp_deadline,
            },
        );
        guard.attempts.remove(share_id);
        let s = guard.shares.get(share_id).expect("checked above");
        let view = guard.build_admin_entry(share_id, s, now);
        log_security_event("Share OTP Regenerated", &[("share_id", share_id)]);
        Ok(view)
    }

    /// Clear metadata-only history records of ended shares.
    pub fn clear_history(&self) -> usize {
        let Ok(mut guard) = self.store.lock() else {
            return 0;
        };
        let n = guard.history.len();
        guard.history.clear();
        n
    }

    /// Force-expire a share timestamp in tests without exposing private fields.
    pub fn force_expire_otp_for_test(&self, share_id: &str) {
        if let Ok(mut guard) = self.store.lock()
            && let Some(otp) = guard.otps.get_mut(share_id)
        {
            otp.expires_at = Instant::now() - Duration::from_secs(1);
        }
    }

    /// Force-expire a link timestamp in tests without exposing private fields.
    pub fn force_expire_link_for_test(&self, share_id: &str) {
        if let Ok(mut guard) = self.store.lock()
            && let Some(share) = guard.shares.get_mut(share_id)
        {
            share.expires_at = Instant::now() - Duration::from_secs(1);
        }
    }
}

/// Format selected password items into V1/WASM browser-card-compatible plaintext.
pub fn format_passwords_for_share(items: &[SharePasswordItem]) -> Zeroizing<String> {
    let mut out = String::from("=== SECURE PASSWORD SHARE ===\n\n");
    for item in items {
        out.push_str(&format!("{}\n", item.website));
        out.push_str(&format!("Username: {}\n", item.username));
        out.push_str(&format!("Password: {}\n", item.password));
        if !item.notes.is_empty() {
            out.push_str(&format!("Notes: {}\n", item.notes));
        }
        out.push_str("--------------------------------------------------\n");
    }
    Zeroizing::new(out)
}

/// Format selected secure note items into browser-card-compatible plaintext.
pub fn format_notes_for_share(items: &[ShareNoteItem]) -> Zeroizing<String> {
    let mut out = String::from("=== SECURE NOTES SHARE ===\n\n");
    for item in items {
        out.push_str(&format!("Title: {}\n", item.title));
        out.push_str(&format!("Modified: {}\n", item.updated_at));
        out.push_str(&format!("{}\n", item.content));
        out.push_str("--------------------------------------------------\n");
    }
    Zeroizing::new(out)
}

fn generate_six_digit_otp() -> Result<Zeroizing<String>> {
    // Rejection sample bytes below 250 so modulo 10 has zero bias.
    let mut out = String::with_capacity(6);
    while out.len() < 6 {
        let block = random_bytes::<16>()?;
        for b in block {
            if b < 250 && out.len() < 6 {
                out.push(char::from(b'0' + (b % 10)));
            }
        }
    }
    Ok(Zeroizing::new(out))
}

fn build_router(store: Arc<Mutex<ShareStore>>) -> Router {
    Router::new()
        .route("/view/{share_id}", get(handle_view_share))
        .route("/status/{share_id}", get(handle_share_status))
        .route("/verify/{share_id}", post(handle_verify_otp))
        .route("/favicon.ico", get(|| async { StatusCode::NO_CONTENT }))
        .route("/robots.txt", get(|| async { StatusCode::NO_CONTENT }))
        .with_state(store)
}

#[derive(Deserialize)]
struct VerifyOtpPayload {
    otp: String,
}

#[derive(Serialize)]
struct VerifyOtpResponse {
    success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    encrypted_data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mode: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    attempts_remaining: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    link_remaining_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    views_remaining: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    consumed: Option<bool>,
    message: String,
}

#[derive(Serialize)]
struct ShareStatusApiResponse {
    active: bool,
    status: &'static str,
    remaining_ms: u64,
    otp_remaining_ms: u64,
    lock_remaining_ms: u64,
    views_remaining: u32,
}

async fn handle_share_status(
    State(store): State<Arc<Mutex<ShareStore>>>,
    AxumPath(share_id): AxumPath<String>,
) -> Response {
    if Uuid::parse_str(&share_id).is_err() {
        return (StatusCode::BAD_REQUEST, "Invalid share ID format").into_response();
    }
    let now = Instant::now();
    let payload = {
        let Ok(mut guard) = store.lock() else {
            return (StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error").into_response();
        };
        guard.cleanup_expired(now);
        if !guard.allow_status_poll(&share_id, now) {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(ShareStatusApiResponse {
                    active: false,
                    status: "rate_limited",
                    remaining_ms: 0,
                    otp_remaining_ms: 0,
                    lock_remaining_ms: 0,
                    views_remaining: 0,
                }),
            )
                .into_response();
        }
        if let Some(share) = guard.shares.get(&share_id) {
            let otp_rem = guard
                .otps
                .get(&share_id)
                .filter(|o| now < o.expires_at)
                .map_or(0, |o| remaining_ms(now, o.expires_at));
            let lock_rem = guard
                .attempts
                .get(&share_id)
                .and_then(|a| a.locked_until)
                .filter(|&u| now < u)
                .map_or(0, |u| remaining_ms(now, u));
            let views_rem = share.max_views.saturating_sub(share.views_used);
            let status_str = if lock_rem > 0 {
                "otp_locked"
            } else if otp_rem == 0 {
                "otp_expired"
            } else {
                "active"
            };
            ShareStatusApiResponse {
                active: otp_rem > 0 && views_rem > 0,
                status: status_str,
                remaining_ms: remaining_ms(now, share.expires_at),
                otp_remaining_ms: otp_rem,
                lock_remaining_ms: lock_rem,
                views_remaining: views_rem,
            }
        } else {
            // Unavailable covers expired, revoked, consumed, and unknown IDs uniformly (no enumeration leak).
            ShareStatusApiResponse {
                active: false,
                status: "unavailable",
                remaining_ms: 0,
                otp_remaining_ms: 0,
                lock_remaining_ms: 0,
                views_remaining: 0,
            }
        }
    };

    let mut resp = (StatusCode::OK, Json(payload)).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    resp
}

async fn handle_view_share(
    State(store): State<Arc<Mutex<ShareStore>>>,
    AxumPath(share_id): AxumPath<String>,
) -> Response {
    if Uuid::parse_str(&share_id).is_err() {
        return (StatusCode::BAD_REQUEST, "Invalid share ID format").into_response();
    }

    let now = Instant::now();
    let page_data = {
        let Ok(mut guard) = store.lock() else {
            return (StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error").into_response();
        };
        guard.cleanup_expired(now);
        match (guard.shares.get(&share_id), guard.otps.get(&share_id)) {
            (Some(share), Some(otp)) if now < share.expires_at && now < otp.expires_at => {
                let total_ms = share
                    .expires_at
                    .saturating_duration_since(share.created_at)
                    .as_millis()
                    .max(1000) as u64;
                let rem_ms = remaining_ms(now, share.expires_at);
                let otp_rem_ms = remaining_ms(now, otp.expires_at);
                let views_rem = share.max_views.saturating_sub(share.views_used);
                Some((
                    guard.pbkdf2_iterations,
                    rem_ms,
                    otp_rem_ms,
                    total_ms,
                    views_rem,
                ))
            }
            _ => None,
        }
    };

    let Some((pbkdf2_iterations, rem_ms, otp_rem_ms, total_ms, views_rem)) = page_data else {
        let mut resp = (
            StatusCode::GONE,
            Html(render_status_page(
                "This Link Has Expired",
                "For your security, this encrypted share has expired, been revoked by the sender, or already reached its view limit. All secret material has been purged from memory.",
            )),
        )
            .into_response();
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store, max-age=0"),
        );
        return resp;
    };

    let html = render_otp_wasm_page_with_timer(
        &share_id,
        pbkdf2_iterations,
        rem_ms,
        otp_rem_ms,
        total_ms,
        views_rem,
    );
    let mut resp = (StatusCode::OK, Html(html)).into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        ),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, max-age=0"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

async fn handle_verify_otp(
    State(store): State<Arc<Mutex<ShareStore>>>,
    AxumPath(share_id): AxumPath<String>,
    body: axum::body::Bytes,
) -> (StatusCode, Json<VerifyOtpResponse>) {
    let err_resp = |status: StatusCode, msg: String, attempts_remaining: Option<u32>| {
        (
            status,
            Json(VerifyOtpResponse {
                success: false,
                encrypted_data: None,
                mode: None,
                attempts_remaining,
                link_remaining_ms: None,
                views_remaining: None,
                consumed: None,
                message: msg,
            }),
        )
    };

    let Ok(payload) = serde_json::from_slice::<VerifyOtpPayload>(&body) else {
        return err_resp(StatusCode::BAD_REQUEST, "Invalid request".into(), None);
    };

    let entered_otp = payload.otp.trim();
    if entered_otp.is_empty() {
        return err_resp(StatusCode::BAD_REQUEST, "OTP is required".into(), None);
    }

    let now = Instant::now();
    let Ok(mut guard) = store.lock() else {
        return err_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal error".into(),
            None,
        );
    };

    if let Some(attempt) = guard.attempts.get(&share_id)
        && let Some(until) = attempt.locked_until
        && now < until
    {
        let remaining_secs = (until - now).as_secs().max(1);
        return err_resp(
            StatusCode::TOO_MANY_REQUESTS,
            format!("Too many failed attempts. Locked for {remaining_secs} seconds."),
            Some(0),
        );
    }

    let Some(share_expires) = guard.shares.get(&share_id).map(|s| s.expires_at) else {
        return err_resp(
            StatusCode::NOT_FOUND,
            "Invalid or expired link".into(),
            None,
        );
    };

    if now >= share_expires {
        guard.finish_share(&share_id, ShareLifecycleStatus::Expired);
        return err_resp(StatusCode::FORBIDDEN, "Link has expired".into(), None);
    }

    let Some(otp_expires) = guard.otps.get(&share_id).map(|o| o.expires_at) else {
        return err_resp(StatusCode::FORBIDDEN, "OTP expired or invalid".into(), None);
    };

    if now >= otp_expires {
        guard.otps.remove(&share_id);
        return err_resp(
            StatusCode::FORBIDDEN,
            "OTP has expired. Ask the sender to regenerate a new OTP.".into(),
            None,
        );
    }

    let matched = {
        let expected = guard.otps.get(&share_id).expect("checked above");
        constant_time_eq(entered_otp.as_bytes(), expected.otp.as_bytes())
    };

    if !matched {
        let entry = guard.attempts.entry(share_id.clone()).or_default();
        entry.count += 1;
        if entry.count >= MAX_OTP_ATTEMPTS {
            entry.locked_until = Some(now + Duration::from_secs(OTP_LOCK_SECONDS));
            log_security_event("Share Brute-Force Locked", &[("share_id", &share_id)]);
            return err_resp(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many failed attempts. Link locked for 10 minutes.".into(),
                Some(0),
            );
        }
        let rem = MAX_OTP_ATTEMPTS - entry.count;
        return err_resp(
            StatusCode::FORBIDDEN,
            format!("Incorrect OTP. {rem} attempts remaining."),
            Some(rem),
        );
    }

    // Valid OTP: decrement remaining views; permanently burn once `views_used >= max_views`.
    let link_rem_ms = remaining_ms(now, share_expires);
    let (encrypted, views_remaining, consumed) = {
        let share = guard
            .shares
            .get_mut(&share_id)
            .expect("share checked above");
        share.views_used += 1;
        let rem = share.max_views.saturating_sub(share.views_used);
        (share.encrypted_data.to_string(), rem, rem == 0)
    };
    if consumed {
        guard.finish_share(&share_id, ShareLifecycleStatus::Consumed);
    } else {
        guard.attempts.remove(&share_id);
    }

    (
        StatusCode::OK,
        Json(VerifyOtpResponse {
            success: true,
            encrypted_data: Some(encrypted),
            mode: Some("browser-aead"),
            attempts_remaining: None,
            link_remaining_ms: Some(link_rem_ms),
            views_remaining: Some(views_remaining),
            consumed: Some(consumed),
            message: "Access granted".into(),
        }),
    )
}

/// Locate `cloudflared` CLI across env override, executable folder, PATH, and standard Windows install dirs.
pub fn find_cloudflared_binary() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("APM_CLOUDFLARED_PATH")
        && !explicit.trim().is_empty()
    {
        let p = PathBuf::from(explicit.trim());
        if p.exists() {
            return Some(p);
        }
    }

    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(if cfg!(windows) {
            "cloudflared.exe"
        } else {
            "cloudflared"
        });
        if sibling.exists() {
            return Some(sibling);
        }
    }

    let bin_name = if cfg!(windows) {
        "cloudflared.exe"
    } else {
        "cloudflared"
    };
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let candidate = dir.join(bin_name);
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }

    #[cfg(windows)]
    {
        let mut candidates = Vec::new();
        if let Some(local_app) = std::env::var_os("LOCALAPPDATA") {
            candidates.push(
                PathBuf::from(&local_app)
                    .join("Programs")
                    .join("cloudflared")
                    .join("cloudflared.exe"),
            );
        }
        if let Some(pf) = std::env::var_os("ProgramFiles") {
            candidates.push(
                PathBuf::from(&pf)
                    .join("cloudflared")
                    .join("cloudflared.exe"),
            );
        }
        if let Some(pf86) = std::env::var_os("ProgramFiles(x86)") {
            candidates.push(
                PathBuf::from(&pf86)
                    .join("cloudflared")
                    .join("cloudflared.exe"),
            );
        }
        for c in candidates {
            if c.exists() {
                return Some(c);
            }
        }
    }

    None
}

/// Extract official `cloudflared-windows-amd64.exe` `(download_url, sha256_hex)` from GitHub Release JSON.
fn parse_cloudflared_release_asset(release_json: &serde_json::Value) -> Result<(String, String)> {
    let assets = release_json
        .get("assets")
        .and_then(|v| v.as_array())
        .ok_or_else(|| ServiceError::Sharing("GitHub release metadata missing assets".into()))?;
    let asset = assets
        .iter()
        .find(|a| {
            a.get("name")
                .and_then(|n| n.as_str())
                .is_some_and(|n| n == "cloudflared-windows-amd64.exe")
        })
        .ok_or_else(|| {
            ServiceError::Sharing("cloudflared-windows-amd64.exe asset not found in release".into())
        })?;
    let url = asset
        .get("browser_download_url")
        .and_then(|u| u.as_str())
        .ok_or_else(|| ServiceError::Sharing("asset missing download URL".into()))?
        .to_string();
    if !url.starts_with(CLOUDFLARED_WIN_PREFIX) {
        return Err(ServiceError::Sharing(
            "unexpected cloudflared asset origin".into(),
        ));
    }

    if let Some(digest_str) = asset.get("digest").and_then(|d| d.as_str())
        && let Some(hex_val) = digest_str.strip_prefix("sha256:")
        && hex_val.len() == 64
        && hex_val.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Ok((url, hex_val.to_ascii_lowercase()));
    }

    if let Some(body) = release_json.get("body").and_then(|b| b.as_str()) {
        for line in body.lines() {
            if line.contains("cloudflared-windows-amd64.exe")
                && let Some(hex_val) = line
                    .split(|c: char| !c.is_ascii_hexdigit())
                    .find(|tok| tok.len() == 64)
            {
                return Ok((url, hex_val.to_ascii_lowercase()));
            }
        }
    }

    Err(ServiceError::Sharing(
        "official release SHA-256 checksum missing for cloudflared-windows-amd64.exe".into(),
    ))
}

/// Stream-download a binary up to `max_bytes`, verify its SHA-256 hex digest (and PE `MZ` header
/// when `require_pe_magic`), and atomically replace `dest` with restrictive owner permissions (`BUG-060`).
pub async fn download_and_verify_binary(
    download_url: &str,
    dest: &Path,
    expected_sha256_hex: &str,
    max_bytes: u64,
    require_pe_magic: bool,
) -> Result<()> {
    let expected = expected_sha256_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ServiceError::Sharing(
            "invalid expected SHA-256 digest".into(),
        ));
    }

    if let Some(parent) = dest.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let tmp = PathBuf::from(format!("{}.downloading.{}", dest.display(), Uuid::new_v4()));
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()?;
    let mut resp = client.get(download_url).send().await?.error_for_status()?;
    if let Some(len) = resp.content_length()
        && len > max_bytes
    {
        return Err(ServiceError::Sharing(format!(
            "download rejected: size {len} exceeds {max_bytes} byte limit"
        )));
    }

    let stream_res: Result<String> = async {
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)?;
        let _ = restrict_file_to_owner(&tmp);
        let mut hasher = Sha256::new();
        let mut total: u64 = 0;
        let mut magic = [0u8; 2];
        let mut magic_len = 0usize;

        while let Some(chunk) = resp.chunk().await? {
            let next_total = total.saturating_add(chunk.len() as u64);
            if next_total > max_bytes {
                return Err(ServiceError::Sharing(format!(
                    "download aborted: stream exceeded {max_bytes} byte limit"
                )));
            }
            for &b in chunk.iter().take(2 - magic_len) {
                magic[magic_len] = b;
                magic_len += 1;
            }
            hasher.update(&chunk);
            file.write_all(&chunk)?;
            total = next_total;
        }
        file.flush()?;
        if require_pe_magic && (magic_len < 2 || &magic != b"MZ") {
            return Err(ServiceError::Sharing(
                "downloaded binary failed Windows PE header validation".into(),
            ));
        }
        Ok(hex::encode(hasher.finalize()))
    }
    .await;

    let actual_hex = match stream_res {
        Ok(h) => h,
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    };

    if actual_hex != expected {
        let _ = std::fs::remove_file(&tmp);
        return Err(ServiceError::Sharing(
            "downloaded binary failed SHA-256 verification".into(),
        ));
    }

    replace_file_safely(&tmp, dest)?;
    Ok(())
}

/// Download official Cloudflare Tunnel CLI binary on Windows into `%LOCALAPPDATA%\Programs\cloudflared\cloudflared.exe`
/// with HTTPS origin check, streaming max size cap (`128 MiB`), PE header validation, and SHA-256 verification.
pub async fn install_cloudflared_binary() -> Result<PathBuf> {
    if let Some(existing) = find_cloudflared_binary() {
        return Ok(existing);
    }
    #[cfg(not(windows))]
    {
        return Err(ServiceError::Sharing(
            "Install `cloudflared` via your OS package manager and retry.".into(),
        ));
    }
    #[cfg(windows)]
    {
        let local_app = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .ok_or_else(|| ServiceError::Sharing("LOCALAPPDATA not set".into()))?;
        let dir = local_app.join("Programs").join("cloudflared");
        std::fs::create_dir_all(&dir)?;
        let dest = dir.join("cloudflared.exe");

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent("NullKey-Vault/2.0")
            .build()?;
        let release_json: serde_json::Value = client
            .get(CLOUDFLARED_RELEASE_API_URL)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let (download_url, release_sha256) = parse_cloudflared_release_asset(&release_json)?;
        let expected_sha = std::env::var("APM_CLOUDFLARED_SHA256")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or(release_sha256);

        download_and_verify_binary(
            &download_url,
            &dest,
            &expected_sha,
            MAX_CLOUDFLARED_BYTES,
            true,
        )
        .await?;
        log_sensitive_operation("Install Cloudflared CLI", true, &[]);
        Ok(dest)
    }
}

async fn start_cloudflare_tunnel(local_port: u16) -> std::result::Result<(String, Child), String> {
    let cf_bin = find_cloudflared_binary().ok_or_else(|| {
        "Cloudflare Tunnel CLI (`cloudflared`) is not installed. Click 'Install Cloudflare CLI' above to enable global HTTPS links."
            .to_string()
    })?;

    let mut cmd = tokio::process::Command::new(&cf_bin);
    cmd.args([
        "tunnel",
        "--url",
        &format!("http://127.0.0.1:{local_port}"),
        "--no-autoupdate",
    ])
    .kill_on_drop(true)
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped());

    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("failed spawning cloudflared: {e}"))?;

    let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(4);
    if let Some(stdout) = child.stdout.take() {
        let tx_out = tx.clone();
        tokio::spawn(async move {
            let mut sent = false;
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if !sent && let Some(url) = extract_cloudflare_url(&line) {
                    let _ = tx_out.send(url).await;
                    sent = true;
                }
            }
        });
    }
    if let Some(stderr) = child.stderr.take() {
        let tx_err = tx;
        tokio::spawn(async move {
            let mut sent = false;
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if !sent && let Some(url) = extract_cloudflare_url(&line) {
                    let _ = tx_err.send(url).await;
                    sent = true;
                }
            }
        });
    }

    match tokio::time::timeout(Duration::from_secs(TUNNEL_START_TIMEOUT_SECS), rx.recv()).await {
        Ok(Some(url)) => Ok((url, child)),
        _ => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            Err(
                "Timed out waiting for Cloudflare Quick Tunnel HTTPS URL. Verify internet access and retry."
                    .to_string(),
            )
        }
    }
}

/// Extract global `https://<subdomain>.trycloudflare.com` endpoint from `cloudflared` output lines.
pub fn extract_cloudflare_url(line: &str) -> Option<String> {
    let idx = line.find("https://")?;
    let tail = &line[idx..];
    let candidate: String = tail
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '/' | '.' | '-'))
        .collect();
    let clean = candidate.trim_end_matches('/');
    let host = clean.strip_prefix("https://")?;
    if host.ends_with(".trycloudflare.com")
        && !host.eq_ignore_ascii_case("api.trycloudflare.com")
        && !host.contains('/')
        && host.len() > ".trycloudflare.com".len()
    {
        Some(clean.to_string())
    } else {
        None
    }
}

/// Extract HTTPS tunnel URL exclusively from `localhost.run` tunnel announcement lines
/// so banner links are never mistaken for the active tunnel endpoint.
pub fn extract_tunnel_url(line: &str) -> Option<String> {
    if !line.contains("tunneled with tls") {
        return None;
    }
    let idx = line.find("https://")?;
    let tail = &line[idx..];
    let url: String = tail
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '/' | '.' | '-' | '_'))
        .collect();
    if url.len() > "https://".len() {
        Some(url)
    } else {
        None
    }
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

fn render_status_page(title: &str, message: &str) -> String {
    let t = html_escape(title);
    let m = html_escape(message);
    format!(
        r##"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>NullKey — {t}</title><style>
*{{box-sizing:border-box}}
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#07090D;color:#ECEEF2;font-family:'Segoe UI Variable Text','Inter',system-ui,-apple-system,sans-serif;padding:24px;overflow:hidden;position:relative}}
.aurora{{position:fixed;inset:0;pointer-events:none;z-index:0;overflow:hidden}}
.orb{{position:absolute;border-radius:999px;filter:blur(88px);opacity:.28;will-change:transform}}
.orb.r{{width:420px;height:420px;top:-120px;right:-100px;background:radial-gradient(circle,#EF4444 0%,transparent 70%);animation:driftA 14s ease-in-out infinite alternate}}
.orb.d{{width:360px;height:360px;bottom:-120px;left:-90px;background:radial-gradient(circle,#10B981 0%,transparent 72%);opacity:.14;animation:driftB 18s ease-in-out infinite alternate}}
.grid-bg{{position:fixed;inset:0;pointer-events:none;z-index:0;background-image:linear-gradient(rgba(255,255,255,.028) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.028) 1px,transparent 1px);background-size:44px 44px;mask-image:radial-gradient(ellipse at center,rgba(0,0,0,.7) 0%,transparent 72%)}}
.vault-wrap{{position:relative;z-index:1;width:100%;max-width:460px;padding:1px;border-radius:18px;background:linear-gradient(145deg,rgba(248,113,113,.38),rgba(255,255,255,.08) 42%,rgba(248,113,113,.16));box-shadow:0 32px 80px rgba(0,0,0,.62);animation:cardIn .42s cubic-bezier(.22,1,.36,1)}}
.vault-card{{background:rgba(15,18,25,.92);backdrop-filter:blur(22px);border-radius:17px;padding:34px 30px;text-align:center}}
.brand{{display:inline-flex;align-items:center;gap:10px;margin-bottom:22px;font-weight:600;font-size:15px;letter-spacing:-.01em;color:#ECEEF2}}
.shield-wrap{{width:68px;height:68px;margin:0 auto 18px;border-radius:18px;background:rgba(248,113,113,.1);border:1px solid rgba(248,113,113,.28);display:flex;align-items:center;justify-content:center;animation:pulseShield 2.6s ease-in-out infinite}}
.state-tag{{display:inline-flex;align-items:center;gap:6px;padding:4px 11px;border-radius:999px;background:rgba(248,113,113,.12);border:1px solid rgba(248,113,113,.28);color:#FCA5A5;font-size:11.5px;font-weight:600;letter-spacing:.03em;text-transform:uppercase;margin-bottom:14px}}
h1{{margin:0 0 10px;font-size:21px;font-weight:650;letter-spacing:-.02em;color:#F3F5F8}}
p{{margin:0 0 22px;color:#98A0B3;font-size:13.5px;line-height:1.6}}
.foot-note{{padding-top:16px;border-top:1px solid rgba(255,255,255,.07);font-size:11.5px;color:#6E778B;display:flex;align-items:center;justify-content:center;gap:8px}}
@keyframes cardIn{{from{{opacity:0;transform:translateY(16px) scale(.97)}}to{{opacity:1;transform:none}}}}
@keyframes pulseShield{{0%,100%{{box-shadow:0 0 0 0 rgba(248,113,113,.22)}}50%{{box-shadow:0 0 0 12px rgba(248,113,113,0)}}}}
@keyframes driftA{{from{{transform:translate3d(0,0,0) scale(1)}}to{{transform:translate3d(-38px,26px,0) scale(1.1)}}}}
@keyframes driftB{{from{{transform:translate3d(0,0,0) scale(1)}}to{{transform:translate3d(42px,-28px,0) scale(1.08)}}}}
@media(prefers-reduced-motion:reduce){{*,*::before,*::after{{animation:none !important;transition:none !important}}}}
</style></head><body>
<div class="aurora"><div class="orb r"></div><div class="orb d"></div></div>
<div class="grid-bg"></div>
<div class="vault-wrap"><div class="vault-card">
<div class="brand"><svg width="24" height="24" viewBox="0 0 256 256"><rect x="6" y="6" width="244" height="244" rx="58" fill="#191D26" stroke="#262B36" stroke-width="2"/><path d="M123.5 211.4L51.8 170V82l71.7-41.4z" fill="#10B981"/><path d="M132.5 40.6L204.2 82v88l-71.7 41.4z" fill="#059669"/><path d="M123.5 181.4L77.8 155V97l45.7-26.4z" fill="#ECEEF2"/><path d="M132.5 70.6L178.2 97v58l-45.7 26.4z" fill="#C7CEDB"/><path d="M115.5 119.3a15 15 0 1 1 25 0l2.5 38.7h-30z" fill="#13161D"/></svg><span>NullKey</span></div>
<div class="shield-wrap"><svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="#F87171" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9.5 9.5l5 5M14.5 9.5l-5 5"/></svg></div>
<span class="state-tag">Link Unavailable</span>
<h1>{t}</h1><p>{m}</p>
<div class="foot-note"><span>Zero-Knowledge Memory Purged</span><span>·</span><span>Ask sender for a new link</span></div>
</div></div></body></html>"##
    )
}

/// Legacy signature preserved for direct callers; defaults to 30m visual timer.
pub fn render_otp_wasm_page(share_id: &str, pbkdf2_iterations: u32) -> String {
    render_otp_wasm_page_with_timer(
        share_id,
        pbkdf2_iterations,
        LINK_EXPIRY_SECONDS * 1000,
        OTP_EXPIRY_SECONDS * 1000,
        LINK_EXPIRY_SECONDS * 1000,
        1,
    )
}

/// Render NullKey's premium animated Obsidian+Emerald vault gate, server-synced countdown ring,
/// auto-wipe/refresh engine, and embedded `wasm_share.wasm` E2EE browser decryptor.
pub fn render_otp_wasm_page_with_timer(
    share_id: &str,
    pbkdf2_iterations: u32,
    remaining_ms: u64,
    otp_remaining_ms: u64,
    total_ttl_ms: u64,
    views_remaining: u32,
) -> String {
    let safe_id = html_escape(share_id);
    let wasm_b64 = STANDARD.encode(EMBEDDED_WASM_BYTES);
    let safe_total = total_ttl_ms.max(remaining_ms).max(1000);
    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>NullKey — Encrypted Vault Share</title>
<style>
  :root {{
    --bg:#07090D; --surface:rgba(15,18,25,0.92); --elev:rgba(25,29,38,0.88);
    --line:rgba(255,255,255,0.08); --focus:rgba(16,185,129,0.68);
    --text:#F3F5F8; --sub:#98A0B3; --muted:#747E92;
    --em:#10B981; --em-txt:#34D399; --em-fg:#032215;
    --warn:#FBBF24; --err:#F87171;
    --mono:'JetBrains Mono','Cascadia Code',ui-monospace,Consolas,monospace;
  }}
  * {{ box-sizing:border-box; }}
  html, body {{ height:100%; }}
  body {{
    margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
    background:var(--bg); color:var(--text);
    font-family:'Segoe UI Variable Text','Inter',system-ui,-apple-system,sans-serif;
    padding:20px; overflow-x:hidden; position:relative;
  }}

  /* Atmospheric animated aurora + architectural grid backdrop */
  .aurora {{ position:fixed; inset:0; pointer-events:none; z-index:0; overflow:hidden; }}
  .orb {{ position:absolute; border-radius:999px; filter:blur(92px); will-change:transform; }}
  .orb.a {{
    width:520px; height:520px; top:-160px; left:-120px; opacity:.22;
    background:radial-gradient(circle, #10B981 0%, transparent 68%);
    animation:driftA 16s ease-in-out infinite alternate;
  }}
  .orb.b {{
    width:460px; height:460px; bottom:-140px; right:-100px; opacity:.18;
    background:radial-gradient(circle, #0EA5E9 0%, transparent 70%);
    animation:driftB 20s ease-in-out infinite alternate;
  }}
  .orb.c {{
    width:320px; height:320px; top:38%; left:52%; opacity:.10;
    background:radial-gradient(circle, #34D399 0%, transparent 70%);
    animation:driftC 14s ease-in-out infinite alternate;
  }}
  .grid-bg {{
    position:fixed; inset:0; pointer-events:none; z-index:0;
    background-image:linear-gradient(rgba(255,255,255,.026) 1px,transparent 1px),
                     linear-gradient(90deg,rgba(255,255,255,.026) 1px,transparent 1px);
    background-size:48px 48px;
    mask-image:radial-gradient(ellipse at center, rgba(0,0,0,.78) 0%, transparent 74%);
  }}

  /* Floating glassmorphic frame with breathing gradient rim */
  .rim {{
    position:relative; z-index:1; width:100%; max-width:590px;
    padding:1px; border-radius:18px;
    background:linear-gradient(145deg, rgba(16,185,129,.42), rgba(255,255,255,.09) 42%, rgba(14,165,233,.24));
    box-shadow:0 34px 90px rgba(0,0,0,.66), 0 0 0 1px rgba(255,255,255,.03) inset;
    animation:frameIn .48s cubic-bezier(.16,1,.3,1);
    transition:max-width .38s cubic-bezier(.22,1,.36,1), background .4s ease;
  }}
  .rim.state-warn {{
    background:linear-gradient(145deg, rgba(251,191,36,.48), rgba(255,255,255,.09) 46%, rgba(245,158,11,.22));
  }}
  .rim.state-crit {{
    background:linear-gradient(145deg, rgba(248,113,113,.62), rgba(255,255,255,.08) 46%, rgba(239,68,68,.30));
    animation:frameIn .48s cubic-bezier(.16,1,.3,1), critPulse 1.6s ease-in-out infinite;
  }}
  .rim.expanded {{ max-width:680px; }}

  .frame {{
    background:var(--surface); backdrop-filter:blur(24px);
    border-radius:17px; overflow:hidden; position:relative;
  }}

  .topbar {{
    display:flex; align-items:center; justify-content:space-between; gap:12px; flex-wrap:wrap;
    padding:14px 22px; background:var(--elev); border-bottom:1px solid var(--line);
  }}
  .brand {{
    display:flex; align-items:center; gap:10px; font-weight:650; font-size:15px; letter-spacing:-.01em;
  }}
  .brand-sub {{
    font-size:11px; color:var(--muted); font-weight:500;
    padding-left:10px; border-left:1px solid rgba(255,255,255,.12);
  }}
  .header-right {{ display:flex; align-items:center; gap:8px; flex-wrap:wrap; }}

  /* Live SVG countdown ring pill */
  .timer-pill {{
    display:inline-flex; align-items:center; gap:7px;
    padding:4px 11px 4px 7px; border-radius:999px;
    font-family:var(--mono); font-size:12px; font-weight:600;
    background:rgba(16,185,129,.10); border:1px solid rgba(16,185,129,.30); color:var(--em-txt);
    transition:all .28s ease;
  }}
  .timer-pill.warn {{
    background:rgba(251,191,36,.12); border-color:rgba(251,191,36,.38); color:var(--warn);
  }}
  .timer-pill.crit {{
    background:rgba(248,113,113,.15); border-color:rgba(248,113,113,.45); color:#FCA5A5;
    animation:blinkSoft 1s ease-in-out infinite;
  }}
  .ring-svg {{ width:18px; height:18px; transform:rotate(-90deg); }}
  .ring-track {{ fill:none; stroke:rgba(255,255,255,.14); stroke-width:2.5; }}
  .ring-prog {{
    fill:none; stroke:currentColor; stroke-width:2.5; stroke-linecap:round;
    stroke-dasharray:43.98; stroke-dashoffset:0;
    transition:stroke-dashoffset .85s linear;
  }}

  .top-progress {{
    height:2px; width:100%; background:rgba(255,255,255,.04); overflow:hidden;
  }}
  .top-progress-fill {{
    height:100%; width:100%;
    background:linear-gradient(90deg, #10B981, #34D399);
    transform-origin:left center;
    transition:transform .85s linear, background .3s ease;
  }}
  .top-progress-fill.warn {{ background:linear-gradient(90deg, #F59E0B, #FBBF24); }}
  .top-progress-fill.crit {{ background:linear-gradient(90deg, #EF4444, #FCA5A5); }}

  .body {{ padding:28px 26px 24px; position:relative; }}

  /* Hero shield emblem inside gate */
  .hero-row {{ display:flex; align-items:center; gap:14px; margin-bottom:18px; }}
  .vault-badge {{
    width:46px; height:46px; border-radius:13px; flex-shrink:0;
    background:linear-gradient(145deg, rgba(16,185,129,.20), rgba(16,185,129,.05));
    border:1px solid rgba(16,185,129,.34);
    display:flex; align-items:center; justify-content:center;
    box-shadow:0 8px 24px rgba(16,185,129,.12);
    animation:floatSlow 4.5s ease-in-out infinite;
  }}
  h1 {{ margin:0 0 4px; font-size:20px; font-weight:650; letter-spacing:-.02em; }}
  p.sub {{ margin:0; color:var(--sub); font-size:13px; line-height:1.55; }}

  .meta-chips {{
    display:flex; flex-wrap:wrap; gap:8px; margin:0 0 20px;
  }}
  .chip {{
    display:inline-flex; align-items:center; gap:6px;
    padding:4px 10px; border-radius:7px;
    background:rgba(255,255,255,.035); border:1px solid var(--line);
    color:var(--sub); font-size:11.5px; font-weight:500;
  }}
  .chip .dot {{ width:6px; height:6px; border-radius:99px; background:var(--em-txt); animation:pulseDot 2s infinite; }}

  /* Tactile 6-digit OTP grid */
  .otp-grid {{ display:grid; grid-template-columns:repeat(6,1fr); gap:10px; margin-bottom:18px; }}
  .otp-grid.shake {{ animation:shakeErr .38s cubic-bezier(.36,.07,.19,.97); }}
  .otp-cell {{
    width:100%; height:58px; border-radius:11px;
    background:rgba(7,9,13,.85); border:1px solid rgba(255,255,255,.10); color:var(--text);
    font-family:var(--mono); font-size:24px; font-weight:650; text-align:center;
    outline:none; caret-color:var(--em-txt);
    transition:border-color .16s, transform .15s, box-shadow .18s, background .16s;
  }}
  .otp-cell:focus {{
    border-color:var(--focus); background:#0B1117;
    transform:translateY(-2px);
    box-shadow:0 8px 20px rgba(16,185,129,.16), 0 0 0 3px rgba(16,185,129,.12);
  }}
  .otp-cell.filled {{
    border-color:rgba(16,185,129,.52); background:rgba(16,185,129,.06);
    animation:digitPop .18s cubic-bezier(.22,1,.36,1);
  }}
  .otp-cell.invalid {{
    border-color:rgba(248,113,113,.65); box-shadow:0 0 0 3px rgba(248,113,113,.12);
  }}

  /* Glossy animated unlock button */
  .unlock-btn {{
    position:relative; overflow:hidden;
    width:100%; height:46px; border-radius:10px; border:none; cursor:pointer;
    background:linear-gradient(135deg, #10B981, #059669);
    color:var(--em-fg); font-weight:700; font-size:14px; letter-spacing:-.01em;
    display:inline-flex; align-items:center; justify-content:center; gap:9px;
    box-shadow:0 10px 26px rgba(16,185,129,.22);
    transition:transform .14s ease, box-shadow .2s ease, opacity .18s ease, filter .18s ease;
  }}
  .unlock-btn::after {{
    content:""; position:absolute; inset:0;
    background:linear-gradient(110deg, transparent 22%, rgba(255,255,255,.32) 50%, transparent 78%);
    transform:translateX(-120%); transition:transform .65s ease;
  }}
  .unlock-btn:hover:not(:disabled)::after {{ transform:translateX(120%); }}
  .unlock-btn:hover:not(:disabled) {{
    transform:translateY(-1px); box-shadow:0 14px 32px rgba(16,185,129,.32); filter:brightness(1.05);
  }}
  .unlock-btn:active:not(:disabled) {{ transform:scale(.99); }}
  .unlock-btn:disabled {{ opacity:.48; cursor:not-allowed; box-shadow:none; }}

  .spinner {{
    width:16px; height:16px; border:2px solid rgba(3,34,21,.28);
    border-top-color:var(--em-fg); border-radius:99px;
    animation:spin .7s linear infinite; display:none;
  }}
  .unlock-btn.busy .spinner {{ display:inline-block; }}

  /* 3-step decrypt progress tracker */
  .stage-bar {{
    display:none; margin-top:16px; padding:13px 15px; border-radius:10px;
    background:rgba(7,9,13,.75); border:1px solid var(--line); font-size:12.5px; color:var(--sub);
  }}
  .stage-bar.active {{ display:block; animation:fadeUp .24s ease; }}
  .stage-steps {{ display:flex; justify-content:space-between; font-size:11px; color:var(--muted); margin-bottom:8px; }}
  .stage-steps span.on {{ color:var(--em-txt); font-weight:600; }}
  .progress-track {{ height:4px; background:rgba(255,255,255,.06); border-radius:99px; overflow:hidden; margin-top:8px; }}
  .progress-fill {{
    height:100%; width:0%; border-radius:99px;
    background:linear-gradient(90deg, #10B981, #34D399, #6EE7B7);
    transition:width .36s cubic-bezier(.22,1,.36,1);
  }}

  .err-msg {{
    margin-top:12px; font-size:12.5px; color:#FCA5A5; min-height:18px;
    display:flex; align-items:center; gap:6px;
  }}

  /* Unlock checkmark transition */
  .unlock-morph {{
    display:none; flex-direction:column; align-items:center; justify-content:center;
    padding:34px 12px; gap:12px; text-align:center; animation:fadeUp .28s ease;
  }}
  .unlock-morph.active {{ display:flex; }}
  .check-circle {{
    width:64px; height:64px; border-radius:999px;
    background:rgba(16,185,129,.12); border:1px solid rgba(16,185,129,.42);
    display:flex; align-items:center; justify-content:center;
    box-shadow:0 0 36px rgba(16,185,129,.25);
  }}
  .check-path {{
    stroke-dasharray:40; stroke-dashoffset:40;
    animation:drawCheck .48s cubic-bezier(.22,1,.36,1) forwards;
  }}

  /* Decrypted view */
  .secret-wrap {{
    display:none; flex-direction:column; gap:13px;
    animation:revealCard .42s cubic-bezier(.16,1,.3,1);
  }}
  .burned-banner {{
    display:flex; align-items:center; justify-content:space-between; gap:10px; flex-wrap:wrap;
    padding:11px 14px; border-radius:10px;
    background:rgba(16,185,129,.09); border:1px solid rgba(16,185,129,.28);
    color:var(--em-txt); font-size:12.5px; font-weight:550;
  }}
  .banner-actions {{ display:flex; align-items:center; gap:8px; }}
  .secret-box {{
    background:rgba(7,9,13,.88); border:1px solid var(--line); border-radius:11px;
    padding:16px; font-family:var(--mono); font-size:13.5px; line-height:1.65;
    white-space:pre-wrap; word-break:break-word; color:var(--text); margin:0;
    max-height:52vh; overflow:auto; transition:filter .2s ease;
  }}
  .secret-box.masked {{ filter:blur(7px); user-select:none; }}
  .act-btn {{
    padding:6px 12px; border-radius:7px; border:1px solid rgba(255,255,255,.12);
    background:rgba(25,29,38,.95); color:var(--text); font-size:12px; font-weight:600;
    cursor:pointer; transition:border-color .15s, background .15s, transform .12s;
  }}
  .act-btn:hover {{ border-color:var(--focus); background:#202735; }}
  .act-btn.primary {{ background:var(--em); border-color:transparent; color:var(--em-fg); }}
  .act-btn.primary:hover {{ filter:brightness(1.06); }}

  /* Wipe / Auto-Refresh overlay curtain */
  .wipe-overlay {{
    position:absolute; inset:0; z-index:20;
    background:rgba(7,9,13,.94); backdrop-filter:blur(12px);
    display:none; flex-direction:column; align-items:center; justify-content:center;
    gap:12px; padding:24px; text-align:center;
  }}
  .wipe-overlay.active {{ display:flex; animation:fadeIn .22s ease; }}
  .wipe-title {{ font-size:17px; font-weight:650; color:#FCA5A5; }}
  .wipe-sub {{ font-size:13px; color:var(--sub); }}

  .foot {{
    padding:12px 24px; border-top:1px solid var(--line);
    background:rgba(7,9,13,.35);
    font-size:11.5px; color:var(--muted);
    display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;
  }}

  @keyframes frameIn {{ from {{ opacity:0; transform:translateY(18px) scale(.972); }} to {{ opacity:1; transform:none; }} }}
  @keyframes fadeUp {{ from {{ opacity:0; transform:translateY(8px); }} to {{ opacity:1; transform:none; }} }}
  @keyframes fadeIn {{ from {{ opacity:0; }} to {{ opacity:1; }} }}
  @keyframes revealCard {{ from {{ opacity:0; transform:translateY(12px) scale(.985); }} to {{ opacity:1; transform:none; }} }}
  @keyframes digitPop {{ 0% {{ transform:scale(.90); }} 60% {{ transform:scale(1.07); }} 100% {{ transform:scale(1); }} }}
  @keyframes shakeErr {{ 10%,90%{{transform:translateX(-3px)}} 20%,80%{{transform:translateX(5px)}} 30%,50%,70%{{transform:translateX(-6px)}} 40%,60%{{transform:translateX(6px)}} }}
  @keyframes spin {{ to {{ transform:rotate(360deg); }} }}
  @keyframes pulseDot {{ 0%,100%{{opacity:1;transform:scale(1)}} 50%{{opacity:.38;transform:scale(.82)}} }}
  @keyframes blinkSoft {{ 0%,100%{{opacity:1}} 50%{{opacity:.72}} }}
  @keyframes critPulse {{ 0%,100%{{box-shadow:0 34px 90px rgba(0,0,0,.66),0 0 0 0 rgba(248,113,113,.30)}} 50%{{box-shadow:0 34px 90px rgba(0,0,0,.66),0 0 28px 2px rgba(248,113,113,.22)}} }}
  @keyframes floatSlow {{ 0%,100%{{transform:translateY(0)}} 50%{{transform:translateY(-3px)}} }}
  @keyframes drawCheck {{ to {{ stroke-dashoffset:0; }} }}
  @keyframes driftA {{ from {{ transform:translate3d(0,0,0) scale(1); }} to {{ transform:translate3d(48px,32px,0) scale(1.12); }} }}
  @keyframes driftB {{ from {{ transform:translate3d(0,0,0) scale(1); }} to {{ transform:translate3d(-44px,-30px,0) scale(1.08); }} }}
  @keyframes driftC {{ from {{ transform:translate3d(0,0,0) scale(1); }} to {{ transform:translate3d(-32px,24px,0) scale(1.15); }} }}

  @media (prefers-reduced-motion: reduce) {{
    *, *::before, *::after {{ animation:none !important; transition:none !important; }}
  }}
  @media (max-width: 480px) {{
    .otp-cell {{ height:50px; font-size:20px; }}
    .otp-grid {{ gap:6px; }}
    .body {{ padding:22px 18px 20px; }}
    .brand-sub {{ display:none; }}
  }}
</style>
</head>
<body>
<div class="aurora">
  <div class="orb a"></div>
  <div class="orb b"></div>
  <div class="orb c"></div>
</div>
<div class="grid-bg"></div>

<div id="rim" class="rim">
  <div class="frame">
    <div id="wipe-overlay" class="wipe-overlay">
      <div class="spinner" style="display:inline-block;border-color:rgba(248,113,113,.28);border-top-color:#F87171;width:24px;height:24px"></div>
      <div id="wipe-title" class="wipe-title">Link Expired — Wiping Memory</div>
      <div id="wipe-sub" class="wipe-sub">Clearing decrypted content and refreshing page…</div>
    </div>

    <div class="topbar">
      <div class="brand">
        <svg width="24" height="24" viewBox="0 0 256 256"><rect x="6" y="6" width="244" height="244" rx="58" fill="#191D26" stroke="#262B36" stroke-width="2"/><path d="M123.5 211.4L51.8 170V82l71.7-41.4z" fill="#10B981"/><path d="M132.5 40.6L204.2 82v88l-71.7 41.4z" fill="#059669"/><path d="M123.5 181.4L77.8 155V97l45.7-26.4z" fill="#ECEEF2"/><path d="M132.5 70.6L178.2 97v58l-45.7 26.4z" fill="#C7CEDB"/><path d="M115.5 119.3a15 15 0 1 1 25 0l2.5 38.7h-30z" fill="#13161D"/></svg>
        <span>NullKey</span>
        <span class="brand-sub">Zero-Knowledge Share</span>
      </div>
      <div class="header-right">
        <div id="timer-pill" class="timer-pill" title="Remaining lifetime before auto-wipe & refresh">
          <svg class="ring-svg" viewBox="0 0 18 18">
            <circle class="ring-track" cx="9" cy="9" r="7"></circle>
            <circle id="ring-prog" class="ring-prog" cx="9" cy="9" r="7"></circle>
          </svg>
          <span id="timer-text">--:--</span>
        </div>
      </div>
    </div>
    <div class="top-progress"><div id="top-progress-fill" class="top-progress-fill"></div></div>

    <div class="body">
      <div id="gate-section">
        <div class="hero-row">
          <div class="vault-badge">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#34D399" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="10" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/><circle cx="12" cy="16" r="1"/></svg>
          </div>
          <div>
            <h1>Encrypted Vault Payload</h1>
            <p class="sub">Enter the 6-digit verification PIN from the sender. Decryption runs 100% locally in WebAssembly.</p>
          </div>
        </div>

        <div class="meta-chips">
          <span class="chip"><span class="dot"></span>AES-256-GCM #fragment E2EE</span>
          <span id="views-chip" class="chip">{views_remaining} view{view_plural} allowed</span>
          <span id="otp-chip" class="chip">OTP live sync active</span>
        </div>

        <form id="otp-form">
          <div id="otp-grid" class="otp-grid">
            <input class="otp-cell" type="text" inputmode="numeric" maxlength="1" autocomplete="one-time-code" aria-label="Digit 1">
            <input class="otp-cell" type="text" inputmode="numeric" maxlength="1" aria-label="Digit 2">
            <input class="otp-cell" type="text" inputmode="numeric" maxlength="1" aria-label="Digit 3">
            <input class="otp-cell" type="text" inputmode="numeric" maxlength="1" aria-label="Digit 4">
            <input class="otp-cell" type="text" inputmode="numeric" maxlength="1" aria-label="Digit 5">
            <input class="otp-cell" type="text" inputmode="numeric" maxlength="1" aria-label="Digit 6">
          </div>
          <button id="verify-btn" class="unlock-btn" type="submit" disabled>
            <span class="spinner"></span>
            <span id="btn-label">Verify &amp; Decrypt Locally</span>
          </button>
        </form>

        <div id="stage-bar" class="stage-bar">
          <div class="stage-steps">
            <span id="st1">1. Verify PIN</span>
            <span id="st2">2. Sync Server</span>
            <span id="st3">3. WASM Decrypt</span>
          </div>
          <div id="stage-text">Verifying one-time PIN…</div>
          <div class="progress-track"><div id="progress-fill" class="progress-fill"></div></div>
        </div>
        <div id="err-msg" class="err-msg"></div>
      </div>

      <div id="unlock-morph" class="unlock-morph">
        <div class="check-circle">
          <svg width="30" height="30" viewBox="0 0 24 24" fill="none" stroke="#34D399" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round">
            <path class="check-path" d="M5 13l4 4L19 7"/>
          </svg>
        </div>
        <div style="font-size:16px;font-weight:650">Decrypted Locally</div>
        <div style="font-size:12.5px;color:var(--sub)">Key never left your browser memory.</div>
      </div>

      <div id="secret-wrap" class="secret-wrap">
        <div class="burned-banner">
          <span id="status-banner-text">Decrypted locally · Auto-clears when timer ends</span>
          <div class="banner-actions">
            <button id="mask-btn" class="act-btn" type="button">Mask</button>
            <button id="copy-secret-btn" class="act-btn primary" type="button">Copy All</button>
          </div>
        </div>
        <pre id="secret-pre" class="secret-box"></pre>
      </div>
    </div>

    <div class="foot">
      <span>Zero Server Key Storage</span>
      <span id="foot-expiry">Auto-refresh on expiry</span>
    </div>
  </div>
</div>

<script>
const SHARE_ID = "{safe_id}";
const ITERATIONS = {pbkdf2_iterations};
const WASM_B64 = "{wasm_b64}";
const TOTAL_TTL_MS = {safe_total};
const INITIAL_REMAINING_MS = {remaining_ms};
const INITIAL_OTP_REMAINING_MS = {otp_remaining_ms};
const RING_CIRC = 43.98;

const rim = document.getElementById('rim');
const timerPill = document.getElementById('timer-pill');
const timerText = document.getElementById('timer-text');
const ringProg = document.getElementById('ring-prog');
const topFill = document.getElementById('top-progress-fill');
const footExpiry = document.getElementById('foot-expiry');
const otpChip = document.getElementById('otp-chip');
const viewsChip = document.getElementById('views-chip');

const cells = Array.from(document.querySelectorAll('.otp-cell'));
const grid = document.getElementById('otp-grid');
const verifyBtn = document.getElementById('verify-btn');
const btnLabel = document.getElementById('btn-label');
const errMsg = document.getElementById('err-msg');
const stageBar = document.getElementById('stage-bar');
const stageText = document.getElementById('stage-text');
const progressFill = document.getElementById('progress-fill');
const wipeOverlay = document.getElementById('wipe-overlay');
const wipeTitle = document.getElementById('wipe-title');
const wipeSub = document.getElementById('wipe-sub');

// Monotonic deadlines immune to recipient system clock skew
let linkDeadlinePerf = performance.now() + INITIAL_REMAINING_MS;
let otpDeadlinePerf = performance.now() + INITIAL_OTP_REMAINING_MS;
let dynamicTotalMs = TOTAL_TTL_MS;
let singleUseConsumed = false;
let alreadyExpired = false;
let decryptedShown = false;

function formatRemaining(ms) {{
  const totalSec = Math.max(0, Math.ceil(ms / 1000));
  const h = Math.floor(totalSec / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  const s = totalSec % 60;
  const pad = (n) => String(n).padStart(2, '0');
  return h > 0 ? `${{pad(h)}}:${{pad(m)}}:${{pad(s)}}` : `${{pad(m)}}:${{pad(s)}}`;
}}

function expireAndRefresh(title, subtitle) {{
  if (alreadyExpired) return;
  alreadyExpired = true;
  clearInterval(tickTimer);
  if (pollTimer) clearInterval(pollTimer);
  wipeTitle.textContent = title || 'Link Expired — Wiping Memory';
  wipeSub.textContent = subtitle || 'Clearing secret data and refreshing page…';
  wipeOverlay.classList.add('active');

  const pre = document.getElementById('secret-pre');
  if (pre) pre.textContent = '';
  cells.forEach((c) => {{ c.value = ''; c.disabled = true; }});
  verifyBtn.disabled = true;

  try {{ history.replaceState(null, '', window.location.pathname); }} catch (_e) {{}}
  setTimeout(() => {{
    window.location.replace(window.location.pathname + '?expired=1');
  }}, 520);
}}

function updateTimerVisuals() {{
  if (alreadyExpired) return;
  const nowPerf = performance.now();
  const remMs = Math.max(0, linkDeadlinePerf - nowPerf);
  const otpRemMs = Math.max(0, otpDeadlinePerf - nowPerf);

  if (remMs <= 0) {{
    expireAndRefresh('Link Timer Ended', 'Auto-wiping screen and refreshing link…');
    return;
  }}

  const label = formatRemaining(remMs);
  timerText.textContent = label;
  footExpiry.textContent = decryptedShown
    ? `Auto-clears & refreshes in ${{label}}`
    : `Expires in ${{label}}`;

  const ratio = Math.max(0, Math.min(1, remMs / Math.max(1000, dynamicTotalMs)));
  ringProg.style.strokeDashoffset = String(RING_CIRC * (1 - ratio));
  topFill.style.transform = `scaleX(${{ratio}})`;

  const isCrit = remMs <= 30_000;
  const isWarn = !isCrit && remMs <= 120_000;

  timerPill.classList.toggle('crit', isCrit);
  timerPill.classList.toggle('warn', isWarn);
  topFill.classList.toggle('crit', isCrit);
  topFill.classList.toggle('warn', isWarn);
  rim.classList.toggle('state-crit', isCrit);
  rim.classList.toggle('state-warn', isWarn);

  if (!decryptedShown) {{
    if (otpRemMs <= 0) {{
      otpChip.textContent = 'OTP expired — ask sender for New OTP';
      otpChip.style.color = '#FCA5A5';
      verifyBtn.disabled = true;
    }} else if (Math.abs(otpRemMs - remMs) > 2500) {{
      otpChip.textContent = `OTP expires in ${{formatRemaining(otpRemMs)}}`;
      otpChip.style.color = '';
    }} else {{
      otpChip.textContent = 'OTP synced with link timer';
      otpChip.style.color = '';
    }}
  }}
}}

async function pollStatus() {{
  if (alreadyExpired || singleUseConsumed) return;
  try {{
    const res = await fetch('/status/' + encodeURIComponent(SHARE_ID), {{ cache: 'no-store' }});
    if (!res.ok) return;
    const st = await res.json();
    if (st.status === 'rate_limited') return;
    if (!st.active && st.status === 'unavailable') {{
      expireAndRefresh('Link Revoked or Expired', 'Sender invalidated this share — refreshing…');
      return;
    }}
    if (typeof st.remaining_ms === 'number') {{
      const newRem = Math.max(0, st.remaining_ms);
      if (newRem > dynamicTotalMs) dynamicTotalMs = newRem;
      linkDeadlinePerf = performance.now() + newRem;
    }}
    if (typeof st.otp_remaining_ms === 'number') {{
      otpDeadlinePerf = performance.now() + Math.max(0, st.otp_remaining_ms);
    }}
    if (typeof st.views_remaining === 'number') {{
      viewsChip.textContent = `${{st.views_remaining}} view${{st.views_remaining === 1 ? '' : 's'}} allowed`;
    }}
    if (st.status === 'otp_locked') {{
      const lockSec = Math.max(1, Math.ceil((st.lock_remaining_ms || 0) / 1000));
      errMsg.textContent = `Too many failed attempts. Locked for ${{lockSec}}s.`;
      verifyBtn.disabled = true;
    }}
    updateTimerVisuals();
  }} catch (_e) {{
    // Temporary network blip — rely on monotonic local timer until next poll
  }}
}}

const tickTimer = setInterval(updateTimerVisuals, 250);
let pollTimer = setInterval(pollStatus, 5000);
document.addEventListener('visibilitychange', () => {{
  if (!document.hidden) {{
    updateTimerVisuals();
    void pollStatus();
  }}
}});
updateTimerVisuals();

function getOtp() {{ return cells.map(c => c.value).join(''); }}
function syncCells() {{
  cells.forEach(c => {{
    c.classList.toggle('filled', c.value.length === 1);
    c.classList.remove('invalid');
  }});
  const otpAlive = otpDeadlinePerf > performance.now();
  verifyBtn.disabled = getOtp().length !== 6 || !otpAlive || alreadyExpired;
}}

cells.forEach((cell, idx) => {{
  cell.addEventListener('input', (e) => {{
    const digits = e.target.value.replace(/\D/g, '');
    if (digits.length > 1) {{
      digits.slice(0, 6).split('').forEach((d, i) => {{ if (cells[i]) cells[i].value = d; }});
      cells[Math.min(digits.length, 5)].focus();
    }} else {{
      cell.value = digits;
      if (digits && idx < 5) cells[idx + 1].focus();
    }}
    errMsg.textContent = '';
    syncCells();
  }});
  cell.addEventListener('keydown', (e) => {{
    if (e.key === 'Backspace' && !cell.value && idx > 0) {{
      cells[idx - 1].value = '';
      cells[idx - 1].focus();
      syncCells();
    }} else if (e.key === 'ArrowLeft' && idx > 0) {{
      cells[idx - 1].focus();
    }} else if (e.key === 'ArrowRight' && idx < 5) {{
      cells[idx + 1].focus();
    }}
  }});
  cell.addEventListener('paste', (e) => {{
    const text = (e.clipboardData || window.clipboardData).getData('text').replace(/\D/g, '');
    if (text) {{
      e.preventDefault();
      text.slice(0, 6).split('').forEach((d, i) => {{ if (cells[i]) cells[i].value = d; }});
      cells[Math.min(text.length, 6) - 1]?.focus();
      syncCells();
    }}
  }});
}});
cells[0]?.focus();

async function decryptWithWasm(encryptedB64, fragmentKey) {{
  const binStr = atob(WASM_B64);
  const wasmBytes = new Uint8Array(binStr.length);
  for (let i = 0; i < binStr.length; i++) wasmBytes[i] = binStr.charCodeAt(i);
  const {{ instance }} = await WebAssembly.instantiate(wasmBytes, {{}});
  const wasm = instance.exports;
  const enc = new TextEncoder();
  const blobU8 = enc.encode(encryptedB64);
  const keyU8 = enc.encode(fragmentKey);

  const blobPtr = wasm.wasm_alloc(blobU8.length);
  const keyPtr = wasm.wasm_alloc(keyU8.length);
  const outLenPtr = wasm.wasm_alloc(4);
  new Uint8Array(wasm.memory.buffer, blobPtr, blobU8.length).set(blobU8);
  new Uint8Array(wasm.memory.buffer, keyPtr, keyU8.length).set(keyU8);

  const outPtr = wasm.wasm_decrypt_share(blobPtr, blobU8.length, keyPtr, keyU8.length, ITERATIONS, outLenPtr);
  new Uint8Array(wasm.memory.buffer, blobPtr, blobU8.length).fill(0);
  new Uint8Array(wasm.memory.buffer, keyPtr, keyU8.length).fill(0);
  wasm.wasm_free(blobPtr, blobU8.length);
  wasm.wasm_free(keyPtr, keyU8.length);

  const outLen = new DataView(wasm.memory.buffer).getUint32(outLenPtr, true);
  wasm.wasm_free(outLenPtr, 4);
  if (outPtr === 0) throw new Error("Decryption failed in WASM (invalid fragment key or tampered blob).");

  const ptSlice = new Uint8Array(wasm.memory.buffer, outPtr, outLen);
  const plaintext = new TextDecoder().decode(ptSlice);
  ptSlice.fill(0);
  wasm.wasm_free(outPtr, outLen);
  return plaintext;
}}

document.getElementById('otp-form').addEventListener('submit', async (e) => {{
  e.preventDefault();
  if (alreadyExpired) return;
  const otp = getOtp();
  const fragmentKey = window.location.hash.slice(1);
  if (!fragmentKey) {{
    errMsg.textContent = "Missing URL fragment decryption key (#...).";
    return;
  }}
  errMsg.textContent = '';
  verifyBtn.disabled = true;
  verifyBtn.classList.add('busy');
  btnLabel.textContent = 'Unlocking Vault…';
  stageBar.classList.add('active');
  document.getElementById('st1').classList.add('on');
  stageText.textContent = 'Verifying 6-digit PIN with sender…';
  progressFill.style.width = '34%';

  try {{
    const res = await fetch('/verify/' + encodeURIComponent(SHARE_ID), {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify({{ otp }})
    }});
    const data = await res.json();
    if (!res.ok || !data.success) {{
      stageBar.classList.remove('active');
      document.getElementById('st1').classList.remove('on');
      progressFill.style.width = '0%';
      verifyBtn.classList.remove('busy');
      btnLabel.textContent = 'Verify & Decrypt Locally';
      errMsg.textContent = data.message || 'Verification failed.';
      cells.forEach(c => c.classList.add('invalid'));
      grid.classList.remove('shake');
      void grid.offsetWidth;
      grid.classList.add('shake');
      syncCells();
      if (res.status === 404) {{
        expireAndRefresh('Link Unavailable', data.message || 'Refreshing page…');
      }}
      return;
    }}

    if (typeof data.link_remaining_ms === 'number') {{
      linkDeadlinePerf = performance.now() + Math.max(0, data.link_remaining_ms);
    }}
    if (data.consumed) {{
      // Stop /status polling on single-use burn so the just-decrypted secret stays visible until link expiry!
      singleUseConsumed = true;
      if (pollTimer) {{ clearInterval(pollTimer); pollTimer = null; }}
    }}

    document.getElementById('st2').classList.add('on');
    stageText.textContent = data.consumed
      ? 'Server copy permanently burned · Loading WebAssembly…'
      : `Access granted (${{data.views_remaining}} view(s) left) · Loading WebAssembly…`;
    progressFill.style.width = '72%';
    await new Promise(r => setTimeout(r, 180));

    const plaintext = await decryptWithWasm(data.encrypted_data, fragmentKey);
    document.getElementById('st3').classList.add('on');
    stageText.textContent = 'AES-256-GCM verified locally';
    progressFill.style.width = '100%';
    await new Promise(r => setTimeout(r, 160));

    // Smooth unlock checkmark morph -> secret reveal
    document.getElementById('gate-section').style.display = 'none';
    const morph = document.getElementById('unlock-morph');
    morph.classList.add('active');
    await new Promise(r => setTimeout(r, 680));
    morph.classList.remove('active');

    decryptedShown = true;
    rim.classList.add('expanded');
    document.getElementById('status-banner-text').textContent = data.consumed
      ? 'Server copy burned · Auto-wipes when timer ends'
      : `Decrypted · ${{data.views_remaining}} view(s) left · Auto-wipes on expiry`;
    document.getElementById('secret-pre').textContent = plaintext;
    document.getElementById('secret-wrap').style.display = 'flex';
    updateTimerVisuals();
  }} catch (err) {{
    stageBar.classList.remove('active');
    progressFill.style.width = '0%';
    verifyBtn.classList.remove('busy');
    btnLabel.textContent = 'Verify & Decrypt Locally';
    errMsg.textContent = err.message || 'Unexpected decryption error.';
    syncCells();
  }}
}});

document.getElementById('mask-btn').addEventListener('click', () => {{
  const box = document.getElementById('secret-pre');
  const btn = document.getElementById('mask-btn');
  const masked = box.classList.toggle('masked');
  btn.textContent = masked ? 'Show' : 'Mask';
}});

document.getElementById('copy-secret-btn').addEventListener('click', async () => {{
  const text = document.getElementById('secret-pre').textContent || '';
  await navigator.clipboard.writeText(text);
  const btn = document.getElementById('copy-secret-btn');
  btn.textContent = 'Copied!';
  setTimeout(() => btn.textContent = 'Copy All', 2000);
}});
</script>
</body>
</html>"##,
        view_plural = if views_remaining == 1 { "" } else { "s" }
    )
}
