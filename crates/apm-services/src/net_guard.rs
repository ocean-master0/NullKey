//! Fail-closed outbound network gate & metadata-only transparency logger.
//!
//! Enforces `strict_offline_mode` for every non-LAN outbound call (e.g., HIBP k-anonymity,
//! Google Drive, AI Gateway, Update checks) and persists bucketed byte counts inside
//! `local_state.db` (`MAX_NET_LOG_ROWS = 1_000` / 30d retention). Never logs URLs, paths,
//! SHA-1 prefixes, tokens, or response bodies.

use std::sync::atomic::{AtomicBool, Ordering};

use apm_core::local_state::LocalStateDb;
use chrono::Utc;

use crate::error::{Result, ServiceError};

/// Privacy-bucketed response size (prevents leaking exact HIBP range sizes in local logs).
pub fn bytes_rx_bucket(len: u64) -> u64 {
    const STEP: u64 = 65_536;
    match len {
        0 => 0,
        1..=1_024 => 1_024,
        1_025..=4_096 => 4_096,
        4_097..=16_384 => 16_384,
        16_385..=STEP => STEP,
        n => n.div_ceil(STEP).saturating_mul(STEP),
    }
}

/// Strip any scheme/path/query/fragment so transparency logs store hostnames only.
fn sanitize_host(raw: &str) -> String {
    let trimmed = raw.trim();
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    if authority.is_empty() {
        "unknown".to_string()
    } else {
        authority.chars().take(128).collect()
    }
}

#[derive(Debug, Default)]
pub struct OutboundNetGuard {
    strict_offline_mode: AtomicBool,
}

impl OutboundNetGuard {
    pub fn new(strict_offline_mode: bool) -> Self {
        Self {
            strict_offline_mode: AtomicBool::new(strict_offline_mode),
        }
    }

    pub fn is_strict_offline(&self) -> bool {
        self.strict_offline_mode.load(Ordering::SeqCst)
    }

    pub fn set_strict_offline(&self, enabled: bool) {
        self.strict_offline_mode.store(enabled, Ordering::SeqCst);
    }

    /// Gate an outbound request; when strict offline mode is ON, logs `blocked_offline = true`
    /// and returns `ServiceError::OfflineModeBlocked` before opening any socket.
    pub fn check_allowed(
        &self,
        local_state: &LocalStateDb,
        feature: &str,
        host: &str,
    ) -> Result<()> {
        let clean_host = sanitize_host(host);
        if self.is_strict_offline() {
            let now = Utc::now().timestamp();
            let _ = local_state.append_network_activity(now, feature, &clean_host, 0, 0, true);
            return Err(ServiceError::OfflineModeBlocked {
                feature: feature.to_string(),
                host: clean_host,
            });
        }
        Ok(())
    }

    /// Record metadata of a completed outbound request (bucketed RX bytes, zero secrets/paths).
    pub fn record_completed(
        &self,
        local_state: &LocalStateDb,
        feature: &str,
        host: &str,
        bytes_tx: u64,
        bytes_rx: u64,
    ) -> Result<()> {
        let clean_host = sanitize_host(host);
        let now = Utc::now().timestamp();
        local_state.append_network_activity(
            now,
            feature,
            &clean_host,
            bytes_tx,
            bytes_rx_bucket(bytes_rx),
            false,
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn bytes_rx_bucket_rounds_predictably() {
        assert_eq!(bytes_rx_bucket(0), 0);
        assert_eq!(bytes_rx_bucket(1), 1_024);
        assert_eq!(bytes_rx_bucket(1_024), 1_024);
        assert_eq!(bytes_rx_bucket(2_500), 4_096);
        assert_eq!(bytes_rx_bucket(12_000), 16_384);
        assert_eq!(bytes_rx_bucket(50_000), 65_536);
        assert_eq!(bytes_rx_bucket(65_537), 131_072);
    }

    #[test]
    fn strict_offline_blocks_and_logs_sanitized_host_only() {
        let dir = TempDir::new().unwrap();
        let db = LocalStateDb::open(dir.path().join("local_state.db")).unwrap();
        let guard = OutboundNetGuard::new(true);

        let err = guard
            .check_allowed(&db, "hibp", "https://api.pwnedpasswords.com/range/ABCDE")
            .unwrap_err();
        assert!(matches!(err, ServiceError::OfflineModeBlocked { .. }));

        let rows = db.list_network_activity(10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].host, "api.pwnedpasswords.com");
        assert!(rows[0].blocked_offline);
        assert_eq!(rows[0].bytes_tx, 0);
        assert_eq!(rows[0].bytes_rx_bucket, 0);

        guard.set_strict_offline(false);
        guard
            .check_allowed(&db, "hibp", "api.pwnedpasswords.com")
            .unwrap();
        guard
            .record_completed(
                &db,
                "hibp",
                "https://api.pwnedpasswords.com/range/ABCDE",
                42,
                3_000,
            )
            .unwrap();
        let rows = db.list_network_activity(10).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(!rows[0].blocked_offline);
        assert_eq!(rows[0].host, "api.pwnedpasswords.com");
        assert_eq!(rows[0].bytes_rx_bucket, 4_096);
    }
}
