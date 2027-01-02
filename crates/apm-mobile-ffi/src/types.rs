//! Canonical UniFFI `v0.33.0` records, constants, and typed errors for NullKey Mobile.
//!
//! Security rule: secret-carrying fields use `Vec<u8>` (`ByteArray` on JVM/Kotlin), never `String`,
//! because JVM `String` instances are immutable and cannot be zeroized in memory.

use apm_core::VaultError;
use apm_crypto::CryptoError;
use apm_services::ServiceError;

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MobileError {
    #[error("authentication failed: {msg}")]
    AuthFailed { msg: String },

    #[error(
        "KDF memory requirement ({m_cost_kib} KiB) exceeds mobile safety limit ({max_kib} KiB)"
    )]
    KdfMemoryTooHigh { m_cost_kib: u32, max_kib: u32 },

    #[error("vault is locked")]
    VaultLocked,

    #[error("session epoch expired; re-authenticate or refresh state")]
    StaleSession,

    #[error("profile mismatch: {msg}")]
    ProfileMismatch { msg: String },

    #[error("duplicate entry: {label}")]
    DuplicateEntry { label: String },

    #[error("not found: {msg}")]
    NotFound { msg: String },

    #[error("invalid input: {msg}")]
    InvalidInput { msg: String },

    #[error("key rotation conflict requires confirmation: {msg}")]
    RotationConflict { msg: String },

    #[error("sync failed: {msg}")]
    SyncFailed { msg: String },

    #[error("operation cancelled")]
    Cancelled,

    #[error("outbound network blocked by strict offline mode ({feature} -> {host})")]
    OfflineModeBlocked { feature: String, host: String },

    #[error("internal error: {msg}")]
    Internal { msg: String },
}

impl From<VaultError> for MobileError {
    fn from(err: VaultError) -> Self {
        match err {
            VaultError::Authentication(msg) => Self::AuthFailed { msg },
            VaultError::DuplicateEntry(label) => Self::DuplicateEntry { label },
            VaultError::NotFound(msg) => Self::NotFound { msg },
            VaultError::Validation(msg) => Self::InvalidInput { msg },
            other => Self::Internal {
                msg: other.to_string(),
            },
        }
    }
}

impl From<CryptoError> for MobileError {
    fn from(err: CryptoError) -> Self {
        match err {
            CryptoError::InvalidSignature | CryptoError::DecryptionFailed => Self::AuthFailed {
                msg: err.to_string(),
            },
            other => Self::Internal {
                msg: other.to_string(),
            },
        }
    }
}

impl From<ServiceError> for MobileError {
    fn from(err: ServiceError) -> Self {
        match err {
            ServiceError::Vault(v) => v.into(),
            ServiceError::Crypto(c) => c.into(),
            ServiceError::Authentication(msg) | ServiceError::TwoFactor(msg) => {
                Self::AuthFailed { msg }
            }
            ServiceError::OfflineModeBlocked { feature, host } => {
                Self::OfflineModeBlocked { feature, host }
            }
            ServiceError::SyncP2p(msg) => Self::SyncFailed { msg },
            other => Self::Internal {
                msg: other.to_string(),
            },
        }
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MobileEngineConstants {
    pub sync_schema_version: u32,
    pub max_qr_luma_pixels: u32,
    pub max_pqbak_compressed_bytes: u64,
    pub max_pqbak_decompressed_bytes: u64,
    pub max_audit_rows: u32,
    pub max_net_log_rows: u32,
    pub max_password_history: u32,
    pub mobile_argon2_m_cost_kib: u32,
    pub mobile_argon2_t_cost: u32,
    pub mobile_argon2_p_cost: u32,
    pub mobile_argon2_warn_m_cost_kib: u32,
    pub mobile_argon2_max_m_cost_kib: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AuthStatusView {
    pub has_vault: bool,
    pub has_pepper_key: bool,
    pub is_unlocked: bool,
    pub session_epoch: u64,
    pub schema_version: u32,
    pub step2_cooldown_remaining_secs: u64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MobileUnlockOutcome {
    pub session_epoch: u64,
    pub requires_totp_step2: bool,
    pub pq_fingerprint_sha3: String,
    pub legacy_pq_fingerprint: String,
    pub kdf_memory_warning_kib: Option<u32>,
    pub migrated_to_v3: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PasswordSummaryView {
    pub id: i64,
    pub website: String,
    pub username: String,
    pub has_totp: bool,
    pub quarantined: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct QrSyncPayloadView {
    pub v: u8,
    pub mode: String,
    pub suite: String,
    pub profile_id: String,
    pub hosts: Vec<String>,
    pub port: u16,
    pub psk_b64: String,
    pub fp_sha3: String,
    pub exp_unix: i64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DecodedQrResult {
    pub payload_utf8: String,
    pub inverted: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct NetworkActivityView {
    pub id: i64,
    pub timestamp_unix: i64,
    pub feature: String,
    pub host: String,
    pub bytes_tx: u64,
    pub bytes_rx_bucket: u64,
    pub blocked_offline: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct StrengthReportView {
    pub score: u8,
    pub label: String,
    pub entropy_bits: f64,
    pub crack_time: String,
}

// ==================== M2a RECORDS (Secrets ALWAYS `Vec<u8>`) ====================

#[derive(Debug, Clone, uniffi::Record)]
pub struct VaultItemSummaryView {
    pub category: String,
    pub row_id: String,
    pub sync_uuid: String,
    pub title: String,
    pub subtitle: String,
    pub has_totp: bool,
    pub is_favorite: bool,
    pub quarantined: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PasswordDetailBytes {
    pub id: i64,
    pub sync_uuid: String,
    pub website: String,
    pub username: String,
    pub password_utf8: Vec<u8>,
    pub notes_utf8: Vec<u8>,
    pub has_totp: bool,
    pub totp_config_utf8: Option<Vec<u8>>,
    pub is_favorite: bool,
    pub quarantined: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PasswordInputBytes {
    pub id: Option<i64>,
    pub website: String,
    pub username: String,
    pub password_utf8: Vec<u8>,
    pub notes_utf8: Vec<u8>,
    pub totp_input_utf8: Option<Vec<u8>>,
    pub overwrite: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct CardDetailBytes {
    pub id: String,
    pub sync_uuid: String,
    pub title: String,
    pub brand: String,
    pub last4: String,
    pub cardholder: String,
    pub number_utf8: Vec<u8>,
    pub exp_month: String,
    pub exp_year: String,
    pub cvv_utf8: Vec<u8>,
    pub pin_utf8: Vec<u8>,
    pub notes_utf8: Vec<u8>,
    pub is_favorite: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct CardInputBytes {
    pub id: Option<String>,
    pub title: String,
    pub cardholder: String,
    pub number_utf8: Vec<u8>,
    pub exp_month: String,
    pub exp_year: String,
    pub cvv_utf8: Vec<u8>,
    pub pin_utf8: Vec<u8>,
    pub notes_utf8: Vec<u8>,
    pub overwrite: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct NoteDetailBytes {
    pub id: i64,
    pub sync_uuid: String,
    pub title: String,
    pub content_utf8: Vec<u8>,
    pub is_favorite: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct IdentityDetailBytes {
    pub id: String,
    pub sync_uuid: String,
    pub kind: String,
    pub title: String,
    pub subtitle: String,
    pub payload_json_utf8: Vec<u8>,
    pub wifi_qr_utf8: Option<Vec<u8>>,
    pub is_favorite: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct BackupPlatformView {
    pub platform_id: String,
    pub platform_name: String,
    pub password_id: Option<i64>,
    pub remaining: u32,
    pub used: u32,
    pub total: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct BackupCodeBytes {
    pub id: i64,
    pub code_utf8: Vec<u8>,
    pub is_used: bool,
    pub used_at: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct CustomFieldView {
    pub id: String,
    pub label: String,
    pub field_type: String,
    pub value_utf8: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct CustomFieldInputBytes {
    pub label: String,
    pub field_type: String,
    pub value_utf8: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PasswordHistoryMetaView {
    pub id: i64,
    pub seq: i64,
    pub replaced_at: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct TotpEntryView {
    pub password_id: i64,
    pub label: String,
    pub account: String,
    pub is_standalone: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct LiveTotpView {
    pub code_utf8: Vec<u8>,
    pub next_code_utf8: Vec<u8>,
    pub remaining_seconds: u64,
    pub period_seconds: u64,
    pub algorithm: String,
    pub issuer: Option<String>,
    pub manual_offset_secs: i64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PhishingFindingView {
    pub code: String,
    pub severity: String,
    pub message: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PhishingReportView {
    pub normalized_host: String,
    pub punycode_host: String,
    pub is_idn: bool,
    pub overall_severity: String,
    pub similar_to: Option<String>,
    pub findings: Vec<PhishingFindingView>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct WeakPasswordIssueView {
    pub site: String,
    pub percent: u8,
    pub label: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct VaultHealthView {
    pub score: u8,
    pub total: u32,
    pub weak_count: u32,
    pub fair_count: u32,
    pub strong_count: u32,
    pub reused_groups_count: u32,
    pub stale_count: u32,
    pub missing_count: u32,
    pub expiring_cards_count: u32,
    pub low_backup_platforms_count: u32,
    pub weak_issues: Vec<WeakPasswordIssueView>,
    pub expiring_card_titles: Vec<String>,
    pub low_backup_platform_names: Vec<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct BreachCheckView {
    pub breached: bool,
    pub count: u64,
    pub reachable: bool,
    pub from_cache: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AuditEventItemView {
    pub seq: i64,
    pub timestamp_utc: String,
    pub event_type: String,
    pub severity: String,
    pub detail: String,
    pub sealed: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AuditListView {
    pub total_events: u32,
    pub tamper_detected: bool,
    pub broken_at_seq: Option<i64>,
    pub unseen_alert_count: u32,
    pub last_seq: i64,
    pub events: Vec<AuditEventItemView>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct TrashEntryView {
    pub category: String,
    pub row_id: String,
    pub sync_uuid: String,
    pub trashed_at_hlc: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SettingsOverviewView {
    pub theme_mode: String,
    pub oled_dark: bool,
    pub use_dynamic_color: bool,
    pub auto_lock_secs: u64,
    pub lock_on_screen_off: bool,
    pub capture_protection: bool,
    pub clipboard_clear_secs: u64,
    pub totp_manual_offset_secs: i64,
    pub strict_offline_mode: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct BiometricSlotView {
    pub slot_id: String,
    pub label: String,
    pub bypass_totp: bool,
    pub created_at_utc: String,
}

// ==================== M2b RECORDS (Rotation, 2FA, Recovery, Shamir, Duress, Profiles, Pepper) ====================

#[derive(Debug, Clone, uniffi::Record)]
pub struct ProfileSummaryView {
    pub profile_id: String,
    pub name: String,
    pub color_hex: String,
    pub is_active: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RotationResultView {
    pub mode: String,
    pub pwd_wrap_epoch: u64,
    pub dek_epoch: u64,
    pub revoked_biometrics_and_recovery: bool,
    pub full_dek_rekey_pending: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct TwofaStatusView {
    pub enabled: bool,
    pub username: Option<String>,
    pub has_stored_secret: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct TwofaEnrollmentBytes {
    pub username: String,
    pub secret_base32_utf8: Vec<u8>,
    pub otpauth_uri_utf8: Vec<u8>,
    pub qr_png: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RecoveryCodeStatusView {
    pub batch_epoch: u64,
    pub total: u32,
    pub remaining: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct GeneratedRecoveryCodesBytes {
    pub batch_id: String,
    pub batch_epoch: u64,
    pub codes_utf8: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ShamirStatusView {
    pub configured: bool,
    pub set_id_hex: Option<String>,
    pub threshold: u8,
    pub total_shares: u8,
    pub created_at_utc: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct GeneratedShamirKitBytes {
    pub set_id_hex: String,
    pub threshold: u8,
    pub total_shares: u8,
    pub shares_utf8: Vec<Vec<u8>>,
}

// ==================== M3 RECORDS (Autofill & Rust-Verified BrowserCertAllowlist) ====================

#[derive(Debug, Clone, uniffi::Record)]
pub struct AutofillTargetRequest {
    pub caller_package: String,
    pub caller_cert_sha256: String,
    pub web_domain: Option<String>,
    pub is_https: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AutofillMatchItem {
    pub password_id: i64,
    pub website: String,
    pub username: String,
    pub is_lan_http_match: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AutofillMatchResult {
    pub trusted_browser: bool,
    pub excluded: bool,
    pub effective_target: String,
    pub matches: Vec<AutofillMatchItem>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct AutofillRevealBytes {
    pub password_id: i64,
    pub website: String,
    pub username_utf8: Vec<u8>,
    pub password_utf8: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct CustomTrustedBrowserView {
    pub package_name: String,
    pub cert_sha256: String,
    pub added_at_unix: i64,
}

// ==================== M4 RECORDS (Zero-Cloud LAN P2P Sync & 1-Way `.pqbak`) ====================

#[derive(Debug, Clone, uniffi::Record)]
pub struct SyncOverviewView {
    pub profile_id: String,
    pub paired_count: u32,
    pub revoked_count: u32,
    pub last_sync_hlc: Option<String>,
    pub last_sync_at_unix: Option<i64>,
    pub trashed_count: u32,
    pub pending_twofa_downgrade: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct BootstrapResultView {
    pub staging_id: String,
    pub profile_id: String,
    pub server_fp_sha3: String,
    pub device_label: String,
    pub profile_name: String,
    pub has_pepper_key: bool,
    pub min_desktop_proto_ver: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SyncSummary {
    pub mode: String,
    pub profile_id: String,
    pub peer_device_id: String,
    pub server_fp_sha3: String,
    pub final_hlc: String,
    pub items_sent: u64,
    pub items_received: u64,
    pub twofa_downgrade_pending: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PqbakMergeResult {
    pub source_kind: String,
    pub schema_version: u32,
    pub passwords: u32,
    pub notes: u32,
    pub backup_codes: u32,
    pub settings: u32,
    pub pre_restore_snapshot: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PairedDeviceView {
    pub device_id: String,
    pub profile_id: String,
    pub label: String,
    pub pq_vk_fp_sha3: String,
    pub peer_dek_epoch: u64,
    pub last_sync_hlc: Option<String>,
    pub last_sync_at_unix: Option<i64>,
    pub revoked: bool,
}

// ==================== PHASE 5A RECORDS (Quantum Safe `.nksafe` Mobile) ====================

#[derive(Debug, Clone, uniffi::Record)]
pub struct QsafeSummaryView {
    pub safe_id: String,
    pub label: String,
    pub root_path: String,
    pub mode: String,
    pub is_unlocked: bool,
    pub anchor_seq: Option<u64>,
    pub anchor_sha256: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SafeFdEntry {
    pub rel_path: String,
    pub raw_fd: i32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct QsafeUnlockOutcome {
    pub safe_id: String,
    pub label: String,
    pub mode: String,
    pub manifest_seq: u64,
    pub manifest_sha256: String,
    pub entry_count: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct QsafeEntryView {
    pub id: String,
    pub parent_id: Option<String>,
    pub kind: String,
    pub name: String,
    pub content_type: String,
    pub category: String,
    pub plain_size: u64,
    pub no_copy: bool,
    pub modified_at_unix: i64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct QsafeTextPreviewView {
    pub entry_id: String,
    pub name: String,
    pub content_utf8: Vec<u8>,
    pub truncated: bool,
    pub no_copy: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct QsafeBinaryPeekView {
    pub entry_id: String,
    pub name: String,
    pub hex_dump: String,
    pub plain_size: u64,
    pub no_copy: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct QsafeIntegrityView {
    pub safe_id: String,
    pub ok: bool,
    pub manifest_seq: u64,
    pub anchor_rollback_detected: bool,
    pub manifest_hash_mismatch: bool,
    pub missing_blobs_count: u32,
    pub unexpected_files_count: u32,
    pub corrupted_blobs_count: u32,
    pub checked_entries: u32,
}

// ==================== PHASE 5B RECORDS (Global Secure Share Relay Admin) ====================

#[derive(Debug, Clone, uniffi::Record)]
pub struct ShareStatusView {
    pub relay_url: String,
    pub strict_offline_mode: bool,
    pub active_count: u32,
    pub history_count: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct CreatedShareResultBytes {
    pub share_id: String,
    pub share_url_utf8: Vec<u8>,
    pub otp_code_utf8: Vec<u8>,
    pub expires_at_unix: i64,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ShareEntryView {
    pub share_id: String,
    pub title: String,
    pub status: String,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub max_views: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RotatedOtpBytes {
    pub share_id: String,
    pub otp_code_utf8: Vec<u8>,
}

// ==================== PHASE 5C RECORDS (Write-Once Syncthing Auto-Sync) ====================

#[derive(Debug, Clone, uniffi::Record)]
pub struct SyncthingStatusView {
    pub dir_path: String,
    pub local_device_id: String,
    pub stignore_ready: bool,
    pub own_files_count: u32,
    pub peer_files_count: u32,
    pub last_sync_hlc: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SyncthingSyncResult {
    pub exported_file: String,
    pub pruned_own_count: u32,
    pub peer_files_found: u32,
    pub peer_files_validated: u32,
    pub final_hlc: String,
}

// ==================== PHASE 5D RECORDS (Deferred Utilities) ====================

#[derive(Debug, Clone, uniffi::Record)]
pub struct CrashReportView {
    pub id: String,
    pub timestamp_utc: String,
    pub app_version: String,
    pub os: String,
    pub source: String,
    pub location: String,
    pub message: String,
    pub details: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct LocalBackupResult {
    pub dest_path: String,
    pub schema_version: u32,
    pub passwords: u32,
    pub notes: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct OfflineNotePolishView {
    pub style: String,
    pub polished_utf8: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct OfflinePasswordAdviceView {
    pub score: u8,
    pub label: String,
    pub entropy_bits: f64,
    pub crack_time: String,
    pub tips: Vec<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct OfflineSecurityAuditView {
    pub health_score: u8,
    pub total_logins: u32,
    pub summary_lines: Vec<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct UpdateVerifyResult {
    pub version_code: u64,
    pub version_name: String,
    pub apk_sha256: String,
    pub download_url: String,
    pub update_available: bool,
}

// ==================== WAVE 4-5 RECORDS (`#6` Export/Decrypt, `#7` Behavior, `#10` Updater) ====================

#[derive(Debug, Clone, uniffi::Record)]
pub struct ExportSelectionInput {
    pub export_all: bool,
    pub password_ids: Vec<i64>,
    pub note_ids: Vec<i64>,
    pub card_ids: Vec<String>,
    pub identity_ids: Vec<String>,
    pub backup_platform_ids: Vec<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ExportBytesResult {
    pub format: String,
    pub item_count: u32,
    pub encrypted_bytes: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct DecryptExportPreview {
    pub format: String,
    pub text_utf8: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct BehaviorWindowInput {
    pub pointer_samples: u32,
    pub key_samples: u32,
    pub env_signature: Option<String>,
    pub vel_mean: Option<f64>,
    pub vel_p90: Option<f64>,
    pub accel_p90: Option<f64>,
    pub straightness_mean: Option<f64>,
    pub turn_rate_hz: Option<f64>,
    pub micro_jitter_ratio: Option<f64>,
    pub click_hold_mean_ms: Option<f64>,
    pub click_hold_std_ms: Option<f64>,
    pub pre_click_pause_ms: Option<f64>,
    pub scroll_cadence_ms: Option<f64>,
    pub key_dwell_mean_ms: Option<f64>,
    pub key_dwell_std_ms: Option<f64>,
    pub key_flight_mean_ms: Option<f64>,
    pub key_flight_std_ms: Option<f64>,
    pub jerk_p90: Option<f64>,
    pub curvature_max: Option<f64>,
    pub submovement_ratio: Option<f64>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct BehaviorStatusView {
    pub mode: String,
    pub calibrated: bool,
    pub active_windows: u64,
    pub target_windows: u64,
    pub sessions_count: u64,
    pub target_sessions: u64,
    pub trust_score: f64,
    pub cusum_score: f64,
    pub stepup_active: bool,
    pub stepup_remaining_secs: u64,
    pub status_label: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct BehaviorDecisionView {
    pub action: String,
    pub trust_score: f64,
    pub reason: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct RemoteUpdateCheckView {
    pub update_available: bool,
    pub version_code: u64,
    pub version_name: String,
    pub tag_name: String,
    pub apk_sha256: String,
    pub download_url: String,
    pub release_notes: String,
    pub verified_ed25519: bool,
}

// ==================== DUAL-MODE QUICK SHARE TUNNEL RECORDS (`Phase 3`) ====================

#[derive(Debug, Clone, uniffi::Record)]
pub struct ShareItemRef {
    pub category: String,
    pub row_id: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct QuickShareConfigInput {
    pub item_refs: Vec<ShareItemRef>,
    pub share_all_vault: bool,
    pub master_password_utf8: Vec<u8>,
    pub manual_title: String,
    pub manual_secret_utf8: Vec<u8>,
    pub link_ttl_secs: u64,
    pub otp_ttl_secs: u64,
    pub max_views: u32,
    pub stop_on_vault_lock: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct QuickShareStartedBytes {
    pub session_id: String,
    pub share_url_utf8: Vec<u8>,
    pub otp_code_utf8: Vec<u8>,
    pub link_expires_at_unix: i64,
    pub otp_expires_at_unix: i64,
    pub item_count: u32,
    pub edge_location: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct QuickShareStatusView {
    pub state: String,
    pub session_id: String,
    pub link_expires_at_unix: i64,
    pub otp_expires_at_unix: i64,
    pub views_remaining: u32,
    pub max_views: u32,
    pub item_count: u32,
    pub stop_on_vault_lock: bool,
    pub last_error: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct TunnelLogEntryView {
    pub ts_unix: i64,
    pub session_id_short: String,
    pub event_type: String,
    pub item_count: u32,
    pub ttl_secs: u64,
    pub otp_ttl_secs: u64,
    pub status_code: u16,
    pub ip_hash_short: String,
    pub detail_code: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct QrMatrixView {
    pub width: u32,
    pub modules: Vec<bool>,
}

// ==================== PHASE 6A: ENCRYPTED FILE LOCKER (`SCR-25`) ====================

#[derive(Debug, Clone, uniffi::Record)]
pub struct VaultFileView {
    pub id: String,
    pub filename: String,
    pub mime_hint: String,
    pub notes: String,
    pub plain_size_bytes: u64,
    pub chunk_count: u64,
    pub created_at: String,
    pub is_text_previewable: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct VaultFileImportView {
    pub file: VaultFileView,
    pub source_shredded: bool,
    pub shred_warning: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct VaultFilePreviewBytes {
    pub filename: String,
    pub mime_hint: String,
    pub content_bytes: Vec<u8>,
}

// ==================== PHASE 6B: BULK IMPORT (`otpauth-migration://` + CSV/JSON/XML) ====================

#[derive(Debug, Clone, uniffi::Record)]
pub struct OtpMigrationEntrySummary {
    pub label: String,
    pub issuer: String,
    pub account: String,
    pub algorithm: String,
    pub digits: u8,
    pub supported: bool,
    pub skip_reason: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct OtpMigrationPreviewView {
    pub total_entries: u32,
    pub supported_count: u32,
    pub skipped_count: u32,
    pub entries: Vec<OtpMigrationEntrySummary>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct OtpMigrationImportResult {
    pub imported_count: u32,
    pub updated_count: u32,
    pub skipped_conflicts: u32,
    pub skipped_unsupported: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct VaultImportSampleItem {
    pub kind: String,
    pub title: String,
    pub username: String,
    pub has_totp: bool,
    pub conflict: bool,
    pub phishing_risk: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct VaultImportSkippedItem {
    pub row_number: u32,
    pub reason: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct VaultImportPreviewView {
    pub detected_format: String,
    pub total_passwords: u32,
    pub new_passwords: u32,
    pub conflict_passwords: u32,
    pub total_notes: u32,
    pub new_notes: u32,
    pub conflict_notes: u32,
    pub skipped_count: u32,
    pub phishing_warning_count: u32,
    pub phishing_warnings: Vec<String>,
    pub skipped_samples: Vec<VaultImportSkippedItem>,
    pub sample_items: Vec<VaultImportSampleItem>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct VaultImportCommitView {
    pub detected_format: String,
    pub imported_passwords: u32,
    pub updated_passwords: u32,
    pub imported_notes: u32,
    pub updated_notes: u32,
    pub skipped_conflicts: u32,
    pub skipped_invalid: u32,
    pub source_shredded: bool,
}

// ==================== PHASE 6D: ANDROID PASSKEYS (`WebAuthn` / `ES256` & `EdDSA`) ====================

#[derive(Debug, Clone, uniffi::Record)]
pub struct PasskeySummaryView {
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

#[derive(Debug, Clone, uniffi::Record)]
pub struct PasskeyCreatePreviewView {
    pub rp_id: String,
    pub rp_name: String,
    pub user_name: String,
    pub user_display_name: String,
    pub selected_algorithm: String,
    pub effective_origin: String,
    pub is_browser_verified: bool,
    pub caller_package: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PasskeyCreateResult {
    pub registration_response_json: String,
    pub credential_id_b64: String,
    pub rp_id: String,
    pub user_name: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PasskeyGetMatchRequest {
    pub request_json: String,
    pub caller_package: String,
    pub caller_cert_sha256: String,
    pub verified_origin: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PasskeyAssertResult {
    pub assertion_response_json: String,
    pub credential_id_b64: String,
    pub rp_id: String,
    pub user_name: String,
}

// ==================== FIDO CXF / CXP CREDENTIAL EXCHANGE ====================

#[derive(Debug, Clone, uniffi::Record)]
pub struct CxfExportResult {
    pub output_bytes: Vec<u8>,
    pub encrypted: bool,
    pub suggested_filename: String,
    pub password_count: u32,
    pub passkey_count: u32,
    pub note_count: u32,
    pub card_count: u32,
    pub identity_count: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct CxfImportPreviewView {
    pub exporter: String,
    pub was_encrypted: bool,
    pub password_count: u32,
    pub passkey_count: u32,
    pub note_count: u32,
    pub card_count: u32,
    pub identity_count: u32,
    pub conflict_count: u32,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct CxfImportCommitView {
    pub imported_passwords: u32,
    pub imported_passkeys: u32,
    pub imported_notes: u32,
    pub imported_cards: u32,
    pub imported_identities: u32,
    pub skipped_count: u32,
}

// ==================== PHASE 6C: SYNCED TAGS & FOLDERS (CRDT LWW) ====================

#[derive(Debug, Clone, uniffi::Record)]
pub struct TagFolderView {
    pub id: String,
    pub name: String,
    pub color_hex: String,
    pub parent_id: Option<String>,
    pub item_count: u32,
    pub updated_hlc: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ItemTagsEntryView {
    pub category: String,
    pub row_id: String,
    pub tag_ids: Vec<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct TagsMergeResultView {
    pub tags_merged: u32,
    pub assignments_merged: u32,
}

// ==================== PHASE 6E: FIDO2 CTAP2 & SPAKE2 PAKE ====================

#[derive(Debug, Clone, uniffi::Record)]
pub struct Fido2AssertionRequestView {
    pub ctap2_command: Vec<u8>,
    pub aes_key: Vec<u8>,
    pub hmac_key: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Fido2SlotSummaryView {
    pub id: String,
    pub label: String,
    pub bypass_totp: bool,
    pub enabled: bool,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Fido2UnlockParamsView {
    pub slot_id: String,
    pub label: String,
    pub credential_id_b64: String,
    pub salt_b64: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PakeStartView {
    pub public_msg_b64: String,
    pub ephemeral_state_b64: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PakeFinishResultView {
    pub psk_b64: String,
    pub sas_code: String,
    pub confirm_mac_b64: String,
}
