//! UniFFI `v0.33.0` mobile bridge for NullKey Android (`M1 / Phase 1`).
//!
//! Architecture rules (`04-system-architecture.md` & `06-api-contracts.md`):
//! - Zero `Mutex<EngineState>` deadlocks: splits `RwLock<Option<ActiveSession>>`,
//!   `session_epoch: AtomicU64`, `active_sync_cancel: Mutex<Option<Arc<AtomicBool>>>`,
//!   and lazy `OnceLock<tokio::runtime::Runtime>`.
//! - Every secret input/output uses `Vec<u8>` (`ByteArray` on JVM) wrapped in `Zeroizing`.
//! - Every unlocked method enforces `expected_epoch: u64` (`MobileError::StaleSession`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use apm_core::audit_log::MAX_AUDIT_ROWS;
use apm_core::auth::VaultSession;
use apm_core::config::AppConfig;
use apm_core::db::Database;
use apm_core::local_state::{LocalStateDb, MAX_NET_LOG_ROWS};
use apm_core::password_utils::{
    calculate_password_strength, estimate_crack_time, estimate_entropy_bits, generate_password,
    generate_password_custom, get_strength_label,
};
use apm_core::passwords::{MAX_PASSWORD_HISTORY, list_password_summaries};
use apm_core::sync_delta::{SYNC_SCHEMA_VERSION, migrate_db_to_v3_sync_schema};
use apm_crypto::kdf::{
    ARGON2_MOBILE_M_COST_KIB, ARGON2_MOBILE_MAX_M_COST_KIB, ARGON2_MOBILE_P_COST,
    ARGON2_MOBILE_T_COST, ARGON2_MOBILE_WARN_M_COST_KIB,
};
use apm_crypto::pqc::{ephemeral_hybrid_kem_client_start, ephemeral_hybrid_kem_generate};
use apm_services::gdrive::{MAX_PQBAK_COMPRESSED_BYTES, MAX_PQBAK_DECOMPRESSED_BYTES};
use apm_services::net_guard::OutboundNetGuard;
use apm_services::sync_p2p::QrSyncPayload;
use zeroize::Zeroizing;

pub mod android_tls;
mod autofill_ops;
mod behavior_ops;
mod cxf_ops;
mod export_ops;
mod fido2_ops;
mod lifecycle_ops;
mod locker_import_ops;
mod pake_ops;
mod passkey_ops;
pub mod qr_decode;
mod qsafe_ops;
mod share_ops;
mod sync_ops;
mod syncthing_ops;
mod tags_ops;
mod tunnel_ops;
pub mod types;
mod utilities_ops;
mod vault_ops;

pub use types::{
    AuditEventItemView, AuditListView, AuthStatusView, AutofillMatchItem, AutofillMatchResult,
    AutofillRevealBytes, AutofillTargetRequest, BackupCodeBytes, BackupPlatformView,
    BehaviorDecisionView, BehaviorStatusView, BehaviorWindowInput, BiometricSlotView,
    BootstrapResultView, BreachCheckView, CardDetailBytes, CardInputBytes, CrashReportView,
    CreatedShareResultBytes, CustomFieldInputBytes, CustomFieldView, CustomTrustedBrowserView,
    CxfExportResult, CxfImportCommitView, CxfImportPreviewView, DecodedQrResult,
    DecryptExportPreview, ExportBytesResult, ExportSelectionInput, Fido2AssertionRequestView,
    Fido2SlotSummaryView, Fido2UnlockParamsView, GeneratedRecoveryCodesBytes,
    GeneratedShamirKitBytes, IdentityDetailBytes, ItemTagsEntryView, LiveTotpView,
    LocalBackupResult, MobileEngineConstants, MobileError, MobileUnlockOutcome,
    NetworkActivityView, NoteDetailBytes, OfflineNotePolishView, OfflinePasswordAdviceView,
    OfflineSecurityAuditView, OtpMigrationEntrySummary, OtpMigrationImportResult,
    OtpMigrationPreviewView, PairedDeviceView, PakeFinishResultView, PakeStartView,
    PasskeyAssertResult, PasskeyCreatePreviewView, PasskeyCreateResult, PasskeyGetMatchRequest,
    PasskeySummaryView, PasswordDetailBytes, PasswordHistoryMetaView, PasswordInputBytes,
    PasswordSummaryView, PhishingFindingView, PhishingReportView, PqbakMergeResult,
    ProfileSummaryView, QrMatrixView, QrSyncPayloadView, QsafeBinaryPeekView, QsafeEntryView,
    QsafeIntegrityView, QsafeSummaryView, QsafeTextPreviewView, QsafeUnlockOutcome,
    QuickShareConfigInput, QuickShareStartedBytes, QuickShareStatusView, RecoveryCodeStatusView,
    RemoteUpdateCheckView, RotatedOtpBytes, RotationResultView, SafeFdEntry, SettingsOverviewView,
    ShamirStatusView, ShareEntryView, ShareItemRef, ShareStatusView, StrengthReportView,
    SyncOverviewView, SyncSummary, SyncthingStatusView, SyncthingSyncResult, TagFolderView,
    TagsMergeResultView, TotpEntryView, TrashEntryView, TunnelLogEntryView, TwofaEnrollmentBytes,
    TwofaStatusView, UpdateVerifyResult, VaultFileImportView, VaultFilePreviewBytes, VaultFileView,
    VaultHealthView, VaultImportCommitView, VaultImportPreviewView, VaultImportSampleItem,
    VaultImportSkippedItem, VaultItemSummaryView, WeakPasswordIssueView,
};

uniffi::setup_scaffolding!();

struct ActiveSession {
    epoch: u64,
    session: VaultSession,
}

struct PendingTwoFa {
    pending_epoch: u64,
    session: VaultSession,
    totp: apm_services::twofa::TwoFactorService,
    migrated_to_v3: bool,
    kdf_warning: Option<u32>,
}

#[derive(uniffi::Object)]
pub struct MobileVaultEngine {
    app_files_dir: PathBuf,
    active_profile_id: RwLock<String>,
    local_state: LocalStateDb,
    net_guard: OutboundNetGuard,
    session: RwLock<Option<ActiveSession>>,
    unlocked_safes: RwLock<HashMap<String, Arc<Mutex<qsafe_ops::MobileSafeHandle>>>>,
    pending_twofa: RwLock<Option<PendingTwoFa>>,
    pending_totp_enroll: Mutex<Option<apm_services::twofa::TwoFactorService>>,
    session_epoch: AtomicU64,
    last_activity_unix: AtomicU64,
    active_sync_cancel: Mutex<Option<Arc<AtomicBool>>>,
    bio_reauth_permit: Mutex<Option<(u64, Instant)>>,
    behavioral: Mutex<Option<apm_services::behavioral_guard::BehavioralRuntime>>,
    quick_share: Mutex<tunnel_ops::QuickShareRuntime>,
    runtime: OnceLock<tokio::runtime::Runtime>,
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

impl MobileVaultEngine {
    fn active_profile_id_str(&self) -> String {
        self.active_profile_id
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "default".into())
    }

    fn active_config(&self) -> AppConfig {
        let profile_id = self.active_profile_id_str();
        lifecycle_ops::config_for_profile(&self.app_files_dir, &profile_id)
    }

    fn with_unlocked<R>(
        &self,
        expected_epoch: u64,
        f: impl FnOnce(&VaultSession) -> Result<R, MobileError>,
    ) -> Result<R, MobileError> {
        let guard = self.session.read().map_err(|_| MobileError::Internal {
            msg: "session lock poisoned".into(),
        })?;
        let active = guard.as_ref().ok_or(MobileError::VaultLocked)?;
        if active.epoch != expected_epoch {
            return Err(MobileError::StaleSession);
        }
        self.touch_activity();
        f(&active.session)
    }

    fn with_unlocked_mut<R>(
        &self,
        expected_epoch: u64,
        f: impl FnOnce(&mut VaultSession) -> Result<R, MobileError>,
    ) -> Result<R, MobileError> {
        let mut guard = self.session.write().map_err(|_| MobileError::Internal {
            msg: "session write lock poisoned".into(),
        })?;
        let active = guard.as_mut().ok_or(MobileError::VaultLocked)?;
        if active.epoch != expected_epoch {
            return Err(MobileError::StaleSession);
        }
        self.touch_activity();
        f(&mut active.session)
    }

    fn with_sync_cancel<R>(
        &self,
        f: impl FnOnce(&AtomicBool) -> Result<R, MobileError>,
    ) -> Result<R, MobileError> {
        struct CancelGuard<'a> {
            slot: &'a Mutex<Option<Arc<AtomicBool>>>,
        }
        impl Drop for CancelGuard<'_> {
            fn drop(&mut self) {
                if let Ok(mut g) = self.slot.lock() {
                    *g = None;
                }
            }
        }
        let flag = Arc::new(AtomicBool::new(false));
        if let Ok(mut g) = self.active_sync_cancel.lock() {
            *g = Some(Arc::clone(&flag));
        }
        let _guard = CancelGuard {
            slot: &self.active_sync_cancel,
        };
        f(&flag)
    }

    fn lazy_runtime(&self) -> Result<&tokio::runtime::Runtime, MobileError> {
        if let Some(rt) = self.runtime.get() {
            return Ok(rt);
        }
        let built = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| MobileError::Internal {
                msg: format!("failed initializing async runtime: {e}"),
            })?;
        let _ = self.runtime.set(built);
        self.runtime.get().ok_or_else(|| MobileError::Internal {
            msg: "async runtime initialization race".into(),
        })
    }

    fn replace_session(&self, session: VaultSession) -> Result<u64, MobileError> {
        let rt = behavior_ops::init_runtime(&session);
        let next_epoch = self.session_epoch.fetch_add(1, Ordering::SeqCst) + 1;
        let mut guard = self.session.write().map_err(|_| MobileError::Internal {
            msg: "session write lock poisoned".into(),
        })?;
        *guard = Some(ActiveSession {
            epoch: next_epoch,
            session,
        });
        if let Ok(mut bguard) = self.behavioral.lock() {
            *bguard = Some(rt);
        }
        self.touch_activity();
        Ok(next_epoch)
    }

    fn take_valid_bio_permit(&self, expected_epoch: u64) -> bool {
        if let Ok(mut guard) = self.bio_reauth_permit.lock()
            && let Some((permit_epoch, expires_at)) = guard.take()
        {
            return permit_epoch == expected_epoch && Instant::now() <= expires_at;
        }
        false
    }

    fn clear_bio_permit(&self) {
        if let Ok(mut guard) = self.bio_reauth_permit.lock() {
            *guard = None;
        }
    }

    fn check_kdf_memory_policy(&self, cfg: &AppConfig) -> Result<Option<u32>, MobileError> {
        if !cfg.paths.db_path().exists() {
            return Ok(None);
        }
        let db = Database::open_readonly(cfg.paths.db_path())?;
        let Some(sealed) = db.get_vault_keys()? else {
            return Ok(None);
        };
        let params: apm_crypto::kdf::Argon2ParamsConfig =
            serde_json::from_str(&sealed.kdf_params_json).map_err(|e| MobileError::Internal {
                msg: format!("invalid vault kdf_params_json: {e}"),
            })?;
        if params.m_cost_kib > ARGON2_MOBILE_MAX_M_COST_KIB {
            return Err(MobileError::KdfMemoryTooHigh {
                m_cost_kib: params.m_cost_kib,
                max_kib: ARGON2_MOBILE_MAX_M_COST_KIB,
            });
        }
        if params.m_cost_kib > ARGON2_MOBILE_WARN_M_COST_KIB {
            return Ok(Some(params.m_cost_kib));
        }
        Ok(None)
    }

    fn finalize_unlock_session(
        &self,
        session: VaultSession,
        migrated_to_v3: bool,
        kdf_warn: Option<u32>,
        allow_bypass_totp: bool,
    ) -> Result<MobileUnlockOutcome, MobileError> {
        let mut totp_svc = apm_services::twofa::TwoFactorService::new();
        let totp_enabled = !session.is_duress
            && !allow_bypass_totp
            && totp_svc
                .load(&session.db, session.dek())
                .map(|st| st.enabled)
                .unwrap_or(false);
        let pq_fp_sha3 = session.keys().signing_fingerprint_v2();
        let legacy_fp = session.pq_fingerprint();
        if totp_enabled {
            let pending_epoch = self.session_epoch.fetch_add(1, Ordering::SeqCst) + 1;
            let mut pguard = self
                .pending_twofa
                .write()
                .map_err(|_| MobileError::Internal {
                    msg: "pending 2FA lock poisoned".into(),
                })?;
            *pguard = Some(PendingTwoFa {
                pending_epoch,
                session,
                totp: totp_svc,
                migrated_to_v3,
                kdf_warning: kdf_warn,
            });
            return Ok(MobileUnlockOutcome {
                session_epoch: pending_epoch,
                requires_totp_step2: true,
                pq_fingerprint_sha3: pq_fp_sha3,
                legacy_pq_fingerprint: legacy_fp,
                kdf_memory_warning_kib: kdf_warn,
                migrated_to_v3,
            });
        }
        let epoch = self.replace_session(session)?;
        Ok(MobileUnlockOutcome {
            session_epoch: epoch,
            requires_totp_step2: false,
            pq_fingerprint_sha3: pq_fp_sha3,
            legacy_pq_fingerprint: legacy_fp,
            kdf_memory_warning_kib: kdf_warn,
            migrated_to_v3,
        })
    }
}

#[uniffi::export]
impl MobileVaultEngine {
    #[uniffi::constructor]
    pub fn open(app_files_dir: String) -> Result<Arc<Self>, MobileError> {
        android_tls::ensure_rustls_ring_provider();
        let trimmed = app_files_dir.trim();
        if trimmed.is_empty() {
            return Err(MobileError::InvalidInput {
                msg: "app_files_dir cannot be empty".into(),
            });
        }
        let root = PathBuf::from(trimmed);
        std::fs::create_dir_all(&root).map_err(|e| MobileError::Internal {
            msg: format!("cannot create app_files_dir: {e}"),
        })?;
        let local_state = LocalStateDb::open(root.join("local_state.db"))?;
        let _ = local_state.get_or_create_device_id()?;
        apm_core::crash_report::install_panic_hook(root.join("logs"), "android_rust_panic");
        Ok(Arc::new(Self {
            app_files_dir: root,
            active_profile_id: RwLock::new("default".into()),
            local_state,
            net_guard: OutboundNetGuard::new(true),
            session: RwLock::new(None),
            unlocked_safes: RwLock::new(HashMap::new()),
            pending_twofa: RwLock::new(None),
            pending_totp_enroll: Mutex::new(None),
            session_epoch: AtomicU64::new(0),
            last_activity_unix: AtomicU64::new(unix_now().max(0) as u64),
            active_sync_cancel: Mutex::new(None),
            bio_reauth_permit: Mutex::new(None),
            behavioral: Mutex::new(None),
            quick_share: Mutex::new(tunnel_ops::QuickShareRuntime::default()),
            runtime: OnceLock::new(),
        }))
    }

    pub fn constants(&self) -> MobileEngineConstants {
        MobileEngineConstants {
            sync_schema_version: SYNC_SCHEMA_VERSION,
            max_qr_luma_pixels: qr_decode::MAX_QR_LUMA_PIXELS as u32,
            max_pqbak_compressed_bytes: MAX_PQBAK_COMPRESSED_BYTES as u64,
            max_pqbak_decompressed_bytes: MAX_PQBAK_DECOMPRESSED_BYTES as u64,
            max_audit_rows: MAX_AUDIT_ROWS as u32,
            max_net_log_rows: MAX_NET_LOG_ROWS as u32,
            max_password_history: MAX_PASSWORD_HISTORY as u32,
            mobile_argon2_m_cost_kib: ARGON2_MOBILE_M_COST_KIB,
            mobile_argon2_t_cost: ARGON2_MOBILE_T_COST,
            mobile_argon2_p_cost: ARGON2_MOBILE_P_COST,
            mobile_argon2_warn_m_cost_kib: ARGON2_MOBILE_WARN_M_COST_KIB,
            mobile_argon2_max_m_cost_kib: ARGON2_MOBILE_MAX_M_COST_KIB,
        }
    }

    pub fn current_session_epoch(&self) -> u64 {
        self.session_epoch.load(Ordering::SeqCst)
    }

    pub fn is_unlocked(&self) -> bool {
        self.session.read().map(|g| g.is_some()).unwrap_or(false)
    }

    pub fn touch_activity(&self) {
        self.last_activity_unix
            .store(unix_now().max(0) as u64, Ordering::SeqCst);
    }

    pub fn auth_status(&self) -> Result<AuthStatusView, MobileError> {
        let cfg = self.active_config();
        let db_path = cfg.paths.db_path();
        let has_pepper_key = cfg.paths.pepper_file().exists();
        let (has_vault, schema_version) = if db_path.exists() {
            let db = Database::open_readonly(&db_path)?;
            (db.has_master_auth()?, db.schema_version()?)
        } else {
            (false, 0)
        };
        let cooldown = self.local_state.remaining_step2_cooldown_secs(unix_now())?;
        Ok(AuthStatusView {
            has_vault,
            has_pepper_key,
            is_unlocked: self.is_unlocked(),
            session_epoch: self.current_session_epoch(),
            schema_version,
            step2_cooldown_remaining_secs: cooldown,
        })
    }

    pub fn create_vault(
        &self,
        master_password: Vec<u8>,
    ) -> Result<MobileUnlockOutcome, MobileError> {
        let pw = secret_utf8(master_password)?;
        let cfg = self.active_config();
        cfg.paths.ensure_dirs()?;
        let session = VaultSession::create_new_mobile(&cfg, &pw)?;
        let device_id = self.local_state.get_or_create_device_id()?;
        migrate_db_to_v3_sync_schema(&session.db, session.dek(), &device_id)?;
        let pq_fp_sha3 = session.keys().signing_fingerprint_v2();
        let legacy_fp = session.pq_fingerprint();
        let epoch = self.replace_session(session)?;
        Ok(MobileUnlockOutcome {
            session_epoch: epoch,
            requires_totp_step2: false,
            pq_fingerprint_sha3: pq_fp_sha3,
            legacy_pq_fingerprint: legacy_fp,
            kdf_memory_warning_kib: None,
            migrated_to_v3: true,
        })
    }

    pub fn unlock_vault(
        &self,
        master_password: Vec<u8>,
    ) -> Result<MobileUnlockOutcome, MobileError> {
        let pw = secret_utf8(master_password)?;
        let cfg = self.active_config();
        let kdf_warn = self.check_kdf_memory_policy(&cfg)?;
        let session = VaultSession::unlock(&cfg, &pw)?;
        let device_id = self.local_state.get_or_create_device_id()?;
        let prev_ver = session.db.schema_version()?;
        let mut migrated_to_v3 = false;
        if prev_ver < SYNC_SCHEMA_VERSION {
            migrate_db_to_v3_sync_schema(&session.db, session.dek(), &device_id)?;
            migrated_to_v3 = true;
        }
        self.finalize_unlock_session(session, migrated_to_v3, kdf_warn, false)
    }

    pub fn lock_vault(&self) {
        self.cancel_active_sync();
        self.qsafe_lock_all();
        self.clear_bio_permit();
        // Flush any zero-secret Quick Tunnel events into session.db before dropping DEK,
        // and honor the user's `stop_on_vault_lock` preference cleanly.
        let stop_tunnel = if let Ok(mut qguard) = self.quick_share.lock() {
            if let Ok(sguard) = self.session.read()
                && let Some(ref active) = *sguard
            {
                let _ = tunnel_ops::flush_pending_logs_to_db(&active.session, &mut qguard);
            }
            tunnel_ops::should_stop_on_vault_lock(&qguard)
        } else {
            false
        };
        if stop_tunnel {
            let _ = self.quick_share_stop("vault_locked".into());
        }
        if let Ok(mut bguard) = self.behavioral.lock() {
            *bguard = None;
        }
        self.session_epoch.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut guard) = self.session.write() {
            *guard = None;
        }
        if let Ok(mut pguard) = self.pending_twofa.write() {
            *pguard = None;
        }
        if let Ok(mut eguard) = self.pending_totp_enroll.lock() {
            *eguard = None;
        }
    }

    pub fn cancel_active_sync(&self) {
        if let Ok(guard) = self.active_sync_cancel.lock()
            && let Some(ref flag) = *guard
        {
            flag.store(true, Ordering::SeqCst);
        }
    }

    pub fn list_password_summaries(
        &self,
        expected_epoch: u64,
        query: String,
    ) -> Result<Vec<PasswordSummaryView>, MobileError> {
        let needle = query.trim().to_ascii_lowercase();
        self.with_unlocked(expected_epoch, |session| {
            let items = list_password_summaries(&session.db, session.dek())?;
            Ok(items
                .into_iter()
                .filter(|item| {
                    needle.is_empty()
                        || item.website.to_ascii_lowercase().contains(&needle)
                        || item.username.to_ascii_lowercase().contains(&needle)
                })
                .map(|item| PasswordSummaryView {
                    id: item.id,
                    website: item.website,
                    username: item.username,
                    has_totp: item.has_totp,
                    quarantined: item.quarantined,
                })
                .collect())
        })
    }

    pub fn generate_password(
        &self,
        length: u32,
        include_upper: bool,
        include_lower: bool,
        include_digits: bool,
        include_special: bool,
    ) -> Result<Vec<u8>, MobileError> {
        let pw = generate_password(
            length as usize,
            include_upper,
            include_lower,
            include_digits,
            include_special,
        )?;
        Ok(pw.as_bytes().to_vec())
    }

    pub fn generate_password_custom(
        &self,
        length: u32,
        include_upper: bool,
        include_lower: bool,
        include_digits: bool,
        include_special: bool,
        exclude_ambiguous: bool,
    ) -> Result<Vec<u8>, MobileError> {
        let pw = generate_password_custom(
            length as usize,
            include_upper,
            include_lower,
            include_digits,
            include_special,
            exclude_ambiguous,
        )?;
        Ok(pw.as_bytes().to_vec())
    }

    pub fn score_password(&self, candidate: Vec<u8>) -> StrengthReportView {
        let raw = Zeroizing::new(candidate);
        let text = std::str::from_utf8(&raw).unwrap_or("");
        let score = calculate_password_strength(text);
        let lbl = get_strength_label(score);
        StrengthReportView {
            score,
            label: lbl.label,
            entropy_bits: estimate_entropy_bits(text),
            crack_time: estimate_crack_time(score).to_string(),
        }
    }

    pub fn decode_qr_luma(
        &self,
        width: u32,
        height: u32,
        row_stride: u32,
        rotation_degrees: u32,
        y_plane: Vec<u8>,
    ) -> Result<DecodedQrResult, MobileError> {
        qr_decode::decode_qr_luma_plane(width, height, row_stride, rotation_degrees, &y_plane)
    }

    pub fn validate_lan_qr_payload(
        &self,
        qr_json: String,
    ) -> Result<QrSyncPayloadView, MobileError> {
        let payload: QrSyncPayload =
            serde_json::from_str(&qr_json).map_err(|e| MobileError::InvalidInput {
                msg: format!("malformed LAN QR JSON: {e}"),
            })?;
        payload.validate(unix_now())?;
        Ok(QrSyncPayloadView {
            v: payload.v,
            mode: payload.mode.as_str().to_string(),
            suite: payload.suite,
            profile_id: payload.profile_id,
            hosts: payload.hosts,
            port: payload.port,
            psk_b64: payload.psk_b64,
            fp_sha3: payload.fp_sha3,
            exp_unix: payload.exp_unix,
        })
    }

    pub fn is_strict_offline_mode(&self) -> bool {
        self.net_guard.is_strict_offline()
    }

    pub fn list_network_activity(
        &self,
        expected_epoch: u64,
        limit: u32,
    ) -> Result<Vec<NetworkActivityView>, MobileError> {
        self.with_unlocked(expected_epoch, |_| {
            let rows = self.local_state.list_network_activity(limit)?;
            Ok(rows
                .into_iter()
                .map(|r| NetworkActivityView {
                    id: r.id,
                    timestamp_unix: r.timestamp_unix,
                    feature: r.feature,
                    host: r.host,
                    bytes_tx: r.bytes_tx,
                    bytes_rx_bucket: r.bytes_rx_bucket,
                    blocked_offline: r.blocked_offline,
                })
                .collect())
        })
    }

    pub fn clear_network_activity(&self, expected_epoch: u64) -> Result<(), MobileError> {
        self.with_unlocked(expected_epoch, |_| {
            self.local_state.clear_network_activity()?;
            Ok(())
        })
    }

    // ==================== M2a: VAULT CRUD, TRASH, TOTP, HEALTH, AUDIT & SETTINGS ====================

    pub fn list_summaries(
        &self,
        expected_epoch: u64,
        category: String,
        query: String,
    ) -> Result<Vec<VaultItemSummaryView>, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::list_all_summaries(s, &category, &query)
        })
    }

    pub fn reveal_password(
        &self,
        expected_epoch: u64,
        id: i64,
    ) -> Result<PasswordDetailBytes, MobileError> {
        self.with_unlocked(expected_epoch, |s| vault_ops::reveal_password(s, id))
    }

    pub fn save_password(
        &self,
        expected_epoch: u64,
        input: PasswordInputBytes,
    ) -> Result<i64, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::save_or_update_password(s, input)
        })
    }

    pub fn repair_password(
        &self,
        expected_epoch: u64,
        id: i64,
        new_password_utf8: Vec<u8>,
    ) -> Result<(), MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::repair_password_entry(s, id, new_password_utf8)
        })
    }

    pub fn list_password_history(
        &self,
        expected_epoch: u64,
        password_id: i64,
    ) -> Result<Vec<PasswordHistoryMetaView>, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::list_pwd_history(s, password_id)
        })
    }

    pub fn reveal_password_history(
        &self,
        expected_epoch: u64,
        password_id: i64,
        history_id: i64,
    ) -> Result<Vec<u8>, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::reveal_pwd_history(s, password_id, history_id)
        })
    }

    pub fn restore_password_history(
        &self,
        expected_epoch: u64,
        password_id: i64,
        history_id: i64,
    ) -> Result<(), MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::restore_pwd_history(s, password_id, history_id)
        })
    }

    pub fn reveal_card(
        &self,
        expected_epoch: u64,
        id: String,
    ) -> Result<CardDetailBytes, MobileError> {
        self.with_unlocked(expected_epoch, |s| vault_ops::reveal_card(s, &id))
    }

    pub fn save_card(
        &self,
        expected_epoch: u64,
        input: CardInputBytes,
    ) -> Result<String, MobileError> {
        self.with_unlocked(expected_epoch, |s| vault_ops::save_or_update_card(s, input))
    }

    pub fn reveal_note(
        &self,
        expected_epoch: u64,
        id: i64,
    ) -> Result<NoteDetailBytes, MobileError> {
        self.with_unlocked(expected_epoch, |s| vault_ops::reveal_note(s, id))
    }

    pub fn save_note(
        &self,
        expected_epoch: u64,
        id: Option<i64>,
        title: String,
        content_utf8: Vec<u8>,
        overwrite: bool,
    ) -> Result<i64, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::save_or_update_note(s, id, &title, content_utf8, overwrite)
        })
    }

    pub fn reveal_identity(
        &self,
        expected_epoch: u64,
        id: String,
    ) -> Result<IdentityDetailBytes, MobileError> {
        self.with_unlocked(expected_epoch, |s| vault_ops::reveal_identity(s, &id))
    }

    pub fn save_identity(
        &self,
        expected_epoch: u64,
        id: Option<String>,
        title: String,
        payload_json_utf8: Vec<u8>,
        overwrite: bool,
    ) -> Result<String, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::save_or_update_identity(s, id, &title, payload_json_utf8, overwrite)
        })
    }

    pub fn set_favorite(
        &self,
        expected_epoch: u64,
        category: String,
        row_id: String,
        favorite: bool,
    ) -> Result<bool, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::toggle_favorite(s, &self.local_state, &category, &row_id, favorite)
        })
    }

    pub fn delete_item(
        &self,
        expected_epoch: u64,
        category: String,
        row_id: String,
    ) -> Result<bool, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::move_to_trash(s, &self.local_state, &category, &row_id)
        })
    }

    pub fn list_trashed_entries(
        &self,
        expected_epoch: u64,
    ) -> Result<Vec<TrashEntryView>, MobileError> {
        self.with_unlocked(expected_epoch, vault_ops::get_trash)
    }

    pub fn restore_trashed_entry(
        &self,
        expected_epoch: u64,
        category: String,
        sync_uuid: String,
    ) -> Result<bool, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::restore_trash(s, &self.local_state, &category, &sync_uuid)
        })
    }

    pub fn purge_trashed_entry(
        &self,
        expected_epoch: u64,
        category: String,
        sync_uuid: String,
    ) -> Result<bool, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::purge_trash(s, &self.local_state, &category, &sync_uuid)
        })
    }

    pub fn list_backup_platforms(
        &self,
        expected_epoch: u64,
    ) -> Result<Vec<BackupPlatformView>, MobileError> {
        self.with_unlocked(expected_epoch, vault_ops::backup_platforms)
    }

    pub fn list_backup_codes(
        &self,
        expected_epoch: u64,
        platform_id: String,
    ) -> Result<Vec<BackupCodeBytes>, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::backup_codes_for(s, &platform_id)
        })
    }

    pub fn create_backup_platform(
        &self,
        expected_epoch: u64,
        platform_name: String,
        password_id: Option<i64>,
        initial_codes_utf8: Vec<Vec<u8>>,
    ) -> Result<String, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::new_backup_platform(s, &platform_name, password_id, initial_codes_utf8)
        })
    }

    pub fn add_backup_codes(
        &self,
        expected_epoch: u64,
        platform_id: String,
        codes_utf8: Vec<Vec<u8>>,
    ) -> Result<u32, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::append_backup_codes(s, &platform_id, codes_utf8)
        })
    }

    pub fn toggle_backup_code_used(
        &self,
        expected_epoch: u64,
        code_id: i64,
        is_used: bool,
    ) -> Result<(), MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::toggle_backup_used(s, code_id, is_used)
        })
    }

    pub fn delete_backup_platform(
        &self,
        expected_epoch: u64,
        platform_id: String,
    ) -> Result<bool, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::remove_backup_platform(s, &platform_id)
        })
    }

    pub fn list_custom_fields(
        &self,
        expected_epoch: u64,
        parent_kind: String,
        parent_id: String,
    ) -> Result<Vec<CustomFieldView>, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::custom_fields_for(s, &parent_kind, &parent_id)
        })
    }

    pub fn replace_custom_fields(
        &self,
        expected_epoch: u64,
        parent_kind: String,
        parent_id: String,
        fields: Vec<CustomFieldInputBytes>,
    ) -> Result<(), MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::save_custom_fields_for(
                s,
                &self.local_state,
                &parent_kind,
                &parent_id,
                fields,
            )
        })
    }

    pub fn list_totp_entries(
        &self,
        expected_epoch: u64,
    ) -> Result<Vec<TotpEntryView>, MobileError> {
        self.with_unlocked(expected_epoch, vault_ops::list_totp_items)
    }

    pub fn add_totp_from_uri(
        &self,
        expected_epoch: u64,
        label: String,
        account: String,
        raw_uri_or_secret_utf8: Vec<u8>,
        overwrite: bool,
    ) -> Result<i64, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::add_totp_standalone(s, &label, &account, raw_uri_or_secret_utf8, overwrite)
        })
    }

    pub fn set_password_totp(
        &self,
        expected_epoch: u64,
        password_id: i64,
        raw_uri_or_secret_utf8: Option<Vec<u8>>,
    ) -> Result<(), MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::set_entry_totp_secret(s, password_id, raw_uri_or_secret_utf8)
        })
    }

    pub fn get_live_totp(
        &self,
        expected_epoch: u64,
        password_id: i64,
    ) -> Result<LiveTotpView, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::live_totp_for_entry(s, &self.local_state, password_id)
        })
    }

    pub fn run_health_audit(&self, expected_epoch: u64) -> Result<VaultHealthView, MobileError> {
        self.with_unlocked(expected_epoch, vault_ops::compute_vault_health)
    }

    pub fn check_url_phishing(&self, raw_url: String) -> Result<PhishingReportView, MobileError> {
        let guard = self.session.read().map_err(|_| MobileError::Internal {
            msg: "session lock poisoned".into(),
        })?;
        vault_ops::check_phishing(guard.as_ref().map(|a| &a.session), &raw_url)
    }

    pub fn check_breach_for_candidate(
        &self,
        expected_epoch: u64,
        candidate_utf8: Vec<u8>,
    ) -> Result<BreachCheckView, MobileError> {
        self.with_unlocked(expected_epoch, |_| {
            let checker = apm_services::breach_check::BreachChecker::new();
            let rt = self.lazy_runtime()?;
            vault_ops::check_hibp_candidate(
                rt,
                &self.net_guard,
                &self.local_state,
                &checker,
                candidate_utf8,
            )
        })
    }

    pub fn check_breach_for_entry(
        &self,
        expected_epoch: u64,
        password_id: i64,
    ) -> Result<BreachCheckView, MobileError> {
        let pw_bytes = self.with_unlocked(expected_epoch, |s| {
            let dec = apm_core::passwords::get_decrypted_password(&s.db, s.dek(), password_id)?;
            Ok(dec.password.as_bytes().to_vec())
        })?;
        self.check_breach_for_candidate(expected_epoch, pw_bytes)
    }

    pub fn list_audit_events(
        &self,
        expected_epoch: u64,
        alerts_only: bool,
        limit: u32,
    ) -> Result<AuditListView, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::get_audit_log(s, alerts_only, limit)
        })
    }

    pub fn acknowledge_audit_alerts(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
        last_seq: i64,
    ) -> Result<(), MobileError> {
        let bio_ok = master_password_utf8.is_empty() && self.take_valid_bio_permit(expected_epoch);
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::ack_audit_alerts(s, master_password_utf8, bio_ok, last_seq)
        })
    }

    pub fn get_settings_overview(
        &self,
        expected_epoch: u64,
    ) -> Result<SettingsOverviewView, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::load_settings_overview(s, &self.local_state, &self.net_guard)
        })
    }

    pub fn set_theme(
        &self,
        expected_epoch: u64,
        theme_mode: String,
        oled_dark: bool,
        use_dynamic_color: bool,
    ) -> Result<(), MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::update_theme_settings(s, &theme_mode, oled_dark, use_dynamic_color)
        })
    }

    pub fn set_auto_lock_secs(
        &self,
        expected_epoch: u64,
        secs: u64,
        master_password_utf8: Option<Vec<u8>>,
    ) -> Result<(), MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::update_auto_lock_secs(s, secs, master_password_utf8)
        })
    }

    pub fn set_clipboard_clear_secs(
        &self,
        expected_epoch: u64,
        secs: u64,
    ) -> Result<(), MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::update_clipboard_clear_secs(s, secs)
        })
    }

    pub fn set_lock_on_screen_off(
        &self,
        expected_epoch: u64,
        enabled: bool,
    ) -> Result<(), MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::update_lock_on_screen_off(s, enabled)
        })
    }

    pub fn set_capture_protection(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
        enabled: bool,
    ) -> Result<(), MobileError> {
        let bio_ok = !enabled
            && master_password_utf8.is_empty()
            && self.take_valid_bio_permit(expected_epoch);
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::update_capture_protection(s, master_password_utf8, bio_ok, enabled)
        })
    }

    pub fn set_totp_manual_offset(
        &self,
        expected_epoch: u64,
        secs: i64,
    ) -> Result<(), MobileError> {
        self.with_unlocked(expected_epoch, |_| {
            self.local_state.set_totp_manual_offset_secs(secs)?;
            Ok(())
        })
    }

    pub fn set_strict_offline_mode(
        &self,
        expected_epoch: u64,
        enabled: bool,
        master_password_utf8: Option<Vec<u8>>,
    ) -> Result<(), MobileError> {
        let use_bio = !enabled
            && master_password_utf8.as_ref().is_some_and(|v| v.is_empty())
            && self.take_valid_bio_permit(expected_epoch);
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::update_strict_offline_mode(
                s,
                &self.net_guard,
                enabled,
                master_password_utf8,
                use_bio,
            )
        })
    }

    pub fn has_in_app_bio_reauth(&self, expected_epoch: u64) -> Result<bool, MobileError> {
        self.with_unlocked(expected_epoch, vault_ops::has_in_app_bio_reauth)
    }

    pub fn enroll_in_app_bio_reauth(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
        raw_reauth_secret: Vec<u8>,
    ) -> Result<(), MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::enroll_in_app_bio_reauth(s, master_password_utf8, raw_reauth_secret)
        })
    }

    pub fn grant_in_app_bio_permit(
        &self,
        expected_epoch: u64,
        raw_reauth_secret: Vec<u8>,
    ) -> Result<bool, MobileError> {
        let ok = self.with_unlocked(expected_epoch, |s| {
            vault_ops::verify_in_app_bio_reauth(s, raw_reauth_secret)
        })?;
        if ok && let Ok(mut guard) = self.bio_reauth_permit.lock() {
            *guard = Some((expected_epoch, Instant::now() + Duration::from_secs(30)));
        }
        Ok(ok)
    }

    pub fn revoke_in_app_bio_reauth(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
    ) -> Result<(), MobileError> {
        self.clear_bio_permit();
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::revoke_in_app_bio_reauth(s, master_password_utf8)
        })
    }

    pub fn list_biometric_slots(
        &self,
        expected_epoch: u64,
    ) -> Result<Vec<BiometricSlotView>, MobileError> {
        self.with_unlocked(expected_epoch, vault_ops::list_bio_slots)
    }

    pub fn enroll_biometric_slot(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
        raw_hw_secret: Vec<u8>,
        label: String,
        bypass_totp: bool,
    ) -> Result<String, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::enroll_bio_slot(s, master_password_utf8, raw_hw_secret, &label, bypass_totp)
        })
    }

    pub fn unlock_with_biometric_secret(
        &self,
        slot_id: String,
        raw_hw_secret: Vec<u8>,
    ) -> Result<MobileUnlockOutcome, MobileError> {
        let cfg = self.active_config();
        let (session, bypass_totp) = vault_ops::unlock_bio_slot(&cfg, &slot_id, raw_hw_secret)?;
        let device_id = self.local_state.get_or_create_device_id()?;
        let prev_ver = session.db.schema_version()?;
        let mut migrated_to_v3 = false;
        if prev_ver < SYNC_SCHEMA_VERSION {
            migrate_db_to_v3_sync_schema(&session.db, session.dek(), &device_id)?;
            migrated_to_v3 = true;
        }
        self.finalize_unlock_session(session, migrated_to_v3, None, bypass_totp)
    }

    pub fn revoke_biometric_slot(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
        slot_id: String,
    ) -> Result<(), MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            vault_ops::revoke_bio_slot(s, master_password_utf8, &slot_id)
        })
    }

    // ==================== M2b: ROTATION, 2FA, RECOVERY, SHAMIR, DURESS, PROFILES, PEPPER ====================

    pub fn verify_login_totp(
        &self,
        pending_epoch: u64,
        code_utf8: Vec<u8>,
    ) -> Result<MobileUnlockOutcome, MobileError> {
        let rem = self.local_state.remaining_step2_cooldown_secs(unix_now())?;
        if rem > 0 {
            return Err(MobileError::AuthFailed {
                msg: format!("Too many failed 2FA attempts; retry in {rem}s"),
            });
        }
        let code = secret_utf8(code_utf8)?;
        let pending = {
            let mut guard = self
                .pending_twofa
                .write()
                .map_err(|_| MobileError::Internal {
                    msg: "pending 2FA lock poisoned".into(),
                })?;
            let Some(ref p) = *guard else {
                return Err(MobileError::StaleSession);
            };
            if p.pending_epoch != pending_epoch {
                return Err(MobileError::StaleSession);
            }
            guard.take().ok_or(MobileError::StaleSession)?
        };
        let valid = pending.totp.verify_login_code(&code).unwrap_or(false);
        if !valid {
            let _ = self.local_state.record_step2_failure(unix_now());
            if let Ok(mut guard) = self.pending_twofa.write() {
                *guard = Some(pending);
            }
            return Err(MobileError::AuthFailed {
                msg: "Invalid 6-digit authenticator code".into(),
            });
        }
        let _ = self.local_state.reset_step2_throttle();
        let pq_fp_sha3 = pending.session.keys().signing_fingerprint_v2();
        let legacy_fp = pending.session.pq_fingerprint();
        let epoch = self.replace_session(pending.session)?;
        Ok(MobileUnlockOutcome {
            session_epoch: epoch,
            requires_totp_step2: false,
            pq_fingerprint_sha3: pq_fp_sha3,
            legacy_pq_fingerprint: legacy_fp,
            kdf_memory_warning_kib: pending.kdf_warning,
            migrated_to_v3: pending.migrated_to_v3,
        })
    }

    pub fn twofa_recovery_verify_login(
        &self,
        pending_epoch: u64,
        recovery_code_utf8: Vec<u8>,
    ) -> Result<MobileUnlockOutcome, MobileError> {
        let rem = self.local_state.remaining_step2_cooldown_secs(unix_now())?;
        if rem > 0 {
            return Err(MobileError::AuthFailed {
                msg: format!("Too many failed 2FA attempts; retry in {rem}s"),
            });
        }
        let raw_code = secret_utf8(recovery_code_utf8)?;
        let pending = {
            let mut guard = self
                .pending_twofa
                .write()
                .map_err(|_| MobileError::Internal {
                    msg: "pending 2FA lock poisoned".into(),
                })?;
            let Some(ref p) = *guard else {
                return Err(MobileError::StaleSession);
            };
            if p.pending_epoch != pending_epoch {
                return Err(MobileError::StaleSession);
            }
            guard.take().ok_or(MobileError::StaleSession)?
        };
        let dev = self.local_state.get_or_create_device_id()?;
        let hlc =
            apm_core::sync_delta::Hlc::tick_local(None, (unix_now().max(0) as u64) * 1000, &dev)?
                .to_wire();
        let valid = apm_core::recovery_codes::verify_and_consume_recovery_code(
            &pending.session.db,
            pending.session.dek(),
            &raw_code,
            unix_now(),
            &hlc,
        )?;
        if !valid {
            let _ = self.local_state.record_step2_failure(unix_now());
            if let Ok(mut guard) = self.pending_twofa.write() {
                *guard = Some(pending);
            }
            return Err(MobileError::AuthFailed {
                msg: "Invalid or already used emergency recovery code".into(),
            });
        }
        let _ = self.local_state.reset_step2_throttle();
        let pq_fp_sha3 = pending.session.keys().signing_fingerprint_v2();
        let legacy_fp = pending.session.pq_fingerprint();
        let epoch = self.replace_session(pending.session)?;
        Ok(MobileUnlockOutcome {
            session_epoch: epoch,
            requires_totp_step2: false,
            pq_fingerprint_sha3: pq_fp_sha3,
            legacy_pq_fingerprint: legacy_fp,
            kdf_memory_warning_kib: pending.kdf_warning,
            migrated_to_v3: pending.migrated_to_v3,
        })
    }

    pub fn rotate_master_password(
        &self,
        expected_epoch: u64,
        current_password_utf8: Vec<u8>,
        new_password_utf8: Vec<u8>,
        mode: String,
    ) -> Result<RotationResultView, MobileError> {
        let cfg = self.active_config();
        let profile_id = self.active_profile_id_str();
        self.with_unlocked_mut(expected_epoch, |s| {
            lifecycle_ops::rotate_password(
                &self.app_files_dir,
                &cfg,
                s,
                &self.local_state,
                &profile_id,
                current_password_utf8,
                new_password_utf8,
                &mode,
            )
        })
    }

    pub fn twofa_status(&self, expected_epoch: u64) -> Result<TwofaStatusView, MobileError> {
        self.with_unlocked(expected_epoch, lifecycle_ops::load_twofa_status)
    }

    pub fn twofa_begin_enroll(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
        account_label: String,
    ) -> Result<TwofaEnrollmentBytes, MobileError> {
        let (svc, view) = self.with_unlocked(expected_epoch, |s| {
            lifecycle_ops::begin_twofa_enrollment(s, master_password_utf8, &account_label)
        })?;
        if let Ok(mut guard) = self.pending_totp_enroll.lock() {
            *guard = Some(svc);
        }
        Ok(view)
    }

    pub fn twofa_verify_enable(
        &self,
        expected_epoch: u64,
        code_utf8: Vec<u8>,
    ) -> Result<bool, MobileError> {
        let code = secret_utf8(code_utf8)?;
        let mut svc = self
            .pending_totp_enroll
            .lock()
            .map_err(|_| MobileError::Internal {
                msg: "2FA enrollment lock poisoned".into(),
            })?
            .take()
            .ok_or_else(|| MobileError::InvalidInput {
                msg: "no active 2FA enrollment session".into(),
            })?;
        let ok = self.with_unlocked(expected_epoch, |s| {
            Ok(svc.verify_and_enable(&s.db, s.dek(), &code)?)
        })?;
        if !ok && let Ok(mut guard) = self.pending_totp_enroll.lock() {
            *guard = Some(svc);
        }
        Ok(ok)
    }

    pub fn twofa_cancel_enroll(&self) {
        if let Ok(mut guard) = self.pending_totp_enroll.lock() {
            *guard = None;
        }
    }

    pub fn twofa_disable(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
    ) -> Result<(), MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            lifecycle_ops::disable_twofa(s, master_password_utf8)
        })
    }

    pub fn confirm_twofa_downgrade(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
        accept: bool,
    ) -> Result<(), MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            lifecycle_ops::confirm_twofa_downgrade(s, master_password_utf8, accept)
        })
    }

    pub fn twofa_recovery_status(
        &self,
        expected_epoch: u64,
    ) -> Result<RecoveryCodeStatusView, MobileError> {
        self.with_unlocked(expected_epoch, lifecycle_ops::load_recovery_code_status)
    }

    pub fn twofa_recovery_generate(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
        count: u8,
    ) -> Result<GeneratedRecoveryCodesBytes, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            lifecycle_ops::generate_emergency_codes(
                s,
                &self.local_state,
                master_password_utf8,
                count,
            )
        })
    }

    pub fn twofa_recovery_revoke(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
    ) -> Result<(), MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            lifecycle_ops::revoke_emergency_codes(s, &self.local_state, master_password_utf8)
        })
    }

    pub fn recovery_has_slot(&self) -> bool {
        lifecycle_ops::has_shamir_slot(&self.active_config())
    }

    pub fn recovery_status(&self, expected_epoch: u64) -> Result<ShamirStatusView, MobileError> {
        self.with_unlocked(expected_epoch, lifecycle_ops::load_shamir_status)
    }

    pub fn recovery_generate_kit(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
        threshold: u8,
        total_shares: u8,
    ) -> Result<GeneratedShamirKitBytes, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            lifecycle_ops::create_shamir_kit(s, master_password_utf8, threshold, total_shares)
        })
    }

    pub fn recovery_revoke_kit(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
    ) -> Result<bool, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            lifecycle_ops::revoke_shamir_kit(s, master_password_utf8)
        })
    }

    pub fn unlock_with_shamir(
        &self,
        shares_utf8: Vec<Vec<u8>>,
        optional_new_pw_utf8: Option<Vec<u8>>,
    ) -> Result<MobileUnlockOutcome, MobileError> {
        let cfg = self.active_config();
        let session =
            lifecycle_ops::shamir_unlock_optional_reset(&cfg, shares_utf8, optional_new_pw_utf8)?;
        let pq_fp_sha3 = session.keys().signing_fingerprint_v2();
        let legacy_fp = session.pq_fingerprint();
        let epoch = self.replace_session(session)?;
        Ok(MobileUnlockOutcome {
            session_epoch: epoch,
            requires_totp_step2: false,
            pq_fingerprint_sha3: pq_fp_sha3,
            legacy_pq_fingerprint: legacy_fp,
            kdf_memory_warning_kib: None,
            migrated_to_v3: false,
        })
    }

    pub fn duress_status(&self, expected_epoch: u64) -> Result<bool, MobileError> {
        let cfg = self.active_config();
        self.with_unlocked(expected_epoch, |s| {
            Ok(lifecycle_ops::duress_is_configured_safe(&cfg, s))
        })
    }

    pub fn configure_duress(
        &self,
        expected_epoch: u64,
        current_password_utf8: Vec<u8>,
        duress_password_utf8: Vec<u8>,
        seed_realistic: bool,
    ) -> Result<(), MobileError> {
        let cfg = self.active_config();
        self.with_unlocked(expected_epoch, |s| {
            lifecycle_ops::set_duress_password(
                &cfg,
                s,
                &self.local_state,
                current_password_utf8,
                duress_password_utf8,
                seed_realistic,
            )
        })
    }

    pub fn disable_duress(
        &self,
        expected_epoch: u64,
        current_password_utf8: Vec<u8>,
    ) -> Result<(), MobileError> {
        let cfg = self.active_config();
        self.with_unlocked(expected_epoch, |s| {
            lifecycle_ops::remove_duress_password(&cfg, s, current_password_utf8)
        })
    }

    pub fn list_profiles(&self) -> Vec<ProfileSummaryView> {
        let active_id = self.active_profile_id_str();
        let is_duress = self
            .session
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|a| a.session.is_duress))
            .unwrap_or(false);
        lifecycle_ops::list_profiles_view(&self.app_files_dir, &active_id, is_duress)
    }

    pub fn create_profile(
        &self,
        name: String,
        color_hex: String,
    ) -> Result<ProfileSummaryView, MobileError> {
        lifecycle_ops::create_profile_entry(&self.app_files_dir, &name, &color_hex)
    }

    pub fn switch_profile(&self, profile_id: String) -> Result<(), MobileError> {
        let profiles = lifecycle_ops::list_profiles_view(
            &self.app_files_dir,
            &self.active_profile_id_str(),
            false,
        );
        if !profiles.iter().any(|p| p.profile_id == profile_id) {
            return Err(MobileError::NotFound {
                msg: "profile not found".into(),
            });
        }
        self.lock_vault();
        if let Ok(mut guard) = self.active_profile_id.write() {
            *guard = profile_id;
        }
        Ok(())
    }

    pub fn rename_profile(
        &self,
        expected_epoch: u64,
        profile_id: String,
        new_name: String,
    ) -> Result<(), MobileError> {
        self.with_unlocked(expected_epoch, |_| {
            lifecycle_ops::rename_profile_entry(&self.app_files_dir, &profile_id, &new_name)
        })
    }

    pub fn delete_profile(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
        profile_id: String,
        confirm_name: String,
    ) -> Result<(), MobileError> {
        let active_id = self.active_profile_id_str();
        self.with_unlocked(expected_epoch, |s| {
            lifecycle_ops::delete_profile_entry(
                &self.app_files_dir,
                &active_id,
                s,
                master_password_utf8,
                &profile_id,
                &confirm_name,
            )
        })
    }

    pub fn export_pepper_key(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
        dest_path: String,
    ) -> Result<(), MobileError> {
        let bio_ok = master_password_utf8.is_empty() && self.take_valid_bio_permit(expected_epoch);
        let cfg = self.active_config();
        self.with_unlocked(expected_epoch, |s| {
            lifecycle_ops::export_pepper_file(&cfg, s, master_password_utf8, bio_ok, &dest_path)
        })
    }

    // ==================== M3: SYSTEM AUTOFILL & RUST-VERIFIED ALLOWLIST ====================

    pub fn match_autofill_target(
        &self,
        expected_epoch: u64,
        request: AutofillTargetRequest,
    ) -> Result<AutofillMatchResult, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            autofill_ops::match_target(&self.app_files_dir, s, &self.local_state, &request)
        })
    }

    pub fn autofill_reveal_login(
        &self,
        expected_epoch: u64,
        password_id: i64,
    ) -> Result<AutofillRevealBytes, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            autofill_ops::reveal_login(s, &self.local_state, password_id)
        })
    }

    pub fn list_autofill_exclusions(
        &self,
        expected_epoch: u64,
    ) -> Result<Vec<String>, MobileError> {
        self.with_unlocked(expected_epoch, |_| {
            Ok(self.local_state.list_autofill_exclusions()?)
        })
    }

    pub fn set_autofill_exclusion(
        &self,
        expected_epoch: u64,
        entry: String,
        excluded: bool,
    ) -> Result<(), MobileError> {
        self.with_unlocked(expected_epoch, |_| {
            self.local_state
                .set_autofill_exclusion(&entry, excluded, unix_now())?;
            Ok(())
        })
    }

    pub fn list_custom_trusted_browsers(
        &self,
        expected_epoch: u64,
    ) -> Result<Vec<CustomTrustedBrowserView>, MobileError> {
        self.with_unlocked(expected_epoch, |_| {
            autofill_ops::list_custom_browsers(&self.local_state)
        })
    }

    pub fn add_custom_trusted_browser(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
        package_name: String,
        cert_sha256: String,
    ) -> Result<(), MobileError> {
        let bio_ok = master_password_utf8.is_empty() && self.take_valid_bio_permit(expected_epoch);
        self.with_unlocked(expected_epoch, |s| {
            autofill_ops::add_custom_browser(
                s,
                &self.local_state,
                master_password_utf8,
                bio_ok,
                &package_name,
                &cert_sha256,
            )
        })
    }

    // ==================== M4: ZERO-CLOUD LAN P2P SYNC & 1-WAY `.pqbak` ====================

    pub fn get_sync_overview(&self, expected_epoch: u64) -> Result<SyncOverviewView, MobileError> {
        let profile_id = self.active_profile_id_str();
        self.with_unlocked(expected_epoch, |s| {
            sync_ops::get_sync_overview(s, &self.local_state, &profile_id)
        })
    }

    pub fn list_paired_devices(
        &self,
        expected_epoch: u64,
    ) -> Result<Vec<PairedDeviceView>, MobileError> {
        let profile_id = self.active_profile_id_str();
        self.with_unlocked(expected_epoch, |s| {
            sync_ops::list_paired_devices_view(s, &self.local_state, &profile_id)
        })
    }

    pub fn revoke_paired_device(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
        device_id: String,
    ) -> Result<bool, MobileError> {
        let bio_ok = master_password_utf8.is_empty() && self.take_valid_bio_permit(expected_epoch);
        self.with_unlocked(expected_epoch, |s| {
            sync_ops::revoke_paired_device(
                s,
                &self.local_state,
                master_password_utf8,
                bio_ok,
                &device_id,
            )
        })
    }

    pub fn bootstrap_profile_from_lan_qr(
        &self,
        qr_json: String,
        device_label: String,
        profile_name: String,
    ) -> Result<BootstrapResultView, MobileError> {
        let rt = self.lazy_runtime()?;
        self.with_sync_cancel(|cancel| {
            sync_ops::bootstrap_profile_from_lan_qr(
                &self.app_files_dir,
                &self.local_state,
                rt,
                &qr_json,
                &device_label,
                &profile_name,
                cancel,
            )
        })
    }

    pub fn commit_bootstrap(
        &self,
        staging_id: String,
        master_password_utf8: Vec<u8>,
    ) -> Result<MobileUnlockOutcome, MobileError> {
        let (profile_id, session) = sync_ops::commit_bootstrap(
            &self.app_files_dir,
            &self.local_state,
            &staging_id,
            master_password_utf8,
        )?;
        if let Ok(mut g) = self.active_profile_id.write() {
            *g = profile_id;
        }
        let pq_fp_sha3 = session.keys().signing_fingerprint_v2();
        let legacy_fp = session.pq_fingerprint();
        let epoch = self.replace_session(session)?;
        Ok(MobileUnlockOutcome {
            session_epoch: epoch,
            requires_totp_step2: false,
            pq_fingerprint_sha3: pq_fp_sha3,
            legacy_pq_fingerprint: legacy_fp,
            kdf_memory_warning_kib: None,
            migrated_to_v3: false,
        })
    }

    pub fn discard_bootstrap(&self, staging_id: String) -> Result<(), MobileError> {
        sync_ops::discard_bootstrap(&self.app_files_dir, &staging_id)
    }

    pub fn sync_lan_p2p(
        &self,
        expected_epoch: u64,
        qr_json: String,
    ) -> Result<SyncSummary, MobileError> {
        let profile_id = self.active_profile_id_str();
        // Clone session and drop `RwLock` read guard BEFORE network I/O so `lock_vault()` is instant.
        let detached = self.with_unlocked(expected_epoch, |s| Ok(s.detached_clone()?))?;
        let rt = self.lazy_runtime()?;
        self.with_sync_cancel(|cancel| {
            sync_ops::sync_lan_p2p(
                &self.app_files_dir,
                &detached,
                &self.local_state,
                rt,
                &profile_id,
                &qr_json,
                cancel,
            )
        })
    }

    pub fn sync_lan_p2p_paired(
        &self,
        expected_epoch: u64,
        peer_device_id: String,
        host: String,
        port: u16,
    ) -> Result<SyncSummary, MobileError> {
        let profile_id = self.active_profile_id_str();
        let detached = self.with_unlocked(expected_epoch, |s| Ok(s.detached_clone()?))?;
        let rt = self.lazy_runtime()?;
        self.with_sync_cancel(|cancel| {
            sync_ops::sync_lan_p2p_paired(
                &self.app_files_dir,
                &detached,
                &self.local_state,
                rt,
                &profile_id,
                &peer_device_id,
                &host,
                port,
                cancel,
            )
        })
    }

    pub fn export_pqbak_file(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
        dest_path: String,
    ) -> Result<u64, MobileError> {
        let bio_ok = master_password_utf8.is_empty() && self.take_valid_bio_permit(expected_epoch);
        self.with_unlocked(expected_epoch, |s| {
            sync_ops::export_pqbak_file(s, master_password_utf8, bio_ok, &dest_path)
        })
    }

    pub fn import_pqbak_file(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
        src_path: String,
    ) -> Result<PqbakMergeResult, MobileError> {
        let cfg = self.active_config();
        self.with_unlocked(expected_epoch, |s| {
            sync_ops::import_pqbak_file(&cfg, s, master_password_utf8, &src_path)
        })
    }

    pub fn restore_profile_from_pqbak(
        &self,
        src_path: String,
        optional_pepper_path: Option<String>,
        profile_name: String,
        allow_gdrive_archive: bool,
    ) -> Result<PqbakMergeResult, MobileError> {
        sync_ops::restore_profile_from_pqbak(
            &self.app_files_dir,
            &src_path,
            optional_pepper_path,
            &profile_name,
            allow_gdrive_archive,
        )
    }

    // ==================== PHASE 5A: QUANTUM SAFE (`.nksafe`) MOBILE ====================

    pub fn qsafe_list_registered(
        &self,
        expected_epoch: u64,
    ) -> Result<Vec<QsafeSummaryView>, MobileError> {
        let safes = self
            .unlocked_safes
            .read()
            .map_err(|_| MobileError::Internal {
                msg: "qsafe lock poisoned".into(),
            })?;
        self.with_unlocked(expected_epoch, |s| qsafe_ops::list_registered(s, &safes))
    }

    pub fn qsafe_register_local(
        &self,
        expected_epoch: u64,
        root_path: String,
        label_override: Option<String>,
    ) -> Result<QsafeSummaryView, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            qsafe_ops::register_local(s, &root_path, label_override)
        })
    }

    pub fn qsafe_remove_registered(
        &self,
        expected_epoch: u64,
        safe_id: String,
    ) -> Result<bool, MobileError> {
        self.qsafe_lock(safe_id.clone());
        self.with_unlocked(expected_epoch, |s| {
            qsafe_ops::remove_registered(s, &safe_id)
        })
    }

    pub fn qsafe_create_local(
        &self,
        expected_epoch: u64,
        root_path: String,
        label: String,
        safe_password_utf8: Vec<u8>,
        mode: String,
        pad_small_files: bool,
    ) -> Result<QsafeUnlockOutcome, MobileError> {
        let (handle, outcome) = self.with_unlocked(expected_epoch, |s| {
            qsafe_ops::create_local(
                s,
                &self.local_state,
                &root_path,
                &label,
                safe_password_utf8,
                &mode,
                pad_small_files,
            )
        })?;
        if let Ok(mut map) = self.unlocked_safes.write() {
            map.insert(outcome.safe_id.clone(), Arc::new(Mutex::new(handle)));
        }
        Ok(outcome)
    }

    pub fn qsafe_unlock(
        &self,
        expected_epoch: u64,
        safe_id: String,
        safe_password_utf8: Vec<u8>,
    ) -> Result<QsafeUnlockOutcome, MobileError> {
        let (handle, outcome) = self.with_unlocked(expected_epoch, |s| {
            qsafe_ops::unlock_registered(s, &self.local_state, &safe_id, safe_password_utf8)
        })?;
        if let Ok(mut map) = self.unlocked_safes.write() {
            map.insert(outcome.safe_id.clone(), Arc::new(Mutex::new(handle)));
        }
        Ok(outcome)
    }

    pub fn qsafe_unlock_from_saf(
        &self,
        expected_epoch: u64,
        tree_uri: String,
        fds: Vec<SafeFdEntry>,
        safe_password_utf8: Vec<u8>,
    ) -> Result<QsafeUnlockOutcome, MobileError> {
        let (handle, outcome) = self.with_unlocked(expected_epoch, |s| {
            qsafe_ops::unlock_from_saf(s, &self.local_state, &tree_uri, fds, safe_password_utf8)
        })?;
        if let Ok(mut map) = self.unlocked_safes.write() {
            map.insert(outcome.safe_id.clone(), Arc::new(Mutex::new(handle)));
        }
        Ok(outcome)
    }

    pub fn qsafe_lock(&self, safe_id: String) {
        if let Ok(mut map) = self.unlocked_safes.write() {
            map.remove(safe_id.trim());
        }
    }

    pub fn qsafe_lock_all(&self) {
        if let Ok(mut map) = self.unlocked_safes.write() {
            map.clear();
        }
    }

    pub fn qsafe_list_entries(
        &self,
        expected_epoch: u64,
        safe_id: String,
        parent_id: Option<String>,
    ) -> Result<Vec<QsafeEntryView>, MobileError> {
        let safe_arc = self.with_unlocked(expected_epoch, |_| {
            let map = self
                .unlocked_safes
                .read()
                .map_err(|_| MobileError::Internal {
                    msg: "qsafe lock poisoned".into(),
                })?;
            map.get(safe_id.trim())
                .cloned()
                .ok_or(MobileError::VaultLocked)
        })?;
        let guard = safe_arc.lock().map_err(|_| MobileError::Internal {
            msg: "qsafe entry lock poisoned".into(),
        })?;
        Ok(qsafe_ops::list_entries(&guard.safe, parent_id))
    }

    pub fn qsafe_read_range(
        &self,
        expected_epoch: u64,
        safe_id: String,
        entry_id: String,
        start: u64,
        end_inclusive: u64,
    ) -> Result<Vec<u8>, MobileError> {
        let safe_arc = self.with_unlocked(expected_epoch, |_| {
            let map = self
                .unlocked_safes
                .read()
                .map_err(|_| MobileError::Internal {
                    msg: "qsafe lock poisoned".into(),
                })?;
            map.get(safe_id.trim())
                .cloned()
                .ok_or(MobileError::VaultLocked)
        })?;
        let guard = safe_arc.lock().map_err(|_| MobileError::Internal {
            msg: "qsafe entry lock poisoned".into(),
        })?;
        qsafe_ops::read_range(&guard, &entry_id, start, end_inclusive)
    }

    pub fn qsafe_preview_text(
        &self,
        expected_epoch: u64,
        safe_id: String,
        entry_id: String,
    ) -> Result<QsafeTextPreviewView, MobileError> {
        let safe_arc = self.with_unlocked(expected_epoch, |_| {
            let map = self
                .unlocked_safes
                .read()
                .map_err(|_| MobileError::Internal {
                    msg: "qsafe lock poisoned".into(),
                })?;
            map.get(safe_id.trim())
                .cloned()
                .ok_or(MobileError::VaultLocked)
        })?;
        let guard = safe_arc.lock().map_err(|_| MobileError::Internal {
            msg: "qsafe entry lock poisoned".into(),
        })?;
        qsafe_ops::preview_text(&guard.safe, &entry_id)
    }

    pub fn qsafe_preview_hex(
        &self,
        expected_epoch: u64,
        safe_id: String,
        entry_id: String,
    ) -> Result<QsafeBinaryPeekView, MobileError> {
        let safe_arc = self.with_unlocked(expected_epoch, |_| {
            let map = self
                .unlocked_safes
                .read()
                .map_err(|_| MobileError::Internal {
                    msg: "qsafe lock poisoned".into(),
                })?;
            map.get(safe_id.trim())
                .cloned()
                .ok_or(MobileError::VaultLocked)
        })?;
        let guard = safe_arc.lock().map_err(|_| MobileError::Internal {
            msg: "qsafe entry lock poisoned".into(),
        })?;
        qsafe_ops::preview_hex(&guard.safe, &entry_id)
    }

    pub fn qsafe_encrypt_file(
        &self,
        expected_epoch: u64,
        safe_id: String,
        src_path: String,
        parent_id: Option<String>,
        no_copy: bool,
    ) -> Result<u32, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            let map = self
                .unlocked_safes
                .read()
                .map_err(|_| MobileError::Internal {
                    msg: "qsafe lock poisoned".into(),
                })?;
            let safe_arc = map
                .get(safe_id.trim())
                .cloned()
                .ok_or(MobileError::VaultLocked)?;
            drop(map);
            let mut guard = safe_arc.lock().map_err(|_| MobileError::Internal {
                msg: "qsafe entry lock poisoned".into(),
            })?;
            qsafe_ops::encrypt_single_file(
                s,
                &self.local_state,
                &mut guard.safe,
                &src_path,
                parent_id,
                no_copy,
            )
        })
    }

    pub fn qsafe_export_entry(
        &self,
        expected_epoch: u64,
        safe_id: String,
        entry_id: String,
        dest_dir: String,
    ) -> Result<u32, MobileError> {
        let safe_arc = self.with_unlocked(expected_epoch, |_| {
            let map = self
                .unlocked_safes
                .read()
                .map_err(|_| MobileError::Internal {
                    msg: "qsafe lock poisoned".into(),
                })?;
            map.get(safe_id.trim())
                .cloned()
                .ok_or(MobileError::VaultLocked)
        })?;
        let guard = safe_arc.lock().map_err(|_| MobileError::Internal {
            msg: "qsafe entry lock poisoned".into(),
        })?;
        qsafe_ops::export_single_entry(&guard.safe, &entry_id, &dest_dir)
    }

    pub fn qsafe_set_no_copy(
        &self,
        expected_epoch: u64,
        safe_id: String,
        entry_id: String,
        no_copy: bool,
    ) -> Result<(), MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            let map = self
                .unlocked_safes
                .read()
                .map_err(|_| MobileError::Internal {
                    msg: "qsafe lock poisoned".into(),
                })?;
            let safe_arc = map
                .get(safe_id.trim())
                .cloned()
                .ok_or(MobileError::VaultLocked)?;
            drop(map);
            let mut guard = safe_arc.lock().map_err(|_| MobileError::Internal {
                msg: "qsafe entry lock poisoned".into(),
            })?;
            qsafe_ops::update_entry_no_copy(
                s,
                &self.local_state,
                &mut guard.safe,
                &entry_id,
                no_copy,
            )
        })
    }

    pub fn qsafe_verify_integrity(
        &self,
        expected_epoch: u64,
        safe_id: String,
        deep_chunk_check: bool,
    ) -> Result<QsafeIntegrityView, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            let map = self
                .unlocked_safes
                .read()
                .map_err(|_| MobileError::Internal {
                    msg: "qsafe lock poisoned".into(),
                })?;
            let safe_arc = map
                .get(safe_id.trim())
                .cloned()
                .ok_or(MobileError::VaultLocked)?;
            drop(map);
            let guard = safe_arc.lock().map_err(|_| MobileError::Internal {
                msg: "qsafe entry lock poisoned".into(),
            })?;
            qsafe_ops::check_integrity(s, &guard.safe, deep_chunk_check)
        })
    }

    // ==================== PHASE 5B: GLOBAL SECURE SHARE RELAY ADMIN ====================

    pub fn share_status(&self, expected_epoch: u64) -> Result<ShareStatusView, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            share_ops::get_share_status(s, &self.net_guard)
        })
    }

    pub fn share_set_relay_url(
        &self,
        expected_epoch: u64,
        relay_url: String,
    ) -> Result<String, MobileError> {
        self.with_unlocked(expected_epoch, |s| share_ops::set_relay_url(s, &relay_url))
    }

    pub fn share_create(
        &self,
        expected_epoch: u64,
        title: String,
        secret_utf8: Vec<u8>,
        ttl_secs: u64,
        max_views: u32,
    ) -> Result<CreatedShareResultBytes, MobileError> {
        let detached = self.with_unlocked(expected_epoch, |s| Ok(s.detached_clone()?))?;
        let rt = self.lazy_runtime()?;
        share_ops::create_share(
            &detached,
            &self.local_state,
            &self.net_guard,
            rt,
            &title,
            secret_utf8,
            ttl_secs,
            max_views,
        )
    }

    pub fn share_list(&self, expected_epoch: u64) -> Result<Vec<ShareEntryView>, MobileError> {
        self.with_unlocked(expected_epoch, share_ops::list_shares)
    }

    pub fn share_extend(
        &self,
        expected_epoch: u64,
        share_id: String,
        extra_secs: u64,
    ) -> Result<i64, MobileError> {
        let detached = self.with_unlocked(expected_epoch, |s| Ok(s.detached_clone()?))?;
        let rt = self.lazy_runtime()?;
        share_ops::extend_share(
            &detached,
            &self.local_state,
            &self.net_guard,
            rt,
            &share_id,
            extra_secs,
        )
    }

    pub fn share_regenerate_otp(
        &self,
        expected_epoch: u64,
        share_id: String,
    ) -> Result<RotatedOtpBytes, MobileError> {
        let detached = self.with_unlocked(expected_epoch, |s| Ok(s.detached_clone()?))?;
        let rt = self.lazy_runtime()?;
        share_ops::regenerate_otp(&detached, &self.local_state, &self.net_guard, rt, &share_id)
    }

    pub fn share_revoke(&self, expected_epoch: u64, share_id: String) -> Result<bool, MobileError> {
        let detached = self.with_unlocked(expected_epoch, |s| Ok(s.detached_clone()?))?;
        let rt = self.lazy_runtime()?;
        share_ops::revoke_share(&detached, &self.local_state, &self.net_guard, rt, &share_id)
    }

    pub fn share_revoke_all(&self, expected_epoch: u64) -> Result<u32, MobileError> {
        let detached = self.with_unlocked(expected_epoch, |s| Ok(s.detached_clone()?))?;
        let rt = self.lazy_runtime()?;
        share_ops::revoke_all_shares(&detached, &self.local_state, &self.net_guard, rt)
    }

    pub fn share_clear_history(&self, expected_epoch: u64) -> Result<u32, MobileError> {
        self.with_unlocked(expected_epoch, share_ops::clear_share_history)
    }

    // ==================== DUAL-MODE QUICK GLOBAL SHARE TUNNEL (`Phase 3`) ====================

    pub fn quick_share_start(
        &self,
        expected_epoch: u64,
        config: QuickShareConfigInput,
    ) -> Result<QuickShareStartedBytes, MobileError> {
        let detached = self.with_unlocked(expected_epoch, |s| Ok(s.detached_clone()?))?;
        let rt = self.lazy_runtime()?;
        let mut qguard = self.quick_share.lock().map_err(|_| MobileError::Internal {
            msg: "quick share lock poisoned".into(),
        })?;
        tunnel_ops::start_quick_share(
            &detached,
            &self.local_state,
            &self.net_guard,
            rt,
            &mut qguard,
            config,
        )
    }

    pub fn quick_share_status(&self) -> QuickShareStatusView {
        let Ok(mut qguard) = self.quick_share.lock() else {
            return QuickShareStatusView {
                state: "error".into(),
                session_id: String::new(),
                link_expires_at_unix: 0,
                otp_expires_at_unix: 0,
                views_remaining: 0,
                max_views: 0,
                item_count: 0,
                stop_on_vault_lock: false,
                last_error: "quick share lock poisoned".into(),
            };
        };
        tunnel_ops::get_quick_share_status(&mut qguard)
    }

    pub fn quick_share_rotate_otp(
        &self,
        expected_epoch: u64,
    ) -> Result<RotatedOtpBytes, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            let mut qguard = self.quick_share.lock().map_err(|_| MobileError::Internal {
                msg: "quick share lock poisoned".into(),
            })?;
            tunnel_ops::rotate_quick_share_otp(s, &mut qguard)
        })
    }

    pub fn quick_share_stop(&self, reason: String) -> Result<bool, MobileError> {
        let rt = self.lazy_runtime()?;
        let mut qguard = self.quick_share.lock().map_err(|_| MobileError::Internal {
            msg: "quick share lock poisoned".into(),
        })?;
        let stopped = tunnel_ops::stop_quick_share(rt, &mut qguard, &reason);
        // Best-effort flush if vault is currently unlocked.
        if let Ok(sguard) = self.session.read()
            && let Some(ref active) = *sguard
        {
            let _ = tunnel_ops::flush_pending_logs_to_db(&active.session, &mut qguard);
        }
        Ok(stopped)
    }

    pub fn quick_share_list_logs(
        &self,
        expected_epoch: u64,
        filter: String,
    ) -> Result<Vec<TunnelLogEntryView>, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            let mut qguard = self.quick_share.lock().map_err(|_| MobileError::Internal {
                msg: "quick share lock poisoned".into(),
            })?;
            tunnel_ops::list_logs(s, &mut qguard, &filter)
        })
    }

    pub fn quick_share_clear_logs(&self, expected_epoch: u64) -> Result<u32, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            let mut qguard = self.quick_share.lock().map_err(|_| MobileError::Internal {
                msg: "quick share lock poisoned".into(),
            })?;
            tunnel_ops::clear_logs(s, &mut qguard)
        })
    }

    pub fn encode_share_qr_matrix(
        &self,
        content_utf8: Vec<u8>,
    ) -> Result<QrMatrixView, MobileError> {
        tunnel_ops::encode_qr_matrix(content_utf8)
    }

    // ==================== PHASE 5C: WRITE-ONCE SYNCTHING AUTO-SYNC ====================

    pub fn sync_syncthing_set_dir(
        &self,
        expected_epoch: u64,
        folder_path: String,
    ) -> Result<String, MobileError> {
        self.with_unlocked(expected_epoch, |s| syncthing_ops::set_dir(s, &folder_path))
    }

    pub fn sync_syncthing_status(
        &self,
        expected_epoch: u64,
    ) -> Result<SyncthingStatusView, MobileError> {
        let profile_id = self.active_profile_id_str();
        self.with_unlocked(expected_epoch, |s| {
            syncthing_ops::get_status(s, &self.local_state, &profile_id)
        })
    }

    pub fn sync_syncthing_sync_now(
        &self,
        expected_epoch: u64,
    ) -> Result<SyncthingSyncResult, MobileError> {
        let profile_id = self.active_profile_id_str();
        let cfg = self.active_config();
        self.with_unlocked(expected_epoch, |s| {
            syncthing_ops::sync_now(&cfg, s, &self.local_state, &profile_id)
        })
    }

    pub fn sync_merge_peer_pqbak_path(
        &self,
        expected_epoch: u64,
        expected_profile_id: String,
        peer_file_path: String,
    ) -> Result<PqbakMergeResult, MobileError> {
        let cfg = self.active_config();
        self.with_unlocked(expected_epoch, |s| {
            syncthing_ops::merge_peer_pqbak_path(
                &cfg,
                s,
                &expected_profile_id,
                &peer_file_path,
                true,
            )
        })
    }

    // ==================== PHASE 5D: DEFERRED UTILITIES ====================

    pub fn import_existing_profile(
        &self,
        db_path: String,
        pepper_path: String,
        profile_name: String,
    ) -> Result<ProfileSummaryView, MobileError> {
        utilities_ops::import_existing_profile(
            &self.app_files_dir,
            &db_path,
            &pepper_path,
            &profile_name,
        )
    }

    pub fn create_local_backup(
        &self,
        expected_epoch: u64,
        dest_path: String,
    ) -> Result<LocalBackupResult, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            utilities_ops::create_local_backup(s, &dest_path)
        })
    }

    pub fn rewrite_note_offline(
        &self,
        text_utf8: Vec<u8>,
        style: String,
    ) -> Result<OfflineNotePolishView, MobileError> {
        utilities_ops::rewrite_note_offline(text_utf8, &style)
    }

    pub fn analyze_password_offline(&self, candidate_utf8: Vec<u8>) -> OfflinePasswordAdviceView {
        utilities_ops::analyze_password_offline(candidate_utf8)
    }

    pub fn suggest_passwords_offline(&self, count: u8) -> Result<Vec<Vec<u8>>, MobileError> {
        utilities_ops::suggest_passwords_offline(count)
    }

    pub fn security_audit_offline(
        &self,
        expected_epoch: u64,
    ) -> Result<OfflineSecurityAuditView, MobileError> {
        self.with_unlocked(expected_epoch, utilities_ops::security_audit_offline)
    }

    pub fn list_crash_reports(&self) -> Result<Vec<CrashReportView>, MobileError> {
        utilities_ops::list_crashes(&self.active_config())
    }

    pub fn record_frontend_crash_report(
        &self,
        location: String,
        message: String,
        details: String,
    ) -> Result<CrashReportView, MobileError> {
        utilities_ops::record_frontend_crash(&self.active_config(), &location, &message, &details)
    }

    pub fn clear_crash_reports(&self) -> Result<u32, MobileError> {
        utilities_ops::clear_crashes(&self.active_config())
    }

    pub fn verify_release_update(
        &self,
        manifest_json: String,
        sig_b64: String,
        pinned_ed25519_pk_b64: String,
        current_version_code: u64,
        min_version_code: u64,
    ) -> Result<UpdateVerifyResult, MobileError> {
        utilities_ops::verify_release_update(
            &manifest_json,
            &sig_b64,
            &pinned_ed25519_pk_b64,
            current_version_code,
            min_version_code,
        )
    }

    pub fn update_browser_allowlist(
        &self,
        signed_json: String,
        sig_b64: String,
        pinned_ed25519_pk_b64: String,
    ) -> Result<u32, MobileError> {
        utilities_ops::update_browser_allowlist(
            &self.app_files_dir,
            &signed_json,
            &sig_b64,
            &pinned_ed25519_pk_b64,
        )
    }

    // ==================== WAVE 4-5: EXPORT/DECRYPT (`#6`), BEHAVIOR (`#7`), UPDATER (`#10`) ====================

    pub fn export_vault_encrypted(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
        file_password_utf8: Vec<u8>,
        format: String,
        selection: ExportSelectionInput,
    ) -> Result<ExportBytesResult, MobileError> {
        let cache_dir = self.app_files_dir.join("export_tmp");
        self.with_unlocked(expected_epoch, |s| {
            export_ops::export_vault_encrypted_bytes(
                s,
                &cache_dir,
                master_password_utf8,
                file_password_utf8,
                &format,
                selection,
            )
        })
    }

    pub fn decrypt_export_preview(
        &self,
        encrypted_bytes: Vec<u8>,
        file_password_utf8: Vec<u8>,
    ) -> Result<DecryptExportPreview, MobileError> {
        let guard = self.session.read().map_err(|_| MobileError::Internal {
            msg: "session read lock poisoned".into(),
        })?;
        let sess_opt = guard.as_ref().map(|a| &a.session);
        export_ops::decrypt_export_bytes(sess_opt, encrypted_bytes, file_password_utf8)
    }

    pub fn behavior_status(&self, expected_epoch: u64) -> Result<BehaviorStatusView, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            let bguard = self.behavioral.lock().map_err(|_| MobileError::Internal {
                msg: "behavioral lock poisoned".into(),
            })?;
            let Some(rt) = bguard.as_ref() else {
                return Err(MobileError::VaultLocked);
            };
            Ok(behavior_ops::get_status(s, rt))
        })
    }

    pub fn behavior_set_mode(
        &self,
        expected_epoch: u64,
        mode: String,
        master_password_utf8: Vec<u8>,
    ) -> Result<BehaviorStatusView, MobileError> {
        let bio_ok = master_password_utf8.is_empty() && self.take_valid_bio_permit(expected_epoch);
        self.with_unlocked(expected_epoch, |s| {
            let mut bguard = self.behavioral.lock().map_err(|_| MobileError::Internal {
                msg: "behavioral lock poisoned".into(),
            })?;
            let Some(rt) = bguard.as_mut() else {
                return Err(MobileError::VaultLocked);
            };
            behavior_ops::set_mode(s, rt, &mode, master_password_utf8, bio_ok)
        })
    }

    pub fn behavior_record_window(
        &self,
        expected_epoch: u64,
        window: BehaviorWindowInput,
    ) -> Result<BehaviorDecisionView, MobileError> {
        let decision = self.with_unlocked(expected_epoch, |s| {
            let mut bguard = self.behavioral.lock().map_err(|_| MobileError::Internal {
                msg: "behavioral lock poisoned".into(),
            })?;
            let Some(rt) = bguard.as_mut() else {
                return Err(MobileError::VaultLocked);
            };
            behavior_ops::record_window(s, rt, window)
        })?;
        if decision.action == "lock" {
            self.lock_vault();
        }
        Ok(decision)
    }

    pub fn behavior_record_secret_access(
        &self,
        expected_epoch: u64,
        item_id: i64,
    ) -> Result<(), MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            let mut bguard = self.behavioral.lock().map_err(|_| MobileError::Internal {
                msg: "behavioral lock poisoned".into(),
            })?;
            if let Some(rt) = bguard.as_mut() {
                behavior_ops::record_secret_access(s, rt, item_id);
            }
            Ok(())
        })
    }

    pub fn behavior_resolve_stepup(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
    ) -> Result<BehaviorStatusView, MobileError> {
        let bio_ok = master_password_utf8.is_empty() && self.take_valid_bio_permit(expected_epoch);
        self.with_unlocked(expected_epoch, |s| {
            let mut bguard = self.behavioral.lock().map_err(|_| MobileError::Internal {
                msg: "behavioral lock poisoned".into(),
            })?;
            let Some(rt) = bguard.as_mut() else {
                return Err(MobileError::VaultLocked);
            };
            behavior_ops::resolve_stepup(s, rt, master_password_utf8, bio_ok)
        })
    }

    pub fn behavior_reset_profile(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
    ) -> Result<BehaviorStatusView, MobileError> {
        let bio_ok = master_password_utf8.is_empty() && self.take_valid_bio_permit(expected_epoch);
        self.with_unlocked(expected_epoch, |s| {
            let mut bguard = self.behavioral.lock().map_err(|_| MobileError::Internal {
                msg: "behavioral lock poisoned".into(),
            })?;
            let Some(rt) = bguard.as_mut() else {
                return Err(MobileError::VaultLocked);
            };
            behavior_ops::reset_profile(s, rt, master_password_utf8, bio_ok)
        })
    }

    pub fn check_github_mobile_update(
        &self,
        current_version_code: u64,
        pinned_ed25519_pk_b64: String,
    ) -> Result<RemoteUpdateCheckView, MobileError> {
        let rt = self.lazy_runtime()?;
        utilities_ops::check_github_mobile_update(
            &self.net_guard,
            &self.local_state,
            rt,
            current_version_code,
            &pinned_ed25519_pk_b64,
        )
    }

    pub fn download_and_verify_update_apk(
        &self,
        download_url: String,
        expected_sha256: String,
        dest_path: String,
    ) -> Result<u64, MobileError> {
        let rt = self.lazy_runtime()?;
        utilities_ops::download_and_verify_update_apk(
            &self.net_guard,
            &self.local_state,
            rt,
            &download_url,
            &expected_sha256,
            &dest_path,
        )
    }

    // ==================== PHASE 6A: ENCRYPTED FILE LOCKER (`SCR-25`) ====================

    pub fn locker_list_files(
        &self,
        expected_epoch: u64,
    ) -> Result<Vec<VaultFileView>, MobileError> {
        self.with_unlocked(expected_epoch, locker_import_ops::locker_list)
    }

    pub fn locker_import_file(
        &self,
        expected_epoch: u64,
        source_path: String,
        notes: String,
        shred_source: bool,
    ) -> Result<VaultFileImportView, MobileError> {
        let paths = self.active_config().paths;
        self.with_unlocked(expected_epoch, |s| {
            locker_import_ops::locker_import(s, &paths, &source_path, &notes, shred_source)
        })
    }

    pub fn locker_preview_text(
        &self,
        expected_epoch: u64,
        file_id: String,
    ) -> Result<Vec<u8>, MobileError> {
        let paths = self.active_config().paths;
        self.with_unlocked(expected_epoch, |s| {
            locker_import_ops::locker_preview_text(s, &paths, &file_id)
        })
    }

    pub fn locker_preview_bytes(
        &self,
        expected_epoch: u64,
        file_id: String,
    ) -> Result<VaultFilePreviewBytes, MobileError> {
        let paths = self.active_config().paths;
        self.with_unlocked(expected_epoch, |s| {
            locker_import_ops::locker_preview_bytes(s, &paths, &file_id)
        })
    }

    pub fn locker_export_decrypted(
        &self,
        expected_epoch: u64,
        file_id: String,
        dest_path: String,
    ) -> Result<String, MobileError> {
        let paths = self.active_config().paths;
        self.with_unlocked(expected_epoch, |s| {
            locker_import_ops::locker_export(s, &paths, &file_id, &dest_path)
        })
    }

    pub fn locker_delete_file(
        &self,
        expected_epoch: u64,
        file_id: String,
    ) -> Result<bool, MobileError> {
        let paths = self.active_config().paths;
        self.with_unlocked(expected_epoch, |s| {
            locker_import_ops::locker_delete(s, &paths, &file_id)
        })
    }

    // ==================== PHASE 6B: BULK IMPORT (`otpauth-migration://` + CSV/JSON/XML) ====================

    pub fn preview_otpauth_migration(
        &self,
        raw_uri_utf8: Vec<u8>,
    ) -> Result<OtpMigrationPreviewView, MobileError> {
        locker_import_ops::preview_otpauth_migration(raw_uri_utf8)
    }

    pub fn import_otpauth_migration(
        &self,
        expected_epoch: u64,
        raw_uri_utf8: Vec<u8>,
        conflict_policy: String,
    ) -> Result<OtpMigrationImportResult, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            locker_import_ops::import_otpauth_migration(s, raw_uri_utf8, &conflict_policy)
        })
    }

    pub fn vault_import_preview(
        &self,
        expected_epoch: u64,
        file_path: String,
        format_hint: String,
    ) -> Result<VaultImportPreviewView, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            locker_import_ops::vault_import_preview(s, &file_path, &format_hint)
        })
    }

    pub fn vault_import_commit(
        &self,
        expected_epoch: u64,
        file_path: String,
        format_hint: String,
        conflict_policy: String,
        shred_source: bool,
    ) -> Result<VaultImportCommitView, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            locker_import_ops::vault_import_commit(
                s,
                &file_path,
                &format_hint,
                &conflict_policy,
                shred_source,
            )
        })
    }

    // ==================== PHASE 6D: ANDROID PASSKEYS (`WebAuthn` / `ES256` & `EdDSA`) ====================

    pub fn privileged_browsers_allowlist_json(&self) -> String {
        autofill_ops::privileged_browsers_allowlist_json(
            Some(&self.app_files_dir),
            &self.local_state,
        )
    }

    pub fn passkey_list(
        &self,
        expected_epoch: u64,
    ) -> Result<Vec<PasskeySummaryView>, MobileError> {
        self.with_unlocked(expected_epoch, passkey_ops::list_passkeys)
    }

    pub fn passkey_delete(
        &self,
        expected_epoch: u64,
        credential_id_b64: String,
    ) -> Result<bool, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            passkey_ops::delete_passkey(s, &credential_id_b64)
        })
    }

    pub fn passkey_preview_create(
        &self,
        expected_epoch: u64,
        request_json: String,
        caller_package: String,
        caller_cert_sha256: String,
        verified_origin: Option<String>,
    ) -> Result<PasskeyCreatePreviewView, MobileError> {
        self.with_unlocked(expected_epoch, |_| {
            passkey_ops::preview_create(
                Some(&self.app_files_dir),
                &self.local_state,
                &request_json,
                &caller_package,
                &caller_cert_sha256,
                verified_origin.as_deref(),
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn passkey_create(
        &self,
        expected_epoch: u64,
        request_json: String,
        client_data_hash: Option<Vec<u8>>,
        caller_package: String,
        caller_cert_sha256: String,
        verified_origin: Option<String>,
    ) -> Result<PasskeyCreateResult, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            passkey_ops::create_passkey(
                s,
                Some(&self.app_files_dir),
                &self.local_state,
                &request_json,
                client_data_hash.as_deref(),
                &caller_package,
                &caller_cert_sha256,
                verified_origin.as_deref(),
            )
        })
    }

    pub fn passkey_match_for_get(
        &self,
        expected_epoch: u64,
        req: PasskeyGetMatchRequest,
    ) -> Result<Vec<PasskeySummaryView>, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            passkey_ops::match_for_get(s, Some(&self.app_files_dir), &self.local_state, &req)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn passkey_assert(
        &self,
        expected_epoch: u64,
        credential_id_b64: String,
        request_json: String,
        client_data_hash: Option<Vec<u8>>,
        caller_package: String,
        caller_cert_sha256: String,
        verified_origin: Option<String>,
    ) -> Result<PasskeyAssertResult, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            passkey_ops::assert_passkey(
                s,
                Some(&self.app_files_dir),
                &self.local_state,
                &credential_id_b64,
                &request_json,
                client_data_hash.as_deref(),
                &caller_package,
                &caller_cert_sha256,
                verified_origin.as_deref(),
            )
        })
    }

    // ==================== FIDO CXF / CXP CREDENTIAL EXCHANGE ====================

    #[allow(clippy::too_many_arguments)]
    pub fn cxf_export(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
        export_passphrase_utf8: Vec<u8>,
        allow_plaintext: bool,
        include_passwords: bool,
        include_passkeys: bool,
        include_notes: bool,
        include_cards: bool,
        include_identities: bool,
    ) -> Result<CxfExportResult, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            cxf_ops::export_cxf(
                s,
                master_password_utf8,
                export_passphrase_utf8,
                allow_plaintext,
                include_passwords,
                include_passkeys,
                include_notes,
                include_cards,
                include_identities,
            )
        })
    }

    pub fn cxf_preview_import(
        &self,
        expected_epoch: u64,
        file_path: String,
        passphrase_utf8: Vec<u8>,
    ) -> Result<CxfImportPreviewView, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            cxf_ops::preview_cxf_import(s, &file_path, passphrase_utf8)
        })
    }

    pub fn cxf_commit_import(
        &self,
        expected_epoch: u64,
        file_path: String,
        passphrase_utf8: Vec<u8>,
        conflict_policy: String,
    ) -> Result<CxfImportCommitView, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            cxf_ops::commit_cxf_import(s, &file_path, passphrase_utf8, &conflict_policy)
        })
    }

    // ==================== PHASE 6C: SYNCED TAGS & FOLDERS (CRDT LWW) ====================

    pub fn tags_list(&self, expected_epoch: u64) -> Result<Vec<TagFolderView>, MobileError> {
        self.with_unlocked(expected_epoch, tags_ops::list_tags)
    }

    pub fn tags_upsert(
        &self,
        expected_epoch: u64,
        id: Option<String>,
        name: String,
        color_hex: String,
        parent_id: Option<String>,
    ) -> Result<TagFolderView, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            tags_ops::upsert_tag(s, &self.local_state, id, &name, &color_hex, parent_id)
        })
    }

    pub fn tags_delete(&self, expected_epoch: u64, tag_id: String) -> Result<bool, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            tags_ops::delete_tag(s, &self.local_state, &tag_id)
        })
    }

    pub fn tags_get_for_item(
        &self,
        expected_epoch: u64,
        category: String,
        row_id: String,
    ) -> Result<Vec<String>, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            tags_ops::get_item_tag_ids(s, &category, &row_id)
        })
    }

    pub fn tags_set_for_item(
        &self,
        expected_epoch: u64,
        category: String,
        row_id: String,
        tag_ids: Vec<String>,
    ) -> Result<Vec<String>, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            tags_ops::set_item_tag_ids(s, &self.local_state, &category, &row_id, &tag_ids)
        })
    }

    pub fn tags_all_items_map(
        &self,
        expected_epoch: u64,
    ) -> Result<Vec<ItemTagsEntryView>, MobileError> {
        self.with_unlocked(expected_epoch, tags_ops::all_item_tags_map)
    }

    pub fn tags_export_sync_envelope(&self, expected_epoch: u64) -> Result<String, MobileError> {
        self.with_unlocked(expected_epoch, tags_ops::export_sync_envelope)
    }

    pub fn tags_merge_sync_envelope(
        &self,
        expected_epoch: u64,
        remote_json: String,
    ) -> Result<TagsMergeResultView, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            tags_ops::merge_sync_envelope(s, &remote_json)
        })
    }

    // ==================== PHASE 6E: FIDO2 CTAP2 & SPAKE2 PAKE ====================

    pub fn fido2_build_get_info_cmd(&self) -> Vec<u8> {
        fido2_ops::build_get_info_cmd()
    }

    pub fn fido2_build_get_key_agreement_cmd(&self) -> Vec<u8> {
        fido2_ops::build_get_key_agreement_cmd()
    }

    pub fn fido2_build_make_credential_cmd(
        &self,
        user_label: String,
        client_data_hash_32: Vec<u8>,
    ) -> Result<Vec<u8>, MobileError> {
        fido2_ops::build_make_credential_hmac_secret_cmd(&user_label, &client_data_hash_32)
    }

    pub fn fido2_build_get_assertion_cmd(
        &self,
        credential_id: Vec<u8>,
        salt_32: Vec<u8>,
        auth_key_x: Vec<u8>,
        auth_key_y: Vec<u8>,
    ) -> Result<Fido2AssertionRequestView, MobileError> {
        fido2_ops::build_get_assertion_hmac_secret_cmd(
            &credential_id,
            &salt_32,
            &auth_key_x,
            &auth_key_y,
        )
    }

    pub fn fido2_decrypt_hmac_secret(
        &self,
        aes_key: Vec<u8>,
        encrypted_output: Vec<u8>,
    ) -> Result<Vec<u8>, MobileError> {
        fido2_ops::decrypt_hmac_secret_output(&aes_key, &encrypted_output)
    }

    pub fn fido2_list_slots(
        &self,
        expected_epoch: u64,
    ) -> Result<Vec<Fido2SlotSummaryView>, MobileError> {
        self.with_unlocked(expected_epoch, fido2_ops::list_fido2_slots)
    }

    pub fn fido2_list_locked_params(&self) -> Result<Vec<Fido2UnlockParamsView>, MobileError> {
        let cfg = self.active_config();
        fido2_ops::list_locked_fido2_params(&cfg)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn fido2_enroll_slot(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
        label: String,
        credential_id: Vec<u8>,
        salt_32: Vec<u8>,
        raw_hw_secret_32: Vec<u8>,
        bypass_totp: bool,
    ) -> Result<String, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            fido2_ops::enroll_fido2_slot(
                s,
                master_password_utf8,
                &label,
                &credential_id,
                &salt_32,
                raw_hw_secret_32,
                bypass_totp,
            )
        })
    }

    pub fn fido2_unlock_with_secret(
        &self,
        slot_id: String,
        raw_hw_secret_32: Vec<u8>,
    ) -> Result<MobileUnlockOutcome, MobileError> {
        let cfg = self.active_config();
        let (session, bypass_totp) =
            fido2_ops::unlock_with_fido2_secret(&cfg, &slot_id, raw_hw_secret_32)?;
        self.finalize_unlock_session(session, false, None, bypass_totp)
    }

    pub fn fido2_revoke_slot(
        &self,
        expected_epoch: u64,
        master_password_utf8: Vec<u8>,
        slot_id: String,
    ) -> Result<bool, MobileError> {
        self.with_unlocked(expected_epoch, |s| {
            fido2_ops::revoke_fido2_slot(s, master_password_utf8, &slot_id)
        })
    }

    pub fn pake_client_start(&self, pairing_code: String) -> Result<PakeStartView, MobileError> {
        pake_ops::pake_client_start(&pairing_code)
    }

    pub fn pake_client_finish(
        &self,
        pairing_code: String,
        client_public_b64: String,
        client_ephemeral_b64: String,
        server_public_b64: String,
    ) -> Result<PakeFinishResultView, MobileError> {
        pake_ops::pake_client_finish(
            &pairing_code,
            &client_public_b64,
            &client_ephemeral_b64,
            &server_public_b64,
        )
    }

    pub fn pake_is_valid_lan_ip(&self, host_ip: String) -> bool {
        pake_ops::is_valid_mdns_lan_ip(&host_ip)
    }

    pub fn sync_pake_lan_peer(
        &self,
        expected_epoch: u64,
        host: String,
        port: u16,
        pairing_code: String,
    ) -> Result<SyncSummary, MobileError> {
        let profile_id = self.active_profile_id_str();
        let rt = self.lazy_runtime()?;
        self.with_unlocked(expected_epoch, |s| {
            self.with_sync_cancel(|cancel| {
                sync_ops::sync_pake_lan_peer(
                    &self.app_files_dir,
                    s,
                    &self.local_state,
                    rt,
                    &profile_id,
                    &host,
                    port,
                    &pairing_code,
                    cancel,
                )
            })
        })
    }

    /// Runtime sanity check for Android 15/16 16 KB page-size CI gate (`M1`).
    pub fn smoke_self_test(&self) -> Result<String, MobileError> {
        let srv = ephemeral_hybrid_kem_generate();
        let cli = ephemeral_hybrid_kem_client_start();
        let cli_pk = cli.x25519_pk;
        let (ct, ss_c_pq, ss_c_cl) = cli.finish(&srv.mlkem1024_ek, &srv.x25519_pk)?;
        let (ss_s_pq, ss_s_cl) = srv.finish(&ct, &cli_pk)?;
        if ss_c_pq != ss_s_pq || ss_c_cl != ss_s_cl {
            return Err(MobileError::Internal {
                msg: "ephemeral hybrid KEM self-test mismatch".into(),
            });
        }
        Ok(format!(
            "ok:schema=v{SYNC_SCHEMA_VERSION}:device={}",
            self.local_state.get_or_create_device_id()?
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn mobile_vault_create_lock_unlock_and_epoch_guard() {
        let dir = TempDir::new().unwrap();
        let engine = MobileVaultEngine::open(dir.path().to_string_lossy().into_owned()).unwrap();
        assert!(!engine.is_unlocked());
        assert!(engine.smoke_self_test().unwrap().starts_with("ok:"));

        let pw = b"Str0ng#Mobile!Vault99".to_vec();
        let created = engine.create_vault(pw.clone()).unwrap();
        assert!(created.migrated_to_v3);
        assert!(engine.is_unlocked());

        assert!(
            engine
                .list_password_summaries(created.session_epoch, String::new())
                .is_ok()
        );
        assert!(matches!(
            engine.list_password_summaries(created.session_epoch + 1, String::new()),
            Err(MobileError::StaleSession)
        ));

        engine.lock_vault();
        assert!(!engine.is_unlocked());
        assert!(matches!(
            engine.list_password_summaries(created.session_epoch, String::new()),
            Err(MobileError::VaultLocked)
        ));

        let unlocked = engine.unlock_vault(pw.clone()).unwrap();
        assert!(unlocked.session_epoch > created.session_epoch);
        assert!(!unlocked.migrated_to_v3);

        // Regression test: biometric unlock with bypass_totp=false MUST NOT prompt Step-2 2FA
        // when login 2FA is NOT enabled on the vault.
        let raw_hw = vec![0x7Au8; 32];
        let slot_id = engine
            .enroll_biometric_slot(
                unlocked.session_epoch,
                pw.clone(),
                raw_hw.clone(),
                "Test Sensor".into(),
                false,
            )
            .unwrap();
        engine.lock_vault();
        let bio_no_2fa = engine
            .unlock_with_biometric_secret(slot_id.clone(), raw_hw.clone())
            .unwrap();
        assert!(!bio_no_2fa.requires_totp_step2);
        assert!(engine.is_unlocked());

        // With 2FA enabled & bypass_totp=false, biometric unlock MUST hold session in pending_twofa
        // (never unlocked in RAM!) and accept emergency recovery code cleanly.
        let enroll = engine
            .twofa_begin_enroll(bio_no_2fa.session_epoch, pw.clone(), "owner".into())
            .unwrap();
        let secret_b32 = String::from_utf8(enroll.secret_base32_utf8).unwrap();
        let code = apm_services::twofa::generate_totp_at(&secret_b32, unix_now() as u64).unwrap();
        assert!(
            engine
                .twofa_verify_enable(bio_no_2fa.session_epoch, code.into_bytes())
                .unwrap()
        );
        let rec_codes = engine
            .twofa_recovery_generate(bio_no_2fa.session_epoch, pw.clone(), 4)
            .unwrap();
        let one_code = rec_codes.codes_utf8[0].clone();

        engine.lock_vault();
        let bio_2fa = engine
            .unlock_with_biometric_secret(slot_id.clone(), raw_hw.clone())
            .unwrap();
        assert!(bio_2fa.requires_totp_step2);
        assert!(!engine.is_unlocked());
        let step2_ok = engine
            .twofa_recovery_verify_login(bio_2fa.session_epoch, one_code)
            .unwrap();
        assert!(!step2_ok.requires_totp_step2);
        assert!(engine.is_unlocked());

        // With 2FA enabled & bypass_totp=true, biometric unlock skips Step-2 directly.
        let raw_hw_bypass = vec![0x7Bu8; 32];
        let bypass_slot = engine
            .enroll_biometric_slot(
                step2_ok.session_epoch,
                pw,
                raw_hw_bypass.clone(),
                "Bypass Sensor".into(),
                true,
            )
            .unwrap();
        engine.lock_vault();
        let bio_bypass = engine
            .unlock_with_biometric_secret(bypass_slot, raw_hw_bypass)
            .unwrap();
        assert!(!bio_bypass.requires_totp_step2);
        assert!(engine.is_unlocked());
    }
}
