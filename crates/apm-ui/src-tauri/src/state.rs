use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use apm_core::audit_log::append_sealed_audit_event;
use apm_core::auth::{AuthAttemptTracker, VaultSession};
use apm_core::config::{AppConfig, PathConfig, SecurityConfig};
use apm_core::db::Database;
use apm_services::ai_assistant::{AiAssistant, AiClearHandle};
use apm_services::behavioral_guard::{
    BehavioralProfile, BehavioralRuntime, KeystrokeCadenceSummary, SETTING_BEHAVIORAL_MODE,
    SETTING_BEHAVIORAL_PROFILE, SensitiveAction, SensitivityMode,
};
use apm_services::breach_check::BreachChecker;
use apm_services::gateway_client::{GatewayClientConfig, PqcGatewayClient};
use apm_services::gdrive::{AutoSyncConfig, GoogleDriveClient};
use apm_services::llama_engine::LlamaEngineService;
use apm_services::local_llm::LocalLlmService;
use apm_services::quantum_safe::{PreviewTokenManager, UnlockedSafe};
use apm_services::safe_shield::{SafeShieldManager, SafeTamperEvent};
use apm_services::sharing::SharingService;
use apm_services::ssh_agent::{
    SshAgentHandle, SshAgentStatus, SshPipeMode, SshSignConfirmer, SshSignRequestContext,
    load_enabled_ssh_keys,
};
use apm_services::twofa::{TotpAttemptTracker, TwoFactorService};
use chrono::Utc;
use serde::Serialize;
use tauri::{AppHandle, Emitter};
use tokio::sync::{Mutex, RwLock, watch};
use tokio::task::JoinHandle;

use crate::clipboard::ClipboardManager;
use crate::error::IpcError;
use crate::platform::{HotkeyController, TargetWindowSnapshot};
use crate::profiles::ProfilesRegistry;

pub const SETTING_AUTO_LOCK_MINUTES: &str = "ui_auto_lock_minutes";
pub const SETTING_THEME: &str = "ui_theme";
pub const SETTING_CAPTURE_PROTECTION: &str = "ui_capture_protection";
pub const SETTING_LOCK_ON_WIN_LOCK: &str = "security_lock_on_win_lock";
pub const SETTING_AUTO_SYNC: &str = "cloud_auto_sync_config";
pub const SETTING_AI_MODEL_DIR: &str = "ai_local_model_dir";
pub const SETTING_AI_MODEL_ID: &str = "ai_local_model_id";
pub const SETTING_AI_COMPUTE_PREF: &str = "ai_local_compute_pref";
pub const SETTING_LLAMA_ROOT_DIR: &str = "ai_llama_root_dir";
pub const SETTING_LLAMA_BACKEND: &str = "ai_llama_backend";
pub const SETTING_LLAMA_MODEL_ID: &str = "ai_llama_model_id";
pub const SETTING_SSH_AGENT_ENABLED: &str = "security_ssh_agent_enabled";
pub const SETTING_SSH_AGENT_PIPE_MODE: &str = "security_ssh_agent_pipe_mode";
pub const SETTING_MINIMIZE_TO_TRAY: &str = "ui_minimize_to_tray";
pub const SETTING_LOCK_ON_MINIMIZE: &str = "security_lock_on_minimize";
pub const SETTING_AUTOTYPE_ENABLED: &str = "security_autotype_enabled";
pub const SETTING_LAUNCHER_SHORTCUT: &str = "ui_launcher_shortcut";
pub const DEFAULT_LAUNCHER_SHORTCUT: &str = "CommandOrControl+Shift+Space";

struct ProfileUiPrefs {
    auto_lock_minutes: u64,
    theme: String,
    capture_protection_enabled: bool,
    lock_on_win_lock: bool,
    auto_sync_config: AutoSyncConfig,
    minimize_to_tray: bool,
    lock_on_minimize: bool,
    autotype_enabled: bool,
    launcher_shortcut: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct SshSignRequestEvent {
    pub request_id: String,
    pub file_id: String,
    pub key_label: String,
    pub fingerprint_sha256: String,
    pub algorithm: String,
    pub caller_pid: Option<u32>,
    pub caller_process: Option<String>,
    pub timeout_seconds: u64,
}

type PendingSshConfirmMap =
    Arc<std::sync::Mutex<HashMap<String, tokio::sync::oneshot::Sender<bool>>>>;

struct TauriSshSignConfirmer {
    app: AppHandle,
    pending: PendingSshConfirmMap,
}

impl SshSignConfirmer for TauriSshSignConfirmer {
    fn confirm_sign<'a>(
        &'a self,
        ctx: &'a SshSignRequestContext,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            static NEXT_SSH_REQ_ID: std::sync::atomic::AtomicU64 =
                std::sync::atomic::AtomicU64::new(1);
            let seq = NEXT_SSH_REQ_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            let request_id = format!("sshreq-{seq:x}-{ts:x}");
            let (tx, rx) = tokio::sync::oneshot::channel::<bool>();
            if let Ok(mut guard) = self.pending.lock() {
                guard.insert(request_id.clone(), tx);
            } else {
                return false;
            }
            let payload = SshSignRequestEvent {
                request_id: request_id.clone(),
                file_id: ctx.file_id.clone(),
                key_label: ctx.key_label.clone(),
                fingerprint_sha256: ctx.fingerprint_sha256.clone(),
                algorithm: ctx.algorithm.clone(),
                caller_pid: ctx.caller_pid,
                caller_process: ctx.caller_process.clone(),
                timeout_seconds: 30,
            };
            if self.app.emit("ssh-agent-sign-request", payload).is_err() {
                if let Ok(mut guard) = self.pending.lock() {
                    guard.remove(&request_id);
                }
                return false;
            }
            let result = tokio::time::timeout(Duration::from_secs(30), rx).await;
            if let Ok(mut guard) = self.pending.lock() {
                guard.remove(&request_id);
            }
            matches!(result, Ok(Ok(true)))
        })
    }
}

pub struct PendingTotpSession {
    pub session: VaultSession,
    pub twofa: TwoFactorService,
    pub unlock_cadence: Option<KeystrokeCadenceSummary>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VaultLockedEvent {
    pub reason: String,
}

pub struct AppState {
    pub root_dir: PathBuf,
    pub registry: ProfilesRegistry,
    pub active_profile_id: String,
    pub config: AppConfig,
    pub session: Option<VaultSession>,
    pub pending_totp: Option<PendingTotpSession>,
    pub login_trackers: HashMap<String, AuthAttemptTracker>,
    pub totp_trackers: HashMap<String, TotpAttemptTracker>,
    pub twofa: TwoFactorService,
    pub breach_checker: BreachChecker,
    pub sharing: Option<SharingService>,
    pub share_op_lock: Arc<Mutex<()>>,
    pub lock_epoch: u64,
    pub local_llm: Arc<LocalLlmService>,
    pub llama_engine: Arc<LlamaEngineService>,
    pub ai: Arc<Mutex<AiAssistant>>,
    pub ai_clear_handle: AiClearHandle,
    pub gdrive: Arc<tokio::sync::Mutex<GoogleDriveClient>>,
    pub auto_sync_config: AutoSyncConfig,
    pub auto_sync_shutdown: Option<watch::Sender<bool>>,
    pub auto_sync_handle: Option<JoinHandle<()>>,
    pub last_activity: Instant,
    pub auto_lock_minutes: u64,
    pub theme: String,
    pub capture_protection_enabled: bool,
    pub lock_on_win_lock: bool,
    pub clipboard: ClipboardManager,
    pub behavioral: Option<BehavioralRuntime>,
    pub behavioral_stepup_failures: u32,
    pub ssh_agent: Option<SshAgentHandle>,
    pub ssh_agent_pending_confirm: PendingSshConfirmMap,
    pub ssh_agent_last_error: Option<String>,
    pub minimize_to_tray: bool,
    pub lock_on_minimize: bool,
    pub autotype_enabled: bool,
    pub launcher_shortcut: String,
    pub launcher_target: Option<TargetWindowSnapshot>,
    pub tray_quit_requested: Arc<AtomicBool>,
    pub hotkey_controller: Option<HotkeyController>,
    pub hotkey_status: (bool, Option<String>),
    pub unlocked_safes: HashMap<String, Arc<UnlockedSafe>>,
    pub safe_preview_tokens: PreviewTokenManager,
    pub safe_shield: SafeShieldManager,
    pub safe_tamper_events: Vec<SafeTamperEvent>,
    /// `op_id -> (safe_id, cancel_flag)`
    pub safe_cancel_flags: HashMap<String, (String, Arc<AtomicBool>)>,
    /// Safes currently executing a manifest-mutating write (prevents concurrent manifest races without blocking reads).
    pub safe_write_busy: HashSet<String>,
    pub p2p_sync_cancel: Option<Arc<AtomicBool>>,
    pub p2p_sync_state: Arc<std::sync::Mutex<crate::commands::sync_p2p::P2pSessionSnapshot>>,
    pub pake_sync_cancel: Option<Arc<AtomicBool>>,
    pub pake_sync_state: Arc<std::sync::Mutex<crate::commands::sync_pake::PakeSessionSnapshot>>,
}

pub type SharedState = Arc<RwLock<AppState>>;

pub struct ManagedState(pub SharedState);

impl AppState {
    pub fn build_ai_assistant(
        local_llm: Arc<LocalLlmService>,
        llama_engine: Arc<LlamaEngineService>,
    ) -> (Arc<Mutex<AiAssistant>>, AiClearHandle) {
        let gateway = GatewayClientConfig::from_env()
            .ok()
            .flatten()
            .and_then(|cfg| PqcGatewayClient::new(cfg, None).ok());
        let ollama_host = std::env::var("OLLAMA_HOST")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let assistant = AiAssistant::with_backends(gateway, ollama_host, local_llm, llama_engine);
        let clear_handle = assistant.clear_handle();
        (Arc::new(Mutex::new(assistant)), clear_handle)
    }

    fn read_profile_ui_prefs(profile_dir: &Path, default_auto_lock: u64) -> ProfileUiPrefs {
        let mut prefs = ProfileUiPrefs {
            auto_lock_minutes: default_auto_lock.max(1),
            theme: "dark".to_string(),
            capture_protection_enabled: true,
            lock_on_win_lock: true,
            auto_sync_config: AutoSyncConfig::default(),
            minimize_to_tray: true,
            lock_on_minimize: false,
            autotype_enabled: false,
            launcher_shortcut: DEFAULT_LAUNCHER_SHORTCUT.to_string(),
        };

        let paths = PathConfig::from_base(profile_dir);
        if paths.db_path().exists()
            && let Ok(db) = Database::open(paths.db_path())
        {
            if let Ok(Some(mins)) = db.get_setting::<u64>(SETTING_AUTO_LOCK_MINUTES) {
                prefs.auto_lock_minutes = mins.clamp(1, 240);
            }
            if let Ok(Some(t)) = db.get_setting::<String>(SETTING_THEME)
                && (t == "dark" || t == "light")
            {
                prefs.theme = t;
            }
            if let Ok(Some(cp)) = db.get_setting::<bool>(SETTING_CAPTURE_PROTECTION) {
                prefs.capture_protection_enabled = cp;
            }
            if let Ok(Some(lw)) = db.get_setting::<bool>(SETTING_LOCK_ON_WIN_LOCK) {
                prefs.lock_on_win_lock = lw;
            }
            if let Ok(Some(sc)) = db.get_setting::<AutoSyncConfig>(SETTING_AUTO_SYNC) {
                prefs.auto_sync_config = sc;
            }
            if let Ok(Some(mt)) = db.get_setting::<bool>(SETTING_MINIMIZE_TO_TRAY) {
                prefs.minimize_to_tray = mt;
            }
            if let Ok(Some(lm)) = db.get_setting::<bool>(SETTING_LOCK_ON_MINIMIZE) {
                prefs.lock_on_minimize = lm;
            }
            if let Ok(Some(at)) = db.get_setting::<bool>(SETTING_AUTOTYPE_ENABLED) {
                prefs.autotype_enabled = at;
            }
            if let Ok(Some(hk)) = db.get_setting::<String>(SETTING_LAUNCHER_SHORTCUT)
                && !hk.trim().is_empty()
            {
                prefs.launcher_shortcut = hk;
            }
        }
        prefs
    }

    pub fn from_base_dir(root_dir: PathBuf) -> Self {
        let registry = ProfilesRegistry::load_or_bootstrap(&root_dir);
        let active_entry = registry
            .active_entry()
            .expect("profiles registry always maintains at least one entry");
        let active_profile_id = active_entry.id.clone();
        let active_base_dir = active_entry.base_dir.clone();

        let config = AppConfig::load(&active_base_dir).unwrap_or_else(|_| AppConfig {
            security: SecurityConfig::default(),
            paths: PathConfig::from_base(&active_base_dir),
        });
        let _ = config.paths.ensure_dirs();

        let prefs =
            Self::read_profile_ui_prefs(&active_base_dir, config.security.auto_lock_minutes);

        let model_dir = registry
            .shared_ai_model_dir
            .clone()
            .unwrap_or_else(|| LocalLlmService::default_models_dir(&root_dir));
        let model_id = registry.shared_ai_model_id.clone();

        let local_llm = Arc::new(LocalLlmService::new(model_dir, model_id));
        let llama_root = LlamaEngineService::default_root_dir(&root_dir);
        let llama_engine = Arc::new(LlamaEngineService::new(llama_root, None));
        let (ai, ai_clear_handle) =
            Self::build_ai_assistant(Arc::clone(&local_llm), Arc::clone(&llama_engine));
        let gdrive = GoogleDriveClient::from_paths(&config.paths);

        let mut login_trackers = HashMap::new();
        login_trackers.insert(
            active_profile_id.clone(),
            AuthAttemptTracker::new(config.security.max_login_attempts),
        );
        let mut totp_trackers = HashMap::new();
        totp_trackers.insert(
            active_profile_id.clone(),
            TotpAttemptTracker::new(config.security.max_twofa_attempts, 30),
        );

        Self {
            root_dir,
            registry,
            active_profile_id,
            login_trackers,
            totp_trackers,
            config,
            session: None,
            pending_totp: None,
            twofa: TwoFactorService::new(),
            breach_checker: BreachChecker::new(),
            sharing: None,
            share_op_lock: Arc::new(Mutex::new(())),
            lock_epoch: 0,
            local_llm,
            llama_engine,
            ai,
            ai_clear_handle,
            gdrive: Arc::new(tokio::sync::Mutex::new(gdrive)),
            auto_sync_config: prefs.auto_sync_config,
            auto_sync_shutdown: None,
            auto_sync_handle: None,
            last_activity: Instant::now(),
            auto_lock_minutes: prefs.auto_lock_minutes,
            theme: prefs.theme,
            capture_protection_enabled: prefs.capture_protection_enabled,
            lock_on_win_lock: prefs.lock_on_win_lock,
            clipboard: ClipboardManager::default(),
            behavioral: None,
            behavioral_stepup_failures: 0,
            ssh_agent: None,
            ssh_agent_pending_confirm: Arc::new(std::sync::Mutex::new(HashMap::new())),
            ssh_agent_last_error: None,
            minimize_to_tray: prefs.minimize_to_tray,
            lock_on_minimize: prefs.lock_on_minimize,
            autotype_enabled: prefs.autotype_enabled,
            launcher_shortcut: prefs.launcher_shortcut,
            launcher_target: None,
            tray_quit_requested: Arc::new(AtomicBool::new(false)),
            hotkey_controller: None,
            hotkey_status: (false, None),
            unlocked_safes: HashMap::new(),
            safe_preview_tokens: PreviewTokenManager::default(),
            safe_shield: SafeShieldManager::default(),
            safe_tamper_events: Vec::new(),
            safe_cancel_flags: HashMap::new(),
            safe_write_busy: HashSet::new(),
            p2p_sync_cancel: None,
            p2p_sync_state: Arc::new(std::sync::Mutex::new(
                crate::commands::sync_p2p::P2pSessionSnapshot::idle(),
            )),
            pake_sync_cancel: None,
            pake_sync_state: Arc::new(std::sync::Mutex::new(
                crate::commands::sync_pake::PakeSessionSnapshot::idle(),
            )),
        }
    }

    pub fn active_tracker_mut(&mut self) -> &mut AuthAttemptTracker {
        let max_attempts = self.config.security.max_login_attempts;
        self.login_trackers
            .entry(self.active_profile_id.clone())
            .or_insert_with(|| AuthAttemptTracker::new(max_attempts))
    }

    #[cfg(test)]
    pub fn is_active_locked_out(&self) -> bool {
        self.login_trackers
            .get(&self.active_profile_id)
            .is_some_and(AuthAttemptTracker::is_locked_out)
    }

    pub fn active_totp_tracker_mut(&mut self) -> &mut TotpAttemptTracker {
        let max_twofa = self.config.security.max_twofa_attempts;
        self.totp_trackers
            .entry(self.active_profile_id.clone())
            .or_insert_with(|| TotpAttemptTracker::new(max_twofa, 30))
    }

    pub fn reset_active_totp_tracker(&mut self) {
        if let Some(tracker) = self.totp_trackers.get_mut(&self.active_profile_id) {
            tracker.reset();
        }
    }

    pub fn mark_active_unlocked(&mut self) {
        if let Some(entry) = self.registry.find_mut(&self.active_profile_id) {
            entry.last_unlocked_at = Some(Utc::now().to_rfc3339());
            let _ = self.registry.save(&self.root_dir);
        }
    }

    pub fn apply_profile_switch(&mut self, target_id: &str) {
        let Some(entry) = self.registry.find(target_id) else {
            return;
        };
        let target_dir = entry.base_dir.clone();
        self.registry.active_profile_id = target_id.to_string();
        self.active_profile_id = target_id.to_string();
        let _ = self.registry.save(&self.root_dir);

        let config = AppConfig::load(&target_dir).unwrap_or_else(|_| AppConfig {
            security: SecurityConfig::default(),
            paths: PathConfig::from_base(&target_dir),
        });
        let _ = config.paths.ensure_dirs();
        let prefs = Self::read_profile_ui_prefs(&target_dir, config.security.auto_lock_minutes);

        // Always guarantee no stale session/pending 2FA survives a profile switch (`BUG-009`).
        self.session = None;
        self.pending_totp = None;
        self.behavioral = None;
        self.twofa = TwoFactorService::new();
        self.ai_clear_handle.invalidate();
        if let Ok(mut guard) = self.ai.try_lock() {
            guard.clear_conversation();
        }
        self.gdrive = Arc::new(tokio::sync::Mutex::new(GoogleDriveClient::from_paths(
            &config.paths,
        )));
        self.config = config;
        self.auto_lock_minutes = prefs.auto_lock_minutes;
        self.theme = prefs.theme;
        self.capture_protection_enabled = prefs.capture_protection_enabled;
        self.lock_on_win_lock = prefs.lock_on_win_lock;
        self.auto_sync_config = prefs.auto_sync_config;
        self.minimize_to_tray = prefs.minimize_to_tray;
        self.lock_on_minimize = prefs.lock_on_minimize;
        self.autotype_enabled = prefs.autotype_enabled;
        self.launcher_shortcut = prefs.launcher_shortcut.clone();
        self.launcher_target = None;
        if let Some(ref hk) = self.hotkey_controller {
            self.hotkey_status = hk.rebind(&self.launcher_shortcut);
        }
        let max_attempts = self.config.security.max_login_attempts;
        self.login_trackers
            .entry(target_id.to_string())
            .or_insert_with(|| AuthAttemptTracker::new(max_attempts));
        let max_twofa = self.config.security.max_twofa_attempts;
        self.totp_trackers
            .entry(target_id.to_string())
            .or_insert_with(|| TotpAttemptTracker::new(max_twofa, 30));
    }

    pub fn init_behavioral_from_session(
        &mut self,
        unlock_cadence: Option<&KeystrokeCadenceSummary>,
    ) {
        self.behavioral_stepup_failures = 0;
        let Some(ref session) = self.session else {
            self.behavioral = None;
            return;
        };
        let mode_str: Option<String> = session
            .db
            .get_setting(SETTING_BEHAVIORAL_MODE)
            .ok()
            .flatten();
        let mode = mode_str
            .as_deref()
            .map(SensitivityMode::parse)
            .unwrap_or(SensitivityMode::Balanced);

        let profile = session
            .db
            .get_setting::<String>(SETTING_BEHAVIORAL_PROFILE)
            .ok()
            .flatten()
            .and_then(|enc| BehavioralProfile::open_encrypted(&enc, session.dek()).ok())
            .unwrap_or_default();

        self.behavioral = Some(BehavioralRuntime::new(mode, profile, unlock_cadence));
    }

    pub fn persist_behavioral_profile(&self) {
        if let (Some(session), Some(rt)) = (&self.session, &self.behavioral)
            && let Ok(sealed) = rt.profile.seal_encrypted(session.dek())
        {
            let _ = session.db.save_setting(SETTING_BEHAVIORAL_PROFILE, &sealed);
            let _ = session
                .db
                .save_setting(SETTING_BEHAVIORAL_MODE, &rt.mode.as_str());
        }
    }

    pub fn record_behavioral_action(&mut self, action: SensitiveAction) {
        if let Some(rt) = self.behavioral.as_mut() {
            rt.record_sensitive_action(action);
        }
    }

    pub fn require_session(&self) -> Result<&VaultSession, IpcError> {
        let session = self.session.as_ref().ok_or_else(IpcError::vault_locked)?;
        if self
            .behavioral
            .as_ref()
            .is_some_and(|r| r.status().stepup_active)
        {
            return Err(IpcError::new(
                "BEHAVIORAL_STEPUP_REQUIRED",
                "Behavioral verification required before accessing vault secrets.",
            ));
        }
        Ok(session)
    }

    /// Access active session even during an active behavioral step-up challenge (for verification/status only).
    pub fn require_session_allowing_stepup(&self) -> Result<&VaultSession, IpcError> {
        self.session.as_ref().ok_or_else(IpcError::vault_locked)
    }

    pub fn touch_activity(&mut self) {
        self.last_activity = Instant::now();
    }

    pub fn is_idle_expired(&self) -> bool {
        if self.session.is_none() && self.pending_totp.is_none() {
            return false;
        }
        let mins = self.auto_lock_minutes.max(1);
        self.last_activity.elapsed() >= Duration::from_secs(mins * 60)
    }

    pub fn deny_pending_ssh_confirms(&self) {
        if let Ok(mut guard) = self.ssh_agent_pending_confirm.lock() {
            for (_, tx) in guard.drain() {
                let _ = tx.send(false);
            }
        }
    }

    /// Synchronize the in-memory Windows Named Pipe SSH Agent with the current session,
    /// settings, and enabled SSH private keys. Never serves keys in Duress Mode.
    pub async fn sync_ssh_agent_from_session(&mut self, app: Option<&AppHandle>) {
        let Some(ref session) = self.session else {
            self.deny_pending_ssh_confirms();
            if let Some(mut handle) = self.ssh_agent.take() {
                handle.stop().await;
            }
            self.ssh_agent_last_error = None;
            return;
        };

        if session.is_duress {
            self.deny_pending_ssh_confirms();
            if let Some(mut handle) = self.ssh_agent.take() {
                handle.stop().await;
            }
            self.ssh_agent_last_error = None;
            return;
        }

        let enabled = session
            .db
            .get_setting::<bool>(SETTING_SSH_AGENT_ENABLED)
            .ok()
            .flatten()
            .unwrap_or(false);
        let mode = SshPipeMode::from_setting_str(
            session
                .db
                .get_setting::<String>(SETTING_SSH_AGENT_PIPE_MODE)
                .ok()
                .flatten()
                .as_deref(),
        );

        if !enabled {
            self.deny_pending_ssh_confirms();
            if let Some(mut handle) = self.ssh_agent.take() {
                handle.stop().await;
            }
            self.ssh_agent_last_error = None;
            return;
        }

        let (keys, key_err) =
            match load_enabled_ssh_keys(&session.db, &self.config.paths, session.dek()) {
                Ok((k, err)) => (k, err),
                Err(e) => {
                    self.ssh_agent_last_error = Some(e.to_string());
                    return;
                }
            };

        if let Some(ref handle) = self.ssh_agent {
            let st = handle.status(true).await;
            if st.pipe_mode == mode {
                handle.reload_keys(keys, key_err).await;
                self.ssh_agent_last_error = None;
                return;
            }
        }

        if let Some(mut old) = self.ssh_agent.take() {
            old.stop().await;
        }

        let confirmer = app.map(|a| {
            Arc::new(TauriSshSignConfirmer {
                app: a.clone(),
                pending: Arc::clone(&self.ssh_agent_pending_confirm),
            }) as Arc<dyn SshSignConfirmer>
        });

        match SshAgentHandle::start_with_mode(mode, keys, confirmer, key_err) {
            Ok(handle) => {
                self.ssh_agent = Some(handle);
                self.ssh_agent_last_error = None;
            }
            Err(err) => {
                self.ssh_agent = None;
                self.ssh_agent_last_error = Some(err.to_string());
            }
        }
    }

    pub async fn ssh_agent_status_view(&self) -> SshAgentStatus {
        let Some(ref session) = self.session else {
            return SshAgentStatus {
                running: false,
                enabled: false,
                pipe_mode: SshPipeMode::Auto,
                pipe_path: None,
                fallback_used: false,
                loaded_key_count: 0,
                sign_count: 0,
                last_error: None,
            };
        };
        if session.is_duress {
            return SshAgentStatus {
                running: false,
                enabled: false,
                pipe_mode: SshPipeMode::Auto,
                pipe_path: None,
                fallback_used: false,
                loaded_key_count: 0,
                sign_count: 0,
                last_error: None,
            };
        }

        let enabled = session
            .db
            .get_setting::<bool>(SETTING_SSH_AGENT_ENABLED)
            .ok()
            .flatten()
            .unwrap_or(false);
        let pipe_mode = SshPipeMode::from_setting_str(
            session
                .db
                .get_setting::<String>(SETTING_SSH_AGENT_PIPE_MODE)
                .ok()
                .flatten()
                .as_deref(),
        );

        if let Some(ref handle) = self.ssh_agent {
            let mut st = handle.status(enabled).await;
            if st.last_error.is_none() {
                st.last_error = self.ssh_agent_last_error.clone();
            }
            st
        } else {
            SshAgentStatus {
                running: false,
                enabled,
                pipe_mode,
                pipe_path: None,
                fallback_used: false,
                loaded_key_count: 0,
                sign_count: 0,
                last_error: self.ssh_agent_last_error.clone(),
            }
        }
    }

    /// Synchronously wipes in-memory cryptographic secrets and returns async cleanup
    /// handles so callers can shut them down cleanly outside the state write lock.
    pub fn take_secrets_for_lock_with_reason(&mut self, reason: &str) -> LockCleanupHandles {
        if let Some(ref session) = self.session {
            let ev_opt = match reason {
                "behavioral_anomaly" => Some((
                    "BEHAVIORAL_ANOMALY_LOCK",
                    "critical",
                    "Vault auto-locked due to sustained behavioral mismatch",
                )),
                "behavioral_stepup_failed" => Some((
                    "BEHAVIORAL_STEPUP_FAIL",
                    "critical",
                    "Behavioral step-up verification failed or timed out",
                )),
                "win_session_lock" => Some((
                    "WIN_SESSION_LOCK",
                    "info",
                    "Vault locked on Windows workstation lock (Win + L)",
                )),
                "system_suspend" => Some((
                    "SYSTEM_SUSPEND_LOCK",
                    "info",
                    "Vault locked on OS sleep / suspend (WM_POWERBROADCAST)",
                )),
                _ => None,
            };
            if let Some((ev, sev, detail)) = ev_opt {
                let _ = append_sealed_audit_event(&session.db, session.dek(), ev, sev, detail);
            }
        }
        self.lock_epoch = self.lock_epoch.wrapping_add(1);
        self.persist_behavioral_profile();
        self.behavioral = None;
        self.behavioral_stepup_failures = 0;
        self.deny_pending_ssh_confirms();
        self.ssh_agent_last_error = None;
        self.launcher_target = None;
        self.safe_preview_tokens.revoke_all();
        self.unlocked_safes.clear();
        self.safe_shield.release_all();
        for (_, flag) in self.safe_cancel_flags.values() {
            flag.store(true, std::sync::atomic::Ordering::Release);
        }
        self.safe_cancel_flags.clear();
        self.safe_write_busy.clear();
        if let Some(flag) = self.p2p_sync_cancel.take() {
            flag.store(true, std::sync::atomic::Ordering::Release);
        }
        if let Ok(mut snap) = self.p2p_sync_state.lock() {
            *snap = crate::commands::sync_p2p::P2pSessionSnapshot::idle();
        }
        if let Some(flag) = self.pake_sync_cancel.take() {
            flag.store(true, std::sync::atomic::Ordering::Release);
        }
        if let Ok(mut snap) = self.pake_sync_state.lock() {
            *snap = crate::commands::sync_pake::PakeSessionSnapshot::idle();
        }
        self.session = None;
        self.pending_totp = None;
        self.twofa.clear_secret();
        self.breach_checker.clear_cache();
        self.ai_clear_handle.invalidate();
        if let Some(tx) = self.auto_sync_shutdown.take() {
            let _ = tx.send(true);
        }
        LockCleanupHandles {
            sharing: self.sharing.take(),
            ssh_agent: self.ssh_agent.take(),
            sync_handle: self.auto_sync_handle.take(),
            local_llm: Arc::clone(&self.local_llm),
            llama_engine: Arc::clone(&self.llama_engine),
            ai: Arc::clone(&self.ai),
            ai_clear: self.ai_clear_handle.clone(),
        }
    }
}

pub struct LockCleanupHandles {
    pub sharing: Option<SharingService>,
    pub ssh_agent: Option<SshAgentHandle>,
    pub sync_handle: Option<JoinHandle<()>>,
    pub local_llm: Arc<LocalLlmService>,
    pub llama_engine: Arc<LlamaEngineService>,
    pub ai: Arc<Mutex<AiAssistant>>,
    pub ai_clear: AiClearHandle,
}

/// Lock the vault, wipe all in-memory keys/DEK/2FA secrets/sharing links/clipboard secrets,
/// unload any local AI model weights from RAM, and emit a `"vault-locked"` event to the frontend.
/// Idempotent: returns early without emitting duplicate events if already locked.
pub async fn lock_vault_and_wipe(shared: &SharedState, app: Option<&AppHandle>, reason: &str) {
    let (handles, clipboard) = {
        let mut st = shared.write().await;
        if st.session.is_none()
            && st.pending_totp.is_none()
            && st.sharing.is_none()
            && st.ssh_agent.is_none()
            && st.launcher_target.is_none()
        {
            return;
        }
        let handles = st.take_secrets_for_lock_with_reason(reason);
        let clipboard = st.clipboard.clone();
        (handles, clipboard)
    };

    handles.local_llm.cancel_download().await;
    handles.local_llm.unload_model().await;
    handles.llama_engine.cancel_install().await;
    handles.llama_engine.unload().await;
    handles.ai_clear.invalidate();
    if let Ok(mut guard) = handles.ai.try_lock() {
        guard.clear_conversation();
    }
    if let Some(mut agent) = handles.ssh_agent {
        agent.stop().await;
    }
    if let Some(mut srv) = handles.sharing {
        srv.stop_service().await;
    }
    if let Some(handle) = handles.sync_handle {
        handle.abort();
    }
    let _ = clipboard.clear_now(app);

    if let Some(handle) = app {
        use tauri::Manager;
        let _ = handle.emit_to("launcher", "launcher-clear", ());
        if let Some(launcher) = handle.get_webview_window("launcher") {
            let _ = launcher.hide();
        }
        let _ = handle.emit(
            "vault-locked",
            VaultLockedEvent {
                reason: reason.to_string(),
            },
        );
        crate::tray::refresh_tray_visuals(shared, handle).await;
    }
}

/// Background idle & behavioral step-up timeout monitor checking every 1 second
/// so the 15-second behavioral step-up lock fires promptly.
pub fn spawn_idle_monitor(shared: SharedState, app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            let lock_reason = {
                let mut st = shared.write().await;
                if st.is_idle_expired() {
                    Some("idle_timeout")
                } else if st
                    .behavioral
                    .as_mut()
                    .and_then(|b| b.check_stepup_expiry())
                    .is_some()
                {
                    Some("behavioral_anomaly")
                } else {
                    None
                }
            };
            let llama_idle = {
                let st = shared.read().await;
                Arc::clone(&st.llama_engine)
            };
            let _ = llama_idle.unload_if_idle().await;
            if let Some(reason) = lock_reason {
                lock_vault_and_wipe(&shared, Some(&app), reason).await;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[tokio::test]
    async fn lock_vault_wipes_session_and_twofa_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let mut st = AppState::from_base_dir(dir.path().to_path_buf());
        let session = VaultSession::create_new(&st.config, "Correct#Horse99Vault!").unwrap();
        st.twofa.begin_enrollment("alice@example.com").unwrap();
        assert!(st.twofa.has_secret());

        st.session = Some(session);
        let shared = Arc::new(RwLock::new(st));
        assert!(shared.read().await.require_session().is_ok());

        lock_vault_and_wipe(&shared, None, "manual").await;

        let guard = shared.read().await;
        assert!(guard.session.is_none());
        assert!(!guard.twofa.has_secret());
        assert!(guard.require_session().is_err());
    }

    #[tokio::test]
    async fn idle_expiry_respects_timeout_and_touch_activity() {
        let dir = tempfile::tempdir().unwrap();
        let mut st = AppState::from_base_dir(dir.path().to_path_buf());
        let session = VaultSession::create_new(&st.config, "Correct#Horse99Vault!").unwrap();
        st.session = Some(session);
        st.auto_lock_minutes = 1;
        assert!(!st.is_idle_expired());

        // Simulate elapsed > 60s
        st.last_activity = Instant::now() - Duration::from_secs(65);
        assert!(st.is_idle_expired());

        st.touch_activity();
        assert!(!st.is_idle_expired());
    }

    #[tokio::test]
    async fn end_to_end_vault_operations_and_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let st = AppState::from_base_dir(dir.path().to_path_buf());
        let session = VaultSession::create_new(&st.config, "Initial#Strong99Vault!").unwrap();

        let pwd_id = apm_core::passwords::save_password(
            &session.db,
            session.dek(),
            "github.com",
            "dev@example.com",
            "GitHub#Secret123!",
            "ssh recovery",
            false,
        )
        .unwrap();
        let note_id = apm_core::notes::save_note(
            &session.db,
            session.dek(),
            "Seed Phrase",
            "word1 word2 word3",
            false,
        )
        .unwrap();
        let plat_id = apm_core::backup_codes::create_backup_platform(
            &session.db,
            session.dek(),
            "GitHub",
            &["aaaa-1111".into(), "bbbb-2222".into()],
            Some(pwd_id),
        )
        .unwrap();

        assert_eq!(
            apm_core::passwords::list_password_summaries(&session.db, session.dek())
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            apm_core::notes::get_decrypted_note(&session.db, session.dek(), note_id)
                .unwrap()
                .title,
            "Seed Phrase"
        );
        assert_eq!(
            apm_core::backup_codes::list_backup_codes(&session.db, session.dek(), &plat_id)
                .unwrap()
                .len(),
            2
        );

        session
            .rotate_master_password(
                "Initial#Strong99Vault!",
                "Rotated#Strong99Vault!!",
                st.config.security.password_min_length,
                st.config.security.password_min_strength,
            )
            .unwrap();
        drop(session);

        assert!(VaultSession::unlock(&st.config, "Initial#Strong99Vault!").is_err());
        let unlocked = VaultSession::unlock(&st.config, "Rotated#Strong99Vault!!").unwrap();
        let dec = apm_core::passwords::get_decrypted_password(&unlocked.db, unlocked.dek(), pwd_id)
            .unwrap();
        assert_eq!(dec.password.as_str(), "GitHub#Secret123!");
    }

    #[tokio::test]
    async fn multiprofile_registry_bootstraps_isolates_brute_force_and_wipes_on_switch() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();

        // Pre-populate legacy single-vault DB at root before multi-profile bootstrap
        {
            let legacy_cfg = AppConfig::load(&root).unwrap();
            let sess = VaultSession::create_new(&legacy_cfg, "Personal#Strong99Vault!").unwrap();
            apm_core::passwords::save_password(
                &sess.db,
                sess.dek(),
                "personal-bank.com",
                "alice",
                "BankPass#1234",
                "personal",
                false,
            )
            .unwrap();
        }

        let mut st = AppState::from_base_dir(root.clone());
        assert_eq!(st.active_profile_id, "default");
        assert!(root.join("profiles.json").is_file());

        // Create second isolated profile (and confirm default `<root>/profiles/<id>` creation works too)
        let work_dir = root.join("work_vault_custom");
        let work_entry = st
            .registry
            .register_profile(
                &root,
                "Work Vault",
                crate::profiles::ProfileColor::Sky,
                Some(&work_dir.to_string_lossy()),
                false,
            )
            .unwrap();
        let default_sub = st
            .registry
            .register_profile(
                &root,
                "Travel",
                crate::profiles::ProfileColor::Violet,
                None,
                false,
            )
            .unwrap();
        assert!(default_sub.base_dir.starts_with(root.join("profiles")));

        // Overlap tests: root `data` or nested inside `work_dir` must be rejected cleanly
        let nested_dir = work_dir.join("nested");
        assert!(
            st.registry
                .register_profile(
                    &root,
                    "Overlap Root Data",
                    crate::profiles::ProfileColor::Amber,
                    Some(&root.join("data").to_string_lossy()),
                    false,
                )
                .is_err()
        );
        assert!(
            st.registry
                .register_profile(
                    &root,
                    "Overlap Test",
                    crate::profiles::ProfileColor::Amber,
                    Some(&nested_dir.to_string_lossy()),
                    false,
                )
                .is_err()
        );

        // Fail 2 attempts on default profile -> switch to Work -> switch back -> failure count preserved!
        let _ = st.active_tracker_mut().record_failure();
        let _ = st.active_tracker_mut().record_failure();
        st.apply_profile_switch(&work_entry.id);
        assert_eq!(st.active_profile_id, work_entry.id);
        assert!(!st.is_active_locked_out());

        st.apply_profile_switch("default");
        let third_fail = st.active_tracker_mut().record_failure();
        assert!(matches!(
            third_fail,
            apm_core::VaultError::MasterPasswordInvalid {
                attempts_remaining,
                ..
            } if attempts_remaining == st.config.security.max_login_attempts - 3
        ));

        let shared = Arc::new(RwLock::new(st));
        {
            let mut guard = shared.write().await;
            let sess = VaultSession::unlock(&guard.config, "Personal#Strong99Vault!").unwrap();
            guard.twofa.begin_enrollment("alice@example.com").unwrap();
            guard.session = Some(sess);
        }

        // Switching wipes active session & 2FA secrets cleanly
        lock_vault_and_wipe(&shared, None, "profile_switch").await;
        {
            let mut guard = shared.write().await;
            assert!(guard.session.is_none());
            assert!(!guard.twofa.has_secret());
            guard.apply_profile_switch(&work_entry.id);
            assert_eq!(guard.config.paths.base_dir, work_dir);
        }
    }

    #[tokio::test]
    async fn pending_totp_expires_on_idle_and_totp_tracker_persists() {
        let dir = tempfile::tempdir().unwrap();
        let mut st = AppState::from_base_dir(dir.path().to_path_buf());
        let sess = VaultSession::create_new(&st.config, "Initial#Strong99Vault!").unwrap();

        st.pending_totp = Some(PendingTotpSession {
            session: sess,
            twofa: TwoFactorService::new(),
            unlock_cadence: None,
        });
        st.auto_lock_minutes = 1;
        st.last_activity = Instant::now() - Duration::from_secs(61);
        assert!(st.is_idle_expired());

        let max_twofa = st.config.security.max_twofa_attempts;
        for _ in 0..max_twofa {
            let _ = st.active_totp_tracker_mut().record_failure();
        }
        assert!(matches!(
            st.active_totp_tracker_mut().ensure_allowed(),
            Err(apm_services::ServiceError::TwoFactorThrottled { .. })
        ));
    }

    #[tokio::test]
    async fn lock_vault_invalidates_ai_even_when_ai_mutex_held_and_bumps_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let mut st = AppState::from_base_dir(dir.path().to_path_buf());
        let session = VaultSession::create_new(&st.config, "Initial#Strong99Vault!").unwrap();
        st.session = Some(session);
        st.twofa.begin_enrollment("bob@example.com").unwrap();
        let start_epoch = st.lock_epoch;
        let ai_arc = Arc::clone(&st.ai);
        let shared = Arc::new(RwLock::new(st));

        // Hold AI mutex (simulating slow active inference), then trigger lock_vault_and_wipe (`BUG-017`).
        let _ai_busy = ai_arc.lock().await;
        lock_vault_and_wipe(&shared, None, "manual").await;

        let mut guard = shared.write().await;
        assert!(guard.session.is_none());
        assert_eq!(guard.lock_epoch, start_epoch + 1);
        guard.apply_profile_switch("default");
        assert!(!guard.twofa.has_secret());
    }
}
