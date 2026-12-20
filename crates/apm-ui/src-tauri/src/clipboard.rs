use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Emitter};
use tokio::sync::watch;

pub const DEFAULT_CLIPBOARD_CLEAR_SECS: u64 = 30;

pub trait ClipboardBackend: Send + Sync {
    fn set_text(&self, text: &str) -> Result<(), String>;
    fn set_sensitive_text(&self, text: &str) -> Result<(), String> {
        self.set_text(text)
    }
    fn get_text(&self) -> Result<String, String>;
}

#[derive(Default)]
pub struct SystemClipboard;

impl ClipboardBackend for SystemClipboard {
    fn set_text(&self, text: &str) -> Result<(), String> {
        let mut cb = arboard::Clipboard::new().map_err(|e| format!("clipboard init: {e}"))?;
        cb.set_text(text.to_string())
            .map_err(|e| format!("clipboard write: {e}"))
    }

    fn set_sensitive_text(&self, text: &str) -> Result<(), String> {
        if crate::platform::set_private_clipboard_text(text)? {
            return Ok(());
        }
        self.set_text(text)
    }

    fn get_text(&self) -> Result<String, String> {
        let mut cb = arboard::Clipboard::new().map_err(|e| format!("clipboard init: {e}"))?;
        cb.get_text().map_err(|e| format!("clipboard read: {e}"))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ClipboardCountdownEvent {
    pub active: bool,
    pub remaining_seconds: u64,
    pub total_seconds: u64,
    pub generation: u64,
    pub label: String,
}

#[derive(Default)]
struct ClipboardState {
    expected_hash: Option<[u8; 32]>,
    generation: u64,
    cancel_tx: Option<watch::Sender<bool>>,
}

#[derive(Clone)]
pub struct ClipboardManager {
    backend: Arc<dyn ClipboardBackend>,
    state: Arc<Mutex<ClipboardState>>,
}

impl Default for ClipboardManager {
    fn default() -> Self {
        Self::with_backend(Arc::new(SystemClipboard))
    }
}

impl ClipboardManager {
    pub fn with_backend(backend: Arc<dyn ClipboardBackend>) -> Self {
        Self {
            backend,
            state: Arc::new(Mutex::new(ClipboardState::default())),
        }
    }

    /// Copy `secret` directly to the OS clipboard inside Rust and schedule a 30s
    /// hash- and generation-checked auto-clear. Secret never passes through JS.
    pub fn copy_secret(
        &self,
        secret: &str,
        label: &str,
        ttl_secs: u64,
        app: Option<AppHandle>,
    ) -> Result<(u64, u64), String> {
        let digest = sha256_bytes(secret);
        let ttl = ttl_secs.max(1);

        let (generation, cancel_rx) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| "clipboard mutex poisoned".to_string())?;
            // Perform OS clipboard write while holding `state` so concurrent `clear_now`
            // / `copy_secret` calls cannot observe a stale `expected_hash` (`BUG-018`).
            self.backend.set_sensitive_text(secret)?;
            if let Some(prev) = guard.cancel_tx.take() {
                let _ = prev.send(true);
            }
            guard.generation = guard.generation.wrapping_add(1);
            guard.expected_hash = Some(digest);
            let (tx, rx) = watch::channel(false);
            guard.cancel_tx = Some(tx);
            (guard.generation, rx)
        };

        emit_countdown(
            app.as_ref(),
            ClipboardCountdownEvent {
                active: true,
                remaining_seconds: ttl,
                total_seconds: ttl,
                generation,
                label: label.to_string(),
            },
        );

        let manager = self.clone();
        let label_owned = label.to_string();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut rx = cancel_rx;
                for remaining in (0..ttl).rev() {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {
                            if remaining == 0 {
                                // Retry transient clipboard contention errors (`BUG-018`) before ending countdown.
                                let mut cancelled = false;
                                for attempt in 0..3 {
                                    if manager.clear_if_matching(digest, generation).is_ok() {
                                        break;
                                    }
                                    if attempt < 2 {
                                        tokio::select! {
                                            _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                                            _ = rx.changed() => {
                                                cancelled = true;
                                                break;
                                            }
                                        }
                                    }
                                }
                                if cancelled {
                                    break;
                                }
                                emit_countdown(
                                    app.as_ref(),
                                    ClipboardCountdownEvent {
                                        active: false,
                                        remaining_seconds: 0,
                                        total_seconds: ttl,
                                        generation,
                                        label: label_owned.clone(),
                                    },
                                );
                            } else {
                                emit_countdown(
                                    app.as_ref(),
                                    ClipboardCountdownEvent {
                                        active: true,
                                        remaining_seconds: remaining,
                                        total_seconds: ttl,
                                        generation,
                                        label: label_owned.clone(),
                                    },
                                );
                            }
                        }
                        _ = rx.changed() => {
                            break;
                        }
                    }
                }
            });
        }

        Ok((ttl, generation))
    }

    /// Clear OS clipboard only if both generation ID and current clipboard SHA-256 match.
    pub fn clear_if_matching(
        &self,
        expected_hash: [u8; 32],
        generation: u64,
    ) -> Result<bool, String> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| "clipboard mutex poisoned".to_string())?;
        if guard.generation != generation || guard.expected_hash != Some(expected_hash) {
            return Ok(false);
        }

        let cleared = match self.backend.get_text() {
            Ok(current) if sha256_bytes(&current) == expected_hash => {
                self.backend.set_sensitive_text("")?;
                true
            }
            // Non-text clipboard data (image/file) means the user replaced our secret externally (`BUG-040`).
            Ok(_) | Err(_) => false,
        };
        guard.expected_hash = None;
        guard.cancel_tx = None;
        Ok(cleared)
    }

    /// Clear active vault secret immediately (used on explicit Clear Now click or vault lock).
    pub fn clear_now(&self, app: Option<&AppHandle>) -> Result<bool, String> {
        let (cleared, generation) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| "clipboard mutex poisoned".to_string())?;
            let cleared = if let Some(hash) = guard.expected_hash {
                match self.backend.get_text() {
                    Ok(current) if sha256_bytes(&current) == hash => {
                        self.backend.set_sensitive_text("")?;
                        true
                    }
                    // Non-text OS clipboard data means external content replaced the vault secret (`BUG-040`).
                    Ok(_) | Err(_) => false,
                }
            } else {
                false
            };
            // Only drop expected_hash & cancel active timer AFTER clipboard clear succeeds (`BUG-018`).
            if let Some(prev) = guard.cancel_tx.take() {
                let _ = prev.send(true);
            }
            guard.expected_hash = None;
            (cleared, guard.generation)
        };

        emit_countdown(
            app,
            ClipboardCountdownEvent {
                active: false,
                remaining_seconds: 0,
                total_seconds: DEFAULT_CLIPBOARD_CLEAR_SECS,
                generation,
                label: String::new(),
            },
        );
        Ok(cleared)
    }
}

fn sha256_bytes(text: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(text.as_bytes()));
    out
}

fn emit_countdown(app: Option<&AppHandle>, payload: ClipboardCountdownEvent) {
    if let Some(handle) = app {
        let _ = handle.emit("clipboard-countdown", payload);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct MockClipboard {
        value: Mutex<String>,
    }

    impl ClipboardBackend for MockClipboard {
        fn set_text(&self, text: &str) -> Result<(), String> {
            *self.value.lock().unwrap() = text.to_string();
            Ok(())
        }
        fn get_text(&self) -> Result<String, String> {
            Ok(self.value.lock().unwrap().clone())
        }
    }

    #[test]
    fn clear_if_matching_clears_copied_secret_after_expiry() {
        let mock = Arc::new(MockClipboard::default());
        let mgr = ClipboardManager::with_backend(mock.clone());
        let (_ttl, generation) = mgr
            .copy_secret("SuperSecret#99", "GitHub", 30, None)
            .unwrap();
        assert_eq!(mock.get_text().unwrap(), "SuperSecret#99");

        let hash = sha256_bytes("SuperSecret#99");
        assert!(mgr.clear_if_matching(hash, generation).unwrap());
        assert_eq!(mock.get_text().unwrap(), "");
    }

    #[test]
    fn clear_if_matching_preserves_user_external_copy_and_ignores_stale_gen() {
        let mock = Arc::new(MockClipboard::default());
        let mgr = ClipboardManager::with_backend(mock.clone());

        let (_, gen1) = mgr.copy_secret("SecretOne!", "SiteA", 30, None).unwrap();
        let (_, gen2) = mgr.copy_secret("SecretTwo!", "SiteB", 30, None).unwrap();

        // Stale timer for gen1 must NOT clear gen2!
        assert!(
            !mgr.clear_if_matching(sha256_bytes("SecretOne!"), gen1)
                .unwrap()
        );
        assert_eq!(mock.get_text().unwrap(), "SecretTwo!");

        // User copies unrelated text externally; gen2 clear must preserve user's clipboard!
        mock.set_text("UserUnrelatedText").unwrap();
        assert!(
            !mgr.clear_if_matching(sha256_bytes("SecretTwo!"), gen2)
                .unwrap()
        );
        assert_eq!(mock.get_text().unwrap(), "UserUnrelatedText");
    }

    #[test]
    fn clear_now_preserves_hash_on_backend_error_and_succeeds_on_retry() {
        struct FlakyClearClipboard {
            value: Mutex<String>,
            fail_next_empty_set: Mutex<bool>,
        }
        impl ClipboardBackend for FlakyClearClipboard {
            fn set_text(&self, text: &str) -> Result<(), String> {
                if text.is_empty() {
                    let mut flag = self.fail_next_empty_set.lock().unwrap();
                    if *flag {
                        *flag = false;
                        return Err("transient clipboard lock".into());
                    }
                }
                *self.value.lock().unwrap() = text.to_string();
                Ok(())
            }
            fn get_text(&self) -> Result<String, String> {
                Ok(self.value.lock().unwrap().clone())
            }
        }

        let flaky = Arc::new(FlakyClearClipboard {
            value: Mutex::new(String::new()),
            fail_next_empty_set: Mutex::new(true),
        });
        let mgr = ClipboardManager::with_backend(flaky.clone());
        mgr.copy_secret("RetrySecret#2026", "Bank", 30, None)
            .unwrap();
        assert_eq!(flaky.get_text().unwrap(), "RetrySecret#2026");

        // First clear fails transiently -> must return Err AND keep expected_hash for retry!
        assert!(mgr.clear_now(None).is_err());
        assert_eq!(flaky.get_text().unwrap(), "RetrySecret#2026");

        // Second clear succeeds because expected_hash was NOT prematurely wiped (BUG-018)
        assert!(mgr.clear_now(None).unwrap());
        assert_eq!(flaky.get_text().unwrap(), "");
    }

    #[cfg(windows)]
    #[test]
    fn system_clipboard_sets_win32_history_and_cloud_exclusion_flags() {
        let cb = SystemClipboard;
        cb.set_sensitive_text("ShieldedSecret!2026").unwrap();
        assert_eq!(cb.get_text().unwrap(), "ShieldedSecret!2026");

        assert_eq!(
            crate::platform::windows::read_clipboard_dword_flag("CanIncludeInClipboardHistory")
                .unwrap(),
            Some(0)
        );
        assert_eq!(
            crate::platform::windows::read_clipboard_dword_flag("CanUploadToCloudClipboard")
                .unwrap(),
            Some(0)
        );
        assert_eq!(
            crate::platform::windows::read_clipboard_dword_flag(
                "ExcludeClipboardContentFromMonitorProcessing"
            )
            .unwrap(),
            Some(1)
        );

        cb.set_sensitive_text("").unwrap();
        assert_eq!(cb.get_text().unwrap(), "");
    }
}
