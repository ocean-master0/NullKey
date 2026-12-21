#[cfg(windows)]
pub mod windows;
#[cfg(windows)]
pub mod windows_autotype;
#[cfg(windows)]
pub mod windows_hw;

use apm_core::hardware_unlock::{HardwareKeyProvider, HardwareSlotKind, HardwareSlotRecord};
use apm_core::{Result as CoreResult, VaultError};
use serde::Serialize;
use std::path::Path;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

pub fn available_disk_bytes(path: &Path) -> Option<u64> {
    #[cfg(windows)]
    {
        windows::available_disk_bytes(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SleepOrSessionEvent {
    SystemSuspend,
    WorkstationLock,
    GlobalHotkeyPressed,
}

#[derive(Debug, Clone, Serialize)]
pub struct TargetWindowSnapshot {
    pub hwnd: isize,
    pub title: String,
    pub process_name: String,
}

#[derive(Clone, Default)]
pub struct HotkeyController {
    #[cfg(windows)]
    inner: Option<windows::WindowsHotkeyController>,
}

impl HotkeyController {
    pub fn rebind(&self, shortcut: &str) -> (bool, Option<String>) {
        #[cfg(windows)]
        {
            if let Some(ref c) = self.inner {
                return c.rebind(shortcut);
            }
            (false, Some("Hotkey listener not initialized.".into()))
        }
        #[cfg(not(windows))]
        {
            let _ = shortcut;
            (false, Some("Global shortcuts require Windows.".into()))
        }
    }
}

pub fn spawn_sleep_and_hotkey_listener(
    suspend_tx: mpsc::UnboundedSender<SleepOrSessionEvent>,
    initial_shortcut: &str,
) -> (HotkeyController, (bool, Option<String>)) {
    #[cfg(windows)]
    {
        let (controller, status) =
            windows::spawn_power_and_hotkey_listener(suspend_tx, initial_shortcut);
        (
            HotkeyController {
                inner: Some(controller),
            },
            status,
        )
    }
    #[cfg(not(windows))]
    {
        let _ = (suspend_tx, initial_shortcut);
        (HotkeyController::default(), (false, None))
    }
}

pub fn capture_foreground_target(excluded_hwnds: &[isize]) -> Option<TargetWindowSnapshot> {
    #[cfg(windows)]
    {
        windows_autotype::capture_foreground_target(excluded_hwnds)
    }
    #[cfg(not(windows))]
    {
        let _ = excluded_hwnds;
        None
    }
}

pub fn execute_autotype(
    target: &TargetWindowSnapshot,
    pattern: &str,
    username: &str,
    password: &Zeroizing<String>,
    totp: Option<&str>,
) -> Result<(), String> {
    #[cfg(windows)]
    {
        windows_autotype::execute_autotype(target, pattern, username, password, totp)
    }
    #[cfg(not(windows))]
    {
        let _ = (target, pattern, username, password, totp);
        Err("Keyboard Auto-Type is supported on Windows.".into())
    }
}

/// Applies OS-level screen-capture / screenshot shielding to the main application window.
/// Returns `(applied_ok, supported)`.
pub fn set_capture_protection(window: &tauri::WebviewWindow, enabled: bool) -> (bool, bool) {
    #[cfg(windows)]
    {
        if let Ok(hwnd) = window.hwnd() {
            return windows::set_window_capture_protection(hwnd.0 as isize, enabled);
        }
        (false, false)
    }
    #[cfg(not(windows))]
    {
        let _ = (window, enabled);
        (false, false)
    }
}

pub fn window_hwnd_raw(app: &tauri::AppHandle) -> isize {
    use tauri::Manager;
    #[cfg(windows)]
    {
        app.get_webview_window("main")
            .and_then(|w| w.hwnd().ok())
            .map_or(0, |h| h.0 as isize)
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        0
    }
}

pub fn clipboard_privacy_shield_supported() -> bool {
    cfg!(windows)
}

/// Writes clipboard text with Windows `Win+V` & Cloud Clipboard exclusion flags (`Ok(true)` if applied natively,
/// `Ok(false)` on platforms without native exclusion metadata).
pub fn set_private_clipboard_text(text: &str) -> Result<bool, String> {
    #[cfg(windows)]
    {
        windows::set_private_clipboard_text(text)?;
        Ok(true)
    }
    #[cfg(not(windows))]
    {
        let _ = text;
        Ok(false)
    }
}

pub fn hardware_availability() -> (bool, bool) {
    #[cfg(windows)]
    {
        (
            windows_hw::hello_is_available(),
            windows_hw::fido2_is_available(),
        )
    }
    #[cfg(not(windows))]
    {
        (false, false)
    }
}

pub fn enroll_hardware_credential(
    hwnd: isize,
    kind: HardwareSlotKind,
    label: &str,
    slot_id: &str,
    pepper: &[u8],
    salt: &[u8; 32],
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), String> {
    #[cfg(windows)]
    {
        match kind {
            HardwareSlotKind::WindowsHello => {
                windows_hw::hello_enroll_slot(hwnd, slot_id, pepper, salt)
            }
            HardwareSlotKind::Fido2HmacSecret => {
                let cred_id = windows_hw::fido2_enroll_credential(hwnd, label, slot_id)?;
                let hmac_secret = windows_hw::fido2_assert_hmac_secret(hwnd, &cred_id, salt)?;
                Ok((cred_id, hmac_secret))
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (hwnd, kind, label, slot_id, pepper, salt);
        Err("Hardware Quick-Unlock is currently supported on Windows 10/11.".into())
    }
}

pub fn delete_hardware_os_key(kind: HardwareSlotKind, slot_id: &str) {
    #[cfg(windows)]
    if kind == HardwareSlotKind::WindowsHello {
        windows_hw::hello_delete_slot_key(slot_id);
    }
    #[cfg(not(windows))]
    let _ = (kind, slot_id);
}

pub struct OsHardwareKeyProvider {
    pub hwnd: isize,
}

impl HardwareKeyProvider for OsHardwareKeyProvider {
    fn unseal_hw_secret(
        &self,
        slot: &HardwareSlotRecord,
        pepper: &[u8],
    ) -> CoreResult<zeroize::Zeroizing<[u8; 32]>> {
        #[cfg(windows)]
        {
            let sec = match slot.slot_kind {
                HardwareSlotKind::WindowsHello => windows_hw::hello_unwrap_slot(
                    self.hwnd,
                    &slot.id,
                    &slot.credential_id,
                    pepper,
                    &slot.salt,
                ),
                HardwareSlotKind::Fido2HmacSecret => {
                    windows_hw::fido2_assert_hmac_secret(self.hwnd, &slot.credential_id, &slot.salt)
                }
            }
            .map_err(VaultError::Authentication)?;
            Ok(sec)
        }
        #[cfg(not(windows))]
        {
            let _ = (slot, pepper);
            Err(VaultError::Authentication(
                "Hardware Quick-Unlock is unsupported on this OS.".into(),
            ))
        }
    }
}
