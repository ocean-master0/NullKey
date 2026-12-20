# 17 — Win32 Anti-Screenshot Shield & Windows Session Lock (`Win + L`) Hook

> **Status:** Architecture Specification (**Implemented (Audit Verified)**)  
> **Target Crates:** `apm-ui` (`crates/apm-ui/src-tauri/src/platform/windows.rs`, `src/main.rs`, `src/state.rs`, `commands/settings.rs`)

---

## 1. Purpose & Problem Solved
1. **Anti-Screenshot Shield:** When sharing screen over Zoom/Teams/Discord, or if background spyware captures screenshots, unlocked passwords and notes visible inside NullKey can be captured. Calling Win32 `SetWindowDisplayAffinity` hides the app's content from screen capture APIs (rendered black to capture tools while remaining normal to the user's monitor).
2. **Workstation Lock Hook (`Win + L`):** Currently `platform/windows.rs` listens only for `WM_POWERBROADCAST` (`PBT_APMSUSPEND` sleep/hibernate). When a user walks away and presses **`Win + L`** (locks Windows without sleeping), NullKey stays unlocked until idle timeout expires! Subscribing to `WTSRegisterSessionNotification` ensures pressing `Win + L` or switching Windows user locks NullKey instantaneously.

---

## 2. Win32 API & Crate Verification

### 2.1 `crates/apm-ui/src-tauri/Cargo.toml`
Existing dependency `windows-sys = "0.61.2"` requires only adding one feature (`Win32_System_RemoteDesktop` for `WTSRegisterSessionNotification` / `WTS_SESSION_LOCK`, while `SetWindowDisplayAffinity` lives under `Win32_UI_WindowsAndMessaging` already enabled!). Verify `cargo check` for exact `windows-sys 0.61.2` module names:
- `windows_sys::Win32::UI::WindowsAndMessaging::{SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_NONE}`
- `windows_sys::Win32::System::RemoteDesktop::{NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification, WTSUnRegisterSessionNotification}`
- Window message `WM_WTSSESSION_CHANGE` (`0x02B1`) and `wparam == WTS_SESSION_LOCK` (`0x7`) / `WTS_CONSOLE_DISCONNECT` (`0x2`).

---

## 3. Detailed Implementation Design

### 3.1 Anti-Screenshot Toggle (`set_capture_protection`)
1. **Persistence:**
   - Stored in SQLite `settings` table under `SETTING_CAPTURE_PROTECTION: &str = "ui_capture_protection"` (`bool`, **default `true`** or configurable — verify UX: note OBS/bandicam streamers or support screenshots might see black window if ON by default, so default `true` with prominent Settings toggle + subtle status tooltip `"Capture Shield Active"` is ideal, OR default `false` opt-in; **Recommend `true` on Vault Unlock or toggleable `true` default with clear banner in Settings**!).
2. **Apply on Window Creation & Setting Change:**
   - Obtain Win32 `HWND` cleanly from Tauri `WebviewWindow`:
     `#[cfg(windows)] let hwnd = window.hwnd()?.0 as HWND;`
   - Apply via safe wrapper in `platform/windows.rs`:
     ```rust
     pub fn set_window_capture_protection(hwnd_raw: isize, enabled: bool) -> bool
     ```
     Calls `SetWindowDisplayAffinity(hwnd_raw as _, if enabled { WDA_EXCLUDEFROMCAPTURE } else { WDA_NONE })`.
   - **Fallback Check (Older Windows 10 < Build 2004):** `WDA_EXCLUDEFROMCAPTURE` (`0x00000011`) requires Windows 10 version 2004+. If `SetWindowDisplayAffinity` fails (`== 0`), fall back gracefully to `WDA_MONITOR` (`0x00000001`) and return diagnostic status so the UI accurately reflects `"Protected"` vs `"Unsupported OS"` rather than panicking!
3. **Also Protect Secondary Windows (If Any):** Any future popout/Step-Up dialog inside the same `main` window inherits `HWND` protection automatically.

### 3.2 `Win + L` Workstation Session Lock Listener (`platform/windows.rs`)
Extend the existing dedicated Win32 message thread (`nullkey-win32-power-watch` in [windows.rs](file:///D:/All%20Project/Advanced%20Password%20Manager%20V2/crates/apm-ui/src-tauri/src/platform/windows.rs#L17-L100)) so zero extra background threads are spawned:
1. Right after `CreateWindowExW` succeeds (before entering the `GetMessageW` loop):
   ```rust
   let registered = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
   ```
2. Inside `power_wnd_proc`:
   - Existing: `WM_POWERBROADCAST` with `PBT_APMSUSPEND` -> sends `()` on `suspend_tx`.
   - New: `WM_WTSSESSION_CHANGE` with `wparam as u32 == WTS_SESSION_LOCK` (or `WTS_CONSOLE_DISCONNECT` for RDP disconnect!) -> sends `()` on `suspend_tx`.
   - Note on `WM_DESTROY`: call `WTSUnRegisterSessionNotification(hwnd)` if `registered != 0` and free `SuspendSenderBox` cleanly!
3. **Idempotent Lock Handler (`state.rs`):**
   - Look at `lock_vault_and_wipe` ([state.rs](file:///D:/All%20Project/Advanced%20Password%20Manager%20V2/crates/apm-ui/src-tauri/src/state.rs#L188-L217)): if user already locked manually or sleep + `Win + L` both fire within 50ms, check early if `session.is_none() && pending_totp.is_none()` so we don't emit duplicate `"vault-locked"` events or waste work!

---

## 4. Settings & IPC Surface
- Extend `SettingsOverview` with `capture_protection_enabled: bool`, `capture_protection_supported: bool`, `lock_on_win_lock: bool`.
- Add IPC command `settings_set_capture_protection(enabled: bool) -> IpcResult<bool>`:
  - Requires unlocked session, saves `SETTING_CAPTURE_PROTECTION` to SQLite, immediately applies `SetWindowDisplayAffinity` on `"main"` `WebviewWindow`.
- Add UI toggle in `SettingsWorkspace.tsx` under **Display & OS Hardening**:
  - Toggle 1: **Screen Capture & Screenshot Shield** (Hides NullKey from Zoom, OBS, Snipping Tool, & screen-grabbers).
  - Toggle 2: **Lock Vault on Windows Lock (`Win + L`) & Sleep** (Immediate DEK wipe when workstation locks).

---

## 5. Edge Cases & Verification Checklist
- **Already-Locked Vault on Wake:** Verify `lock_vault_and_wipe` is idempotent if `session` is already `None`.
- **Non-Windows Targets:** `platform/mod.rs` stubs `set_window_capture_protection` cleanly (`Ok(false)`) so Linux/macOS targets continue compiling with zero conditional breaks.
- **Safety Audit (`#![allow(unsafe_code)]`):** Isolate all FFI inside `platform/windows.rs` with explicit `// SAFETY:` comments verifying non-null `HWND` and initialized pointers.
- **Tests:** Manual QA verification on Windows 11/10: open Snipping Tool / OBS Window Capture with toggle ON -> window renders opaque black; press `Win + L`, unlock Windows -> NullKey shows Master Password lock screen immediately.
