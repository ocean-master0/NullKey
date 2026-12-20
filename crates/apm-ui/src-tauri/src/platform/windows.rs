#![allow(unsafe_code)]

use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::mpsc;
use windows_sys::Win32::Foundation::{GlobalFree, HANDLE, HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
#[cfg(test)]
use windows_sys::Win32::System::DataExchange::GetClipboardData;
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{
    GMEM_MOVEABLE, GMEM_ZEROINIT, GlobalAlloc, GlobalLock, GlobalUnlock,
};
use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
use windows_sys::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, MOD_WIN, RegisterHotKey, UnregisterHotKey,
    VK_F1, VK_RETURN, VK_SPACE, VK_TAB,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GWLP_USERDATA, GetMessageW,
    GetWindowLongPtrW, MSG, PBT_APMSUSPEND, PostMessageW, RegisterClassW, SetWindowDisplayAffinity,
    SetWindowLongPtrW, TranslateMessage, WDA_EXCLUDEFROMCAPTURE, WDA_MONITOR, WDA_NONE, WM_APP,
    WM_DESTROY, WM_HOTKEY, WM_NCCREATE, WM_POWERBROADCAST, WM_WTSSESSION_CHANGE, WNDCLASSW,
    WTS_CONSOLE_DISCONNECT, WTS_SESSION_LOCK,
};
use zeroize::Zeroize;

use super::SleepOrSessionEvent;

const HOTKEY_ID_LAUNCHER: i32 = 1;
const WM_APP_REBIND_HOTKEY: u32 = WM_APP + 1;

struct SuspendSenderBox {
    tx: mpsc::UnboundedSender<SleepOrSessionEvent>,
    desired_hotkey: Arc<Mutex<(u32, u32, String)>>,
    hotkey_status: Arc<Mutex<(bool, Option<String>)>>,
}

#[derive(Clone)]
pub struct WindowsHotkeyController {
    hwnd_raw: Arc<AtomicIsize>,
    desired_hotkey: Arc<Mutex<(u32, u32, String)>>,
    status: Arc<Mutex<(bool, Option<String>)>>,
}

impl WindowsHotkeyController {
    pub fn rebind(&self, spec: &str) -> (bool, Option<String>) {
        let parsed = match parse_hotkey_spec(spec) {
            Ok(p) => p,
            Err(err) => {
                if let Ok(mut g) = self.status.lock() {
                    *g = (false, Some(err.clone()));
                }
                return (false, Some(err));
            }
        };
        if let Ok(mut guard) = self.desired_hotkey.lock() {
            *guard = parsed;
        }
        let hwnd = self.hwnd_raw.load(Ordering::Acquire);
        if hwnd == 0 {
            return (false, Some("Watcher window not ready yet.".into()));
        }
        let (done_tx, done_rx) = std::sync::mpsc::channel::<(bool, Option<String>)>();
        let reply_box = Box::into_raw(Box::new(done_tx)) as LPARAM;
        // SAFETY: `hwnd` belongs to the hidden watcher thread; `reply_box` is reclaimed inside WndProc.
        let posted = unsafe { PostMessageW(hwnd as HWND, WM_APP_REBIND_HOTKEY, 0, reply_box) };
        if posted == 0 {
            // SAFETY: PostMessage failed so WndProc never received ownership of `reply_box`.
            unsafe {
                drop(Box::from_raw(
                    reply_box as *mut std::sync::mpsc::Sender<(bool, Option<String>)>,
                ));
            }
            return (
                false,
                Some("Failed to dispatch hotkey rebind message.".into()),
            );
        }
        done_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap_or_else(|_| (false, Some("Timed out rebinding global shortcut.".into())))
    }
}

/// Parses a human shortcut string such as `"CommandOrControl+Shift+Space"` or `"Ctrl+Alt+K"`
/// into Win32 `(MOD_* flags, virtual key code, normalized display)`.
pub fn parse_hotkey_spec(spec: &str) -> Result<(u32, u32, String), String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("Shortcut cannot be empty.".into());
    }
    let parts: Vec<&str> = trimmed
        .split('+')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect();
    if parts.len() < 2 {
        return Err(
            "Global shortcut must include at least one modifier (Ctrl, Alt, Shift) and a key."
                .into(),
        );
    }

    let mut mods: u32 = 0;
    for m in &parts[..parts.len() - 1] {
        match m.to_ascii_lowercase().as_str() {
            "ctrl" | "control" | "commandorcontrol" | "cmdorctrl" => mods |= MOD_CONTROL,
            "shift" => mods |= MOD_SHIFT,
            "alt" | "option" => mods |= MOD_ALT,
            "win" | "super" | "meta" => mods |= MOD_WIN,
            other => return Err(format!("Unknown shortcut modifier '{other}'.")),
        }
    }
    if mods == 0 {
        return Err("Global shortcut requires Ctrl, Alt, or Shift modifier.".into());
    }

    let key_part = parts[parts.len() - 1];
    let vk: u32 = match key_part.to_ascii_lowercase().as_str() {
        "space" => u32::from(VK_SPACE),
        "enter" | "return" => u32::from(VK_RETURN),
        "tab" => u32::from(VK_TAB),
        s if s.len() == 1 => {
            let b = s.as_bytes()[0].to_ascii_uppercase();
            if b.is_ascii_alphanumeric() {
                u32::from(b)
            } else {
                return Err(format!("Unsupported shortcut key '{key_part}'."));
            }
        }
        s if s.starts_with('f') => {
            let n: u32 = s[1..]
                .parse()
                .map_err(|_| format!("Unsupported function key '{key_part}'."))?;
            if (1..=12).contains(&n) {
                u32::from(VK_F1) + (n - 1)
            } else {
                return Err(format!("Unsupported function key '{key_part}'."));
            }
        }
        other => return Err(format!("Unsupported shortcut key '{other}'.")),
    };

    Ok((mods, vk, trimmed.to_string()))
}

fn apply_hotkey_registration(
    hwnd: HWND,
    mods: u32,
    vk: u32,
    label: &str,
) -> (bool, Option<String>) {
    // SAFETY: valid hidden watcher HWND owned by this thread.
    unsafe {
        let _ = UnregisterHotKey(hwnd, HOTKEY_ID_LAUNCHER);
        let ok = RegisterHotKey(hwnd, HOTKEY_ID_LAUNCHER, mods | MOD_NOREPEAT, vk);
        if ok != 0 {
            (true, None)
        } else {
            let err = std::io::Error::last_os_error();
            (
                false,
                Some(format!(
                    "Could not register global shortcut '{label}' (likely already claimed by another app: {err})."
                )),
            )
        }
    }
}

/// Spawns a dedicated Win32 message thread with a hidden top-level window listening for:
/// - `WM_POWERBROADCAST` (`PBT_APMSUSPEND`) — system sleep/hibernate
/// - `WM_WTSSESSION_CHANGE` (`WTS_SESSION_LOCK` / `WTS_CONSOLE_DISCONNECT`) — `Win + L` / switch user
/// - `WM_HOTKEY` — global Quick-Launcher shortcut (`CommandOrControl+Shift+Space` etc.)
pub fn spawn_power_and_hotkey_listener(
    suspend_tx: mpsc::UnboundedSender<SleepOrSessionEvent>,
    initial_shortcut: &str,
) -> (WindowsHotkeyController, (bool, Option<String>)) {
    let parsed_init = parse_hotkey_spec(initial_shortcut).unwrap_or_else(|_| {
        (
            MOD_CONTROL | MOD_SHIFT,
            u32::from(VK_SPACE),
            "CommandOrControl+Shift+Space".into(),
        )
    });
    let desired_hotkey = Arc::new(Mutex::new(parsed_init.clone()));
    let status = Arc::new(Mutex::new((false, None)));
    let hwnd_raw = Arc::new(AtomicIsize::new(0));

    let (init_tx, init_rx) = std::sync::mpsc::channel::<(bool, Option<String>)>();
    let desired_thread = Arc::clone(&desired_hotkey);
    let status_thread = Arc::clone(&status);
    let hwnd_thread = Arc::clone(&hwnd_raw);

    let _ = std::thread::Builder::new()
        .name("nullkey-win32-power-watch".into())
        .spawn(move || {
            let class_name: Vec<u16> = "NullKeyPowerWatchWindow\0".encode_utf16().collect();
            let title: Vec<u16> = "NullKey Power Watcher\0".encode_utf16().collect();
            let boxed = Box::into_raw(Box::new(SuspendSenderBox {
                tx: suspend_tx,
                desired_hotkey: Arc::clone(&desired_thread),
                hotkey_status: Arc::clone(&status_thread),
            }));

            // SAFETY: Win32 WNDCLASSW registration and hidden message-receiving top-level window
            // with owned raw pointer freed if creation fails or on WM_DESTROY.
            unsafe {
                let wc = WNDCLASSW {
                    style: 0,
                    lpfnWndProc: Some(power_wnd_proc),
                    cbClsExtra: 0,
                    cbWndExtra: 0,
                    hInstance: ptr::null_mut(),
                    hIcon: ptr::null_mut(),
                    hCursor: ptr::null_mut(),
                    hbrBackground: ptr::null_mut(),
                    lpszMenuName: ptr::null(),
                    lpszClassName: class_name.as_ptr(),
                };
                if RegisterClassW(&wc) == 0 {
                    drop(Box::from_raw(boxed));
                    let _ = init_tx.send((false, Some("RegisterClassW failed".into())));
                    return;
                }

                let hwnd = CreateWindowExW(
                    0,
                    class_name.as_ptr(),
                    title.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    boxed as *const _,
                );
                if hwnd.is_null() {
                    drop(Box::from_raw(boxed));
                    let _ = init_tx.send((false, Some("CreateWindowExW failed".into())));
                    return;
                }

                hwnd_thread.store(hwnd as isize, Ordering::Release);
                let _ = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);

                let init_res =
                    apply_hotkey_registration(hwnd, parsed_init.0, parsed_init.1, &parsed_init.2);
                if let Ok(mut g) = status_thread.lock() {
                    *g = init_res.clone();
                }
                let _ = init_tx.send(init_res);

                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }

                let _ = UnregisterHotKey(hwnd, HOTKEY_ID_LAUNCHER);
                let _ = WTSUnRegisterSessionNotification(hwnd);
            }
        });

    let init_status = init_rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .unwrap_or((
            false,
            Some("Timed out starting Win32 hotkey watcher.".into()),
        ));

    (
        WindowsHotkeyController {
            hwnd_raw,
            desired_hotkey,
            status,
        },
        init_status,
    )
}

// SAFETY: Invoked exclusively by Win32 message dispatch on the dedicated watcher thread.
unsafe extern "system" fn power_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        // SAFETY: `lparam` points to CREATESTRUCTW whose first field is `lpCreateParams`.
        unsafe {
            let cs_ptr = lparam as *const *const std::ffi::c_void;
            if !cs_ptr.is_null() {
                let sender_ptr = *cs_ptr as isize;
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, sender_ptr);
            }
        }
    } else if msg == WM_POWERBROADCAST && wparam as u32 == PBT_APMSUSPEND {
        // SAFETY: `GWLP_USERDATA` holds `SuspendSenderBox`.
        unsafe {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const SuspendSenderBox;
            if !ptr.is_null() {
                let _ = (*ptr).tx.send(SleepOrSessionEvent::SystemSuspend);
            }
        }
    } else if msg == WM_WTSSESSION_CHANGE
        && (wparam as u32 == WTS_SESSION_LOCK || wparam as u32 == WTS_CONSOLE_DISCONNECT)
    {
        // SAFETY: `GWLP_USERDATA` holds `SuspendSenderBox`.
        unsafe {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const SuspendSenderBox;
            if !ptr.is_null() {
                let _ = (*ptr).tx.send(SleepOrSessionEvent::WorkstationLock);
            }
        }
    } else if msg == WM_HOTKEY && wparam as i32 == HOTKEY_ID_LAUNCHER {
        // SAFETY: `GWLP_USERDATA` holds `SuspendSenderBox`.
        unsafe {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const SuspendSenderBox;
            if !ptr.is_null() {
                let _ = (*ptr).tx.send(SleepOrSessionEvent::GlobalHotkeyPressed);
            }
        }
    } else if msg == WM_APP_REBIND_HOTKEY {
        // SAFETY: `lparam` is an owned `Box<std::sync::mpsc::Sender<(bool, Option<String>)>>` sent by rebind().
        unsafe {
            let reply =
                Box::from_raw(lparam as *mut std::sync::mpsc::Sender<(bool, Option<String>)>);
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const SuspendSenderBox;
            let res = if !ptr.is_null() {
                let spec = (*ptr)
                    .desired_hotkey
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_else(|_| {
                        (
                            MOD_CONTROL | MOD_SHIFT,
                            u32::from(VK_SPACE),
                            "CommandOrControl+Shift+Space".into(),
                        )
                    });
                let out = apply_hotkey_registration(hwnd, spec.0, spec.1, &spec.2);
                if let Ok(mut g) = (*ptr).hotkey_status.lock() {
                    *g = out.clone();
                }
                out
            } else {
                (false, Some("Watcher state missing.".into()))
            };
            let _ = reply.send(res);
        }
        return 0;
    } else if msg == WM_DESTROY {
        // SAFETY: reclaim `SuspendSenderBox` cleanly on destruction.
        unsafe {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut SuspendSenderBox;
            if !ptr.is_null() {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                drop(Box::from_raw(ptr));
            }
        }
    }
    // SAFETY: Standard fallback message handling.
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

/// Configures `SetWindowDisplayAffinity` (`WDA_EXCLUDEFROMCAPTURE`, falling back to `WDA_MONITOR`
/// on Windows 10 builds older than 2004). Returns `(applied, supported)`.
pub fn set_window_capture_protection(hwnd_raw: isize, enabled: bool) -> (bool, bool) {
    if hwnd_raw == 0 {
        return (false, false);
    }
    let hwnd = hwnd_raw as HWND;
    if !enabled {
        // SAFETY: Valid Win32 HWND passed by Tauri window handle.
        let ok = unsafe { SetWindowDisplayAffinity(hwnd, WDA_NONE) };
        return (ok != 0, true);
    }
    // SAFETY: Valid Win32 HWND; `WDA_EXCLUDEFROMCAPTURE` excludes window from screen capture APIs.
    let ok = unsafe { SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) };
    if ok != 0 {
        return (true, true);
    }
    // Fallback for older Windows 10 versions (< 2004)
    // SAFETY: Valid Win32 HWND with `WDA_MONITOR`.
    let fallback_ok = unsafe { SetWindowDisplayAffinity(hwnd, WDA_MONITOR) };
    (fallback_ok != 0, fallback_ok != 0)
}

/// Returns free bytes available to the current user on the volume containing `path`.
/// Walks up ancestors if `path` does not yet exist on disk.
pub fn available_disk_bytes(path: &Path) -> Option<u64> {
    let mut probe = path;
    while !probe.exists() {
        probe = probe.parent()?;
    }
    let mut wide: Vec<u16> = probe.as_os_str().encode_wide().collect();
    wide.push(0);
    let mut free_bytes_available: u64 = 0;
    // SAFETY: `wide` is NUL-terminated UTF-16 pointing to an existing directory; out ptr is valid.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_bytes_available,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    (ok != 0).then_some(free_bytes_available)
}

struct ClipboardGuard;

impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        // SAFETY: Balance successful `OpenClipboard` even on early error return.
        unsafe {
            CloseClipboard();
        }
    }
}

fn open_clipboard_with_retry() -> Result<ClipboardGuard, String> {
    for attempt in 0..5 {
        // SAFETY: Opening desktop clipboard with NULL owner for atomic format replacement.
        if unsafe { OpenClipboard(ptr::null_mut()) } != 0 {
            return Ok(ClipboardGuard);
        }
        if attempt < 4 {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }
    Err("Failed to open Windows clipboard (in use by another application).".into())
}

fn write_clipboard_format_bytes(format_id: u32, bytes: &[u8]) -> Result<(), String> {
    if bytes.is_empty() {
        return Err("clipboard payload cannot be empty".into());
    }
    // SAFETY: Allocates moveable clipboard memory block sized to `bytes.len()`.
    let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, bytes.len()) };
    if hmem.is_null() {
        return Err("GlobalAlloc failed while writing Windows clipboard.".into());
    }
    // SAFETY: `hmem` is freshly allocated non-null global handle.
    let locked = unsafe { GlobalLock(hmem) };
    if locked.is_null() {
        // SAFETY: Free unattached `hmem` before returning error.
        unsafe {
            GlobalFree(hmem);
        }
        return Err("GlobalLock failed while writing Windows clipboard.".into());
    }
    // SAFETY: Destination has exact capacity `bytes.len()` and non-overlapping ownership.
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), locked as *mut u8, bytes.len());
        GlobalUnlock(hmem);
    }
    // SAFETY: Transfers ownership of `hmem` to the Windows clipboard ONLY on non-null return.
    let res: HANDLE = unsafe { SetClipboardData(format_id, hmem as HANDLE) };
    if res.is_null() {
        // SAFETY: `SetClipboardData` failed, so caller retains ownership and must free `hmem`.
        unsafe {
            GlobalFree(hmem);
        }
        return Err(format!("SetClipboardData failed for format {format_id}."));
    }
    Ok(())
}

fn register_format_id(wide_nul_name: &[u16]) -> Result<u32, String> {
    // SAFETY: `wide_nul_name` is a NUL-terminated UTF-16 clipboard format name.
    let id = unsafe { RegisterClipboardFormatW(wide_nul_name.as_ptr()) };
    if id == 0 {
        return Err("RegisterClipboardFormatW failed.".into());
    }
    Ok(id)
}

/// Writes `text` as `CF_UNICODETEXT` alongside Windows `CanIncludeInClipboardHistory = 0`,
/// `CanUploadToCloudClipboard = 0`, and `ExcludeClipboardContentFromMonitorProcessing = 1`
/// inside a single atomic `OpenClipboard`..`CloseClipboard` session (`Spec 28`).
pub fn set_private_clipboard_text(text: &str) -> Result<(), String> {
    let mut utf16: Vec<u16> = text.encode_utf16().chain(std::iter::once(0)).collect();
    let mut utf16_bytes = Vec::with_capacity(utf16.len() * 2);
    for unit in &utf16 {
        utf16_bytes.extend_from_slice(&unit.to_le_bytes());
    }
    utf16.zeroize();

    // Register all 3 privacy marker formats BEFORE opening/emptying clipboard (`BUG-013`).
    let fmt_history: Vec<u16> = "CanIncludeInClipboardHistory\0".encode_utf16().collect();
    let fmt_cloud: Vec<u16> = "CanUploadToCloudClipboard\0".encode_utf16().collect();
    let fmt_monitor: Vec<u16> = "ExcludeClipboardContentFromMonitorProcessing\0"
        .encode_utf16()
        .collect();
    let id_history = register_format_id(&fmt_history)?;
    let id_cloud = register_format_id(&fmt_cloud)?;
    let id_monitor = register_format_id(&fmt_monitor)?;

    let result = (|| -> Result<(), String> {
        let _guard = open_clipboard_with_retry()?;
        // SAFETY: Clipboard is exclusively opened by this thread.
        if unsafe { EmptyClipboard() } == 0 {
            return Err("EmptyClipboard failed.".into());
        }
        let inner = (|| -> Result<(), String> {
            write_clipboard_format_bytes(u32::from(CF_UNICODETEXT), &utf16_bytes)?;
            write_clipboard_format_bytes(id_history, &0u32.to_le_bytes())?;
            write_clipboard_format_bytes(id_cloud, &0u32.to_le_bytes())?;
            write_clipboard_format_bytes(id_monitor, &1u32.to_le_bytes())?;
            Ok(())
        })();
        if inner.is_err() {
            // Never commit unprotected `CF_UNICODETEXT` on partial flag write failure (`BUG-013`).
            unsafe {
                let _ = EmptyClipboard();
            }
        }
        inner
    })();

    utf16_bytes.zeroize();
    result
}

#[cfg(test)]
pub fn read_clipboard_dword_flag(name: &str) -> Result<Option<u32>, String> {
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let fmt_id = register_format_id(&wide)?;
    let _guard = open_clipboard_with_retry()?;
    // SAFETY: Clipboard is open; `GetClipboardData` returns handle owned by Windows until `CloseClipboard`.
    let handle = unsafe { GetClipboardData(fmt_id) };
    if handle.is_null() {
        return Ok(None);
    }
    // SAFETY: Locking clipboard-owned global memory for 4-byte DWORD read before `CloseClipboard`.
    let locked = unsafe { GlobalLock(handle as _) };
    if locked.is_null() {
        return Err("GlobalLock failed reading clipboard flag.".into());
    }
    let mut raw = [0u8; 4];
    // SAFETY: Format written by `set_private_clipboard_text` is 4 bytes (`u32::to_le_bytes`).
    unsafe {
        ptr::copy_nonoverlapping(locked as *const u8, raw.as_mut_ptr(), 4);
        GlobalUnlock(handle as _);
    }
    Ok(Some(u32::from_le_bytes(raw)))
}

#[cfg(test)]
mod hotkey_tests {
    use super::parse_hotkey_spec;

    #[test]
    fn parses_supported_hotkeys_and_rejects_invalid_specs() {
        let (mods, vk, _) = parse_hotkey_spec("CommandOrControl+Shift+Space").unwrap();
        assert_ne!(mods, 0);
        assert_eq!(vk, 0x20);

        let (mods2, vk2, _) = parse_hotkey_spec("Ctrl+Alt+K").unwrap();
        assert_ne!(mods2, 0);
        assert_eq!(vk2, u32::from(b'K'));

        assert!(parse_hotkey_spec("").is_err());
        assert!(parse_hotkey_spec("Space").is_err());
        assert!(parse_hotkey_spec("Ctrl+BadKeyName").is_err());
    }
}
