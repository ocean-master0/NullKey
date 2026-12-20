#![allow(unsafe_code)]

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, HWND};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetAsyncKeyState, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP,
    KEYEVENTF_UNICODE, SendInput, VIRTUAL_KEY, VK_CONTROL, VK_LWIN, VK_MENU, VK_RETURN, VK_RWIN,
    VK_SHIFT, VK_TAB,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    GetForegroundWindow, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
    SetForegroundWindow,
};
use zeroize::Zeroizing;

use super::TargetWindowSnapshot;

#[allow(dead_code)]
pub const DEFAULT_AUTOTYPE_SEQUENCE: &str = "{USERNAME}{TAB}{PASSWORD}";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoTypeField {
    Username,
    Password,
    Totp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoTypeToken {
    Field(AutoTypeField),
    Tab,
    Enter,
    DelayMs(u64),
}

/// Strictly parses an Auto-Type macro template (failing closed on unknown `{...}` macros
/// or raw un-macroed characters so templates cannot smuggle unexpected shell text).
pub fn parse_autotype_sequence(pattern: &str) -> Result<Vec<AutoTypeToken>, String> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Err("Auto-Type sequence cannot be empty.".into());
    }

    let mut tokens = Vec::new();
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'{' {
            return Err(format!(
                "Unexpected character outside {{...}} macro at offset {i}; only explicit tokens ({{USERNAME}}, {{PASSWORD}}, {{TOTP}}, {{TAB}}, {{ENTER}}, {{DELAY ms}}) are permitted."
            ));
        }
        let Some(rel_end) = trimmed[i + 1..].find('}') else {
            return Err("Unclosed '{' in Auto-Type sequence.".into());
        };
        let end = i + 1 + rel_end;
        let tag = trimmed[i + 1..end].trim();
        let upper = tag.to_ascii_uppercase();
        if upper == "USERNAME" {
            tokens.push(AutoTypeToken::Field(AutoTypeField::Username));
        } else if upper == "PASSWORD" {
            tokens.push(AutoTypeToken::Field(AutoTypeField::Password));
        } else if upper == "TOTP" {
            tokens.push(AutoTypeToken::Field(AutoTypeField::Totp));
        } else if upper == "TAB" {
            tokens.push(AutoTypeToken::Tab);
        } else if upper == "ENTER" {
            tokens.push(AutoTypeToken::Enter);
        } else if let Some(rest) = upper.strip_prefix("DELAY ") {
            let ms: u64 = rest
                .trim()
                .parse()
                .map_err(|_| format!("Invalid delay duration in '{{{tag}}}'"))?;
            if !(1..=3000).contains(&ms) {
                return Err("Auto-Type {DELAY ms} must be between 1 and 3000.".into());
            }
            tokens.push(AutoTypeToken::DelayMs(ms));
        } else {
            return Err(format!(
                "Unsupported or disallowed Auto-Type macro '{{{tag}}}'"
            ));
        }
        i = end + 1;
    }

    if tokens.is_empty() {
        return Err("Auto-Type sequence produced no actions.".into());
    }
    Ok(tokens)
}

pub fn read_window_title(hwnd: HWND) -> String {
    if hwnd.is_null() {
        return String::new();
    }
    // SAFETY: `hwnd` is checked non-null; GetWindowTextLengthW returns required buffer size.
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len as usize) + 2];
    // SAFETY: `buf` length exceeds `len + 1`.
    let actual = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
    if actual <= 0 {
        return String::new();
    }
    OsString::from_wide(&buf[..actual as usize])
        .to_string_lossy()
        .into_owned()
}

fn read_window_process_name(hwnd: HWND) -> String {
    if hwnd.is_null() {
        return String::new();
    }
    let mut pid: u32 = 0;
    // SAFETY: `hwnd` non-null; `pid` receives owning process ID.
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut pid);
    }
    if pid == 0 {
        return String::new();
    }
    // SAFETY: read-only limited handle query.
    let proc = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if proc.is_null() {
        return String::new();
    }
    let mut buf = vec![0u16; 520];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` holds `len` UTF-16 code units.
    let ok = unsafe { QueryFullProcessImageNameW(proc, 0, buf.as_mut_ptr(), &mut len) };
    // SAFETY: `proc` was opened above.
    unsafe {
        CloseHandle(proc);
    }
    if ok == 0 || len == 0 {
        return String::new();
    }
    let full = OsString::from_wide(&buf[..len as usize])
        .to_string_lossy()
        .into_owned();
    Path::new(&full)
        .file_name()
        .and_then(|s| s.to_str())
        .map(ToString::to_string)
        .unwrap_or(full)
}

/// Inspects an explicit HWND (`foreground_hwnd`) while rejecting any NullKey self-HWND.
pub fn snapshot_from_hwnd(
    hwnd_raw: isize,
    excluded_hwnds: &[isize],
) -> Option<TargetWindowSnapshot> {
    if hwnd_raw == 0 || excluded_hwnds.contains(&hwnd_raw) {
        return None;
    }
    let hwnd = hwnd_raw as HWND;
    let title = read_window_title(hwnd);
    let process_name = read_window_process_name(hwnd);
    Some(TargetWindowSnapshot {
        hwnd: hwnd_raw,
        title,
        process_name,
    })
}

/// Captures the current OS foreground window BEFORE showing Quick-Launcher so NullKey
/// targets Chrome/VSCode/Terminal cleanly and never targets its own windows.
pub fn capture_foreground_target(excluded_hwnds: &[isize]) -> Option<TargetWindowSnapshot> {
    // SAFETY: Win32 thread-safe foreground query.
    let fg = unsafe { GetForegroundWindow() };
    snapshot_from_hwnd(fg as isize, excluded_hwnds)
}

fn verify_target_focus_intact(target: &TargetWindowSnapshot) -> Result<(), String> {
    if target.hwnd == 0 {
        return Err("No valid target window captured for Auto-Type.".into());
    }
    // SAFETY: Returns current OS foreground window handle.
    let current = unsafe { GetForegroundWindow() } as isize;
    if current != target.hwnd {
        return Err(
            "Focus changed away from target window; Auto-Type aborted to protect secrets.".into(),
        );
    }
    let live_title = read_window_title(target.hwnd as HWND);
    if !target.title.is_empty() && live_title != target.title {
        return Err("Target window title changed mid-fill; Auto-Type aborted for safety.".into());
    }
    Ok(())
}

fn release_modifiers_safely() {
    let watched = [VK_CONTROL, VK_SHIFT, VK_MENU, VK_LWIN, VK_RWIN];
    let deadline = Instant::now() + Duration::from_millis(400);
    loop {
        let any_down = watched.iter().any(|&vk| {
            // SAFETY: Virtual key state query.
            unsafe { (GetAsyncKeyState(i32::from(vk)) as u16 & 0x8000) != 0 }
        });
        if !any_down || Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }

    let mut inputs: Vec<INPUT> = Vec::with_capacity(watched.len());
    for vk in watched {
        inputs.push(make_vk_input(vk, KEYEVENTF_KEYUP));
    }
    if !inputs.is_empty() {
        // SAFETY: Valid slice of KEYBDINPUT structures.
        unsafe {
            SendInput(
                inputs.len() as u32,
                inputs.as_ptr(),
                std::mem::size_of::<INPUT>() as i32,
            );
        }
    }
}

fn make_vk_input(vk: VIRTUAL_KEY, flags: u32) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: vk,
                wScan: 0,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn make_unicode_input(code_unit: u16, keyup: bool) -> INPUT {
    INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: 0,
                wScan: code_unit,
                dwFlags: KEYEVENTF_UNICODE | if keyup { KEYEVENTF_KEYUP } else { 0 },
                time: 0,
                dwExtraInfo: 0,
            },
        },
    }
}

fn send_vk_tap(vk: VIRTUAL_KEY) -> Result<(), String> {
    let mut seq = [make_vk_input(vk, 0), make_vk_input(vk, KEYEVENTF_KEYUP)];
    // SAFETY: Stack array of 2 valid KEYBDINPUT events.
    let sent = unsafe {
        SendInput(
            seq.len() as u32,
            seq.as_mut_ptr(),
            std::mem::size_of::<INPUT>() as i32,
        )
    };
    if sent != seq.len() as u32 {
        return Err("Win32 SendInput was blocked by OS privilege level or UIPI (e.g. elevated target window).".into());
    }
    Ok(())
}

fn send_unicode_text_checked(target: &TargetWindowSnapshot, text: &str) -> Result<(), String> {
    let units: zeroize::Zeroizing<Vec<u16>> =
        zeroize::Zeroizing::new(text.encode_utf16().collect());
    for chunk in units.chunks(8) {
        verify_target_focus_intact(target)?;
        let mut events = Vec::with_capacity(chunk.len() * 2);
        for &u in chunk {
            events.push(make_unicode_input(u, false));
            events.push(make_unicode_input(u, true));
        }
        // SAFETY: Valid slice of KEYEVENTF_UNICODE events.
        let sent = unsafe {
            SendInput(
                events.len() as u32,
                events.as_mut_ptr(),
                std::mem::size_of::<INPUT>() as i32,
            )
        };
        if sent != events.len() as u32 {
            return Err(
                "Win32 SendInput blocked during Auto-Type (UIPI / elevated window or canceled)."
                    .into(),
            );
        }
        thread::sleep(Duration::from_millis(6));
    }
    Ok(())
}

/// Executes an Auto-Type sequence cleanly into `target` while re-verifying focus before every token.
pub fn execute_autotype(
    target: &TargetWindowSnapshot,
    pattern: &str,
    username: &str,
    password: &Zeroizing<String>,
    totp: Option<&str>,
) -> Result<(), String> {
    if target.hwnd == 0 {
        return Err("No valid target window captured for Auto-Type.".into());
    }
    let tokens = parse_autotype_sequence(pattern)?;

    // Allow launcher hide animation to settle, then restore focus to target with bounded retries (`BUG-047`).
    thread::sleep(Duration::from_millis(90));
    let mut focus_ok = false;
    let mut last_err = String::new();
    for delay_ms in [50u64, 70, 90] {
        // SAFETY: Valid non-zero target HWND captured prior to showing Launcher.
        let fg_accepted = unsafe { SetForegroundWindow(target.hwnd as HWND) };
        thread::sleep(Duration::from_millis(delay_ms));
        match verify_target_focus_intact(target) {
            Ok(()) => {
                focus_ok = true;
                break;
            }
            Err(e) => {
                last_err = if fg_accepted == 0 {
                    format!(
                        "Windows declined focus transfer to target window ({e}). Click inside the target field and retry."
                    )
                } else {
                    e
                };
            }
        }
    }
    if !focus_ok {
        return Err(last_err);
    }
    release_modifiers_safely();
    verify_target_focus_intact(target)?;

    for token in tokens {
        verify_target_focus_intact(target)?;
        match token {
            AutoTypeToken::Field(AutoTypeField::Username) => {
                send_unicode_text_checked(target, username)?;
            }
            AutoTypeToken::Field(AutoTypeField::Password) => {
                send_unicode_text_checked(target, password.as_str())?;
            }
            AutoTypeToken::Field(AutoTypeField::Totp) => {
                let code = totp.ok_or_else(|| {
                    "Auto-Type sequence includes {TOTP}, but this entry has no TOTP configured."
                        .to_string()
                })?;
                send_unicode_text_checked(target, code)?;
            }
            AutoTypeToken::Tab => {
                send_vk_tap(VK_TAB)?;
                thread::sleep(Duration::from_millis(25));
            }
            AutoTypeToken::Enter => {
                send_vk_tap(VK_RETURN)?;
                thread::sleep(Duration::from_millis(25));
            }
            AutoTypeToken::DelayMs(ms) => {
                thread::sleep(Duration::from_millis(ms));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autotype_parser_validates_known_macros_and_rejects_arbitrary_or_malformed_tokens() {
        let parsed =
            parse_autotype_sequence("{USERNAME}{TAB}{PASSWORD}{DELAY 250}{ENTER}").unwrap();
        assert_eq!(
            parsed,
            vec![
                AutoTypeToken::Field(AutoTypeField::Username),
                AutoTypeToken::Tab,
                AutoTypeToken::Field(AutoTypeField::Password),
                AutoTypeToken::DelayMs(250),
                AutoTypeToken::Enter,
            ]
        );

        assert!(parse_autotype_sequence("{SHELL_EXEC}").is_err());
        assert!(parse_autotype_sequence("rawtext{PASSWORD}").is_err());
        assert!(parse_autotype_sequence("{DELAY 99999}").is_err());
        assert!(parse_autotype_sequence("").is_err());
    }

    #[test]
    fn snapshot_rejects_self_and_zero_hwnd_and_execute_fails_closed_on_zero_hwnd() {
        assert!(snapshot_from_hwnd(0, &[10, 20]).is_none());
        assert!(snapshot_from_hwnd(10, &[10, 20]).is_none());

        let zero_target = TargetWindowSnapshot {
            hwnd: 0,
            title: String::new(),
            process_name: String::new(),
        };
        let pw = Zeroizing::new("Secret#2026".into());
        assert!(
            execute_autotype(&zero_target, DEFAULT_AUTOTYPE_SEQUENCE, "user", &pw, None).is_err()
        );
    }
}
