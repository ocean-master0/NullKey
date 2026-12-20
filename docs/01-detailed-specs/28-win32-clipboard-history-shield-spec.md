# 28 — Windows `Win+V` Clipboard History & Cloud Sync Privacy Shield (`NullKey`)

> **Document Status:** Implemented (`clipboard.rs` + `platform/windows.rs` + `SettingsWorkspace.tsx` — Pending Final Release Build)  
> **Target Crates:** `apm-ui` (`src-tauri/src/clipboard.rs`, `src-tauri/Cargo.toml`)  
> **Priority:** First (All copy paths depend on `ClipboardManager`)

---

## 1. Problem Statement & Threat Model

Currently, `crates/apm-ui/src-tauri/src/clipboard.rs` uses `arboard::Clipboard::set_text(secret)` inside `SystemClipboard::set_text`:
- While NullKey runs a 30-second hash- and generation-checked auto-clear timer (`BUG-018` / `DEFAULT_CLIPBOARD_CLEAR_SECS = 30`), **`arboard` only sets standard `CF_UNICODETEXT`**.
- On Windows 10 (1809+) and Windows 11, the OS Clipboard User Service (`cbdhsvc`) listens to `WM_CLIPBOARDUPDATE` immediately upon `CloseClipboard()`. If the user has **Clipboard History (`Win+V`)** or **Sync across devices** enabled in Windows Settings, Windows copies the plaintext secret into its local/cloud history cache **within milliseconds** — long before NullKey clears it 30 seconds later!
- Screen/clipboard monitoring utilities (e.g., third-party clipboard managers) also capture `CF_UNICODETEXT` unless exclusion metadata formats are present in the **same atomic clipboard transaction**.

---

## 2. Cryptographic & OS Solution Design

Windows respects **two official documented Clipboard Format Flags** placed on the clipboard during the exact same `OpenClipboard` -> `EmptyClipboard` -> `SetClipboardData` -> `CloseClipboard` transaction:

| Format Name (Registered via `RegisterClipboardFormatW`) | Value Payload | Effect on Windows 10/11 |
| :--- | :--- | :--- |
| `CanIncludeInClipboardHistory` | `4-byte DWORD = 0` (`0u32.to_le_bytes()`) | Blocks `Win+V` Clipboard History storage (`cbdhsvc`). |
| `CanUploadToCloudClipboard` | `4-byte DWORD = 0` (`0u32.to_le_bytes()`) | Blocks Microsoft Account cross-device cloud sync. |
| `ExcludeClipboardContentFromMonitorProcessing` | `0` or `4-byte DWORD = 1` (present format marker) | Signals compliant clipboard monitors (and Windows internal processors) not to log this item. |

### Critical Win32 Ordering Invariant
All 4 formats (`CF_UNICODETEXT` + the 3 privacy marker formats) **MUST** be committed inside a **single** `OpenClipboard(hwnd)` ... `CloseClipboard()` session:
1. Never call `SetClipboardData(CF_UNICODETEXT, ...)` and then reopen the clipboard later to add privacy flags — Windows triggers `WM_CLIPBOARDUPDATE` immediately on the first `CloseClipboard()`.
2. Retry `OpenClipboard` cleanly with tiny backoff (e.g., up to 5 attempts × 10 ms) if another app momentarily holds the clipboard lock, failing cleanly without panicking if locked out.

---

## 3. Exact Rust Architecture (`crates/apm-ui/src-tauri/src/clipboard.rs`)

### 3.1 Preserve `ClipboardBackend` Trait for Mockability & Cross-Platform Cleanliness
Keep the existing `ClipboardBackend` trait (`set_text` / `get_text`) intact, or extend cleanly with `set_ephemeral_secret(&self, text: &str) -> Result<(), String>`:

```rust
pub trait ClipboardBackend: Send + Sync {
    fn set_text(&self, text: &str) -> Result<(), String>;
    fn set_sensitive_text(&self, text: &str) -> Result<(), String> {
        self.set_text(text)
    }
    fn get_text(&self) -> Result<String, String>;
}
```
- `copy_secret(...)` calls `self.backend.set_sensitive_text(secret)?`.
- `clear_now()` / expiry auto-clear calls `self.backend.set_sensitive_text("")` (or `set_text("")`) so even clearing never pollutes history.
- Unit tests using mock `ClipboardBackend` continue working unchanged!

### 3.2 Windows Native `SystemClipboard::set_sensitive_text` Implementation
In `#[cfg(windows)] mod win_clipboard` inside `clipboard.rs`:
1. Encode `secret` to null-terminated UTF-16 (`Vec<u16>` ending with `0`), zeroizing the temporary `Vec<u16>` buffer right after copying into `GlobalAlloc(GMEM_MOVEABLE, byte_len)`.
2. Open clipboard with retry loop:
   - `OpenClipboard(HWND(null))` (up to 5 tries × 10 ms `std::thread::sleep` on `ERROR_ACCESS_DENIED`).
   - Use an RAII `struct ClipboardGuard;` whose `Drop` **always** calls `CloseClipboard()` so early `?` returns never wedge the Windows clipboard for the rest of the OS!
3. Call `EmptyClipboard()`.
4. Write `CF_UNICODETEXT` (`13u32`):
   - Allocate `HGLOBAL` (`GMEM_MOVEABLE | GMEM_ZEROINIT`), `GlobalLock`, copy UTF-16 bytes, `GlobalUnlock`, pass ownership to `SetClipboardData(CF_UNICODETEXT, HANDLE(hmem))`.
   - **Memory Ownership Rule:** After `SetClipboardData` succeeds, Windows owns `HGLOBAL` — do **NOT** call `GlobalFree`! Only call `GlobalFree` if `SetClipboardData` returns `NULL`/error.
5. Helper `set_clipboard_dword_flag(format_name: &str, value: u32)`:
   - Calls `RegisterClipboardFormatW(wide_null_terminated_name)`.
   - Allocates `4` bytes via `GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 4)`, writes `value.to_le_bytes()`, calls `SetClipboardData(fmt_id, handle)`.
   - Applied for:
     - `"CanIncludeInClipboardHistory"` -> `0u32`
     - `"CanUploadToCloudClipboard"` -> `0u32`
     - `"ExcludeClipboardContentFromMonitorProcessing"` -> `1u32`
6. `drop(guard)` calls `CloseClipboard()`, emitting a single atomic `WM_CLIPBOARDUPDATE` where Windows sees `CanIncludeInClipboardHistory = 0` & `CanUploadToCloudClipboard = 0`.
7. Zeroize local temporary `Vec<u16>` right before returning.

### 3.3 Non-Windows Fallback (`#[cfg(not(windows))]`)
On Linux/macOS builds, `set_sensitive_text` delegates to `arboard` (`self.set_text(text)`) so workspace cross-compilation stays green.

---

## 4. Cargo & Unsafe-Code Audit Plan

- **`crates/apm-ui/src-tauri/Cargo.toml`:**
  Add Win32 features to existing `windows-sys`:
  `"Win32_System_DataExchange"`, `"Win32_System_Memory"`, `"Win32_Foundation"` (`Win32_System_Memory` & `Win32_Foundation` are already enabled; verify `"Win32_System_DataExchange"` is added for `OpenClipboard`, `EmptyClipboard`, `SetClipboardData`, `CloseClipboard`, `RegisterClipboardFormatW`).
- **`unsafe` Scope Encapsulation:**
  Keep all raw Win32 clipboard pointer operations strictly inside a single well-commented `mod win_clipboard` with RAII guards (`ClipboardGuard`, `HGlobalGuard` freeing on error before `SetClipboardData` transfer) and `zeroize` on temporary `Vec<u16>`.

---

## 5. Status & Verification Checklist

### Implementation Checklist
- [ ] Enable `Win32_System_DataExchange` in `crates/apm-ui/src-tauri/Cargo.toml`.
- [ ] Implement `win_clipboard::write_private_text` with RAII `ClipboardGuard` + retry loop + UTF-16 cleanup.
- [ ] Update `SystemClipboard::set_sensitive_text` and route `ClipboardManager::copy_secret` through `set_sensitive_text`.
- [ ] Expose `clipboard_privacy_shield_active: true` inside `SettingsOverview` / status strip tooltip (optional UI badge showing `Win+V History Blocked`).

### Required Tests
1. **Automated Unit Test (`clipboard.rs` on Windows):**
   - Call `SystemClipboard::default().set_sensitive_text("ShieldedSecret!2026")`, immediately open Win32 clipboard (`OpenClipboard`) -> verify `GetClipboardData(CF_UNICODETEXT)` returns `"ShieldedSecret!2026"`, AND verify `GetClipboardData(RegisterClipboardFormatW("CanIncludeInClipboardHistory"))` reads `0u32`, `CanUploadToCloudClipboard` reads `0u32`, and `ExcludeClipboardContentFromMonitorProcessing` is present! Then call `clear_now` and verify cleared.
2. **Existing Regression Suite:**
   - Ensure `clear_if_matching_clears_copied_secret_after_expiry`, `clear_if_matching_preserves_user_external_copy_and_ignores_stale_gen`, and `clear_now_preserves_hash_on_backend_error_and_succeeds_on_retry` remain passing.
3. **Manual OS Verification (`Win+V`):**
   - Enable Windows Settings -> System -> Clipboard -> *Clipboard history* & *Sync across your devices*, click **Copy Secret** in NullKey, press `Win+V` -> copied password must **NOT** appear in the Windows clipboard history panel.
