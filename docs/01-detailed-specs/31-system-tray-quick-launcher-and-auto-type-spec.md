# 31 — System Tray, Global Quick-Launcher (`Ctrl+Shift+Space`) & Opt-In Auto-Type (`NullKey`)

> **Document Status:** Implemented (Pending Final Release Build)  
> **Target Crates:** `apm-ui` (`src-tauri`, `tauri.conf.json`, `capabilities/`, React Frontend)  
> **Dependencies:** Build **after** Spec `28` (Win+V Clipboard Shield) and Spec `30` (Structured Cards/Identities/Custom Fields) so Quick-Launcher searches all item types and copies safely.

---

## 1. Objective & Design Philosophy

Because NullKey intentionally avoids installing a browser extension or web vault, users need an **ultra-fast desktop workflow** to fill credentials in Chrome, Edge, VS Code, terminals, or native desktop apps without alt-tabbing back to the main window or leaving passwords in clipboard history:
1. **System Tray (`TrayIconBuilder`):** Closing (`X`) or minimizing NullKey hides it cleanly to the Windows notification tray instead of losing active background state (with explicit **Quit**, **Lock Vault**, and **Lock All Profiles** tray controls).
2. **Global Quick-Launcher (`Ctrl+Shift+Space`):** A lightweight, Spotlight/Raycast-style floating window that captures the **previous active foreground window title & HWND** before opening, searches decrypted summaries in < 10 ms, and lets the user **Auto-Type**, **Copy (Win+V-blocked)**, or **Copy Live TOTP** without touching the mouse.
3. **Opt-In Keyboard Auto-Type (`SendInput`):** Types `{USERNAME}{TAB}{PASSWORD}` directly as keystrokes into the exact target window that had focus — **zero clipboard exposure**!

---

## 2. System Tray Lifecycle (`crates/apm-ui/src-tauri/src/tray.rs`)

### 2.1 Cargo & Config
- **`crates/apm-ui/src-tauri/Cargo.toml`:** Enable `features = ["tray-icon"]` on `tauri`.
- **Single-Instance Guard (Recommended):** Add `tauri-plugin-single-instance` so launching NullKey again from Start Menu focuses the hidden main window instead of spawning a second SQLite-contending process.

### 2.2 Tray Menu & Dynamic Lock Indicators
Build with Tauri v2 `TrayIconBuilder`:
- **Tooltip:** Dynamically updated via events:
  - Locked: `"NullKey — Vault Locked"`
  - Unlocked: `"NullKey — Unlocked (<active_profile_name>)"`
  - Step-up: `"NullKey — Verification Required"`
- **Tray Context Menu:**
  1. `Open NullKey` (`main` window `.show()` + `.unminimize()` + `.set_focus()`)
  2. `Quick Launcher (Ctrl+Shift+Space)` (`launcher` toggle)
  3. `---`
  4. `Lock Vault` (`lock_vault_and_wipe(..., "tray_lock")`, disabled when already locked)
  5. `Quit NullKey` (`lock_vault_and_wipe(..., "app_exit")` awaited **before** `app.exit(0)`)
- **Left Click on Tray Icon:** Toggle show/focus `main` window.

### 2.3 Close-to-Tray & Lock-on-Minimize Preferences (`settings` keys)
Add opt-in toggles in `SettingsWorkspace`:
- `minimize_to_tray: bool` (default `true` on close button `CloseRequested`: `api.prevent_close(); window.hide();` unless user chose *Quit* from tray!).
- `lock_on_minimize: bool` (default `false` — when `true`, hiding/minimizing `main` immediately runs `lock_vault_and_wipe` so closing the window locks keys cleanly while keeping tray fast-reopen ready).

---

## 3. Global Quick-Launcher (`Ctrl+Shift+Space` + `"launcher"` Window)

### 3.1 Multi-Window Setup (`tauri.conf.json` & `capabilities/launcher.json`)
Add a dedicated second WebView window in `tauri.conf.json`:
```json
{
  "label": "launcher",
  "title": "NullKey Quick Launcher",
  "url": "index.html?mode=launcher",
  "width": 620,
  "height": 420,
  "decorations": false,
  "resizable": false,
  "alwaysOnTop": true,
  "skipTaskbar": true,
  "visible": false,
  "center": true
}
```
Create **`crates/apm-ui/src-tauri/capabilities/launcher.json`** following **least-privilege separation**:
- Grant `"launcher"` ONLY `core:default`, `dialog` disabled, and explicit launcher commands (`launcher_get_context`, `launcher_search`, `launcher_copy_field`, `launcher_auto_type`, `launcher_hide`) — `"launcher"` does **NOT** need export, delete, Shamir, Google Drive, or Settings mutation capabilities!

### 3.2 Critical Focus-Capture Mechanism (Why Pre-Show Capture Matters)
When the user presses `Ctrl+Shift+Space` inside Chrome (`"GitHub - Sign in - Google Chrome"`):
1. `tauri-plugin-global-shortcut` triggers inside Rust **BEFORE** `"launcher"` steals focus!
2. Rust **immediately** calls `platform::capture_foreground_target()`:
   - Calls Win32 `GetForegroundWindow()` -> stores `TargetWindowSnapshot { hwnd: isize, title: String, process_name: String, captured_at: Instant }`.
   - Validates `hwnd != main_hwnd && hwnd != launcher_hwnd` so NullKey never targets its own windows.
3. Saves `TargetWindowSnapshot` into `AppState.launcher_target`.
4. Applies Win32 Capture Shield (`set_capture_protection(&launcher_win, true)` if enabled!).
5. Shows & focuses `"launcher"`.

### 3.3 Launcher UX When Vault Is Locked vs Unlocked
- **If Locked:** Show a sleek single password / Windows Hello prompt right inside the floating `"launcher"` card (`"Unlock NullKey to Quick-Fill -> GitHub - Google Chrome"`). Unlocking opens the vault cleanly (respecting TOTP + lockouts + Duress) and transitions straight into search!
- **If Unlocked:**
  - Automatically pre-rank entries matching keywords from `TargetWindowSnapshot.title` (e.g., browser tab `"Sign in to GitHub"` auto-promotes `github.com` entries to top of list!).
  - Unified fuzzy search across **Passwords + Cards + Identities + Custom Fields**.
  - Keyboard shortcuts inside Launcher:
    - `↑` / `↓`: select item
    - `Enter`: **Auto-Type** (`{USERNAME}{TAB}{PASSWORD}`) into `TargetWindowSnapshot` *(only if Opt-In Auto-Type enabled & target valid)*, or fallback to **Copy Password**.
    - `Ctrl+C`: **Copy Secret** (30s Win+V-blocked)
    - `Ctrl+Shift+C`: **Copy Username**
    - `Ctrl+T`: **Copy Live TOTP** (if entry has `has_totp`)
    - `Esc` or window blur: Hide `"launcher"` and **clear launcher query/preview state immediately**.

---

## 4. Opt-In Keyboard Auto-Type (`SendInput`) (`platform/windows_autotype.rs`)

> [!IMPORTANT]
> Keyboard Auto-Type simulates OS keystrokes directly into another application's focused window. It MUST be **opt-in** (`autotype_enabled: false` default until user enables it in Settings) and enforce strict target-window verification to prevent typing passwords into the wrong chat or terminal window!

### 4.1 Safety & Target Window Verification
Before emitting a single keystroke:
1. **Opt-In Gate:** `settings.autotype_enabled == true` required.
2. **Duress Mode Guard:** Optional strict setting or isolated to `decoy.db` items only (`never` read real `passwords.db`).
3. **Target HWND Continuity Check:**
   - Capture `target_hwnd` & `target_title` **before** hiding `"launcher"`.
   - Hide `"launcher"` cleanly (`launcher.hide()`).
   - Wait briefly (~80–120 ms) + call `SetForegroundWindow(target_hwnd)` if needed so OS restores focus to Chrome/terminal.
   - Verify `GetForegroundWindow() == target_hwnd` AND re-read `GetWindowTextW(target_hwnd)` confirming title still matches `expected_title` (reject if another popup/window popped in front at the last millisecond!).
4. **Release Stuck Modifiers First:**
   - Because the user may still be holding `Ctrl`, `Shift`, `Alt`, or `Win` from pressing `Ctrl+Shift+Space` or `Enter`, wait until physical modifier keys are up (poll `GetAsyncKeyState` up to `400 ms`) AND emit explicit `KEYEVENTF_KEYUP` for `VK_CONTROL`, `VK_SHIFT`, `VK_MENU`, `VK_LWIN`, `VK_RWIN` before typing secrets!
5. **Re-Verify Focus Between Tokens / Chunks:**
   - Parse sequence tokens: `{USERNAME}`, `{PASSWORD}`, `{TOTP}`, `{TAB}`, `{ENTER}`, `{DELAY 250}`.
   - Inject characters via `SendInput` with `INPUT_KEYBOARD` + **`KEYEVENTF_UNICODE`** (layout-independent! Works accurately for symbols `@ # $ €` on QWERTY, AZERTY, etc. without needing keyboard scan-code translation!).
   - Before every character or token batch, assert `GetForegroundWindow() == target_hwnd`; if the user clicks elsewhere or an OS UAC/popup steals focus mid-typing, **abort immediately** and zeroize buffers!
   - `Zeroizing<String>` holds `{USERNAME}` / `{PASSWORD}` / `{TOTP}` during the blocking `spawn_blocking` `SendInput` call and drops immediately on return.

### 4.2 Cargo Win32 Features Required (`crates/apm-ui/src-tauri/Cargo.toml`)
Add to `windows-sys` features:
- `"Win32_UI_Input_KeyboardAndMouse"` (`SendInput`, `GetAsyncKeyState`, `INPUT`, `KEYBDINPUT`, `KEYEVENTF_UNICODE`, `KEYEVENTF_KEYUP`, `VIRTUAL_KEY`)
- `"Win32_UI_WindowsAndMessaging"` (already enabled — provides `GetForegroundWindow`, `SetForegroundWindow`, `GetWindowTextW`)
- `"Win32_System_Threading"` (`GetWindowThreadProcessId`, `OpenProcess`, `QueryFullProcessImageNameW`)

### 4.3 Shortcut Customization & Conflict Handling
- Use `tauri-plugin-global-shortcut` with configurable shortcut string persisted in `settings` (`"CommandOrControl+Shift+Space"` default).
- If another OS app already registered `Ctrl+Shift+Space`, **never crash startup** (`expect` banned!) — log a non-fatal warning and surface a clean banner in `Settings -> Tray & Launcher` prompting user to choose an alternate hotkey (e.g. `Ctrl+Alt+K`).

---

## 5. Verification Checklist (Spec 31)

1. **Token Sequence Parser Tests (`windows_autotype.rs` pure-Rust parser):**
   - `"{USERNAME}{TAB}{PASSWORD}{ENTER}"` parses into `[Field(Username), Key(Tab), Field(Password), Key(Enter)]`.
   - Malformed / unknown macro `{SHELL_EXEC}` rejected fail-closed (`Err`).
   - Empty `target_hwnd == 0` or `autotype_enabled == false` rejected before invoking Win32 `SendInput`.
2. **Launcher Target & Focus Guard Tests:**
   - Verify `capture_foreground_target` rejects `main` and `launcher` own HWNDs.
   - Verify foreground-change check aborts sequence immediately if `GetForegroundWindow()` changes before completion.
3. **Tray & Lock Parity Tests:**
   - Triggering tray lock invokes `lock_vault_and_wipe` (`"tray_lock"`), wipes `VaultSession`, clears `launcher_target`, hides `"launcher"`, and updates tray tooltip to `"Vault Locked"`.
   - Duplicate global shortcut registration fails gracefully without panicking Tauri setup.
4. **Manual End-to-End Smoke Verification:**
   - Open Chrome (`https://github.com/login`), click username input -> press `Ctrl+Shift+Space` -> Launcher promotes GitHub match -> press `Enter` -> Auto-Type fills username, presses Tab, fills password without touching OS clipboard (`Win+V` remains completely empty!).
