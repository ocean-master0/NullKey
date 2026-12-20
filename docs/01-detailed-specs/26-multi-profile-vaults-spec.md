# 26 — Multi-Profile (Multi-Vault) Management Architecture (`NullKey`)

> **Document Status:** Architecture & Implementation Plan (**Implemented (Audit Verified)**)  
> **Target Crates:** `apm-core`, `apm-ui` (Tauri Rust State + Auth/Settings React UI)  
> **Integration Rule:** Must seamlessly wrap existing single-vault setups (`%APPDATA%\NullKey\data\passwords.db`) as the initial profile with **zero data movement or loss**, while isolating per-profile crypto keys and sharing downloaded Local Gemma 3 AI model files cleanly.

---

## 1. Objective & Core Design Decision

### 1.1 Why Per-Profile Isolated Directories Beat Shared-DB Multi-Tenancy
Storing multiple profiles inside a single SQLite `passwords.db` with a `profile_id` column mixes ciphertexts, breaks clean per-profile Google Drive `.pqbak` backup isolation, and complicates Master Password rotation / TOTP / deletion.

Instead, **NullKey Multi-Profile** uses **strictly isolated vault directories** coordinated by a small non-secret registry (`profiles.json`):
- **Total Cryptographic Isolation:** Each profile owns its own `data/passwords.db`, `data/pepper.key` (when portable/isolated), `vault_keys` (`ML-KEM-1024 + X25519 + ML-DSA-65 + Ed25519 + XChaCha20-Poly1305`), `twofa`, `gdrive_token.json`, `exports/`, and `logs/`.
- **Custom Drive Flexibility (`C:` / `D:` / USB):** Each profile can live in default AppData (`%APPDATA%\NullKey\profiles\<id>\`) **or** any user-picked folder (e.g., `D:\WorkVault\`).
- **Single-Unlocked-Session Invariant:** Only **one** profile is unlocked in memory at any moment. Switching profiles invokes `lock_vault_and_wipe` first before switching active state.
- **Shared Optional AI Storage:** Local Gemma 3 GGUF downloads (`local_llm`) live in a shared global path configured in `profiles.json` so users never re-download `806 MB` per profile.

---

## 2. Registry Schema & Non-Secret Storage (`profiles.json`)

Location: `<root_appdata_dir>/profiles.json` (on Windows `%APPDATA%\NullKey\profiles.json`, unless overridden by `APM_BASE_DIR`).

```json
{
  "schema_version": 1,
  "active_profile_id": "default",
  "shared_ai_model_dir": "D:\\NullKeyModels",
  "shared_ai_model_id": "gemma-3-1b-it-q4",
  "profiles": [
    {
      "id": "default",
      "name": "Personal",
      "color": "emerald",
      "base_dir": "C:\\Users\\CYBORG15 264IN\\AppData\\Roaming\\NullKey",
      "created_at": "2026-12-13T04:00:00Z",
      "last_unlocked_at": "2026-12-13T04:05:12Z"
    },
    {
      "id": "prof-9f3a1c2e",
      "name": "Work Vault",
      "color": "sky",
      "base_dir": "D:\\WorkVault",
      "created_at": "2026-12-13T04:10:00Z",
      "last_unlocked_at": null
    }
  ]
}
```

### 2.1 Security & Persistence Rules for `profiles.json`
1. **Strict Non-Secret Contents:** `profiles.json` MUST NEVER store Master Passwords, DEKs, PQ keys, TOTP seeds, OAuth tokens, or website counts.
2. **Atomic Write:** Write to `profiles.json.tmp`, flush, and atomically rename (`fs::rename`) so crashes never corrupt the registry; restrict ACL via `restrict_file_to_owner`.
3. **Zero-Breakage Upgrade Rule (First Launch with Multi-Profile Support):**
   - If `profiles.json` does **not** exist:
     - Check if `<root_appdata_dir>/data/passwords.db` exists (or legacy migrated DB exists).
     - Create `profiles.json` automatically with one entry `"default"` (`name: "Personal"`, `base_dir: <root_appdata_dir>`).
     - **Important:** Existing users keep their `passwords.db` in its exact path with **zero file moves**, preserving 100% compatibility!
   - Brand-new additional profiles default to `<root_appdata_dir>/profiles/<id>/` (unless user chooses `D:\...` via Browse folder picker!).

---

## 3. Backend State & Security Invariants (`src-tauri/src`)

### 3.1 New Registry Module (`crates/apm-ui/src-tauri/src/profiles.rs`)
Define cleanly separated types:
- `ProfileColor` enum (`Emerald`, `Sky`, `Amber`, `Rose`, `Violet`)
- `VaultProfileEntry` (`id`, `name`, `color`, `base_dir: PathBuf`, `created_at`, `last_unlocked_at`)
- `ProfileSummaryView` (computed dynamically for frontend):
  ```rust
  #[derive(Debug, Clone, Serialize)]
  pub struct ProfileSummaryView {
      pub id: String,
      pub name: String,
      pub color: String,
      pub base_dir: String,
      pub initialized: bool,     // base_dir/data/passwords.db has_master_auth()
      pub dir_accessible: bool,  // false if external USB/D: drive currently unmounted
      pub active: bool,
      pub last_unlocked_at: Option<String>,
  }
  ```
- **Validation Rules:**
  - `name`: trimmed `1..=32` chars, unique case-insensitively among registered profiles.
  - `base_dir`: must not equal or be nested inside another registered profile's `base_dir` (prevents two profiles corrupting the same SQLite `passwords.db`!).

### 3.2 Critical Security Fixes in `AppState` (`state.rs`)
1. **Per-Profile Brute-Force Tracker (`Anti-Reset Attack`):**
   - **Pitfall Avoided:** Today `AppState` holds a single `login_tracker: AuthAttemptTracker`. If we recreated `login_tracker` on profile switch, an attacker could fail 4 wrong passwords on *Personal*, switch to *Work* and back to *Personal*, and reset exponential backoff to 0!
   - **Solution:** Store `login_trackers: HashMap<String, AuthAttemptTracker>` inside `AppState` keyed by `profile_id`! Switching profiles preserves every profile's lockout/backoff timers intact across the app's runtime.
2. **Global AI Registry Sync (`LocalLlmService` Shared Across Profiles):**
   - On startup, load `shared_ai_model_dir` & `shared_ai_model_id` from `profiles.json` (falling back to existing per-DB setting if transitioning from single-profile!).
   - When `ai_local_set_dir` or `ai_local_reset_default_dir` updates model folder, persist to `profiles.json` so all profiles share the same `D:\NullKeyModels` cache seamlessly.
   - Switching profiles clears `ai.clear_conversation()` and `local_llm.unload_model()` (same lock guarantee) without wiping downloaded `.gguf` files on disk!
3. **Atomic Switch (`switch_active_profile`):**
   ```
   1. Validate target profile exists & dir_accessible (if unmounted USB/drive, return clear error BEFORE wiping current state? Actually lock first if currently unlocked!).
   2. Always call `lock_vault_and_wipe(&shared, Some(&app), "profile_switch").await` so previous session DEK, 2FA, clipboard, sharing, and AI conversation are guaranteed wiped.
   3. Update `config = AppConfig::load(&target.base_dir)`, reload `theme` & `auto_lock_minutes` & `auto_sync_config` from target's DB (if initialized), swap `gdrive = GoogleDriveClient::from_paths(&config.paths)`.
   4. Persist `active_profile_id` in `profiles.json`.
   5. Emit `"profile-switched"` + `"vault-locked"` to React frontend -> refreshes `auth_status` cleanly (theme updates automatically!).
   ```

---

## 4. Tauri IPC Commands (`commands/profiles.rs`)

| IPC Command | Allowed When | Behavior & Guardrails |
| :--- | :--- | :--- |
| `profiles_list()` | Locked or Unlocked | Returns `Vec<ProfileSummaryView>` + `active_profile_id` (non-secret status only). |
| `profiles_create(name, color, custom_dir)` | Locked or Unlocked | Validates unique name & non-overlapping `base_dir` (defaults to `<root>/profiles/<id>`). Optionally switches immediately (`lock_vault_and_wipe` first if unlocked) to show Create Master Password screen! |
| `profiles_import_existing(name, color, existing_dir)` | Locked or Unlocked | Mounts an existing folder (e.g., `D:\OldNullKeyBackup` or USB vault containing `data/passwords.db`) without overwriting any DB rows. |
| `profiles_switch(profile_id)` | Locked or Unlocked | Locks & wipes current session cleanly, switches `AppState` to target profile, reloads target theme/config, emits refresh event. |
| `profiles_rename(profile_id, new_name, new_color)` | Unlocked (if active) or Locked (non-secret label) | Validates unique name, updates `profiles.json`. |
| `profiles_delete(profile_id, mode, master_password)` | Locked or Unlocked | **Guardrails:**<br>1. Cannot delete if `profiles.len() <= 1`.<br>2. If target vault is initialized (`has_master_auth`), **MUST verify that profile's Master Password** (`verify_argon2_phc`) before deleting.<br>3. `mode: "unlink" | "delete_files"` — default `"unlink"` removes from `profiles.json` while keeping files safe; `"delete_files"` moves/removes folder cleanly after locking if active. |

---

## 5. Frontend UX Flow (`React + Tauri`)

### 5.1 Lock & Create Screen (`AuthScreens.tsx`)
- Top card header displays a clean **Profile Switcher Bar**:
  - Active Profile chip (`● Personal` / `● Work Vault`) + truncated path hint (`AppData` or `D:\WorkVault`) + dropdown menu.
  - Dropdown actions:
    - Switch between existing profiles (shows green/neutral badge if `Initialized` vs `New Setup`, or amber badge `Drive Disconnected` if `dir_accessible === false`).
    - **`+ Create New Vault Profile`** -> opens compact modal with Profile Name, Color dot, and **Location Choice (`Default AppData` vs `Browse C: / D: Folder`)**.
    - **`Open Existing Vault Folder...`** -> directory picker to mount a vault folder on `D:` or external drive.
- Switching to an uninitialized profile (`initialized: false`) smoothly transitions `AuthScreens` from `"Unlock Vault"` to `"Create New Vault"` for that profile!

### 5.2 Unlocked Workspace Indicator (`WorkspaceLayout.tsx`)
- Sidebar header (right beside `<AppLogo />` `"NullKey"`) or bottom bar shows a sleek **Active Profile Pill** (`● Personal ▾`):
  - Clicking opens quick switcher popover listing other profiles (`Switch & Lock Current`) and `"Manage Profiles..."` (jumps to Settings).
- **Clear Lock Safety:** Switching from inside an unlocked vault explicitly labels `"Lock Personal & Switch to Work"` so the user knows keys are wiped safely.

### 5.3 Profile Management Section (`SettingsWorkspace.tsx`)
- Clean **Vault Profiles** card showing:
  - Active profile path (`db_path`), rename / change badge color controls.
  - Table of registered profiles with **Switch**, **Rename**, **Unlink**, and **Delete Files (Master Password Required)** actions.

---

## 6. Cross-Feature Interactions (Conflict Prevention)

| Interaction With | Exact Rule to Prevent Bugs |
| :--- | :--- |
| **Doc 14 Behavioral Biometrics** | Behavioral baselines live inside each profile's own encrypted SQLite `settings`. Family members on Profile B never affect Owner's baseline on Profile A. |
| **Doc 17 `Win + L` / Sleep Lock** | `lock_vault_and_wipe` locks whichever profile is currently active in `AppState`. |
| **Doc 18 Duress Mode** | **CRITICAL:** Decoy vaults MUST NEVER appear as entries in `profiles.json` or the Profile Switcher UI! Duress always triggers silently inside the real profile's unlock prompt. |
| **Doc 19 Security Audit Log** | Each profile's SQLite stores its own tamper-evident `security_audit_log`. Failed login counts apply per-profile. |
| **Local AI (`local_llm.rs`)** | `shared_ai_model_dir` in `profiles.json` shares `.gguf` weights across profiles cleanly, while conversation history & RAM weights unload on every profile switch. |
| **Windows Installer / `AppData` Migration** | Startup AppData migration (`AdvancedPasswordManagerV2 -> NullKey`) runs **before** reading/bootstrapping `profiles.json` so legacy vaults upgrade cleanly into the `"Personal"` default profile. |

---

## 7. Edge Cases & Testing Checklist

1. **Nested / Duplicate `base_dir` Prevention:** Attempting to register two profiles pointing to `D:\Vault` and `D:\Vault\sub` returns explicit validation error.
2. **Unmounted Drive Handling (`dir_accessible: false`):** If `D:` or a USB vault drive is disconnected, app launches normally on `"Personal"`, marks the unavailable profile clearly in the switcher instead of crashing at startup!
3. **Brute-Force Isolation Test:** Fail 4 unlock attempts on Profile A -> switch to Profile B -> switch back to Profile A -> backoff timer on Profile A MUST still remain active.
4. **Full Memory Wipe on Switch Test (`state.rs` unit test):** Unlock Profile A, copy a secret & load 2FA secret -> call `profiles_switch` to Profile B -> verify Profile A's `session`, `pending_totp`, `twofa`, `clipboard`, and `ai` conversation are wiped cleanly and `config.paths` points exclusively to Profile B.
5. **Legacy Migration Compatibility Test:** Start with single existing `data/passwords.db` and no `profiles.json` -> bootstrap `"default"` profile in-place -> verify all existing passwords decrypt identically.
6. **Delete Confirmation Guardrail:** Attempt `profiles_delete` with wrong Master Password -> rejected; attempt deleting last remaining profile -> rejected cleanly.
