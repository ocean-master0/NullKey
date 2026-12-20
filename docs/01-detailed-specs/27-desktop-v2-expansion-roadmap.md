# 27 — NullKey Desktop V3 Expansion Master Roadmap & Execution Order

> **Document Status:** Master Architecture Roadmap (Planning / Ready for Implementation)  
> **Target Workspace:** `D:\All Project\Advanced Password Manager V2`  
> **Companion Specs:**  
> - [28-win32-clipboard-history-shield-spec.md](./28-win32-clipboard-history-shield-spec.md)  
> - [29-cli-secret-injector-and-ssh-agent-spec.md](./29-cli-secret-injector-and-ssh-agent-spec.md)  
> - [30-structured-cards-identities-and-custom-fields-spec.md](./30-structured-cards-identities-and-custom-fields-spec.md)  
> - [31-system-tray-quick-launcher-and-auto-type-spec.md](./31-system-tray-quick-launcher-and-auto-type-spec.md)

---

## 1. Objective & Architectural Principles

NullKey already ships a complete PQC local-first desktop vault (Spec `01`–`26`, audit-verified across `82` tracked fixes). This roadmap defines the **next desktop-only expansion** without introducing any browser extension, external cloud vault, or web attack surface.

Every addition MUST preserve existing NullKey invariants:
1. **Zero Secret Persistence in UI / Temp Files:** Secrets live only inside Rust `Zeroizing` / `PinnedSecret32` memory (`VirtualLock`-pinned where supported) and SQLite `0x03` / `NKFILE1` AEAD ciphertexts.
2. **Instant Lock & Wipe Parity:** `lock_vault_and_wipe` (`Ctrl+L`, idle timer, `Win+L`, `system_suspend`, Behavioral Guard step-up) MUST close named pipes, zeroize loaded SSH keys, hide/clear the Quick Launcher window, abort any in-flight Auto-Type, and scrub clipboard secrets.
3. **Duress Mode Isolation (Doc 15 / Doc 18):** When `session.is_duress == true`, the SSH Agent refuses to start, `apm-cli` desktop-pipe bridge is disabled, and Quick Launcher / Cards / Identities query strictly `decoy.db` (never touching real `passwords.db`).
4. **Domain-Separated Cryptography (`apm-crypto/src/aead.rs`):** Every new table/column uses unique `CTX_*` and `AAD_*` constants verified by `registered_crypto_contexts_and_aads_never_collide`.

---

## 2. Recommended Best Implementation Order (Dependency-Driven)

```text
Phase A ──► [28] Win+V Clipboard History & Cloud Sync Block
               │   Smallest blast radius; upgrades ClipboardManager globally.
               ▼
Phase B ──► [29A] CLI .env Secret Injector (`apm-cli run -- <cmd>`)
               │   Self-contained in `apm-cli` + `apm-core` read helpers.
               ▼
Phase C ──► [29B] Built-In Encrypted SSH Agent (Windows Named Pipe)
               │   Builds on `file_locker` (`NKFILE1`) + `lock_vault_and_wipe`.
               ▼
Phase D ──► [30] Structured Cards, Identities, Wi-Fi QR & Custom Hidden Fields
               │   Adds V4 SQLite schema, CRUD, export/backup parity, and UI views.
               ▼
Phase E ──► [31] System Tray + Global Quick-Launcher + Opt-In Auto-Type (`SendInput`)
                   Consumes unified search across Passwords + Cards + Identities + Custom Fields
                   and copies via the upgraded Win+V-safe ClipboardManager from Phase A!
```

### Why This Order Prevents Rework
1. **Spec 28 first** immediately upgrades `ClipboardManager::copy_secret` so every subsequent feature (Cards CVV/PIN copy, Custom Field copy, Quick Launcher copy) inherits Windows `Win+V` & Cloud Clipboard blocking automatically.
2. **Spec 29A (`apm-cli run`) before 29B (`SSH Agent`)** delivers zero-`.env` workflow fast inside `apm-cli` without touching Tauri window/UI lifecycle; `nk://` URI syntax designed here also supports Cards and Custom Fields cleanly once Phase D lands.
3. **Spec 29B (`SSH Agent`) before UI expansion** validates Windows Named Pipe DACL security, `Zeroizing` private-key memory signing, and lock-time pipe shutdown.
4. **Spec 30 (`Structured Cards & Custom Fields`) before Spec 31 (`Quick Launcher`)** ensures the floating Quick Launcher search index and Auto-Type field picker work cleanly across **Logins + Bank Cards + Identities + Custom Fields** without refactoring launcher IPC twice.

---

## 3. Shared Cross-Cutting Registry Changes

### 3.1 New Crypto Domain Constants (`crates/apm-crypto/src/aead.rs`)
Add to `pub mod domains` and include in `registered_crypto_contexts_and_aads_never_collide`:

| Constant | Context Bytes | Purpose |
| :--- | :--- | :--- |
| `CTX_VAULT_CARDS` | `b"vault_cards"` | Payment/bank cards (`vault_cards` table fields & PIN/CVV) |
| `CTX_VAULT_IDENTITY` | `b"vault_identity"` | Gov IDs, Passports, Driver Licenses, Wi-Fi entries |
| `CTX_CUSTOM_FIELDS` | `b"custom_fields"` | Per-entry custom key-value / hidden fields (`entry_custom_fields`) |
| `CTX_SSH_AGENT_META` | `b"ssh_agent_meta"` | SSH key usage policy & allowed binary metadata in `vault_files` |

### 3.2 SQLite Schema Extension (`crates/apm-core/src/db.rs`)
Add idempotent `ensure_v4_columns_on_conn(conn: &Connection)` called alongside `ensure_v3_columns_on_conn` whenever `user_version >= 2`:
- `vault_cards` (Spec `30`)
- `vault_identities` (Spec `30`)
- `entry_custom_fields` (Spec `30`)
- Optional SSH-agent columns on `vault_files`: `ssh_enabled INTEGER NOT NULL DEFAULT 0`, `ssh_require_confirm INTEGER NOT NULL DEFAULT 1`, `ssh_pub_fingerprint TEXT NULL` (Spec `29B`).

*(Rule preserved: Never auto-migrate un-migrated V1 `user_version < 2` DBs before V1→V2 migration completes.)*

### 3.3 Crate Dependency Additions Summary
- **`crates/apm-ui/src-tauri/Cargo.toml`:**
  - `tauri = { version = "2", features = ["tray-icon"] }`
  - `tauri-plugin-global-shortcut = "2"` (and `@tauri-apps/plugin-global-shortcut` in `frontend/package.json`)
  - Enable Win32 features in `windows-sys`: `"Win32_System_DataExchange"`, `"Win32_System_Ole"`, `"Win32_UI_Input_KeyboardAndMouse"`, `"Win32_System_Pipes"`, `"Win32_System_Threading"` (exact verified features listed in each spec).
- **`crates/apm-services/Cargo.toml`:**
  - `ssh-key = { version = "0.6", features = ["ed25519", "rsa", "ecdsa", "encryption", "alloc"] }` (pure-Rust OpenSSH key parse & signature implementation; zero C/OpenSSL dependency).
- **`crates/apm-cli/Cargo.toml`:**
  - `dotenvy` (already in workspace!) for `.env` template parsing + `zeroize` (already added).

---

## 4. Verification & Release Gate Per Phase

Each phase MUST pass before moving to the next:
1. Unit & integration tests (`cargo test -p <crate>`) covering security fail-closed paths, ACL restrictions, lock-time zeroization, and Duress isolation.
2. Strict lint gate (`cargo clippy --workspace --all-targets -- -D warnings` = 0 warnings).
3. Frontend type & production build (`cd crates/apm-ui/frontend && npm run build`).
4. Final NSIS bundle check (`cd crates/apm-ui/src-tauri && npx @tauri-apps/cli build --bundles nsis`) at release milestones.
