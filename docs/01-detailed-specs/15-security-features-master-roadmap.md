# 15 — Security Features Master Architecture Roadmap & Safety Guardrails (`NullKey`)

> **Document Status:** Master Integration & Conflict-Prevention Spec (**Implemented (Audit Verified)** — Duress mode tunnel/recovery/hardware isolation & multi-feature gates verified)  
> **Scope:** Unifies Docs `14` (Behavioral Biometrics) and `16`–`25` (10 New Security Features) so every addition integrates cleanly without breaking existing `V2 PQC` cryptography, SQLite migrations, exports, cloud backups, or installer builds.

---

## 1. Master Feature Matrix & Recommended Build Order

| Doc # | Feature Name | Target Crates | Requires Schema Migration? | External Crate Additions? | Recommended Phase |
| :---: | :--- | :--- | :---: | :---: | :---: |
| [17](17-win32-capture-shield-and-session-lock-spec.md) | Win32 Anti-Screenshot & `Win + L` Auto-Lock | `apm-ui` (`platform/windows.rs`, `state.rs`) | No (`settings` KV) | No (`windows-sys` features only) | **Phase A1** (Fastest win) |
| [16](16-site-authenticator-totp-spec.md) | Built-In Live Site Authenticator (30s OTP per Login) | `apm-core`, `apm-services`, `apm-ui` | **Yes** (`passwords.totp_secret` nullable) | Optional QR decode (`rqrr` / `rxing` check `deny.toml`) | **Phase A2** |
| [21](21-password-version-history-spec.md) | Password Version History (Last 5 Secrets) | `apm-core`, `apm-ui` | **Yes** (`password_history` table) | No | **Phase A3** |
| [19](19-tamper-evident-audit-log-spec.md) | Tamper-Evident Security Audit Log & Intruder Alert | `apm-core`, `apm-crypto`, `apm-ui` | **Yes** (`security_audit_log` table) | No | **Phase A4** |
| [20](20-cross-manager-importer-and-shredder-spec.md) | Cross-Manager Safe Importer (CSV/JSON/KeePass) & Shredder | `apm-services`, `apm-ui` | No | `csv` (MIT/Unlicense) + `quick-xml` (MIT) | **Phase B1** |
| [25](25-homograph-phishing-url-detector-spec.md) | IDN Homograph & Lookalike Phishing URL Detector | `apm-services`, `apm-ui` | No | `idna` already in lockfile! | **Phase B2** |
| [22](22-encrypted-file-document-locker-spec.md) | Encrypted Document / SSH Key File Locker | `apm-crypto`, `apm-core`, `apm-services`, `apm-ui` | **Yes** (`vault_files` table) | No | **Phase B3** |
| [18](18-duress-password-and-decoy-vault-spec.md) | Duress Password & Decoy Vault | `apm-core`, `apm-crypto`, `apm-ui` | **Yes** (`duress_auth` / separate `decoy.db`) | No | **Phase C1** |
| [24](24-shamir-secret-sharing-recovery-spec.md) | Shamir's Secret Sharing (`M-of-N` Recovery Kit) | `apm-crypto`, `apm-services`, `apm-ui` | No (or `recovery_meta` setting) | Zero (300-LOC pure GF(256) Rust!) | **Phase C2** |
| [23](23-fido2-and-windows-hello-unlock-spec.md) | Hardware Key (FIDO2) & Windows Hello Quick-Unlock | `apm-core`, `apm-ui` | **Yes** (`hardware_unlock_slots` table) | Careful Windows / FIDO2 FFI audit | **Phase C3** |

*(Note: Doc [14](14-behavioral-biometrics-architecture.md) Continuous Behavioral Biometrics can slot cleanly into Phase B or C with zero schema migration.)*

---

## 2. Cryptographic Domain & AAD Registry (Zero Collision Guarantee)

Every field or blob encrypted under `vault_dek` in `NullKey` MUST use a **strictly unique** `(context, aad)` tuple passed to `encrypt_v3_field` / `derive_v3_field_key` (`apm-crypto/src/aead.rs`). Reusing `(context, aad)` across distinct data types is forbidden.

### Existing Contexts (`apm-core` & `apm-services`)
- `("website", "passwords:website:3")`
- `("username", "passwords:username:3")`
- `("password", "passwords:password:3")`
- `("notes", "passwords:notes:3")`
- `("twofa", "settings:twofa_secret_key:3")`

### Reserved Contexts & AADs for New Features
| Feature | `context` Bytes | Exact `aad` Pattern | Notes |
| :--- | :--- | :--- | :--- |
| Doc 14 Behavioral | `b"behavioral_profile"` | `b"settings:behavioral_profile_v1"` | Encrypted JSON in `settings` |
| Doc 16 Site TOTP | `b"password_totp"` | `b"passwords:totp_secret:3"` | Per-entry encrypted `otpauth://` or Base32 secret |
| Doc 18 Duress Vault | Dedicated `decoy_dek` | Same table AADs inside `data/decoy_vault.db` | **Never** derives keys from real `vault_dek` |
| Doc 19 Audit Log | `b"audit_chain"` | `format!("audit:{seq}:{prev_hmac_hex}")` | Plus HMAC-SHA3-256 / ML-DSA-65 chain integrity |
| Doc 21 Pwd History | `b"password_history"` | `format!("pwd_history:{password_id}:{seq}")` | Binds history row to parent `password_id` (prevents row swapping!) |
| Doc 22 File Locker | `b"vault_file_chunk"` | `format!("file:{uuid}:chunk:{idx}:final:{is_final}")` | Strictly prevents chunk reorder or truncation |
| Doc 23 Hardware Unlock | Separate `hw_kek` | `b"vault_keys:wrapped_dek_hw:v1"` | Wraps `vault_dek` under hardware-released secret |
| Doc 24 Shamir Recovery | `b"shamir_share_mac"` | `format!("shamir:v1:id:{set_id}:x:{x}:m:{m}:n:{n}")` | Verifies authenticity of scanned shares before combine |

---

## 3. Shared SQLite Schema Evolution Strategy (`v2 -> v3`)

### Rules to Prevent Breaking Existing User Vaults
1. **Idempotent Upgrades Only (`Database::ensure_v3_schema_columns`):**
   - Never drop/recreate existing V2 tables (`passwords`, `secure_notes`, `backup_codes`, `master_auth`, `vault_keys`, `settings`).
   - Follow the exact `add_col_if_missing` + `CREATE TABLE IF NOT EXISTS` pattern already used in [db.rs](file:///D:/All%20Project/Advanced%20Password%20Manager%20V2/crates/apm-core/src/db.rs#L121-L190).
2. **Preserve `V1 -> V2 -> V3` Chained Migration:**
   - Existing `V1` databases migrate to `V2` first (`migrate_v1_database_if_needed`), then idempotently add `V3` columns/tables — existing `FOR ALL` logins remain intact.
3. **Backup & Export Compatibility (`.pqbak` & `.pqvault`):**
   - Every new encrypted table (`password_history`, `passwords.totp_secret`, `security_audit_log`, `vault_files` metadata) must be reflected cleanly in `.pqbak` Google Drive full-DB atomic backup (automatically included because `.pqbak` snapshots the full SQLite DB via `rusqlite::backup`!).
   - Encrypted exports (`export.rs`) remain backward-compatible: `.pqvault` optional fields default cleanly with `#[serde(default)]`.

---

## 4. Global Lock, Memory Zeroization & IPC Rules

Every new feature MUST adhere to these 5 architectural invariants:
1. **`Zeroizing<T>` Everywhere Secrets Touch Memory:** Decrypted TOTP seeds, history passwords, Shamir shares, file chunk keys, and FIDO2 `hmac-secret` values MUST use `Zeroizing` and be cleared inside `VaultSession::drop` or `AppState::take_secrets_for_lock()`.
2. **Never Hold `state.0` `RwLock` Across Blocking I/O / Hardware Prompts / User Modals:** Clone/extract small handles first, drop `state.0` lock, run slow async/hardware calls, then re-verify `require_session()`!
3. **`deny.toml` Compliance:** Only MIT / Apache-2.0 / BSD-2-Clause / BSD-3-Clause / ISC / Zlib crates from `crates.io-index` are allowed — no GPL/LGPL/unknown-git crates and no CMake requirements on Windows!
4. **Master Password Rotation Sync (`VaultSession::rotate_master_password`):** Since `VaultSession` uses Two-Tier Key Wrapping (KEK wraps `vault_dek`, and `vault_dek` encrypts vault items), rotating Master Password re-wraps `vault_dek` under the new KEK without needing to re-encrypt history, TOTP secrets, or locked files! (Exception: **Duress Password** uses a separate slot/vault so rotating Master Password must check it never collides with Duress Password, and **Shamir / Hardware Unlock** wrap `vault_dek` independently and survive Master Password rotation cleanly!).
5. **Cross-Feature Interactions:**
   - **Behavioral Guard (Doc 14) + Audit Log (Doc 19):** Behavioral Step-Up failures and anomaly locks automatically emit signed entries into the Audit Log.
   - **Duress Mode (Doc 18) + Behavioral / Sync / Cloud:** When unlocked in Duress Mode, Google Drive auto-sync, real Cloudflared sharing, and real Audit Log access MUST be hidden/disabled cleanly so real secrets cannot leak or accidentally sync over the real `.pqbak`!
