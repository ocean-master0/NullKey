# 16 — Built-In Live Site Authenticator (Per-Login 30s TOTP OTP)

> **Status:** Architecture Specification (**Implemented (Audit Verified)**)  
> **Target Crates:** `apm-core`, `apm-services`, `apm-ui`

---

## 1. Purpose & Problem Solved
Currently, NullKey supports TOTP 2FA for unlocking the vault itself ([twofa.rs](file:///D:/All%20Project/Advanced%20Password%20Manager%20V2/crates/apm-services/src/twofa.rs)) and stores static 2FA recovery codes (`backup_codes`). Users still rely on a separate phone app for live 6-digit login codes. Integrating per-entry TOTP generation inside saved password entries lets users view and 1-click copy live 30-second codes securely within NullKey.

---

## 2. Database & Cryptography Design

### 2.1 Schema Extension (`passwords` table)
Add two nullable columns via `ensure_v3_columns_on_conn` in `crates/apm-core/src/db.rs`:
```sql
ALTER TABLE passwords ADD COLUMN totp_secret TEXT NULL;
ALTER TABLE passwords ADD COLUMN totp_meta TEXT NULL;
```
- `totp_secret`: Base64 ciphertext encrypted with `encrypt_v3_field_b64` using:
  - `context = b"password_totp"`
  - `aad = b"passwords:totp_secret:3"`
- Plaintext secret format: canonical normalized `otpauth://totp/...` URI **or** uppercase Base32 secret (normalized into a JSON struct `TotpEntryConfig { secret_b32: String, algorithm: "SHA1" | "SHA256" | "SHA512", digits: 6 | 8, period: 30 }`).
- `totp_meta`: Non-secret display flag or `"1"`/`NULL` (avoid leaking issuer in plaintext if unnecessary; store `has_totp` metadata cleanly inside decrypted summary!).

### 2.2 Reuse Existing `totp-rs` Crate (`Cargo.toml`)
`totp-rs = "6.0.0"` with `features = ["gen_secret", "otpauth", "zeroize"]` is **already** in `crates/apm-services/Cargo.toml`. Zero new dependencies required for core TOTP generation!

### 2.3 Validation & Parsing (`crates/apm-services/src/site_totp.rs`)
Support two user input formats seamlessly:
1. **`otpauth://totp/...` URI** parsed via `Totp::from_url(uri)` -> validates `SHA1`/`SHA256`/`SHA512`, digits `6` or `8`, step `15..=120` (default `30`), extracts secret into `Zeroizing<String>`.
2. **Raw Base32 Secret** (users pasting `"JBSW Y3DP EHPK 3PXP"` with spaces/hyphens/lowercase): strip whitespace & `-`, uppercase, validate Base32 RFC 4648 padding/characters cleanly -> default `SHA1`, `6` digits, `30s` step.
3. *(Optional QR Image Import)* Accept user selecting an exported QR `.png/.jpg` via existing file picker; decode via pure-Rust MIT/Apache-2.0 QR decoder crate (`rqrr`) after `deny.toml` license verification — never invoke camera unless explicitly added later.

---

## 3. Code Architecture & Contracts

### 3.1 `apm-core/src/passwords.rs`
- Extend `PasswordSummary`:
  - `pub has_totp: bool` (checked cleanly without returning raw secret: `!enc_totp.is_empty()`!).
- Extend `DecryptedPasswordEntry`:
  - `pub totp_config: Option<Zeroizing<String>>` (never returned casually in list endpoints!).
- Update `save_password` and `update_password_by_id` (or add `set_password_totp(&db, vault_dek, id, opt_secret)`) so updating password fields without touching TOTP preserves the existing `totp_secret`!
  - **Mistake Prevention:** Never overwrite `totp_secret = NULL` when user edits only `username` or `notes`! Separate `totp_update: Option<Option<&str>>` or keep existing column untouched unless user explicitly edits/removes TOTP.

### 3.2 `apm-services/src/site_totp.rs`
- Pure helper functions:
  - `parse_and_normalize_totp_input(raw: &str) -> Result<Zeroizing<String>>` (returns normalized canonical JSON / `otpauth://` config).
  - `generate_current_otp(normalized_cfg: &str, unix_secs: u64) -> Result<LiveTotpCode>`:
    ```rust
    pub struct LiveTotpCode {
        pub code: Zeroizing<String>, // e.g. "482910"
        pub remaining_seconds: u64,  // e.g. 19
        pub period_seconds: u64,     // 30
    }
    ```
  - **Notice:** Inject `unix_secs` into pure function so unit tests verify RFC 6238 test vectors deterministically without sleeping 30 seconds!

### 3.3 Tauri IPC (`crates/apm-ui/src-tauri/src/commands/passwords.rs`)
- `passwords_get_live_otp(id: i64) -> IpcResult<Option<LiveTotpCodeView>>`
  - Touches activity, requires unlocked session, decrypts `totp_secret` -> computes current OTP -> drops `Zeroizing` secret immediately before returning!
- `passwords_copy_otp(app, state, id: i64) -> IpcResult<CopySecretResult>`
  - Copies 6-digit OTP to clipboard via existing `ClipboardManager::copy_secret(..., auto_clear_secs = 30)` so OTP auto-clears from clipboard too!
- `passwords_set_totp(id: i64, secret_or_uri: Option<String>) -> IpcResult<bool>`
  - Validates via `parse_and_normalize_totp_input`, encrypts via `encrypt_v3_field_b64`, stores in DB (`None` removes TOTP).

---

## 4. Frontend UI (`PasswordsWorkspace.tsx`)
1. **Password Detail Pane (when `summary.has_totp === true`):**
   - Clean **"2FA Authenticator"** card right below the Password field:
     - Shows formatted code (`482 910` in `.font-secret`) + circular SVG/bar countdown (`19s`).
     - `1s` React interval refreshes `passwords_get_live_otp(selectedId)` ONLY while the detail pane is mounted & `selectedEntry.has_totp` is true (`clearInterval` on unmount/lock!).
     - **`Copy OTP (30s)`** button triggering `passwords_copy_otp`.
2. **Edit / New Password Form:**
   - Optional collapsible **"Authenticator Secret (Base32 or otpauth://)"** input (masked by default with Reveal toggle) + Clear TOTP button.
3. **Export Parity (`export.rs`):**
   - `APMPQ1` / `pqvault` optionally include `totp_uri` field (`#[serde(default)]`) cleanly so vault exports don't silently lose 2FA seeds!

---

## 5. Edge Cases & Verification Checklist
- **Clock Drift Warning:** Remind user in subtle UI tooltip that TOTP depends on accurate Windows system clock.
- **Zero-Allocation Leakage:** `passwords_list` must ONLY check `totp_secret IS NOT NULL AND totp_secret != ''`, never decrypting TOTP seeds when rendering the sidebar list.
- **Tests:** RFC 6238 SHA1/SHA256/SHA512 known-answer vectors, `otpauth://` URI parsing + messy Base32 spacing tolerance, edit-username preserves existing TOTP invariant, clipboard auto-clear 30s on copied OTP.
