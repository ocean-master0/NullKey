# 18 — Duress Password & Decoy Vault (Plausible Deniability)

> **Status:** Architecture Specification (**Implemented (Audit Verified)**)  
> **Target Crates:** `apm-crypto`, `apm-core`, `apm-ui`

---

## 1. Purpose & Threat Model
If an adversary physically coerces the user into revealing the Master Password and unlocking NullKey, standard password protection cannot help. **Duress Mode** lets the user configure a distinct **Duress Master Password** alongside their real Master Password:
- Entering the **Real Master Password** unlocks the real PQC vault (`passwords.db`) normally.
- Entering the **Duress Master Password** unlocks a completely believable **Decoy Vault** (`decoy.db`) with realistic benign passwords/notes — while **leaving real vault ciphertexts untouched, unmounted, and indistinguishable**.
- **Anti-Timing / Anti-Leak Rule:** An observer standing over the user's shoulder must NOT see any UI lag, error, warning banner, or visible indicator revealing that Duress Mode was activated!

---

## 2. Cryptographic & Storage Isolation Architecture

### 2.1 Why Separate `decoy.db` + Identical Argon2id Timing is Mandatory
Storing decoy rows inside the real `passwords.db` with a column `is_decoy` leaks schema metadata (someone inspecting DB size or row counts sees extra encrypted rows!). Instead:
1. Keep real vault in `<base_dir>/data/passwords.db` (`vault_keys` + `master_auth`).
2. Store decoy vault in `<base_dir>/data/decoy.db` with its **own** `master_auth`, `vault_keys` (ML-KEM-1024 + XChaCha20-Poly1305), `passwords`, `secure_notes`, `backup_codes`, and `settings` — generated with the **exact same `Argon2id` cost parameters** (`m_cost_kib`, `t_cost`, `p_cost`) as `passwords.db`!
3. **Wait — What if Duress is NOT configured?**
   - Even when Duress is NOT enabled yet, `passwords.db` unlocks via standard path.
   - When Duress IS enabled, **BOTH** `passwords.db` verifier AND `decoy.db` verifier MUST be evaluated in **fixed work order** (or always evaluate Argon2id on both hashes before returning!) so an attacker measuring unlock milliseconds with a stopwatch cannot tell real vs. decoy!
   - Specifically:
     1. Always read `master_auth` from `passwords.db` and verify `Argon2id` -> `real_ok`.
     2. If `decoy.db` exists, ALWAYS run `verify_argon2_phc` against `decoy.db` too (even if `real_ok == true`, or run a dummy Argon2id check if missing!) -> `decoy_ok`.
     3. Never allow `duress_password == real_master_password` (checked strictly at setup AND during Master Password rotation!).

### 2.2 Optional Emergency Action Toggle (Careful Defaults!)
- **Default (`Safe Decoy`):** Real `passwords.db` stays encrypted on disk; Decoy opens normally and acts like a real populated vault (even lets the user add/edit dummy logins).
- **Important Restriction While `is_duress_session == true`:**
  - **Disable Cloud Sync Upload (`sync_upload_pqbak`) silently or treat decoy locally:** NEVER overwrite the user's real Google Drive `.pqbak` backup with the dummy decoy vault! (In Duress Mode, `sync_status` can simply appear disconnected / local-only so real cloud backups are preserved safely!).
  - **Disable Real Export Preview / Legacy V1 Migration / Duress Settings Panel:** In Duress Mode, hide the "Configure Duress Password" tab or show standard Settings without exposing that a real hidden vault exists!

---

## 3. Implementation Design

### 3.1 `crates/apm-core/src/duress.rs` & `auth.rs`
- Extend `VaultSession` with **private** field `pub is_duress: bool` (**NEVER serialized or exposed to UI!** Notice: NOT putting `is_duress` on `AuthStatus` / `UnlockResponse` guarantees even inspecting DOM/UI never reveals a "DURESS ACTIVE" badge to a watching attacker!).
- Backend setup API (`VaultSession::configure_duress_vault`):
  1. Require verifying current Real Master Password first (`verify_master_password`).
  2. Reject if `duress_password == real_password` (`VaultError::Validation`).
  3. Require minimum strength/length on Duress Password (cannot be trivially guessed `1234`).
  4. Initialize `data/decoy.db` via `VaultSession::create_new` using the same `pepper.key` + fresh Two-Tier PQ Keyring (`decoy_dek` independent of real `vault_dek`!).
  5. Optional starter helper: let owner populate realistic decoy entries (e.g., personal Spotify, dummy Gmail, gym portal, Amazon wishlist notes) right from the Duress Setup wizard so the decoy looks authentic if ever opened!

### 3.2 `VaultSession::unlock` Unified Entry
- Check `passwords.db` + `decoy.db` (if present) using constant-sequence Argon2id verification:
  - If `real_ok` -> open `passwords.db` with `is_duress = false`.
  - Else if `decoy_ok` -> open `decoy.db` with `is_duress = true`, load decoy `twofa` if configured.
  - Else -> record failure in `AuthAttemptTracker` (shared backoff counter!) and return invalid password error.
- **2FA Consistency:** If real vault has TOTP 2FA enabled, optionally support a separate decoy TOTP or show identical 2FA prompt flow? **Critical catch:** If real vault requires a 6-digit TOTP screen and Duress skips straight into the vault, a knowledgeable attacker notices immediately! Therefore either:
  - Match real vault's `twofa.enabled` UI state (allowing Duress to enroll a second authenticator seed OR mirror normal password-only flow when real 2FA is off). Document this explicitly in UI warnings!

### 3.3 `commands/sync.rs` & `commands/settings.rs` Duress Guardrails
- Inside `sync_upload_pqbak` / `sync_status`: if `session.is_duress`, block accessing `data/gdrive_token.json` so real Google Drive is never touched or overwritten.
- Inside `settings_configure_duress` / `settings_disable_duress`: if `session.is_duress`, return generic error `"Master password verification failed"` or hide Duress Setup card completely (`auth_status` / `settings_get_overview` reports `duress_configured: false` during a duress session!).

---

## 4. Edge Cases & Mistakes to Avoid
1. **Password Collision During Master Password Rotation:** `settings_rotate_master_password` MUST also verify `new_password != duress_password` (by checking `verify_argon2_phc` against `decoy.db` before rotating!).
2. **File Size Discrepancy:** Ensure `decoy.db` runs `VACUUM` / normal writes and contains realistic sample entries (e.g., 5–10 logins + 2 notes) so `db_size_bytes` doesn't look suspiciously empty (`4 KB`).
3. **Audit Log Separation:** Real failed-unlock attempts before a duress login MUST NOT appear inside the decoy vault's Audit Log (Decoy uses `decoy.db`'s own audit log).
4. **Tests:**
   - Constant-sequence unlock verification selects `passwords.db` vs `decoy.db` cleanly.
   - `duress_password == master_password` rejected on both creation and Master Password rotation.
   - Duress session has zero access to real `vault_dek`, real passwords, real `.pqbak` Drive token, or Duress config UI.
   - Real Master Password continues decrypting real vault intact after multiple decoy unlocks & edits.
