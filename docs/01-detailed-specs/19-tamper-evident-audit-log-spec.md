# 19 — Tamper-Evident Security Audit Log & Intruder Alert

> **Status:** Architecture Specification (**Implemented (Audit Verified)**)  
> **Target Crates:** `apm-crypto`, `apm-core`, `apm-ui`

---

## 1. Purpose & Problem Solved
If someone tries guessing the Master Password, triggers failed 2FA attempts, triggers a behavioral anomaly lock, or exports the vault while the owner is away, right now `VaultSession` only keeps an in-memory attempt counter (`AuthAttemptTracker`). Persisting a **cryptographically hash-chained Security Audit Log** turns suspicious activity into visible, tamper-evident forensic alerts upon the next legitimate unlock.

---

## 2. Cryptographic Integrity Design (Tamper-Evident Hash Chain)

### 2.1 Why Plain SQLite Rows Are Not Enough
An attacker with local file access could open SQLite (`passwords.db`) and execute `DELETE FROM security_audit_log WHERE event_type = 'AUTH_FAIL';`.
To detect **row deletion, reordering, or modification**, we bind each row into an ordered cryptographic hash chain + keyed HMAC (and optional `ML-DSA-65` signature on unlock checkpoints):

```sql
CREATE TABLE IF NOT EXISTS security_audit_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp_utc TEXT NOT NULL,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,          -- 'info' | 'warn' | 'critical'
    detail_enc TEXT NOT NULL,        -- V3 encrypted detail OR locked-safe summary
    prev_hash_hex TEXT NOT NULL,     -- SHA3-256 of previous entry (64 zeros for seq=1)
    entry_hash_hex TEXT NOT NULL,    -- SHA3-256(seq || timestamp || event_type || severity || detail_enc || prev_hash_hex)
    mac_hex TEXT NULL                -- HMAC-SHA3-256(audit_mac_key, entry_hash_hex) once signed with vault key
);
```

### 2.2 Pre-Unlock Events (When `vault_dek` Is NOT In Memory!)
**Critical Architectural Catch:** Failed Master Password logins happen **while the vault is locked** (`vault_dek` does NOT exist in memory yet!).
- **How do we safely log failed logins before unlock without `vault_dek`?**
  1. Write pre-unlock failures (`AUTH_FAILED`, `TOTP_FAILED`, `BEHAVIORAL_LOCK`) into `security_audit_log` with:
     - `detail_enc = "unsealed:" + non_secret_json` (NEVER logs the attempted password! Only `{ "attempts": 3, "reason": "wrong_master_password" }`),
     - `prev_hash_hex` linking to the last `entry_hash_hex` in SQLite,
     - `entry_hash_hex = SHA3-256(...)`,
     - `mac_hex = NULL` (unsealed checkpoint).
  2. Immediately upon the next **legitimate unlock** (when `vault_dek` is decrypted):
     - `audit_log::seal_pending_and_verify(db, vault_dek)` runs inside a single SQLite transaction:
       - Verifies the entire chain (`prev_hash_hex == previous entry_hash_hex` AND re-computes every `entry_hash_hex` AND checks every existing `mac_hex`!).
       - Encrypts any `"unsealed:"` details using `encrypt_v3_field_b64(..., vault_dek, b"audit_chain", aad)` and computes `mac_hex = HMAC-SHA3-256(audit_mac_key, entry_hash_hex)` so pre-unlock logs become permanently MAC-protected!
       - Any gap in `seq` or hash/MAC mismatch flags `tamper_detected = true` and displays an unmissable red **Vault Integrity Tampering Warning** banner!

### 2.3 Event Types Tracked
| Event Type | Severity | Trigger Site |
| :--- | :--- | :--- |
| `VAULT_CREATED` | `info` | `VaultSession::create_new` |
| `AUTH_SUCCESS` | `info` | `auth_unlock` / `auth_verify_totp` |
| `AUTH_FAILED` | `warn` / `critical` | `auth_unlock` failure (`attempts >= 3` -> `critical`) |
| `TOTP_FAILED` | `critical` | `auth_verify_totp` failure |
| `BEHAVIORAL_STEPUP_FAIL` | `critical` | Doc 14 behavioral lockout |
| `BEHAVIORAL_ANOMALY_LOCK` | `critical` | Doc 14 anomaly lock |
| `EXPORT_CREATED` | `warn` | `export_vault` (logs format + item count, zero secret names) |
| `SHARE_LINK_CREATED` | `warn` | `share_create` (logs `share_id` + public/local flag) |
| `MASTER_PASSWORD_ROTATED` | `critical` | `settings_rotate_master_password` |
| `TWOFA_DISABLED` | `critical` | `twofa_disable` |
| `WIN_SESSION_LOCK` / `SYSTEM_SUSPEND_LOCK` | `info` | Doc 17 `Win + L` / OS Sleep lock |

---

## 3. Intruder Alert UX on Unlock
1. Store `SETTING_LAST_ACKNOWLEDGED_AUDIT_SEQ` in `settings` (encrypted or non-secret cursor).
2. Right after `auth_unlock`, `audit_get_unseen_alerts()` counts `warn`/`critical` events (`AUTH_FAILED`, `TOTP_FAILED`, `BEHAVIORAL_*`, `tamper_detected`) since the last acknowledged `seq`.
3. If count `> 0`, display a prominent dismissible **Intruder Alert Banner** at the top of `WorkspaceLayout`:
   - Example: *"Security Alert: 4 failed unlock attempts detected since your last session (Latest: 2026-12-13 02:14 UTC). [View Audit Log] [Acknowledge]"*.
4. Dedicated **Security Audit Log** viewer (accessible from Settings or banner):
   - Filter by severity (`All` / `Alerts Only`), shows Chain Integrity badge (`Chain Verified · 142 Events` vs `Chain Broken at #38`), and retention pruning (`keep latest 2,000 events` anchored by a signed checkpoint hash so pruning doesn't falsely look like tampering!).

---

## 4. Edge Cases & Verification Checklist
- **Duress Mode Isolation (Doc 18):** When unlocked in Duress Mode, reads/writes go strictly to `decoy.db`'s audit log, never touching real `passwords.db`.
- **Retention Pruning Without Breaking Chain:** When pruning old entries `seq < cutoff`, save the pruned anchor `(cutoff_seq, anchor_hash, anchor_mac)` in `settings` (`audit_chain_anchor`) so `verify_chain` starts cleanly from the verified anchor!
- **Privacy Guard:** Never log attempted master passwords, usernames, website titles, or clipboard values into `security_audit_log`.
- **Tests:**
  - Append 10 mixed pre-unlock & post-unlock events -> seal on unlock -> `verify_chain` succeeds.
  - Delete middle row via raw SQL -> `verify_chain` detects `seq` gap (`tamper_detected = true`).
  - Mutate `timestamp_utc` or `event_type` via raw SQL -> `verify_chain` detects hash/MAC mismatch.
  - Pruning past anchor preserves valid chain verification.
