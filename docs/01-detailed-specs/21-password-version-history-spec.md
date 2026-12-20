# 21 — Per-Credential Password Version History

> **Status:** Architecture Specification (**Implemented (Audit Verified)**)  
> **Target Crates:** `apm-core`, `apm-ui`

---

## 1. Purpose & Problem Solved
When rotating a password on a website, users sometimes save the new generated password into NullKey first, then hit a network timeout, session expiry, or validation rejection on the website — leaving them locked out because the old password was overwritten. Retaining an encrypted rolling history of the **last 5 passwords** per entry solves accidental overwrite lockouts without bloating the vault.

---

## 2. Database & Cryptography Design

### 2.1 Schema (`password_history` table in `ensure_v3_columns_on_conn`)
```sql
CREATE TABLE IF NOT EXISTS password_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    password_id INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    encrypted_password TEXT NOT NULL,
    crypto_version INTEGER NOT NULL DEFAULT 3,
    replaced_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(password_id) REFERENCES passwords(id) ON DELETE CASCADE,
    UNIQUE(password_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_pwd_history_pid ON password_history(password_id, seq DESC);
```
- Notice `PRAGMA foreign_keys = ON;` is **already active** on every connection in [db.rs](file:///D:/All%20Project/Advanced%20Password%20Manager%20V2/crates/apm-core/src/db.rs#L70) -> deleting a password entry automatically cascades and removes its encrypted history!
- **Binding History Row to Parent (`AAD`):**
  - `context = b"password_history"`
  - `aad = format!("pwd_history:{password_id}:{seq}")`
  - Prevents database tampering where an attacker swaps a history row from one `password_id` to another!

---

## 3. Core Logic & Rolling Cap (`MAX_HISTORY_PER_ENTRY = 5`)

### 3.1 Single Atomic Recording Hook (`apm-core/src/passwords.rs`)
Both `update_password_by_id` AND `repair_password` MUST call a single internal helper inside a SQLite transaction:
1. Read current `encrypted_password` row for `password_id` and decrypt old password into `Zeroizing<String>`.
2. Compare `old_pwd.as_str() == new_password`:
   - **If identical** (e.g., user edited only `username` or `notes`!): **DO NOT record history** and preserve `password_updated_at` cleanly!
3. **If changed (`old_pwd != new_password`) and `!old_pwd.is_empty()`:**
   - Query `SELECT COALESCE(MAX(seq), 0) + 1 FROM password_history WHERE password_id = ?`.
   - Encrypt `old_pwd` using `encrypt_v3_field_b64(&old_pwd, vault_dek, b"password_history", aad.as_bytes())`.
   - `INSERT INTO password_history (...)`.
   - Prune older rows beyond cap (`MAX_HISTORY_PER_ENTRY = 5`):
     ```sql
     DELETE FROM password_history
     WHERE password_id = ?1
       AND id NOT IN (
         SELECT id FROM password_history
         WHERE password_id = ?1
         ORDER BY seq DESC
         LIMIT 5
       );
     ```
4. Update parent `passwords` row with the new encrypted password and `password_updated_at = CURRENT_TIMESTAMP`.

### 3.2 Restore / Rollback Flow
- IPC command `passwords_restore_history(password_id: i64, history_id: i64)`:
  - Decrypts chosen historical password (verifying its `password_id` matches!).
  - Calls `update_password_by_id` with the restored password — which **automatically snapshots the overwritten current password into history too** so rollback itself is reversible!

---

## 4. Tauri IPC & Frontend UI
- **IPC Commands (`commands/passwords.rs`):**
  - `passwords_list_history(id: i64) -> IpcResult<Vec<PasswordHistoryMetaView>>` — returns `{ id, seq, replaced_at }` **without** decrypting secrets until explicitly revealed/copied!
  - `passwords_reveal_history(password_id: i64, history_id: i64) -> IpcResult<String>` — decrypts single requested secret into UI with explicit Reveal action.
  - `passwords_copy_history(app, state, password_id: i64, history_id: i64)` — copies via `ClipboardManager` (30s auto-clear).
  - `passwords_restore_history(password_id: i64, history_id: i64) -> IpcResult<bool>`.
- **Frontend UI (`PasswordsWorkspace.tsx`):**
  - Collapsible **"Previous Passwords (N)"** accordion inside the Password Detail Pane (`N = 0..5`):
    - Shows timestamps (`2026-12-12 18:10`) masked as `••••••••••••` by default, with `Reveal`, `Copy (30s)`, and `Restore as Current` buttons.
- **Export Policy:** Regular exports (`APMPQ1 TXT`, `AES-256 PDF`, Secure Share) export **active passwords only** by default (clean, no old clutter), while SQLite `.pqbak` full backups automatically preserve `password_history`.

---

## 5. Edge Cases & Verification Checklist
- **Quarantined Legacy V1 Entry (`crypto_version == 0`):** If `repair_password` repairs an unparseable/corrupt old row where decryption of old ciphertext fails, skip pushing corrupt gibberish to `password_history` cleanly rather than failing the repair!
- **Tests:**
  - Editing `notes` or `username` does NOT create duplicate history entries.
  - Changing password 7 times keeps strictly the latest 5 versions (`seq 2..6`, pruning `seq 0..1`).
  - Restoring history #3 snapshots current password cleanly into history.
  - Deleting parent password cascades and deletes all `password_history` rows.
