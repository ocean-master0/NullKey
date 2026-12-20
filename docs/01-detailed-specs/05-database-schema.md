# 05 — Database Schema

SQLite (`rusqlite` bundled) with `PRAGMA journal_mode = WAL`, `PRAGMA foreign_keys = ON`, and `PRAGMA user_version = 2`.

---

### `passwords`  [EXISTING-MODIFIED]
| Field | Type | Constraints | Notes |
|---|---|---|---|
| `id` | INTEGER | PRIMARY KEY AUTOINCREMENT | |
| `website` | TEXT | NOT NULL UNIQUE | V1: deterministic `0x02` b64; V2: randomized `0x03` b64 |
| `website_blind_idx` | TEXT | UNIQUE NULL | NEW (V2): 64-char hex `BLAKE3_keyed(blind_key, lower(trim(website)))` |
| `username` | TEXT | NOT NULL | V2: `0x03` encrypted b64 |
| `password` | TEXT | NOT NULL | V1: `0x01`/Fernet; V2: `0x03` encrypted b64 |
| `notes` | TEXT | NULL | V2: `0x03` encrypted b64 |
| `crypto_version` | INTEGER | NOT NULL DEFAULT 3 | `0` = quarantined (needs repair), `1`/`2` = V1 legacy, `3` = V2 PQ-backed AEAD |
| `password_updated_at` | TIMESTAMP | NULL | NEW (V2): updated only when password value changes (enables stale check) |
| `created_at` | TIMESTAMP | DEFAULT CURRENT_TIMESTAMP | |
| `updated_at` | TIMESTAMP | DEFAULT CURRENT_TIMESTAMP | |

Relationships: Referenced by `backup_codes.password_id` (`ON DELETE SET NULL`).
Indexes: `idx_passwords_website`, `idx_passwords_blind_idx` (UNIQUE), `idx_passwords_created_at`, `idx_passwords_updated_at`.

---

### `secure_notes`  [EXISTING-MODIFIED]
| Field | Type | Constraints | Notes |
|---|---|---|---|
| `id` | INTEGER | PRIMARY KEY AUTOINCREMENT | |
| `title` | TEXT | NOT NULL UNIQUE | V2: randomized `0x03` encrypted b64 |
| `title_blind_idx` | TEXT | UNIQUE NULL | NEW (V2): 64-char hex `BLAKE3_keyed(blind_key, trim(title))` |
| `content` | TEXT | NOT NULL | V2: `0x03` encrypted b64 |
| `crypto_version` | INTEGER | NOT NULL DEFAULT 3 | `0` = quarantined, `1`/`2` = legacy, `3` = V2 AEAD |
| `created_at` | TIMESTAMP | DEFAULT CURRENT_TIMESTAMP | |
| `updated_at` | TIMESTAMP | DEFAULT CURRENT_TIMESTAMP | |

Relationships: None.
Indexes: `idx_notes_title`, `idx_notes_blind_idx` (UNIQUE), `idx_notes_created_at`.

---

### `master_auth`  [EXISTING-UNCHANGED]
| Field | Type | Constraints | Notes |
|---|---|---|---|
| `id` | INTEGER | PRIMARY KEY CHECK (id = 1) | Singleton row |
| `password_hash` | TEXT | NOT NULL | Base64 of Argon2id PHC string (`$argon2id$...`) |
| `salt` | TEXT | NOT NULL | Base64 of salt bytes (32B for V2; 16B preserved if V1 until upgrade) |
| `updated_at` | TIMESTAMP | DEFAULT CURRENT_TIMESTAMP | |

Relationships: None.
Indexes: Primary key on `id`.

---

### `vault_keys`  [NEW]
| Field | Type | Constraints | Notes |
|---|---|---|---|
| `id` | INTEGER | PRIMARY KEY CHECK (id = 1) | Singleton Two-Tier + PQ identity keyring |
| `kdf_algorithm` | TEXT | NOT NULL | `"argon2id-pepper-v1"` |
| `kdf_params_json` | TEXT | NOT NULL | `{"m_cost":65536,"t_cost":4,"p_cost":4,"salt_b64":"..."}` |
| `wrapped_dek_kek` | BLOB | NOT NULL | `XChaCha20-Poly1305(MasterKEK, VaultDEK)` |
| `mlkem1024_pk` | BLOB | NOT NULL | 1,568 bytes ML-KEM-1024 public encapsulation key |
| `x25519_pk` | BLOB | NOT NULL | 32 bytes X25519 public key |
| `wrapped_pq_sk` | BLOB | NOT NULL | `XChaCha20-Poly1305(MasterKEK, mlkem1024_sk || x25519_sk)` |
| `mldsa65_vk` | BLOB | NOT NULL | 1,952 bytes ML-DSA-65 verification key |
| `ed25519_vk` | BLOB | NOT NULL | 32 bytes Ed25519 verification key |
| `wrapped_sig_sk` | BLOB | NOT NULL | `XChaCha20-Poly1305(MasterKEK, mldsa65_sk || ed25519_sk)` |
| `wrapped_dek_pq` | BLOB | NOT NULL | `0x04` Hybrid PQ envelope sealing `VaultDEK` for recovery/cloud |
| `created_at` | TIMESTAMP | DEFAULT CURRENT_TIMESTAMP | |
| `rotated_at` | TIMESTAMP | DEFAULT CURRENT_TIMESTAMP | |

Relationships: None.
Indexes: Primary key on `id`.

---

### `backup_codes`  [EXISTING-MODIFIED]
| Field | Type | Constraints | Notes |
|---|---|---|---|
| `id` | INTEGER | PRIMARY KEY AUTOINCREMENT | |
| `platform_id` | TEXT | NOT NULL | UUID v4 grouping codes per platform |
| `platform_name` | TEXT | NOT NULL | Display name (e.g., `"GitHub"`) |
| `password_id` | INTEGER | NULL | FK → `passwords(id) ON DELETE SET NULL` |
| `encrypted_code` | TEXT | NOT NULL | V2: `0x03` encrypted code b64 |
| `crypto_version` | INTEGER | NOT NULL DEFAULT 3 | `1` = V1, `3` = V2 `0x03` |
| `is_used` | INTEGER | NOT NULL DEFAULT 0 | `0` = available, `1` = used |
| `used_at` | TIMESTAMP | NULL | |
| `created_at` | TIMESTAMP | DEFAULT CURRENT_TIMESTAMP | |
| `updated_at` | TIMESTAMP | DEFAULT CURRENT_TIMESTAMP | |

Relationships: `password_id → passwords.id (ON DELETE SET NULL)`.
Indexes: `idx_backup_codes_platform`, `idx_backup_codes_password_id`.

---

### `settings`  [EXISTING-UNCHANGED]
| Field | Type | Constraints | Notes |
|---|---|---|---|
| `key` | TEXT | PRIMARY KEY | Keys: `salt`, `twofa_enabled`, `twofa_secret_key`, `twofa_username`, `sync_*`, `ui_theme`, `auto_lock_minutes` |
| `value` | TEXT | NOT NULL | JSON-encoded value |
| `updated_at` | TIMESTAMP | DEFAULT CURRENT_TIMESTAMP | |

Relationships: None.
Indexes: Primary key on `key`.

---

## Migration Notes (V1 → V2)

1. Detect `PRAGMA user_version < 2` (or presence of legacy `passwords.json` / `secure_notes.json` when DB is empty).
2. Run `PRAGMA wal_checkpoint(TRUNCATE)` and write rollback snapshot `data/backups/passwords.db.pre_pqc_migration.<ts>.bak`.
3. Verify user's Master Password against V1 `master_auth` + `salt` + `pepper.key`, decrypt all V1 rows (`0x01`, `0x02`, Fernet). Any row failing AEAD verification is kept intact with `crypto_version = 0` (`quarantined`) for the UI Repair tool.
4. Generate `vault_keys`, re-encrypt all decrypted items as `0x03` + `BLAKE3` blind indexes inside a single `BEGIN IMMEDIATE ... COMMIT` transaction, and set `PRAGMA user_version = 2`.
5. Re-read and verify plaintext row counts and SHA-256 checksums before returning success; on any mismatch, `ROLLBACK` and restore `.bak`.
