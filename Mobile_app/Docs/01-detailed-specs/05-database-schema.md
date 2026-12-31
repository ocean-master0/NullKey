# 05 — Database Schema (`NullKey Shared SQLite user_version = 3` + `local_state.db`)

> **CRITICAL PARITY & ISOLATION GUARANTEE:**
> 1. Both **Windows Desktop** and **Android/iOS Mobile** compile and run **`crates/apm-core/src/db.rs` (`PRAGMA user_version = 3`, `WAL`, `PRAGMA foreign_keys = ON`, `busy_timeout = 5000`)** — zero Room/Kotlin schema drift!
> 2. **Device-local security & telemetry state lives in a separate `local_state.db`** (never inside `passwords.db` or `.pqbak`!) so cold-restoring an older `.pqbak` **cannot** reset brute-force cooldowns or resurrect revoked `paired_devices`!
> 3. **Verified Desktop `v2.3.3` Caveat:** Live `db.rs:142` runs `if ver >= 2` with **NO upper-bound check**! Ship a **Desktop `v2.3.4` stepping-stone release** adding `if ver > CURRENT_SCHEMA_VERSION { return Err(UnsupportedSchemaVersion); }` **before** rolling out `user_version = 3`!

---

## A. Shared Vault Database (`passwords.db` & `decoy.db` — `user_version = 3`)

### `passwords`  `[EXISTING-MODIFIED]`
| Field | Type | Constraints | Notes |
| --- | --- | --- | --- |
| `id` | `INTEGER` | `PRIMARY KEY AUTOINCREMENT` | Local row PK (never assumed equal across devices) |
| `sync_uuid` | `TEXT` | `NOT NULL UNIQUE` | **NEW** — backfilled *once* on canonical DB; immutable forever |
| `website` | `TEXT` | `NOT NULL` | Encrypted (inline `UNIQUE` removed in rebuild) |
| `website_blind_idx` | `TEXT` | `NULL` | Nullable for tombstone scrub; **partial unique** when live |
| `username`, `password` | `TEXT` | `NOT NULL` | Encrypted; empty allowed when standalone TOTP (`passwords.rs:244,328`!) |
| `notes`, `totp_secret`, `totp_meta` | `TEXT` | `NULL` | Encrypted (`totp_*` stores Site TOTP — no `site_totp` table) |
| `crypto_version` | `INTEGER` | `NOT NULL DEFAULT 3` | `0` = quarantined (skipped on AAD v4 migration) |
| `password_updated_at` | `TIMESTAMP` | `NULL` | **Exact UTC `"%Y-%m-%d %H:%M:%S"`** (`commands/health.rs:14`!) |
| `is_favorite` | `INTEGER` | `NOT NULL DEFAULT 0` | **NEW** — synced favorite/pin flag (`SCR-04`!) |
| `created_at`, `updated_at` | `TIMESTAMP` | `DEFAULT CURRENT_TIMESTAMP` | Existing |
| `updated_hlc` | `TEXT` | `NOT NULL DEFAULT '0000000000000000:00000000:00000000'` | **NEW** — fixed-width hex |
| `trashed_at_hlc` | `TEXT` | `NULL` | **NEW** — 30-day Trash (`Recently Deleted`) before tombstone! |
| `deleted_at_hlc` | `TEXT` | `NULL` | **NEW** — hard tombstone (cleared to `NULL` on resurrection!) |
| `base_hlc` | `TEXT` | `NULL` | **NEW** — frozen last-synced HLC (only updated post-sync!) |
| `sync_rev` | `INTEGER` | `NOT NULL DEFAULT 0` | **NEW** — monotonic counter |

- **Indexes:** `idx_passwords_website`, `idx_passwords_created_at`, `idx_passwords_updated_at`, **partial unique** `idx_passwords_blind_idx ON passwords(website_blind_idx) WHERE deleted_at_hlc IS NULL`.

### `secure_notes`  `[EXISTING-MODIFIED]`
Same sync columns (`sync_uuid`, `updated_hlc`, `trashed_at_hlc`, `deleted_at_hlc`, `base_hlc`, `sync_rev`, `is_favorite`) + verbatim `id`, `title` (inline `UNIQUE` removed), `title_blind_idx` (`NULL`), `content`, `crypto_version`, `created_at`, `updated_at`.
- **Indexes:** `idx_notes_title`, `idx_notes_created_at`, **partial unique** `idx_notes_blind_idx ON secure_notes(title_blind_idx) WHERE deleted_at_hlc IS NULL`.

### `vault_cards`  `[EXISTING-MODIFIED]`
Verbatim `id` (`TEXT PK`, **`sync_uuid := id`**), `enc_title`, `title_blind_idx` (`NULL`), `enc_brand`, `enc_last4`, `enc_cardholder`, `enc_number`, `enc_exp_month`, `enc_exp_year`, `enc_cvv`, `enc_pin`, `enc_notes`, `crypto_version`, `created_at`, `updated_at` + sync columns (`is_favorite`, `trashed_at_hlc`, etc.).
- **Indexes:** **partial unique** `idx_cards_blind_idx ON vault_cards(title_blind_idx) WHERE deleted_at_hlc IS NULL`.

### `vault_identities`  `[EXISTING-MODIFIED]`
Verbatim `id` (`TEXT PK`, **`sync_uuid := id`**), `kind`, `enc_title`, `title_blind_idx` (`NULL`), `enc_subtitle`, `enc_payload_json`, `crypto_version`, `created_at`, `updated_at` + sync columns.
- **Indexes:** **partial unique** `idx_ids_blind_idx ON vault_identities(title_blind_idx) WHERE deleted_at_hlc IS NULL`.

### `entry_custom_fields`  `[EXISTING-MODIFIED]`
Verbatim `id` (`TEXT PK`, **`sync_uuid := id`**), `parent_kind`, `parent_id`, `seq` (inline `UNIQUE(parent_kind,parent_id,seq)` **removed**!), `field_type` (**`text / hidden / totp / date / url`** — matching `custom_fields.rs:51-57`!), `enc_label`, `enc_value` (**AAD v4** bound to `parent_sync_uuid` + `sync_uuid`!), `crypto_version`, `created_at` + `parent_sync_uuid TEXT NOT NULL` + sync columns.
- **Indexes:** `idx_custom_fields_parent ON entry_custom_fields(parent_kind, parent_id, seq ASC)`, `idx_custom_fields_parent_sync ON entry_custom_fields(parent_kind, parent_sync_uuid, seq ASC)`.

### `password_history`  `[EXISTING-MODIFIED]`
Verbatim `id`, `password_id` (`FK -> passwords(id) ON DELETE CASCADE`), `seq` (inline `UNIQUE(password_id, seq)` **removed**!), `encrypted_password` (**AAD v4**), `crypto_version`, `replaced_at` + `sync_uuid`, `password_sync_uuid`, `is_conflict_archive INTEGER NOT NULL DEFAULT 0` (exempt from `MAX_PASSWORD_HISTORY = 5` soft-tombstone eviction!) + sync columns.
- **Indexes:** `idx_pwd_history_pid ON password_history(password_id, seq DESC, updated_hlc DESC)`.

### `backup_codes`  `[EXISTING-MODIFIED]`
Verbatim `id`, `platform_id`, `platform_name`, `password_id` (`FK -> passwords(id) ON DELETE SET NULL`), `encrypted_code` (**AAD v4** row-bound to `sync_uuid`!), `crypto_version`, `is_used` (**LWW by `updated_hlc`!**), `used_at`, `created_at`, `updated_at` + `sync_uuid`, `password_sync_uuid TEXT NULL` *(cleared when 180d GC physically deletes parent!)* + sync columns. *(Note: no `backup_platforms` table; fix `backup_codes.rs:150` to `GROUP BY platform_id` instead of `password_id`!)*
- **Indexes:** `idx_backup_codes_platform`, `idx_backup_codes_password_id`.

### `vault_keys`  `[EXISTING-MODIFIED — Epoch-Synced]`
Verbatim 10 key columns + `created_at`, `rotated_at` + **`pwd_wrap_epoch INTEGER NOT NULL DEFAULT 1`**, **`dek_epoch INTEGER NOT NULL DEFAULT 1`**. Update `SealedVaultKeyring`, `get_vault_keys()`, `save_vault_keys_on_conn()`, `v2_schema_ddl()`.

### Unchanged Existing Tables
- `master_auth` (re-wrapped on `pwd_wrap_epoch`), `settings` (`twofa_*` migrated to `login_2fa_state`), `security_audit_log` (`MAX_AUDIT_ROWS = 2_000`, local-only, re-sealed on `FullKeyRotation` + `.{stem}.audit_anchor.json` + `settings["audit_chain_anchor"]` + `settings["audit_last_acknowledged_mac"]`!), `vault_files` (local-only, Desktop re-encrypts on `FullKeyRotation`), `hardware_unlock_slots` (local-only per device).

### New Synced Tables (`user_version = 3`)
- **`login_2fa_state`:** `id=1 PK`, `totp_enabled`, `totp_username TEXT NULL`, `totp_secret_enc TEXT NULL` *(b64 matching `twofa.rs:189`, `AAD = b"login_2fa_state:totp_secret:{totp_epoch}:4"`!)*, `totp_epoch INTEGER NOT NULL DEFAULT 0`, `recovery_batch_epoch INTEGER NOT NULL DEFAULT 0` *(**merged per-column via `max(local, remote)`!**)*, `updated_hlc TEXT NOT NULL`.
- **`login_2fa_recovery_codes`:** `sync_uuid PK`, `batch_id`, `batch_epoch`, `code_hmac_sha3 BLOB`, `used_at_unix INTEGER NULL` (`min_non_null`), `updated_hlc`, `deleted_at_hlc`. Index: `idx_2fa_recovery_batch(batch_id)`.
- **`qsafe_anchors`:** `safe_id PK`, `manifest_seq INTEGER`, **`manifest_sha256 TEXT NOT NULL`** *(64-char hex matching `quantum_safe.rs:282,554,1983`! Never tombstoned; same-`seq` hash divergence triggers `manifest_fork` fail-closed alert!)*, `updated_hlc`.

---

## B. Separate Device-Local Database (`local_state.db` — NEVER Synced / NEVER in `.pqbak`!)

> Solves H-02: cold-restoring an old `.pqbak` cannot reset brute-force cooldowns or resurrect revoked paired devices!

| Table | Fields & Notes |
| --- | --- |
| **`device_meta`** | `id=1 PK`, `local_device_id TEXT NOT NULL`, `last_seen_wall_unix INTEGER` (blocks `-1y` clock rollback bypassing throttle!), `totp_manual_offset_secs INTEGER DEFAULT 0` |
| **`local_auth_throttle`** | `id=1 PK`, `failed_step1_attempts`, `failed_step2_attempts`, `step2_cooldown_until_unix` |
| **`paired_devices`** | `device_id PK`, `profile_id TEXT NOT NULL`, `label`, `pq_vk_fp_sha3`, `mldsa65_vk BLOB`, `ed25519_vk BLOB`, **`mlkem1024_pk BLOB NOT NULL`**, **`x25519_pk BLOB NOT NULL`**, **`resync_psk_enc BLOB NOT NULL`** *(32B per-device PSK encrypted under `VaultDEK`, re-sealed on `FullKeyRotation`!)*, **`peer_dek_epoch INTEGER NOT NULL DEFAULT 1`**, `last_sync_hlc`, `last_sync_at_unix`, `revoked INTEGER DEFAULT 0` |
| **`network_activity_log`** | `id PK`, `timestamp_unix`, `feature`, `host`, `bytes_tx`, `bytes_rx_bucket`, `blocked_offline`. Index: `idx_net_log_ts(timestamp_unix)`. Ring cap: **`MAX_NET_LOG_ROWS = 1_000` / 30d**! |
| **`item_local_usage`** | `sync_uuid PK`, `last_used_at_unix` *(local-only so `SCR-04` Recently Used never causes sync noise!)* |
| **`autofill_exclusions`** | `entry PK` (`pkg:<name>` or `dom:<host>`), `created_at_unix` *(local-only blocklist)* |
| **`custom_trusted_browsers`** | `package_name PK`, `cert_sha256 TEXT NOT NULL`, `added_at_unix` *(audited escape hatch!)* |

*(Per-120s-listener RAM-only `HashSet<[u8; 32]>` tracks consumed one-time QR `SHA3-256(psk)` values — cleared automatically when the ephemeral socket closes.)*

---

## Migration Notes (12-Step Rebuild: `user_version 2 -> 3`, Both `passwords.db` & `decoy.db`!)

1. **Stepping-stone:** Desktop `v2.3.4` must ship `ver > CURRENT_SCHEMA_VERSION` rejection *before* `v3` rollout!
2. Atomic online backup to **`passwords.pre_aad_v4.db`** (and `decoy.pre_aad_v4.db` when present).
3. `PRAGMA foreign_keys = OFF; BEGIN EXCLUSIVE;`.
4. Rebuild all 7 syncable tables (`<table>_v4`), removing conflicting inline `UNIQUE`s, making blind-idx nullable, adding `sync_uuid`, `updated_hlc NOT NULL DEFAULT '0000...'`, `trashed_at_hlc`, `deleted_at_hlc`, `base_hlc`, `sync_rev`, `is_favorite` / `is_conflict_archive` / `password_sync_uuid` / `parent_sync_uuid`. Drop orphaned `entry_custom_fields` rows whose parent no longer exists (logging count!).
5. Migrate rows: `sync_uuid := id` (UUID-PK) or generate once (integer-PK); re-encrypt AAD v3 → v4 (`password_history`, `entry_custom_fields`, `backup_codes.encrypted_code`), skipping `crypto_version == 0` quarantined rows.
6. Drop old tables, rename `<table>_v4` → `<table>`, recreate **all 9 original non-unique indexes** + **4 partial unique blind indexes** + `idx_custom_fields_parent_sync`.
7. Add `pwd_wrap_epoch`/`dek_epoch` to `vault_keys`, update `SealedVaultKeyring` & `db.rs` queries, update `CURRENT_SCHEMA_VERSION = 3` & `lib.rs:36` test, create `login_2fa_state` (migrating `settings["twofa_*"]`), `login_2fa_recovery_codes`, `qsafe_anchors`, and initialize `local_state.db`.
8. `PRAGMA foreign_key_check;`, `PRAGMA user_version = 3;`, `COMMIT;`. Run identically for **`decoy.db`** on first duress unlock!
9. **Sync FK Order:** Parents first → resolve `password_sync_uuid`/`parent_sync_uuid` → local PKs → children. On resurrection, set `deleted_at_hlc = NULL` + recompute `*_blind_idx` + suffix `(Conflict <id>)` on collision. On 180d GC, clear `backup_codes.password_sync_uuid = NULL`.
