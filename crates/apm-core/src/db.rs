use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use apm_crypto::SealedVaultKeyring;
use rusqlite::{Connection, MAIN_DB, OptionalExtension, backup, params};
use serde::{Deserialize, Serialize};

use crate::error::{Result, VaultError};

pub const CURRENT_SCHEMA_VERSION: u32 = 2;

pub const REQUIRED_V2_TABLES: &[&str] = &[
    "passwords",
    "secure_notes",
    "master_auth",
    "vault_keys",
    "backup_codes",
    "settings",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultBackupStats {
    pub integrity: String,
    pub master_auth_verified: bool,
    pub schema_version: u32,
    pub passwords: usize,
    pub notes: usize,
    pub backup_codes: usize,
    pub settings: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DatabaseStatistics {
    pub total_passwords: usize,
    pub total_notes: usize,
    pub total_cards: usize,
    pub total_identities: usize,
    pub backup_platforms: usize,
    pub backup_codes_available: usize,
    pub backup_codes_used: usize,
    pub db_size_bytes: u64,
    pub schema_version: u32,
}

/// Thread-safe SQLite Vault Database Manager (`WAL`, `PRAGMA foreign_keys=ON`, atomic backups).
#[derive(Clone)]
pub struct Database {
    db_path: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

impl Database {
    /// Open or initialize the SQLite vault at `db_path`.
    ///
    /// Preserves V1 databases (`user_version <= 1`) untouched until migration runs;
    /// creates full V2 schema on brand-new databases.
    pub fn open(db_path: impl AsRef<Path>) -> Result<Self> {
        let path = db_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| VaultError::Storage(format!("cannot create db dir: {e}")))?;
        }

        let conn = Connection::open(&path)?;
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;",
        )?;

        let db = Self {
            db_path: path,
            conn: Arc::new(Mutex::new(conn)),
        };
        db.init_base_tables_if_fresh()?;
        Self::restrict_db_sidecars(&db.db_path);
        Ok(db)
    }

    /// Open an existing SQLite vault database strictly read-only without WAL/DDL writes (`BUG-083`).
    pub fn open_readonly(db_path: impl AsRef<Path>) -> Result<Self> {
        let path = db_path.as_ref().to_path_buf();
        let conn = Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
        Ok(Self {
            db_path: path,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    fn restrict_db_sidecars(db_path: &Path) {
        let _ = crate::fs_security::restrict_file_to_owner(db_path);
        let wal = PathBuf::from(format!("{}-wal", db_path.display()));
        if wal.exists() {
            let _ = crate::fs_security::restrict_file_to_owner(&wal);
        }
        let shm = PathBuf::from(format!("{}-shm", db_path.display()));
        if shm.exists() {
            let _ = crate::fs_security::restrict_file_to_owner(&shm);
        }
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub(crate) fn lock_conn(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| VaultError::Storage("database mutex poisoned".into()))
    }

    pub fn schema_version(&self) -> Result<u32> {
        let conn = self.lock_conn()?;
        let ver: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        Ok(ver)
    }

    /// Initialize V2 schema only if `passwords` table does not exist yet (fresh DB),
    /// or add missing V1 base tables safely without clobbering existing V1 vaults.
    fn init_base_tables_if_fresh(&self) -> Result<()> {
        let conn = self.lock_conn()?;
        let has_passwords: bool = conn.query_row(
            "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='table' AND name='passwords'",
            [],
            |r| r.get(0),
        )?;

        if !has_passwords {
            conn.execute_batch(Self::v2_schema_ddl())?;
            conn.execute_batch("PRAGMA user_version = 2;")?;
            Self::ensure_v3_columns_on_conn(&conn)?;
        } else {
            let ver: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
            if ver >= 2 {
                Self::ensure_v3_columns_on_conn(&conn)?;
            }
        }
        Ok(())
    }

    /// Idempotently add V3 extension columns/tables (`Doc 15` / `Doc 16`+) onto V2+ vaults.
    /// Never runs automatically on V1 DBs (`user_version < 2`) until V1->V2 migration finishes.
    pub fn ensure_v3_schema_columns(&self) -> Result<()> {
        let conn = self.lock_conn()?;
        Self::ensure_v3_columns_on_conn(&conn)
    }

    pub(crate) fn ensure_v3_columns_on_conn(conn: &Connection) -> Result<()> {
        Self::add_col_if_missing(
            conn,
            "passwords",
            "totp_secret",
            "ALTER TABLE passwords ADD COLUMN totp_secret TEXT NULL;",
        )?;
        Self::add_col_if_missing(
            conn,
            "passwords",
            "totp_meta",
            "ALTER TABLE passwords ADD COLUMN totp_meta TEXT NULL;",
        )?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS password_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                password_id INTEGER NOT NULL,
                seq INTEGER NOT NULL,
                encrypted_password TEXT NOT NULL,
                crypto_version INTEGER NOT NULL DEFAULT 3,
                replaced_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(password_id) REFERENCES passwords(id) ON DELETE CASCADE,
                UNIQUE(password_id, seq)
            );
            CREATE INDEX IF NOT EXISTS idx_pwd_history_pid
                ON password_history(password_id, seq DESC);
            CREATE TABLE IF NOT EXISTS security_audit_log (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_utc TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                detail_enc TEXT NOT NULL,
                prev_hash_hex TEXT NOT NULL,
                entry_hash_hex TEXT NOT NULL,
                mac_hex TEXT NULL
            );
            CREATE TABLE IF NOT EXISTS vault_files (
                id TEXT PRIMARY KEY,
                enc_filename TEXT NOT NULL,
                enc_mime_hint TEXT NOT NULL,
                enc_notes TEXT NOT NULL,
                plain_size_bytes INTEGER NOT NULL,
                chunk_count INTEGER NOT NULL,
                sha256_enc TEXT NOT NULL,
                blob_rel_path TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS hardware_unlock_slots (
                id TEXT PRIMARY KEY,
                slot_kind TEXT NOT NULL,
                label TEXT NOT NULL,
                credential_id_b64 TEXT NOT NULL,
                salt_b64 TEXT NOT NULL,
                wrapped_dek BLOB NOT NULL,
                wrapped_pq_sk BLOB NOT NULL,
                wrapped_sig_sk BLOB NOT NULL,
                bypass_totp INTEGER NOT NULL DEFAULT 0,
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_used_at TIMESTAMP NULL
            );",
        )?;
        // Spec 29B: SSH Agent metadata columns on vault_files (idempotent V4 migration).
        Self::add_col_if_missing(
            conn,
            "vault_files",
            "ssh_enabled",
            "ALTER TABLE vault_files ADD COLUMN ssh_enabled INTEGER NOT NULL DEFAULT 0;",
        )?;
        Self::add_col_if_missing(
            conn,
            "vault_files",
            "ssh_require_confirm",
            "ALTER TABLE vault_files ADD COLUMN ssh_require_confirm INTEGER NOT NULL DEFAULT 1;",
        )?;
        Self::add_col_if_missing(
            conn,
            "vault_files",
            "ssh_pub_fingerprint",
            "ALTER TABLE vault_files ADD COLUMN ssh_pub_fingerprint TEXT NULL;",
        )?;
        Self::add_col_if_missing(
            conn,
            "vault_files",
            "ssh_public_key",
            "ALTER TABLE vault_files ADD COLUMN ssh_public_key TEXT NULL;",
        )?;
        // Spec 30: Structured Payment Cards, Identities/Wi-Fi, and Custom Fields (V4 schema).
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS vault_cards (
                id TEXT PRIMARY KEY,
                enc_title TEXT NOT NULL,
                title_blind_idx TEXT UNIQUE NOT NULL,
                enc_brand TEXT NOT NULL,
                enc_last4 TEXT NOT NULL,
                enc_cardholder TEXT NOT NULL,
                enc_number TEXT NOT NULL,
                enc_exp_month TEXT NOT NULL,
                enc_exp_year TEXT NOT NULL,
                enc_cvv TEXT NOT NULL,
                enc_pin TEXT NOT NULL,
                enc_notes TEXT NOT NULL,
                crypto_version INTEGER NOT NULL DEFAULT 3,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS vault_identities (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                enc_title TEXT NOT NULL,
                title_blind_idx TEXT UNIQUE NOT NULL,
                enc_subtitle TEXT NOT NULL,
                enc_payload_json TEXT NOT NULL,
                crypto_version INTEGER NOT NULL DEFAULT 3,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS entry_custom_fields (
                id TEXT PRIMARY KEY,
                parent_kind TEXT NOT NULL,
                parent_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                field_type TEXT NOT NULL,
                enc_label TEXT NOT NULL,
                enc_value TEXT NOT NULL,
                crypto_version INTEGER NOT NULL DEFAULT 3,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                UNIQUE(parent_kind, parent_id, seq)
            );
            CREATE INDEX IF NOT EXISTS idx_custom_fields_parent
                ON entry_custom_fields(parent_kind, parent_id, seq ASC);",
        )?;
        Ok(())
    }

    pub(crate) fn add_col_if_missing(
        conn: &Connection,
        table: &str,
        col: &str,
        ddl: &str,
    ) -> Result<()> {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let existing: HashSet<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))?
            .collect::<std::result::Result<HashSet<_>, _>>()?;
        if !existing.contains(col) {
            conn.execute_batch(ddl)?;
        }
        Ok(())
    }

    /// Idempotently upgrade a V1 schema (`user_version <= 1`) to V2 columns and tables.
    pub fn ensure_v2_schema_columns(&self) -> Result<()> {
        let conn = self.lock_conn()?;
        Self::ensure_v2_columns_on_conn(&conn)
    }

    pub(crate) fn ensure_v2_columns_on_conn(conn: &Connection) -> Result<()> {
        let add_col_if_missing =
            |table: &str, col: &str, ddl: &str| Self::add_col_if_missing(conn, table, col, ddl);

        add_col_if_missing(
            "passwords",
            "website_blind_idx",
            "ALTER TABLE passwords ADD COLUMN website_blind_idx TEXT;",
        )?;
        add_col_if_missing(
            "passwords",
            "crypto_version",
            "ALTER TABLE passwords ADD COLUMN crypto_version INTEGER NOT NULL DEFAULT 2;",
        )?;
        add_col_if_missing(
            "passwords",
            "password_updated_at",
            "ALTER TABLE passwords ADD COLUMN password_updated_at TIMESTAMP NULL;",
        )?;
        conn.execute_batch(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_passwords_blind_idx ON passwords(website_blind_idx);",
        )?;

        add_col_if_missing(
            "secure_notes",
            "title_blind_idx",
            "ALTER TABLE secure_notes ADD COLUMN title_blind_idx TEXT;",
        )?;
        add_col_if_missing(
            "secure_notes",
            "crypto_version",
            "ALTER TABLE secure_notes ADD COLUMN crypto_version INTEGER NOT NULL DEFAULT 2;",
        )?;
        conn.execute_batch(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_notes_blind_idx ON secure_notes(title_blind_idx);",
        )?;

        add_col_if_missing(
            "backup_codes",
            "crypto_version",
            "ALTER TABLE backup_codes ADD COLUMN crypto_version INTEGER NOT NULL DEFAULT 1;",
        )?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS vault_keys (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                kdf_algorithm TEXT NOT NULL,
                kdf_params_json TEXT NOT NULL,
                wrapped_dek_kek BLOB NOT NULL,
                mlkem1024_pk BLOB NOT NULL,
                x25519_pk BLOB NOT NULL,
                wrapped_pq_sk BLOB NOT NULL,
                mldsa65_vk BLOB NOT NULL,
                ed25519_vk BLOB NOT NULL,
                wrapped_sig_sk BLOB NOT NULL,
                wrapped_dek_pq BLOB NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                rotated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );",
        )?;
        Ok(())
    }

    fn v2_schema_ddl() -> &'static str {
        "CREATE TABLE IF NOT EXISTS passwords (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            website TEXT NOT NULL UNIQUE,
            website_blind_idx TEXT UNIQUE,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            notes TEXT,
            totp_secret TEXT NULL,
            totp_meta TEXT NULL,
            crypto_version INTEGER NOT NULL DEFAULT 3,
            password_updated_at TIMESTAMP NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS secure_notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL UNIQUE,
            title_blind_idx TEXT UNIQUE,
            content TEXT NOT NULL,
            crypto_version INTEGER NOT NULL DEFAULT 3,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS master_auth (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            password_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS vault_keys (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            kdf_algorithm TEXT NOT NULL,
            kdf_params_json TEXT NOT NULL,
            wrapped_dek_kek BLOB NOT NULL,
            mlkem1024_pk BLOB NOT NULL,
            x25519_pk BLOB NOT NULL,
            wrapped_pq_sk BLOB NOT NULL,
            mldsa65_vk BLOB NOT NULL,
            ed25519_vk BLOB NOT NULL,
            wrapped_sig_sk BLOB NOT NULL,
            wrapped_dek_pq BLOB NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            rotated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS backup_codes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            platform_id TEXT NOT NULL,
            platform_name TEXT NOT NULL,
            password_id INTEGER NULL,
            encrypted_code TEXT NOT NULL,
            crypto_version INTEGER NOT NULL DEFAULT 3,
            is_used INTEGER NOT NULL DEFAULT 0,
            used_at TIMESTAMP NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(password_id) REFERENCES passwords(id) ON DELETE SET NULL
        );
        CREATE INDEX IF NOT EXISTS idx_passwords_website ON passwords(website);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_passwords_blind_idx ON passwords(website_blind_idx);
        CREATE INDEX IF NOT EXISTS idx_passwords_created_at ON passwords(created_at);
        CREATE INDEX IF NOT EXISTS idx_passwords_updated_at ON passwords(updated_at);
        CREATE INDEX IF NOT EXISTS idx_notes_title ON secure_notes(title);
        CREATE UNIQUE INDEX IF NOT EXISTS idx_notes_blind_idx ON secure_notes(title_blind_idx);
        CREATE INDEX IF NOT EXISTS idx_notes_created_at ON secure_notes(created_at);
        CREATE INDEX IF NOT EXISTS idx_backup_codes_platform ON backup_codes(platform_id);
        CREATE INDEX IF NOT EXISTS idx_backup_codes_password_id ON backup_codes(password_id);"
    }

    // ==================== MASTER AUTH & VAULT KEYS ====================

    pub fn has_master_auth(&self) -> Result<bool> {
        let conn = self.lock_conn()?;
        let count: i64 =
            conn.query_row("SELECT COUNT(*) FROM master_auth WHERE id = 1", [], |r| {
                r.get(0)
            })?;
        Ok(count > 0)
    }

    pub fn get_master_password_hash(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let conn = self.lock_conn()?;
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT password_hash, salt FROM master_auth WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match row {
            Some((h_b64, s_b64)) => {
                let h = STANDARD.decode(h_b64).map_err(|e| {
                    VaultError::Storage(format!("invalid master_auth hash b64: {e}"))
                })?;
                let s = STANDARD.decode(s_b64).map_err(|e| {
                    VaultError::Storage(format!("invalid master_auth salt b64: {e}"))
                })?;
                Ok(Some((h, s)))
            }
            None => Ok(None),
        }
    }

    /// Atomically update `master_auth`, `vault_keys`, and an optional setting inside one transaction (`BUG-009`).
    pub fn save_auth_and_keys_atomic(
        &self,
        password_hash: &[u8],
        salt: &[u8],
        keys: &SealedVaultKeyring,
        extra_setting: Option<(&str, &str)>,
    ) -> Result<()> {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction()?;
        Self::save_master_auth_on_conn(
            &tx,
            &STANDARD.encode(password_hash),
            &STANDARD.encode(salt),
        )?;
        Self::save_vault_keys_on_conn(&tx, keys)?;
        if let Some((key, val)) = extra_setting {
            let json = serde_json::to_string(val)
                .map_err(|e| VaultError::Storage(format!("serialize setting {key}: {e}")))?;
            tx.execute(
                "INSERT INTO settings (key, value, updated_at)
                 VALUES (?1, ?2, CURRENT_TIMESTAMP)
                 ON CONFLICT(key) DO UPDATE SET
                     value = excluded.value,
                     updated_at = CURRENT_TIMESTAMP",
                params![key, json],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn save_master_password_hash(&self, password_hash: &[u8], salt: &[u8]) -> Result<()> {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        let conn = self.lock_conn()?;
        Self::save_master_auth_on_conn(
            &conn,
            &STANDARD.encode(password_hash),
            &STANDARD.encode(salt),
        )
    }

    pub(crate) fn save_master_auth_on_conn(
        conn: &Connection,
        hash_b64: &str,
        salt_b64: &str,
    ) -> Result<()> {
        conn.execute(
            "INSERT INTO master_auth (id, password_hash, salt, updated_at)
             VALUES (1, ?1, ?2, CURRENT_TIMESTAMP)
             ON CONFLICT(id) DO UPDATE SET
                 password_hash = excluded.password_hash,
                 salt = excluded.salt,
                 updated_at = CURRENT_TIMESTAMP",
            params![hash_b64, salt_b64],
        )?;
        Ok(())
    }

    pub fn get_vault_keys(&self) -> Result<Option<SealedVaultKeyring>> {
        let conn = self.lock_conn()?;
        let has_table: bool = conn.query_row(
            "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='table' AND name='vault_keys'",
            [],
            |r| r.get(0),
        )?;
        if !has_table {
            return Ok(None);
        }
        let has_epochs = Self::table_has_column(&conn, "vault_keys", "dek_epoch")?;
        let sql = if has_epochs {
            "SELECT kdf_algorithm, kdf_params_json, wrapped_dek_kek, mlkem1024_pk, x25519_pk,
                    wrapped_pq_sk, mldsa65_vk, ed25519_vk, wrapped_sig_sk, wrapped_dek_pq,
                    pwd_wrap_epoch, dek_epoch
             FROM vault_keys WHERE id = 1"
        } else {
            "SELECT kdf_algorithm, kdf_params_json, wrapped_dek_kek, mlkem1024_pk, x25519_pk,
                    wrapped_pq_sk, mldsa65_vk, ed25519_vk, wrapped_sig_sk, wrapped_dek_pq,
                    1, 1
             FROM vault_keys WHERE id = 1"
        };
        let row = conn
            .query_row(sql, [], |r| {
                Ok(SealedVaultKeyring {
                    kdf_algorithm: r.get(0)?,
                    kdf_params_json: r.get(1)?,
                    wrapped_dek_kek: r.get(2)?,
                    mlkem1024_pk: r.get(3)?,
                    x25519_pk: r.get(4)?,
                    wrapped_pq_sk: r.get(5)?,
                    mldsa65_vk: r.get(6)?,
                    ed25519_vk: r.get(7)?,
                    wrapped_sig_sk: r.get(8)?,
                    wrapped_dek_pq: r.get(9)?,
                    pwd_wrap_epoch: r.get::<_, i64>(10)?.max(1) as u64,
                    dek_epoch: r.get::<_, i64>(11)?.max(1) as u64,
                })
            })
            .optional()?;
        Ok(row)
    }

    pub fn save_vault_keys(&self, keys: &SealedVaultKeyring) -> Result<()> {
        let conn = self.lock_conn()?;
        Self::save_vault_keys_on_conn(&conn, keys)
    }

    fn table_has_column(conn: &Connection, table: &str, col: &str) -> Result<bool> {
        let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
        let names = stmt.query_map([], |r| r.get::<_, String>(1))?;
        for n in names {
            if n? == col {
                return Ok(true);
            }
        }
        Ok(false)
    }

    pub(crate) fn save_vault_keys_on_conn(
        conn: &Connection,
        keys: &SealedVaultKeyring,
    ) -> Result<()> {
        if Self::table_has_column(conn, "vault_keys", "dek_epoch")? {
            conn.execute(
                "INSERT INTO vault_keys (
                    id, kdf_algorithm, kdf_params_json, wrapped_dek_kek, mlkem1024_pk, x25519_pk,
                    wrapped_pq_sk, mldsa65_vk, ed25519_vk, wrapped_sig_sk, wrapped_dek_pq,
                    pwd_wrap_epoch, dek_epoch, rotated_at
                 ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, CURRENT_TIMESTAMP)
                 ON CONFLICT(id) DO UPDATE SET
                    kdf_algorithm = excluded.kdf_algorithm,
                    kdf_params_json = excluded.kdf_params_json,
                    wrapped_dek_kek = excluded.wrapped_dek_kek,
                    mlkem1024_pk = excluded.mlkem1024_pk,
                    x25519_pk = excluded.x25519_pk,
                    wrapped_pq_sk = excluded.wrapped_pq_sk,
                    mldsa65_vk = excluded.mldsa65_vk,
                    ed25519_vk = excluded.ed25519_vk,
                    wrapped_sig_sk = excluded.wrapped_sig_sk,
                    wrapped_dek_pq = excluded.wrapped_dek_pq,
                    pwd_wrap_epoch = excluded.pwd_wrap_epoch,
                    dek_epoch = excluded.dek_epoch,
                    rotated_at = CURRENT_TIMESTAMP",
                params![
                    keys.kdf_algorithm,
                    keys.kdf_params_json,
                    keys.wrapped_dek_kek,
                    keys.mlkem1024_pk,
                    keys.x25519_pk,
                    keys.wrapped_pq_sk,
                    keys.mldsa65_vk,
                    keys.ed25519_vk,
                    keys.wrapped_sig_sk,
                    keys.wrapped_dek_pq,
                    keys.pwd_wrap_epoch.max(1) as i64,
                    keys.dek_epoch.max(1) as i64,
                ],
            )?;
        } else {
            conn.execute(
                "INSERT INTO vault_keys (
                    id, kdf_algorithm, kdf_params_json, wrapped_dek_kek, mlkem1024_pk, x25519_pk,
                    wrapped_pq_sk, mldsa65_vk, ed25519_vk, wrapped_sig_sk, wrapped_dek_pq, rotated_at
                 ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, CURRENT_TIMESTAMP)
                 ON CONFLICT(id) DO UPDATE SET
                    kdf_algorithm = excluded.kdf_algorithm,
                    kdf_params_json = excluded.kdf_params_json,
                    wrapped_dek_kek = excluded.wrapped_dek_kek,
                    mlkem1024_pk = excluded.mlkem1024_pk,
                    x25519_pk = excluded.x25519_pk,
                    wrapped_pq_sk = excluded.wrapped_pq_sk,
                    mldsa65_vk = excluded.mldsa65_vk,
                    ed25519_vk = excluded.ed25519_vk,
                    wrapped_sig_sk = excluded.wrapped_sig_sk,
                    wrapped_dek_pq = excluded.wrapped_dek_pq,
                    rotated_at = CURRENT_TIMESTAMP",
                params![
                    keys.kdf_algorithm,
                    keys.kdf_params_json,
                    keys.wrapped_dek_kek,
                    keys.mlkem1024_pk,
                    keys.x25519_pk,
                    keys.wrapped_pq_sk,
                    keys.mldsa65_vk,
                    keys.ed25519_vk,
                    keys.wrapped_sig_sk,
                    keys.wrapped_dek_pq,
                ],
            )?;
        }
        Ok(())
    }

    /// Returns the filesystem path of the SQLite `main` database file (or `None` for `:memory:`).
    pub fn db_file_path(&self) -> Result<Option<std::path::PathBuf>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare("PRAGMA database_list")?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let name: String = row.get(1)?;
            let file: String = row.get(2)?;
            if name == "main" && !file.is_empty() {
                return Ok(Some(std::path::PathBuf::from(file)));
            }
        }
        Ok(None)
    }

    // ==================== SETTINGS ====================

    pub fn save_setting<T: Serialize>(&self, key: &str, value: &T) -> Result<()> {
        let json = serde_json::to_string(value)
            .map_err(|e| VaultError::Storage(format!("serialize setting {key}: {e}")))?;
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO settings (key, value, updated_at)
             VALUES (?1, ?2, CURRENT_TIMESTAMP)
             ON CONFLICT(key) DO UPDATE SET
                 value = excluded.value,
                 updated_at = CURRENT_TIMESTAMP",
            params![key, json],
        )?;
        Ok(())
    }

    pub fn get_setting<T: for<'de> Deserialize<'de>>(&self, key: &str) -> Result<Option<T>> {
        let conn = self.lock_conn()?;
        let raw: Option<String> = conn
            .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()?;
        match raw {
            Some(s) if s.trim() != "null" => {
                let parsed = serde_json::from_str(&s)
                    .map_err(|e| VaultError::Storage(format!("parse setting {key}: {e}")))?;
                Ok(Some(parsed))
            }
            _ => Ok(None),
        }
    }

    // ==================== STATISTICS & ONLINE BACKUP / RESTORE ====================

    pub fn get_statistics(&self) -> Result<DatabaseStatistics> {
        let conn = self.lock_conn()?;
        let total_passwords: i64 =
            conn.query_row("SELECT COUNT(*) FROM passwords", [], |r| r.get(0))?;
        let total_notes: i64 =
            conn.query_row("SELECT COUNT(*) FROM secure_notes", [], |r| r.get(0))?;
        let total_cards: i64 = conn
            .query_row(
                "SELECT CASE WHEN EXISTS (SELECT 1 FROM sqlite_master WHERE type='table' AND name='vault_cards')
                 THEN (SELECT COUNT(*) FROM vault_cards) ELSE 0 END",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let total_identities: i64 = conn
            .query_row(
                "SELECT CASE WHEN EXISTS (SELECT 1 FROM sqlite_master WHERE type='table' AND name='vault_identities')
                 THEN (SELECT COUNT(*) FROM vault_identities) ELSE 0 END",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let backup_platforms: i64 = conn.query_row(
            "SELECT COUNT(DISTINCT platform_id) FROM backup_codes",
            [],
            |r| r.get(0),
        )?;
        let backup_codes_available: i64 = conn.query_row(
            "SELECT COUNT(*) FROM backup_codes WHERE is_used = 0",
            [],
            |r| r.get(0),
        )?;
        let backup_codes_used: i64 = conn.query_row(
            "SELECT COUNT(*) FROM backup_codes WHERE is_used = 1",
            [],
            |r| r.get(0),
        )?;
        let schema_version: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let db_size_bytes = std::fs::metadata(&self.db_path)
            .map(|m| m.len())
            .unwrap_or(0);

        Ok(DatabaseStatistics {
            total_passwords: total_passwords.max(0) as usize,
            total_notes: total_notes.max(0) as usize,
            total_cards: total_cards.max(0) as usize,
            total_identities: total_identities.max(0) as usize,
            backup_platforms: backup_platforms.max(0) as usize,
            backup_codes_available: backup_codes_available.max(0) as usize,
            backup_codes_used: backup_codes_used.max(0) as usize,
            db_size_bytes,
            schema_version,
        })
    }

    /// Create an atomic, WAL-consistent vault snapshot at `dest_path` using SQLite's online Backup API.
    pub fn create_vault_backup(&self, dest_path: impl AsRef<Path>) -> Result<VaultBackupStats> {
        let dest = dest_path.as_ref();
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| VaultError::Storage(format!("cannot create backup dir: {e}")))?;
        }
        let tmp_path = PathBuf::from(format!("{}.part.{}", dest.display(), uuid::Uuid::new_v4()));
        if tmp_path.exists() {
            let _ = std::fs::remove_file(&tmp_path);
        }

        let backup_res = {
            let conn = self.lock_conn()?;
            conn.backup(MAIN_DB, &tmp_path, None::<fn(backup::Progress)>)
        };
        if let Err(e) = backup_res {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(VaultError::Storage(format!(
                "sqlite online backup failed: {e}"
            )));
        }

        let _ = crate::fs_security::restrict_file_to_owner(&tmp_path);
        crate::fs_security::replace_file_safely(&tmp_path, dest)
            .map_err(|e| VaultError::Storage(format!("cannot finalize backup artifact: {e}")))?;

        Self::validate_vault_backup(dest)
    }

    /// Validate a SQLite vault backup artifact (integrity_check, required tables, master_auth).
    pub fn validate_vault_backup(path: impl AsRef<Path>) -> Result<VaultBackupStats> {
        let p = path.as_ref();
        if !p.exists() {
            return Err(VaultError::Storage(format!(
                "backup artifact not found: {}",
                p.display()
            )));
        }

        let conn = Connection::open(p)?;
        conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
        let integrity: String = conn.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if integrity != "ok" {
            return Err(VaultError::Storage(format!(
                "backup failed sqlite integrity_check: {integrity}"
            )));
        }

        let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type='table'")?;
        let tables: HashSet<String> = stmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<HashSet<_>, _>>()?;

        // Accept either V2 (with vault_keys) or V1 (5 tables without vault_keys).
        let base_tables = [
            "passwords",
            "secure_notes",
            "master_auth",
            "backup_codes",
            "settings",
        ];
        for req in base_tables {
            if !tables.contains(req) {
                return Err(VaultError::Storage(format!(
                    "backup missing required table: {req}"
                )));
            }
        }

        let verifier_rows: i64 =
            conn.query_row("SELECT COUNT(*) FROM master_auth", [], |r| r.get(0))?;
        if verifier_rows == 0 {
            return Err(VaultError::Storage(
                "backup artifact has no master_auth verifier".into(),
            ));
        }

        let schema_version: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let passwords: i64 = conn.query_row("SELECT COUNT(*) FROM passwords", [], |r| r.get(0))?;
        let notes: i64 = conn.query_row("SELECT COUNT(*) FROM secure_notes", [], |r| r.get(0))?;
        let backup_codes: i64 =
            conn.query_row("SELECT COUNT(*) FROM backup_codes", [], |r| r.get(0))?;
        let settings: i64 = conn.query_row("SELECT COUNT(*) FROM settings", [], |r| r.get(0))?;

        Ok(VaultBackupStats {
            integrity,
            master_auth_verified: true,
            schema_version,
            passwords: passwords.max(0) as usize,
            notes: notes.max(0) as usize,
            backup_codes: backup_codes.max(0) as usize,
            settings: settings.max(0) as usize,
        })
    }

    /// Restore live vault transactionally from a validated backup artifact, creating an optional pre-restore snapshot.
    pub fn restore_vault_backup(
        &self,
        src_path: impl AsRef<Path>,
        snapshot_path: Option<&Path>,
    ) -> Result<VaultBackupStats> {
        let src = src_path.as_ref();
        let expected = Self::validate_vault_backup(src)?;

        if let Some(snap) = snapshot_path {
            self.create_vault_backup(snap)?;
        }

        let copy_res = (|| -> Result<()> {
            let source_conn = Connection::open(src)?;
            source_conn.execute_batch("PRAGMA busy_timeout = 5000;")?;
            let mut dest_conn = self.lock_conn()?;
            let bk = backup::Backup::new(&source_conn, &mut dest_conn)?;
            bk.run_to_completion(100, Duration::from_millis(10), None)
                .map_err(|e| VaultError::Storage(format!("restore backup copy failed: {e}")))?;
            Ok(())
        })();

        let restore_result = copy_res.and_then(|()| {
            let restored = Self::validate_vault_backup(&self.db_path)?;
            if restored.passwords != expected.passwords
                || restored.notes != expected.notes
                || restored.backup_codes != expected.backup_codes
            {
                return Err(VaultError::Storage(
                    "vault restore failed row-count verification".into(),
                ));
            }
            Ok(restored)
        });

        match restore_result {
            Ok(stats) => {
                Self::restrict_db_sidecars(&self.db_path);
                Ok(stats)
            }
            Err(err) => {
                // Attempt automatic rollback from `snapshot_path` if one was taken (`BUG-037`).
                if let Some(snap) = snapshot_path
                    && snap.is_file()
                    && let Ok(snap_conn) = Connection::open(snap)
                    && let Ok(mut dest_conn) = self.lock_conn()
                    && let Ok(bk) = backup::Backup::new(&snap_conn, &mut dest_conn)
                {
                    let _ = bk.run_to_completion(100, Duration::from_millis(10), None);
                }
                Self::restrict_db_sidecars(&self.db_path);
                Err(err)
            }
        }
    }

    // ==================== VAULT FILES LOCKER (`Doc 22`) ====================

    #[allow(clippy::too_many_arguments)]
    pub fn insert_vault_file(
        &self,
        id: &str,
        enc_filename: &str,
        enc_mime_hint: &str,
        enc_notes: &str,
        plain_size_bytes: i64,
        chunk_count: i64,
        sha256_enc: &str,
        blob_rel_path: &str,
    ) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO vault_files (
                id, enc_filename, enc_mime_hint, enc_notes, plain_size_bytes, chunk_count, sha256_enc, blob_rel_path
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                id,
                enc_filename,
                enc_mime_hint,
                enc_notes,
                plain_size_bytes,
                chunk_count,
                sha256_enc,
                blob_rel_path
            ],
        )?;
        Ok(())
    }

    pub fn list_vault_file_rows(&self) -> Result<Vec<VaultFileRow>> {
        let conn = self.lock_conn()?;
        let has_table: bool = conn.query_row(
            "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='table' AND name='vault_files'",
            [],
            |r| r.get(0),
        )?;
        if !has_table {
            return Ok(Vec::new());
        }
        let mut stmt = conn.prepare(
            "SELECT id, enc_filename, enc_mime_hint, enc_notes, plain_size_bytes, chunk_count,
                    sha256_enc, blob_rel_path, created_at,
                    ssh_enabled, ssh_require_confirm, ssh_pub_fingerprint, ssh_public_key
             FROM vault_files
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(VaultFileRow {
                id: r.get(0)?,
                enc_filename: r.get(1)?,
                enc_mime_hint: r.get(2)?,
                enc_notes: r.get(3)?,
                plain_size_bytes: r.get(4)?,
                chunk_count: r.get(5)?,
                sha256_enc: r.get(6)?,
                blob_rel_path: r.get(7)?,
                created_at: r.get(8)?,
                ssh_enabled: r.get::<_, i64>(9).unwrap_or(0) != 0,
                ssh_require_confirm: r.get::<_, i64>(10).unwrap_or(1) != 0,
                ssh_pub_fingerprint: r.get(11)?,
                ssh_public_key: r.get(12)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_vault_file_row(&self, file_id: &str) -> Result<Option<VaultFileRow>> {
        let conn = self.lock_conn()?;
        conn.query_row(
            "SELECT id, enc_filename, enc_mime_hint, enc_notes, plain_size_bytes, chunk_count,
                    sha256_enc, blob_rel_path, created_at,
                    ssh_enabled, ssh_require_confirm, ssh_pub_fingerprint, ssh_public_key
             FROM vault_files WHERE id = ?1",
            [file_id],
            |r| {
                Ok(VaultFileRow {
                    id: r.get(0)?,
                    enc_filename: r.get(1)?,
                    enc_mime_hint: r.get(2)?,
                    enc_notes: r.get(3)?,
                    plain_size_bytes: r.get(4)?,
                    chunk_count: r.get(5)?,
                    sha256_enc: r.get(6)?,
                    blob_rel_path: r.get(7)?,
                    created_at: r.get(8)?,
                    ssh_enabled: r.get::<_, i64>(9).unwrap_or(0) != 0,
                    ssh_require_confirm: r.get::<_, i64>(10).unwrap_or(1) != 0,
                    ssh_pub_fingerprint: r.get(11)?,
                    ssh_public_key: r.get(12)?,
                })
            },
        )
        .optional()
        .map_err(VaultError::from)
    }

    pub fn update_vault_file_ssh_policy(
        &self,
        file_id: &str,
        ssh_enabled: bool,
        ssh_require_confirm: bool,
        ssh_pub_fingerprint: Option<&str>,
        ssh_public_key: Option<&str>,
    ) -> Result<bool> {
        let conn = self.lock_conn()?;
        let affected = conn.execute(
            "UPDATE vault_files
             SET ssh_enabled = ?1,
                 ssh_require_confirm = ?2,
                 ssh_pub_fingerprint = ?3,
                 ssh_public_key = ?4
             WHERE id = ?5",
            params![
                i64::from(ssh_enabled),
                i64::from(ssh_require_confirm),
                ssh_pub_fingerprint,
                ssh_public_key,
                file_id,
            ],
        )?;
        Ok(affected > 0)
    }

    pub fn delete_vault_file_row(&self, file_id: &str) -> Result<Option<String>> {
        let conn = self.lock_conn()?;
        let rel: Option<String> = conn
            .query_row(
                "SELECT blob_rel_path FROM vault_files WHERE id = ?1",
                [file_id],
                |r| r.get(0),
            )
            .optional()?;
        if rel.is_some() {
            conn.execute("DELETE FROM vault_files WHERE id = ?1", [file_id])?;
        }
        Ok(rel)
    }

    pub fn delete_setting(&self, key: &str) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute("DELETE FROM settings WHERE key = ?1", [key])?;
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultFileRow {
    pub id: String,
    pub enc_filename: String,
    pub enc_mime_hint: String,
    pub enc_notes: String,
    pub plain_size_bytes: i64,
    pub chunk_count: i64,
    pub sha256_enc: String,
    pub blob_rel_path: String,
    pub created_at: String,
    pub ssh_enabled: bool,
    pub ssh_require_confirm: bool,
    pub ssh_pub_fingerprint: Option<String>,
    pub ssh_public_key: Option<String>,
}
