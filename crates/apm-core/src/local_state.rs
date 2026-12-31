//! Device-local SQLite state (`local_state.db`) — NEVER synced and NEVER included in `.pqbak`!
//!
//! Isolates brute-force cooldowns, paired-device keys/revocations, network transparency logs,
//! local usage timestamps, autofill exclusions, and custom trusted browsers so cold-restoring
//! an older `.pqbak` snapshot cannot reset lockouts or resurrect revoked devices.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Result, VaultError};

pub const MAX_NET_LOG_ROWS: i64 = 1_000;
pub const NET_LOG_RETENTION_SECS: i64 = 30 * 86_400;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LocalAuthThrottle {
    pub failed_step1_attempts: u32,
    pub failed_step2_attempts: u32,
    pub step2_cooldown_until_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairedDeviceRecord {
    pub device_id: String,
    pub profile_id: String,
    pub label: String,
    pub pq_vk_fp_sha3: String,
    pub mldsa65_vk: Vec<u8>,
    pub ed25519_vk: Vec<u8>,
    pub mlkem1024_pk: Vec<u8>,
    pub x25519_pk: Vec<u8>,
    /// 32-byte pairwise CSPRNG secret issued during `mode="pair"`, encrypted under `VaultDEK`.
    pub resync_psk_enc: Vec<u8>,
    pub peer_dek_epoch: u64,
    pub last_sync_hlc: Option<String>,
    pub last_sync_at_unix: Option<i64>,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkActivityEntry {
    pub id: i64,
    pub timestamp_unix: i64,
    pub feature: String,
    pub host: String,
    pub bytes_tx: u64,
    pub bytes_rx_bucket: u64,
    pub blocked_offline: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CustomTrustedBrowser {
    pub package_name: String,
    pub cert_sha256: String,
    pub added_at_unix: i64,
}

#[derive(Clone)]
pub struct LocalStateDb {
    path: PathBuf,
    conn: Arc<Mutex<Connection>>,
}

impl LocalStateDb {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref().to_path_buf();
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| VaultError::Storage(format!("cannot create local_state dir: {e}")))?;
        }
        let conn = Connection::open(&p)?;
        conn.execute_batch(
            "PRAGMA busy_timeout = 5000;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;",
        )?;
        conn.execute_batch(Self::schema_ddl())?;
        let _ = crate::fs_security::restrict_file_to_owner(&p);
        Ok(Self {
            path: p,
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn lock_conn(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| VaultError::Storage("local_state mutex poisoned".into()))
    }

    fn schema_ddl() -> &'static str {
        "CREATE TABLE IF NOT EXISTS device_meta (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            local_device_id TEXT NOT NULL,
            last_seen_wall_unix INTEGER NOT NULL DEFAULT 0,
            totp_manual_offset_secs INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS local_auth_throttle (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            failed_step1_attempts INTEGER NOT NULL DEFAULT 0,
            failed_step2_attempts INTEGER NOT NULL DEFAULT 0,
            step2_cooldown_until_unix INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS paired_devices (
            device_id TEXT PRIMARY KEY,
            profile_id TEXT NOT NULL,
            label TEXT NOT NULL,
            pq_vk_fp_sha3 TEXT NOT NULL,
            mldsa65_vk BLOB NOT NULL,
            ed25519_vk BLOB NOT NULL,
            mlkem1024_pk BLOB NOT NULL,
            x25519_pk BLOB NOT NULL,
            resync_psk_enc BLOB NOT NULL,
            peer_dek_epoch INTEGER NOT NULL DEFAULT 1,
            last_sync_hlc TEXT NULL,
            last_sync_at_unix INTEGER NULL,
            revoked INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS network_activity_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp_unix INTEGER NOT NULL,
            feature TEXT NOT NULL,
            host TEXT NOT NULL,
            bytes_tx INTEGER NOT NULL,
            bytes_rx_bucket INTEGER NOT NULL,
            blocked_offline INTEGER NOT NULL DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_net_log_ts ON network_activity_log(timestamp_unix DESC);
        CREATE TABLE IF NOT EXISTS item_local_usage (
            sync_uuid TEXT PRIMARY KEY,
            last_used_at_unix INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS autofill_exclusions (
            entry TEXT PRIMARY KEY,
            created_at_unix INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS custom_trusted_browsers (
            package_name TEXT PRIMARY KEY,
            cert_sha256 TEXT NOT NULL,
            added_at_unix INTEGER NOT NULL
        );"
    }

    // ==================== DEVICE META & CLOCK ROLLBACK GUARD ====================

    /// Return the stable random device ID used in every HLC (`{wall_ms:016x}:{ctr:08x}:{dev}`).
    pub fn get_or_create_device_id(&self) -> Result<String> {
        let conn = self.lock_conn()?;
        if let Some(id) = conn
            .query_row(
                "SELECT local_device_id FROM device_meta WHERE id = 1",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        {
            return Ok(id);
        }
        let raw = Uuid::new_v4().simple().to_string();
        let short_id = raw[..12].to_string();
        let now = chrono::Utc::now().timestamp();
        conn.execute(
            "INSERT INTO device_meta (id, local_device_id, last_seen_wall_unix, totp_manual_offset_secs)
             VALUES (1, ?1, ?2, 0)",
            params![short_id, now],
        )?;
        Ok(short_id)
    }

    /// Monotonic max wall-clock tracker preventing `-1y` clock rollback from skipping cooldowns.
    pub fn observe_wall_unix(&self, now_unix: i64) -> Result<i64> {
        let _ = self.get_or_create_device_id()?;
        let conn = self.lock_conn()?;
        let prev: i64 = conn
            .query_row(
                "SELECT last_seen_wall_unix FROM device_meta WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let effective = prev.max(now_unix);
        if effective > prev {
            conn.execute(
                "UPDATE device_meta SET last_seen_wall_unix = ?1 WHERE id = 1",
                [effective],
            )?;
        }
        Ok(effective)
    }

    pub fn get_totp_manual_offset_secs(&self) -> Result<i64> {
        let _ = self.get_or_create_device_id()?;
        let conn = self.lock_conn()?;
        Ok(conn
            .query_row(
                "SELECT totp_manual_offset_secs FROM device_meta WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0))
    }

    pub fn set_totp_manual_offset_secs(&self, secs: i64) -> Result<()> {
        if !(-300..=300).contains(&secs) {
            return Err(VaultError::Validation(
                "TOTP manual offset must be between -300 and +300 seconds".into(),
            ));
        }
        let _ = self.get_or_create_device_id()?;
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE device_meta SET totp_manual_offset_secs = ?1 WHERE id = 1",
            [secs],
        )?;
        Ok(())
    }

    // ==================== PERSISTED AUTH THROTTLE ====================

    pub fn get_throttle(&self) -> Result<LocalAuthThrottle> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT failed_step1_attempts, failed_step2_attempts, step2_cooldown_until_unix
                 FROM local_auth_throttle WHERE id = 1",
                [],
                |r| {
                    Ok(LocalAuthThrottle {
                        failed_step1_attempts: r.get::<_, i64>(0)?.max(0) as u32,
                        failed_step2_attempts: r.get::<_, i64>(1)?.max(0) as u32,
                        step2_cooldown_until_unix: r.get(2)?,
                    })
                },
            )
            .optional()?;
        Ok(row.unwrap_or(LocalAuthThrottle {
            failed_step1_attempts: 0,
            failed_step2_attempts: 0,
            step2_cooldown_until_unix: 0,
        }))
    }

    pub fn record_step2_failure(&self, now_unix: i64) -> Result<LocalAuthThrottle> {
        let effective_now = self.observe_wall_unix(now_unix)?;
        let mut st = self.get_throttle()?;
        st.failed_step2_attempts = st.failed_step2_attempts.saturating_add(1);
        let penalty = match st.failed_step2_attempts {
            0..=4 => 0,
            5 => 60,
            6 => 300,
            _ => 900,
        };
        if penalty > 0 {
            st.step2_cooldown_until_unix = st
                .step2_cooldown_until_unix
                .max(effective_now.saturating_add(penalty));
        }
        self.save_throttle(&st)?;
        Ok(st)
    }

    pub fn reset_step2_throttle(&self) -> Result<()> {
        let mut st = self.get_throttle()?;
        st.failed_step2_attempts = 0;
        st.step2_cooldown_until_unix = 0;
        self.save_throttle(&st)
    }

    pub fn remaining_step2_cooldown_secs(&self, now_unix: i64) -> Result<u64> {
        let effective_now = self.observe_wall_unix(now_unix)?;
        let st = self.get_throttle()?;
        Ok(st
            .step2_cooldown_until_unix
            .saturating_sub(effective_now)
            .max(0) as u64)
    }

    fn save_throttle(&self, st: &LocalAuthThrottle) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO local_auth_throttle (id, failed_step1_attempts, failed_step2_attempts, step2_cooldown_until_unix)
             VALUES (1, ?1, ?2, ?3)
             ON CONFLICT(id) DO UPDATE SET
                 failed_step1_attempts = excluded.failed_step1_attempts,
                 failed_step2_attempts = excluded.failed_step2_attempts,
                 step2_cooldown_until_unix = excluded.step2_cooldown_until_unix",
            params![
                i64::from(st.failed_step1_attempts),
                i64::from(st.failed_step2_attempts),
                st.step2_cooldown_until_unix
            ],
        )?;
        Ok(())
    }

    // ==================== PAIRED DEVICES ====================

    pub fn upsert_paired_device(&self, dev: &PairedDeviceRecord) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO paired_devices (
                device_id, profile_id, label, pq_vk_fp_sha3, mldsa65_vk, ed25519_vk,
                mlkem1024_pk, x25519_pk, resync_psk_enc, peer_dek_epoch,
                last_sync_hlc, last_sync_at_unix, revoked
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(device_id) DO UPDATE SET
                profile_id = excluded.profile_id,
                label = excluded.label,
                pq_vk_fp_sha3 = excluded.pq_vk_fp_sha3,
                mldsa65_vk = excluded.mldsa65_vk,
                ed25519_vk = excluded.ed25519_vk,
                mlkem1024_pk = excluded.mlkem1024_pk,
                x25519_pk = excluded.x25519_pk,
                resync_psk_enc = excluded.resync_psk_enc,
                peer_dek_epoch = excluded.peer_dek_epoch,
                last_sync_hlc = excluded.last_sync_hlc,
                last_sync_at_unix = excluded.last_sync_at_unix,
                revoked = MAX(paired_devices.revoked, excluded.revoked)",
            params![
                dev.device_id,
                dev.profile_id,
                dev.label,
                dev.pq_vk_fp_sha3,
                dev.mldsa65_vk,
                dev.ed25519_vk,
                dev.mlkem1024_pk,
                dev.x25519_pk,
                dev.resync_psk_enc,
                dev.peer_dek_epoch as i64,
                dev.last_sync_hlc,
                dev.last_sync_at_unix,
                i64::from(dev.revoked),
            ],
        )?;
        Ok(())
    }

    pub fn list_paired_devices(&self, profile_id: &str) -> Result<Vec<PairedDeviceRecord>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT device_id, profile_id, label, pq_vk_fp_sha3, mldsa65_vk, ed25519_vk,
                    mlkem1024_pk, x25519_pk, resync_psk_enc, peer_dek_epoch,
                    last_sync_hlc, last_sync_at_unix, revoked
             FROM paired_devices
             WHERE profile_id = ?1
             ORDER BY label COLLATE NOCASE ASC",
        )?;
        let rows = stmt.query_map([profile_id], |r| {
            Ok(PairedDeviceRecord {
                device_id: r.get(0)?,
                profile_id: r.get(1)?,
                label: r.get(2)?,
                pq_vk_fp_sha3: r.get(3)?,
                mldsa65_vk: r.get(4)?,
                ed25519_vk: r.get(5)?,
                mlkem1024_pk: r.get(6)?,
                x25519_pk: r.get(7)?,
                resync_psk_enc: r.get(8)?,
                peer_dek_epoch: r.get::<_, i64>(9)?.max(1) as u64,
                last_sync_hlc: r.get(10)?,
                last_sync_at_unix: r.get(11)?,
                revoked: r.get::<_, i64>(12)? != 0,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn revoke_paired_device(&self, device_id: &str) -> Result<bool> {
        let conn = self.lock_conn()?;
        let n = conn.execute(
            "UPDATE paired_devices SET revoked = 1 WHERE device_id = ?1",
            [device_id],
        )?;
        Ok(n > 0)
    }

    // ==================== NETWORK TRANSPARENCY LOG ====================

    pub fn append_network_activity(
        &self,
        timestamp_unix: i64,
        feature: &str,
        host: &str,
        bytes_tx: u64,
        bytes_rx_bucket: u64,
        blocked_offline: bool,
    ) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO network_activity_log (
                timestamp_unix, feature, host, bytes_tx, bytes_rx_bucket, blocked_offline
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                timestamp_unix,
                feature,
                host,
                bytes_tx as i64,
                bytes_rx_bucket as i64,
                i64::from(blocked_offline)
            ],
        )?;
        let cutoff = timestamp_unix.saturating_sub(NET_LOG_RETENTION_SECS);
        conn.execute(
            "DELETE FROM network_activity_log WHERE timestamp_unix < ?1",
            [cutoff],
        )?;
        conn.execute(
            "DELETE FROM network_activity_log
             WHERE id NOT IN (
                 SELECT id FROM network_activity_log ORDER BY id DESC LIMIT ?1
             )",
            [MAX_NET_LOG_ROWS],
        )?;
        Ok(())
    }

    pub fn list_network_activity(&self, limit: u32) -> Result<Vec<NetworkActivityEntry>> {
        let conn = self.lock_conn()?;
        let lim = (limit.clamp(1, MAX_NET_LOG_ROWS as u32)) as i64;
        let mut stmt = conn.prepare(
            "SELECT id, timestamp_unix, feature, host, bytes_tx, bytes_rx_bucket, blocked_offline
             FROM network_activity_log ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map([lim], |r| {
            Ok(NetworkActivityEntry {
                id: r.get(0)?,
                timestamp_unix: r.get(1)?,
                feature: r.get(2)?,
                host: r.get(3)?,
                bytes_tx: r.get::<_, i64>(4)?.max(0) as u64,
                bytes_rx_bucket: r.get::<_, i64>(5)?.max(0) as u64,
                blocked_offline: r.get::<_, i64>(6)? != 0,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn clear_network_activity(&self) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute("DELETE FROM network_activity_log", [])?;
        Ok(())
    }

    // ==================== LOCAL USAGE, EXCLUSIONS & CUSTOM BROWSERS ====================

    pub fn touch_item_usage(&self, sync_uuid: &str, now_unix: i64) -> Result<()> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO item_local_usage (sync_uuid, last_used_at_unix) VALUES (?1, ?2)
             ON CONFLICT(sync_uuid) DO UPDATE SET last_used_at_unix = excluded.last_used_at_unix",
            params![sync_uuid, now_unix],
        )?;
        Ok(())
    }

    pub fn list_autofill_exclusions(&self) -> Result<Vec<String>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare("SELECT entry FROM autofill_exclusions ORDER BY entry ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn set_autofill_exclusion(&self, entry: &str, excluded: bool, now_unix: i64) -> Result<()> {
        let clean = entry.trim().to_ascii_lowercase();
        if !clean.starts_with("pkg:") && !clean.starts_with("dom:") {
            return Err(VaultError::Validation(
                "exclusion entry must start with 'pkg:' or 'dom:'".into(),
            ));
        }
        let conn = self.lock_conn()?;
        if excluded {
            conn.execute(
                "INSERT INTO autofill_exclusions (entry, created_at_unix) VALUES (?1, ?2)
                 ON CONFLICT(entry) DO NOTHING",
                params![clean, now_unix],
            )?;
        } else {
            conn.execute("DELETE FROM autofill_exclusions WHERE entry = ?1", [clean])?;
        }
        Ok(())
    }

    pub fn list_custom_trusted_browsers(&self) -> Result<Vec<CustomTrustedBrowser>> {
        let conn = self.lock_conn()?;
        let mut stmt = conn.prepare(
            "SELECT package_name, cert_sha256, added_at_unix
             FROM custom_trusted_browsers ORDER BY package_name ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(CustomTrustedBrowser {
                package_name: r.get(0)?,
                cert_sha256: r.get(1)?,
                added_at_unix: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn add_custom_trusted_browser(
        &self,
        package_name: &str,
        cert_sha256: &str,
        now_unix: i64,
    ) -> Result<()> {
        let pkg = package_name.trim();
        let cert = cert_sha256.trim().to_ascii_lowercase();
        if pkg.is_empty() || cert.len() != 64 || !cert.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(VaultError::Validation(
                "invalid package name or SHA-256 certificate hex".into(),
            ));
        }
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO custom_trusted_browsers (package_name, cert_sha256, added_at_unix)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(package_name) DO UPDATE SET
                 cert_sha256 = excluded.cert_sha256,
                 added_at_unix = excluded.added_at_unix",
            params![pkg, cert, now_unix],
        )?;
        Ok(())
    }
}
