use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use apm_crypto::UnlockedVaultKeys;
use apm_crypto::kdf::{
    Argon2ParamsConfig, derive_master_kek, hash_master_password_argon2id, verify_argon2_phc,
};
use apm_crypto::legacy::verify_v1_master_password;
use apm_crypto::memlock::random_bytes;
use zeroize::{Zeroize, Zeroizing};

use crate::audit_log::append_sealed_audit_event;
use crate::config::AppConfig;
use crate::db::Database;
use crate::error::{Result, VaultError};
use crate::fs_security::restrict_file_to_owner;
use crate::logging::{log_security_event, log_sensitive_operation};
use crate::migration::{MigrationReport, migrate_v1_database_if_needed};

/// Exponential backoff (1, 2, 4, 8, 16, capped at 30s) matching V1 `login_backoff_seconds`.
pub fn login_backoff_seconds(attempts: u32) -> u64 {
    if attempts == 0 {
        return 0;
    }
    let shift = (attempts - 1).min(5);
    (1u64 << shift).min(30)
}

/// Load an existing `pepper.key`, failing closed if missing or empty.
pub fn load_existing_pepper(pepper_file: &Path) -> Result<Zeroizing<Vec<u8>>> {
    if !pepper_file.exists() {
        return Err(VaultError::Storage(format!(
            "pepper key missing at '{}' — refusing to overwrite an existing vault key",
            pepper_file.display()
        )));
    }
    let bytes = Zeroizing::new(
        std::fs::read(pepper_file)
            .map_err(|e| VaultError::Storage(format!("failed reading pepper key: {e}")))?,
    );
    if bytes.is_empty() {
        return Err(VaultError::Storage("pepper key file is empty".into()));
    }
    Ok(bytes)
}

/// Load existing 32-byte `pepper.key` or atomically create a new one with restrictive permissions.
pub fn load_or_create_pepper(pepper_file: &Path) -> Result<Zeroizing<Vec<u8>>> {
    match load_existing_pepper(pepper_file) {
        Ok(bytes) => return Ok(bytes),
        Err(_) if !pepper_file.exists() => {}
        Err(e) => return Err(e),
    }

    if let Some(parent) = pepper_file.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| VaultError::Storage(format!("cannot create pepper dir: {e}")))?;
    }

    let pepper = Zeroizing::new(random_bytes::<32>()?);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    match opts.open(pepper_file) {
        Ok(mut f) => {
            use std::io::Write;
            f.write_all(&*pepper)
                .map_err(|e| VaultError::Storage(format!("failed writing pepper key: {e}")))?;
            let _ = f.sync_all();
            let _ = restrict_file_to_owner(pepper_file);
            Ok(Zeroizing::new(pepper.to_vec()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            load_existing_pepper(pepper_file)
        }
        Err(e) => Err(VaultError::Storage(format!(
            "failed creating pepper key: {e}"
        ))),
    }
}

/// Active unlocked vault session holding heap-pinned `VaultDEK` & PQ keypairs in `Zeroizing` memory.
pub struct VaultSession {
    pub db: Database,
    keys: UnlockedVaultKeys,
    pepper: Zeroizing<Vec<u8>>,
    pub migrated_from_v1: bool,
    pub quarantined_count: usize,
    pub is_duress: bool,
    drop_wiped_observer: Option<Arc<AtomicBool>>,
}

impl Drop for VaultSession {
    fn drop(&mut self) {
        let dek_zeroed = self.keys.vault_dek.zeroize_in_place();
        self.pepper.as_mut_slice().zeroize();
        let pepper_zeroed = self.pepper.iter().all(|&b| b == 0);
        if let Some(ref obs) = self.drop_wiped_observer {
            obs.store(dek_zeroed && pepper_zeroed, Ordering::SeqCst);
        }
    }
}

impl VaultSession {
    pub fn attach_drop_verifier(&mut self, observer: Arc<AtomicBool>) {
        self.drop_wiped_observer = Some(observer);
    }

    pub fn dek(&self) -> &[u8; 32] {
        &self.keys.vault_dek
    }

    pub fn keys(&self) -> &UnlockedVaultKeys {
        &self.keys
    }

    pub fn pepper(&self) -> &[u8] {
        &self.pepper
    }

    /// Replace the active keyring in memory after an atomic `FullKeyRotation`, zeroizing the old DEK.
    pub fn replace_keys_in_memory(&mut self, new_keys: UnlockedVaultKeys) {
        let mut old = std::mem::replace(&mut self.keys, new_keys);
        let _ = old.vault_dek.zeroize_in_place();
    }

    /// Creates a detached clone of this session (no `drop_wiped_observer`) so blocking KDF/export
    /// work can run inside `tokio::task::spawn_blocking` without holding `AppState` write locks.
    pub fn detached_clone(&self) -> Result<Self> {
        Ok(Self {
            db: self.db.clone(),
            keys: self.keys.clone_keys()?,
            pepper: self.pepper.clone(),
            migrated_from_v1: self.migrated_from_v1,
            quarantined_count: self.quarantined_count,
            is_duress: self.is_duress,
            drop_wiped_observer: None,
        })
    }

    pub(crate) fn from_hardware_unlock(
        db: Database,
        keys: UnlockedVaultKeys,
        pepper: Zeroizing<Vec<u8>>,
    ) -> Self {
        Self {
            db,
            keys,
            pepper,
            migrated_from_v1: false,
            quarantined_count: 0,
            is_duress: false,
            drop_wiped_observer: None,
        }
    }

    pub fn pq_fingerprint(&self) -> String {
        self.keys.pq_fingerprint()
    }

    /// Re-verify the caller's current Master Password against `master_auth` (for gated export/2FA disable).
    pub fn verify_master_password(&self, candidate: &str) -> Result<bool> {
        let (stored_hash, _) = self
            .db
            .get_master_password_hash()?
            .ok_or_else(|| VaultError::Authentication("master verifier missing".into()))?;
        let hash_str = std::str::from_utf8(&stored_hash)
            .map_err(|_| VaultError::Authentication("invalid verifier".into()))?;
        Ok(verify_argon2_phc(candidate, hash_str))
    }

    /// Initialize a brand-new V2 PQC vault with `master_password`.
    pub fn create_new(cfg: &AppConfig, master_password: &str) -> Result<Self> {
        if master_password.chars().count() < cfg.security.password_min_length {
            return Err(VaultError::Validation(format!(
                "master password must be at least {} characters",
                cfg.security.password_min_length
            )));
        }
        let strength = crate::password_utils::calculate_password_strength(master_password);
        if strength < cfg.security.password_min_strength {
            return Err(VaultError::Validation(format!(
                "master password too weak (score {strength}/100, minimum {})",
                cfg.security.password_min_strength
            )));
        }

        let db = Database::open(cfg.paths.db_path())?;
        if db.has_master_auth()? {
            return Err(VaultError::Authentication(
                "vault is already initialized".into(),
            ));
        }

        let pepper = load_or_create_pepper(&cfg.paths.pepper_file())?;
        let phc = hash_master_password_argon2id(master_password)?;
        let (keys, sealed) = UnlockedVaultKeys::generate_new(master_password, &pepper)?;

        let salt_bytes = Zeroizing::new(random_bytes::<32>()?);
        let salt_hex = Zeroizing::new(hex::encode(*salt_bytes));
        db.save_auth_and_keys_atomic(
            phc.as_bytes(),
            &*salt_bytes,
            &sealed,
            Some(("salt", salt_hex.as_str())),
        )?;
        let _ = append_sealed_audit_event(
            &db,
            &keys.vault_dek,
            "VAULT_CREATED",
            "info",
            "Post-Quantum vault initialized",
        );

        log_sensitive_operation("Create PQC Vault", true, &[("schema", "v2")]);
        Ok(Self {
            db,
            keys,
            pepper,
            migrated_from_v1: false,
            quarantined_count: 0,
            is_duress: false,
            drop_wiped_observer: None,
        })
    }

    /// Initialize a brand-new mobile-tuned PQC vault (`Argon2id m=32 MiB, t=5, p=2`).
    pub fn create_new_mobile(cfg: &AppConfig, master_password: &str) -> Result<Self> {
        if master_password.chars().count() < cfg.security.password_min_length {
            return Err(VaultError::Validation(format!(
                "master password must be at least {} characters",
                cfg.security.password_min_length
            )));
        }
        let strength = crate::password_utils::calculate_password_strength(master_password);
        if strength < cfg.security.password_min_strength {
            return Err(VaultError::Validation(format!(
                "master password too weak (score {strength}/100, minimum {})",
                cfg.security.password_min_strength
            )));
        }

        let db = Database::open(cfg.paths.db_path())?;
        if db.has_master_auth()? {
            return Err(VaultError::Authentication(
                "vault is already initialized".into(),
            ));
        }

        let pepper = load_or_create_pepper(&cfg.paths.pepper_file())?;
        let phc = hash_master_password_argon2id(master_password)?;
        let (keys, sealed) = UnlockedVaultKeys::generate_new_mobile(master_password, &pepper)?;

        let salt_bytes = Zeroizing::new(random_bytes::<32>()?);
        let salt_hex = Zeroizing::new(hex::encode(*salt_bytes));
        db.save_auth_and_keys_atomic(
            phc.as_bytes(),
            &*salt_bytes,
            &sealed,
            Some(("salt", salt_hex.as_str())),
        )?;
        let _ = append_sealed_audit_event(
            &db,
            &keys.vault_dek,
            "VAULT_CREATED",
            "info",
            "Post-Quantum mobile vault initialized",
        );

        log_sensitive_operation("Create PQC Vault (Mobile)", true, &[("kdf", "32MiB")]);
        Ok(Self {
            db,
            keys,
            pepper,
            migrated_from_v1: false,
            quarantined_count: 0,
            is_duress: false,
            drop_wiped_observer: None,
        })
    }

    /// Unlock an existing V2 or V1 vault (automatically running lossless V1→V2 migration if needed).
    pub fn unlock(cfg: &AppConfig, master_password: &str) -> Result<Self> {
        if master_password.is_empty() {
            return Err(VaultError::Authentication(
                "master password cannot be empty".into(),
            ));
        }

        let db = Database::open(cfg.paths.db_path())?;
        let schema_ver = db.schema_version()?;

        // Check if this is a V1 vault (user_version < 2 or missing vault_keys)
        let existing_keys = db.get_vault_keys()?;
        if schema_ver < 2 || existing_keys.is_none() {
            let pepper = load_or_create_pepper(&cfg.paths.pepper_file())?;
            let report: MigrationReport =
                migrate_v1_database_if_needed(&db, cfg, master_password, &pepper)?;
            db.ensure_v3_schema_columns()?;
            let sealed = db.get_vault_keys()?.ok_or_else(|| {
                VaultError::Migration("vault_keys missing after V1 migration".into())
            })?;
            let keys = UnlockedVaultKeys::unseal_with_password(master_password, &pepper, &sealed)?;
            log_sensitive_operation(
                "Unlock + Migrate V1 Vault",
                true,
                &[("quarantined", &report.quarantined_entries.to_string())],
            );
            return Ok(Self {
                db,
                keys,
                pepper,
                migrated_from_v1: true,
                quarantined_count: report.quarantined_entries,
                is_duress: false,
                drop_wiped_observer: None,
            });
        }

        // Native V2/V3 unlock requires existing `pepper.key`; never silently overwrite it if missing.
        let pepper = load_existing_pepper(&cfg.paths.pepper_file())?;

        // Standard V2 unlock
        let (stored_hash, stored_salt) = db.get_master_password_hash()?.ok_or_else(|| {
            VaultError::Authentication("master password verifier missing from database".into())
        })?;
        let hash_str = std::str::from_utf8(&stored_hash).map_err(|_| {
            VaultError::Authentication("invalid master password verifier encoding".into())
        })?;

        let real_valid = if hash_str.starts_with("$argon2") {
            verify_argon2_phc(master_password, hash_str)
        } else {
            verify_v1_master_password(
                master_password,
                &stored_hash,
                &stored_salt,
                cfg.security.pbkdf2_iterations,
            )?
        };

        // Constant-sequence anti-timing check: if a Duress Decoy Vault exists, evaluate its
        // Argon2id verifier before branching so unlock latency cannot distinguish real vs decoy.
        let decoy_path = crate::duress::decoy_db_path(&cfg.paths);
        let decoy_candidate = if decoy_path.is_file() {
            if let Ok(decoy_db) = Database::open_readonly(&decoy_path) {
                if let (Ok(Some((d_hash, _))), Ok(Some(d_keys))) = (
                    decoy_db.get_master_password_hash(),
                    decoy_db.get_vault_keys(),
                ) {
                    if let Ok(d_str) = std::str::from_utf8(&d_hash) {
                        let d_valid = d_str.starts_with("$argon2")
                            && verify_argon2_phc(master_password, d_str);
                        if d_valid {
                            // Re-open read-write only when the duress password actually matched (`BUG-083`).
                            Database::open(&decoy_path)
                                .ok()
                                .map(|rw_db| (rw_db, d_keys))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            // Timing flatten: run one dummy Argon2id derivation when no `decoy.db` exists
            // so total unlock latency does not reveal whether Duress is configured.
            let _ = apm_crypto::kdf::verify_argon2_phc(master_password, hash_str);
            None
        };

        if real_valid {
            drop(decoy_candidate);
            let sealed = existing_keys.expect("checked above");
            let keys = UnlockedVaultKeys::unseal_with_password(master_password, &pepper, &sealed)?;

            log_sensitive_operation("Unlock Vault", true, &[("schema", "v2")]);
            return Ok(Self {
                db,
                keys,
                pepper,
                migrated_from_v1: false,
                quarantined_count: 0,
                is_duress: false,
                drop_wiped_observer: None,
            });
        }

        if let Some((decoy_db, d_sealed)) = decoy_candidate {
            drop(db);
            let keys =
                UnlockedVaultKeys::unseal_with_password(master_password, &pepper, &d_sealed)?;

            log_sensitive_operation("Unlock Vault", true, &[("schema", "v2")]);
            return Ok(Self {
                db: decoy_db,
                keys,
                pepper,
                migrated_from_v1: false,
                quarantined_count: 0,
                is_duress: true,
                drop_wiped_observer: None,
            });
        }

        log_security_event("Failed Master Password Attempt", &[("schema", "v2")]);
        Err(VaultError::Authentication(
            "incorrect master password".into(),
        ))
    }

    /// Shamir recovery unlock supporting optional password reset (`None` = TOTP bypass only).
    pub fn unlock_from_verified_recovery_optional_reset(
        db: Database,
        keys: UnlockedVaultKeys,
        cfg: &AppConfig,
        optional_new_password: Option<&str>,
    ) -> Result<Self> {
        match optional_new_password {
            Some(new_pw) => Self::unlock_from_verified_recovery(db, keys, cfg, new_pw),
            None => {
                let pepper = load_existing_pepper(&cfg.paths.pepper_file())?;
                log_security_event(
                    "Vault Unlocked via Shamir Recovery (TOTP Bypass, Password Unchanged)",
                    &[("mode", "recovery-slot-bypass")],
                );
                Ok(Self {
                    db,
                    keys,
                    pepper,
                    migrated_from_v1: false,
                    quarantined_count: 0,
                    is_duress: false,
                    drop_wiped_observer: None,
                })
            }
        }
    }

    pub fn unlock_from_verified_recovery(
        db: Database,
        keys: UnlockedVaultKeys,
        cfg: &AppConfig,
        new_password: &str,
    ) -> Result<Self> {
        if new_password.chars().count() < cfg.security.password_min_length {
            return Err(VaultError::Validation(format!(
                "new master password must be at least {} characters",
                cfg.security.password_min_length
            )));
        }
        let strength = crate::password_utils::calculate_password_strength(new_password);
        if strength < cfg.security.password_min_strength {
            return Err(VaultError::Validation(format!(
                "new master password too weak ({strength}/100, min {})",
                cfg.security.password_min_strength
            )));
        }
        crate::duress::verify_password_differs_from_decoy(&cfg.paths, new_password)?;

        // Shamir recovery supports rebuilt environments where `pepper.key` was lost.
        let pepper = load_or_create_pepper(&cfg.paths.pepper_file())?;
        let new_phc = hash_master_password_argon2id(new_password)?;
        let new_params = Argon2ParamsConfig::new_random()?;
        let new_salt = new_params.decoded_salt()?;
        let new_kek = derive_master_kek(
            new_password,
            &new_salt,
            &pepper,
            new_params.m_cost_kib,
            new_params.t_cost,
            new_params.p_cost,
        )?;
        let new_sealed = keys.seal_with_kek(&new_kek, &new_params)?;

        db.save_auth_and_keys_atomic(new_phc.as_bytes(), &new_salt, &new_sealed, None)?;

        log_security_event(
            "Master Password Reset via Shamir Recovery",
            &[("mode", "recovery-slot")],
        );

        Ok(Self {
            db,
            keys,
            pepper,
            migrated_from_v1: false,
            quarantined_count: 0,
            is_duress: false,
            drop_wiped_observer: None,
        })
    }

    /// Rotate master password instantaneously by re-wrapping `VaultDEK` & PQ keys (no row re-encryption needed).
    pub fn rotate_master_password(
        &self,
        current_password: &str,
        new_password: &str,
        min_length: usize,
        min_strength: u8,
    ) -> Result<()> {
        if new_password.chars().count() < min_length {
            return Err(VaultError::Validation(format!(
                "new master password must be at least {min_length} characters"
            )));
        }
        let strength = crate::password_utils::calculate_password_strength(new_password);
        if strength < min_strength {
            return Err(VaultError::Validation(format!(
                "new master password too weak ({strength}/100, min {min_strength})"
            )));
        }
        if self.is_duress {
            return Err(VaultError::Authentication(
                "current master password is incorrect".into(),
            ));
        }
        if let Some(db_file) = self.db.db_file_path()?
            && let Some(data_dir) = db_file.parent()
        {
            let decoy_path = data_dir.join("decoy.db");
            if decoy_path.is_file() {
                let decoy_db = Database::open_readonly(&decoy_path)?;
                if let Some((d_hash, _)) = decoy_db.get_master_password_hash()? {
                    let d_str = std::str::from_utf8(&d_hash)
                        .map_err(|_| VaultError::Authentication("invalid verifier".into()))?;
                    if verify_argon2_phc(new_password, d_str) {
                        return Err(VaultError::Validation(
                            "New master password must not match the configured Duress Password."
                                .into(),
                        ));
                    }
                }
            }
        }

        let (stored_hash, _) = self
            .db
            .get_master_password_hash()?
            .ok_or_else(|| VaultError::Authentication("master verifier missing".into()))?;
        let hash_str = std::str::from_utf8(&stored_hash)
            .map_err(|_| VaultError::Authentication("invalid verifier".into()))?;
        if !verify_argon2_phc(current_password, hash_str) {
            return Err(VaultError::Authentication(
                "current master password is incorrect".into(),
            ));
        }

        let new_phc = hash_master_password_argon2id(new_password)?;
        let new_params = Argon2ParamsConfig::new_random()?;
        let new_salt = new_params.decoded_salt()?;
        let new_kek = derive_master_kek(
            new_password,
            &new_salt,
            &self.pepper,
            new_params.m_cost_kib,
            new_params.t_cost,
            new_params.p_cost,
        )?;
        let new_sealed = self.keys.seal_with_kek(&new_kek, &new_params)?;

        self.db
            .save_auth_and_keys_atomic(new_phc.as_bytes(), &new_salt, &new_sealed, None)?;
        log_security_event("Master Password Rotated", &[("mode", "two-tier-rewrap")]);
        Ok(())
    }
}

/// Stateful login attempt tracker enforcing `max_attempts` and exponential backoff.
#[derive(Debug, Clone)]
pub struct AuthAttemptTracker {
    attempts: u32,
    max_attempts: u32,
    cooldown_until: Option<std::time::Instant>,
}

impl AuthAttemptTracker {
    pub fn new(max_attempts: u32) -> Self {
        Self {
            attempts: 0,
            max_attempts: max_attempts.max(1),
            cooldown_until: None,
        }
    }

    /// Returns `Err(LockedOut)` if attempts reached max, or `Err(MasterPasswordInvalid)` if the
    /// server-side exponential backoff window has not elapsed yet.
    pub fn check_ready(&mut self) -> Result<()> {
        if self.is_locked_out() {
            return Err(VaultError::LockedOut);
        }
        if let Some(until) = self.cooldown_until {
            let now = std::time::Instant::now();
            if now < until {
                let remaining = (until - now).as_secs().max(1);
                return Err(VaultError::MasterPasswordInvalid {
                    attempts_remaining: self.max_attempts.saturating_sub(self.attempts),
                    backoff_seconds: remaining,
                });
            }
            self.cooldown_until = None;
        }
        Ok(())
    }

    pub fn record_failure(&mut self) -> VaultError {
        self.attempts = self.attempts.saturating_add(1);
        if self.attempts >= self.max_attempts {
            self.cooldown_until = None;
            return VaultError::LockedOut;
        }
        let backoff = login_backoff_seconds(self.attempts);
        self.cooldown_until =
            Some(std::time::Instant::now() + std::time::Duration::from_secs(backoff));
        VaultError::MasterPasswordInvalid {
            attempts_remaining: self.max_attempts.saturating_sub(self.attempts),
            backoff_seconds: backoff,
        }
    }

    pub fn is_locked_out(&self) -> bool {
        self.attempts >= self.max_attempts
    }

    pub fn reset(&mut self) {
        self.attempts = 0;
        self.cooldown_until = None;
    }
}
