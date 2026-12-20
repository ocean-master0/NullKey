use std::env;
use std::path::{Path, PathBuf};

use crate::error::{Result, VaultError};

/// Security defaults matching V1 `SecurityConfig` + V2 hardening.
#[derive(Debug, Clone)]
pub struct SecurityConfig {
    pub pbkdf2_iterations: u32,
    pub auto_lock_minutes: u64,
    pub password_min_length: usize,
    pub password_min_strength: u8,
    pub max_login_attempts: u32,
    pub max_twofa_attempts: u32,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        let pbkdf2_iterations = env::var("PBKDF2_ITERATIONS")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(600_000);
        let auto_lock_minutes = env::var("AUTO_LOCK_MINUTES")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(10);
        Self {
            pbkdf2_iterations,
            auto_lock_minutes,
            password_min_length: 8,
            password_min_strength: 40,
            max_login_attempts: 5,
            max_twofa_attempts: 5,
        }
    }
}

/// Filesystem path layout (`DATA_DIR`, `EXPORT_DIR`, `LOG_DIR`).
#[derive(Debug, Clone)]
pub struct PathConfig {
    pub base_dir: PathBuf,
    pub data_dir: PathBuf,
    pub export_dir: PathBuf,
    pub log_dir: PathBuf,
    pub db_override: Option<PathBuf>,
}

impl PathConfig {
    pub fn from_base(base_dir: impl AsRef<Path>) -> Self {
        let base = base_dir.as_ref().to_path_buf();
        let data_dir = env::var_os("DATA_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| base.join("data"));
        let export_dir = env::var_os("EXPORT_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| base.join("exports"));
        let log_dir = env::var_os("LOG_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| base.join("logs"));
        Self {
            base_dir: base,
            data_dir,
            export_dir,
            log_dir,
            db_override: None,
        }
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        for dir in [
            &self.data_dir,
            &self.export_dir,
            &self.log_dir,
            &self.backups_dir(),
            &self.files_dir(),
        ] {
            std::fs::create_dir_all(dir).map_err(|e| {
                VaultError::Config(format!("cannot create dir {}: {e}", dir.display()))
            })?;
        }
        Ok(())
    }

    pub fn db_path(&self) -> PathBuf {
        self.db_override
            .clone()
            .unwrap_or_else(|| self.data_dir.join("passwords.db"))
    }

    pub fn salt_file(&self) -> PathBuf {
        self.data_dir.join("salt.bin")
    }

    pub fn pepper_file(&self) -> PathBuf {
        self.data_dir.join("pepper.key")
    }

    pub fn master_hash_file(&self) -> PathBuf {
        self.data_dir.join("master_password.hash")
    }

    pub fn twofa_settings_file(&self) -> PathBuf {
        self.data_dir.join("twofa_settings.json")
    }

    pub fn sync_settings_file(&self) -> PathBuf {
        self.data_dir.join("sync_settings.json")
    }

    pub fn backups_dir(&self) -> PathBuf {
        self.data_dir.join("backups")
    }

    pub fn files_dir(&self) -> PathBuf {
        self.data_dir.join("files")
    }
}

/// Top-level runtime configuration.
#[derive(Debug, Clone)]
pub struct AppConfig {
    pub security: SecurityConfig,
    pub paths: PathConfig,
}

impl AppConfig {
    /// Construct `AppConfig` anchored to an explicit vault DB file path without mutating directories (`BUG-048`).
    pub fn for_db_file(db_path: impl AsRef<Path>) -> Self {
        let db = db_path.as_ref().to_path_buf();
        let data_dir = db
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let base_dir = data_dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(&data_dir)
            .to_path_buf();
        Self {
            security: SecurityConfig::default(),
            paths: PathConfig {
                base_dir: base_dir.clone(),
                data_dir,
                export_dir: base_dir.join("exports"),
                log_dir: base_dir.join("logs"),
                db_override: Some(db),
            },
        }
    }

    /// Load `.env` (best effort) and construct `AppConfig` anchored at `base_dir`.
    pub fn load(base_dir: impl AsRef<Path>) -> Result<Self> {
        let _ = dotenvy::dotenv();
        let cfg = Self {
            security: SecurityConfig::default(),
            paths: PathConfig::from_base(base_dir),
        };
        cfg.paths.ensure_dirs()?;
        Ok(cfg)
    }
}
