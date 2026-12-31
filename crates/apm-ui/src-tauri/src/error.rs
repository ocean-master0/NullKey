use std::fmt;

use apm_core::error::VaultError;
use apm_crypto::CryptoError;
use apm_services::error::ServiceError;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct IpcError {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attempts_remaining: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backoff_seconds: Option<u64>,
}

impl IpcError {
    pub fn new(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            attempts_remaining: None,
            backoff_seconds: None,
        }
    }

    pub fn vault_locked() -> Self {
        Self::new("VAULT_LOCKED", "Vault is locked. Unlock to continue.")
    }
}

impl fmt::Display for IpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, self.message)
    }
}

impl From<VaultError> for IpcError {
    fn from(err: VaultError) -> Self {
        match err {
            VaultError::MasterPasswordInvalid {
                attempts_remaining,
                backoff_seconds,
            } => Self {
                code: "INVALID_CREDENTIALS".into(),
                message: format!(
                    "Invalid master password ({attempts_remaining} attempt(s) remaining)"
                ),
                attempts_remaining: Some(attempts_remaining),
                backoff_seconds: Some(backoff_seconds),
            },
            VaultError::LockedOut => Self::new(
                "LOCKED_OUT",
                "Maximum login attempts reached. Vault authentication locked.",
            ),
            VaultError::Authentication(msg) => Self::new("AUTH_ERROR", msg),
            VaultError::Validation(msg) => Self::new("VALIDATION_ERROR", msg),
            VaultError::DuplicateEntry(name) => Self::new(
                "DUPLICATE_ENTRY",
                format!("An entry named '{name}' already exists."),
            ),
            VaultError::NotFound(msg) => Self::new("NOT_FOUND", msg),
            VaultError::Migration(msg) => Self::new("MIGRATION_ERROR", msg),
            VaultError::UnsupportedSchemaVersion {
                found,
                max_supported,
            } => Self::new(
                "UNSUPPORTED_SCHEMA_VERSION",
                format!(
                    "Vault schema v{found} is newer than this version of NullKey supports (max v{max_supported}). Please upgrade NullKey Desktop before opening this vault."
                ),
            ),
            VaultError::Storage(msg) => Self::new("STORAGE_ERROR", msg),
            VaultError::Config(msg) => Self::new("CONFIG_ERROR", msg),
            VaultError::Cryptography(c) => Self::from(c),
            VaultError::Database(e) => Self::new("STORAGE_ERROR", e.to_string()),
            VaultError::VaultLocked => Self::vault_locked(),
            VaultError::TwoFactorRequired => {
                Self::new("TOTP_REQUIRED", "2FA verification required.")
            }
            VaultError::TwoFactorInvalid(msg) => Self::new("INVALID_TOTP", msg),
        }
    }
}

impl From<CryptoError> for IpcError {
    fn from(err: CryptoError) -> Self {
        Self::new("CRYPTO_ERROR", err.to_string())
    }
}

impl From<ServiceError> for IpcError {
    fn from(err: ServiceError) -> Self {
        match err {
            ServiceError::Authentication(msg) => Self::new("AUTH_ERROR", msg),
            ServiceError::TwoFactorThrottled {
                retry_after_seconds,
            } => Self {
                code: "TOTP_THROTTLED".into(),
                message: format!("Too many 2FA attempts. Retry in {retry_after_seconds}s."),
                attempts_remaining: Some(0),
                backoff_seconds: Some(retry_after_seconds),
            },
            ServiceError::TwoFactor(msg) => Self::new("TWOFA_ERROR", msg),
            ServiceError::ShareLocked(msg) => Self::new("SHARE_LOCKED", msg),
            ServiceError::ShareCapacityReached => Self::new(
                "SHARE_CAPACITY",
                "Maximum number of active share links (100) reached.",
            ),
            ServiceError::Sharing(msg) => Self::new("SHARING_ERROR", msg),
            ServiceError::Export(msg) => Self::new("EXPORT_ERROR", msg),
            ServiceError::GoogleDrive(msg) => Self::new("SYNC_ERROR", msg),
            ServiceError::Gateway(msg) => Self::new("GATEWAY_ERROR", msg),
            ServiceError::Ai(msg) => Self::new("AI_ERROR", msg),
            ServiceError::Vault(v) => Self::from(v),
            ServiceError::Crypto(c) => Self::from(c),
            other => Self::new("SERVICE_ERROR", other.to_string()),
        }
    }
}

pub type IpcResult<T> = std::result::Result<T, IpcError>;
