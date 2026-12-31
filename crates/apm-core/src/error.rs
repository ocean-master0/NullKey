use thiserror::Error;

/// Unified domain & storage error type mirroring V1 `exceptions.py`.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("cryptography error: {0}")]
    Cryptography(#[from] apm_crypto::CryptoError),

    #[error("authentication failed: {0}")]
    Authentication(String),

    #[error(
        "invalid master password (attempts remaining: {attempts_remaining}, backoff: {backoff_seconds}s)"
    )]
    MasterPasswordInvalid {
        attempts_remaining: u32,
        backoff_seconds: u64,
    },

    #[error("too many failed login attempts; vault locked out")]
    LockedOut,

    #[error("two-factor authentication required")]
    TwoFactorRequired,

    #[error("invalid 2FA code: {0}")]
    TwoFactorInvalid(String),

    #[error("vault is locked")]
    VaultLocked,

    #[error("storage error: {0}")]
    Storage(String),

    #[error("database error: {0}")]
    Database(#[from] rusqlite::Error),

    #[error("validation error: {0}")]
    Validation(String),

    #[error("duplicate entry: {0}")]
    DuplicateEntry(String),

    #[error("entry not found: {0}")]
    NotFound(String),

    #[error("migration error: {0}")]
    Migration(String),

    #[error(
        "vault schema v{found} is newer than this version of NullKey supports (max v{max_supported}); please upgrade NullKey Desktop before opening this vault"
    )]
    UnsupportedSchemaVersion { found: u32, max_supported: u32 },

    #[error("configuration error: {0}")]
    Config(String),
}

pub type Result<T> = std::result::Result<T, VaultError>;
