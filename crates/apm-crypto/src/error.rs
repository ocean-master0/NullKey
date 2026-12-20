use thiserror::Error;

/// Unified error type for `apm-crypto`.
#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("key derivation failed: {0}")]
    Kdf(String),

    #[error("encryption failed: {0}")]
    Encryption(String),

    #[error("decryption failed: wrong key or tampered data")]
    DecryptionFailed,

    #[error("unsupported or corrupted format: {0}")]
    InvalidFormat(String),

    #[error("invalid key material: {0}")]
    InvalidKey(String),

    #[error("signature verification failed")]
    InvalidSignature,

    #[error("random number generation failed: {0}")]
    Rng(String),
}

pub type Result<T> = std::result::Result<T, CryptoError>;
