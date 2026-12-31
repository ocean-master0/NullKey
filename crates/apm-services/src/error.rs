use thiserror::Error;

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error(transparent)]
    Vault(#[from] apm_core::VaultError),

    #[error(transparent)]
    Crypto(#[from] apm_crypto::CryptoError),

    #[error("authentication error: {0}")]
    Authentication(String),

    #[error("2FA error: {0}")]
    TwoFactor(String),

    #[error("2FA throttled (retry in {retry_after_seconds}s)")]
    TwoFactorThrottled { retry_after_seconds: u64 },

    #[error("export error: {0}")]
    Export(String),

    #[cfg(feature = "desktop-full")]
    #[error("PDF error: {0}")]
    Pdf(#[from] lopdf::Error),

    #[error("outbound network blocked by strict offline mode ({feature} -> {host})")]
    OfflineModeBlocked { feature: String, host: String },

    #[error("LAN P2P sync error: {0}")]
    SyncP2p(String),

    #[error("sharing error: {0}")]
    Sharing(String),

    #[error("share rate-limited or locked: {0}")]
    ShareLocked(String),

    #[error("share capacity exceeded")]
    ShareCapacityReached,

    #[error("HTTP / network error: {0}")]
    Network(#[from] reqwest::Error),

    #[error("AI gateway error: {0}")]
    Gateway(String),

    #[error("AI assistant error: {0}")]
    Ai(String),

    #[error("Google Drive sync error: {0}")]
    GoogleDrive(String),

    #[error("SSH agent error: {0}")]
    SshAgent(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, ServiceError>;
