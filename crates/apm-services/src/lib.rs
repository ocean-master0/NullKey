//! Vault services: 2FA TOTP, HIBP breach check, export/decrypt, sharing, PQC AI client, and Google Drive / LAN P2P sync.

#[cfg(feature = "desktop-full")]
pub mod ai_assistant;
pub mod behavioral_guard;
pub mod breach_check;
pub mod error;
pub mod export;
pub mod file_locker;
pub mod gateway_client;
pub mod gdrive;
pub mod importer;
#[cfg(feature = "desktop-full")]
pub mod llama_engine;
#[cfg(feature = "desktop-full")]
pub mod local_llm;
pub mod net_guard;
pub mod phishing_guard;
pub mod qr_utils;
pub mod quantum_safe;
#[cfg(feature = "desktop-full")]
pub mod safe_shield;
pub mod sanitize;
pub mod shamir_recovery;
#[cfg(feature = "desktop-full")]
pub mod sharing;
pub mod shredder;
pub mod site_totp;
#[cfg(feature = "desktop-full")]
pub mod ssh_agent;
pub mod sync_p2p;
pub mod syncthing_sync;
pub mod twofa;

pub use error::{Result, ServiceError};

pub fn service_api_version() -> &'static str {
    "2.0.0"
}
