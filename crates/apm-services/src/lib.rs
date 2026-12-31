//! Vault services: 2FA TOTP, HIBP breach check, export/decrypt, sharing, PQC AI client, and Google Drive sync.

pub mod ai_assistant;
pub mod behavioral_guard;
pub mod breach_check;
pub mod error;
pub mod export;
pub mod file_locker;
pub mod gateway_client;
pub mod gdrive;
pub mod importer;
pub mod llama_engine;
pub mod local_llm;
pub mod phishing_guard;
pub mod qr_utils;
pub mod quantum_safe;
pub mod safe_shield;
pub mod sanitize;
pub mod shamir_recovery;
pub mod sharing;
pub mod shredder;
pub mod site_totp;
pub mod ssh_agent;
pub mod sync_p2p;
pub mod twofa;

pub use error::{Result, ServiceError};

pub fn service_api_version() -> &'static str {
    "2.0.0"
}
