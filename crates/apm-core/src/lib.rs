//! Core vault domain logic, SQLite storage, health scoring, password utilities, and V1 migrator.

pub mod audit_log;
pub mod auth;
pub mod backup_codes;
pub mod cards;
pub mod config;
pub mod crash_report;
pub mod custom_fields;
pub mod db;
pub mod duress;
pub mod error;
pub mod fs_security;
pub mod full_rotation;
pub mod hardware_unlock;
pub mod health;
pub mod identities;
pub mod local_state;
pub mod logging;
pub mod migration;
pub mod notes;
pub mod password_utils;
pub mod passwords;
pub mod recovery_codes;
pub mod sync_delta;
pub mod sync_merge;
pub mod vault;

pub use db::CURRENT_SCHEMA_VERSION;
pub use error::{Result, VaultError};

pub fn core_schema_version() -> u32 {
    CURRENT_SCHEMA_VERSION
}

#[cfg(test)]
mod tests {
    use super::core_schema_version;

    #[test]
    fn target_schema_is_v2() {
        assert_eq!(core_schema_version(), 2);
    }
}
