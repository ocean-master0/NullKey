//! Hardware Security Key (FIDO2 `hmac-secret`) & Windows Hello Quick-Unlock Core (`Doc 23`).
//!
//! Master Password remains the authoritative root of `SealedVaultKeyring`. Hardware slots wrap
//! a domain-separated copy of `UnlockedVaultKeys` (`vault_dek`, `kem_keypair`, `signing_keypair`)
//! under an ephemeral `hw_kek = HKDF-SHA3-256(raw_hw_secret, pepper, domain)` so enabling/revoking
//! hardware unlock or rotating Master Password never weakens or alters `vault_dek`.

use apm_crypto::UnlockedVaultKeys;
use apm_crypto::kdf::hkdf_sha3_256;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::audit_log::{append_sealed_audit_event, append_unsealed_audit_event};
use crate::auth::{VaultSession, load_existing_pepper};
use crate::config::AppConfig;
use crate::db::Database;
use crate::error::{Result, VaultError};

const HW_DOMAIN_WINDOWS_HELLO: &[u8] = b"nullkey/hw/hello/v1";
const HW_DOMAIN_FIDO2_HMAC: &[u8] = b"nullkey/hw/fido2/v1";
const HW_DOMAIN_ANDROID_BIOMETRIC: &[u8] = b"nullkey/hw/android-bio/v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HardwareSlotKind {
    WindowsHello,
    Fido2HmacSecret,
    AndroidBiometric,
}

impl HardwareSlotKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::WindowsHello => "windows_hello",
            Self::Fido2HmacSecret => "fido2_hmac_secret",
            Self::AndroidBiometric => "android_biometric",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim() {
            "windows_hello" => Ok(Self::WindowsHello),
            "fido2_hmac_secret" => Ok(Self::Fido2HmacSecret),
            "android_biometric" => Ok(Self::AndroidBiometric),
            other => Err(VaultError::Validation(format!(
                "unsupported hardware unlock slot kind '{other}'"
            ))),
        }
    }

    fn hkdf_info(self) -> &'static [u8] {
        match self {
            Self::WindowsHello => HW_DOMAIN_WINDOWS_HELLO,
            Self::Fido2HmacSecret => HW_DOMAIN_FIDO2_HMAC,
            Self::AndroidBiometric => HW_DOMAIN_ANDROID_BIOMETRIC,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareSlotSummary {
    pub id: String,
    pub slot_kind: HardwareSlotKind,
    pub label: String,
    pub bypass_totp: bool,
    pub enabled: bool,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HardwareSlotRecord {
    pub id: String,
    pub slot_kind: HardwareSlotKind,
    pub label: String,
    pub credential_id: Vec<u8>,
    pub salt: [u8; 32],
    pub wrapped_dek: Vec<u8>,
    pub wrapped_pq_sk: Vec<u8>,
    pub wrapped_sig_sk: Vec<u8>,
    pub bypass_totp: bool,
    pub enabled: bool,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

/// Platform-agnostic hardware unwrapping abstraction enabling pure-Rust unit tests without hardware.
pub trait HardwareKeyProvider {
    fn unseal_hw_secret(
        &self,
        slot: &HardwareSlotRecord,
        pepper: &[u8],
    ) -> Result<zeroize::Zeroizing<[u8; 32]>>;
}

pub fn derive_hw_kek(
    kind: HardwareSlotKind,
    raw_hw_secret: &[u8; 32],
    pepper: &[u8],
) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    hkdf_sha3_256(raw_hw_secret, Some(pepper), kind.hkdf_info()).map_err(VaultError::from)
}

pub fn has_enabled_hardware_slots(db: &Database) -> Result<bool> {
    let conn = db.lock_conn()?;
    let exists: bool = conn
        .query_row(
            "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='table' AND name='hardware_unlock_slots'",
            [],
            |r| r.get(0),
        )?;
    if !exists {
        return Ok(false);
    }
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM hardware_unlock_slots WHERE enabled = 1",
        [],
        |r| r.get(0),
    )?;
    Ok(count > 0)
}

pub fn list_hardware_slots(db: &Database) -> Result<Vec<HardwareSlotSummary>> {
    let conn = db.lock_conn()?;
    let has_table: bool = conn.query_row(
        "SELECT COUNT(*) > 0 FROM sqlite_master WHERE type='table' AND name='hardware_unlock_slots'",
        [],
        |r| r.get(0),
    )?;
    if !has_table {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT id, slot_kind, label, bypass_totp, enabled, created_at, last_used_at
         FROM hardware_unlock_slots
         ORDER BY created_at DESC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)? != 0,
            r.get::<_, i64>(4)? != 0,
            r.get::<_, String>(5)?,
            r.get::<_, Option<String>>(6)?,
        ))
    })?;

    let mut out = Vec::new();
    for row in rows {
        let (id, kind_str, label, bypass_totp, enabled, created_at, last_used_at) = row?;
        out.push(HardwareSlotSummary {
            id,
            slot_kind: HardwareSlotKind::parse(&kind_str)?,
            label,
            bypass_totp,
            enabled,
            created_at,
            last_used_at,
        });
    }
    Ok(out)
}

pub fn load_hardware_slot_record(
    db: &Database,
    slot_id: &str,
) -> Result<Option<HardwareSlotRecord>> {
    type RawHwSlotRow = (
        String,
        String,
        String,
        String,
        String,
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
        i64,
        i64,
        String,
        Option<String>,
    );

    let conn = db.lock_conn()?;
    let row: Option<RawHwSlotRow> = conn
        .query_row(
            "SELECT id, slot_kind, label, credential_id_b64, salt_b64,
                    wrapped_dek, wrapped_pq_sk, wrapped_sig_sk, bypass_totp, enabled, created_at, last_used_at
             FROM hardware_unlock_slots WHERE id = ?1",
            [slot_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                    r.get(11)?,
                ))
            },
        )
        .optional()?;

    let Some((
        id,
        kind_str,
        label,
        cred_b64,
        salt_b64,
        wrapped_dek,
        wrapped_pq_sk,
        wrapped_sig_sk,
        bypass_totp,
        enabled,
        created_at,
        last_used_at,
    )) = row
    else {
        return Ok(None);
    };

    let credential_id = STANDARD
        .decode(cred_b64)
        .map_err(|e| VaultError::Storage(format!("invalid hardware credential_id b64: {e}")))?;
    let salt_vec = STANDARD
        .decode(salt_b64)
        .map_err(|e| VaultError::Storage(format!("invalid hardware salt b64: {e}")))?;
    let salt: [u8; 32] = salt_vec
        .as_slice()
        .try_into()
        .map_err(|_| VaultError::Storage("hardware salt length must be 32 bytes".into()))?;

    Ok(Some(HardwareSlotRecord {
        id,
        slot_kind: HardwareSlotKind::parse(&kind_str)?,
        label,
        credential_id,
        salt,
        wrapped_dek,
        wrapped_pq_sk,
        wrapped_sig_sk,
        bypass_totp: bypass_totp != 0,
        enabled: enabled != 0,
        created_at,
        last_used_at,
    }))
}

/// Enrolls a hardware quick-unlock slot using the current vault keys.
///
/// # Security Contract (`BUG-039`)
/// Callers MUST verify the user's current Master Password and confirm `!session.is_duress`
/// before invoking this function (as `apm-ui::commands::hardware::hw_enroll_slot` does).
#[allow(clippy::too_many_arguments)]
pub fn enroll_hardware_slot_with_id(
    session: &VaultSession,
    slot_id: String,
    kind: HardwareSlotKind,
    label: &str,
    credential_id: &[u8],
    salt: &[u8; 32],
    raw_hw_secret: &[u8; 32],
    bypass_totp: bool,
) -> Result<HardwareSlotSummary> {
    if session.is_duress {
        return Err(VaultError::Authentication(
            "Invalid current master password.".into(),
        ));
    }
    let trimmed = label.trim();
    if trimmed.is_empty() || trimmed.len() > 80 {
        return Err(VaultError::Validation(
            "Hardware slot label must be 1..=80 characters.".into(),
        ));
    }
    if credential_id.is_empty() {
        return Err(VaultError::Validation(
            "Hardware credential identifier cannot be empty.".into(),
        ));
    }

    let hw_kek = derive_hw_kek(kind, raw_hw_secret, session.pepper())?;
    let (wrapped_dek, wrapped_pq_sk, wrapped_sig_sk) = session
        .keys()
        .seal_secrets_for_hardware(&hw_kek, &slot_id)?;

    let cred_b64 = STANDARD.encode(credential_id);
    let salt_b64 = STANDARD.encode(salt);
    let bypass_int = i64::from(bypass_totp);

    {
        let conn = session.db.lock_conn()?;
        conn.execute(
            "INSERT INTO hardware_unlock_slots (
                id, slot_kind, label, credential_id_b64, salt_b64,
                wrapped_dek, wrapped_pq_sk, wrapped_sig_sk, bypass_totp, enabled
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1)",
            params![
                slot_id,
                kind.as_str(),
                trimmed,
                cred_b64,
                salt_b64,
                wrapped_dek,
                wrapped_pq_sk,
                wrapped_sig_sk,
                bypass_int
            ],
        )?;
    }

    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "HARDWARE_SLOT_ENROLLED",
        "info",
        &format!("Enrolled {} quick-unlock slot '{}'", kind.as_str(), trimmed),
    );

    let summary = list_hardware_slots(&session.db)?
        .into_iter()
        .find(|s| s.id == slot_id)
        .ok_or_else(|| VaultError::Storage("enrolled hardware slot missing".into()))?;
    Ok(summary)
}

pub fn generate_slot_id() -> String {
    Uuid::new_v4().to_string()
}

pub fn revoke_hardware_slot(
    session: &VaultSession,
    current_password: &str,
    slot_id: &str,
) -> Result<Option<HardwareSlotRecord>> {
    if session.is_duress || !session.verify_master_password(current_password)? {
        return Err(VaultError::Authentication(
            "Current master password is incorrect.".into(),
        ));
    }
    let existing = load_hardware_slot_record(&session.db, slot_id)?;
    if existing.is_none() {
        return Err(VaultError::NotFound(format!(
            "hardware unlock slot '{slot_id}' not found"
        )));
    }
    {
        let conn = session.db.lock_conn()?;
        conn.execute("DELETE FROM hardware_unlock_slots WHERE id = ?1", [slot_id])?;
    }

    if let Some(ref rec) = existing {
        let _ = append_sealed_audit_event(
            &session.db,
            session.dek(),
            "HARDWARE_SLOT_REVOKED",
            "warn",
            &format!(
                "Revoked {} quick-unlock slot '{}'",
                rec.slot_kind.as_str(),
                rec.label
            ),
        );
    }

    Ok(existing)
}

/// Unlock the real vault cleanly via a verified Hardware Unlock slot (`Doc 23`).
///
/// # Security Contract (`BUG-039`)
/// Returns `(session, bypass_totp, slot)`. When `twofa_enabled` is true and `bypass_totp` is
/// `false`, callers MUST hold `session` inside a pending-2FA state until TOTP verification succeeds.
pub fn unlock_session_with_hardware_provider<P: HardwareKeyProvider>(
    cfg: &AppConfig,
    slot_id: &str,
    provider: &P,
) -> Result<(VaultSession, bool, HardwareSlotRecord)> {
    let db = Database::open(cfg.paths.db_path())?;
    let pepper = load_existing_pepper(&cfg.paths.pepper_file())?;
    let sealed = db
        .get_vault_keys()?
        .ok_or_else(|| VaultError::Authentication("vault keyring missing".into()))?;

    let slot = load_hardware_slot_record(&db, slot_id)?
        .filter(|s| s.enabled)
        .ok_or_else(|| VaultError::NotFound("hardware unlock slot not found or disabled".into()))?;

    let raw_secret = provider.unseal_hw_secret(&slot, &pepper)?;
    let hw_kek = derive_hw_kek(slot.slot_kind, &raw_secret, &pepper)?;
    let keys = UnlockedVaultKeys::unseal_from_hardware(
        &hw_kek,
        &slot.id,
        &sealed,
        &slot.wrapped_dek,
        &slot.wrapped_pq_sk,
        &slot.wrapped_sig_sk,
    )
    .map_err(|_| {
        let _ = append_unsealed_audit_event(
            &db,
            "HW_UNLOCK_FAILED",
            "warn",
            &format!("Hardware slot '{}' secret mismatch", slot.label),
        );
        VaultError::Authentication("Hardware key verification failed for this vault.".into())
    })?;

    {
        let conn = db.lock_conn()?;
        let _ = conn.execute(
            "UPDATE hardware_unlock_slots SET last_used_at = CURRENT_TIMESTAMP WHERE id = ?1",
            [&slot.id],
        );
    }

    let bypass_totp = slot.bypass_totp;
    let session = VaultSession::from_hardware_unlock(db, keys, pepper);
    Ok((session, bypass_totp, slot))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AppConfig, SecurityConfig};
    use crate::passwords::{get_decrypted_password, save_password};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct MockHwProvider {
        secret: [u8; 32],
    }

    impl HardwareKeyProvider for MockHwProvider {
        fn unseal_hw_secret(
            &self,
            _slot: &HardwareSlotRecord,
            _pepper: &[u8],
        ) -> Result<zeroize::Zeroizing<[u8; 32]>> {
            Ok(zeroize::Zeroizing::new(self.secret))
        }
    }

    fn temp_cfg(tag: &str) -> AppConfig {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("nullkey_hw_{tag}_{nanos}"));
        let paths = crate::config::PathConfig::from_base(&dir);
        paths.ensure_dirs().unwrap();
        AppConfig {
            security: SecurityConfig::default(),
            paths,
        }
    }

    #[test]
    fn hardware_slot_enrolls_unlocks_survives_password_rotation_and_revokes() {
        let cfg = temp_cfg("roundtrip");
        let pw1 = "Initial#Master99Vault!";
        let pw2 = "Rotated#Master99Vault!!";

        let session = VaultSession::create_new(&cfg, pw1).unwrap();
        let pid = save_password(
            &session.db,
            session.dek(),
            "kernel.org",
            "linus",
            "PenguinSecret#42",
            "signing key",
            false,
        )
        .unwrap();

        let slot_id = generate_slot_id();
        let salt = [77u8; 32];
        let secret = [91u8; 32];
        let cred = b"mock-fido2-cred-id";
        let enrolled = enroll_hardware_slot_with_id(
            &session,
            slot_id.clone(),
            HardwareSlotKind::Fido2HmacSecret,
            "YubiKey 5C Test",
            cred,
            &salt,
            &secret,
            true,
        )
        .unwrap();
        assert_eq!(enrolled.label, "YubiKey 5C Test");
        assert!(has_enabled_hardware_slots(&session.db).unwrap());

        // Rotate Master Password — hardware slot must STILL unlock cleanly!
        session
            .rotate_master_password(
                pw1,
                pw2,
                cfg.security.password_min_length,
                cfg.security.password_min_strength,
            )
            .unwrap();
        drop(session);

        // Wrong secret fails cleanly
        let bad_provider = MockHwProvider { secret: [13u8; 32] };
        assert!(unlock_session_with_hardware_provider(&cfg, &slot_id, &bad_provider).is_err());

        // Right secret unlocks full keyring + decrypts entry + respects bypass_totp
        let ok_provider = MockHwProvider { secret };
        let (hw_session, bypass, _) =
            unlock_session_with_hardware_provider(&cfg, &slot_id, &ok_provider).unwrap();
        assert!(!hw_session.is_duress);
        assert!(bypass);
        let dec = get_decrypted_password(&hw_session.db, hw_session.dek(), pid).unwrap();
        assert_eq!(dec.password.as_str(), "PenguinSecret#42");

        // Revocation permanently removes slot
        assert!(
            revoke_hardware_slot(&hw_session, pw2, &slot_id)
                .unwrap()
                .is_some()
        );
        assert!(!has_enabled_hardware_slots(&hw_session.db).unwrap());
        drop(hw_session);
        assert!(unlock_session_with_hardware_provider(&cfg, &slot_id, &ok_provider).is_err());

        let _ = std::fs::remove_dir_all(&cfg.paths.base_dir);
    }
}
