//! Structured Identities, Gov IDs, Passports, Licenses & Wi-Fi Credentials (`Spec 30`).

use apm_crypto::aead::domains::CTX_VAULT_IDENTITY;
use apm_crypto::aead::{decrypt_v3_field_b64, encrypt_v3_field_b64};
use apm_crypto::blind_index::compute_blind_index;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::custom_fields::{ParentKind, delete_custom_fields_on_tx};
use crate::db::Database;
use crate::error::{Result, VaultError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityKind {
    GovId,
    Passport,
    DriverLicense,
    Wifi,
    Address,
}

impl IdentityKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GovId => "gov_id",
            Self::Passport => "passport",
            Self::DriverLicense => "driver_license",
            Self::Wifi => "wifi",
            Self::Address => "address",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "gov_id" => Ok(Self::GovId),
            "passport" => Ok(Self::Passport),
            "driver_license" => Ok(Self::DriverLicense),
            "wifi" => Ok(Self::Wifi),
            "address" => Ok(Self::Address),
            other => Err(VaultError::Validation(format!(
                "unsupported identity kind '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IdentityPayload {
    GovId {
        full_name: String,
        id_type: String,
        id_number: String,
        issuing_country: String,
        issue_date: String,
        expiry_date: String,
        notes: String,
    },
    Passport {
        full_name: String,
        passport_number: String,
        nationality: String,
        date_of_birth: String,
        issue_date: String,
        expiry_date: String,
        issuing_authority: String,
        notes: String,
    },
    DriverLicense {
        full_name: String,
        license_number: String,
        class_code: String,
        state_or_region: String,
        issue_date: String,
        expiry_date: String,
        notes: String,
    },
    Wifi {
        ssid: String,
        security: String,
        password: String,
        #[zeroize(skip)]
        hidden: bool,
        router_admin_url: String,
        notes: String,
    },
    Address {
        full_name: String,
        company: String,
        line1: String,
        line2: String,
        city: String,
        state: String,
        postal_code: String,
        country: String,
        phone: String,
        email: String,
        notes: String,
    },
}

impl IdentityPayload {
    pub fn kind(&self) -> IdentityKind {
        match self {
            Self::GovId { .. } => IdentityKind::GovId,
            Self::Passport { .. } => IdentityKind::Passport,
            Self::DriverLicense { .. } => IdentityKind::DriverLicense,
            Self::Wifi { .. } => IdentityKind::Wifi,
            Self::Address { .. } => IdentityKind::Address,
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Wifi { ssid, security, .. } => {
                if ssid.trim().is_empty() {
                    return Err(VaultError::Validation("Wi-Fi SSID cannot be empty".into()));
                }
                let sec = security.trim();
                if !matches!(sec, "WPA" | "WPA2" | "WPA3" | "WEP" | "nopass") {
                    return Err(VaultError::Validation(format!(
                        "unsupported Wi-Fi security type '{sec}' (expected WPA, WPA2, WPA3, WEP, or nopass)"
                    )));
                }
            }
            Self::GovId {
                full_name,
                id_number,
                ..
            } => {
                if full_name.trim().is_empty() && id_number.trim().is_empty() {
                    return Err(VaultError::Validation(
                        "Gov ID requires a holder name or document number".into(),
                    ));
                }
            }
            Self::Passport {
                full_name,
                passport_number,
                ..
            } => {
                if full_name.trim().is_empty() && passport_number.trim().is_empty() {
                    return Err(VaultError::Validation(
                        "Passport requires a holder name or passport number".into(),
                    ));
                }
            }
            Self::DriverLicense {
                full_name,
                license_number,
                ..
            } => {
                if full_name.trim().is_empty() && license_number.trim().is_empty() {
                    return Err(VaultError::Validation(
                        "Driver license requires a holder name or license number".into(),
                    ));
                }
            }
            Self::Address {
                full_name, line1, ..
            } => {
                if full_name.trim().is_empty() && line1.trim().is_empty() {
                    return Err(VaultError::Validation(
                        "Address requires a recipient name or street line".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn subtitle(&self) -> String {
        match self {
            Self::GovId {
                id_type,
                issuing_country,
                ..
            } => {
                let left = id_type.trim();
                let right = issuing_country.trim();
                match (left.is_empty(), right.is_empty()) {
                    (false, false) => format!("{left} · {right}"),
                    (false, true) => left.to_string(),
                    (true, false) => right.to_string(),
                    (true, true) => "Gov ID".to_string(),
                }
            }
            Self::Passport {
                full_name,
                nationality,
                ..
            } => {
                if nationality.trim().is_empty() {
                    full_name.trim().to_string()
                } else {
                    format!("{} · {}", full_name.trim(), nationality.trim())
                }
            }
            Self::DriverLicense {
                full_name,
                state_or_region,
                ..
            } => {
                if state_or_region.trim().is_empty() {
                    full_name.trim().to_string()
                } else {
                    format!("{} · {}", full_name.trim(), state_or_region.trim())
                }
            }
            Self::Wifi { ssid, security, .. } => format!("{ssid} ({security})"),
            Self::Address {
                city,
                country,
                full_name,
                ..
            } => {
                if !city.trim().is_empty() {
                    format!("{}, {}", city.trim(), country.trim())
                } else {
                    full_name.trim().to_string()
                }
            }
        }
    }

    /// Resolve a specific payload field by snake_case key (used by clipboard copy & `nk://identities/...`).
    pub fn get_field(&self, field: &str) -> Option<&str> {
        let key = field.trim().to_ascii_lowercase();
        match self {
            Self::GovId {
                full_name,
                id_type,
                id_number,
                issuing_country,
                issue_date,
                expiry_date,
                notes,
            } => match key.as_str() {
                "full_name" => Some(full_name),
                "id_type" => Some(id_type),
                "id_number" | "document_number" | "number" => Some(id_number),
                "issuing_country" | "country" => Some(issuing_country),
                "issue_date" => Some(issue_date),
                "expiry_date" => Some(expiry_date),
                "notes" => Some(notes),
                _ => None,
            },
            Self::Passport {
                full_name,
                passport_number,
                nationality,
                date_of_birth,
                issue_date,
                expiry_date,
                issuing_authority,
                notes,
            } => match key.as_str() {
                "full_name" => Some(full_name),
                "passport_number" | "document_number" | "number" => Some(passport_number),
                "nationality" => Some(nationality),
                "date_of_birth" | "dob" => Some(date_of_birth),
                "issue_date" => Some(issue_date),
                "expiry_date" => Some(expiry_date),
                "issuing_authority" => Some(issuing_authority),
                "notes" => Some(notes),
                _ => None,
            },
            Self::DriverLicense {
                full_name,
                license_number,
                class_code,
                state_or_region,
                issue_date,
                expiry_date,
                notes,
            } => match key.as_str() {
                "full_name" => Some(full_name),
                "license_number" | "document_number" | "number" => Some(license_number),
                "class_code" => Some(class_code),
                "state_or_region" | "state" => Some(state_or_region),
                "issue_date" => Some(issue_date),
                "expiry_date" => Some(expiry_date),
                "notes" => Some(notes),
                _ => None,
            },
            Self::Wifi {
                ssid,
                security,
                password,
                router_admin_url,
                notes,
                ..
            } => match key.as_str() {
                "ssid" => Some(ssid),
                "security" => Some(security),
                "password" | "ssid_password" => Some(password),
                "router_admin_url" | "url" => Some(router_admin_url),
                "notes" => Some(notes),
                _ => None,
            },
            Self::Address {
                full_name,
                company,
                line1,
                line2,
                city,
                state,
                postal_code,
                country,
                phone,
                email,
                notes,
            } => match key.as_str() {
                "full_name" => Some(full_name),
                "company" => Some(company),
                "line1" => Some(line1),
                "line2" => Some(line2),
                "city" => Some(city),
                "state" => Some(state),
                "postal_code" | "zip" => Some(postal_code),
                "country" => Some(country),
                "phone" => Some(phone),
                "email" => Some(email),
                "notes" => Some(notes),
                _ => None,
            },
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentitySummary {
    pub id: String,
    pub kind: IdentityKind,
    pub title: String,
    pub subtitle: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DecryptedIdentity {
    pub id: String,
    #[zeroize(skip)]
    pub kind: IdentityKind,
    pub title: String,
    pub subtitle: String,
    pub payload: IdentityPayload,
    pub created_at: String,
    pub updated_at: String,
}

fn identity_aad(col: &str, row_id: &str) -> Vec<u8> {
    format!("vault_identities:{col}:{row_id}:3").into_bytes()
}

pub fn save_identity(
    db: &Database,
    vault_dek: &[u8; 32],
    id: Option<&str>,
    title: &str,
    payload: &IdentityPayload,
    overwrite: bool,
) -> Result<String> {
    let title = title.trim();
    if title.is_empty() {
        return Err(VaultError::Validation(
            "identity title cannot be empty".into(),
        ));
    }
    payload.validate()?;
    let kind = payload.kind();
    let subtitle = payload.subtitle();
    let payload_json =
        Zeroizing::new(serde_json::to_string(payload).map_err(|e| {
            VaultError::Storage(format!("failed to serialize identity payload: {e}"))
        })?);
    let blind_idx = compute_blind_index(vault_dek, CTX_VAULT_IDENTITY, title)?;

    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;

    let existing_by_title: Option<String> = tx
        .query_row(
            "SELECT id FROM vault_identities WHERE title_blind_idx = ?1",
            [&blind_idx],
            |r| r.get(0),
        )
        .optional()?;

    let (row_id, is_update) = match id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(target_id) => {
            if let Some(ref conflict_id) = existing_by_title
                && conflict_id != target_id
            {
                return Err(VaultError::DuplicateEntry(title.to_string()));
            }
            (target_id.to_string(), true)
        }
        None => {
            if let Some(existing_id) = existing_by_title {
                if !overwrite {
                    return Err(VaultError::DuplicateEntry(title.to_string()));
                }
                (existing_id, true)
            } else {
                (Uuid::new_v4().to_string(), false)
            }
        }
    };

    let enc_title = encrypt_v3_field_b64(
        title,
        vault_dek,
        CTX_VAULT_IDENTITY,
        &identity_aad("title", &row_id),
    )?;
    let enc_subtitle = encrypt_v3_field_b64(
        &subtitle,
        vault_dek,
        CTX_VAULT_IDENTITY,
        &identity_aad("subtitle", &row_id),
    )?;
    let enc_payload_json = encrypt_v3_field_b64(
        &payload_json,
        vault_dek,
        CTX_VAULT_IDENTITY,
        &identity_aad("payload_json", &row_id),
    )?;

    let is_v3 = crate::sync_delta::is_v3_conn(&tx);
    if is_update {
        let affected = if is_v3 {
            let hlc = crate::sync_delta::fallback_hlc_now();
            tx.execute(
                "UPDATE vault_identities
                 SET kind = ?1, enc_title = ?2, title_blind_idx = ?3, enc_subtitle = ?4,
                     enc_payload_json = ?5, crypto_version = 3, updated_at = CURRENT_TIMESTAMP,
                     base_hlc = updated_hlc, updated_hlc = ?6, sync_rev = sync_rev + 1
                 WHERE id = ?7",
                params![
                    kind.as_str(),
                    enc_title,
                    blind_idx,
                    enc_subtitle,
                    enc_payload_json,
                    hlc,
                    row_id
                ],
            )?
        } else {
            tx.execute(
                "UPDATE vault_identities
                 SET kind = ?1, enc_title = ?2, title_blind_idx = ?3, enc_subtitle = ?4,
                     enc_payload_json = ?5, crypto_version = 3, updated_at = CURRENT_TIMESTAMP
                 WHERE id = ?6",
                params![
                    kind.as_str(),
                    enc_title,
                    blind_idx,
                    enc_subtitle,
                    enc_payload_json,
                    row_id
                ],
            )?
        };
        if affected == 0 {
            return Err(VaultError::NotFound(format!(
                "identity id={row_id} not found"
            )));
        }
    } else if is_v3 {
        let hlc = crate::sync_delta::fallback_hlc_now();
        tx.execute(
            "INSERT INTO vault_identities (
                id, sync_uuid, kind, enc_title, title_blind_idx, enc_subtitle, enc_payload_json,
                crypto_version, created_at, updated_at, updated_hlc, sync_rev
             ) VALUES (?1, ?1, ?2, ?3, ?4, ?5, ?6, 3, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, ?7, 1)",
            params![
                row_id,
                kind.as_str(),
                enc_title,
                blind_idx,
                enc_subtitle,
                enc_payload_json,
                hlc
            ],
        )?;
    } else {
        tx.execute(
            "INSERT INTO vault_identities (
                id, kind, enc_title, title_blind_idx, enc_subtitle, enc_payload_json,
                crypto_version, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 3, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)",
            params![
                row_id,
                kind.as_str(),
                enc_title,
                blind_idx,
                enc_subtitle,
                enc_payload_json
            ],
        )?;
    }

    tx.commit()?;
    Ok(row_id)
}

pub fn list_identity_summaries(
    db: &Database,
    vault_dek: &[u8; 32],
) -> Result<Vec<IdentitySummary>> {
    let conn = db.lock_conn()?;
    let mut stmt = conn.prepare(
        "SELECT id, kind, enc_title, enc_subtitle, updated_at
         FROM vault_identities
         ORDER BY created_at DESC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
        ))
    })?;

    let mut out = Vec::new();
    for row in rows {
        let (id, kind_raw, enc_title, enc_subtitle, updated_at) = row?;
        let kind = IdentityKind::parse(&kind_raw)?;
        let title = decrypt_v3_field_b64(
            &enc_title,
            vault_dek,
            CTX_VAULT_IDENTITY,
            &identity_aad("title", &id),
        )
        .map(|z| z.to_string())
        .unwrap_or_else(|_| "<Encrypted Identity>".into());
        let subtitle = decrypt_v3_field_b64(
            &enc_subtitle,
            vault_dek,
            CTX_VAULT_IDENTITY,
            &identity_aad("subtitle", &id),
        )
        .map(|z| z.to_string())
        .unwrap_or_default();
        out.push(IdentitySummary {
            id,
            kind,
            title,
            subtitle,
            updated_at,
        });
    }
    out.sort_by_key(|i| i.title.to_lowercase());
    Ok(out)
}

pub fn get_decrypted_identity(
    db: &Database,
    vault_dek: &[u8; 32],
    id: &str,
) -> Result<DecryptedIdentity> {
    let conn = db.lock_conn()?;
    let row = conn
        .query_row(
            "SELECT kind, enc_title, enc_subtitle, enc_payload_json, created_at, updated_at
             FROM vault_identities WHERE id = ?1",
            [id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| VaultError::NotFound(format!("identity id={id} not found")))?;

    let (kind_raw, enc_title, enc_subtitle, enc_payload_json, created_at, updated_at) = row;
    let kind = IdentityKind::parse(&kind_raw)?;
    let title = decrypt_v3_field_b64(
        &enc_title,
        vault_dek,
        CTX_VAULT_IDENTITY,
        &identity_aad("title", id),
    )?
    .to_string();
    let subtitle = decrypt_v3_field_b64(
        &enc_subtitle,
        vault_dek,
        CTX_VAULT_IDENTITY,
        &identity_aad("subtitle", id),
    )?
    .to_string();
    let json = decrypt_v3_field_b64(
        &enc_payload_json,
        vault_dek,
        CTX_VAULT_IDENTITY,
        &identity_aad("payload_json", id),
    )?;
    let payload: IdentityPayload = serde_json::from_str(&json).map_err(|e| {
        VaultError::Storage(format!("corrupted identity payload JSON for {id}: {e}"))
    })?;

    Ok(DecryptedIdentity {
        id: id.to_string(),
        kind,
        title,
        subtitle,
        payload,
        created_at,
        updated_at,
    })
}

pub fn delete_identity(db: &Database, id: &str) -> Result<bool> {
    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;
    delete_custom_fields_on_tx(&tx, ParentKind::Identity, id)?;
    let affected = tx.execute("DELETE FROM vault_identities WHERE id = ?1", [id])?;
    tx.commit()?;
    Ok(affected > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custom_fields::{
        CustomFieldInput, CustomFieldType, list_custom_fields, replace_custom_fields,
    };
    use tempfile::TempDir;

    #[test]
    fn identities_crud_validation_lookup_and_cascade_delete() {
        let dir = TempDir::new().unwrap();
        let db = Database::open(dir.path().join("id_vault.db")).unwrap();
        let dek = [0x61u8; 32];

        let wifi_id = save_identity(
            &db,
            &dek,
            None,
            "Studio Fiber Wi-Fi",
            &IdentityPayload::Wifi {
                ssid: "Studio_5G".into(),
                security: "WPA3".into(),
                password: "WifiSecret#2026".into(),
                hidden: true,
                router_admin_url: "http://192.168.1.1".into(),
                notes: "Mesh router".into(),
            },
            false,
        )
        .unwrap();

        let id_card = save_identity(
            &db,
            &dek,
            None,
            "Passport India",
            &IdentityPayload::Passport {
                full_name: "Aarav Sharma".into(),
                passport_number: "Z1234567".into(),
                nationality: "IND".into(),
                date_of_birth: "1996-04-12".into(),
                issue_date: "2022-01-10".into(),
                expiry_date: "2032-01-09".into(),
                issuing_authority: "RPO Delhi".into(),
                notes: "".into(),
            },
            false,
        )
        .unwrap();

        let summaries = list_identity_summaries(&db, &dek).unwrap();
        assert_eq!(summaries.len(), 2);

        let dec_wifi = get_decrypted_identity(&db, &dek, &wifi_id).unwrap();
        assert_eq!(
            dec_wifi.payload.get_field("ssid_password"),
            Some("WifiSecret#2026")
        );

        let dec_pass = get_decrypted_identity(&db, &dek, &id_card).unwrap();
        assert_eq!(
            dec_pass.payload.get_field("document_number"),
            Some("Z1234567")
        );

        replace_custom_fields(
            &db,
            &dek,
            ParentKind::Identity,
            &wifi_id,
            &[CustomFieldInput {
                label: "Guest VLAN".into(),
                value: Zeroizing::new("40".into()),
                field_type: CustomFieldType::Text,
            }],
        )
        .unwrap();
        assert!(delete_identity(&db, &wifi_id).unwrap());
        assert!(
            list_custom_fields(&db, &dek, ParentKind::Identity, &wifi_id)
                .unwrap()
                .is_empty()
        );
    }
}
