//! Per-entry Custom Key-Value & Hidden Fields (`Spec 30`).
//!
//! Stores unlimited ordered fields attached to any `password`, `note`, `card`, or `identity`
//! entry, with `0x03` randomized AEAD bound to `(parent_kind, parent_id, column)`.

use apm_crypto::aead::domains::CTX_CUSTOM_FIELDS;
use apm_crypto::aead::{decrypt_v3_field_b64, encrypt_v3_field_b64};
use rusqlite::{Transaction, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::db::Database;
use crate::error::{Result, VaultError};

const MAX_CUSTOM_FIELDS_PER_ENTRY: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParentKind {
    Password,
    Note,
    Card,
    Identity,
}

impl ParentKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Note => "note",
            Self::Card => "card",
            Self::Identity => "identity",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "password" | "passwords" => Ok(Self::Password),
            "note" | "notes" => Ok(Self::Note),
            "card" | "cards" => Ok(Self::Card),
            "identity" | "identities" => Ok(Self::Identity),
            other => Err(VaultError::Validation(format!(
                "unsupported custom field parent kind '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CustomFieldType {
    Text,
    Hidden,
    Totp,
    Date,
    Url,
}

impl CustomFieldType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Hidden => "hidden",
            Self::Totp => "totp",
            Self::Date => "date",
            Self::Url => "url",
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "text" => Ok(Self::Text),
            "hidden" => Ok(Self::Hidden),
            "totp" => Ok(Self::Totp),
            "date" => Ok(Self::Date),
            "url" => Ok(Self::Url),
            other => Err(VaultError::Validation(format!(
                "unsupported custom field type '{other}'"
            ))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct CustomFieldInput {
    pub label: String,
    pub value: Zeroizing<String>,
    pub field_type: CustomFieldType,
}

#[derive(Debug, Clone)]
pub struct DecryptedCustomField {
    pub id: String,
    pub seq: usize,
    pub label: String,
    pub field_type: CustomFieldType,
    pub value: Zeroizing<String>,
}

fn field_aad(parent_kind: ParentKind, parent_id: &str, col: &str) -> Vec<u8> {
    format!("custom_fields:{}:{parent_id}:{col}:3", parent_kind.as_str()).into_bytes()
}

/// Replace all custom fields for `(parent_kind, parent_id)` inside an active SQLite transaction.
pub fn replace_custom_fields_on_tx(
    tx: &Transaction<'_>,
    vault_dek: &[u8; 32],
    parent_kind: ParentKind,
    parent_id: &str,
    fields: &[CustomFieldInput],
) -> Result<()> {
    if fields.len() > MAX_CUSTOM_FIELDS_PER_ENTRY {
        return Err(VaultError::Validation(format!(
            "cannot store more than {MAX_CUSTOM_FIELDS_PER_ENTRY} custom fields on one entry"
        )));
    }
    let pk = parent_kind.as_str();
    tx.execute(
        "DELETE FROM entry_custom_fields WHERE parent_kind = ?1 AND parent_id = ?2",
        params![pk, parent_id],
    )?;

    let aad_label = field_aad(parent_kind, parent_id, "label");
    let aad_value = field_aad(parent_kind, parent_id, "value");

    for (seq, field) in fields.iter().enumerate() {
        let label = field.label.trim();
        if label.is_empty() {
            return Err(VaultError::Validation(
                "custom field label cannot be empty".into(),
            ));
        }
        let enc_label = encrypt_v3_field_b64(label, vault_dek, CTX_CUSTOM_FIELDS, &aad_label)?;
        let enc_value = encrypt_v3_field_b64(
            field.value.as_str(),
            vault_dek,
            CTX_CUSTOM_FIELDS,
            &aad_value,
        )?;
        let id = Uuid::new_v4().to_string();
        tx.execute(
            "INSERT INTO entry_custom_fields (
                id, parent_kind, parent_id, seq, field_type, enc_label, enc_value,
                crypto_version, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 3, CURRENT_TIMESTAMP)",
            params![
                id,
                pk,
                parent_id,
                seq as i64,
                field.field_type.as_str(),
                enc_label,
                enc_value
            ],
        )?;
    }
    Ok(())
}

pub fn replace_custom_fields(
    db: &Database,
    vault_dek: &[u8; 32],
    parent_kind: ParentKind,
    parent_id: &str,
    fields: &[CustomFieldInput],
) -> Result<()> {
    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;
    replace_custom_fields_on_tx(&tx, vault_dek, parent_kind, parent_id, fields)?;
    tx.commit()?;
    Ok(())
}

pub fn delete_custom_fields_on_tx(
    tx: &Transaction<'_>,
    parent_kind: ParentKind,
    parent_id: &str,
) -> Result<()> {
    tx.execute(
        "DELETE FROM entry_custom_fields WHERE parent_kind = ?1 AND parent_id = ?2",
        params![parent_kind.as_str(), parent_id],
    )?;
    Ok(())
}

pub fn list_custom_fields(
    db: &Database,
    vault_dek: &[u8; 32],
    parent_kind: ParentKind,
    parent_id: &str,
) -> Result<Vec<DecryptedCustomField>> {
    let conn = db.lock_conn()?;
    let mut stmt = conn.prepare(
        "SELECT id, seq, field_type, enc_label, enc_value
         FROM entry_custom_fields
         WHERE parent_kind = ?1 AND parent_id = ?2
         ORDER BY seq ASC",
    )?;
    let rows = stmt.query_map(params![parent_kind.as_str(), parent_id], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
        ))
    })?;

    let aad_label = field_aad(parent_kind, parent_id, "label");
    let aad_value = field_aad(parent_kind, parent_id, "value");

    let mut out = Vec::new();
    for row in rows {
        let (id, seq, raw_type, enc_label, enc_value) = row?;
        let label = decrypt_v3_field_b64(&enc_label, vault_dek, CTX_CUSTOM_FIELDS, &aad_label)?;
        let value = decrypt_v3_field_b64(&enc_value, vault_dek, CTX_CUSTOM_FIELDS, &aad_value)?;
        let field_type = CustomFieldType::parse(&raw_type)?;
        out.push(DecryptedCustomField {
            id,
            seq: seq.max(0) as usize,
            label: label.to_string(),
            field_type,
            value,
        });
    }
    Ok(out)
}

/// Export helper: returns all custom fields grouped cleanly across every parent entry.
pub fn list_all_custom_fields(
    db: &Database,
    vault_dek: &[u8; 32],
) -> Result<Vec<(ParentKind, String, DecryptedCustomField)>> {
    let conn = db.lock_conn()?;
    let mut stmt = conn.prepare(
        "SELECT parent_kind, parent_id, id, seq, field_type, enc_label, enc_value
         FROM entry_custom_fields
         ORDER BY parent_kind ASC, parent_id ASC, seq ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
        ))
    })?;

    let mut out = Vec::new();
    for row in rows {
        let (pk_raw, parent_id, id, seq, raw_type, enc_label, enc_value) = row?;
        let parent_kind = ParentKind::parse(&pk_raw)?;
        let aad_label = field_aad(parent_kind, &parent_id, "label");
        let aad_value = field_aad(parent_kind, &parent_id, "value");
        let label = decrypt_v3_field_b64(&enc_label, vault_dek, CTX_CUSTOM_FIELDS, &aad_label)?;
        let value = decrypt_v3_field_b64(&enc_value, vault_dek, CTX_CUSTOM_FIELDS, &aad_value)?;
        let field_type = CustomFieldType::parse(&raw_type)?;
        out.push((
            parent_kind,
            parent_id,
            DecryptedCustomField {
                id,
                seq: seq.max(0) as usize,
                label: label.to_string(),
                field_type,
                value,
            },
        ));
    }
    Ok(out)
}

pub fn get_custom_field_by_label(
    db: &Database,
    vault_dek: &[u8; 32],
    parent_kind: ParentKind,
    parent_id: &str,
    label: &str,
) -> Result<Option<DecryptedCustomField>> {
    let target = label.trim();
    let fields = list_custom_fields(db, vault_dek, parent_kind, parent_id)?;
    Ok(fields
        .into_iter()
        .find(|f| f.label.eq_ignore_ascii_case(target)))
}
