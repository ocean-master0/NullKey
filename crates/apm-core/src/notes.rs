use apm_crypto::aead::{decrypt_v3_field_b64, encrypt_v3_field_b64};
use apm_crypto::blind_index::compute_blind_index;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::db::Database;
use crate::error::{Result, VaultError};

pub(crate) const CTX_NOTE_TITLE: &[u8] = b"note-title";
const CTX_NOTE_CONTENT: &[u8] = b"note-content";

const AAD_NOTE_TITLE: &[u8] = b"secure_notes:title:3";
const AAD_NOTE_CONTENT: &[u8] = b"secure_notes:content:3";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NoteSummary {
    pub id: i64,
    pub title: String,
    pub quarantined: bool,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct DecryptedNote {
    pub id: i64,
    pub title: String,
    pub content: Zeroizing<String>,
    pub updated_at: String,
}

pub fn list_note_summaries(db: &Database, vault_dek: &[u8; 32]) -> Result<Vec<NoteSummary>> {
    let conn = db.lock_conn()?;
    let mut stmt = conn.prepare(
        "SELECT id, title, crypto_version, updated_at FROM secure_notes ORDER BY id ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;

    let mut out = Vec::new();
    for row in rows {
        let (id, enc_title, crypto_ver, updated_at) = row?;
        let title = decrypt_v3_field_b64(&enc_title, vault_dek, CTX_NOTE_TITLE, AAD_NOTE_TITLE)
            .map(|z| z.to_string())
            .unwrap_or_else(|_| format!("<Encrypted Note #{id}>"));
        out.push(NoteSummary {
            id,
            title,
            quarantined: crypto_ver == 0,
            updated_at,
        });
    }
    out.sort_by_key(|a| a.title.to_lowercase());
    Ok(out)
}

pub fn get_decrypted_note(db: &Database, vault_dek: &[u8; 32], id: i64) -> Result<DecryptedNote> {
    let conn = db.lock_conn()?;
    let row = conn
        .query_row(
            "SELECT title, content, crypto_version, updated_at FROM secure_notes WHERE id = ?1",
            [id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| VaultError::NotFound(format!("note id={id} not found")))?;

    let (enc_title, enc_content, crypto_ver, updated_at) = row;
    if crypto_ver == 0 {
        return Err(VaultError::Storage(
            "this note is quarantined due to unreadable V1 ciphertext".into(),
        ));
    }

    let title =
        decrypt_v3_field_b64(&enc_title, vault_dek, CTX_NOTE_TITLE, AAD_NOTE_TITLE)?.to_string();
    let content = if enc_content.is_empty() {
        Zeroizing::new(String::new())
    } else {
        decrypt_v3_field_b64(&enc_content, vault_dek, CTX_NOTE_CONTENT, AAD_NOTE_CONTENT)?
    };

    Ok(DecryptedNote {
        id,
        title,
        content,
        updated_at,
    })
}

pub(crate) fn save_note_on_tx(
    tx: &rusqlite::Transaction<'_>,
    vault_dek: &[u8; 32],
    title: &str,
    content: &str,
    overwrite: bool,
) -> Result<i64> {
    let title = title.trim();
    if title.is_empty() {
        return Err(VaultError::Validation("note title cannot be empty".into()));
    }

    let blind_idx = compute_blind_index(vault_dek, CTX_NOTE_TITLE, title)?;
    let enc_title = encrypt_v3_field_b64(title, vault_dek, CTX_NOTE_TITLE, AAD_NOTE_TITLE)?;
    let enc_content = if content.is_empty() {
        String::new()
    } else {
        encrypt_v3_field_b64(content, vault_dek, CTX_NOTE_CONTENT, AAD_NOTE_CONTENT)?
    };

    let is_v3 = crate::sync_delta::is_v3_conn(tx);
    let existing: Option<i64> = if is_v3 {
        tx.query_row(
            "SELECT id FROM secure_notes WHERE title_blind_idx = ?1 AND deleted_at_hlc IS NULL",
            [&blind_idx],
            |r| r.get(0),
        )
        .optional()?
    } else {
        tx.query_row(
            "SELECT id FROM secure_notes WHERE title_blind_idx = ?1",
            [&blind_idx],
            |r| r.get(0),
        )
        .optional()?
    };

    let row_id = if let Some(id) = existing {
        if !overwrite {
            return Err(VaultError::DuplicateEntry(title.to_string()));
        }
        if is_v3 {
            let hlc = crate::sync_delta::fallback_hlc_now();
            tx.execute(
                "UPDATE secure_notes
                 SET title = ?1, content = ?2, crypto_version = 3, updated_at = CURRENT_TIMESTAMP,
                     base_hlc = updated_hlc, updated_hlc = ?3, sync_rev = sync_rev + 1
                 WHERE id = ?4",
                params![enc_title, enc_content, hlc, id],
            )?;
        } else {
            tx.execute(
                "UPDATE secure_notes
                 SET title = ?1, content = ?2, crypto_version = 3, updated_at = CURRENT_TIMESTAMP
                 WHERE id = ?3",
                params![enc_title, enc_content, id],
            )?;
        }
        id
    } else if is_v3 {
        let sync_uuid = uuid::Uuid::new_v4().to_string();
        let hlc = crate::sync_delta::fallback_hlc_now();
        tx.execute(
            "INSERT INTO secure_notes (sync_uuid, title, title_blind_idx, content, crypto_version, updated_at, updated_hlc, sync_rev)
             VALUES (?1, ?2, ?3, ?4, 3, CURRENT_TIMESTAMP, ?5, 1)",
            params![sync_uuid, enc_title, blind_idx, enc_content, hlc],
        )?;
        tx.last_insert_rowid()
    } else {
        tx.execute(
            "INSERT INTO secure_notes (title, title_blind_idx, content, crypto_version, updated_at)
             VALUES (?1, ?2, ?3, 3, CURRENT_TIMESTAMP)",
            params![enc_title, blind_idx, enc_content],
        )?;
        tx.last_insert_rowid()
    };
    Ok(row_id)
}

pub fn save_note(
    db: &Database,
    vault_dek: &[u8; 32],
    title: &str,
    content: &str,
    overwrite: bool,
) -> Result<i64> {
    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;
    let row_id = save_note_on_tx(&tx, vault_dek, title, content, overwrite)?;
    tx.commit()?;
    Ok(row_id)
}

/// Update an existing note row by primary key `id` (supports renaming title cleanly).
pub fn update_note_by_id(
    db: &Database,
    vault_dek: &[u8; 32],
    id: i64,
    title: &str,
    content: &str,
) -> Result<()> {
    let title = title.trim();
    if title.is_empty() {
        return Err(VaultError::Validation("note title cannot be empty".into()));
    }

    let blind_idx = compute_blind_index(vault_dek, CTX_NOTE_TITLE, title)?;
    let enc_title = encrypt_v3_field_b64(title, vault_dek, CTX_NOTE_TITLE, AAD_NOTE_TITLE)?;
    let enc_content = if content.is_empty() {
        String::new()
    } else {
        encrypt_v3_field_b64(content, vault_dek, CTX_NOTE_CONTENT, AAD_NOTE_CONTENT)?
    };

    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;

    let is_v3 = crate::sync_delta::is_v3_conn(&tx);
    let conflict: Option<i64> = if is_v3 {
        tx.query_row(
            "SELECT id FROM secure_notes WHERE title_blind_idx = ?1 AND id != ?2 AND deleted_at_hlc IS NULL",
            params![blind_idx, id],
            |r| r.get(0),
        )
        .optional()?
    } else {
        tx.query_row(
            "SELECT id FROM secure_notes WHERE title_blind_idx = ?1 AND id != ?2",
            params![blind_idx, id],
            |r| r.get(0),
        )
        .optional()?
    };
    if conflict.is_some() {
        return Err(VaultError::DuplicateEntry(title.to_string()));
    }

    let affected = if is_v3 {
        let hlc = crate::sync_delta::fallback_hlc_now();
        tx.execute(
            "UPDATE secure_notes
             SET title = ?1, title_blind_idx = ?2, content = ?3, crypto_version = 3,
                 updated_at = CURRENT_TIMESTAMP,
                 base_hlc = updated_hlc, updated_hlc = ?4, sync_rev = sync_rev + 1
             WHERE id = ?5",
            params![enc_title, blind_idx, enc_content, hlc, id],
        )?
    } else {
        tx.execute(
            "UPDATE secure_notes
             SET title = ?1, title_blind_idx = ?2, content = ?3, crypto_version = 3, updated_at = CURRENT_TIMESTAMP
             WHERE id = ?4",
            params![enc_title, blind_idx, enc_content, id],
        )?
    };
    if affected == 0 {
        return Err(VaultError::NotFound(format!("note id={id} not found")));
    }
    tx.commit()?;
    Ok(())
}

pub fn delete_note(db: &Database, id: i64) -> Result<bool> {
    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;
    crate::custom_fields::delete_custom_fields_on_tx(
        &tx,
        crate::custom_fields::ParentKind::Note,
        &id.to_string(),
    )?;
    let affected = tx.execute("DELETE FROM secure_notes WHERE id = ?1", [id])?;
    tx.commit()?;
    Ok(affected > 0)
}
