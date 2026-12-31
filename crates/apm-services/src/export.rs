#[cfg(feature = "desktop-full")]
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
#[cfg(feature = "desktop-full")]
use std::sync::Arc;

use apm_core::auth::VaultSession;
use apm_core::backup_codes::{list_backup_codes, list_backup_platforms};
use apm_core::cards::{get_decrypted_card, list_card_summaries};
use apm_core::custom_fields::list_all_custom_fields;
use apm_core::fs_security::{replace_file_safely, restrict_file_to_owner};
use apm_core::identities::{IdentityPayload, get_decrypted_identity, list_identity_summaries};
use apm_core::logging::{log_security_event, log_sensitive_operation};
use apm_core::notes::{get_decrypted_note, list_note_summaries};
use apm_core::passwords::{get_decrypted_password, list_password_summaries};
use apm_crypto::UnlockedVaultKeys;
use apm_crypto::envelope::{
    PQ_ENVELOPE_VERSION_BYTE, PQ_FILE_MAGIC, decrypt_pq_file, encrypt_pq_file, open_pq_envelope,
    seal_pq_envelope,
};
use apm_crypto::legacy::decrypt_v1_file;
#[cfg(feature = "desktop-full")]
use apm_crypto::memlock::random_bytes;
use chrono::Utc;
#[cfg(feature = "desktop-full")]
use lopdf::content::{Content, Operation};
#[cfg(feature = "desktop-full")]
use lopdf::encryption::crypt_filters::{Aes256CryptFilter, CryptFilter};
#[cfg(feature = "desktop-full")]
use lopdf::encryption::{EncryptionState, EncryptionVersion, Permissions};
#[cfg(feature = "desktop-full")]
use lopdf::xref::XrefType;
#[cfg(feature = "desktop-full")]
use lopdf::{Document, LoadOptions, Object, Stream, dictionary};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Result, ServiceError};
use crate::site_totp::to_otpauth_uri;

const PQVAULT_AAD: &[u8] = b"apm/v3/pqvault-export";
const MAX_EXPORT_PREVIEW_BYTES: u64 = 50 * 1024 * 1024;
#[cfg(feature = "desktop-full")]
const A4_WIDTH_PT: f64 = 595.28;
#[cfg(feature = "desktop-full")]
const A4_HEIGHT_PT: f64 = 841.89;
#[cfg(feature = "desktop-full")]
const PDF_MARGIN_PT: f64 = 36.0;

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ExportPasswordRow {
    pub website: String,
    pub username: String,
    pub password: String,
    pub notes: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_uri: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ExportNoteRow {
    pub title: String,
    pub content: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ExportBackupCodeEntry {
    pub code: String,
    pub is_used: bool,
    pub used_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ExportBackupPlatformRow {
    pub platform_name: String,
    pub codes: Vec<ExportBackupCodeEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ExportCardRow {
    pub title: String,
    pub brand: String,
    pub cardholder: String,
    pub number: String,
    pub exp_month: String,
    pub exp_year: String,
    pub cvv: String,
    pub pin: String,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ExportIdentityRow {
    pub title: String,
    pub subtitle: String,
    pub payload: IdentityPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ExportCustomFieldRow {
    pub parent_kind: String,
    pub parent_id: String,
    pub label: String,
    pub field_type: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PqVaultArchive {
    pub format: String,
    pub exported_at: String,
    pub pq_fingerprint: String,
    pub passwords: Vec<ExportPasswordRow>,
    pub notes: Vec<ExportNoteRow>,
    #[serde(default)]
    pub backup_codes: Vec<ExportBackupPlatformRow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cards: Vec<ExportCardRow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identities: Vec<ExportIdentityRow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_fields: Vec<ExportCustomFieldRow>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportTargetFormat {
    EncryptedTxt,
    EncryptedPdf,
    PqVault,
}

#[derive(Debug, Clone)]
pub enum ExportScope {
    All,
    SelectedIds(Vec<i64>),
}

#[derive(Debug, Clone, Default)]
pub enum CategoryScope<T> {
    All,
    #[default]
    None,
    Selected(Vec<T>),
}

#[derive(Debug, Clone, Default)]
pub struct VaultExportFilter {
    pub passwords: CategoryScope<i64>,
    pub notes: CategoryScope<i64>,
    pub backup_platforms: CategoryScope<String>,
    pub cards: CategoryScope<String>,
    pub identities: CategoryScope<String>,
}

/// Gate sensitive export actions behind an active Master Password verification.
pub fn verify_export_gate(session: &VaultSession, master_password: &str) -> Result<()> {
    if !session.verify_master_password(master_password)? {
        log_security_event("Export Master Password Gate Failed", &[]);
        return Err(ServiceError::Authentication(
            "incorrect master password for export".into(),
        ));
    }
    Ok(())
}

/// Collect decrypted non-quarantined password rows from an unlocked session.
pub fn collect_export_passwords(
    session: &VaultSession,
    scope: &ExportScope,
) -> Result<Vec<ExportPasswordRow>> {
    let dek = session.dek();
    let summaries = list_password_summaries(&session.db, dek)?;
    let mut rows = Vec::new();
    for s in summaries {
        if s.quarantined {
            continue;
        }
        if let ExportScope::SelectedIds(ids) = scope
            && !ids.contains(&s.id)
        {
            continue;
        }
        let entry = get_decrypted_password(&session.db, dek, s.id)?;
        let totp_uri = entry
            .totp_config
            .as_deref()
            .and_then(|cfg| to_otpauth_uri(cfg, &entry.website, &entry.username).ok())
            .map(|u| u.to_string());
        rows.push(ExportPasswordRow {
            website: entry.website,
            username: entry.username,
            password: entry.password.to_string(),
            notes: entry.notes.to_string(),
            totp_uri,
        });
    }
    Ok(rows)
}

/// Collect decrypted non-quarantined secure note rows from an unlocked session.
pub fn collect_export_notes(
    session: &VaultSession,
    scope: &ExportScope,
) -> Result<Vec<ExportNoteRow>> {
    let dek = session.dek();
    let summaries = list_note_summaries(&session.db, dek)?;
    let mut rows = Vec::new();
    for s in summaries {
        if s.quarantined {
            continue;
        }
        if let ExportScope::SelectedIds(ids) = scope
            && !ids.contains(&s.id)
        {
            continue;
        }
        let note = get_decrypted_note(&session.db, dek, s.id)?;
        rows.push(ExportNoteRow {
            title: note.title,
            content: note.content.to_string(),
            updated_at: note.updated_at,
        });
    }
    Ok(rows)
}

/// Collect decrypted backup code platforms from an unlocked session.
pub fn collect_export_backup_codes(
    session: &VaultSession,
    scope: &CategoryScope<String>,
) -> Result<Vec<ExportBackupPlatformRow>> {
    if matches!(scope, CategoryScope::None) {
        return Ok(Vec::new());
    }
    let dek = session.dek();
    let platforms = list_backup_platforms(&session.db)?;
    let mut out = Vec::new();
    for p in platforms {
        if let CategoryScope::Selected(ids) = scope
            && !ids.contains(&p.platform_id)
        {
            continue;
        }
        let codes = list_backup_codes(&session.db, dek, &p.platform_id)?;
        out.push(ExportBackupPlatformRow {
            platform_name: p.platform_name,
            codes: codes
                .into_iter()
                .map(|c| ExportBackupCodeEntry {
                    code: c.code.clone(),
                    is_used: c.is_used,
                    used_at: c.used_at.clone(),
                })
                .collect(),
        });
    }
    Ok(out)
}

pub fn collect_export_cards(
    session: &VaultSession,
    scope: &CategoryScope<String>,
) -> Result<Vec<ExportCardRow>> {
    if matches!(scope, CategoryScope::None) {
        return Ok(Vec::new());
    }
    let dek = session.dek();
    let summaries = list_card_summaries(&session.db, dek)?;
    let mut out = Vec::new();
    for s in summaries {
        if let CategoryScope::Selected(ids) = scope
            && !ids.contains(&s.id)
        {
            continue;
        }
        let dec = get_decrypted_card(&session.db, dek, &s.id)?;
        out.push(ExportCardRow {
            title: dec.title,
            brand: dec.brand,
            cardholder: dec.cardholder,
            number: dec.number.to_string(),
            exp_month: dec.exp_month,
            exp_year: dec.exp_year,
            cvv: dec.cvv.to_string(),
            pin: dec.pin.to_string(),
            notes: dec.notes.to_string(),
        });
    }
    Ok(out)
}

pub fn collect_export_identities(
    session: &VaultSession,
    scope: &CategoryScope<String>,
) -> Result<Vec<ExportIdentityRow>> {
    if matches!(scope, CategoryScope::None) {
        return Ok(Vec::new());
    }
    let dek = session.dek();
    let summaries = list_identity_summaries(&session.db, dek)?;
    let mut out = Vec::new();
    for s in summaries {
        if let CategoryScope::Selected(ids) = scope
            && !ids.contains(&s.id)
        {
            continue;
        }
        let dec = get_decrypted_identity(&session.db, dek, &s.id)?;
        out.push(ExportIdentityRow {
            title: dec.title.clone(),
            subtitle: dec.subtitle.clone(),
            payload: dec.payload.clone(),
        });
    }
    Ok(out)
}

pub fn collect_export_custom_fields(session: &VaultSession) -> Result<Vec<ExportCustomFieldRow>> {
    let rows = list_all_custom_fields(&session.db, session.dek())?;
    Ok(rows
        .into_iter()
        .map(|(pk, parent_id, field)| ExportCustomFieldRow {
            parent_kind: pk.as_str().to_string(),
            parent_id,
            label: field.label,
            field_type: field.field_type.as_str().to_string(),
            value: field.value.to_string(),
        })
        .collect())
}

/// Format passwords into human-readable V1-compatible export text inside `Zeroizing<String>`.
pub fn format_passwords_txt(rows: &[ExportPasswordRow]) -> Zeroizing<String> {
    let mut out =
        String::from("SECURE PASSWORD MANAGER EXPORT\n==============================\n\n");
    out.push_str(&format!(
        "Export Date: {}\n",
        Utc::now().format("%Y-%m-%d %H:%M:%S UTC")
    ));
    out.push_str(&format!("Total Passwords: {}\n\n", rows.len()));

    for row in rows {
        out.push_str(&format!("Website: {}\n", row.website));
        out.push_str(&format!("Username: {}\n", row.username));
        out.push_str(&format!("Password: {}\n", row.password));
        if !row.notes.is_empty() {
            out.push_str(&format!("Notes: {}\n", row.notes));
        }
        if let Some(ref totp) = row.totp_uri {
            out.push_str(&format!("2FA TOTP: {totp}\n"));
        }
        out.push_str("\n--------------------------------------------------\n\n");
    }
    out.push_str("\nThis file was encrypted using Post-Quantum APMPQ1 cryptography.\n");
    Zeroizing::new(out)
}

/// Format secure notes into human-readable export text inside `Zeroizing<String>`.
pub fn format_notes_txt(rows: &[ExportNoteRow]) -> Zeroizing<String> {
    let mut out = String::from("SECURE NOTES MANAGER EXPORT\n===========================\n\n");
    out.push_str(&format!(
        "Export Date: {}\n",
        Utc::now().format("%Y-%m-%d %H:%M:%S UTC")
    ));
    out.push_str(&format!("Total Notes: {}\n\n", rows.len()));

    for row in rows {
        out.push_str(&format!("Title: {}\n", row.title));
        out.push_str(&format!("Modified: {}\n", row.updated_at));
        out.push_str(&format!("Content:\n{}\n", row.content));
        out.push_str("\n--------------------------------------------------\n\n");
    }
    out.push_str("\nThis file was encrypted using Post-Quantum APMPQ1 cryptography.\n");
    Zeroizing::new(out)
}

/// Encrypt passwords text with `APMPQ1` (`Argon2id` + `XChaCha20-Poly1305`) completely in memory.
pub fn export_passwords_encrypted_txt_bytes(
    rows: &[ExportPasswordRow],
    export_password: &str,
) -> Result<Vec<u8>> {
    validate_export_password(export_password)?;
    let content = format_passwords_txt(rows);
    let encrypted = encrypt_pq_file(content.as_bytes(), export_password)?;
    log_sensitive_operation("Export Passwords Encrypted TXT", true, &[]);
    Ok(encrypted)
}

/// Encrypt notes text with `APMPQ1` (`Argon2id` + `XChaCha20-Poly1305`) completely in memory.
pub fn export_notes_encrypted_txt_bytes(
    rows: &[ExportNoteRow],
    export_password: &str,
) -> Result<Vec<u8>> {
    validate_export_password(export_password)?;
    let content = format_notes_txt(rows);
    let encrypted = encrypt_pq_file(content.as_bytes(), export_password)?;
    log_sensitive_operation("Export Notes Encrypted TXT", true, &[]);
    Ok(encrypted)
}

/// Render passwords into an AES-256 (`PDF 2.0 /V 5 /R 6`) password-protected A4 PDF in memory.
#[cfg(feature = "desktop-full")]
pub fn export_passwords_pdf_bytes(
    rows: &[ExportPasswordRow],
    pdf_password: &str,
) -> Result<Vec<u8>> {
    validate_export_password(pdf_password)?;
    let mut lines = Vec::new();
    lines.push((
        format!(
            "Export Date: {}  |  Total Passwords: {}",
            Utc::now().format("%Y-%m-%d %H:%M UTC"),
            rows.len()
        ),
        true,
    ));
    lines.push((String::new(), false));

    for (idx, row) in rows.iter().enumerate() {
        lines.push((format!("{}. {}", idx + 1, row.website), true));
        lines.extend(
            wrap_text(&format!("   Username: {}", row.username), 88)
                .into_iter()
                .map(|l| (l, false)),
        );
        lines.extend(
            wrap_text(&format!("   Password: {}", row.password), 88)
                .into_iter()
                .map(|l| (l, false)),
        );
        if !row.notes.is_empty() {
            for (nidx, note_line) in row.notes.lines().enumerate() {
                let prefix = if nidx == 0 {
                    "   Notes:    "
                } else {
                    "             "
                };
                lines.extend(
                    wrap_text(&format!("{prefix}{note_line}"), 88)
                        .into_iter()
                        .map(|l| (l, false)),
                );
            }
        }
        if let Some(ref totp) = row.totp_uri {
            lines.extend(
                wrap_text(&format!("   2FA TOTP: {totp}"), 88)
                    .into_iter()
                    .map(|l| (l, false)),
            );
        }
        lines.push((
            "   ------------------------------------------------------------------------------"
                .to_string(),
            false,
        ));
    }

    let bytes = build_encrypted_a4_pdf("NullKey — Passwords Export", &lines, pdf_password)?;
    log_sensitive_operation("Export Passwords AES-256 PDF", true, &[]);
    Ok(bytes)
}

/// Render secure notes into an AES-256 (`PDF 2.0 /V 5 /R 6`) password-protected A4 PDF in memory.
#[cfg(feature = "desktop-full")]
pub fn export_notes_pdf_bytes(rows: &[ExportNoteRow], pdf_password: &str) -> Result<Vec<u8>> {
    validate_export_password(pdf_password)?;
    let mut lines = Vec::new();
    lines.push((
        format!(
            "Export Date: {}  |  Total Notes: {}",
            Utc::now().format("%Y-%m-%d %H:%M UTC"),
            rows.len()
        ),
        true,
    ));
    lines.push((String::new(), false));

    for (idx, row) in rows.iter().enumerate() {
        lines.push((
            format!("{}. {} ({})", idx + 1, row.title, row.updated_at),
            true,
        ));
        for raw_line in row.content.lines() {
            lines.extend(
                wrap_text(&format!("   {raw_line}"), 88)
                    .into_iter()
                    .map(|l| (l, false)),
            );
        }
        lines.push((
            "   ------------------------------------------------------------------------------"
                .to_string(),
            false,
        ));
    }

    let bytes = build_encrypted_a4_pdf("NullKey — Secure Notes Export", &lines, pdf_password)?;
    log_sensitive_operation("Export Notes AES-256 PDF", true, &[]);
    Ok(bytes)
}

/// Format backup code platforms into readable export text inside `Zeroizing<String>`.
pub fn format_backup_codes_txt(rows: &[ExportBackupPlatformRow]) -> Zeroizing<String> {
    let mut out = String::from("2FA BACKUP CODES EXPORT\n=======================\n\n");
    out.push_str(&format!(
        "Export Date: {}\n",
        Utc::now().format("%Y-%m-%d %H:%M:%S UTC")
    ));
    out.push_str(&format!("Total Platforms: {}\n\n", rows.len()));

    for plat in rows {
        out.push_str(&format!("Platform: {}\n", plat.platform_name));
        for entry in &plat.codes {
            let status = if entry.is_used { "USED" } else { "AVAILABLE" };
            out.push_str(&format!("  - {} [{}]\n", entry.code, status));
        }
        out.push_str("\n--------------------------------------------------\n\n");
    }
    out.push_str("\nThis file was encrypted using Post-Quantum APMPQ1 cryptography.\n");
    Zeroizing::new(out)
}

fn format_cards_txt(rows: &[ExportCardRow]) -> Zeroizing<String> {
    let mut out = String::from("BANK & PAYMENT CARDS EXPORT\n===========================\n\n");
    for row in rows {
        out.push_str(&format!("Card Title: {} [{}]\n", row.title, row.brand));
        out.push_str(&format!("Cardholder: {}\n", row.cardholder));
        out.push_str(&format!("Number: {}\n", row.number));
        out.push_str(&format!("Expiry: {}/{}\n", row.exp_month, row.exp_year));
        if !row.cvv.is_empty() {
            out.push_str(&format!("CVV: {}\n", row.cvv));
        }
        if !row.pin.is_empty() {
            out.push_str(&format!("PIN: {}\n", row.pin));
        }
        if !row.notes.is_empty() {
            out.push_str(&format!("Notes: {}\n", row.notes));
        }
        out.push_str("\n--------------------------------------------------\n\n");
    }
    Zeroizing::new(out)
}

fn format_identities_txt(rows: &[ExportIdentityRow]) -> Zeroizing<String> {
    let mut out = String::from("IDENTITIES & WI-FI EXPORT\n=========================\n\n");
    for row in rows {
        out.push_str(&format!("Title: {} ({})\n", row.title, row.subtitle));
        if let Ok(pretty) = serde_json::to_string_pretty(&row.payload) {
            out.push_str(&pretty);
            out.push('\n');
        }
        out.push_str("\n--------------------------------------------------\n\n");
    }
    Zeroizing::new(out)
}

fn format_custom_fields_txt(rows: &[ExportCustomFieldRow]) -> Zeroizing<String> {
    let mut out = String::from("CUSTOM FIELDS EXPORT\n====================\n\n");
    for row in rows {
        out.push_str(&format!(
            "[{} #{}] {} ({}): {}\n",
            row.parent_kind, row.parent_id, row.label, row.field_type, row.value
        ));
    }
    out.push_str("\n--------------------------------------------------\n\n");
    Zeroizing::new(out)
}

fn format_combined_txt(
    passwords: &[ExportPasswordRow],
    notes: &[ExportNoteRow],
    backup_codes: &[ExportBackupPlatformRow],
    cards: &[ExportCardRow],
    identities: &[ExportIdentityRow],
    custom_fields: &[ExportCustomFieldRow],
) -> Zeroizing<String> {
    let mut parts: Vec<String> = Vec::new();
    if !passwords.is_empty() {
        parts.push(format_passwords_txt(passwords).to_string());
    }
    if !notes.is_empty() {
        parts.push(format_notes_txt(notes).to_string());
    }
    if !backup_codes.is_empty() {
        parts.push(format_backup_codes_txt(backup_codes).to_string());
    }
    if !cards.is_empty() {
        parts.push(format_cards_txt(cards).to_string());
    }
    if !identities.is_empty() {
        parts.push(format_identities_txt(identities).to_string());
    }
    if !custom_fields.is_empty() {
        parts.push(format_custom_fields_txt(custom_fields).to_string());
    }
    Zeroizing::new(parts.join("\n"))
}

#[cfg(feature = "desktop-full")]
fn push_passwords_pdf_lines(lines: &mut Vec<(String, bool)>, rows: &[ExportPasswordRow]) {
    lines.push((
        format!(
            "PASSWORDS ({})  |  Export Date: {}",
            rows.len(),
            Utc::now().format("%Y-%m-%d %H:%M UTC"),
        ),
        true,
    ));
    lines.push((String::new(), false));

    for (idx, row) in rows.iter().enumerate() {
        lines.push((format!("{}. {}", idx + 1, row.website), true));
        lines.extend(
            wrap_text(&format!("   Username: {}", row.username), 88)
                .into_iter()
                .map(|l| (l, false)),
        );
        lines.extend(
            wrap_text(&format!("   Password: {}", row.password), 88)
                .into_iter()
                .map(|l| (l, false)),
        );
        if !row.notes.is_empty() {
            for (nidx, note_line) in row.notes.lines().enumerate() {
                let prefix = if nidx == 0 {
                    "   Notes:    "
                } else {
                    "             "
                };
                lines.extend(
                    wrap_text(&format!("{prefix}{note_line}"), 88)
                        .into_iter()
                        .map(|l| (l, false)),
                );
            }
        }
        if let Some(ref totp) = row.totp_uri {
            lines.extend(
                wrap_text(&format!("   2FA TOTP: {totp}"), 88)
                    .into_iter()
                    .map(|l| (l, false)),
            );
        }
        lines.push((
            "   ------------------------------------------------------------------------------"
                .to_string(),
            false,
        ));
    }
}

#[cfg(feature = "desktop-full")]
fn push_notes_pdf_lines(lines: &mut Vec<(String, bool)>, rows: &[ExportNoteRow]) {
    if !lines.is_empty() {
        lines.push((String::new(), false));
    }
    lines.push((format!("SECURE NOTES ({})", rows.len()), true));
    lines.push((String::new(), false));

    for (idx, row) in rows.iter().enumerate() {
        lines.push((
            format!("{}. {} ({})", idx + 1, row.title, row.updated_at),
            true,
        ));
        for raw_line in row.content.lines() {
            lines.extend(
                wrap_text(&format!("   {raw_line}"), 88)
                    .into_iter()
                    .map(|l| (l, false)),
            );
        }
        lines.push((
            "   ------------------------------------------------------------------------------"
                .to_string(),
            false,
        ));
    }
}

#[cfg(feature = "desktop-full")]
fn push_backup_codes_pdf_lines(lines: &mut Vec<(String, bool)>, rows: &[ExportBackupPlatformRow]) {
    if !lines.is_empty() {
        lines.push((String::new(), false));
    }
    lines.push((format!("2FA BACKUP CODES ({})", rows.len()), true));
    lines.push((String::new(), false));

    for (idx, plat) in rows.iter().enumerate() {
        lines.push((format!("{}. {}", idx + 1, plat.platform_name), true));
        for entry in &plat.codes {
            let status = if entry.is_used { "USED" } else { "AVAILABLE" };
            lines.extend(
                wrap_text(&format!("   - {} [{}]", entry.code, status), 88)
                    .into_iter()
                    .map(|l| (l, false)),
            );
        }
        lines.push((
            "   ------------------------------------------------------------------------------"
                .to_string(),
            false,
        ));
    }
}

#[cfg(feature = "desktop-full")]
fn push_cards_pdf_lines(lines: &mut Vec<(String, bool)>, rows: &[ExportCardRow]) {
    if !lines.is_empty() {
        lines.push((String::new(), false));
    }
    lines.push((format!("BANK & PAYMENT CARDS ({})", rows.len()), true));
    lines.push((String::new(), false));

    for (idx, row) in rows.iter().enumerate() {
        lines.push((format!("{}. {} [{}]", idx + 1, row.title, row.brand), true));
        lines.push((format!("   Cardholder: {}", row.cardholder), false));
        lines.push((format!("   Number:     {}", row.number), false));
        lines.push((
            format!("   Expiry:     {}/{}", row.exp_month, row.exp_year),
            false,
        ));
        if !row.cvv.is_empty() {
            lines.push((format!("   CVV:        {}", row.cvv), false));
        }
        if !row.pin.is_empty() {
            lines.push((format!("   PIN:        {}", row.pin), false));
        }
        if !row.notes.is_empty() {
            for nl in row.notes.lines() {
                lines.push((format!("   Notes:      {nl}"), false));
            }
        }
        lines.push((
            "   ------------------------------------------------------------------------------"
                .to_string(),
            false,
        ));
    }
}

#[cfg(feature = "desktop-full")]
fn push_custom_fields_pdf_lines(lines: &mut Vec<(String, bool)>, rows: &[ExportCustomFieldRow]) {
    if !lines.is_empty() {
        lines.push((String::new(), false));
    }
    lines.push((format!("CUSTOM FIELDS ({})", rows.len()), true));
    lines.push((String::new(), false));
    for row in rows {
        lines.push((
            format!(
                " - [{}:{}] {} ({}): {}",
                row.parent_kind, row.parent_id, row.label, row.field_type, row.value
            ),
            false,
        ));
    }
}

#[cfg(feature = "desktop-full")]
fn push_identities_pdf_lines(lines: &mut Vec<(String, bool)>, rows: &[ExportIdentityRow]) {
    if !lines.is_empty() {
        lines.push((String::new(), false));
    }
    lines.push((format!("IDENTITIES & WI-FI ({})", rows.len()), true));
    lines.push((String::new(), false));

    for (idx, row) in rows.iter().enumerate() {
        lines.push((
            format!("{}. {} ({})", idx + 1, row.title, row.subtitle),
            true,
        ));
        if let Ok(pretty) = serde_json::to_string(&row.payload) {
            for wrapped in wrap_text(&format!("   {pretty}"), 88) {
                lines.push((wrapped, false));
            }
        }
        lines.push((
            "   ------------------------------------------------------------------------------"
                .to_string(),
            false,
        ));
    }
}

/// Seal selected vault categories into a signed `0x04` Post-Quantum `.pqvault` archive.
pub fn export_pqvault_full_v4_bytes(
    passwords: &[ExportPasswordRow],
    notes: &[ExportNoteRow],
    backup_codes: &[ExportBackupPlatformRow],
    cards: &[ExportCardRow],
    identities: &[ExportIdentityRow],
    custom_fields: &[ExportCustomFieldRow],
    keys: &UnlockedVaultKeys,
) -> Result<Vec<u8>> {
    let archive = PqVaultArchive {
        format: if cards.is_empty() && identities.is_empty() && custom_fields.is_empty() {
            "pqvault-v2".to_string()
        } else {
            "pqvault-v3".to_string()
        },
        exported_at: Utc::now().to_rfc3339(),
        pq_fingerprint: keys.pq_fingerprint(),
        passwords: passwords.to_vec(),
        notes: notes.to_vec(),
        backup_codes: backup_codes.to_vec(),
        cards: cards.to_vec(),
        identities: identities.to_vec(),
        custom_fields: custom_fields.to_vec(),
    };
    let json = Zeroizing::new(
        serde_json::to_vec(&archive)
            .map_err(|e| ServiceError::Export(format!("failed serializing pqvault JSON: {e}")))?,
    );
    let sealed = seal_pq_envelope(
        &json,
        PQVAULT_AAD,
        keys.kem_keypair.public_key(),
        &keys.signing_keypair,
    )?;
    log_sensitive_operation("Export PQVault Archive", true, &[]);
    Ok(sealed)
}

/// Seal selected passwords, notes & backup codes into a signed `0x04` Post-Quantum `.pqvault` archive.
pub fn export_pqvault_full_bytes(
    passwords: &[ExportPasswordRow],
    notes: &[ExportNoteRow],
    backup_codes: &[ExportBackupPlatformRow],
    keys: &UnlockedVaultKeys,
) -> Result<Vec<u8>> {
    export_pqvault_full_v4_bytes(passwords, notes, backup_codes, &[], &[], &[], keys)
}

/// Seal selected passwords & notes into a signed `0x04` Post-Quantum `.pqvault` archive.
pub fn export_pqvault_bytes(
    passwords: &[ExportPasswordRow],
    notes: &[ExportNoteRow],
    keys: &UnlockedVaultKeys,
) -> Result<Vec<u8>> {
    export_pqvault_full_bytes(passwords, notes, &[], keys)
}

/// Verify dual `ML-DSA-65 + Ed25519` signature and decrypt a `.pqvault` archive.
pub fn open_pqvault_bytes(data: &[u8], keys: &UnlockedVaultKeys) -> Result<PqVaultArchive> {
    let plain = open_pq_envelope(
        data,
        PQVAULT_AAD,
        &keys.kem_keypair,
        keys.signing_keypair.verifying_key(),
    )?;
    let archive: PqVaultArchive = serde_json::from_slice(&plain)
        .map_err(|e| ServiceError::Export(format!("invalid pqvault archive JSON: {e}")))?;
    Ok(archive)
}

/// Write bytes atomically to disk with unique staging path, error cleanup, and owner ACL (`BUG-056`).
pub fn write_encrypted_export_file(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = PathBuf::from(format!("{}.tmp.{}", path.display(), uuid::Uuid::new_v4()));
    let write_res = (|| -> Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp)?;
        let _ = restrict_file_to_owner(&tmp);
        f.write_all(bytes)?;
        f.flush()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    replace_file_safely(&tmp, path)?;
    Ok(())
}

/// Master-password-gated granular export across passwords, secure notes & backup codes.
pub fn export_vault_selection_with_gate(
    session: &VaultSession,
    master_password: &str,
    export_password: &str,
    filter: &VaultExportFilter,
    format: ExportTargetFormat,
    out_path: &Path,
) -> Result<usize> {
    verify_export_gate(session, master_password)?;

    let mut allowed_parents = std::collections::HashSet::<(String, String)>::new();
    let pwd_scope = match &filter.passwords {
        CategoryScope::All => Some(ExportScope::All),
        CategoryScope::None => None,
        CategoryScope::Selected(ids) if !ids.is_empty() => {
            Some(ExportScope::SelectedIds(ids.clone()))
        }
        CategoryScope::Selected(_) => None,
    };
    let passwords = match pwd_scope {
        Some(ref s) => {
            for sum in list_password_summaries(&session.db, session.dek())? {
                if !sum.quarantined
                    && match s {
                        ExportScope::All => true,
                        ExportScope::SelectedIds(ids) => ids.contains(&sum.id),
                    }
                {
                    allowed_parents.insert(("password".to_string(), sum.id.to_string()));
                }
            }
            collect_export_passwords(session, s)?
        }
        None => Vec::new(),
    };

    let note_scope = match &filter.notes {
        CategoryScope::All => Some(ExportScope::All),
        CategoryScope::None => None,
        CategoryScope::Selected(ids) if !ids.is_empty() => {
            Some(ExportScope::SelectedIds(ids.clone()))
        }
        CategoryScope::Selected(_) => None,
    };
    let notes = match note_scope {
        Some(ref s) => {
            for sum in list_note_summaries(&session.db, session.dek())? {
                if !sum.quarantined
                    && match s {
                        ExportScope::All => true,
                        ExportScope::SelectedIds(ids) => ids.contains(&sum.id),
                    }
                {
                    allowed_parents.insert(("note".to_string(), sum.id.to_string()));
                }
            }
            collect_export_notes(session, s)?
        }
        None => Vec::new(),
    };

    let backup_codes = collect_export_backup_codes(session, &filter.backup_platforms)?;
    let cards = collect_export_cards(session, &filter.cards)?;
    if !cards.is_empty() {
        for sum in list_card_summaries(&session.db, session.dek())? {
            let keep = match &filter.cards {
                CategoryScope::All => true,
                CategoryScope::Selected(ids) => ids.contains(&sum.id),
                CategoryScope::None => false,
            };
            if keep {
                allowed_parents.insert(("card".to_string(), sum.id));
            }
        }
    }
    let identities = collect_export_identities(session, &filter.identities)?;
    if !identities.is_empty() {
        for sum in list_identity_summaries(&session.db, session.dek())? {
            let keep = match &filter.identities {
                CategoryScope::All => true,
                CategoryScope::Selected(ids) => ids.contains(&sum.id),
                CategoryScope::None => false,
            };
            if keep {
                allowed_parents.insert(("identity".to_string(), sum.id));
            }
        }
    }
    let custom_fields = if !allowed_parents.is_empty() {
        collect_export_custom_fields(session)?
            .into_iter()
            .filter(|cf| allowed_parents.contains(&(cf.parent_kind.clone(), cf.parent_id.clone())))
            .collect()
    } else {
        Vec::new()
    };

    let total = passwords.len() + notes.len() + backup_codes.len() + cards.len() + identities.len();
    if total == 0 {
        return Err(ServiceError::Export(
            "no vault items selected or available to export".into(),
        ));
    }

    let bytes = match format {
        ExportTargetFormat::EncryptedTxt => {
            if !notes.is_empty()
                && passwords.is_empty()
                && backup_codes.is_empty()
                && cards.is_empty()
                && identities.is_empty()
                && custom_fields.is_empty()
            {
                export_notes_encrypted_txt_bytes(&notes, export_password)?
            } else if notes.is_empty()
                && backup_codes.is_empty()
                && cards.is_empty()
                && identities.is_empty()
                && custom_fields.is_empty()
            {
                export_passwords_encrypted_txt_bytes(&passwords, export_password)?
            } else {
                validate_export_password(export_password)?;
                let combined = format_combined_txt(
                    &passwords,
                    &notes,
                    &backup_codes,
                    &cards,
                    &identities,
                    &custom_fields,
                );
                encrypt_pq_file(combined.as_bytes(), export_password)?
            }
        }
        ExportTargetFormat::EncryptedPdf => {
            #[cfg(feature = "desktop-full")]
            {
                validate_export_password(export_password)?;
                let mut lines = Vec::new();
                if !passwords.is_empty() {
                    push_passwords_pdf_lines(&mut lines, &passwords);
                }
                if !notes.is_empty() {
                    push_notes_pdf_lines(&mut lines, &notes);
                }
                if !backup_codes.is_empty() {
                    push_backup_codes_pdf_lines(&mut lines, &backup_codes);
                }
                if !cards.is_empty() {
                    push_cards_pdf_lines(&mut lines, &cards);
                }
                if !identities.is_empty() {
                    push_identities_pdf_lines(&mut lines, &identities);
                }
                if !custom_fields.is_empty() {
                    push_custom_fields_pdf_lines(&mut lines, &custom_fields);
                }
                build_encrypted_a4_pdf("NullKey — Vault Export", &lines, export_password)?
            }
            #[cfg(not(feature = "desktop-full"))]
            {
                return Err(ServiceError::Export(
                    "AES-256 PDF export is only available in desktop builds; use APMPQ1 TXT or .pqvault.".into(),
                ));
            }
        }
        ExportTargetFormat::PqVault => export_pqvault_full_v4_bytes(
            &passwords,
            &notes,
            &backup_codes,
            &cards,
            &identities,
            &custom_fields,
            session.keys(),
        )?,
    };

    write_encrypted_export_file(out_path, &bytes)?;
    Ok(total)
}

/// Master-password-gated unified export pipeline for passwords & notes.
pub fn export_vault_with_gate(
    session: &VaultSession,
    master_password: &str,
    export_password: &str,
    scope: &ExportScope,
    format: ExportTargetFormat,
    include_notes: bool,
    out_path: &Path,
) -> Result<usize> {
    let cat_scope = match scope {
        ExportScope::All => CategoryScope::All,
        ExportScope::SelectedIds(ids) => CategoryScope::Selected(ids.clone()),
    };
    let notes_scope = if matches!(scope, ExportScope::All) && include_notes {
        CategoryScope::All
    } else {
        CategoryScope::None
    };
    let backup_scope = if matches!(scope, ExportScope::All) && include_notes {
        CategoryScope::All
    } else {
        CategoryScope::None
    };
    export_vault_selection_with_gate(
        session,
        master_password,
        export_password,
        &VaultExportFilter {
            passwords: cat_scope,
            notes: notes_scope,
            backup_platforms: backup_scope,
            cards: if matches!(scope, ExportScope::All) && include_notes {
                CategoryScope::All
            } else {
                CategoryScope::None
            },
            identities: if matches!(scope, ExportScope::All) && include_notes {
                CategoryScope::All
            } else {
                CategoryScope::None
            },
        },
        format,
        out_path,
    )
}

#[cfg(feature = "desktop-full")]
fn decrypt_pdf_preview_bytes(pdf_data: &[u8], password: &str) -> Result<Zeroizing<String>> {
    let doc = Document::load_mem_with_options(pdf_data, LoadOptions::with_password(password))
        .map_err(|_| {
            ServiceError::Export(
                "PDF decryption failed: wrong password or unsupported encrypted PDF".into(),
            )
        })?;
    let page_count = doc.get_pages().len() as u32;
    let pages: Vec<u32> = (1..=page_count).collect();
    let text = doc
        .extract_text(&pages)
        .map_err(|e| ServiceError::Export(format!("PDF text extraction failed: {e}")))?;
    Ok(Zeroizing::new(text))
}

/// Decrypt V2 `APMPQ1` files, AES-256 PDFs (`%PDF-`), or V1 (`0x01` / Fernet) export files.
pub fn decrypt_exported_bytes(
    encrypted_data: &[u8],
    password: &str,
    pbkdf2_iterations: u32,
) -> Result<Zeroizing<String>> {
    decrypt_exported_bytes_with_vault(encrypted_data, password, pbkdf2_iterations, None)
}

/// Decrypt any supported export (`APMPQ1`, AES-256 `%PDF-`, `.pqvault` `0x04` when vault unlocked, or V1 legacy).
pub fn decrypt_exported_bytes_with_vault(
    encrypted_data: &[u8],
    password: &str,
    pbkdf2_iterations: u32,
    vault_keys: Option<&UnlockedVaultKeys>,
) -> Result<Zeroizing<String>> {
    if encrypted_data.starts_with(PQ_FILE_MAGIC) {
        let pt_bytes = decrypt_pq_file(encrypted_data, password)?;
        let text = String::from_utf8(pt_bytes.to_vec()).map_err(|_| {
            ServiceError::Export("decrypted APMPQ1 payload is not valid UTF-8".into())
        })?;
        return Ok(Zeroizing::new(text));
    }
    if encrypted_data.starts_with(b"%PDF-") {
        #[cfg(feature = "desktop-full")]
        return decrypt_pdf_preview_bytes(encrypted_data, password);
        #[cfg(not(feature = "desktop-full"))]
        return Err(ServiceError::Export(
            "Encrypted PDF preview is only available in desktop builds.".into(),
        ));
    }
    if encrypted_data.first() == Some(&PQ_ENVELOPE_VERSION_BYTE) {
        let keys = vault_keys.ok_or_else(|| {
            ServiceError::Export(
                ".pqvault archives use your unlocked vault's Hybrid PQ keys (unlock owning vault first)".into(),
            )
        })?;
        let archive = open_pqvault_bytes(encrypted_data, keys)?;
        let combined = format_combined_txt(
            &archive.passwords,
            &archive.notes,
            &archive.backup_codes,
            &archive.cards,
            &archive.identities,
            &archive.custom_fields,
        );
        return Ok(combined);
    }
    Ok(decrypt_v1_file(
        encrypted_data,
        password,
        pbkdf2_iterations,
    )?)
}

fn ensure_export_file_size_limit(path: &Path) -> Result<()> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > MAX_EXPORT_PREVIEW_BYTES {
        return Err(ServiceError::Export(format!(
            "Export file size ({} bytes) exceeds {} byte preview limit",
            meta.len(),
            MAX_EXPORT_PREVIEW_BYTES
        )));
    }
    Ok(())
}

/// Read an encrypted export file from disk, decrypt it (V2/PDF/PQVault/V1), and return plaintext for preview.
pub fn decrypt_exported_file(
    path: &Path,
    password: &str,
    pbkdf2_iterations: u32,
) -> Result<Zeroizing<String>> {
    ensure_export_file_size_limit(path)?;
    let data = std::fs::read(path)?;
    decrypt_exported_bytes(&data, password, pbkdf2_iterations)
}

/// Read an encrypted export file using active vault PQ keys (supports `.pqvault` alongside `APMPQ1`, PDF, V1).
pub fn decrypt_exported_file_with_vault(
    path: &Path,
    password: &str,
    pbkdf2_iterations: u32,
    vault_keys: Option<&UnlockedVaultKeys>,
) -> Result<Zeroizing<String>> {
    ensure_export_file_size_limit(path)?;
    let data = std::fs::read(path)?;
    decrypt_exported_bytes_with_vault(&data, password, pbkdf2_iterations, vault_keys)
}

fn validate_export_password(password: &str) -> Result<()> {
    if password.trim().is_empty() {
        return Err(ServiceError::Export(
            "export password cannot be empty".into(),
        ));
    }
    Ok(())
}

#[cfg(feature = "desktop-full")]
fn char_to_winansi_byte(ch: char) -> Option<u8> {
    if ch.is_ascii() {
        if ch.is_ascii_control() {
            return if matches!(ch, '\t' | '\n' | '\r') {
                Some(b' ')
            } else {
                None
            };
        }
        return Some(ch as u8);
    }
    let code = ch as u32;
    if (0xA0..=0xFF).contains(&code) {
        return Some(code as u8);
    }
    match ch {
        '€' => Some(0x80),
        '‚' => Some(0x82),
        'ƒ' => Some(0x83),
        '„' => Some(0x84),
        '…' => Some(0x85),
        '†' => Some(0x86),
        '‡' => Some(0x87),
        'ˆ' => Some(0x88),
        '‰' => Some(0x89),
        'Š' => Some(0x8A),
        '‹' => Some(0x8B),
        'Œ' => Some(0x8C),
        'Ž' => Some(0x8E),
        '‘' => Some(0x91),
        '’' => Some(0x92),
        '“' => Some(0x93),
        '”' => Some(0x94),
        '•' => Some(0x95),
        '–' => Some(0x96),
        '—' => Some(0x97),
        '˜' => Some(0x98),
        '™' => Some(0x99),
        'š' => Some(0x9A),
        '›' => Some(0x9B),
        'œ' => Some(0x9C),
        'ž' => Some(0x9E),
        'Ÿ' => Some(0x9F),
        _ => None,
    }
}

#[cfg(feature = "desktop-full")]
fn encode_pdf_winansi_bytes(input: &str) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len());
    for ch in input.chars() {
        let Some(b) = char_to_winansi_byte(ch) else {
            return Err(ServiceError::Export(format!(
                "AES-256 PDF export cannot losslessly encode Unicode character '{}' (U+{:04X}) under WinAnsi font; use APMPQ1 TXT or .pqvault for full UTF-8 preservation.",
                ch, ch as u32
            )));
        };
        out.push(b);
    }
    Ok(out)
}

#[cfg(feature = "desktop-full")]
fn wrap_text(text: &str, max_chars: usize) -> Vec<String> {
    let normalized: String = text
        .chars()
        .map(|ch| {
            if ch == '\t' || ch == '\r' || ch == '\n' {
                ' '
            } else {
                ch
            }
        })
        .collect();
    if normalized.is_empty() {
        return vec![String::new()];
    }
    let chars: Vec<char> = normalized.chars().collect();
    chars
        .chunks(max_chars.max(20))
        .map(|chunk| chunk.iter().collect())
        .collect()
}

#[cfg(feature = "desktop-full")]
fn build_encrypted_a4_pdf(
    title: &str,
    lines: &[(String, bool)],
    password: &str,
) -> Result<Vec<u8>> {
    let mut doc = Document::with_version("1.7");
    doc.reference_table.cross_reference_type = XrefType::CrossReferenceTable;
    let pages_id = doc.new_object_id();

    let regular_font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Courier",
        "Encoding" => "WinAnsiEncoding",
    });
    let bold_font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica-Bold",
        "Encoding" => "WinAnsiEncoding",
    });
    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! {
            "F1" => regular_font_id,
            "F2" => bold_font_id,
        },
    });

    // Split lines across A4 pages.
    let mut page_ids = Vec::new();
    let mut idx = 0usize;
    let mut page_num = 1usize;

    loop {
        let mut ops = Vec::new();
        let mut y = A4_HEIGHT_PT - PDF_MARGIN_PT;

        // Title header on every page.
        ops.push(Operation::new("BT", vec![]));
        ops.push(Operation::new(
            "Tf",
            vec![Object::Name(b"F2".to_vec()), Object::Real(13.0)],
        ));
        ops.push(Operation::new(
            "Td",
            vec![Object::Real(PDF_MARGIN_PT), Object::Real(y)],
        ));
        let heading_str = if page_num == 1 {
            title.to_string()
        } else {
            format!("{title} (Page {page_num})")
        };
        let heading = encode_pdf_winansi_bytes(&heading_str)?;
        ops.push(Operation::new("Tj", vec![Object::string_literal(heading)]));
        ops.push(Operation::new("ET", vec![]));

        y -= 24.0;

        while idx < lines.len() && y >= PDF_MARGIN_PT + 14.0 {
            let (ref text, is_bold) = lines[idx];
            idx += 1;

            if !text.is_empty() {
                let encoded = encode_pdf_winansi_bytes(text)?;
                let font_name = if is_bold {
                    b"F2".to_vec()
                } else {
                    b"F1".to_vec()
                };
                let size = if is_bold { 10.0 } else { 8.5 };
                ops.push(Operation::new("BT", vec![]));
                ops.push(Operation::new(
                    "Tf",
                    vec![Object::Name(font_name), Object::Real(size)],
                ));
                ops.push(Operation::new(
                    "Td",
                    vec![Object::Real(PDF_MARGIN_PT), Object::Real(y)],
                ));
                ops.push(Operation::new("Tj", vec![Object::string_literal(encoded)]));
                ops.push(Operation::new("ET", vec![]));
            }
            y -= 13.0;
        }

        let content = Content { operations: ops };
        let content_bytes = content.encode()?;
        let content_id = doc.add_object(Stream::new(dictionary! {}, content_bytes));
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "Resources" => resources_id,
            "Contents" => content_id,
        });
        page_ids.push(page_id);
        page_num += 1;

        if idx >= lines.len() {
            break;
        }
    }

    let kids: Vec<Object> = page_ids.iter().copied().map(Object::Reference).collect();
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => kids,
            "Count" => page_ids.len() as i64,
            "MediaBox" => vec![0.into(), 0.into(), A4_WIDTH_PT.into(), A4_HEIGHT_PT.into()],
        }),
    );

    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);
    let file_id = random_bytes::<16>()?;
    doc.trailer.set(
        "ID",
        Object::Array(vec![
            Object::string_literal(file_id.as_slice()),
            Object::string_literal(file_id.as_slice()),
        ]),
    );

    let mut crypt_filters: BTreeMap<Vec<u8>, Arc<dyn CryptFilter>> = BTreeMap::new();
    crypt_filters.insert(b"StdCF".to_vec(), Arc::new(Aes256CryptFilter));
    let fek = Zeroizing::new(random_bytes::<32>()?);
    let enc_state = EncryptionState::try_from(EncryptionVersion::V5 {
        encrypt_metadata: true,
        crypt_filters,
        file_encryption_key: fek.as_ref(),
        stream_filter: b"StdCF".to_vec(),
        string_filter: b"StdCF".to_vec(),
        owner_password: password,
        user_password: password,
        permissions: Permissions::PRINTABLE | Permissions::COPYABLE_FOR_ACCESSIBILITY,
    })?;
    doc.encrypt(&enc_state)?;

    let mut out = Vec::new();
    doc.save_to(&mut out)?;
    Ok(out)
}
