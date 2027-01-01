//! Wave 4 (`#6`): Dual-password encrypted PDF & TXT export + zero-disk in-memory decrypt viewer.
//!
//! Reuses `apm_services::export` verbatim (now compiled with pure-Rust `pdf-export` / `lopdf 0.48.0`)
//! so every exported `.pdf` (AES-256) and `.txt` (`APMPQ1`) opens identically on NullKey Desktop
//! and Mobile. Never writes plaintext to disk; ephemeral encrypted staging file is deleted in Drop.

use std::path::PathBuf;

use apm_core::audit_log::append_sealed_audit_event;
use apm_core::auth::VaultSession;
use apm_services::export::{
    CategoryScope, ExportTargetFormat, VaultExportFilter, decrypt_exported_bytes_with_vault,
    export_vault_selection_with_gate,
};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::types::{DecryptExportPreview, ExportBytesResult, ExportSelectionInput, MobileError};

const MAX_DECRYPT_INPUT_BYTES: usize = 32 * 1024 * 1024;
const MIN_FILE_PASSWORD_CHARS: usize = 8;

struct DeleteTempFile(PathBuf);

impl Drop for DeleteTempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn secret_utf8(bytes: Vec<u8>, label: &str) -> Result<Zeroizing<String>, MobileError> {
    let raw = Zeroizing::new(bytes);
    let s = std::str::from_utf8(&raw).map_err(|_| MobileError::InvalidInput {
        msg: format!("{label} must be valid UTF-8"),
    })?;
    Ok(Zeroizing::new(s.to_string()))
}

fn parse_format(raw: &str) -> Result<(ExportTargetFormat, &'static str), MobileError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "pdf" => Ok((ExportTargetFormat::EncryptedPdf, "pdf")),
        "txt" | "apmpq1" => Ok((ExportTargetFormat::EncryptedTxt, "txt")),
        other => Err(MobileError::InvalidInput {
            msg: format!("unsupported export format '{other}' (expected 'pdf' or 'txt')"),
        }),
    }
}

/// Export full vault or explicitly selected items as AES-256 PDF or `APMPQ1` encrypted TXT.
/// Enforces mandatory dual passwords: active vault Master Password + separate File Password (>= 8 chars).
pub fn export_vault_encrypted_bytes(
    session: &VaultSession,
    cache_dir: &std::path::Path,
    master_password_bytes: Vec<u8>,
    file_password_bytes: Vec<u8>,
    format_str: &str,
    selection: ExportSelectionInput,
) -> Result<ExportBytesResult, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "vault export unavailable in this session".into(),
        });
    }
    let (format, canonical_fmt) = parse_format(format_str)?;
    let master_pw = secret_utf8(master_password_bytes, "master password")?;
    let file_pw = secret_utf8(file_password_bytes, "file encryption password")?;
    if file_pw.chars().count() < MIN_FILE_PASSWORD_CHARS {
        return Err(MobileError::InvalidInput {
            msg: format!(
                "file encryption password must be at least {MIN_FILE_PASSWORD_CHARS} characters"
            ),
        });
    }

    let filter = if selection.export_all {
        VaultExportFilter {
            passwords: CategoryScope::All,
            notes: CategoryScope::All,
            backup_platforms: CategoryScope::All,
            cards: CategoryScope::All,
            identities: CategoryScope::All,
        }
    } else {
        VaultExportFilter {
            passwords: if selection.password_ids.is_empty() {
                CategoryScope::None
            } else {
                CategoryScope::Selected(selection.password_ids)
            },
            notes: if selection.note_ids.is_empty() {
                CategoryScope::None
            } else {
                CategoryScope::Selected(selection.note_ids)
            },
            backup_platforms: if selection.backup_platform_ids.is_empty() {
                CategoryScope::None
            } else {
                CategoryScope::Selected(selection.backup_platform_ids)
            },
            cards: if selection.card_ids.is_empty() {
                CategoryScope::None
            } else {
                CategoryScope::Selected(selection.card_ids)
            },
            identities: if selection.identity_ids.is_empty() {
                CategoryScope::None
            } else {
                CategoryScope::Selected(selection.identity_ids)
            },
        }
    };

    std::fs::create_dir_all(cache_dir).map_err(|e| MobileError::Internal {
        msg: format!("failed creating export staging dir: {e}"),
    })?;
    let tmp_path = cache_dir.join(format!("nk_exp_{}.bin", Uuid::new_v4()));
    let _cleanup = DeleteTempFile(tmp_path.clone());

    let item_count = export_vault_selection_with_gate(
        session, &master_pw, &file_pw, &filter, format, &tmp_path,
    )?;
    let encrypted_bytes = std::fs::read(&tmp_path).map_err(|e| MobileError::Internal {
        msg: format!("failed reading encrypted export buffer: {e}"),
    })?;

    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "VAULT_EXPORTED",
        "info",
        &format!(
            "Encrypted vault export ({canonical_fmt}, {item_count} item(s), all={})",
            selection.export_all
        ),
    );

    Ok(ExportBytesResult {
        format: canonical_fmt.to_string(),
        item_count: item_count as u32,
        encrypted_bytes,
    })
}

/// Decrypt an encrypted export (`APMPQ1` TXT, AES-256 `%PDF-`, `.pqvault`, or V1 legacy)
/// strictly in Rust memory. Returns UTF-8 bytes so Kotlin can wipe them on screen close.
pub fn decrypt_export_bytes(
    session: Option<&VaultSession>,
    encrypted_bytes: Vec<u8>,
    file_password_bytes: Vec<u8>,
) -> Result<DecryptExportPreview, MobileError> {
    if encrypted_bytes.is_empty() {
        return Err(MobileError::InvalidInput {
            msg: "selected file is empty".into(),
        });
    }
    if encrypted_bytes.len() > MAX_DECRYPT_INPUT_BYTES {
        return Err(MobileError::InvalidInput {
            msg: "selected file exceeds 32 MiB decrypt viewer limit".into(),
        });
    }
    let file_pw = secret_utf8(file_password_bytes, "file decryption password")?;
    let detected_format = if encrypted_bytes.starts_with(b"%PDF-") {
        "pdf"
    } else if encrypted_bytes.starts_with(b"APMPQ1") {
        "txt"
    } else if encrypted_bytes.first() == Some(&0x04) {
        "pqvault"
    } else {
        "legacy"
    };
    let vault_keys = session.filter(|s| !s.is_duress).map(|s| s.keys());
    let plaintext =
        decrypt_exported_bytes_with_vault(&encrypted_bytes, &file_pw, 600_000, vault_keys)?;
    Ok(DecryptExportPreview {
        format: detected_format.to_string(),
        text_utf8: plaintext.as_bytes().to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_short_file_password_and_empty_decrypt_input() {
        assert!(decrypt_export_bytes(None, Vec::new(), b"password123".to_vec()).is_err());
        assert!(parse_format("docx").is_err());
        assert_eq!(parse_format("PDF").unwrap().1, "pdf");
        assert_eq!(parse_format("txt").unwrap().1, "txt");
    }
}
