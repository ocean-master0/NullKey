//! `Phase 6A` Encrypted File Locker & `Phase 6B` Bulk Import (`otpauth-migration://` + CSV/JSON/XML).
//!
//! Security & F-Droid invariants:
//! - Zero new Cargo dependencies (pure-Rust RFC 4648 Base32 + protobuf wire parser).
//! - Duress sessions strictly return empty views / refuse mutations (never leak real locker/imports).
//! - Secrets (`raw_uri_utf8`, protobuf payload, raw secret bytes, Base32, preview bytes) stay wrapped
//!   in `Zeroizing<...>` and never appear in previews, logs, or audit details.
//! - File Locker reuses `apm_services::file_locker` (`NKFILE1` 64 KiB XChaCha20-Poly1305 chunks + SHA-256).
//! - Bulk Import reuses `apm_services::importer` (`Chrome CSV`, `Bitwarden JSON`, `KeePass XML`, `Generic CSV`).

use std::collections::HashSet;
use std::path::Path;

use apm_core::audit_log::append_sealed_audit_event;
use apm_core::auth::VaultSession;
use apm_core::config::PathConfig;
use apm_core::passwords::{list_password_summaries, save_standalone_totp_entry};
use apm_services::file_locker::{
    VaultFileSummary, decrypt_vault_file_bytes_in_memory, delete_vault_file,
    export_vault_file_decrypted, import_vault_file, list_vault_files, preview_vault_file_text,
};
use apm_services::importer::{ConflictPolicy, ImportFormatHint, commit_import, preview_import};
use apm_services::site_totp::parse_and_normalize_totp_input;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use zeroize::Zeroizing;

use crate::types::{
    MobileError, OtpMigrationEntrySummary, OtpMigrationImportResult, OtpMigrationPreviewView,
    VaultFileImportView, VaultFilePreviewBytes, VaultFileView, VaultImportCommitView,
    VaultImportPreviewView, VaultImportSampleItem, VaultImportSkippedItem,
};

const MAX_MIGRATION_URI_BYTES: usize = 64 * 1024;
const MAX_MIGRATION_PAYLOAD_BYTES: usize = 32 * 1024;
const MAX_MIGRATION_ENTRIES: usize = 500;
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

// ==================== PHASE 6A: ENCRYPTED FILE LOCKER ====================

fn map_file_summary(s: VaultFileSummary) -> VaultFileView {
    VaultFileView {
        id: s.id,
        filename: s.filename,
        mime_hint: s.mime_hint,
        notes: s.notes,
        plain_size_bytes: s.plain_size_bytes,
        chunk_count: s.chunk_count,
        created_at: s.created_at,
        is_text_previewable: s.is_text_previewable,
    }
}

pub fn locker_list(session: &VaultSession) -> Result<Vec<VaultFileView>, MobileError> {
    if session.is_duress {
        return Ok(Vec::new());
    }
    let items = list_vault_files(&session.db, session.dek())?;
    Ok(items.into_iter().map(map_file_summary).collect())
}

pub fn locker_import(
    session: &VaultSession,
    paths: &PathConfig,
    source_path: &str,
    notes: &str,
    shred_source: bool,
) -> Result<VaultFileImportView, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Encrypted File Locker is unavailable in decoy session".into(),
        });
    }
    let trimmed = source_path.trim();
    if trimmed.is_empty() {
        return Err(MobileError::InvalidInput {
            msg: "source_path cannot be empty".into(),
        });
    }
    let res = import_vault_file(
        &session.db,
        paths,
        session.dek(),
        Path::new(trimmed),
        notes,
        shred_source,
    )?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "VAULT_FILE_IMPORTED",
        "info",
        &format!(
            "id={} bytes={} chunks={}",
            res.file.id, res.file.plain_size_bytes, res.file.chunk_count
        ),
    );
    Ok(VaultFileImportView {
        file: map_file_summary(res.file),
        source_shredded: res.source_shredded,
        shred_warning: res.shred_warning,
    })
}

pub fn locker_preview_text(
    session: &VaultSession,
    paths: &PathConfig,
    file_id: &str,
) -> Result<Vec<u8>, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Encrypted File Locker is unavailable in decoy session".into(),
        });
    }
    let text = preview_vault_file_text(&session.db, paths, session.dek(), file_id.trim())?;
    Ok(text.as_bytes().to_vec())
}

pub fn locker_preview_bytes(
    session: &VaultSession,
    paths: &PathConfig,
    file_id: &str,
) -> Result<VaultFilePreviewBytes, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Encrypted File Locker is unavailable in decoy session".into(),
        });
    }
    let trimmed = file_id.trim();
    let mime_hint = list_vault_files(&session.db, session.dek())?
        .into_iter()
        .find(|f| f.id == trimmed)
        .map(|f| f.mime_hint)
        .unwrap_or_else(|| "Encrypted File".into());
    let (filename, raw) =
        decrypt_vault_file_bytes_in_memory(&session.db, paths, session.dek(), trimmed)?;
    Ok(VaultFilePreviewBytes {
        filename,
        mime_hint,
        content_bytes: raw.to_vec(),
    })
}

pub fn locker_export(
    session: &VaultSession,
    paths: &PathConfig,
    file_id: &str,
    dest_path: &str,
) -> Result<String, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Encrypted File Locker is unavailable in decoy session".into(),
        });
    }
    let trimmed_dest = dest_path.trim();
    if trimmed_dest.is_empty() {
        return Err(MobileError::InvalidInput {
            msg: "dest_path cannot be empty".into(),
        });
    }
    let filename = export_vault_file_decrypted(
        &session.db,
        paths,
        session.dek(),
        file_id.trim(),
        Path::new(trimmed_dest),
    )?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "VAULT_FILE_EXPORTED",
        "info",
        &format!("id={}", file_id.trim()),
    );
    Ok(filename)
}

pub fn locker_delete(
    session: &VaultSession,
    paths: &PathConfig,
    file_id: &str,
) -> Result<bool, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Encrypted File Locker is unavailable in decoy session".into(),
        });
    }
    let deleted = delete_vault_file(&session.db, paths, file_id.trim())?;
    if deleted {
        let _ = append_sealed_audit_event(
            &session.db,
            session.dek(),
            "VAULT_FILE_DELETED",
            "info",
            &format!("id={}", file_id.trim()),
        );
    }
    Ok(deleted)
}

// ==================== PHASE 6B: GOOGLE AUTH `otpauth-migration://` PARSER ====================

struct ParsedOtpParam {
    secret: Zeroizing<Vec<u8>>,
    name: String,
    issuer: String,
    algorithm: u64,
    digits: u64,
    otp_type: u64,
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, MobileError> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        if *pos >= buf.len() || shift >= 64 {
            return Err(MobileError::InvalidInput {
                msg: "Malformed protobuf varint in otpauth-migration payload".into(),
            });
        }
        let b = buf[*pos];
        *pos += 1;
        result |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

fn read_len_delimited<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], MobileError> {
    let len = read_varint(buf, pos)? as usize;
    let end = pos
        .checked_add(len)
        .filter(|e| *e <= buf.len())
        .ok_or_else(|| MobileError::InvalidInput {
            msg: "Truncated length-delimited field in otpauth-migration payload".into(),
        })?;
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

fn skip_field(buf: &[u8], pos: &mut usize, wire_type: u64) -> Result<(), MobileError> {
    match wire_type {
        0 => {
            let _ = read_varint(buf, pos)?;
            Ok(())
        }
        1 => {
            *pos = pos
                .checked_add(8)
                .filter(|e| *e <= buf.len())
                .ok_or_else(|| MobileError::InvalidInput {
                    msg: "Truncated 64-bit protobuf field".into(),
                })?;
            Ok(())
        }
        2 => {
            let _ = read_len_delimited(buf, pos)?;
            Ok(())
        }
        5 => {
            *pos = pos
                .checked_add(4)
                .filter(|e| *e <= buf.len())
                .ok_or_else(|| MobileError::InvalidInput {
                    msg: "Truncated 32-bit protobuf field".into(),
                })?;
            Ok(())
        }
        _ => Err(MobileError::InvalidInput {
            msg: format!("Unsupported protobuf wire type: {wire_type}"),
        }),
    }
}

fn parse_otp_param_msg(buf: &[u8]) -> Result<ParsedOtpParam, MobileError> {
    let mut pos = 0usize;
    let mut secret = Zeroizing::new(Vec::new());
    let mut name = String::new();
    let mut issuer = String::new();
    let mut algorithm = 0u64;
    let mut digits = 0u64;
    let mut otp_type = 0u64;

    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match (field, wire) {
            (1, 2) => {
                let raw = read_len_delimited(buf, &mut pos)?;
                secret = Zeroizing::new(raw.to_vec());
            }
            (2, 2) => {
                let raw = read_len_delimited(buf, &mut pos)?;
                name = String::from_utf8_lossy(raw).into_owned();
            }
            (3, 2) => {
                let raw = read_len_delimited(buf, &mut pos)?;
                issuer = String::from_utf8_lossy(raw).into_owned();
            }
            (4, 0) => algorithm = read_varint(buf, &mut pos)?,
            (5, 0) => digits = read_varint(buf, &mut pos)?,
            (6, 0) => otp_type = read_varint(buf, &mut pos)?,
            _ => skip_field(buf, &mut pos, wire)?,
        }
    }

    Ok(ParsedOtpParam {
        secret,
        name,
        issuer,
        algorithm,
        digits,
        otp_type,
    })
}

fn percent_decode_bytes(raw: &str) -> Result<Zeroizing<Vec<u8>>, MobileError> {
    let bytes = raw.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(MobileError::InvalidInput {
                    msg: "Truncated percent-encoding in otpauth-migration URI".into(),
                });
            }
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            match (hi, lo) {
                (Some(h), Some(l)) => {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                }
                _ => {
                    return Err(MobileError::InvalidInput {
                        msg: "Invalid percent-encoding hex in otpauth-migration URI".into(),
                    });
                }
            }
        } else if bytes[i] == b'+' {
            // Google Authenticator QR codes occasionally emit unescaped '+' inside base64 query values.
            out.push(b'+');
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn base32_encode_nopad(input: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity((input.len() * 8).div_ceil(5)));
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in input {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32_ALPHABET[((buf >> bits) & 0x1F) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32_ALPHABET[((buf << (5 - bits)) & 0x1F) as usize] as char);
    }
    out
}

fn percent_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for &b in raw.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

fn sanitize_totp_label(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| match c {
            '<' | '>' | '"' | '\'' | '\n' | '\r' | '\t' | '\0' => ' ',
            '&' => '+',
            _ => c,
        })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        "Imported Authenticator".into()
    } else {
        collapsed.chars().take(120).collect()
    }
}

fn decode_migration_payload(raw_uri_utf8: &[u8]) -> Result<Vec<ParsedOtpParam>, MobileError> {
    if raw_uri_utf8.is_empty() || raw_uri_utf8.len() > MAX_MIGRATION_URI_BYTES {
        return Err(MobileError::InvalidInput {
            msg: "otpauth-migration URI exceeds 64 KiB safety cap or is empty".into(),
        });
    }
    let uri = std::str::from_utf8(raw_uri_utf8).map_err(|_| MobileError::InvalidInput {
        msg: "otpauth-migration URI must be valid UTF-8".into(),
    })?;
    let trimmed = uri.trim();
    if !trimmed
        .to_ascii_lowercase()
        .starts_with("otpauth-migration://")
    {
        return Err(MobileError::InvalidInput {
            msg: "URI must start with otpauth-migration://".into(),
        });
    }
    let query =
        trimmed
            .split_once('?')
            .map(|(_, q)| q)
            .ok_or_else(|| MobileError::InvalidInput {
                msg: "otpauth-migration URI missing '?data=' parameter".into(),
            })?;
    let data_val = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("data="))
        .ok_or_else(|| MobileError::InvalidInput {
            msg: "otpauth-migration URI missing 'data=' parameter".into(),
        })?;

    let decoded_param = percent_decode_bytes(data_val)?;
    let b64_clean = Zeroizing::new(
        std::str::from_utf8(&decoded_param)
            .map_err(|_| MobileError::InvalidInput {
                msg: "otpauth-migration data parameter is not valid ASCII/UTF-8".into(),
            })?
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>(),
    );
    let payload = Zeroizing::new(
        STANDARD
            .decode(b64_clean.as_bytes())
            .or_else(|_| STANDARD_NO_PAD.decode(b64_clean.as_bytes()))
            .or_else(|_| URL_SAFE.decode(b64_clean.as_bytes()))
            .or_else(|_| URL_SAFE_NO_PAD.decode(b64_clean.as_bytes()))
            .map_err(|_| MobileError::InvalidInput {
                msg: "Invalid base64 payload in otpauth-migration URI".into(),
            })?,
    );
    if payload.len() > MAX_MIGRATION_PAYLOAD_BYTES {
        return Err(MobileError::InvalidInput {
            msg: "Decoded otpauth-migration payload exceeds 32 KiB limit".into(),
        });
    }

    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos < payload.len() {
        let tag = read_varint(&payload, &mut pos)?;
        let field = tag >> 3;
        let wire = tag & 0x07;
        match (field, wire) {
            (1, 2) => {
                if entries.len() >= MAX_MIGRATION_ENTRIES {
                    return Err(MobileError::InvalidInput {
                        msg: "otpauth-migration payload exceeds 500 entry cap".into(),
                    });
                }
                let raw = read_len_delimited(&payload, &mut pos)?;
                entries.push(parse_otp_param_msg(raw)?);
            }
            _ => skip_field(&payload, &mut pos, wire)?,
        }
    }
    Ok(entries)
}

fn evaluate_otp_entry(p: &ParsedOtpParam) -> (OtpMigrationEntrySummary, Option<Zeroizing<String>>) {
    let raw_name = p.name.trim();
    let (name_issuer, account) = match raw_name.split_once(':') {
        Some((iss, acc)) => (iss.trim().to_string(), acc.trim().to_string()),
        None => (String::new(), raw_name.to_string()),
    };
    let issuer = if !p.issuer.trim().is_empty() {
        p.issuer.trim().to_string()
    } else {
        name_issuer
    };
    let label = sanitize_totp_label(if !issuer.is_empty() {
        &issuer
    } else if !account.is_empty() {
        &account
    } else {
        "Imported Authenticator"
    });

    let alg_name = match p.algorithm {
        0 | 1 => Some("SHA1"),
        2 => Some("SHA256"),
        3 => Some("SHA512"),
        _ => None,
    };
    let digits = match p.digits {
        0 | 1 => Some(6u8),
        2 => Some(8u8),
        _ => None,
    };

    let skip_reason = if p.otp_type == 1 {
        Some("HOTP (counter-based) is not supported — TOTP only".into())
    } else if p.otp_type != 0 && p.otp_type != 2 {
        Some(format!("Unsupported OTP type ({})", p.otp_type))
    } else if alg_name.is_none() {
        Some("Unsupported hash algorithm (SHA1/SHA256/SHA512 only)".into())
    } else if digits.is_none() {
        Some("Unsupported digit count (6 or 8 only)".into())
    } else if p.secret.is_empty() {
        Some("Empty OTP secret".into())
    } else {
        None
    };

    let resolved_alg = alg_name.unwrap_or("UNSUPPORTED");
    let resolved_digits = digits.unwrap_or(0);
    if let Some(reason) = skip_reason {
        return (
            OtpMigrationEntrySummary {
                label,
                issuer,
                account,
                algorithm: resolved_alg.into(),
                digits: resolved_digits,
                supported: false,
                skip_reason: Some(reason),
            },
            None,
        );
    }

    let b32 = base32_encode_nopad(&p.secret);
    let uri = Zeroizing::new(format!(
        "otpauth://totp/{}?secret={}&algorithm={}&digits={}&period=30&issuer={}",
        percent_encode_component(&if !issuer.is_empty() && !account.is_empty() {
            format!("{issuer}:{account}")
        } else if !account.is_empty() {
            account.clone()
        } else {
            label.clone()
        }),
        b32.as_str(),
        resolved_alg,
        resolved_digits,
        percent_encode_component(&issuer),
    ));
    match parse_and_normalize_totp_input(&uri) {
        Ok(norm) => (
            OtpMigrationEntrySummary {
                label,
                issuer,
                account,
                algorithm: resolved_alg.into(),
                digits: resolved_digits,
                supported: true,
                skip_reason: None,
            },
            Some(norm),
        ),
        Err(e) => (
            OtpMigrationEntrySummary {
                label,
                issuer,
                account,
                algorithm: resolved_alg.into(),
                digits: resolved_digits,
                supported: false,
                skip_reason: Some(e.to_string()),
            },
            None,
        ),
    }
}

pub fn preview_otpauth_migration(
    raw_uri_utf8: Vec<u8>,
) -> Result<OtpMigrationPreviewView, MobileError> {
    let raw = Zeroizing::new(raw_uri_utf8);
    let parsed = decode_migration_payload(&raw)?;
    let mut entries = Vec::with_capacity(parsed.len());
    let mut supported_count = 0u32;
    let mut skipped_count = 0u32;
    for p in &parsed {
        let (summary, _norm) = evaluate_otp_entry(p);
        if summary.supported {
            supported_count += 1;
        } else {
            skipped_count += 1;
        }
        entries.push(summary);
    }
    Ok(OtpMigrationPreviewView {
        total_entries: entries.len() as u32,
        supported_count,
        skipped_count,
        entries,
    })
}

pub fn import_otpauth_migration(
    session: &VaultSession,
    raw_uri_utf8: Vec<u8>,
    conflict_policy: &str,
) -> Result<OtpMigrationImportResult, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Bulk TOTP import is unavailable in decoy session".into(),
        });
    }
    let policy = parse_conflict_policy(conflict_policy)?;
    let raw = Zeroizing::new(raw_uri_utf8);
    let parsed = decode_migration_payload(&raw)?;

    let mut existing_sites: HashSet<String> = list_password_summaries(&session.db, session.dek())?
        .into_iter()
        .map(|s| s.website.to_ascii_lowercase())
        .collect();

    let mut imported_count = 0u32;
    let mut updated_count = 0u32;
    let mut skipped_conflicts = 0u32;
    let mut skipped_unsupported = 0u32;

    for p in &parsed {
        let (summary, maybe_norm) = evaluate_otp_entry(p);
        let Some(norm_cfg) = maybe_norm else {
            skipped_unsupported += 1;
            continue;
        };
        let mut target_label = summary.label.clone();
        let lower = target_label.to_ascii_lowercase();
        let exists = existing_sites.contains(&lower);

        let overwrite = if exists {
            match policy {
                ConflictPolicy::Skip => {
                    skipped_conflicts += 1;
                    continue;
                }
                ConflictPolicy::Overwrite => true,
                ConflictPolicy::Rename => {
                    let mut n = 2u32;
                    loop {
                        let cand = format!("{target_label} ({n})");
                        if !existing_sites.contains(&cand.to_ascii_lowercase()) {
                            target_label = cand;
                            break;
                        }
                        n += 1;
                    }
                    false
                }
            }
        } else {
            false
        };

        save_standalone_totp_entry(
            &session.db,
            session.dek(),
            &target_label,
            &summary.account,
            &norm_cfg,
            overwrite,
        )?;
        existing_sites.insert(target_label.to_ascii_lowercase());
        if exists && overwrite {
            updated_count += 1;
        } else {
            imported_count += 1;
        }
    }

    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "TOTP_MIGRATION_IMPORTED",
        "info",
        &format!(
            "imported={imported_count} updated={updated_count} skipped_conflicts={skipped_conflicts} skipped_unsupported={skipped_unsupported}"
        ),
    );

    Ok(OtpMigrationImportResult {
        imported_count,
        updated_count,
        skipped_conflicts,
        skipped_unsupported,
    })
}

// ==================== PHASE 6B: CSV / BITWARDEN JSON / KEEPASS XML IMPORT ====================

fn parse_format_hint(raw: &str) -> Result<ImportFormatHint, MobileError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "auto" => Ok(ImportFormatHint::Auto),
        "chrome_csv" | "chrome" | "edge_csv" => Ok(ImportFormatHint::ChromeCsv),
        "bitwarden_json" | "bitwarden" | "json" => Ok(ImportFormatHint::BitwardenJson),
        "keepass_xml" | "keepass" | "xml" => Ok(ImportFormatHint::KeePassXml),
        "generic_csv" | "csv" => Ok(ImportFormatHint::GenericCsv),
        other => Err(MobileError::InvalidInput {
            msg: format!("Unsupported import format hint '{other}'"),
        }),
    }
}

fn parse_conflict_policy(raw: &str) -> Result<ConflictPolicy, MobileError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "skip" => Ok(ConflictPolicy::Skip),
        "rename" => Ok(ConflictPolicy::Rename),
        "overwrite" => Ok(ConflictPolicy::Overwrite),
        other => Err(MobileError::InvalidInput {
            msg: format!("Unsupported conflict policy '{other}' (use skip, rename, or overwrite)"),
        }),
    }
}

pub fn vault_import_preview(
    session: &VaultSession,
    file_path: &str,
    format_hint: &str,
) -> Result<VaultImportPreviewView, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Vault import is unavailable in decoy session".into(),
        });
    }
    let hint = parse_format_hint(format_hint)?;
    let report = preview_import(
        &session.db,
        session.dek(),
        Path::new(file_path.trim()),
        hint,
    )?;
    Ok(VaultImportPreviewView {
        detected_format: report.detected_format,
        total_passwords: report.total_passwords as u32,
        new_passwords: report.new_passwords as u32,
        conflict_passwords: report.conflict_passwords as u32,
        total_notes: report.total_notes as u32,
        new_notes: report.new_notes as u32,
        conflict_notes: report.conflict_notes as u32,
        skipped_count: report.skipped_count as u32,
        phishing_warning_count: report.phishing_warning_count as u32,
        phishing_warnings: report.phishing_warnings,
        skipped_samples: report
            .skipped_samples
            .into_iter()
            .map(|r| VaultImportSkippedItem {
                row_number: r.row_number as u32,
                reason: r.reason,
            })
            .collect(),
        sample_items: report
            .sample_items
            .into_iter()
            .map(|s| VaultImportSampleItem {
                kind: s.kind,
                title: s.title,
                username: s.username,
                has_totp: s.has_totp,
                conflict: s.conflict,
                phishing_risk: s.phishing_risk,
            })
            .collect(),
    })
}

pub fn vault_import_commit(
    session: &VaultSession,
    file_path: &str,
    format_hint: &str,
    conflict_policy: &str,
    shred_source: bool,
) -> Result<VaultImportCommitView, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Vault import is unavailable in decoy session".into(),
        });
    }
    let hint = parse_format_hint(format_hint)?;
    let policy = parse_conflict_policy(conflict_policy)?;
    let res = commit_import(
        &session.db,
        session.dek(),
        Path::new(file_path.trim()),
        hint,
        policy,
        shred_source,
    )?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "VAULT_BULK_IMPORTED",
        "info",
        &format!(
            "fmt={} pw_new={} pw_upd={} notes_new={} notes_upd={} skip_conf={}",
            res.detected_format,
            res.imported_passwords,
            res.updated_passwords,
            res.imported_notes,
            res.updated_notes,
            res.skipped_conflicts
        ),
    );
    Ok(VaultImportCommitView {
        detected_format: res.detected_format,
        imported_passwords: res.imported_passwords as u32,
        updated_passwords: res.updated_passwords as u32,
        imported_notes: res.imported_notes as u32,
        updated_notes: res.updated_notes as u32,
        skipped_conflicts: res.skipped_conflicts as u32,
        skipped_invalid: res.skipped_invalid as u32,
        source_shredded: res.source_shredded,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn test_session() -> (TempDir, apm_core::config::AppConfig, VaultSession) {
        let dir = TempDir::new().unwrap();
        let cfg = crate::lifecycle_ops::config_for_profile(dir.path(), "default");
        cfg.paths.ensure_dirs().unwrap();
        let sess = VaultSession::create_new_mobile(&cfg, "M4st3r#Vault!2027").unwrap();
        (dir, cfg, sess)
    }

    fn pb_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn pb_bytes(field: u64, data: &[u8], out: &mut Vec<u8>) {
        pb_varint((field << 3) | 2, out);
        pb_varint(data.len() as u64, out);
        out.extend_from_slice(data);
    }

    fn pb_enum(field: u64, val: u64, out: &mut Vec<u8>) {
        pb_varint(field << 3, out);
        pb_varint(val, out);
    }

    fn encode_otp_param(
        secret: &[u8],
        name: &str,
        issuer: &str,
        alg: u64,
        digits: u64,
        otp_type: u64,
    ) -> Vec<u8> {
        let mut b = Vec::new();
        pb_bytes(1, secret, &mut b);
        pb_bytes(2, name.as_bytes(), &mut b);
        pb_bytes(3, issuer.as_bytes(), &mut b);
        if alg != 0 {
            pb_enum(4, alg, &mut b);
        }
        if digits != 0 {
            pb_enum(5, digits, &mut b);
        }
        if otp_type != 0 {
            pb_enum(6, otp_type, &mut b);
        }
        b
    }

    #[test]
    fn locker_import_preview_export_delete_roundtrip() {
        let (dir, cfg, sess) = test_session();
        let src = dir.path().join("recovery.txt");
        std::fs::write(&src, b"backup-code-1234").unwrap();

        let imported = locker_import(
            &sess,
            &cfg.paths,
            src.to_str().unwrap(),
            "offline backup",
            true,
        )
        .unwrap();
        assert!(imported.source_shredded);
        assert!(!src.exists());
        assert_eq!(locker_list(&sess).unwrap().len(), 1);

        let text = locker_preview_text(&sess, &cfg.paths, &imported.file.id).unwrap();
        assert_eq!(text, b"backup-code-1234");

        let preview = locker_preview_bytes(&sess, &cfg.paths, &imported.file.id).unwrap();
        assert_eq!(preview.content_bytes, b"backup-code-1234");

        let dest = dir.path().join("out_recovery.txt");
        let name =
            locker_export(&sess, &cfg.paths, &imported.file.id, dest.to_str().unwrap()).unwrap();
        assert_eq!(name, "recovery.txt");
        assert_eq!(std::fs::read(&dest).unwrap(), b"backup-code-1234");

        assert!(locker_delete(&sess, &cfg.paths, &imported.file.id).unwrap());
        assert!(locker_list(&sess).unwrap().is_empty());
    }

    #[test]
    fn otpauth_migration_roundtrip_and_unsupported_skips() {
        let (_dir, _cfg, sess) = test_session();
        let secret = b"12345678901234567890";
        let mut payload = Vec::new();
        pb_bytes(
            1,
            &encode_otp_param(secret, "GitHub:dev@example.com", "GitHub", 1, 1, 2),
            &mut payload,
        );
        pb_bytes(
            1,
            &encode_otp_param(secret, "alice@work.io", "Acme", 2, 2, 2),
            &mut payload,
        );
        // HOTP should be skipped cleanly.
        pb_bytes(
            1,
            &encode_otp_param(secret, "OldToken", "Legacy", 1, 1, 1),
            &mut payload,
        );
        // MD5 should be skipped cleanly.
        pb_bytes(
            1,
            &encode_otp_param(secret, "WeakAlg", "Bad", 4, 1, 2),
            &mut payload,
        );
        let uri = format!(
            "otpauth-migration://offline?data={}",
            percent_encode_component(&STANDARD.encode(&payload))
        );

        let preview = preview_otpauth_migration(uri.as_bytes().to_vec()).unwrap();
        assert_eq!(preview.total_entries, 4);
        assert_eq!(preview.supported_count, 2);
        assert_eq!(preview.skipped_count, 2);
        assert!(preview.entries[0].supported);
        assert_eq!(preview.entries[1].algorithm, "SHA256");
        assert_eq!(preview.entries[1].digits, 8);
        assert!(!preview.entries[2].supported);
        assert!(!preview.entries[3].supported);

        let res = import_otpauth_migration(&sess, uri.as_bytes().to_vec(), "skip").unwrap();
        assert_eq!(res.imported_count, 2);
        assert_eq!(res.skipped_unsupported, 2);
        assert_eq!(res.skipped_conflicts, 0);

        // Re-importing with skip records conflicts; rename imports copies.
        let res_skip = import_otpauth_migration(&sess, uri.as_bytes().to_vec(), "skip").unwrap();
        assert_eq!(res_skip.skipped_conflicts, 2);
        let res_ren = import_otpauth_migration(&sess, uri.as_bytes().to_vec(), "rename").unwrap();
        assert_eq!(res_ren.imported_count, 2);

        // Malformed payload fails cleanly.
        assert!(
            preview_otpauth_migration(b"otpauth-migration://offline?data=!!!".to_vec()).is_err()
        );
    }

    #[test]
    fn csv_import_preview_and_commit_roundtrip() {
        let (dir, _cfg, sess) = test_session();
        let csv_path = dir.path().join("chrome.csv");
        let csv = "name,url,username,password,note\nGitHub,https://github.com/login,dev@example.com,Str0ng!Pass#2027,work\nExample,https://example.com,alice,Abc123!@#,test\n";
        std::fs::write(&csv_path, csv).unwrap();

        let prev = vault_import_preview(&sess, csv_path.to_str().unwrap(), "auto").unwrap();
        assert_eq!(prev.total_passwords, 2);
        assert_eq!(prev.new_passwords, 2);
        assert_eq!(prev.conflict_passwords, 0);

        let committed =
            vault_import_commit(&sess, csv_path.to_str().unwrap(), "auto", "skip", true).unwrap();
        assert_eq!(committed.imported_passwords, 2);
        assert!(committed.source_shredded);
        assert!(!csv_path.exists());
        assert_eq!(
            list_password_summaries(&sess.db, sess.dek()).unwrap().len(),
            2
        );
    }
}
