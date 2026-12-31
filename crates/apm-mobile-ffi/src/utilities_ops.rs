//! `Phase 5D` deferred utilities: `import_existing_profile`, `create_local_backup`,
//! deterministic offline Note Polisher / Password Analyzer / Generator / Audit, sanitized
//! Crash Viewer, Ed25519 Update Verifier (`verify_release_update`), and signed
//! `browser_allowlist.json` override (`update_browser_allowlist`).

use std::path::{Path, PathBuf};

use apm_core::audit_log::append_sealed_audit_event;
use apm_core::auth::VaultSession;
use apm_core::config::AppConfig;
use apm_core::crash_report::{clear_crash_reports, list_crash_reports, record_crash_report};
use apm_core::db::Database;
use apm_core::fs_security::{replace_file_safely, restrict_file_to_owner};
use apm_core::health::{HealthVaultItem, analyze_vault_health_with_totp};
use apm_core::password_utils::{
    calculate_password_strength, estimate_crack_time, estimate_entropy_bits, generate_password,
    get_strength_label,
};
use apm_core::passwords::{get_decrypted_password, list_password_summaries};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::Deserialize;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::lifecycle_ops::{config_for_profile, ensure_profile_entry};
use crate::types::{
    CrashReportView, LocalBackupResult, MobileError, OfflineNotePolishView,
    OfflinePasswordAdviceView, OfflineSecurityAuditView, ProfileSummaryView, UpdateVerifyResult,
};

#[derive(Debug, Deserialize)]
struct SignedUpdateManifest {
    version_code: u64,
    version_name: String,
    apk_sha256: String,
    download_url: String,
}

fn verify_ed25519_bytes(
    payload: &[u8],
    sig_b64: &str,
    pubkey_b64: &str,
) -> Result<(), MobileError> {
    let pk_bytes = B64
        .decode(pubkey_b64.trim())
        .map_err(|_| MobileError::AuthFailed {
            msg: "invalid pinned Ed25519 public key base64".into(),
        })?;
    let pk_arr: [u8; 32] = pk_bytes
        .as_slice()
        .try_into()
        .map_err(|_| MobileError::AuthFailed {
            msg: "pinned Ed25519 public key must be 32 bytes".into(),
        })?;
    let vk = VerifyingKey::from_bytes(&pk_arr).map_err(|_| MobileError::AuthFailed {
        msg: "invalid Ed25519 public key".into(),
    })?;
    let sig_bytes = B64
        .decode(sig_b64.trim())
        .map_err(|_| MobileError::AuthFailed {
            msg: "invalid Ed25519 signature base64".into(),
        })?;
    let sig_arr: [u8; 64] =
        sig_bytes
            .as_slice()
            .try_into()
            .map_err(|_| MobileError::AuthFailed {
                msg: "Ed25519 signature must be 64 bytes".into(),
            })?;
    let sig = Signature::from_bytes(&sig_arr);
    vk.verify(payload, &sig)
        .map_err(|_| MobileError::AuthFailed {
            msg: "Ed25519 signature verification failed".into(),
        })
}

fn write_private_atomic(dest: &Path, bytes: &[u8]) -> Result<(), MobileError> {
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| MobileError::Internal {
            msg: format!("cannot create parent dir: {e}"),
        })?;
    }
    let tmp = PathBuf::from(format!("{}.tmp.{}", dest.display(), Uuid::new_v4()));
    std::fs::write(&tmp, bytes).map_err(|e| MobileError::Internal {
        msg: format!("failed writing temp file: {e}"),
    })?;
    let _ = restrict_file_to_owner(&tmp);
    replace_file_safely(&tmp, dest).map_err(|e| MobileError::Internal {
        msg: format!("failed committing file: {e}"),
    })?;
    Ok(())
}

// ==================== PROFILE IMPORT & LOCAL BACKUP ====================

pub fn import_existing_profile(
    app_root: &Path,
    db_src_path: &str,
    pepper_src_path: &str,
    profile_name: &str,
) -> Result<ProfileSummaryView, MobileError> {
    let db_path = PathBuf::from(db_src_path.trim());
    let pepper_path = PathBuf::from(pepper_src_path.trim());
    let _ = Database::validate_vault_backup(&db_path)?;
    let pepper_bytes =
        Zeroizing::new(
            std::fs::read(&pepper_path).map_err(|e| MobileError::NotFound {
                msg: format!("cannot read pepper.key: {e}"),
            })?,
        );
    if pepper_bytes.is_empty() {
        return Err(MobileError::InvalidInput {
            msg: "pepper.key cannot be empty".into(),
        });
    }
    let db_bytes = Zeroizing::new(std::fs::read(&db_path).map_err(|e| MobileError::NotFound {
        msg: format!("cannot read passwords.db: {e}"),
    })?);

    let profile_id = format!("p_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let clean_name = if profile_name.trim().is_empty() {
        "Imported Vault"
    } else {
        profile_name.trim()
    };
    let summary = ensure_profile_entry(app_root, &profile_id, clean_name, "#047857")?;
    let cfg = config_for_profile(app_root, &profile_id);
    cfg.paths.ensure_dirs()?;
    write_private_atomic(&cfg.paths.db_path(), db_bytes.as_slice())?;
    write_private_atomic(&cfg.paths.pepper_file(), pepper_bytes.as_slice())?;
    Ok(summary)
}

pub fn create_local_backup(
    session: &VaultSession,
    dest_path: &str,
) -> Result<LocalBackupResult, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "local backup is unavailable in decoy session".into(),
        });
    }
    let trimmed = dest_path.trim();
    if trimmed.is_empty() {
        return Err(MobileError::InvalidInput {
            msg: "backup destination path cannot be empty".into(),
        });
    }
    let dest = PathBuf::from(trimmed);
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| MobileError::Internal {
            msg: format!("cannot create backup parent dir: {e}"),
        })?;
    }
    session.db.create_vault_backup(&dest)?;
    let _ = restrict_file_to_owner(&dest);
    let stats = Database::validate_vault_backup(&dest)?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "LOCAL_BACKUP_CREATED",
        "info",
        &format!("Created local SQLite backup (v{})", stats.schema_version),
    );
    Ok(LocalBackupResult {
        dest_path: dest.to_string_lossy().into_owned(),
        schema_version: stats.schema_version,
        passwords: stats.passwords as u32,
        notes: stats.notes as u32,
    })
}

// ==================== DETERMINISTIC OFFLINE NOTE / PASSWORD / AUDIT TOOLS ====================

/// Deterministic, 100% offline note formatter (zero LLM / zero network).
pub fn rewrite_note_offline(
    text_utf8: Vec<u8>,
    style: &str,
) -> Result<OfflineNotePolishView, MobileError> {
    let raw = Zeroizing::new(text_utf8);
    let text = std::str::from_utf8(&raw).map_err(|_| MobileError::InvalidInput {
        msg: "note text must be valid UTF-8".into(),
    })?;
    let lines: Vec<String> = text
        .replace("\r\n", "\n")
        .lines()
        .map(|l| l.trim().split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| !l.is_empty())
        .collect();
    let mode = style.trim().to_ascii_lowercase();
    let polished = match mode.as_str() {
        "bullet" | "bullets" => lines
            .iter()
            .map(|l| {
                if l.starts_with("- ") || l.starts_with("• ") {
                    l.clone()
                } else {
                    format!("• {l}")
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
        "summary" => {
            if lines.is_empty() {
                String::new()
            } else {
                let first = lines[0].clone();
                let count = lines.len();
                format!("Summary ({count} line(s)):\n{first}")
            }
        }
        _ => lines.join("\n\n"),
    };
    Ok(OfflineNotePolishView {
        style: if mode.is_empty() {
            "clean".into()
        } else {
            mode
        },
        polished_utf8: polished.into_bytes(),
    })
}

pub fn analyze_password_offline(candidate_utf8: Vec<u8>) -> OfflinePasswordAdviceView {
    let raw = Zeroizing::new(candidate_utf8);
    let pw = std::str::from_utf8(&raw).unwrap_or("");
    let score = calculate_password_strength(pw);
    let lbl = get_strength_label(score);
    let entropy = estimate_entropy_bits(pw);
    let mut tips = Vec::new();
    if pw.chars().count() < 16 {
        tips.push("Aim for 16–24+ characters for long-term resistance.".into());
    }
    if !pw.chars().any(|c| c.is_ascii_uppercase()) {
        tips.push("Add uppercase letters (A–Z).".into());
    }
    if !pw.chars().any(|c| c.is_ascii_lowercase()) {
        tips.push("Add lowercase letters (a–z).".into());
    }
    if !pw.chars().any(|c| c.is_ascii_digit()) {
        tips.push("Add digits (0–9).".into());
    }
    if !pw.chars().any(|c| !c.is_ascii_alphanumeric()) {
        tips.push("Add symbols (e.g. @, #, !, %).".into());
    }
    if tips.is_empty() {
        tips.push("Strong character diversity and length.".into());
    }
    OfflinePasswordAdviceView {
        score,
        label: lbl.label,
        entropy_bits: entropy,
        crack_time: estimate_crack_time(score).to_string(),
        tips,
    }
}

pub fn suggest_passwords_offline(count: u8) -> Result<Vec<Vec<u8>>, MobileError> {
    let n = count.clamp(1, 5);
    let mut out = Vec::with_capacity(n as usize);
    for _ in 0..n {
        let pw = generate_password(22, true, true, true, true)?;
        out.push(pw.as_bytes().to_vec());
    }
    Ok(out)
}

pub fn security_audit_offline(
    session: &VaultSession,
) -> Result<OfflineSecurityAuditView, MobileError> {
    let summaries = list_password_summaries(&session.db, session.dek())?;
    let mut items = Vec::with_capacity(summaries.len());
    for s in &summaries {
        if s.quarantined {
            continue;
        }
        if let Ok(full) = get_decrypted_password(&session.db, session.dek(), s.id) {
            items.push(HealthVaultItem {
                website: full.website,
                password: full.password,
                updated_at: full.updated_at,
                has_totp: s.has_totp,
            });
        }
    }
    let report = analyze_vault_health_with_totp(&items);
    let mut lines = Vec::new();
    lines.push(format!(
        "Health score: {}/100 across {} logins.",
        report.score, report.total
    ));
    if report.weak_count > 0 {
        lines.push(format!(
            "Rotate {} weak password(s) immediately.",
            report.weak_count
        ));
    }
    if report.reused_groups_count > 0 {
        lines.push(format!(
            "Replace passwords in {} reused group(s).",
            report.reused_groups_count
        ));
    }
    if report.stale_count > 0 {
        lines.push(format!(
            "Review {} stale login(s) not updated recently.",
            report.stale_count
        ));
    }
    if lines.len() == 1 {
        lines.push("No urgent offline hygiene issues detected.".into());
    }
    Ok(OfflineSecurityAuditView {
        health_score: report.score,
        total_logins: report.total as u32,
        summary_lines: lines,
    })
}

// ==================== SANITIZED CRASH REPORTS ====================

pub fn list_crashes(cfg: &AppConfig) -> Result<Vec<CrashReportView>, MobileError> {
    let list = list_crash_reports(&cfg.paths.log_dir)?;
    Ok(list
        .into_iter()
        .map(|r| CrashReportView {
            id: r.id,
            timestamp_utc: r.timestamp_utc,
            app_version: r.app_version,
            os: r.os,
            source: r.source,
            location: r.location,
            message: r.message,
            details: r.details,
        })
        .collect())
}

pub fn record_frontend_crash(
    cfg: &AppConfig,
    location: &str,
    message: &str,
    details: &str,
) -> Result<CrashReportView, MobileError> {
    let r = record_crash_report(&cfg.paths.log_dir, "android_ui", location, message, details)?;
    Ok(CrashReportView {
        id: r.id,
        timestamp_utc: r.timestamp_utc,
        app_version: r.app_version,
        os: r.os,
        source: r.source,
        location: r.location,
        message: r.message,
        details: r.details,
    })
}

pub fn clear_crashes(cfg: &AppConfig) -> Result<u32, MobileError> {
    Ok(clear_crash_reports(&cfg.paths.log_dir)? as u32)
}

// ==================== SIGNED UPDATE VERIFIER & ALLOWLIST OVERRIDE ====================

pub fn verify_release_update(
    manifest_json: &str,
    sig_b64: &str,
    pinned_ed25519_pk_b64: &str,
    current_version_code: u64,
    min_version_code: u64,
) -> Result<UpdateVerifyResult, MobileError> {
    verify_ed25519_bytes(manifest_json.as_bytes(), sig_b64, pinned_ed25519_pk_b64)?;
    let parsed: SignedUpdateManifest =
        serde_json::from_str(manifest_json).map_err(|e| MobileError::InvalidInput {
            msg: format!("malformed release manifest JSON: {e}"),
        })?;
    let sha = parsed.apk_sha256.trim().to_ascii_lowercase();
    if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(MobileError::InvalidInput {
            msg: "manifest apk_sha256 must be 64 hex characters".into(),
        });
    }
    if !parsed.download_url.starts_with("https://") {
        return Err(MobileError::InvalidInput {
            msg: "manifest download_url must use https://".into(),
        });
    }
    if parsed.version_code < min_version_code {
        return Err(MobileError::AuthFailed {
            msg: format!(
                "update rollback blocked: version_code {} < min_version_code {}",
                parsed.version_code, min_version_code
            ),
        });
    }
    Ok(UpdateVerifyResult {
        version_code: parsed.version_code,
        version_name: parsed.version_name,
        apk_sha256: sha,
        download_url: parsed.download_url,
        update_available: parsed.version_code > current_version_code,
    })
}

pub fn update_browser_allowlist(
    app_root: &Path,
    signed_json: &str,
    sig_b64: &str,
    pinned_ed25519_pk_b64: &str,
) -> Result<u32, MobileError> {
    verify_ed25519_bytes(signed_json.as_bytes(), sig_b64, pinned_ed25519_pk_b64)?;
    let val: serde_json::Value =
        serde_json::from_str(signed_json).map_err(|e| MobileError::InvalidInput {
            msg: format!("malformed browser allowlist JSON: {e}"),
        })?;
    let version = val["version"]
        .as_u64()
        .ok_or_else(|| MobileError::InvalidInput {
            msg: "allowlist JSON missing numeric 'version'".into(),
        })?;
    let bundled_ver = crate::autofill_ops::bundled_allowlist_version();
    if version < bundled_ver {
        return Err(MobileError::AuthFailed {
            msg: format!(
                "browser allowlist rollback blocked: version {version} < bundled {bundled_ver}"
            ),
        });
    }
    let browsers = val["browsers"]
        .as_array()
        .ok_or_else(|| MobileError::InvalidInput {
            msg: "allowlist JSON missing 'browsers' array".into(),
        })?;
    for entry in browsers {
        let pkg = entry["package_name"].as_str().unwrap_or("").trim();
        if pkg.is_empty() {
            return Err(MobileError::InvalidInput {
                msg: "allowlist entry missing 'package_name'".into(),
            });
        }
        let certs = entry["certs_sha256"]
            .as_array()
            .ok_or_else(|| MobileError::InvalidInput {
                msg: "allowlist entry missing 'certs_sha256' array".into(),
            })?;
        if certs.is_empty() {
            return Err(MobileError::InvalidInput {
                msg: "allowlist entry 'certs_sha256' cannot be empty".into(),
            });
        }
        for c in certs {
            let clean: String = c
                .as_str()
                .unwrap_or("")
                .chars()
                .filter(|ch| *ch != ':' && !ch.is_whitespace())
                .collect();
            if clean.len() != 64 || !clean.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(MobileError::InvalidInput {
                    msg: "allowlist entry contains invalid SHA-256 cert fingerprint".into(),
                });
            }
        }
    }
    write_private_atomic(
        &app_root.join("browser_allowlist.override.json"),
        signed_json.as_bytes(),
    )?;
    Ok(browsers.len() as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn offline_note_polisher_and_password_advice_work() {
        let out = rewrite_note_offline(b"  hello   world \r\n\r\n second line ".to_vec(), "bullet")
            .unwrap();
        let text = String::from_utf8(out.polished_utf8).unwrap();
        assert_eq!(text, "• hello world\n• second line");

        let advice = analyze_password_offline(b"weak".to_vec());
        assert!(advice.score < 50);
        assert!(advice.tips.len() >= 2);
        assert_eq!(suggest_passwords_offline(3).unwrap().len(), 3);
    }

    #[test]
    fn verify_release_update_enforces_ed25519_and_rollback_guard() {
        let sk = SigningKey::from_bytes(&[0x44u8; 32]);
        let pk_b64 = B64.encode(sk.verifying_key().to_bytes());
        let manifest = r#"{"version_code":5,"version_name":"1.0.5","apk_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","download_url":"https://github.com/example/app.apk"}"#;
        let sig_b64 = B64.encode(sk.sign(manifest.as_bytes()).to_bytes());

        let ok = verify_release_update(manifest, &sig_b64, &pk_b64, 4, 4).unwrap();
        assert!(ok.update_available);

        // Rollback blocked when version_code < min_version_code.
        assert!(verify_release_update(manifest, &sig_b64, &pk_b64, 4, 6).is_err());

        // Tampered manifest fails signature check.
        assert!(verify_release_update(&format!("{manifest} "), &sig_b64, &pk_b64, 4, 4).is_err());
    }
}
