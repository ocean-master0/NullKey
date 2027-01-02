//! `Phase 5D` deferred utilities: `import_existing_profile`, `create_local_backup`,
//! deterministic offline Note Polisher / Password Analyzer / Generator / Audit, sanitized
//! Crash Viewer, Ed25519 Update Verifier (`verify_release_update`), and signed
//! `browser_allowlist.json` override (`update_browser_allowlist`).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use apm_core::audit_log::append_sealed_audit_event;
use apm_core::auth::VaultSession;
use apm_core::config::AppConfig;
use apm_core::crash_report::{clear_crash_reports, list_crash_reports, record_crash_report};
use apm_core::db::Database;
use apm_core::fs_security::{replace_file_safely, restrict_file_to_owner};
use apm_core::local_state::LocalStateDb;
use apm_core::password_utils::{
    calculate_password_strength, estimate_crack_time, estimate_entropy_bits, generate_password,
    get_strength_label,
};
use apm_services::net_guard::OutboundNetGuard;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use reqwest::Client;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::lifecycle_ops::{config_for_profile, ensure_profile_entry};
use crate::types::{
    CrashReportView, LocalBackupResult, MobileError, OfflineNotePolishView,
    OfflinePasswordAdviceView, OfflineSecurityAuditView, ProfileSummaryView, RemoteUpdateCheckView,
    UpdateVerifyResult,
};

const GITHUB_RELEASES_API: &str =
    "https://api.github.com/repos/ocean-master0/NullKey/releases?per_page=15";
const GITHUB_ALLOWED_DL_PREFIX: &str =
    "https://github.com/ocean-master0/NullKey/releases/download/mobile-v";
const MAX_UPDATE_APK_BYTES: u64 = 60 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 64 * 1024;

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
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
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
    let report = crate::vault_ops::compute_vault_health(session)?;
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
        total_logins: report.total,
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

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    #[serde(default)]
    body: String,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

fn parse_mobile_semver(tag: &str) -> Option<(u64, u64, u64)> {
    let ver = tag.strip_prefix("mobile-v")?;
    let core = ver.split('-').next()?;
    let mut parts = core.split('.');
    let maj = parts.next()?.parse::<u64>().ok()?;
    let min = parts.next()?.parse::<u64>().ok()?;
    let pat = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((maj, min, pat))
}

/// Format a `reqwest::Error` with its full `.source()` chain while stripping any URL.
pub(crate) fn format_reqwest_error(err: reqwest::Error) -> String {
    let mut tail = Vec::new();
    let mut cur: Option<&dyn std::error::Error> = std::error::Error::source(&err);
    let mut depth = 0usize;
    while let Some(src) = cur {
        if depth >= 5 {
            break;
        }
        let s = src.to_string();
        if !s.is_empty() && tail.last() != Some(&s) {
            tail.push(s);
        }
        cur = src.source();
        depth += 1;
    }
    let head = err.without_url().to_string();
    let mut parts = Vec::with_capacity(1 + tail.len());
    parts.push(head);
    for item in tail {
        if parts.last() != Some(&item) {
            parts.push(item);
        }
    }
    parts.join(": ")
}

fn build_updater_http_client() -> Result<Client, MobileError> {
    Client::builder()
        .use_rustls_tls()
        .timeout(Duration::from_secs(30))
        .user_agent("NullKey-Mobile-Updater/1.2")
        .build()
        .map_err(|e| MobileError::Internal {
            msg: format!("HTTP client init failed: {}", format_reqwest_error(e)),
        })
}

/// Check GitHub releases strictly for `mobile-v*` tags (never `/releases/latest`, which belongs
/// to Desktop). Respects `Strict Offline Mode`, verifies offline Ed25519 `manifest.json.sig`,
/// and enforces monotonic `version_code >= current_version_code`.
pub fn check_github_mobile_update(
    net_guard: &OutboundNetGuard,
    local_state: &LocalStateDb,
    runtime: &tokio::runtime::Runtime,
    current_version_code: u64,
    pinned_ed25519_pk_b64: &str,
) -> Result<RemoteUpdateCheckView, MobileError> {
    net_guard.check_allowed(local_state, "mobile_updater_check", "api.github.com")?;
    runtime.block_on(async {
        let client = build_updater_http_client()?;
        let resp = client
            .get(GITHUB_RELEASES_API)
            .header("Accept", "application/vnd.github+json")
            .send()
            .await
            .map_err(|e| MobileError::Internal {
                msg: format!("GitHub update check failed: {}", format_reqwest_error(e)),
            })?;
        let status = resp.status();
        let raw_list = resp.bytes().await.map_err(|e| MobileError::Internal {
            msg: format!(
                "failed reading GitHub response: {}",
                format_reqwest_error(e)
            ),
        })?;
        let _ = net_guard.record_completed(
            local_state,
            "mobile_updater_check",
            "api.github.com",
            0,
            raw_list.len() as u64,
        );
        if !status.is_success() {
            return Err(MobileError::Internal {
                msg: format!("GitHub API returned HTTP {status}"),
            });
        }
        let releases: Vec<GithubRelease> =
            serde_json::from_slice(&raw_list).map_err(|e| MobileError::InvalidInput {
                msg: format!("malformed GitHub releases JSON: {e}"),
            })?;

        let best = releases
            .into_iter()
            .filter(|r| !r.draft && !r.prerelease)
            .filter_map(|r| parse_mobile_semver(&r.tag_name).map(|sv| (sv, r)))
            .max_by_key(|(sv, _)| *sv);

        let Some((_sv, rel)) = best else {
            return Err(MobileError::NotFound {
                msg: "no published mobile-v* release found on GitHub".into(),
            });
        };

        let manifest_asset = rel
            .assets
            .iter()
            .find(|a| a.name == "manifest.json")
            .ok_or_else(|| MobileError::NotFound {
                msg: format!("release {} is missing signed manifest.json", rel.tag_name),
            })?;
        let sig_asset = rel
            .assets
            .iter()
            .find(|a| a.name == "manifest.json.sig")
            .ok_or_else(|| MobileError::NotFound {
                msg: format!(
                    "release {} is missing Ed25519 manifest.json.sig",
                    rel.tag_name
                ),
            })?;

        if !manifest_asset
            .browser_download_url
            .starts_with(GITHUB_ALLOWED_DL_PREFIX)
            || !sig_asset
                .browser_download_url
                .starts_with(GITHUB_ALLOWED_DL_PREFIX)
        {
            return Err(MobileError::AuthFailed {
                msg: "release asset URL failed NullKey GitHub origin check".into(),
            });
        }

        net_guard.check_allowed(local_state, "mobile_updater_manifest", "github.com")?;
        let m_bytes = client
            .get(&manifest_asset.browser_download_url)
            .send()
            .await
            .map_err(|e| MobileError::Internal {
                msg: format!(
                    "failed downloading manifest.json: {}",
                    format_reqwest_error(e)
                ),
            })?
            .error_for_status()
            .map_err(|e| MobileError::Internal {
                msg: format!("manifest.json HTTP error: {}", format_reqwest_error(e)),
            })?
            .bytes()
            .await
            .map_err(|e| MobileError::Internal {
                msg: format!("manifest.json read error: {}", format_reqwest_error(e)),
            })?;
        let s_bytes = client
            .get(&sig_asset.browser_download_url)
            .send()
            .await
            .map_err(|e| MobileError::Internal {
                msg: format!(
                    "failed downloading manifest.json.sig: {}",
                    format_reqwest_error(e)
                ),
            })?
            .error_for_status()
            .map_err(|e| MobileError::Internal {
                msg: format!("manifest.json.sig HTTP error: {}", format_reqwest_error(e)),
            })?
            .bytes()
            .await
            .map_err(|e| MobileError::Internal {
                msg: format!("manifest.json.sig read error: {}", format_reqwest_error(e)),
            })?;
        let _ = net_guard.record_completed(
            local_state,
            "mobile_updater_manifest",
            "github.com",
            0,
            (m_bytes.len() + s_bytes.len()) as u64,
        );

        if m_bytes.len() > MAX_MANIFEST_BYTES || s_bytes.len() > 256 {
            return Err(MobileError::InvalidInput {
                msg: "update manifest exceeds size limits".into(),
            });
        }
        let manifest_str =
            std::str::from_utf8(&m_bytes).map_err(|_| MobileError::InvalidInput {
                msg: "manifest.json is not valid UTF-8".into(),
            })?;
        let sig_str = std::str::from_utf8(&s_bytes).map_err(|_| MobileError::InvalidInput {
            msg: "manifest.json.sig is not valid UTF-8".into(),
        })?;
        let verified = verify_release_update(
            manifest_str,
            sig_str.trim(),
            pinned_ed25519_pk_b64,
            current_version_code,
            current_version_code,
        )?;
        if !verified.download_url.starts_with(GITHUB_ALLOWED_DL_PREFIX) {
            return Err(MobileError::AuthFailed {
                msg: "manifest download_url failed NullKey GitHub release origin check".into(),
            });
        }
        Ok(RemoteUpdateCheckView {
            update_available: verified.update_available,
            version_code: verified.version_code,
            version_name: verified.version_name,
            tag_name: rel.tag_name,
            apk_sha256: verified.apk_sha256,
            download_url: verified.download_url,
            release_notes: rel.body.chars().take(1_200).collect(),
            verified_ed25519: true,
        })
    })
}

/// Download a verified release APK into `dest_path`, enforce 60 MiB cap, and verify SHA-256.
/// Deletes partial/mismatched file immediately on any error.
pub fn download_and_verify_update_apk(
    net_guard: &OutboundNetGuard,
    local_state: &LocalStateDb,
    runtime: &tokio::runtime::Runtime,
    download_url: &str,
    expected_sha256: &str,
    dest_path: &str,
) -> Result<u64, MobileError> {
    if !download_url.starts_with(GITHUB_ALLOWED_DL_PREFIX) {
        return Err(MobileError::AuthFailed {
            msg: "download_url rejected: must originate from NullKey mobile-v* releases".into(),
        });
    }
    let exp = expected_sha256.trim().to_ascii_lowercase();
    if exp.len() != 64 || !exp.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(MobileError::InvalidInput {
            msg: "expected_sha256 must be 64 hex characters".into(),
        });
    }
    net_guard.check_allowed(local_state, "mobile_updater_apk", "github.com")?;

    let dest = PathBuf::from(dest_path.trim());
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| MobileError::Internal {
            msg: format!("failed creating updates dir: {e}"),
        })?;
    }
    let tmp = PathBuf::from(format!("{}.part.{}", dest.display(), Uuid::new_v4()));

    let res = runtime.block_on(async {
        let client = build_updater_http_client()?;
        let mut resp = client
            .get(download_url)
            .send()
            .await
            .map_err(|e| MobileError::Internal {
                msg: format!("APK download failed: {}", format_reqwest_error(e)),
            })?
            .error_for_status()
            .map_err(|e| MobileError::Internal {
                msg: format!("APK download HTTP error: {}", format_reqwest_error(e)),
            })?;
        let mut file = std::fs::File::create(&tmp).map_err(|e| MobileError::Internal {
            msg: format!("failed creating APK staging file: {e}"),
        })?;
        let mut hasher = Sha256::new();
        let mut total: u64 = 0;
        while let Some(chunk) = resp.chunk().await.map_err(|e| MobileError::Internal {
            msg: format!("APK stream error: {}", format_reqwest_error(e)),
        })? {
            total = total.saturating_add(chunk.len() as u64);
            if total > MAX_UPDATE_APK_BYTES {
                return Err(MobileError::InvalidInput {
                    msg: "APK exceeds 60 MiB safety limit".into(),
                });
            }
            hasher.update(&chunk);
            file.write_all(&chunk).map_err(|e| MobileError::Internal {
                msg: format!("failed writing APK chunk: {e}"),
            })?;
        }
        file.flush().map_err(|e| MobileError::Internal {
            msg: format!("failed flushing APK: {e}"),
        })?;
        let _ =
            net_guard.record_completed(local_state, "mobile_updater_apk", "github.com", 0, total);
        let actual_hex = hex::encode(hasher.finalize());
        if !apm_crypto::kdf::constant_time_eq(actual_hex.as_bytes(), exp.as_bytes()) {
            return Err(MobileError::AuthFailed {
                msg: "downloaded APK SHA-256 mismatch — file deleted".into(),
            });
        }
        Ok(total)
    });

    match res {
        Ok(total) => {
            replace_file_safely(&tmp, &dest).map_err(|e| MobileError::Internal {
                msg: format!("failed finalizing APK: {e}"),
            })?;
            Ok(total)
        }
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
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
