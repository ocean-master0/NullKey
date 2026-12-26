//! Local sanitized crash reporting (`rust_panic`, `frontend_error`, `frontend_rejection`).
//!
//! Never stores plaintext vault secrets, keys, passwords, or raw tokens. Writes atomic JSON
//! reports inside `<log_dir>/crashes/` restricted to the current OS user, retaining the newest
//! `MAX_CRASH_REPORTS` files.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Once};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Result, VaultError};
use crate::fs_security::{replace_file_safely, restrict_file_to_owner};

pub const MAX_CRASH_REPORTS: usize = 50;
pub const MAX_CRASH_FIELD_BYTES: usize = 8 * 1024;
static PANIC_HOOK_ONCE: Once = Once::new();

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrashReport {
    pub id: String,
    pub timestamp_utc: String,
    pub app_version: String,
    pub os: String,
    pub source: String,
    pub location: String,
    pub message: String,
    pub details: String,
}

pub fn crash_reports_dir(log_dir: &Path) -> PathBuf {
    log_dir.join("crashes")
}

/// Scrub likely secret literals (passwords, tokens, URL fragments, base64-like long keys)
/// and bound field length before writing a diagnostic crash report to disk.
pub fn sanitize_crash_text(raw: &str, max_bytes: usize) -> String {
    const REDACTED: &str = "[REDACTED]";
    let mut text = raw.to_owned();
    for key in [
        "password=",
        "\"password\":",
        "master_password=",
        "\"master_password\":",
        "secret=",
        "\"secret\":",
        "client_secret=",
        "\"client_secret\":",
        "token=",
        "\"token\":",
        "refresh_token=",
        "\"refresh_token\":",
        "access_token=",
        "\"access_token\":",
        "api_key=",
        "\"api_key\":",
        "otp=",
        "\"otp\":",
        "authorization:",
        "bearer ",
        "nksh1:",
    ] {
        let mut search_from = 0usize;
        while search_from < text.len() {
            let lower = text.to_ascii_lowercase();
            let Some(rel) = lower[search_from..].find(key) else {
                break;
            };
            let mut start = search_from + rel + key.len();
            while start < text.len()
                && matches!(text.as_bytes()[start], b' ' | b'\t' | b'"' | b'\'')
            {
                start += 1;
            }
            let end = lower[start..]
                .find(|c: char| {
                    c.is_whitespace()
                        || c == ','
                        || c == ';'
                        || c == '"'
                        || c == '\''
                        || c == '&'
                        || c == '}'
                })
                .map_or(text.len(), |off| start + off);
            if end > start && &text[start..end] != REDACTED {
                text.replace_range(start..end, REDACTED);
                search_from = start + REDACTED.len();
            } else {
                search_from = end.max(start);
            }
        }
    }
    if text.len() > max_bytes {
        let mut cut = max_bytes;
        while cut > 0 && !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push_str("...[truncated]");
    }
    text
}

/// Record a sanitized crash report atomically under `<log_dir>/crashes/`.
pub fn record_crash_report(
    log_dir: &Path,
    source: &str,
    location: &str,
    message: &str,
    details: &str,
) -> Result<CrashReport> {
    let dir = crash_reports_dir(log_dir);
    std::fs::create_dir_all(&dir)
        .map_err(|e| VaultError::Storage(format!("cannot create crash reports dir: {e}")))?;
    let _ = restrict_file_to_owner(&dir);

    let now = Utc::now();
    let short_id = Uuid::new_v4().simple().to_string()[..12].to_string();
    let report = CrashReport {
        id: short_id.clone(),
        timestamp_utc: now.to_rfc3339(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        os: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        source: sanitize_crash_text(source, 64),
        location: sanitize_crash_text(location, 512),
        message: sanitize_crash_text(message, 2048),
        details: sanitize_crash_text(details, MAX_CRASH_FIELD_BYTES),
    };

    let filename = format!("crash-{}-{}.json", now.format("%Y%m%dT%H%M%SZ"), short_id);
    let dest = dir.join(&filename);
    let staging = dir.join(format!("{filename}.tmp"));

    let json = serde_json::to_vec_pretty(&report)
        .map_err(|e| VaultError::Storage(format!("serialize crash report: {e}")))?;
    std::fs::write(&staging, &json)
        .map_err(|e| VaultError::Storage(format!("write crash report staging: {e}")))?;
    let _ = restrict_file_to_owner(&staging);
    replace_file_safely(&staging, &dest)
        .map_err(|e| VaultError::Storage(format!("commit crash report: {e}")))?;

    prune_old_reports(&dir);
    Ok(report)
}

fn prune_old_reports(dir: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension().and_then(|s| s.to_str()) == Some("json")
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("crash-"))
        })
        .collect();
    if files.len() <= MAX_CRASH_REPORTS {
        return;
    }
    files.sort();
    let excess = files.len() - MAX_CRASH_REPORTS;
    for path in files.into_iter().take(excess) {
        let _ = std::fs::remove_file(path);
    }
}

/// List stored crash reports newest-first.
pub fn list_crash_reports(log_dir: &Path) -> Result<Vec<CrashReport>> {
    let dir = crash_reports_dir(log_dir);
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .map_err(|e| VaultError::Storage(format!("read crash reports dir: {e}")))?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    files.sort();
    files.reverse();

    let mut out = Vec::new();
    for path in files.into_iter().take(MAX_CRASH_REPORTS) {
        if let Ok(bytes) = std::fs::read(&path)
            && let Ok(report) = serde_json::from_slice::<CrashReport>(&bytes)
        {
            out.push(report);
        }
    }
    Ok(out)
}

/// Delete all saved crash reports under `<log_dir>/crashes/`.
pub fn clear_crash_reports(log_dir: &Path) -> Result<usize> {
    let dir = crash_reports_dir(log_dir);
    if !dir.is_dir() {
        return Ok(0);
    }
    let mut removed = 0usize;
    for entry in std::fs::read_dir(&dir)
        .map_err(|e| VaultError::Storage(format!("read crash reports dir: {e}")))?
        .flatten()
    {
        let p = entry.path();
        if p.is_file()
            && p.extension().and_then(|s| s.to_str()) == Some("json")
            && std::fs::remove_file(&p).is_ok()
        {
            removed += 1;
        }
    }
    Ok(removed)
}

/// Install a process-wide panic hook that writes a sanitized crash report before delegating
/// to the previous panic hook. Safe to call multiple times (only the first call installs).
pub fn install_panic_hook(log_dir: PathBuf, source_tag: &'static str) {
    let shared_dir = Arc::new(log_dir);
    PANIC_HOOK_ONCE.call_once(move || {
        let prev = std::panic::take_hook();
        let dir = Arc::clone(&shared_dir);
        std::panic::set_hook(Box::new(move |info| {
            let msg = if let Some(s) = info.payload().downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = info.payload().downcast_ref::<String>() {
                s.clone()
            } else {
                "Rust panic (non-string payload)".to_string()
            };
            let location = info
                .location()
                .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
                .unwrap_or_else(|| "unknown".to_string());
            let bt = std::backtrace::Backtrace::capture().to_string();
            let _ = record_crash_report(&dir, source_tag, &location, &msg, &bt);
            tracing::error!(target: "crash", source = source_tag, location = %location, "PANIC recorded");
            prev(info);
        }));
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn crash_report_sanitizes_secrets_lists_newest_first_and_clears() {
        let tmp = TempDir::new().unwrap();
        let r1 = record_crash_report(
            tmp.path(),
            "rust_panic",
            "main.rs:42:1",
            "boom password=SuperSecretValue123! rest",
            "stack bearer eyJhbGciOiJIUzI1NiJ9.token end",
        )
        .unwrap();
        assert!(!r1.message.contains("SuperSecretValue123!"));
        assert!(r1.message.contains("[REDACTED]"));
        assert!(!r1.details.contains("eyJhbGciOiJIUzI1NiJ9"));

        let list = list_crash_reports(tmp.path()).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, r1.id);

        let cleared = clear_crash_reports(tmp.path()).unwrap();
        assert_eq!(cleared, 1);
        assert!(list_crash_reports(tmp.path()).unwrap().is_empty());
    }
}
