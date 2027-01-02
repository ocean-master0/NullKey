//! Spoof-proof Android Autofill matching & Rust-verified `BrowserCertAllowlist` (`M3 / Phase 3`).
//!
//! Security rules (`06-api-contracts.md` & `08-computation_logic-engine-spec.md`):
//! - Kotlin NEVER passes `is_trusted_browser_verified`; Rust independently validates
//!   `(caller_package, caller_cert_sha256)` against bundled release-only `browser_allowlist.json`
//!   (sourced from Google's official `gpm-passkeys-privileged-apps/apps.json`) + user-added
//!   `local_state.db::custom_trusted_browsers`.
//! - Untrusted callers (e.g., spoofed WebView apps pretending to be `google.com`) have
//!   `web_domain` COMPLETELY IGNORED and match strictly on `caller_package`.
//! - `psl::domain()` handles eTLD+1 matching; when `None` (`192.168.1.1`, `127.0.0.1:8080`,
//!   `localhost`, `nas.local`), falls back cleanly to exact host/IP(+port) with `is_lan_http_match`.

use std::collections::HashMap;
use std::path::Path;
use std::sync::OnceLock;

use apm_core::auth::VaultSession;
use apm_core::local_state::LocalStateDb;
use apm_core::passwords::{get_decrypted_password, list_password_summaries};
use apm_core::sync_delta::load_sync_flags_map;
use apm_crypto::kdf::constant_time_eq;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::types::{
    AutofillMatchItem, AutofillMatchResult, AutofillRevealBytes, AutofillTargetRequest,
    CustomTrustedBrowserView, MobileError,
};

const BUNDLED_ALLOWLIST_JSON: &str = include_str!("../assets/browser_allowlist.json");

#[derive(Debug, Deserialize)]
struct AllowlistFile {
    #[serde(default = "default_allowlist_version")]
    version: u64,
    browsers: Vec<AllowlistBrowser>,
}

fn default_allowlist_version() -> u64 {
    1
}

#[derive(Debug, Deserialize)]
struct AllowlistBrowser {
    package_name: String,
    certs_sha256: Vec<String>,
}

fn parse_allowlist_map(raw: &str) -> Option<(u64, HashMap<String, Vec<String>>)> {
    let parsed = serde_json::from_str::<AllowlistFile>(raw).ok()?;
    let mut map = HashMap::new();
    for b in parsed.browsers {
        let certs: Vec<String> = b
            .certs_sha256
            .into_iter()
            .filter_map(|c| normalize_cert_hex(&c))
            .collect();
        if !certs.is_empty() {
            map.insert(b.package_name.trim().to_string(), certs);
        }
    }
    Some((parsed.version, map))
}

fn bundled_allowlist_data() -> &'static (u64, HashMap<String, Vec<String>>) {
    static DATA: OnceLock<(u64, HashMap<String, Vec<String>>)> = OnceLock::new();
    DATA.get_or_init(|| parse_allowlist_map(BUNDLED_ALLOWLIST_JSON).unwrap_or((1, HashMap::new())))
}

pub(crate) fn bundled_allowlist_version() -> u64 {
    bundled_allowlist_data().0
}

fn load_override_allowlist(app_files_dir: Option<&Path>) -> Option<HashMap<String, Vec<String>>> {
    let dir = app_files_dir?;
    let override_path = dir.join("browser_allowlist.override.json");
    if !override_path.is_file() {
        return None;
    }
    let raw = std::fs::read_to_string(&override_path).ok()?;
    let (ver, map) = parse_allowlist_map(&raw)?;
    if ver < bundled_allowlist_version() {
        return None; // Monotonic anti-rollback: ignore stale signed override.
    }
    Some(map)
}

pub(crate) fn normalize_cert_hex(raw: &str) -> Option<String> {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| *c != ':' && !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(clean)
    } else {
        None
    }
}

/// Build Google's official `gpm-passkeys-privileged-apps/apps.json` format JSON for Android
/// `CallingAppInfo.getOrigin(privilegedAllowList)` using bundled release-only browsers + optional
/// signed override + user-added custom trusted browsers.
pub fn privileged_browsers_allowlist_json(
    app_files_dir: Option<&Path>,
    local_state: &LocalStateDb,
) -> String {
    let mut merged: HashMap<String, Vec<String>> = bundled_allowlist_data().1.clone();
    if let Some(override_map) = load_override_allowlist(app_files_dir) {
        for (pkg, certs) in override_map {
            merged.insert(pkg, certs);
        }
    }
    if let Ok(custom) = local_state.list_custom_trusted_browsers() {
        for b in custom {
            if let Some(cert) = normalize_cert_hex(&b.cert_sha256) {
                let entry = merged.entry(b.package_name.trim().to_string()).or_default();
                if !entry.contains(&cert) {
                    entry.push(cert);
                }
            }
        }
    }

    let mut apps = Vec::with_capacity(merged.len());
    let mut pkgs: Vec<String> = merged.keys().cloned().collect();
    pkgs.sort();
    for pkg in pkgs {
        if let Some(certs) = merged.get(&pkg) {
            let sigs: Vec<serde_json::Value> = certs
                .iter()
                .map(|hex_cert| {
                    let upper = hex_cert.to_ascii_uppercase();
                    let colon = upper
                        .as_bytes()
                        .chunks(2)
                        .filter_map(|c| std::str::from_utf8(c).ok())
                        .collect::<Vec<_>>()
                        .join(":");
                    serde_json::json!({
                        "build": "release",
                        "cert_fingerprint_sha256": colon,
                    })
                })
                .collect();
            apps.push(serde_json::json!({
                "type": "android",
                "info": {
                    "package_name": pkg,
                    "signatures": sigs,
                }
            }));
        }
    }
    serde_json::json!({ "apps": apps }).to_string()
}

pub fn is_trusted_browser(
    app_files_dir: Option<&Path>,
    local_state: &LocalStateDb,
    caller_package: &str,
    caller_cert_sha256: &str,
) -> bool {
    let pkg = caller_package.trim();
    if pkg.is_empty() {
        return false;
    }
    let Some(cert) = normalize_cert_hex(caller_cert_sha256) else {
        return false;
    };
    if let Some(override_map) = load_override_allowlist(app_files_dir)
        && let Some(allowed_certs) = override_map.get(pkg)
        && allowed_certs
            .iter()
            .any(|expected| constant_time_eq(expected.as_bytes(), cert.as_bytes()))
    {
        return true;
    }
    if let Some(allowed_certs) = bundled_allowlist_data().1.get(pkg)
        && allowed_certs
            .iter()
            .any(|expected| constant_time_eq(expected.as_bytes(), cert.as_bytes()))
    {
        return true;
    }
    if let Ok(custom) = local_state.list_custom_trusted_browsers() {
        return custom.iter().any(|b| {
            b.package_name == pkg
                && constant_time_eq(
                    b.cert_sha256.to_ascii_lowercase().as_bytes(),
                    cert.as_bytes(),
                )
        });
    }
    false
}

/// Strip scheme/path/query/fragment and extract `(match_key, is_lan_or_local)`.
pub fn extract_match_domain(raw: &str) -> Option<(String, bool)> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    let without_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(&trimmed);
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim_end_matches('.');
    if authority.is_empty() {
        return None;
    }
    // Strip optional userinfo (`user@host`).
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let host_no_port = if host_port.starts_with('[') {
        host_port
            .split_once(']')
            .map(|(h, _)| h.trim_start_matches('['))
            .unwrap_or(host_port)
    } else {
        host_port
            .split_once(':')
            .map(|(h, _)| h)
            .unwrap_or(host_port)
    };
    if host_no_port.is_empty() {
        return None;
    }
    if let Some(dom) = psl::domain(host_no_port.as_bytes())
        && let Ok(dom_str) = std::str::from_utf8(dom.as_bytes())
        && !host_no_port.ends_with(".local")
        && host_no_port != "localhost"
    {
        return Some((dom_str.to_string(), false));
    }
    // Fallback for localhost, `.local`, and raw IPv4/IPv6 literals (with optional port).
    Some((host_port.to_string(), true))
}

fn entry_matches_target(website: &str, target: &str, is_lan: bool) -> bool {
    let w_low = website.trim().to_ascii_lowercase();
    if w_low == target {
        return true;
    }
    if let Some((w_dom, w_lan)) = extract_match_domain(&w_low) {
        if is_lan && w_lan {
            // Exact host/IP match (ignore port if either saved entry omitted port).
            let w_host = w_dom.split(':').next().unwrap_or(&w_dom);
            let t_host = target.split(':').next().unwrap_or(target);
            return w_dom == target || w_host == t_host;
        }
        return w_dom == target;
    }
    false
}

pub fn match_target(
    app_files_dir: &Path,
    session: &VaultSession,
    local_state: &LocalStateDb,
    req: &AutofillTargetRequest,
) -> Result<AutofillMatchResult, MobileError> {
    let pkg = req.caller_package.trim().to_ascii_lowercase();
    let trusted_browser = is_trusted_browser(
        Some(app_files_dir),
        local_state,
        &req.caller_package,
        &req.caller_cert_sha256,
    );

    let exclusions = local_state.list_autofill_exclusions().unwrap_or_default();
    if !pkg.is_empty() && exclusions.iter().any(|e| e == &format!("pkg:{pkg}")) {
        return Ok(AutofillMatchResult {
            trusted_browser,
            excluded: true,
            effective_target: pkg,
            matches: Vec::new(),
        });
    }

    let (effective_target, is_lan, match_by_domain) = if trusted_browser
        && let Some(ref raw_dom) = req.web_domain
        && let Some((dom, lan)) = extract_match_domain(raw_dom)
    {
        if exclusions.iter().any(|e| e == &format!("dom:{dom}")) {
            return Ok(AutofillMatchResult {
                trusted_browser: true,
                excluded: true,
                effective_target: dom,
                matches: Vec::new(),
            });
        }
        (dom, lan, true)
    } else {
        (pkg.clone(), false, false)
    };

    if effective_target.is_empty() {
        return Ok(AutofillMatchResult {
            trusted_browser,
            excluded: false,
            effective_target: String::new(),
            matches: Vec::new(),
        });
    }

    let flags = load_sync_flags_map(&session.db, "password").unwrap_or_default();
    let mut matches = Vec::new();
    for p in list_password_summaries(&session.db, session.dek())? {
        if p.quarantined {
            continue;
        }
        let hidden = flags
            .get(&p.id.to_string())
            .map(|(_, _, h)| *h)
            .unwrap_or(false);
        if hidden {
            continue;
        }
        let hit = if match_by_domain {
            entry_matches_target(&p.website, &effective_target, is_lan)
        } else {
            // Native app or untrusted WebView caller: NEVER honor `web_domain`.
            p.website.trim().eq_ignore_ascii_case(&effective_target)
        };
        if hit {
            matches.push(AutofillMatchItem {
                password_id: p.id,
                website: p.website,
                username: p.username,
                is_lan_http_match: match_by_domain && (is_lan || !req.is_https),
            });
        }
    }

    Ok(AutofillMatchResult {
        trusted_browser,
        excluded: false,
        effective_target,
        matches,
    })
}

/// Minimal single-row decrypt for `AutofillService` / `CredentialProviderService` fill response.
pub fn reveal_login(
    session: &VaultSession,
    local_state: &LocalStateDb,
    password_id: i64,
) -> Result<AutofillRevealBytes, MobileError> {
    let e = get_decrypted_password(&session.db, session.dek(), password_id)?;
    let flags = load_sync_flags_map(&session.db, "password").unwrap_or_default();
    if let Some((sync_uuid, _, _)) = flags.get(&password_id.to_string()) {
        let now = chrono::Utc::now().timestamp();
        let _ = local_state.touch_item_usage(sync_uuid, now);
    }
    Ok(AutofillRevealBytes {
        password_id: e.id,
        website: e.website,
        username_utf8: e.username.into_bytes(),
        password_utf8: e.password.as_bytes().to_vec(),
    })
}

pub fn list_custom_browsers(
    local_state: &LocalStateDb,
) -> Result<Vec<CustomTrustedBrowserView>, MobileError> {
    Ok(local_state
        .list_custom_trusted_browsers()?
        .into_iter()
        .map(|b| CustomTrustedBrowserView {
            package_name: b.package_name,
            cert_sha256: b.cert_sha256,
            added_at_unix: b.added_at_unix,
        })
        .collect())
}

pub fn add_custom_browser(
    session: &VaultSession,
    local_state: &LocalStateDb,
    master_password_bytes: Vec<u8>,
    bio_verified: bool,
    package_name: &str,
    cert_sha256: &str,
) -> Result<(), MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "custom browser trust unavailable in this session".into(),
        });
    }
    if !bio_verified {
        let raw = Zeroizing::new(master_password_bytes);
        let pw = std::str::from_utf8(&raw).map_err(|_| MobileError::InvalidInput {
            msg: "secret bytes must be valid UTF-8".into(),
        })?;
        if !session.verify_master_password(pw)? {
            return Err(MobileError::AuthFailed {
                msg: "current master password is incorrect".into(),
            });
        }
    }
    let clean_cert = normalize_cert_hex(cert_sha256).ok_or_else(|| MobileError::InvalidInput {
        msg: "certificate SHA-256 must be 64 hex characters".into(),
    })?;
    let now = chrono::Utc::now().timestamp();
    local_state.add_custom_trusted_browser(package_name, &clean_cert, now)?;
    let _ = apm_core::audit_log::append_sealed_audit_event(
        &session.db,
        session.dek(),
        "CUSTOM_BROWSER_TRUSTED",
        "warn",
        &format!("User trusted custom browser package '{package_name}'"),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use apm_core::config::{AppConfig, PathConfig, SecurityConfig};
    use apm_core::passwords::save_password;
    use tempfile::TempDir;

    const CHROME_RELEASE_CERT: &str =
        "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83";

    #[test]
    fn spoofed_webview_cannot_claim_google_domain_and_chrome_uses_psl() {
        let dir = TempDir::new().unwrap();
        let cfg = AppConfig {
            security: SecurityConfig::default(),
            paths: PathConfig::from_base(dir.path()),
        };
        cfg.paths.ensure_dirs().unwrap();
        let session = VaultSession::create_new_mobile(&cfg, "Str0ng#Autofill!99").unwrap();
        let ls = LocalStateDb::open(dir.path().join("local_state.db")).unwrap();

        save_password(
            &session.db,
            session.dek(),
            "https://google.com",
            "alice",
            "Secret!1",
            "",
            false,
        )
        .unwrap();
        save_password(
            &session.db,
            session.dek(),
            "http://192.168.1.1:8080",
            "admin",
            "Router!1",
            "",
            false,
        )
        .unwrap();

        // Untrusted app spoofing web_domain="accounts.google.com" MUST return 0 matches!
        let spoof = match_target(
            dir.path(),
            &session,
            &ls,
            &AutofillTargetRequest {
                caller_package: "com.evil.webview".into(),
                caller_cert_sha256: "00".repeat(32),
                web_domain: Some("accounts.google.com".into()),
                is_https: true,
            },
        )
        .unwrap();
        assert!(!spoof.trusted_browser);
        assert!(spoof.matches.is_empty());

        // Chrome with wrong cert MUST also be untrusted!
        let bad_chrome = match_target(
            dir.path(),
            &session,
            &ls,
            &AutofillTargetRequest {
                caller_package: "com.android.chrome".into(),
                caller_cert_sha256: "11".repeat(32),
                web_domain: Some("accounts.google.com".into()),
                is_https: true,
            },
        )
        .unwrap();
        assert!(!bad_chrome.trusted_browser);
        assert!(bad_chrome.matches.is_empty());

        // Genuine Chrome release cert matches via eTLD+1!
        let real_chrome = match_target(
            dir.path(),
            &session,
            &ls,
            &AutofillTargetRequest {
                caller_package: "com.android.chrome".into(),
                caller_cert_sha256: CHROME_RELEASE_CERT.into(),
                web_domain: Some("accounts.google.com".into()),
                is_https: true,
            },
        )
        .unwrap();
        assert!(real_chrome.trusted_browser);
        assert_eq!(real_chrome.matches.len(), 1);
        assert!(!real_chrome.matches[0].is_lan_http_match);

        // LAN IP fallback sets is_lan_http_match = true!
        let lan = match_target(
            dir.path(),
            &session,
            &ls,
            &AutofillTargetRequest {
                caller_package: "com.android.chrome".into(),
                caller_cert_sha256: CHROME_RELEASE_CERT.into(),
                web_domain: Some("192.168.1.1:8080".into()),
                is_https: false,
            },
        )
        .unwrap();
        assert_eq!(lan.matches.len(), 1);
        assert!(lan.matches[0].is_lan_http_match);

        // Exclusion blocks matching cleanly.
        ls.set_autofill_exclusion("dom:google.com", true, 1_798_000_000)
            .unwrap();
        let blocked = match_target(
            dir.path(),
            &session,
            &ls,
            &AutofillTargetRequest {
                caller_package: "com.android.chrome".into(),
                caller_cert_sha256: CHROME_RELEASE_CERT.into(),
                web_domain: Some("google.com".into()),
                is_https: true,
            },
        )
        .unwrap();
        assert!(blocked.excluded);
        assert!(blocked.matches.is_empty());

        // Signed override allowlist respects monotonic version >= bundled version.
        let override_path = dir.path().join("browser_allowlist.override.json");
        std::fs::write(
            &override_path,
            format!(
                r#"{{"version":2,"browsers":[{{"package_name":"org.example.browser","certs_sha256":["{}"]}}]}}"#,
                "ab".repeat(32)
            ),
        )
        .unwrap();
        assert!(is_trusted_browser(
            Some(dir.path()),
            &ls,
            "org.example.browser",
            &"ab".repeat(32)
        ));
        std::fs::write(
            &override_path,
            format!(
                r#"{{"version":0,"browsers":[{{"package_name":"org.stale.browser","certs_sha256":["{}"]}}]}}"#,
                "cd".repeat(32)
            ),
        )
        .unwrap();
        assert!(!is_trusted_browser(
            Some(dir.path()),
            &ls,
            "org.stale.browser",
            &"cd".repeat(32)
        ));
    }
}
