//! Built-in per-login live Site Authenticator (`Doc 16`, RFC 6238 TOTP via `totp-rs`).
//!
//! Accepts both `otpauth://totp/...` provisioning URIs and raw Base32 secret keys
//! (tolerating spaces/hyphens/lowercase). Secrets are serialized cleanly inside `Zeroizing`
//! strings and evaluated deterministically against `unix_secs` for full unit-test parity.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use totp_rs::{Algorithm, Builder, Secret, Totp};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Result, ServiceError};

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct NormalizedTotpConfig {
    secret_b32: String,
    algorithm: String, // "SHA1" | "SHA256" | "SHA512"
    digits: u8,        // 6 | 8
    period: u64,       // 15..=120 (default 30)
    issuer: Option<String>,
    account: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveTotpCode {
    pub code: String,
    pub remaining_seconds: u64,
    pub period_seconds: u64,
    pub algorithm: String,
    pub issuer: Option<String>,
}

fn clean_base32_secret(raw: &str) -> Result<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.len() < 8 {
        return Err(ServiceError::TwoFactor(
            "Authenticator secret is too short (need at least 8 Base32 characters).".into(),
        ));
    }
    Secret::try_from_base32(&cleaned).map_err(|e| {
        ServiceError::TwoFactor(format!("Invalid Base32 authenticator secret: {e:?}"))
    })?;
    Ok(cleaned)
}

fn parse_algorithm(raw: &str) -> Result<Algorithm> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "" | "SHA1" | "HMAC-SHA1" => Ok(Algorithm::SHA1),
        "SHA256" | "HMAC-SHA256" => Ok(Algorithm::SHA256),
        "SHA512" | "HMAC-SHA512" => Ok(Algorithm::SHA512),
        other => Err(ServiceError::TwoFactor(format!(
            "Unsupported TOTP algorithm '{other}' (expected SHA1, SHA256, or SHA512)"
        ))),
    }
}

fn canonical_alg_name(alg: Algorithm) -> &'static str {
    match alg {
        Algorithm::SHA1 => "SHA1",
        Algorithm::SHA256 => "SHA256",
        Algorithm::SHA512 => "SHA512",
        _ => "SHA1",
    }
}

/// Parses an `otpauth://totp/...` URI or raw Base32 key into canonical encrypted-ready JSON.
pub fn parse_and_normalize_totp_input(raw: &str) -> Result<Zeroizing<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ServiceError::TwoFactor(
            "Authenticator secret cannot be empty.".into(),
        ));
    }

    let cfg = if trimmed.to_ascii_lowercase().starts_with("otpauth://") {
        let parsed = Url::parse(trimmed)
            .map_err(|e| ServiceError::TwoFactor(format!("Invalid otpauth URI: {e}")))?;
        if parsed.host_str() != Some("totp") {
            return Err(ServiceError::TwoFactor(
                "Only otpauth://totp/ links are supported (HOTP not supported).".into(),
            ));
        }

        let mut secret_raw = None;
        let mut alg = Algorithm::SHA1;
        let mut digits: u8 = 6;
        let mut period: u64 = 30;
        let mut issuer: Option<String> = None;

        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "secret" => secret_raw = Some(v.into_owned()),
                "algorithm" => alg = parse_algorithm(&v)?,
                "digits" => {
                    digits = v
                        .parse::<u8>()
                        .map_err(|_| ServiceError::TwoFactor("Invalid TOTP digits".into()))?;
                }
                "period" => {
                    period = v
                        .parse::<u64>()
                        .map_err(|_| ServiceError::TwoFactor("Invalid TOTP period".into()))?;
                }
                "issuer" if !v.trim().is_empty() => issuer = Some(v.trim().to_string()),
                _ => {}
            }
        }

        if !(digits == 6 || digits == 8) {
            return Err(ServiceError::TwoFactor(
                "TOTP digits must be 6 or 8.".into(),
            ));
        }
        if !(15..=120).contains(&period) {
            return Err(ServiceError::TwoFactor(
                "TOTP period must be between 15 and 120 seconds.".into(),
            ));
        }

        let secret_b32 = clean_base32_secret(
            secret_raw
                .as_deref()
                .ok_or_else(|| ServiceError::TwoFactor("otpauth URI missing secret=".into()))?,
        )?;

        let label_raw = percent_decode_utf8(parsed.path().trim_start_matches('/'));
        let (label_issuer, account) = match label_raw.split_once(':') {
            Some((iss, acc)) => (
                Some(iss.trim().to_string()).filter(|s| !s.is_empty()),
                Some(acc.trim().to_string()).filter(|s| !s.is_empty()),
            ),
            None => (
                None,
                Some(label_raw.trim().to_string()).filter(|s| !s.is_empty()),
            ),
        };

        NormalizedTotpConfig {
            secret_b32,
            algorithm: canonical_alg_name(alg).to_string(),
            digits,
            period,
            issuer: issuer.or(label_issuer),
            account,
        }
    } else {
        let secret_b32 = clean_base32_secret(trimmed)?;
        NormalizedTotpConfig {
            secret_b32,
            algorithm: "SHA1".to_string(),
            digits: 6,
            period: 30,
            issuer: None,
            account: None,
        }
    };

    let json = serde_json::to_string(&cfg)
        .map_err(|e| ServiceError::TwoFactor(format!("Failed serializing TOTP config: {e}")))?;
    Ok(Zeroizing::new(json))
}

fn load_normalized(raw_stored: &str) -> Result<NormalizedTotpConfig> {
    if let Ok(cfg) = serde_json::from_str::<NormalizedTotpConfig>(raw_stored) {
        return Ok(cfg);
    }
    // Fallback if legacy/test stored raw Base32 directly
    let normalized = parse_and_normalize_totp_input(raw_stored)?;
    serde_json::from_str(&normalized)
        .map_err(|e| ServiceError::TwoFactor(format!("Invalid stored TOTP config: {e}")))
}

fn build_totp_from_cfg(cfg: &NormalizedTotpConfig, fallback_account: &str) -> Result<Totp> {
    let secret = Secret::try_from_base32(&cfg.secret_b32)
        .map_err(|e| ServiceError::TwoFactor(format!("Invalid stored Base32 secret: {e:?}")))?;
    let alg = parse_algorithm(&cfg.algorithm)?;
    let acc = cfg
        .account
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_account);
    Ok(Builder::new()
        .with_algorithm(alg)
        .with_digits(cfg.digits)
        .with_skew(1)
        .with_step_duration(cfg.period)
        .with_secret(secret)
        .with_account_name(acc)
        .with_issuer(cfg.issuer.as_deref())
        .build_noncompliant())
}

pub fn generate_current_otp_at(raw_stored: &str, unix_secs: u64) -> Result<LiveTotpCode> {
    let cfg = load_normalized(raw_stored)?;
    let totp = build_totp_from_cfg(&cfg, "account")?;
    let code = totp.generate(unix_secs).to_string();
    let period = cfg.period.max(1);
    let remaining_seconds = period - (unix_secs % period);

    Ok(LiveTotpCode {
        code,
        remaining_seconds,
        period_seconds: period,
        algorithm: cfg.algorithm.clone(),
        issuer: cfg.issuer.clone(),
    })
}

pub fn generate_current_otp(raw_stored: &str) -> Result<LiveTotpCode> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| ServiceError::TwoFactor(format!("System clock error: {e}")))?
        .as_secs();
    generate_current_otp_at(raw_stored, now)
}

pub fn to_otpauth_uri(
    raw_stored: &str,
    fallback_site: &str,
    fallback_user: &str,
) -> Result<Zeroizing<String>> {
    let mut cfg = load_normalized(raw_stored)?;
    if cfg.issuer.is_none() && !fallback_site.trim().is_empty() {
        cfg.issuer = Some(fallback_site.trim().to_string());
    }
    let acc = if fallback_user.trim().is_empty() {
        "account"
    } else {
        fallback_user.trim()
    };
    let totp = build_totp_from_cfg(&cfg, acc)?;
    let url = totp
        .to_url()
        .map_err(|e| ServiceError::TwoFactor(format!("Failed building otpauth URL: {e}")))?;
    Ok(Zeroizing::new(url))
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_utf8(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_6238_and_otpauth_uri_parsing_work_accurately() {
        // Messy lowercase + spaces raw Base32
        let norm = parse_and_normalize_totp_input("jbsw y3dp ehpK 3pxp").unwrap();
        let live = generate_current_otp_at(&norm, 59).unwrap();
        assert_eq!(live.code.len(), 6);
        assert_eq!(live.period_seconds, 30);
        assert_eq!(live.remaining_seconds, 1);
        assert_eq!(live.algorithm, "SHA1");

        // Full otpauth:// URI with SHA256 + 8 digits + 30s period + issuer
        let uri = "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=8&period=30";
        let norm2 = parse_and_normalize_totp_input(uri).unwrap();
        let live2 = generate_current_otp_at(&norm2, 1_700_000_000).unwrap();
        assert_eq!(live2.code.len(), 8);
        assert_eq!(live2.algorithm, "SHA256");
        assert_eq!(live2.issuer.as_deref(), Some("GitHub"));

        let exported_uri = to_otpauth_uri(&norm2, "github.com", "octocat").unwrap();
        assert!(exported_uri.starts_with("otpauth://totp/"));
        assert!(exported_uri.contains("JBSWY3DPEHPK3PXP"));
    }

    #[test]
    fn rejects_invalid_base32_and_hotp_uris() {
        assert!(parse_and_normalize_totp_input("not_valid!").is_err());
        assert!(
            parse_and_normalize_totp_input("otpauth://hotp/Test?secret=JBSWY3DPEHPK3PXP").is_err()
        );
        assert!(
            parse_and_normalize_totp_input("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP&digits=7")
                .is_err()
        );
    }

    #[test]
    fn percent_decodes_otpauth_label_issuer_and_account_roundtrip() {
        let uri =
            "otpauth://totp/GitHub%3Aalice%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";
        let norm = parse_and_normalize_totp_input(uri).unwrap();
        let cfg: NormalizedTotpConfig = serde_json::from_str(&norm).unwrap();
        assert_eq!(cfg.issuer.as_deref(), Some("GitHub"));
        assert_eq!(cfg.account.as_deref(), Some("alice@example.com"));

        let out = to_otpauth_uri(&norm, "fallback.example", "fallback").unwrap();
        assert!(out.contains("alice%40example.com") || out.contains("alice@example.com"));
        assert!(out.contains("GitHub"));
    }
}
