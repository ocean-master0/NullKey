//! `Phase 5B` Zero-Knowledge Ephemeral Share Relay client & Admin operations (`SCR-23`).
//!
//! Security properties (`AC-19.1`, `AC-19.2`):
//! - Client-side encryption using `wasm_share::encrypt_share_blob_v2_hkdf` with 32B CSPRNG
//!   `#fragment` key (NEVER transmitted to relay!) and 16B CSPRNG `salt_b64`.
//! - Gated by `OutboundNetGuard` (`strict_offline_mode` blocks cleanly with zero sockets opened!).
//! - Requires `https://` relay URL (private-CIDR `http://` allowed only for local LAN testing).
//! - Admin tokens stay encrypted inside `session.db` (`settings` key `mobile_share_admin_v1`),
//!   completely hidden inside duress sessions.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use apm_core::audit_log::append_sealed_audit_event;
use apm_core::auth::VaultSession;
use apm_core::local_state::LocalStateDb;
use apm_crypto::memlock::random_bytes;
use apm_services::net_guard::OutboundNetGuard;
use apm_services::sync_p2p::validate_lan_host_ip;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wasm_share::encrypt_share_blob_v2_hkdf;
use zeroize::Zeroizing;

use crate::types::{
    CreatedShareResultBytes, MobileError, RotatedOtpBytes, ShareEntryView, ShareStatusView,
};
use crate::utilities_ops::format_reqwest_error;

const SETTING_RELAY_URL: &str = "mobile_share_relay_url";
const SETTING_SHARE_ADMIN_RECORDS: &str = "mobile_share_admin_v1";
const MAX_TTL_SECS: u64 = 86_400;
const MIN_TTL_SECS: u64 = 60;
const MAX_ADMIN_RECORDS: usize = 100;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredShareRecord {
    share_id: String,
    title: String,
    relay_url: String,
    salt_b64: String,
    admin_token: String,
    status: String,
    created_at_unix: i64,
    expires_at_unix: i64,
    max_views: u32,
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn sha256_url_b64(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    URL_SAFE_NO_PAD.encode(h.finalize())
}

fn otp_hmac_url_b64(salt: &[u8], otp: &str) -> Result<String, MobileError> {
    let mut mac = HmacSha256::new_from_slice(salt).map_err(|_| MobileError::Internal {
        msg: "HMAC init failed".into(),
    })?;
    mac.update(otp.as_bytes());
    Ok(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

fn generate_6digit_otp() -> Result<Zeroizing<String>, MobileError> {
    let bytes = random_bytes::<4>()?;
    let val = u32::from_be_bytes(bytes) % 1_000_000;
    Ok(Zeroizing::new(format!("{val:06}")))
}

fn validate_relay_url(raw: &str) -> Result<(String, String), MobileError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(MobileError::InvalidInput {
            msg: "relay URL cannot be empty".into(),
        });
    }
    if let Some(rest) = trimmed.strip_prefix("https://") {
        let host = rest.split(['/', ':', '?', '#']).next().unwrap_or("");
        if host.is_empty() {
            return Err(MobileError::InvalidInput {
                msg: "relay URL missing host".into(),
            });
        }
        return Ok((trimmed.to_string(), host.to_string()));
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        let host = rest.split(['/', ':', '?', '#']).next().unwrap_or("");
        if validate_lan_host_ip(host).is_ok() {
            return Ok((trimmed.to_string(), host.to_string()));
        }
    }
    Err(MobileError::InvalidInput {
        msg: "relay URL must use https:// (or private-CIDR http:// for LAN dev)".into(),
    })
}

fn build_http_client() -> Result<Client, MobileError> {
    Client::builder()
        .use_rustls_tls()
        .timeout(Duration::from_secs(15))
        .user_agent("NullKey-Mobile/1.1")
        .build()
        .map_err(|e| MobileError::Internal {
            msg: format!("HTTP client init failed: {}", format_reqwest_error(&e)),
        })
}

fn load_records(session: &VaultSession) -> Result<Vec<StoredShareRecord>, MobileError> {
    if session.is_duress {
        return Ok(Vec::new());
    }
    Ok(session
        .db
        .get_setting::<Vec<StoredShareRecord>>(SETTING_SHARE_ADMIN_RECORDS)?
        .unwrap_or_default())
}

fn save_records(session: &VaultSession, list: &[StoredShareRecord]) -> Result<(), MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Global Share Relay is unavailable in decoy session".into(),
        });
    }
    let bounded = if list.len() > MAX_ADMIN_RECORDS {
        &list[list.len() - MAX_ADMIN_RECORDS..]
    } else {
        list
    };
    session
        .db
        .save_setting(SETTING_SHARE_ADMIN_RECORDS, &bounded.to_vec())?;
    Ok(())
}

pub fn get_relay_url(session: &VaultSession) -> Result<String, MobileError> {
    if session.is_duress {
        return Ok(String::new());
    }
    Ok(session
        .db
        .get_setting::<String>(SETTING_RELAY_URL)?
        .unwrap_or_default())
}

pub fn set_relay_url(session: &VaultSession, raw_url: &str) -> Result<String, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Global Share Relay is unavailable in decoy session".into(),
        });
    }
    let (clean, _) = validate_relay_url(raw_url)?;
    session.db.save_setting(SETTING_RELAY_URL, &clean)?;
    Ok(clean)
}

pub fn get_share_status(
    session: &VaultSession,
    net_guard: &OutboundNetGuard,
) -> Result<ShareStatusView, MobileError> {
    if session.is_duress {
        return Ok(ShareStatusView {
            relay_url: String::new(),
            strict_offline_mode: net_guard.is_strict_offline(),
            active_count: 0,
            history_count: 0,
        });
    }
    let now = unix_now();
    let list = load_records(session)?;
    let active_count = list
        .iter()
        .filter(|r| r.status == "active" && r.expires_at_unix > now)
        .count() as u32;
    Ok(ShareStatusView {
        relay_url: get_relay_url(session)?,
        strict_offline_mode: net_guard.is_strict_offline(),
        active_count,
        history_count: list.len() as u32,
    })
}

pub fn list_shares(session: &VaultSession) -> Result<Vec<ShareEntryView>, MobileError> {
    let now = unix_now();
    let mut list = load_records(session)?;
    list.reverse();
    Ok(list
        .into_iter()
        .map(|r| {
            let status = if r.status == "active" && r.expires_at_unix <= now {
                "expired".to_string()
            } else {
                r.status
            };
            ShareEntryView {
                share_id: r.share_id,
                title: r.title,
                status,
                created_at_unix: r.created_at_unix,
                expires_at_unix: r.expires_at_unix,
                max_views: r.max_views,
            }
        })
        .collect())
}

#[allow(clippy::too_many_arguments)]
pub fn create_share(
    session: &VaultSession,
    local_state: &LocalStateDb,
    net_guard: &OutboundNetGuard,
    runtime: &tokio::runtime::Runtime,
    title: &str,
    secret_utf8: Vec<u8>,
    ttl_secs: u64,
    max_views: u32,
) -> Result<CreatedShareResultBytes, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Global Share Relay is unavailable in decoy session".into(),
        });
    }
    if !(MIN_TTL_SECS..=MAX_TTL_SECS).contains(&ttl_secs) {
        return Err(MobileError::InvalidInput {
            msg: "ttl_secs must be between 60 and 86400".into(),
        });
    }
    if !(1..=10).contains(&max_views) {
        return Err(MobileError::InvalidInput {
            msg: "max_views must be between 1 and 10".into(),
        });
    }
    let relay_raw = get_relay_url(session)?;
    let (relay_url, relay_host) = validate_relay_url(&relay_raw)?;
    net_guard.check_allowed(local_state, "share_relay", &relay_host)?;

    let secret_raw = Zeroizing::new(secret_utf8);
    let plaintext = std::str::from_utf8(&secret_raw).map_err(|_| MobileError::InvalidInput {
        msg: "share secret must be valid UTF-8".into(),
    })?;
    let frag_bytes = Zeroizing::new(random_bytes::<32>()?);
    let salt = random_bytes::<16>()?;
    let nonce = random_bytes::<12>()?;
    let ciphertext_b64 =
        encrypt_share_blob_v2_hkdf(plaintext, frag_bytes.as_slice(), &salt, &nonce).map_err(
            |e| MobileError::Internal {
                msg: format!("share encryption failed: {e}"),
            },
        )?;
    let salt_b64 = B64.encode(salt);
    let otp = generate_6digit_otp()?;
    let otp_hmac_b64 = otp_hmac_url_b64(&salt, &otp)?;
    let admin_token = Zeroizing::new(URL_SAFE_NO_PAD.encode(random_bytes::<32>()?));
    let admin_token_hash_b64 = sha256_url_b64(admin_token.as_bytes());
    let frag_b64 = Zeroizing::new(URL_SAFE_NO_PAD.encode(frag_bytes.as_slice()));

    let body = serde_json::json!({
        "ciphertext_b64": ciphertext_b64,
        "salt_b64": salt_b64,
        "kdf_mode": "hkdf",
        "otp_hmac_b64": otp_hmac_b64,
        "admin_token_hash_b64": admin_token_hash_b64,
        "ttl_secs": ttl_secs,
        "max_views": max_views,
    });
    let body_bytes = body.to_string().len() as u64;
    let client = build_http_client()?;
    let endpoint = format!("{relay_url}/v1/shares");

    let (share_id, expires_at_unix, rx_len) = runtime.block_on(async {
        let resp = client
            .post(&endpoint)
            .json(&body)
            .send()
            .await
            .map_err(|e| MobileError::SyncFailed {
                msg: format!("relay create failed: {}", format_reqwest_error(&e)),
            })?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(MobileError::SyncFailed {
                msg: format!("relay rejected share ({status})"),
            });
        }
        let parsed: serde_json::Value =
            serde_json::from_str(&text).map_err(|e| MobileError::SyncFailed {
                msg: format!("invalid relay JSON response: {e}"),
            })?;
        let sid = parsed["share_id"]
            .as_str()
            .ok_or_else(|| MobileError::SyncFailed {
                msg: "relay response missing share_id".into(),
            })?
            .to_string();
        let exp = parsed["expires_at_unix"]
            .as_i64()
            .unwrap_or_else(|| unix_now() + ttl_secs as i64);
        Ok::<_, MobileError>((sid, exp, text.len() as u64))
    })?;
    let _ = net_guard.record_completed(local_state, "share_relay", &relay_host, body_bytes, rx_len);

    let mut records = load_records(session)?;
    let now = unix_now();
    records.push(StoredShareRecord {
        share_id: share_id.clone(),
        title: if title.trim().is_empty() {
            "Secret Share".into()
        } else {
            title.trim().chars().take(60).collect()
        },
        relay_url: relay_url.clone(),
        salt_b64,
        admin_token: admin_token.to_string(),
        status: "active".into(),
        created_at_unix: now,
        expires_at_unix,
        max_views,
    });
    save_records(session, &records)?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "SHARE_CREATED",
        "info",
        &format!("Created zero-knowledge relay share {share_id}"),
    );

    let full_url = Zeroizing::new(format!("{relay_url}/s/{share_id}#{}", frag_b64.as_str()));
    Ok(CreatedShareResultBytes {
        share_id,
        share_url_utf8: full_url.as_bytes().to_vec(),
        otp_code_utf8: otp.as_bytes().to_vec(),
        expires_at_unix,
    })
}

pub fn extend_share(
    session: &VaultSession,
    local_state: &LocalStateDb,
    net_guard: &OutboundNetGuard,
    runtime: &tokio::runtime::Runtime,
    share_id: &str,
    extra_secs: u64,
) -> Result<i64, MobileError> {
    let mut records = load_records(session)?;
    let rec = records
        .iter_mut()
        .find(|r| r.share_id == share_id.trim())
        .ok_or_else(|| MobileError::NotFound {
            msg: "share not found".into(),
        })?;
    let (relay_url, relay_host) = validate_relay_url(&rec.relay_url)?;
    net_guard.check_allowed(local_state, "share_relay", &relay_host)?;
    let client = build_http_client()?;
    let endpoint = format!("{relay_url}/v1/shares/{}/extend", rec.share_id);
    let tok = rec.admin_token.clone();

    let new_exp = runtime.block_on(async {
        let resp = client
            .patch(&endpoint)
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "extra_secs": extra_secs.min(MAX_TTL_SECS) }))
            .send()
            .await
            .map_err(|e| MobileError::SyncFailed {
                msg: format!("relay extend failed: {}", format_reqwest_error(&e)),
            })?;
        if !resp.status().is_success() {
            return Err(MobileError::SyncFailed {
                msg: format!("relay extend rejected ({})", resp.status()),
            });
        }
        let v: serde_json::Value = resp.json().await.map_err(|e| MobileError::SyncFailed {
            msg: format!("invalid extend response: {e}"),
        })?;
        Ok::<_, MobileError>(v["expires_at_unix"].as_i64().unwrap_or(rec.expires_at_unix))
    })?;
    rec.expires_at_unix = new_exp;
    save_records(session, &records)?;
    Ok(new_exp)
}

pub fn regenerate_otp(
    session: &VaultSession,
    local_state: &LocalStateDb,
    net_guard: &OutboundNetGuard,
    runtime: &tokio::runtime::Runtime,
    share_id: &str,
) -> Result<RotatedOtpBytes, MobileError> {
    let records = load_records(session)?;
    let rec = records
        .iter()
        .find(|r| r.share_id == share_id.trim())
        .ok_or_else(|| MobileError::NotFound {
            msg: "share not found".into(),
        })?;
    let (relay_url, relay_host) = validate_relay_url(&rec.relay_url)?;
    net_guard.check_allowed(local_state, "share_relay", &relay_host)?;
    let salt = B64
        .decode(&rec.salt_b64)
        .map_err(|_| MobileError::Internal {
            msg: "corrupt stored share salt".into(),
        })?;
    let otp = generate_6digit_otp()?;
    let otp_hmac_b64 = otp_hmac_url_b64(&salt, &otp)?;
    let client = build_http_client()?;
    let endpoint = format!("{relay_url}/v1/shares/{}/otp", rec.share_id);
    let tok = rec.admin_token.clone();

    runtime.block_on(async {
        let resp = client
            .patch(&endpoint)
            .bearer_auth(&tok)
            .json(&serde_json::json!({ "otp_hmac_b64": otp_hmac_b64 }))
            .send()
            .await
            .map_err(|e| MobileError::SyncFailed {
                msg: format!("relay OTP rotate failed: {}", format_reqwest_error(&e)),
            })?;
        if !resp.status().is_success() {
            return Err(MobileError::SyncFailed {
                msg: format!("relay OTP rotate rejected ({})", resp.status()),
            });
        }
        Ok::<_, MobileError>(())
    })?;
    Ok(RotatedOtpBytes {
        share_id: rec.share_id.clone(),
        otp_code_utf8: otp.as_bytes().to_vec(),
    })
}

pub fn revoke_share(
    session: &VaultSession,
    local_state: &LocalStateDb,
    net_guard: &OutboundNetGuard,
    runtime: &tokio::runtime::Runtime,
    share_id: &str,
) -> Result<bool, MobileError> {
    let mut records = load_records(session)?;
    let Some(rec) = records.iter_mut().find(|r| r.share_id == share_id.trim()) else {
        return Ok(false);
    };
    let (relay_url, relay_host) = validate_relay_url(&rec.relay_url)?;
    net_guard.check_allowed(local_state, "share_relay", &relay_host)?;
    let client = build_http_client()?;
    let endpoint = format!("{relay_url}/v1/shares/{}", rec.share_id);
    let tok = rec.admin_token.clone();

    let res = runtime.block_on(async { client.delete(&endpoint).bearer_auth(&tok).send().await });
    match res {
        Ok(resp)
            if resp.status().is_success()
                || resp.status().as_u16() == 404
                || resp.status().as_u16() == 410 =>
        {
            rec.status = "revoked".into();
            save_records(session, &records)?;
            Ok(true)
        }
        Ok(resp) => Err(MobileError::SyncFailed {
            msg: format!(
                "relay refused revoke ({}) — share may still be active",
                resp.status()
            ),
        }),
        Err(e) => Err(MobileError::SyncFailed {
            msg: format!(
                "relay unreachable during revoke ({}) — share may still be active",
                format_reqwest_error(&e)
            ),
        }),
    }
}

pub fn revoke_all_shares(
    session: &VaultSession,
    local_state: &LocalStateDb,
    net_guard: &OutboundNetGuard,
    runtime: &tokio::runtime::Runtime,
) -> Result<u32, MobileError> {
    let mut records = load_records(session)?;
    let mut count = 0u32;
    let mut failed = 0u32;
    let client = build_http_client()?;
    for rec in records.iter_mut().filter(|r| r.status == "active") {
        let mut deleted = false;
        if let Ok((relay_url, relay_host)) = validate_relay_url(&rec.relay_url)
            && net_guard
                .check_allowed(local_state, "share_relay", &relay_host)
                .is_ok()
        {
            let endpoint = format!("{relay_url}/v1/shares/{}", rec.share_id);
            let tok = rec.admin_token.clone();
            if let Ok(resp) =
                runtime.block_on(async { client.delete(&endpoint).bearer_auth(&tok).send().await })
                && (resp.status().is_success()
                    || resp.status().as_u16() == 404
                    || resp.status().as_u16() == 410)
            {
                deleted = true;
            }
        }
        if deleted {
            rec.status = "revoked".into();
            count += 1;
        } else {
            failed += 1;
        }
    }
    save_records(session, &records)?;
    if failed > 0 && count == 0 {
        return Err(MobileError::SyncFailed {
            msg: format!("could not confirm revocation for {failed} active share(s) on relay"),
        });
    }
    Ok(count)
}

pub fn clear_share_history(session: &VaultSession) -> Result<u32, MobileError> {
    let now = unix_now();
    let mut records = load_records(session)?;
    let before = records.len();
    records.retain(|r| r.status == "active" && r.expires_at_unix > now);
    save_records(session, &records)?;
    Ok((before - records.len()) as u32)
}
