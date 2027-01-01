//! `Phase 3` Embedded Quick Global Link runtime (`apm-cf-tunnel` + `apm-share-relay` + `wasm-share`).
//!
//! Security properties:
//! - **Zero DB Exposure:** Raw `passwords.db`, `pepper.key`, `vault_keys`, Master Password hash,
//!   Shamir/biometric slots, `admin_tokens`, and `.nksafe` keys NEVER enter any share bundle.
//! - **Zero-Vault-Key Isolation:** Once `nullkey.share.bundle.v2` is encrypted locally and the
//!   plaintext is zeroized, `QuickShareRuntime` retains NO `VaultSession` and NO Master DEK.
//! - **Tier-3 Gate:** `share_all_vault = true` strictly requires valid Master Password verification.
//! - **Strict Guards:** Blocked under Duress sessions and Strict Offline Mode (`OutboundNetGuard`).
//! - **Zero-Secret Encrypted Logs:** Last `500` events stored encrypted in `session.db`
//!   (`mobile_quick_share_logs_v1`). Events occurring while locked buffer in RAM and flush on unlock.
//! - **Offline QR Matrix:** Reuses already-vendored pure-Rust `rxing` (`qrcode` feature).

use std::collections::VecDeque;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use apm_cf_tunnel::{CfTunnelConfig, CfTunnelHandle, start_quick_tunnel};
use apm_core::audit_log::append_sealed_audit_event;
use apm_core::auth::VaultSession;
use apm_core::backup_codes::list_backup_platforms;
use apm_core::cards::list_card_summaries;
use apm_core::identities::{IdentityPayload, list_identity_summaries};
use apm_core::local_state::LocalStateDb;
use apm_core::notes::list_note_summaries;
use apm_core::passwords::list_password_summaries;
use apm_crypto::memlock::random_bytes;
use apm_services::net_guard::OutboundNetGuard;
use apm_share_relay::{
    DirectShareParams, KdfMode, REVOKE_DRAIN_SECS, RelayConfig, RelayState, ShareEvent,
    spawn_loopback_server,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit, Mac};
use rxing::qrcode::QRCodeWriter;
use rxing::{BarcodeFormat, EncodeHints, Writer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::task::JoinHandle;
use wasm_share::encrypt_share_blob_v2_hkdf;
use zeroize::Zeroizing;

use crate::types::{
    MobileError, QrMatrixView, QuickShareConfigInput, QuickShareStartedBytes, QuickShareStatusView,
    RotatedOtpBytes, TunnelLogEntryView,
};
use crate::vault_ops;

const SETTING_TUNNEL_LOGS: &str = "mobile_quick_share_logs_v1";
const SHARE_BUNDLE_SCHEMA: &str = "nullkey.share.bundle.v2";

/// Android 15/16 `dataSync` FGS ceiling is 6h (`21_600s`); reserve `20s` for graceful revoke drain.
pub const MIN_LINK_TTL_SECS: u64 = 60;
pub const MAX_LINK_TTL_SECS: u64 = 21_580;
pub const MIN_OTP_TTL_SECS: u64 = 30;
pub const MAX_BUNDLE_JSON_BYTES: usize = 700_000; // Fits safely inside relay's 1 MiB base64 cap!
pub const MAX_TUNNEL_LOG_ROWS: usize = 500;
const MAX_QR_CONTENT_BYTES: usize = 1024;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredTunnelLog {
    ts_unix: i64,
    session_id_short: String,
    event_type: String,
    item_count: u32,
    ttl_secs: u64,
    otp_ttl_secs: u64,
    status_code: u16,
    ip_hash_short: String,
    detail_code: String,
}

#[derive(Serialize)]
struct BundleField {
    key: &'static str,
    label: &'static str,
    value: String,
    sensitive: bool,
}

#[derive(Serialize)]
struct BundleItem {
    id: String,
    category: &'static str,
    title: String,
    fields: Vec<BundleField>,
}

#[derive(Serialize)]
struct ShareBundleV2 {
    schema: &'static str,
    created_at_unix: i64,
    mode: &'static str,
    items: Vec<BundleItem>,
}

struct ActiveQuickTunnel {
    session_id: String,
    relay: RelayState,
    tunnel: Option<CfTunnelHandle>,
    server_task: Option<JoinHandle<()>>,
    salt_raw: Vec<u8>,
    item_count: u32,
    max_views: u32,
    link_ttl_secs: u64,
    otp_ttl_secs: u64,
    stop_on_vault_lock: bool,
    stopping: bool,
}

#[derive(Default)]
pub struct QuickShareRuntime {
    active: Option<ActiveQuickTunnel>,
    last_error: String,
    last_session_id: String,
    last_state: String,
    pending_logs: VecDeque<StoredTunnelLog>,
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn otp_hmac_bytes(salt: &[u8], otp: &str) -> Result<[u8; 32], MobileError> {
    let mut mac = HmacSha256::new_from_slice(salt).map_err(|_| MobileError::Internal {
        msg: "HMAC init failed".into(),
    })?;
    mac.update(otp.as_bytes());
    Ok(mac.finalize().into_bytes().into())
}

fn generate_6digit_otp() -> Result<Zeroizing<String>, MobileError> {
    let bytes = random_bytes::<4>()?;
    let val = u32::from_be_bytes(bytes) % 1_000_000;
    Ok(Zeroizing::new(format!("{val:06}")))
}

fn utf8_lossy_zeroized(bytes: Vec<u8>) -> String {
    let raw = Zeroizing::new(bytes);
    String::from_utf8_lossy(&raw).into_owned()
}

fn push_field(
    fields: &mut Vec<BundleField>,
    key: &'static str,
    label: &'static str,
    value: String,
    sensitive: bool,
) {
    if !value.is_empty() {
        fields.push(BundleField {
            key,
            label,
            value,
            sensitive,
        });
    }
}

fn build_password_item(session: &VaultSession, id: i64) -> Result<BundleItem, MobileError> {
    let d = vault_ops::reveal_password(session, id)?;
    let mut fields = Vec::new();
    push_field(&mut fields, "website", "Website", d.website.clone(), false);
    push_field(
        &mut fields,
        "username",
        "Username / Email",
        d.username,
        false,
    );
    push_field(
        &mut fields,
        "password",
        "Password",
        utf8_lossy_zeroized(d.password_utf8),
        true,
    );
    if let Some(totp) = d.totp_config_utf8 {
        push_field(
            &mut fields,
            "totp",
            "TOTP Config",
            utf8_lossy_zeroized(totp),
            true,
        );
    }
    push_field(
        &mut fields,
        "notes",
        "Notes",
        utf8_lossy_zeroized(d.notes_utf8),
        true,
    );
    Ok(BundleItem {
        id: d.id.to_string(),
        category: "login",
        title: d.website,
        fields,
    })
}

fn build_card_item(session: &VaultSession, id: &str) -> Result<BundleItem, MobileError> {
    let c = vault_ops::reveal_card(session, id)?;
    let exp = if c.exp_month.is_empty() && c.exp_year.is_empty() {
        String::new()
    } else {
        format!("{}/{}", c.exp_month, c.exp_year)
    };
    let mut fields = Vec::new();
    push_field(&mut fields, "brand", "Brand", c.brand, false);
    push_field(&mut fields, "cardholder", "Cardholder", c.cardholder, false);
    push_field(
        &mut fields,
        "number",
        "Card Number",
        utf8_lossy_zeroized(c.number_utf8),
        true,
    );
    push_field(&mut fields, "expiry", "Expiry", exp, false);
    push_field(
        &mut fields,
        "cvv",
        "CVV",
        utf8_lossy_zeroized(c.cvv_utf8),
        true,
    );
    push_field(
        &mut fields,
        "pin",
        "PIN",
        utf8_lossy_zeroized(c.pin_utf8),
        true,
    );
    push_field(
        &mut fields,
        "notes",
        "Notes",
        utf8_lossy_zeroized(c.notes_utf8),
        true,
    );
    Ok(BundleItem {
        id: c.id,
        category: "card",
        title: c.title,
        fields,
    })
}

fn build_note_item(session: &VaultSession, id: i64) -> Result<BundleItem, MobileError> {
    let n = vault_ops::reveal_note(session, id)?;
    let mut fields = Vec::new();
    push_field(
        &mut fields,
        "content",
        "Note Content",
        utf8_lossy_zeroized(n.content_utf8),
        true,
    );
    Ok(BundleItem {
        id: n.id.to_string(),
        category: "note",
        title: n.title,
        fields,
    })
}

fn build_identity_item(session: &VaultSession, id: &str) -> Result<BundleItem, MobileError> {
    let ident = vault_ops::reveal_identity(session, id)?;
    let mut fields = Vec::new();
    let payload_raw = Zeroizing::new(ident.payload_json_utf8);
    if let Ok(payload) = serde_json::from_slice::<IdentityPayload>(&payload_raw) {
        match &payload {
            IdentityPayload::Wifi {
                ssid,
                security,
                password,
                router_admin_url,
                notes,
                ..
            } => {
                push_field(&mut fields, "ssid", "Wi-Fi SSID", ssid.clone(), false);
                push_field(&mut fields, "security", "Security", security.clone(), false);
                push_field(
                    &mut fields,
                    "password",
                    "Wi-Fi Password",
                    password.clone(),
                    true,
                );
                push_field(
                    &mut fields,
                    "router",
                    "Router URL",
                    router_admin_url.clone(),
                    false,
                );
                push_field(&mut fields, "notes", "Notes", notes.clone(), true);
            }
            IdentityPayload::GovId {
                full_name,
                id_type,
                id_number,
                issuing_country,
                issue_date,
                expiry_date,
                notes,
            } => {
                push_field(&mut fields, "name", "Full Name", full_name.clone(), false);
                push_field(&mut fields, "type", "ID Type", id_type.clone(), false);
                push_field(&mut fields, "number", "ID Number", id_number.clone(), true);
                push_field(
                    &mut fields,
                    "country",
                    "Country",
                    issuing_country.clone(),
                    false,
                );
                push_field(
                    &mut fields,
                    "issued",
                    "Issue Date",
                    issue_date.clone(),
                    false,
                );
                push_field(
                    &mut fields,
                    "expiry",
                    "Expiry Date",
                    expiry_date.clone(),
                    false,
                );
                push_field(&mut fields, "notes", "Notes", notes.clone(), true);
            }
            IdentityPayload::Passport {
                full_name,
                passport_number,
                nationality,
                date_of_birth,
                issue_date,
                expiry_date,
                issuing_authority,
                notes,
            } => {
                push_field(&mut fields, "name", "Full Name", full_name.clone(), false);
                push_field(
                    &mut fields,
                    "number",
                    "Passport Number",
                    passport_number.clone(),
                    true,
                );
                push_field(
                    &mut fields,
                    "nationality",
                    "Nationality",
                    nationality.clone(),
                    false,
                );
                push_field(
                    &mut fields,
                    "dob",
                    "Date of Birth",
                    date_of_birth.clone(),
                    true,
                );
                push_field(
                    &mut fields,
                    "issued",
                    "Issue Date",
                    issue_date.clone(),
                    false,
                );
                push_field(
                    &mut fields,
                    "expiry",
                    "Expiry Date",
                    expiry_date.clone(),
                    false,
                );
                push_field(
                    &mut fields,
                    "authority",
                    "Authority",
                    issuing_authority.clone(),
                    false,
                );
                push_field(&mut fields, "notes", "Notes", notes.clone(), true);
            }
            IdentityPayload::DriverLicense {
                full_name,
                license_number,
                class_code,
                state_or_region,
                issue_date,
                expiry_date,
                notes,
            } => {
                push_field(&mut fields, "name", "Full Name", full_name.clone(), false);
                push_field(
                    &mut fields,
                    "number",
                    "License Number",
                    license_number.clone(),
                    true,
                );
                push_field(&mut fields, "class", "Class", class_code.clone(), false);
                push_field(
                    &mut fields,
                    "region",
                    "Region",
                    state_or_region.clone(),
                    false,
                );
                push_field(
                    &mut fields,
                    "issued",
                    "Issue Date",
                    issue_date.clone(),
                    false,
                );
                push_field(
                    &mut fields,
                    "expiry",
                    "Expiry Date",
                    expiry_date.clone(),
                    false,
                );
                push_field(&mut fields, "notes", "Notes", notes.clone(), true);
            }
            IdentityPayload::Address {
                full_name,
                company,
                line1,
                line2,
                city,
                state,
                postal_code,
                country,
                phone,
                email,
                notes,
            } => {
                push_field(&mut fields, "name", "Full Name", full_name.clone(), false);
                push_field(&mut fields, "company", "Company", company.clone(), false);
                push_field(&mut fields, "line1", "Address Line 1", line1.clone(), false);
                push_field(&mut fields, "line2", "Address Line 2", line2.clone(), false);
                push_field(&mut fields, "city", "City", city.clone(), false);
                push_field(&mut fields, "state", "State", state.clone(), false);
                push_field(
                    &mut fields,
                    "postal",
                    "Postal Code",
                    postal_code.clone(),
                    false,
                );
                push_field(&mut fields, "country", "Country", country.clone(), false);
                push_field(&mut fields, "phone", "Phone", phone.clone(), true);
                push_field(&mut fields, "email", "Email", email.clone(), false);
                push_field(&mut fields, "notes", "Notes", notes.clone(), true);
            }
        }
    }
    Ok(BundleItem {
        id: ident.id,
        category: "id",
        title: ident.title,
        fields,
    })
}

fn build_backup_item(
    session: &VaultSession,
    platform_id: &str,
    name: &str,
) -> Result<BundleItem, MobileError> {
    let codes = vault_ops::backup_codes_for(session, platform_id)?;
    let joined = Zeroizing::new(
        codes
            .into_iter()
            .filter(|c| !c.is_used)
            .map(|c| utf8_lossy_zeroized(c.code_utf8))
            .collect::<Vec<_>>()
            .join("\n"),
    );
    let mut fields = Vec::new();
    push_field(
        &mut fields,
        "codes",
        "Unused Backup Codes",
        joined.to_string(),
        true,
    );
    Ok(BundleItem {
        id: platform_id.to_string(),
        category: "backup",
        title: name.to_string(),
        fields,
    })
}

fn build_share_bundle_json(
    session: &VaultSession,
    cfg: &QuickShareConfigInput,
) -> Result<(Zeroizing<Vec<u8>>, u32), MobileError> {
    let mut items = Vec::new();

    if cfg.share_all_vault {
        let pw_raw = Zeroizing::new(cfg.master_password_utf8.clone());
        let pw = std::str::from_utf8(&pw_raw).map_err(|_| MobileError::InvalidInput {
            msg: "master password must be valid UTF-8".into(),
        })?;
        if pw.is_empty() || !session.verify_master_password(pw)? {
            return Err(MobileError::AuthFailed {
                msg: "master password confirmation required to share entire vault".into(),
            });
        }
        for p in list_password_summaries(&session.db, session.dek())? {
            if let Ok(item) = build_password_item(session, p.id) {
                items.push(item);
            }
        }
        for c in list_card_summaries(&session.db, session.dek())? {
            if let Ok(item) = build_card_item(session, &c.id) {
                items.push(item);
            }
        }
        for n in list_note_summaries(&session.db, session.dek())? {
            if let Ok(item) = build_note_item(session, n.id) {
                items.push(item);
            }
        }
        for i in list_identity_summaries(&session.db, session.dek())? {
            if let Ok(item) = build_identity_item(session, &i.id) {
                items.push(item);
            }
        }
        for b in list_backup_platforms(&session.db)? {
            if let Ok(item) = build_backup_item(session, &b.platform_id, &b.platform_name) {
                items.push(item);
            }
        }
    } else {
        for r in &cfg.item_refs {
            let cat = r.category.trim().to_ascii_lowercase();
            let built =
                match cat.as_str() {
                    "password" | "login" => {
                        let id = r.row_id.trim().parse::<i64>().map_err(|_| {
                            MobileError::InvalidInput {
                                msg: "invalid password item id".into(),
                            }
                        })?;
                        build_password_item(session, id)?
                    }
                    "card" => build_card_item(session, r.row_id.trim())?,
                    "note" => {
                        let id = r.row_id.trim().parse::<i64>().map_err(|_| {
                            MobileError::InvalidInput {
                                msg: "invalid note item id".into(),
                            }
                        })?;
                        build_note_item(session, id)?
                    }
                    "identity" | "id" => build_identity_item(session, r.row_id.trim())?,
                    "backup" => {
                        let name = list_backup_platforms(&session.db)?
                            .into_iter()
                            .find(|b| b.platform_id == r.row_id.trim())
                            .map(|b| b.platform_name)
                            .unwrap_or_else(|| "Backup Codes".into());
                        build_backup_item(session, r.row_id.trim(), &name)?
                    }
                    other => {
                        return Err(MobileError::InvalidInput {
                            msg: format!("unsupported share item category '{other}'"),
                        });
                    }
                };
            items.push(built);
        }
    }

    if !cfg.manual_secret_utf8.is_empty() {
        let secret_text = utf8_lossy_zeroized(cfg.manual_secret_utf8.clone());
        let title = if cfg.manual_title.trim().is_empty() {
            "Shared Secret".to_string()
        } else {
            cfg.manual_title.trim().chars().take(80).collect()
        };
        let mut fields = Vec::new();
        push_field(&mut fields, "secret", "Secret Value", secret_text, true);
        items.push(BundleItem {
            id: "manual".into(),
            category: "secret",
            title,
            fields,
        });
    }

    if items.is_empty() {
        return Err(MobileError::InvalidInput {
            msg: "select at least one vault item or enter a custom secret".into(),
        });
    }

    let item_count = items.len() as u32;
    let bundle = ShareBundleV2 {
        schema: SHARE_BUNDLE_SCHEMA,
        created_at_unix: unix_now(),
        mode: "quick_tunnel",
        items,
    };
    let json = Zeroizing::new(
        serde_json::to_vec(&bundle).map_err(|e| MobileError::Internal {
            msg: format!("failed serializing share bundle: {e}"),
        })?,
    );
    if json.len() > MAX_BUNDLE_JSON_BYTES {
        return Err(MobileError::InvalidInput {
            msg: "selected data exceeds the 700 KB quick-share limit — share fewer items".into(),
        });
    }
    Ok((json, item_count))
}

fn load_stored_logs(session: &VaultSession) -> Result<Vec<StoredTunnelLog>, MobileError> {
    if session.is_duress {
        return Ok(Vec::new());
    }
    Ok(session
        .db
        .get_setting::<Vec<StoredTunnelLog>>(SETTING_TUNNEL_LOGS)?
        .unwrap_or_default())
}

fn save_stored_logs(session: &VaultSession, logs: &[StoredTunnelLog]) -> Result<(), MobileError> {
    if session.is_duress {
        return Ok(());
    }
    let slice = if logs.len() > MAX_TUNNEL_LOG_ROWS {
        &logs[logs.len() - MAX_TUNNEL_LOG_ROWS..]
    } else {
        logs
    };
    session
        .db
        .save_setting(SETTING_TUNNEL_LOGS, &slice.to_vec())?;
    Ok(())
}

fn map_relay_events(
    events: Vec<ShareEvent>,
    item_count: u32,
    ttl_secs: u64,
    otp_ttl_secs: u64,
) -> Vec<StoredTunnelLog> {
    events
        .into_iter()
        .map(|ev| StoredTunnelLog {
            ts_unix: ev.ts_unix,
            session_id_short: ev.share_id_short,
            event_type: ev.event_type,
            item_count,
            ttl_secs,
            otp_ttl_secs,
            status_code: ev.status_code,
            ip_hash_short: ev.ip_hash_short,
            detail_code: String::new(),
        })
        .collect()
}

fn push_pending_log(rt: &mut QuickShareRuntime, entry: StoredTunnelLog) {
    if rt.pending_logs.len() >= MAX_TUNNEL_LOG_ROWS {
        rt.pending_logs.pop_front();
    }
    rt.pending_logs.push_back(entry);
}

fn flush_events_into_pending(rt: &mut QuickShareRuntime) {
    let drained = if let Some(ref active) = rt.active {
        let evs = active.relay.drain_events();
        map_relay_events(
            evs,
            active.item_count,
            active.link_ttl_secs,
            active.otp_ttl_secs,
        )
    } else {
        Vec::new()
    };
    for e in drained {
        push_pending_log(rt, e);
    }
}

pub fn flush_pending_logs_to_db(
    session: &VaultSession,
    rt: &mut QuickShareRuntime,
) -> Result<(), MobileError> {
    flush_events_into_pending(rt);
    if session.is_duress || rt.pending_logs.is_empty() {
        return Ok(());
    }
    let mut stored = load_stored_logs(session)?;
    while let Some(item) = rt.pending_logs.pop_front() {
        stored.push(item);
    }
    save_stored_logs(session, &stored)
}

pub fn start_quick_share(
    session: &VaultSession,
    local_state: &LocalStateDb,
    net_guard: &OutboundNetGuard,
    tokio_rt: &tokio::runtime::Runtime,
    quick_rt: &mut QuickShareRuntime,
    cfg: QuickShareConfigInput,
) -> Result<QuickShareStartedBytes, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Quick Global Share is unavailable in decoy session".into(),
        });
    }
    if !(MIN_LINK_TTL_SECS..=MAX_LINK_TTL_SECS).contains(&cfg.link_ttl_secs) {
        return Err(MobileError::InvalidInput {
            msg: "link expiry must be between 1 and 359 minutes (Android 6h cap)".into(),
        });
    }
    if !(MIN_OTP_TTL_SECS..=cfg.link_ttl_secs).contains(&cfg.otp_ttl_secs) {
        return Err(MobileError::InvalidInput {
            msg: "OTP expiry must be between 30 seconds and link expiry".into(),
        });
    }
    if !(1..=10).contains(&cfg.max_views) {
        return Err(MobileError::InvalidInput {
            msg: "max_views must be between 1 and 10".into(),
        });
    }
    if quick_rt.active.is_some() {
        return Err(MobileError::InvalidInput {
            msg: "stop the active quick tunnel before starting a new one".into(),
        });
    }

    net_guard.check_allowed(local_state, "quick_share_tunnel", "trycloudflare.com")?;

    // Build & encrypt bundle BEFORE spinning up any network socket; zeroize plaintext right away.
    let (bundle_json, item_count) = build_share_bundle_json(session, &cfg)?;
    let plaintext = std::str::from_utf8(&bundle_json).map_err(|_| MobileError::Internal {
        msg: "serialized share bundle was not valid UTF-8".into(),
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
    drop(bundle_json);

    let session_id = URL_SAFE_NO_PAD.encode(random_bytes::<16>()?);
    let otp = generate_6digit_otp()?;
    let otp_hmac = otp_hmac_bytes(&salt, &otp)?;
    let admin_token_hash = sha256_bytes(&random_bytes::<32>()?);

    let relay = RelayState::new(RelayConfig {
        max_active_shares: 1,
        max_ram_bytes: 4 * 1024 * 1024,
        rate_limit_per_ip_per_min: 10,
        trusted_proxy_cidrs: Vec::new(),
        trust_cf_connecting_ip: true,
        api_key_sha256: None,
        pow_difficulty_bits: 0,
    });
    let snap = relay
        .insert_direct_share(DirectShareParams {
            share_id: session_id.clone(),
            ciphertext_b64,
            salt_raw: salt.to_vec(),
            kdf_mode: KdfMode::Hkdf,
            iterations: None,
            otp_hmac,
            admin_token_hash,
            link_ttl_secs: cfg.link_ttl_secs,
            otp_ttl_secs: cfg.otp_ttl_secs,
            max_views: cfg.max_views,
        })
        .map_err(|e| MobileError::Internal {
            msg: format!("failed staging encrypted share: {e}"),
        })?;

    let (local_port, server_task) = tokio_rt
        .block_on(spawn_loopback_server(relay.clone()))
        .map_err(|e| MobileError::Internal {
            msg: format!("failed binding local share loopback: {e}"),
        })?;

    let tunnel = match tokio_rt.block_on(start_quick_tunnel(CfTunnelConfig::new(local_port))) {
        Ok(h) => h,
        Err(e) => {
            server_task.abort();
            relay.purge_share_direct(&session_id);
            let msg = e.to_string();
            quick_rt.last_error = msg.clone();
            quick_rt.last_state = "error".into();
            push_pending_log(
                quick_rt,
                StoredTunnelLog {
                    ts_unix: unix_now(),
                    session_id_short: session_id.chars().take(8).collect(),
                    event_type: "tunnel_error".into(),
                    item_count,
                    ttl_secs: cfg.link_ttl_secs,
                    otp_ttl_secs: cfg.otp_ttl_secs,
                    status_code: 0,
                    ip_hash_short: String::new(),
                    detail_code: "connect_failed".into(),
                },
            );
            let _ = flush_pending_logs_to_db(session, quick_rt);
            return Err(MobileError::SyncFailed { msg });
        }
    };

    let frag_b64 = Zeroizing::new(URL_SAFE_NO_PAD.encode(frag_bytes.as_slice()));
    let share_url = Zeroizing::new(format!(
        "{}/s/{}#{}",
        tunnel.public_url,
        session_id,
        frag_b64.as_str()
    ));
    let edge_location = tunnel.edge_location.clone();
    let _ =
        net_guard.record_completed(local_state, "quick_share_tunnel", "trycloudflare.com", 0, 0);

    quick_rt.last_error.clear();
    quick_rt.last_state = "live".into();
    quick_rt.last_session_id = session_id.clone();
    quick_rt.active = Some(ActiveQuickTunnel {
        session_id: session_id.clone(),
        relay,
        tunnel: Some(tunnel),
        server_task: Some(server_task),
        salt_raw: salt.to_vec(),
        item_count,
        max_views: cfg.max_views,
        link_ttl_secs: cfg.link_ttl_secs,
        otp_ttl_secs: cfg.otp_ttl_secs,
        stop_on_vault_lock: cfg.stop_on_vault_lock,
        stopping: false,
    });
    let _ = flush_pending_logs_to_db(session, quick_rt);
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "QUICK_SHARE_STARTED",
        "info",
        &format!(
            "Quick Tunnel share started ({item_count} item(s), all={}, ttl={}s, otp_ttl={}s)",
            cfg.share_all_vault, cfg.link_ttl_secs, cfg.otp_ttl_secs
        ),
    );

    Ok(QuickShareStartedBytes {
        session_id,
        share_url_utf8: share_url.as_bytes().to_vec(),
        otp_code_utf8: otp.as_bytes().to_vec(),
        link_expires_at_unix: snap.link_expires_at_unix,
        otp_expires_at_unix: snap.otp_expires_at_unix,
        item_count,
        edge_location,
    })
}

pub fn get_quick_share_status(quick_rt: &mut QuickShareRuntime) -> QuickShareStatusView {
    flush_events_into_pending(quick_rt);
    let Some(ref active) = quick_rt.active else {
        return QuickShareStatusView {
            state: if quick_rt.last_state.is_empty() {
                "idle".into()
            } else {
                quick_rt.last_state.clone()
            },
            session_id: quick_rt.last_session_id.clone(),
            link_expires_at_unix: 0,
            otp_expires_at_unix: 0,
            views_remaining: 0,
            max_views: 0,
            item_count: 0,
            stop_on_vault_lock: false,
            last_error: quick_rt.last_error.clone(),
        };
    };
    let _ = active.relay.sweep_expired();
    let snap = active.relay.snapshot_share(&active.session_id);
    let state = if active.stopping {
        "stopping".to_string()
    } else if snap.state == "active" || snap.state == "active_viewing" {
        "live".to_string()
    } else {
        snap.state.to_string()
    };
    QuickShareStatusView {
        state,
        session_id: active.session_id.clone(),
        link_expires_at_unix: snap.link_expires_at_unix,
        otp_expires_at_unix: snap.otp_expires_at_unix,
        views_remaining: snap.views_remaining,
        max_views: active.max_views,
        item_count: active.item_count,
        stop_on_vault_lock: active.stop_on_vault_lock,
        last_error: quick_rt.last_error.clone(),
    }
}

pub fn rotate_quick_share_otp(
    session: &VaultSession,
    quick_rt: &mut QuickShareRuntime,
) -> Result<RotatedOtpBytes, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Quick Global Share is unavailable in decoy session".into(),
        });
    }
    let (session_id, otp) = {
        let Some(ref active) = quick_rt.active else {
            return Err(MobileError::NotFound {
                msg: "no active quick share tunnel".into(),
            });
        };
        let otp = generate_6digit_otp()?;
        let new_hmac = otp_hmac_bytes(&active.salt_raw, &otp)?;
        active
            .relay
            .rotate_share_otp_direct(&active.session_id, new_hmac, Some(active.otp_ttl_secs))
            .map_err(|e| MobileError::InvalidInput { msg: e.into() })?;
        (active.session_id.clone(), otp)
    };
    let _ = flush_pending_logs_to_db(session, quick_rt);
    Ok(RotatedOtpBytes {
        share_id: session_id,
        otp_code_utf8: otp.as_bytes().to_vec(),
    })
}

/// Immediately marks the share `revoked`, keeps the loopback server alive for `REVOKE_DRAIN_SECS`
/// (`4s`) so open browser pages receive `state: "revoked"` and auto-refresh, then zeroizes RAM
/// and closes the QUIC tunnel.
pub fn stop_quick_share(
    tokio_rt: &tokio::runtime::Runtime,
    quick_rt: &mut QuickShareRuntime,
    reason: &str,
) -> bool {
    let Some(mut active) = quick_rt.active.take() else {
        return false;
    };
    active.stopping = true;
    let _ = active.relay.revoke_share_direct(&active.session_id);
    flush_events_into_pending_from(&active, &mut quick_rt.pending_logs);
    push_pending_log(
        quick_rt,
        StoredTunnelLog {
            ts_unix: unix_now(),
            session_id_short: active.session_id.chars().take(8).collect(),
            event_type: "tunnel_stopped".into(),
            item_count: active.item_count,
            ttl_secs: active.link_ttl_secs,
            otp_ttl_secs: active.otp_ttl_secs,
            status_code: 204,
            ip_hash_short: String::new(),
            detail_code: reason.chars().take(24).collect(),
        },
    );
    quick_rt.last_state = "ended".into();
    quick_rt.last_session_id = active.session_id.clone();

    let relay = active.relay;
    let sid = active.session_id;
    let tunnel = active.tunnel.take();
    let server_task = active.server_task.take();

    // Non-blocking drain + shutdown task so UI button / FGS onTimeout() responds immediately.
    tokio_rt.spawn(async move {
        tokio::time::sleep(Duration::from_secs(REVOKE_DRAIN_SECS as u64)).await;
        relay.purge_share_direct(&sid);
        if let Some(t) = tunnel {
            let _ = t.shutdown().await;
        }
        if let Some(srv) = server_task {
            srv.abort();
        }
    });
    true
}

fn flush_events_into_pending_from(
    active: &ActiveQuickTunnel,
    pending: &mut VecDeque<StoredTunnelLog>,
) {
    let evs = active.relay.drain_events();
    for entry in map_relay_events(
        evs,
        active.item_count,
        active.link_ttl_secs,
        active.otp_ttl_secs,
    ) {
        if pending.len() >= MAX_TUNNEL_LOG_ROWS {
            pending.pop_front();
        }
        pending.push_back(entry);
    }
}

pub fn should_stop_on_vault_lock(quick_rt: &QuickShareRuntime) -> bool {
    quick_rt
        .active
        .as_ref()
        .is_some_and(|a| a.stop_on_vault_lock)
}

pub fn list_logs(
    session: &VaultSession,
    quick_rt: &mut QuickShareRuntime,
    filter: &str,
) -> Result<Vec<TunnelLogEntryView>, MobileError> {
    let _ = flush_pending_logs_to_db(session, quick_rt);
    let f = filter.trim().to_ascii_lowercase();
    let mut logs = load_stored_logs(session)?;
    logs.reverse();
    Ok(logs
        .into_iter()
        .filter(|l| match f.as_str() {
            "" | "all" => true,
            "connections" => matches!(l.event_type.as_str(), "share_started" | "view_consumed"),
            "otp" => l.event_type.starts_with("otp_"),
            "errors" => {
                l.event_type.contains("error")
                    || l.event_type == "otp_locked_ip"
                    || l.status_code >= 400
            }
            "lifecycle" => matches!(
                l.event_type.as_str(),
                "share_started" | "share_revoked" | "tunnel_stopped"
            ),
            _ => true,
        })
        .map(|l| TunnelLogEntryView {
            ts_unix: l.ts_unix,
            session_id_short: l.session_id_short,
            event_type: l.event_type,
            item_count: l.item_count,
            ttl_secs: l.ttl_secs,
            otp_ttl_secs: l.otp_ttl_secs,
            status_code: l.status_code,
            ip_hash_short: l.ip_hash_short,
            detail_code: l.detail_code,
        })
        .collect())
}

pub fn clear_logs(
    session: &VaultSession,
    quick_rt: &mut QuickShareRuntime,
) -> Result<u32, MobileError> {
    let before = load_stored_logs(session)?.len() + quick_rt.pending_logs.len();
    quick_rt.pending_logs.clear();
    save_stored_logs(session, &[])?;
    Ok(before as u32)
}

/// Pure-Rust offline QR encoder reusing `rxing` (`qrcode` feature) so Android renders crisp
/// inline Link QR codes on a Compose `Canvas` with zero new dependencies.
pub fn encode_qr_matrix(content_utf8: Vec<u8>) -> Result<QrMatrixView, MobileError> {
    let raw = Zeroizing::new(content_utf8);
    if raw.is_empty() || raw.len() > MAX_QR_CONTENT_BYTES {
        return Err(MobileError::InvalidInput {
            msg: "QR content length must be in 1..=1024 bytes".into(),
        });
    }
    let text = std::str::from_utf8(&raw).map_err(|_| MobileError::InvalidInput {
        msg: "QR content must be valid UTF-8".into(),
    })?;
    let hints = EncodeHints {
        Margin: Some("2".into()),
        ..Default::default()
    };
    let matrix = QRCodeWriter
        .encode_with_hints(text, &BarcodeFormat::QR_CODE, 0, 0, &hints)
        .map_err(|e| MobileError::Internal {
            msg: format!("QR encoding failed: {e}"),
        })?;
    let width = matrix.getWidth();
    let height = matrix.getHeight();
    let mut modules = Vec::with_capacity((width * height) as usize);
    for y in 0..height {
        for x in 0..width {
            modules.push(matrix.get(x, y));
        }
    }
    Ok(QrMatrixView { width, modules })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ShareItemRef;
    use apm_core::passwords::save_password;
    use tempfile::TempDir;
    use wasm_share::decrypt_share_blob_v2_hkdf;

    fn test_session() -> (TempDir, VaultSession) {
        let dir = TempDir::new().unwrap();
        let cfg = crate::lifecycle_ops::config_for_profile(dir.path(), "default");
        cfg.paths.ensure_dirs().unwrap();
        let sess = VaultSession::create_new_mobile(&cfg, "M4st3r#Vault!2027").unwrap();
        (dir, sess)
    }

    #[test]
    fn bundle_v2_roundtrips_hkdf_and_excludes_db_keys() {
        let (_dir, sess) = test_session();
        let pw_id = save_password(
            &sess.db,
            sess.dek(),
            "github.com",
            "dev@example.com",
            "Sup3r$ecret!",
            "recovery note",
            false,
        )
        .unwrap();
        let cfg = QuickShareConfigInput {
            item_refs: vec![ShareItemRef {
                category: "password".into(),
                row_id: pw_id.to_string(),
            }],
            share_all_vault: false,
            master_password_utf8: Vec::new(),
            manual_title: "Temp PIN".into(),
            manual_secret_utf8: b"9482".to_vec(),
            link_ttl_secs: 600,
            otp_ttl_secs: 120,
            max_views: 1,
            stop_on_vault_lock: false,
        };
        let (json, count) = build_share_bundle_json(&sess, &cfg).unwrap();
        assert_eq!(count, 2);
        let text = std::str::from_utf8(&json).unwrap();
        assert!(text.contains("nullkey.share.bundle.v2"));
        assert!(text.contains("github.com"));
        assert!(text.contains("Sup3r$ecret!"));
        assert!(text.contains("9482"));
        assert!(!text.contains("pepper"));
        assert!(!text.contains("vault_keys"));

        let frag = [0x5Au8; 32];
        let salt = [0x33u8; 16];
        let nonce = [0x11u8; 12];
        let ct = encrypt_share_blob_v2_hkdf(text, &frag, &salt, &nonce).unwrap();
        let dec = decrypt_share_blob_v2_hkdf(&ct, &frag, &salt).unwrap();
        assert_eq!(dec.as_str(), text);
    }

    #[test]
    fn share_all_requires_valid_master_password() {
        let (_dir, sess) = test_session();
        let mut cfg = QuickShareConfigInput {
            item_refs: Vec::new(),
            share_all_vault: true,
            master_password_utf8: b"wrong-pw".to_vec(),
            manual_title: String::new(),
            manual_secret_utf8: Vec::new(),
            link_ttl_secs: 600,
            otp_ttl_secs: 120,
            max_views: 1,
            stop_on_vault_lock: false,
        };
        assert!(matches!(
            build_share_bundle_json(&sess, &cfg),
            Err(MobileError::AuthFailed { .. })
        ));
        cfg.master_password_utf8 = b"M4st3r#Vault!2027".to_vec();
        save_password(
            &sess.db,
            sess.dek(),
            "example.com",
            "alice",
            "Pass123!@#",
            "",
            false,
        )
        .unwrap();
        let (_, count) = build_share_bundle_json(&sess, &cfg).unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn qr_matrix_encodes_trycloudflare_url() {
        let qr = encode_qr_matrix(
            b"https://bright-emerald-owl.trycloudflare.com/s/abc123#testfrag".to_vec(),
        )
        .unwrap();
        assert!(qr.width >= 21);
        assert_eq!(qr.modules.len(), (qr.width * qr.width) as usize);
        assert!(qr.modules.iter().any(|m| *m));
        assert!(qr.modules.iter().any(|m| !*m));
    }
}
