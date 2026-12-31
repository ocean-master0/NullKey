//! Real `M2a` vault CRUD, Trash, Backup Codes, Custom Fields, Site TOTP, Health,
//! HIBP k-anonymity, Phishing, Tamper-Evident Audit, Settings & Biometric operations.

use std::time::{SystemTime, UNIX_EPOCH};

use apm_core::audit_log::{
    acknowledge_audit_alerts_sealed, append_sealed_audit_event, list_audit_events,
};
use apm_core::auth::VaultSession;
use apm_core::backup_codes::{
    add_backup_codes, create_backup_platform, delete_backup_platform, list_backup_codes,
    list_backup_platforms, set_backup_code_used,
};
use apm_core::cards::{
    CardInput, get_decrypted_card, is_luhn_valid, list_card_summaries, save_card,
};
use apm_core::config::AppConfig;
use apm_core::custom_fields::{
    CustomFieldInput, CustomFieldType, ParentKind, list_custom_fields, replace_custom_fields,
    upsert_custom_fields_v3_sync_db,
};
use apm_core::hardware_unlock::{
    HardwareKeyProvider, HardwareSlotKind, enroll_hardware_slot_with_id, generate_slot_id,
    list_hardware_slots, revoke_hardware_slot, unlock_session_with_hardware_provider,
};
use apm_core::health::{HealthVaultItem, analyze_vault_health_with_totp};
use apm_core::identities::{
    IdentityPayload, get_decrypted_identity, list_identity_summaries, save_identity,
};
use apm_core::local_state::LocalStateDb;
use apm_core::notes::{get_decrypted_note, list_note_summaries, save_note, update_note_by_id};
use apm_core::passwords::{
    get_decrypted_password, list_password_history, list_password_summaries, repair_password,
    restore_password_from_history, reveal_password_history_secret, save_password,
    save_standalone_totp_entry, set_password_totp, update_password_by_id,
};
use apm_core::sync_delta::{
    Hlc, list_trashed_entries, load_sync_flags_map, purge_trashed_entry, restore_trashed_entry,
    set_entry_favorite, trash_entry,
};
use apm_services::breach_check::BreachChecker;
use apm_services::net_guard::OutboundNetGuard;
use apm_services::phishing_guard::{RiskSeverity, analyze_domain_or_url};
use apm_services::site_totp::{generate_current_otp_at, parse_and_normalize_totp_input};
use chrono::{Datelike, Utc};
use zeroize::Zeroizing;

use crate::types::{
    AuditEventItemView, AuditListView, BackupCodeBytes, BackupPlatformView, BiometricSlotView,
    BreachCheckView, CardDetailBytes, CardInputBytes, CustomFieldInputBytes, CustomFieldView,
    IdentityDetailBytes, LiveTotpView, MobileError, NoteDetailBytes, PasswordDetailBytes,
    PasswordHistoryMetaView, PasswordInputBytes, PhishingFindingView, PhishingReportView,
    SettingsOverviewView, TotpEntryView, TrashEntryView, VaultHealthView, VaultItemSummaryView,
    WeakPasswordIssueView,
};

const SETTING_THEME_MODE: &str = "mobile_theme_mode";
const SETTING_OLED_DARK: &str = "mobile_oled_dark";
const SETTING_DYNAMIC_COLOR: &str = "mobile_dynamic_color";
const SETTING_AUTO_LOCK_SECS: &str = "mobile_auto_lock_secs";
const SETTING_LOCK_SCREEN_OFF: &str = "mobile_lock_on_screen_off";
const SETTING_CAPTURE_PROT: &str = "mobile_capture_protection";
const SETTING_CLIPBOARD_SECS: &str = "mobile_clipboard_clear_secs";
const SETTING_STRICT_OFFLINE: &str = "mobile_strict_offline_mode";
const SETTING_BIO_REAUTH_HASH: &str = "mobile_bio_reauth_hmac_hex";
const BIO_REAUTH_LABEL: &[u8] = b"nullkey-bio-reauth-v1";

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn next_hlc_wire(local_state: &LocalStateDb) -> Result<String, MobileError> {
    let dev = local_state.get_or_create_device_id()?;
    Ok(Hlc::tick_local(None, now_ms(), &dev)?.to_wire())
}

fn secret_str(bytes: Vec<u8>) -> Result<Zeroizing<String>, MobileError> {
    let raw = Zeroizing::new(bytes);
    let s = std::str::from_utf8(&raw).map_err(|_| MobileError::InvalidInput {
        msg: "secret bytes must be valid UTF-8".into(),
    })?;
    Ok(Zeroizing::new(s.to_string()))
}

fn verify_pw(session: &VaultSession, pw_bytes: Vec<u8>) -> Result<(), MobileError> {
    let pw = secret_str(pw_bytes)?;
    if session.is_duress || !session.verify_master_password(&pw)? {
        return Err(MobileError::AuthFailed {
            msg: "current master password is incorrect".into(),
        });
    }
    Ok(())
}

fn verify_tier1_auth(
    session: &VaultSession,
    pw_bytes: Vec<u8>,
    bio_verified: bool,
) -> Result<(), MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "action unavailable in this session".into(),
        });
    }
    if bio_verified {
        return Ok(());
    }
    verify_pw(session, pw_bytes)
}

fn compute_reauth_mac(session: &VaultSession, raw_secret: &[u8]) -> Result<[u8; 32], MobileError> {
    let mut msg = Zeroizing::new(Vec::with_capacity(
        BIO_REAUTH_LABEL.len() + raw_secret.len(),
    ));
    msg.extend_from_slice(BIO_REAUTH_LABEL);
    msg.extend_from_slice(raw_secret);
    Ok(apm_crypto::kdf::hmac_sha3_256(session.dek(), &msg)?)
}

pub fn has_in_app_bio_reauth(session: &VaultSession) -> Result<bool, MobileError> {
    if session.is_duress {
        return Ok(false);
    }
    Ok(session
        .db
        .get_setting::<String>(SETTING_BIO_REAUTH_HASH)?
        .map(|s| s.len() == 64)
        .unwrap_or(false))
}

pub fn enroll_in_app_bio_reauth(
    session: &VaultSession,
    master_password_bytes: Vec<u8>,
    raw_secret_bytes: Vec<u8>,
) -> Result<(), MobileError> {
    verify_pw(session, master_password_bytes)?;
    let raw = Zeroizing::new(raw_secret_bytes);
    if raw.len() != 32 {
        return Err(MobileError::InvalidInput {
            msg: "raw_reauth_secret must be exactly 32 bytes".into(),
        });
    }
    let mac = compute_reauth_mac(session, &raw)?;
    session
        .db
        .save_setting(SETTING_BIO_REAUTH_HASH, &hex::encode(mac))?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "BIO_REAUTH_ENROLLED",
        "info",
        "Class-3 biometric re-authentication enabled for Tier 1 in-app actions",
    );
    Ok(())
}

pub fn verify_in_app_bio_reauth(
    session: &VaultSession,
    raw_secret_bytes: Vec<u8>,
) -> Result<bool, MobileError> {
    if session.is_duress {
        return Ok(false);
    }
    let raw = Zeroizing::new(raw_secret_bytes);
    if raw.len() != 32 {
        return Err(MobileError::InvalidInput {
            msg: "raw_reauth_secret must be exactly 32 bytes".into(),
        });
    }
    let Some(stored_hex) = session.db.get_setting::<String>(SETTING_BIO_REAUTH_HASH)? else {
        return Ok(false);
    };
    let Ok(stored_bytes) = hex::decode(stored_hex.trim()) else {
        return Ok(false);
    };
    if stored_bytes.len() != 32 {
        return Ok(false);
    }
    let computed = compute_reauth_mac(session, &raw)?;
    Ok(apm_crypto::kdf::constant_time_eq(&computed, &stored_bytes))
}

pub fn revoke_in_app_bio_reauth(
    session: &VaultSession,
    master_password_bytes: Vec<u8>,
) -> Result<(), MobileError> {
    verify_pw(session, master_password_bytes)?;
    session
        .db
        .save_setting(SETTING_BIO_REAUTH_HASH, &String::new())?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "BIO_REAUTH_REVOKED",
        "info",
        "Class-3 biometric in-app re-authentication disabled",
    );
    Ok(())
}

fn escape_wifi_qr(val: &str) -> String {
    let mut out = String::with_capacity(val.len());
    for ch in val.chars() {
        if matches!(ch, '\\' | ';' | ',' | ':' | '"') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn build_wifi_qr(payload: &IdentityPayload) -> Option<Vec<u8>> {
    if let IdentityPayload::Wifi {
        ssid,
        security,
        password,
        hidden,
        ..
    } = payload
    {
        let auth = match security.trim().to_ascii_uppercase().as_str() {
            "WPA" | "WPA2" | "WPA3" | "WPA/WPA2" => "WPA",
            "WEP" => "WEP",
            _ => "nopass",
        };
        let qr = format!(
            "WIFI:T:{auth};S:{};P:{};H:{};;",
            escape_wifi_qr(ssid),
            escape_wifi_qr(password),
            if *hidden { "true" } else { "false" }
        );
        Some(qr.into_bytes())
    } else {
        None
    }
}

pub fn list_all_summaries(
    session: &VaultSession,
    category: &str,
    query: &str,
) -> Result<Vec<VaultItemSummaryView>, MobileError> {
    let cat = category.trim().to_ascii_lowercase();
    let needle = query.trim().to_ascii_lowercase();
    let mut out = Vec::new();

    let matches = |title: &str, sub: &str| {
        needle.is_empty()
            || title.to_ascii_lowercase().contains(&needle)
            || sub.to_ascii_lowercase().contains(&needle)
    };

    if matches!(
        cat.as_str(),
        "" | "all" | "login" | "logins" | "password" | "passwords"
    ) {
        let flags = load_sync_flags_map(&session.db, "password").unwrap_or_default();
        for p in list_password_summaries(&session.db, session.dek())? {
            let key = p.id.to_string();
            let (uuid, fav, hidden) = flags
                .get(&key)
                .cloned()
                .unwrap_or_else(|| (key.clone(), false, false));
            if !hidden && matches(&p.website, &p.username) {
                out.push(VaultItemSummaryView {
                    category: "password".into(),
                    row_id: key,
                    sync_uuid: uuid,
                    title: p.website,
                    subtitle: p.username,
                    has_totp: p.has_totp,
                    is_favorite: fav,
                    quarantined: p.quarantined,
                    updated_at: p.updated_at,
                });
            }
        }
    }

    if matches!(cat.as_str(), "" | "all" | "card" | "cards") {
        let flags = load_sync_flags_map(&session.db, "card").unwrap_or_default();
        for c in list_card_summaries(&session.db, session.dek())? {
            let (uuid, fav, hidden) = flags
                .get(&c.id)
                .cloned()
                .unwrap_or_else(|| (c.id.clone(), false, false));
            let sub = format!("{} •••• {}", c.brand, c.last4);
            if !hidden && matches(&c.title, &sub) {
                out.push(VaultItemSummaryView {
                    category: "card".into(),
                    row_id: c.id,
                    sync_uuid: uuid,
                    title: c.title,
                    subtitle: sub,
                    has_totp: false,
                    is_favorite: fav,
                    quarantined: false,
                    updated_at: c.updated_at,
                });
            }
        }
    }

    if matches!(cat.as_str(), "" | "all" | "note" | "notes") {
        let flags = load_sync_flags_map(&session.db, "note").unwrap_or_default();
        for n in list_note_summaries(&session.db, session.dek())? {
            let key = n.id.to_string();
            let (uuid, fav, hidden) = flags
                .get(&key)
                .cloned()
                .unwrap_or_else(|| (key.clone(), false, false));
            if !hidden && matches(&n.title, "Secure Note") {
                out.push(VaultItemSummaryView {
                    category: "note".into(),
                    row_id: key,
                    sync_uuid: uuid,
                    title: n.title,
                    subtitle: "Secure Note".into(),
                    has_totp: false,
                    is_favorite: fav,
                    quarantined: false,
                    updated_at: n.updated_at,
                });
            }
        }
    }

    if matches!(
        cat.as_str(),
        "" | "all" | "identity" | "identities" | "id" | "wifi"
    ) {
        let flags = load_sync_flags_map(&session.db, "identity").unwrap_or_default();
        for i in list_identity_summaries(&session.db, session.dek())? {
            let (uuid, fav, hidden) = flags
                .get(&i.id)
                .cloned()
                .unwrap_or_else(|| (i.id.clone(), false, false));
            if !hidden && matches(&i.title, &i.subtitle) {
                out.push(VaultItemSummaryView {
                    category: "identity".into(),
                    row_id: i.id,
                    sync_uuid: uuid,
                    title: i.title,
                    subtitle: i.subtitle,
                    has_totp: false,
                    is_favorite: fav,
                    quarantined: false,
                    updated_at: i.updated_at,
                });
            }
        }
    }

    if matches!(cat.as_str(), "" | "all" | "backup" | "backup_codes") {
        for b in list_backup_platforms(&session.db)? {
            let sub = format!("{} of {} unused", b.remaining, b.total);
            if matches(&b.platform_name, &sub) {
                out.push(VaultItemSummaryView {
                    category: "backup".into(),
                    row_id: b.platform_id.clone(),
                    sync_uuid: b.platform_id,
                    title: b.platform_name,
                    subtitle: sub,
                    has_totp: false,
                    is_favorite: false,
                    quarantined: false,
                    updated_at: b.added_at,
                });
            }
        }
    }

    out.sort_by(|a, b| {
        b.is_favorite
            .cmp(&a.is_favorite)
            .then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase()))
    });
    Ok(out)
}

pub fn reveal_password(
    session: &VaultSession,
    id: i64,
) -> Result<PasswordDetailBytes, MobileError> {
    let flags = load_sync_flags_map(&session.db, "password").unwrap_or_default();
    let (sync_uuid, fav, _) = flags
        .get(&id.to_string())
        .cloned()
        .unwrap_or_else(|| (id.to_string(), false, false));
    let e = get_decrypted_password(&session.db, session.dek(), id)?;
    Ok(PasswordDetailBytes {
        id: e.id,
        sync_uuid,
        website: e.website,
        username: e.username,
        password_utf8: e.password.as_bytes().to_vec(),
        notes_utf8: e.notes.as_bytes().to_vec(),
        has_totp: e.has_totp,
        totp_config_utf8: e.totp_config.map(|t| t.as_bytes().to_vec()),
        is_favorite: fav,
        quarantined: e.quarantined,
        updated_at: e.updated_at,
    })
}

pub fn save_or_update_password(
    session: &VaultSession,
    input: PasswordInputBytes,
) -> Result<i64, MobileError> {
    let pw = secret_str(input.password_utf8)?;
    let notes = secret_str(input.notes_utf8)?;
    let id = match input.id {
        Some(existing_id) => {
            update_password_by_id(
                &session.db,
                session.dek(),
                existing_id,
                &input.website,
                &input.username,
                &pw,
                &notes,
            )?;
            existing_id
        }
        None => save_password(
            &session.db,
            session.dek(),
            &input.website,
            &input.username,
            &pw,
            &notes,
            input.overwrite,
        )?,
    };
    if let Some(totp_bytes) = input.totp_input_utf8 {
        let totp_raw = secret_str(totp_bytes)?;
        if totp_raw.trim().is_empty() {
            set_password_totp(&session.db, session.dek(), id, None)?;
        } else {
            let norm = parse_and_normalize_totp_input(&totp_raw)?;
            set_password_totp(&session.db, session.dek(), id, Some(&norm))?;
        }
    }
    Ok(id)
}

pub fn repair_password_entry(
    session: &VaultSession,
    id: i64,
    new_pw_bytes: Vec<u8>,
) -> Result<(), MobileError> {
    let pw = secret_str(new_pw_bytes)?;
    repair_password(&session.db, session.dek(), id, &pw)?;
    Ok(())
}

pub fn list_pwd_history(
    session: &VaultSession,
    password_id: i64,
) -> Result<Vec<PasswordHistoryMetaView>, MobileError> {
    Ok(list_password_history(&session.db, password_id)?
        .into_iter()
        .map(|h| PasswordHistoryMetaView {
            id: h.id,
            seq: h.seq,
            replaced_at: h.replaced_at,
        })
        .collect())
}

pub fn reveal_pwd_history(
    session: &VaultSession,
    password_id: i64,
    history_id: i64,
) -> Result<Vec<u8>, MobileError> {
    Ok(
        reveal_password_history_secret(&session.db, session.dek(), password_id, history_id)?
            .as_bytes()
            .to_vec(),
    )
}

pub fn restore_pwd_history(
    session: &VaultSession,
    password_id: i64,
    history_id: i64,
) -> Result<(), MobileError> {
    restore_password_from_history(&session.db, session.dek(), password_id, history_id)?;
    Ok(())
}

pub fn reveal_card(session: &VaultSession, id: &str) -> Result<CardDetailBytes, MobileError> {
    let flags = load_sync_flags_map(&session.db, "card").unwrap_or_default();
    let (sync_uuid, fav, _) = flags
        .get(id)
        .cloned()
        .unwrap_or_else(|| (id.to_string(), false, false));
    let c = get_decrypted_card(&session.db, session.dek(), id)?;
    Ok(CardDetailBytes {
        id: c.id,
        sync_uuid,
        title: c.title,
        brand: c.brand,
        last4: c.last4,
        cardholder: c.cardholder,
        number_utf8: c.number.as_bytes().to_vec(),
        exp_month: c.exp_month,
        exp_year: c.exp_year,
        cvv_utf8: c.cvv.as_bytes().to_vec(),
        pin_utf8: c.pin.as_bytes().to_vec(),
        notes_utf8: c.notes.as_bytes().to_vec(),
        is_favorite: fav,
        updated_at: c.updated_at,
    })
}

pub fn save_or_update_card(
    session: &VaultSession,
    input: CardInputBytes,
) -> Result<String, MobileError> {
    let num = secret_str(input.number_utf8)?;
    let cvv = secret_str(input.cvv_utf8)?;
    let pin = secret_str(input.pin_utf8)?;
    let notes = secret_str(input.notes_utf8)?;
    let digits: String = num.chars().filter(|c| c.is_ascii_digit()).collect();
    if !is_luhn_valid(&digits) {
        return Err(MobileError::InvalidInput {
            msg: "card number failed Luhn check".into(),
        });
    }
    let id = save_card(
        &session.db,
        session.dek(),
        CardInput {
            id: input.id.as_deref(),
            title: &input.title,
            cardholder: &input.cardholder,
            number: &digits,
            exp_month: &input.exp_month,
            exp_year: &input.exp_year,
            cvv: &cvv,
            pin: &pin,
            notes: &notes,
            brand_override: None,
            skip_luhn_check: false,
            overwrite: input.overwrite,
        },
    )?;
    Ok(id)
}

pub fn reveal_note(session: &VaultSession, id: i64) -> Result<NoteDetailBytes, MobileError> {
    let flags = load_sync_flags_map(&session.db, "note").unwrap_or_default();
    let (sync_uuid, fav, _) = flags
        .get(&id.to_string())
        .cloned()
        .unwrap_or_else(|| (id.to_string(), false, false));
    let n = get_decrypted_note(&session.db, session.dek(), id)?;
    Ok(NoteDetailBytes {
        id: n.id,
        sync_uuid,
        title: n.title,
        content_utf8: n.content.as_bytes().to_vec(),
        is_favorite: fav,
        updated_at: n.updated_at,
    })
}

pub fn save_or_update_note(
    session: &VaultSession,
    id: Option<i64>,
    title: &str,
    content_bytes: Vec<u8>,
    overwrite: bool,
) -> Result<i64, MobileError> {
    let content = secret_str(content_bytes)?;
    match id {
        Some(existing) => {
            update_note_by_id(&session.db, session.dek(), existing, title, &content)?;
            Ok(existing)
        }
        None => Ok(save_note(
            &session.db,
            session.dek(),
            title,
            &content,
            overwrite,
        )?),
    }
}

pub fn reveal_identity(
    session: &VaultSession,
    id: &str,
) -> Result<IdentityDetailBytes, MobileError> {
    let flags = load_sync_flags_map(&session.db, "identity").unwrap_or_default();
    let (sync_uuid, fav, _) = flags
        .get(id)
        .cloned()
        .unwrap_or_else(|| (id.to_string(), false, false));
    let i = get_decrypted_identity(&session.db, session.dek(), id)?;
    let wifi_qr = build_wifi_qr(&i.payload);
    let payload_json =
        Zeroizing::new(
            serde_json::to_vec(&i.payload).map_err(|e| MobileError::Internal {
                msg: format!("failed serializing identity payload: {e}"),
            })?,
        );
    Ok(IdentityDetailBytes {
        id: i.id.clone(),
        sync_uuid,
        kind: i.kind.as_str().to_string(),
        title: i.title.clone(),
        subtitle: i.subtitle.clone(),
        payload_json_utf8: payload_json.to_vec(),
        wifi_qr_utf8: wifi_qr,
        is_favorite: fav,
        updated_at: i.updated_at.clone(),
    })
}

pub fn save_or_update_identity(
    session: &VaultSession,
    id: Option<String>,
    title: &str,
    payload_json_bytes: Vec<u8>,
    overwrite: bool,
) -> Result<String, MobileError> {
    let json = secret_str(payload_json_bytes)?;
    let payload: IdentityPayload =
        serde_json::from_str(&json).map_err(|e| MobileError::InvalidInput {
            msg: format!("invalid identity JSON payload: {e}"),
        })?;
    Ok(save_identity(
        &session.db,
        session.dek(),
        id.as_deref(),
        title,
        &payload,
        overwrite,
    )?)
}

pub fn toggle_favorite(
    session: &VaultSession,
    local_state: &LocalStateDb,
    category: &str,
    row_id: &str,
    favorite: bool,
) -> Result<bool, MobileError> {
    let hlc = next_hlc_wire(local_state)?;
    Ok(set_entry_favorite(
        &session.db,
        category,
        row_id,
        favorite,
        &hlc,
    )?)
}

pub fn move_to_trash(
    session: &VaultSession,
    local_state: &LocalStateDb,
    category: &str,
    row_id: &str,
) -> Result<bool, MobileError> {
    let hlc = next_hlc_wire(local_state)?;
    Ok(trash_entry(&session.db, category, row_id, &hlc)?)
}

pub fn get_trash(session: &VaultSession) -> Result<Vec<TrashEntryView>, MobileError> {
    Ok(list_trashed_entries(&session.db)?
        .into_iter()
        .map(|t| TrashEntryView {
            category: t.category,
            row_id: t.row_id,
            sync_uuid: t.sync_uuid,
            trashed_at_hlc: t.trashed_at_hlc,
        })
        .collect())
}

pub fn restore_trash(
    session: &VaultSession,
    local_state: &LocalStateDb,
    category: &str,
    sync_uuid: &str,
) -> Result<bool, MobileError> {
    let hlc = next_hlc_wire(local_state)?;
    Ok(restore_trashed_entry(
        &session.db,
        category,
        sync_uuid,
        &hlc,
    )?)
}

pub fn purge_trash(
    session: &VaultSession,
    local_state: &LocalStateDb,
    category: &str,
    sync_uuid: &str,
) -> Result<bool, MobileError> {
    let hlc = next_hlc_wire(local_state)?;
    Ok(purge_trashed_entry(&session.db, category, sync_uuid, &hlc)?)
}

// ==================== BACKUP CODES & CUSTOM FIELDS ====================

pub fn backup_platforms(session: &VaultSession) -> Result<Vec<BackupPlatformView>, MobileError> {
    Ok(list_backup_platforms(&session.db)?
        .into_iter()
        .map(|b| BackupPlatformView {
            platform_id: b.platform_id,
            platform_name: b.platform_name,
            password_id: b.password_id,
            remaining: b.remaining as u32,
            used: b.used as u32,
            total: b.total as u32,
        })
        .collect())
}

pub fn backup_codes_for(
    session: &VaultSession,
    platform_id: &str,
) -> Result<Vec<BackupCodeBytes>, MobileError> {
    Ok(list_backup_codes(&session.db, session.dek(), platform_id)?
        .into_iter()
        .map(|c| BackupCodeBytes {
            id: c.id,
            code_utf8: c.code.as_bytes().to_vec(),
            is_used: c.is_used,
            used_at: c.used_at.clone(),
        })
        .collect())
}

pub fn new_backup_platform(
    session: &VaultSession,
    platform_name: &str,
    password_id: Option<i64>,
    initial_codes_bytes: Vec<Vec<u8>>,
) -> Result<String, MobileError> {
    let mut codes = Vec::with_capacity(initial_codes_bytes.len());
    for raw in initial_codes_bytes {
        let s = secret_str(raw)?;
        if !s.trim().is_empty() {
            codes.push(s.to_string());
        }
    }
    if codes.is_empty() {
        return Err(MobileError::InvalidInput {
            msg: "at least one backup code is required".into(),
        });
    }
    Ok(create_backup_platform(
        &session.db,
        session.dek(),
        platform_name,
        &codes,
        password_id,
    )?)
}

pub fn append_backup_codes(
    session: &VaultSession,
    platform_id: &str,
    codes_bytes: Vec<Vec<u8>>,
) -> Result<u32, MobileError> {
    let mut codes = Vec::with_capacity(codes_bytes.len());
    for raw in codes_bytes {
        let s = secret_str(raw)?;
        if !s.trim().is_empty() {
            codes.push(s.to_string());
        }
    }
    let count = codes.len() as u32;
    add_backup_codes(&session.db, session.dek(), platform_id, &codes)?;
    Ok(count)
}

pub fn toggle_backup_used(
    session: &VaultSession,
    code_id: i64,
    is_used: bool,
) -> Result<(), MobileError> {
    set_backup_code_used(&session.db, code_id, is_used)?;
    Ok(())
}

pub fn remove_backup_platform(
    session: &VaultSession,
    platform_id: &str,
) -> Result<bool, MobileError> {
    Ok(delete_backup_platform(&session.db, platform_id)?)
}

pub fn custom_fields_for(
    session: &VaultSession,
    parent_kind: &str,
    parent_id: &str,
) -> Result<Vec<CustomFieldView>, MobileError> {
    let pk = ParentKind::parse(parent_kind)?;
    Ok(
        list_custom_fields(&session.db, session.dek(), pk, parent_id)?
            .into_iter()
            .map(|f| CustomFieldView {
                id: f.id,
                label: f.label,
                field_type: f.field_type.as_str().to_string(),
                value_utf8: f.value.as_bytes().to_vec(),
            })
            .collect(),
    )
}

pub fn save_custom_fields_for(
    session: &VaultSession,
    local_state: &LocalStateDb,
    parent_kind: &str,
    parent_id: &str,
    inputs: Vec<CustomFieldInputBytes>,
) -> Result<(), MobileError> {
    let pk = ParentKind::parse(parent_kind)?;
    let mut converted = Vec::with_capacity(inputs.len());
    for item in inputs {
        let val = secret_str(item.value_utf8)?;
        converted.push(CustomFieldInput {
            label: item.label,
            value: val,
            field_type: CustomFieldType::parse(&item.field_type)?,
        });
    }
    if session.db.schema_version()? >= apm_core::sync_delta::SYNC_SCHEMA_VERSION {
        let hlc = next_hlc_wire(local_state)?;
        let flags = load_sync_flags_map(&session.db, pk.as_str()).unwrap_or_default();
        let parent_sync_uuid = flags
            .get(parent_id)
            .map(|(u, _, _)| u.clone())
            .unwrap_or_else(|| parent_id.to_string());
        // Preserve existing per-row UUIDs across edits by matching case-insensitive labels first.
        let existing =
            list_custom_fields(&session.db, session.dek(), pk, parent_id).unwrap_or_default();
        let mut used_ids = std::collections::HashSet::new();
        let pairs: Vec<(Option<String>, CustomFieldInput)> = converted
            .into_iter()
            .map(|field| {
                let matched_id = existing
                    .iter()
                    .find(|e| {
                        !used_ids.contains(&e.id)
                            && e.label.eq_ignore_ascii_case(field.label.trim())
                    })
                    .map(|e| {
                        used_ids.insert(e.id.clone());
                        e.id.clone()
                    });
                (matched_id, field)
            })
            .collect();
        upsert_custom_fields_v3_sync_db(
            &session.db,
            session.dek(),
            pk,
            parent_id,
            &parent_sync_uuid,
            &pairs,
            &hlc,
        )?;
    } else {
        replace_custom_fields(&session.db, session.dek(), pk, parent_id, &converted)?;
    }
    Ok(())
}

// ==================== SITE TOTP AUTHENTICATOR ====================

pub fn list_totp_items(session: &VaultSession) -> Result<Vec<TotpEntryView>, MobileError> {
    let flags = load_sync_flags_map(&session.db, "password").unwrap_or_default();
    let mut out = Vec::new();
    for p in list_password_summaries(&session.db, session.dek())? {
        if !p.has_totp {
            continue;
        }
        let hidden = flags
            .get(&p.id.to_string())
            .map(|(_, _, h)| *h)
            .unwrap_or(false);
        if hidden {
            continue;
        }
        let dec = get_decrypted_password(&session.db, session.dek(), p.id)?;
        out.push(TotpEntryView {
            password_id: p.id,
            label: p.website,
            account: p.username,
            is_standalone: dec.password.is_empty(),
        });
    }
    Ok(out)
}

pub fn add_totp_standalone(
    session: &VaultSession,
    label: &str,
    account: &str,
    raw_uri_or_secret: Vec<u8>,
    overwrite: bool,
) -> Result<i64, MobileError> {
    let raw = secret_str(raw_uri_or_secret)?;
    let norm = parse_and_normalize_totp_input(&raw)?;
    Ok(save_standalone_totp_entry(
        &session.db,
        session.dek(),
        label,
        account,
        &norm,
        overwrite,
    )?)
}

pub fn live_totp_for_entry(
    session: &VaultSession,
    local_state: &LocalStateDb,
    password_id: i64,
) -> Result<LiveTotpView, MobileError> {
    let dec = get_decrypted_password(&session.db, session.dek(), password_id)?;
    let cfg = dec.totp_config.ok_or_else(|| MobileError::NotFound {
        msg: "no TOTP secret attached to this entry".into(),
    })?;
    let offset = local_state.get_totp_manual_offset_secs()?;
    let now_unix = (Utc::now().timestamp() + offset).max(0) as u64;
    let cur = generate_current_otp_at(&cfg, now_unix)?;
    let next = generate_current_otp_at(&cfg, now_unix.saturating_add(cur.period_seconds))?;
    Ok(LiveTotpView {
        code_utf8: cur.code.into_bytes(),
        next_code_utf8: next.code.into_bytes(),
        remaining_seconds: cur.remaining_seconds,
        period_seconds: cur.period_seconds,
        algorithm: cur.algorithm,
        issuer: cur.issuer,
        manual_offset_secs: offset,
    })
}

pub fn set_entry_totp_secret(
    session: &VaultSession,
    password_id: i64,
    raw_uri_or_secret: Option<Vec<u8>>,
) -> Result<(), MobileError> {
    match raw_uri_or_secret {
        Some(bytes) => {
            let s = secret_str(bytes)?;
            let norm = parse_and_normalize_totp_input(&s)?;
            set_password_totp(&session.db, session.dek(), password_id, Some(&norm))?;
        }
        None => set_password_totp(&session.db, session.dek(), password_id, None)?,
    }
    Ok(())
}

// ==================== SECURITY HUB: HEALTH, PHISHING, HIBP, AUDIT ====================

pub fn compute_vault_health(session: &VaultSession) -> Result<VaultHealthView, MobileError> {
    let flags = load_sync_flags_map(&session.db, "password").unwrap_or_default();
    let summaries = list_password_summaries(&session.db, session.dek())?;
    let mut items = Vec::new();
    let mut standalone_totp_sites = Vec::new();
    let stale_cutoff = Utc::now().timestamp() - 180 * 86_400;

    for s in summaries {
        if s.quarantined
            || flags
                .get(&s.id.to_string())
                .map(|(_, _, h)| *h)
                .unwrap_or(false)
        {
            continue;
        }
        let dec = get_decrypted_password(&session.db, session.dek(), s.id)?;
        if dec.password.is_empty() && dec.has_totp {
            standalone_totp_sites.push(dec.website.clone());
        }
        let is_stale = dec
            .password_updated_at
            .as_deref()
            .and_then(|ts| chrono::NaiveDateTime::parse_from_str(ts, "%Y-%m-%d %H:%M:%S").ok())
            .map(|dt| dt.and_utc().timestamp() < stale_cutoff)
            .unwrap_or(false);
        items.push(HealthVaultItem {
            site: dec.website,
            password: dec.password,
            is_stale,
        });
    }

    let report = analyze_vault_health_with_totp(&items, &standalone_totp_sites);

    // Warn cards expiring within 30 days (end of expiry month vs today).
    let today = Utc::now().date_naive();
    let cur_ym = today.year() * 12 + today.month() as i32;
    let card_flags = load_sync_flags_map(&session.db, "card").unwrap_or_default();
    let mut expiring_card_titles = Vec::new();
    for c in list_card_summaries(&session.db, session.dek())? {
        if card_flags.get(&c.id).map(|(_, _, h)| *h).unwrap_or(false) {
            continue;
        }
        let m = c.exp_month.trim().parse::<i32>().unwrap_or(0);
        let y_raw = c.exp_year.trim().parse::<i32>().unwrap_or(0);
        let y = if (0..100).contains(&y_raw) {
            2000 + y_raw
        } else {
            y_raw
        };
        if (1..=12).contains(&m) && y >= 2000 {
            let exp_ym = y * 12 + m;
            if exp_ym <= cur_ym + 1 {
                expiring_card_titles.push(c.title);
            }
        }
    }

    let low_backup_platform_names: Vec<String> = list_backup_platforms(&session.db)?
        .into_iter()
        .filter(|b| b.remaining <= 2)
        .map(|b| b.platform_name)
        .collect();

    Ok(VaultHealthView {
        score: report.score,
        total: report.total as u32,
        weak_count: report.breakdown.weak as u32,
        fair_count: report.breakdown.fair as u32,
        strong_count: report.breakdown.strong as u32,
        reused_groups_count: report.reused_groups.len() as u32,
        stale_count: report.breakdown.stale as u32,
        missing_count: report.breakdown.missing as u32,
        expiring_cards_count: expiring_card_titles.len() as u32,
        low_backup_platforms_count: low_backup_platform_names.len() as u32,
        weak_issues: report
            .weak
            .into_iter()
            .map(|w| WeakPasswordIssueView {
                site: w.site,
                percent: w.percent,
                label: w.label,
            })
            .collect(),
        expiring_card_titles,
        low_backup_platform_names,
    })
}

pub fn check_phishing(
    session: Option<&VaultSession>,
    raw_url: &str,
) -> Result<PhishingReportView, MobileError> {
    let saved_sites: Vec<String> = match session {
        Some(s) => list_password_summaries(&s.db, s.dek())?
            .into_iter()
            .map(|p| p.website)
            .collect(),
        None => Vec::new(),
    };
    let report = analyze_domain_or_url(raw_url, &saved_sites);
    let sev = |s: RiskSeverity| match s {
        RiskSeverity::None => "none",
        RiskSeverity::Info => "info",
        RiskSeverity::Warning => "warning",
        RiskSeverity::Critical => "critical",
    };
    Ok(PhishingReportView {
        normalized_host: report.normalized_host,
        punycode_host: report.punycode_host,
        is_idn: report.is_idn,
        overall_severity: sev(report.overall_severity).to_string(),
        similar_to: report.similar_to,
        findings: report
            .findings
            .into_iter()
            .map(|f| PhishingFindingView {
                code: f.code,
                severity: sev(f.severity).to_string(),
                message: f.message,
            })
            .collect(),
    })
}

pub fn check_hibp_candidate(
    runtime: &tokio::runtime::Runtime,
    net_guard: &OutboundNetGuard,
    local_state: &LocalStateDb,
    checker: &BreachChecker,
    candidate_bytes: Vec<u8>,
) -> Result<BreachCheckView, MobileError> {
    const HIBP_HOST: &str = "api.pwnedpasswords.com";
    net_guard.check_allowed(local_state, "hibp", HIBP_HOST)?;
    let pw = secret_str(candidate_bytes)?;
    let res = runtime.block_on(checker.check_password(&pw));
    let _ = net_guard.record_completed(local_state, "hibp", HIBP_HOST, 5, 32_768);
    Ok(BreachCheckView {
        breached: res.breached,
        count: res.count,
        reachable: res.reachable,
        from_cache: res.from_cache,
    })
}

pub fn get_audit_log(
    session: &VaultSession,
    alerts_only: bool,
    limit: u32,
) -> Result<AuditListView, MobileError> {
    let (report, events) =
        list_audit_events(&session.db, session.dek(), alerts_only, limit as usize)?;
    Ok(AuditListView {
        total_events: report.total_events as u32,
        tamper_detected: report.tamper_detected,
        broken_at_seq: report.broken_at_seq,
        unseen_alert_count: report.unseen_alert_count as u32,
        last_seq: report.last_seq,
        events: events
            .into_iter()
            .map(|e| AuditEventItemView {
                seq: e.seq,
                timestamp_utc: e.timestamp_utc,
                event_type: e.event_type,
                severity: e.severity,
                detail: e.detail,
                sealed: e.sealed,
            })
            .collect(),
    })
}

pub fn ack_audit_alerts(
    session: &VaultSession,
    master_password_bytes: Vec<u8>,
    bio_verified: bool,
    last_seq: i64,
) -> Result<(), MobileError> {
    verify_tier1_auth(session, master_password_bytes, bio_verified)?;
    acknowledge_audit_alerts_sealed(&session.db, session.dek(), last_seq)?;
    Ok(())
}

// ==================== SETTINGS (Re-auth to Weaken!) ====================

pub fn load_settings_overview(
    session: &VaultSession,
    local_state: &LocalStateDb,
    net_guard: &OutboundNetGuard,
) -> Result<SettingsOverviewView, MobileError> {
    let db = &session.db;
    let strict_offline = db
        .get_setting::<bool>(SETTING_STRICT_OFFLINE)?
        .unwrap_or(true);
    net_guard.set_strict_offline(strict_offline);
    Ok(SettingsOverviewView {
        theme_mode: db
            .get_setting::<String>(SETTING_THEME_MODE)?
            .unwrap_or_else(|| "system".into()),
        oled_dark: db.get_setting::<bool>(SETTING_OLED_DARK)?.unwrap_or(false),
        use_dynamic_color: db
            .get_setting::<bool>(SETTING_DYNAMIC_COLOR)?
            .unwrap_or(true),
        auto_lock_secs: db
            .get_setting::<u64>(SETTING_AUTO_LOCK_SECS)?
            .unwrap_or(300),
        lock_on_screen_off: db
            .get_setting::<bool>(SETTING_LOCK_SCREEN_OFF)?
            .unwrap_or(true),
        capture_protection: db
            .get_setting::<bool>(SETTING_CAPTURE_PROT)?
            .unwrap_or(true),
        clipboard_clear_secs: db.get_setting::<u64>(SETTING_CLIPBOARD_SECS)?.unwrap_or(30),
        totp_manual_offset_secs: local_state.get_totp_manual_offset_secs()?,
        strict_offline_mode: strict_offline,
    })
}

pub fn update_theme_settings(
    session: &VaultSession,
    theme_mode: &str,
    oled_dark: bool,
    use_dynamic_color: bool,
) -> Result<(), MobileError> {
    let clean = theme_mode.trim().to_ascii_lowercase();
    if !matches!(clean.as_str(), "system" | "light" | "dark") {
        return Err(MobileError::InvalidInput {
            msg: "theme_mode must be system, light, or dark".into(),
        });
    }
    session.db.save_setting(SETTING_THEME_MODE, &clean)?;
    session.db.save_setting(SETTING_OLED_DARK, &oled_dark)?;
    session
        .db
        .save_setting(SETTING_DYNAMIC_COLOR, &use_dynamic_color)?;
    Ok(())
}

pub fn update_auto_lock_secs(
    session: &VaultSession,
    secs: u64,
    master_password_bytes: Option<Vec<u8>>,
) -> Result<(), MobileError> {
    let cur = session
        .db
        .get_setting::<u64>(SETTING_AUTO_LOCK_SECS)?
        .unwrap_or(300);
    if secs > 3600 {
        return Err(MobileError::InvalidInput {
            msg: "auto_lock_secs must be <= 3600".into(),
        });
    }
    // Weakening (increasing timeout or disabling = 0) requires Master Password re-auth.
    if secs == 0 || (cur != 0 && secs > cur) {
        let pw = master_password_bytes.ok_or_else(|| MobileError::AuthFailed {
            msg: "master password required to increase auto-lock timeout".into(),
        })?;
        verify_pw(session, pw)?;
    }
    session.db.save_setting(SETTING_AUTO_LOCK_SECS, &secs)?;
    Ok(())
}

pub fn update_clipboard_clear_secs(session: &VaultSession, secs: u64) -> Result<(), MobileError> {
    if !matches!(secs, 0 | 15 | 30 | 60 | 120) {
        return Err(MobileError::InvalidInput {
            msg: "clipboard_clear_secs must be 0, 15, 30, 60, or 120".into(),
        });
    }
    session.db.save_setting(SETTING_CLIPBOARD_SECS, &secs)?;
    Ok(())
}

pub fn update_lock_on_screen_off(session: &VaultSession, enabled: bool) -> Result<(), MobileError> {
    session.db.save_setting(SETTING_LOCK_SCREEN_OFF, &enabled)?;
    Ok(())
}

pub fn update_capture_protection(
    session: &VaultSession,
    master_password_bytes: Vec<u8>,
    bio_verified: bool,
    enabled: bool,
) -> Result<(), MobileError> {
    if !enabled {
        verify_tier1_auth(session, master_password_bytes, bio_verified)?;
    }
    session.db.save_setting(SETTING_CAPTURE_PROT, &enabled)?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "CAPTURE_PROTECTION_CHANGED",
        if enabled { "info" } else { "warn" },
        if enabled {
            "FLAG_SECURE screenshot protection enabled"
        } else if bio_verified {
            "FLAG_SECURE screenshot protection disabled (AUTH:bio_reauth)"
        } else {
            "FLAG_SECURE screenshot protection disabled by user"
        },
    );
    Ok(())
}

pub fn update_strict_offline_mode(
    session: &VaultSession,
    net_guard: &OutboundNetGuard,
    enabled: bool,
    master_password_bytes: Option<Vec<u8>>,
    bio_verified: bool,
) -> Result<(), MobileError> {
    if !enabled {
        if bio_verified {
            verify_tier1_auth(session, Vec::new(), true)?;
        } else {
            let pw = master_password_bytes.ok_or_else(|| MobileError::AuthFailed {
                msg: "master password required to disable Strict Offline Mode".into(),
            })?;
            verify_pw(session, pw)?;
        }
    }
    session.db.save_setting(SETTING_STRICT_OFFLINE, &enabled)?;
    net_guard.set_strict_offline(enabled);
    Ok(())
}

// ==================== CLASS 3 BIOMETRIC SLOTS ====================

struct StaticRawSecretProvider(Zeroizing<[u8; 32]>);

impl HardwareKeyProvider for StaticRawSecretProvider {
    fn unseal_hw_secret(
        &self,
        _slot: &apm_core::hardware_unlock::HardwareSlotRecord,
        _pepper: &[u8],
    ) -> apm_core::Result<Zeroizing<[u8; 32]>> {
        Ok(self.0.clone())
    }
}

pub fn list_bio_slots(session: &VaultSession) -> Result<Vec<BiometricSlotView>, MobileError> {
    Ok(list_hardware_slots(&session.db)?
        .into_iter()
        .filter(|s| s.slot_kind == HardwareSlotKind::AndroidBiometric && s.enabled)
        .map(|s| BiometricSlotView {
            slot_id: s.id,
            label: s.label,
            bypass_totp: s.bypass_totp,
            created_at_utc: s.created_at,
        })
        .collect())
}

pub fn enroll_bio_slot(
    session: &VaultSession,
    master_password_bytes: Vec<u8>,
    raw_hw_secret_bytes: Vec<u8>,
    label: &str,
    bypass_totp: bool,
) -> Result<String, MobileError> {
    verify_pw(session, master_password_bytes)?;
    let raw = Zeroizing::new(raw_hw_secret_bytes);
    if raw.len() != 32 {
        return Err(MobileError::InvalidInput {
            msg: "raw_hw_secret must be exactly 32 bytes".into(),
        });
    }
    let mut secret_arr = Zeroizing::new([0u8; 32]);
    secret_arr.copy_from_slice(&raw);
    let slot_id = generate_slot_id();
    let salt = apm_crypto::memlock::random_bytes::<32>()?;
    let summary = enroll_hardware_slot_with_id(
        session,
        slot_id,
        HardwareSlotKind::AndroidBiometric,
        label,
        b"android-strongbox-v1",
        &salt,
        &secret_arr,
        bypass_totp,
    )?;
    Ok(summary.id)
}

pub fn unlock_bio_slot(
    cfg: &AppConfig,
    slot_id: &str,
    raw_hw_secret_bytes: Vec<u8>,
) -> Result<(VaultSession, bool), MobileError> {
    let raw = Zeroizing::new(raw_hw_secret_bytes);
    if raw.len() != 32 {
        return Err(MobileError::InvalidInput {
            msg: "raw_hw_secret must be exactly 32 bytes".into(),
        });
    }
    let mut secret_arr = Zeroizing::new([0u8; 32]);
    secret_arr.copy_from_slice(&raw);
    let (session, bypass_totp, _slot) =
        unlock_session_with_hardware_provider(cfg, slot_id, &StaticRawSecretProvider(secret_arr))?;
    Ok((session, bypass_totp))
}

pub fn revoke_bio_slot(
    session: &VaultSession,
    master_password_bytes: Vec<u8>,
    slot_id: &str,
) -> Result<(), MobileError> {
    let pw = secret_str(master_password_bytes)?;
    revoke_hardware_slot(session, &pw, slot_id)?;
    Ok(())
}
