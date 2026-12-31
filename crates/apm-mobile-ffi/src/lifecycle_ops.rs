//! `M2b` lifecycle operations: Multi-Profile registry, Dual-Epoch Rotation (`QuickRewrap` +
//! recovery/biometric revocation), Synced Login 2FA, Emergency Recovery Codes, Shamir Recovery
//! Kit (`optional_new_pw`), Duress Vault, and `pepper.key` recovery export.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use apm_core::audit_log::append_sealed_audit_event;
use apm_core::auth::VaultSession;
use apm_core::config::{AppConfig, PathConfig, SecurityConfig};
use apm_core::db::Database;
use apm_core::duress::{configure_duress_vault, disable_duress_vault, is_duress_configured};
use apm_core::fs_security::{replace_file_safely, restrict_file_to_owner};
use apm_core::hardware_unlock::{list_hardware_slots, revoke_hardware_slot};
use apm_core::local_state::LocalStateDb;
use apm_core::recovery_codes::{
    generate_recovery_batch, recovery_code_status, revoke_all_recovery_codes,
};
use apm_core::sync_delta::{Hlc, bump_pwd_wrap_epoch, get_vault_key_epochs};
use apm_crypto::UnlockedVaultKeys;
use apm_crypto::kdf::{constant_time_eq, sha3_256_digest};
use apm_services::shamir_recovery::{
    generate_shamir_recovery_kit, get_recovery_slot_status, revoke_shamir_recovery_kit,
    validate_share_inputs, vault_has_recovery_slot,
};
use apm_services::twofa::TwoFactorService;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::types::{
    GeneratedRecoveryCodesBytes, GeneratedShamirKitBytes, MobileError, ProfileSummaryView,
    RecoveryCodeStatusView, RotationResultView, ShamirStatusView, TwofaEnrollmentBytes,
    TwofaStatusView,
};

const PROFILES_MANIFEST: &str = "profiles_manifest.json";
const DEFAULT_PROFILE_ID: &str = "default";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProfileMeta {
    profile_id: String,
    name: String,
    color_hex: String,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn next_hlc(local_state: &LocalStateDb) -> Result<String, MobileError> {
    let dev = local_state.get_or_create_device_id()?;
    Ok(Hlc::tick_local(None, now_ms(), &dev)?.to_wire())
}

fn secret_utf8(bytes: Vec<u8>) -> Result<Zeroizing<String>, MobileError> {
    let raw = Zeroizing::new(bytes);
    let s = std::str::from_utf8(&raw).map_err(|_| MobileError::InvalidInput {
        msg: "secret bytes must be valid UTF-8".into(),
    })?;
    Ok(Zeroizing::new(s.to_string()))
}

fn require_real_pw(
    session: &VaultSession,
    pw_bytes: Vec<u8>,
) -> Result<Zeroizing<String>, MobileError> {
    let pw = secret_utf8(pw_bytes)?;
    if session.is_duress || !session.verify_master_password(&pw)? {
        return Err(MobileError::AuthFailed {
            msg: "current master password is incorrect".into(),
        });
    }
    Ok(pw)
}

// ==================== MULTI-PROFILE REGISTRY ====================

fn manifest_path(app_root: &Path) -> PathBuf {
    app_root.join(PROFILES_MANIFEST)
}

fn load_profiles(app_root: &Path) -> Vec<ProfileMeta> {
    let p = manifest_path(app_root);
    let mut list: Vec<ProfileMeta> = std::fs::read(&p)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    if !list.iter().any(|x| x.profile_id == DEFAULT_PROFILE_ID) {
        list.insert(
            0,
            ProfileMeta {
                profile_id: DEFAULT_PROFILE_ID.into(),
                name: "Personal".into(),
                color_hex: "#047857".into(),
            },
        );
    }
    list
}

fn save_profiles(app_root: &Path, list: &[ProfileMeta]) -> Result<(), MobileError> {
    let bytes = serde_json::to_vec_pretty(list).map_err(|e| MobileError::Internal {
        msg: format!("failed serializing profiles manifest: {e}"),
    })?;
    let target = manifest_path(app_root);
    let tmp = app_root.join(format!("{PROFILES_MANIFEST}.tmp.{}", Uuid::new_v4()));
    std::fs::write(&tmp, &bytes).map_err(|e| MobileError::Internal {
        msg: format!("failed writing profiles manifest: {e}"),
    })?;
    let _ = restrict_file_to_owner(&tmp);
    replace_file_safely(&tmp, &target).map_err(|e| MobileError::Internal {
        msg: format!("failed committing profiles manifest: {e}"),
    })?;
    Ok(())
}

/// Default profile lives directly at `app_root` for seamless M1/M2a backward compatibility.
pub fn profile_base_dir(app_root: &Path, profile_id: &str) -> PathBuf {
    if profile_id == DEFAULT_PROFILE_ID {
        app_root.to_path_buf()
    } else {
        app_root.join("profiles").join(profile_id)
    }
}

pub fn config_for_profile(app_root: &Path, profile_id: &str) -> AppConfig {
    AppConfig {
        security: SecurityConfig::default(),
        paths: PathConfig::from_base(profile_base_dir(app_root, profile_id)),
    }
}

pub fn list_profiles_view(
    app_root: &Path,
    active_profile_id: &str,
    hide_siblings_for_duress: bool,
) -> Vec<ProfileSummaryView> {
    load_profiles(app_root)
        .into_iter()
        .filter(|p| !hide_siblings_for_duress || p.profile_id == active_profile_id)
        .map(|p| ProfileSummaryView {
            is_active: p.profile_id == active_profile_id,
            profile_id: p.profile_id,
            name: p.name,
            color_hex: p.color_hex,
        })
        .collect()
}

pub fn create_profile_entry(
    app_root: &Path,
    name: &str,
    color_hex: &str,
) -> Result<ProfileSummaryView, MobileError> {
    let clean_name = name.trim();
    if clean_name.is_empty() || clean_name.len() > 40 {
        return Err(MobileError::InvalidInput {
            msg: "profile name must be 1..=40 characters".into(),
        });
    }
    let clean_color = color_hex.trim();
    if clean_color.len() != 7 || !clean_color.starts_with('#') {
        return Err(MobileError::InvalidInput {
            msg: "profile color must be #RRGGBB hex".into(),
        });
    }
    let mut list = load_profiles(app_root);
    let profile_id = format!("p_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let dir = profile_base_dir(app_root, &profile_id);
    std::fs::create_dir_all(&dir).map_err(|e| MobileError::Internal {
        msg: format!("failed creating profile dir: {e}"),
    })?;
    list.push(ProfileMeta {
        profile_id: profile_id.clone(),
        name: clean_name.to_string(),
        color_hex: clean_color.to_string(),
    });
    save_profiles(app_root, &list)?;
    Ok(ProfileSummaryView {
        profile_id,
        name: clean_name.to_string(),
        color_hex: clean_color.to_string(),
        is_active: false,
    })
}

pub(crate) fn ensure_profile_entry(
    app_root: &Path,
    profile_id: &str,
    name: &str,
    color_hex: &str,
) -> Result<ProfileSummaryView, MobileError> {
    let clean_id = profile_id.trim();
    if clean_id.is_empty()
        || !clean_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(MobileError::InvalidInput {
            msg: "profile_id must be alphanumeric, '_' or '-'".into(),
        });
    }
    let clean_name = name.trim();
    if clean_name.is_empty() || clean_name.len() > 40 {
        return Err(MobileError::InvalidInput {
            msg: "profile name must be 1..=40 characters".into(),
        });
    }
    let clean_color = color_hex.trim();
    let color = if clean_color.len() == 7 && clean_color.starts_with('#') {
        clean_color
    } else {
        "#047857"
    };
    let mut list = load_profiles(app_root);
    if !list.iter().any(|p| p.profile_id == clean_id) {
        list.push(ProfileMeta {
            profile_id: clean_id.to_string(),
            name: clean_name.to_string(),
            color_hex: color.to_string(),
        });
        save_profiles(app_root, &list)?;
    }
    let dir = profile_base_dir(app_root, clean_id);
    std::fs::create_dir_all(&dir).map_err(|e| MobileError::Internal {
        msg: format!("failed creating profile dir: {e}"),
    })?;
    Ok(ProfileSummaryView {
        profile_id: clean_id.to_string(),
        name: clean_name.to_string(),
        color_hex: color.to_string(),
        is_active: false,
    })
}

pub fn rename_profile_entry(
    app_root: &Path,
    profile_id: &str,
    new_name: &str,
) -> Result<(), MobileError> {
    let clean = new_name.trim();
    if clean.is_empty() || clean.len() > 40 {
        return Err(MobileError::InvalidInput {
            msg: "profile name must be 1..=40 characters".into(),
        });
    }
    let mut list = load_profiles(app_root);
    let Some(entry) = list.iter_mut().find(|p| p.profile_id == profile_id) else {
        return Err(MobileError::NotFound {
            msg: "profile not found".into(),
        });
    };
    entry.name = clean.to_string();
    save_profiles(app_root, &list)
}

pub fn delete_profile_entry(
    app_root: &Path,
    active_profile_id: &str,
    session: &VaultSession,
    master_password_bytes: Vec<u8>,
    profile_id: &str,
    confirm_name: &str,
) -> Result<(), MobileError> {
    let _ = require_real_pw(session, master_password_bytes)?;
    if profile_id == DEFAULT_PROFILE_ID {
        return Err(MobileError::InvalidInput {
            msg: "default profile cannot be deleted".into(),
        });
    }
    if profile_id == active_profile_id {
        return Err(MobileError::InvalidInput {
            msg: "switch to another profile before deleting the active profile".into(),
        });
    }
    let mut list = load_profiles(app_root);
    let Some(pos) = list.iter().position(|p| p.profile_id == profile_id) else {
        return Err(MobileError::NotFound {
            msg: "profile not found".into(),
        });
    };
    if list[pos].name != confirm_name.trim() {
        return Err(MobileError::InvalidInput {
            msg: "confirmation profile name does not match".into(),
        });
    }
    list.remove(pos);
    save_profiles(app_root, &list)?;
    let dir = profile_base_dir(app_root, profile_id);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|e| MobileError::Internal {
            msg: format!("failed removing profile directory: {e}"),
        })?;
    }
    Ok(())
}

// ==================== DUAL-EPOCH MASTER PASSWORD ROTATION ====================

#[allow(clippy::too_many_arguments)]
pub fn rotate_password(
    app_root: &Path,
    cfg: &AppConfig,
    session: &mut VaultSession,
    local_state: &LocalStateDb,
    profile_id: &str,
    current_password_bytes: Vec<u8>,
    new_password_bytes: Vec<u8>,
    mode: &str,
) -> Result<RotationResultView, MobileError> {
    let cur_pw = require_real_pw(session, current_password_bytes)?;
    let new_pw = secret_utf8(new_password_bytes)?;
    let norm_mode = mode.trim().to_ascii_lowercase();
    if !matches!(norm_mode.as_str(), "quick_rewrap" | "full_key_rotation") {
        return Err(MobileError::InvalidInput {
            msg: "rotation mode must be 'quick_rewrap' or 'full_key_rotation'".into(),
        });
    }

    let mut revoked = false;
    let full_rekey_pending = false;
    let pwd_wrap_epoch: u64;
    let dek_epoch: u64;
    if norm_mode == "full_key_rotation" {
        let old_dek = *session.dek();
        let rot = apm_core::full_rotation::execute_full_key_rotation(
            &session.db,
            session.keys(),
            &cur_pw,
            &new_pw,
            session.pepper(),
            profile_id,
            cfg.security.password_min_length,
            cfg.security.password_min_strength,
            true,
        )?;
        // Re-wrap device P2P signing key & paired resync PSKs under the new VaultDEK before replacing memory.
        crate::sync_ops::rekey_p2p_secrets_for_profile(
            app_root,
            local_state,
            profile_id,
            &old_dek,
            &rot.new_keys.vault_dek,
            rot.epochs.dek_epoch,
        )?;
        session.replace_keys_in_memory(rot.new_keys);

        // Revoke hardware biometric slots, Shamir recovery slot, and Emergency 2FA codes immediately.
        let slots = list_hardware_slots(&session.db).unwrap_or_default();
        for s in slots {
            let _ = revoke_hardware_slot(session, &new_pw, &s.id);
        }
        let _ = revoke_shamir_recovery_kit(session, &new_pw);
        let hlc = next_hlc(local_state)?;
        let _ = revoke_all_recovery_codes(&session.db, &hlc);
        revoked = true;
        pwd_wrap_epoch = rot.epochs.pwd_wrap_epoch;
        dek_epoch = rot.epochs.dek_epoch;
        let _ = append_sealed_audit_event(
            &session.db,
            session.dek(),
            "PASSWORD_ROTATED_FULL_REKEY",
            "warn",
            &format!(
                "Atomic FullKeyRotation completed (dek_epoch={dek_epoch}, rekeyed={} rows); biometrics, Shamir kit, and emergency codes revoked",
                rot.rekeyed_rows
            ),
        );
    } else {
        session.rotate_master_password(
            &cur_pw,
            &new_pw,
            cfg.security.password_min_length,
            cfg.security.password_min_strength,
        )?;
        pwd_wrap_epoch = bump_pwd_wrap_epoch(&session.db)?;
        let epochs = get_vault_key_epochs(&session.db)?;
        dek_epoch = epochs.dek_epoch;
        let _ = append_sealed_audit_event(
            &session.db,
            session.dek(),
            "PASSWORD_ROTATED_QUICK",
            "info",
            "Master password re-wrapped (QuickRewrap); VaultDEK unchanged",
        );
    }

    Ok(RotationResultView {
        mode: norm_mode,
        pwd_wrap_epoch,
        dek_epoch,
        revoked_biometrics_and_recovery: revoked,
        full_dek_rekey_pending: full_rekey_pending,
    })
}

// ==================== SYNCED LOGIN 2FA & EMERGENCY RECOVERY CODES ====================

pub fn load_twofa_status(session: &VaultSession) -> Result<TwofaStatusView, MobileError> {
    if session.is_duress {
        return Ok(TwofaStatusView {
            enabled: false,
            username: None,
            has_stored_secret: false,
        });
    }
    let mut svc = TwoFactorService::new();
    let st = svc.load(&session.db, session.dek())?;
    Ok(TwofaStatusView {
        enabled: st.enabled,
        username: st.username,
        has_stored_secret: st.has_stored_secret,
    })
}

pub fn begin_twofa_enrollment(
    session: &VaultSession,
    master_password_bytes: Vec<u8>,
    account_label: &str,
) -> Result<(TwoFactorService, TwofaEnrollmentBytes), MobileError> {
    let _ = require_real_pw(session, master_password_bytes)?;
    let mut svc = TwoFactorService::new();
    let enrollment = svc.begin_enrollment(account_label)?;
    Ok((
        svc,
        TwofaEnrollmentBytes {
            username: enrollment.username,
            secret_base32_utf8: enrollment.secret_base32.as_bytes().to_vec(),
            otpauth_uri_utf8: enrollment.otpauth_uri.into_bytes(),
            qr_png: enrollment.qr_png,
        },
    ))
}

pub fn disable_twofa(
    session: &VaultSession,
    master_password_bytes: Vec<u8>,
) -> Result<(), MobileError> {
    let _ = require_real_pw(session, master_password_bytes)?;
    let mut svc = TwoFactorService::new();
    let _ = svc.load(&session.db, session.dek());
    svc.disable(&session.db, session.dek())?;
    Ok(())
}

pub fn confirm_twofa_downgrade(
    session: &VaultSession,
    master_password_bytes: Vec<u8>,
    accept: bool,
) -> Result<(), MobileError> {
    let _ = require_real_pw(session, master_password_bytes)?;
    if accept {
        let mut svc = TwoFactorService::new();
        let _ = svc.load(&session.db, session.dek());
        svc.disable(&session.db, session.dek())?;
        let _ = append_sealed_audit_event(
            &session.db,
            session.dek(),
            "TWOFA_DISABLED_BY_SYNC",
            "critical",
            "User confirmed peer-synced login 2FA disable",
        );
    }
    let _ = session.db.save_setting("pending_twofa_downgrade", &false);
    Ok(())
}

pub fn load_recovery_code_status(
    session: &VaultSession,
) -> Result<RecoveryCodeStatusView, MobileError> {
    if session.is_duress {
        return Ok(RecoveryCodeStatusView {
            batch_epoch: 0,
            total: 0,
            remaining: 0,
        });
    }
    let st = recovery_code_status(&session.db)?;
    Ok(RecoveryCodeStatusView {
        batch_epoch: st.batch_epoch,
        total: st.total as u32,
        remaining: st.remaining as u32,
    })
}

pub fn generate_emergency_codes(
    session: &VaultSession,
    local_state: &LocalStateDb,
    master_password_bytes: Vec<u8>,
    count: u8,
) -> Result<GeneratedRecoveryCodesBytes, MobileError> {
    let _ = require_real_pw(session, master_password_bytes)?;
    let hlc = next_hlc(local_state)?;
    let batch = generate_recovery_batch(&session.db, session.dek(), count, &hlc)?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "RECOVERY_CODES_GENERATED",
        "warn",
        &format!(
            "Generated {} single-use emergency 2FA recovery codes",
            batch.codes.len()
        ),
    );
    Ok(GeneratedRecoveryCodesBytes {
        batch_id: batch.batch_id,
        batch_epoch: batch.batch_epoch,
        codes_utf8: batch.codes.iter().map(|c| c.as_bytes().to_vec()).collect(),
    })
}

pub fn revoke_emergency_codes(
    session: &VaultSession,
    local_state: &LocalStateDb,
    master_password_bytes: Vec<u8>,
) -> Result<(), MobileError> {
    let _ = require_real_pw(session, master_password_bytes)?;
    let hlc = next_hlc(local_state)?;
    let _ = revoke_all_recovery_codes(&session.db, &hlc)?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "RECOVERY_CODES_REVOKED",
        "warn",
        "All emergency 2FA recovery codes revoked",
    );
    Ok(())
}

// ==================== SHAMIR RECOVERY KIT ====================

pub fn has_shamir_slot(cfg: &AppConfig) -> bool {
    vault_has_recovery_slot(cfg)
}

pub fn load_shamir_status(session: &VaultSession) -> Result<ShamirStatusView, MobileError> {
    let st = get_recovery_slot_status(session)?;
    Ok(ShamirStatusView {
        configured: st.configured,
        set_id_hex: st.set_id_hex,
        threshold: st.threshold,
        total_shares: st.total_shares,
        created_at_utc: st.created_at_utc,
    })
}

pub fn create_shamir_kit(
    session: &VaultSession,
    master_password_bytes: Vec<u8>,
    threshold: u8,
    total_shares: u8,
) -> Result<GeneratedShamirKitBytes, MobileError> {
    let pw = require_real_pw(session, master_password_bytes)?;
    let res = generate_shamir_recovery_kit(session, &pw, threshold, total_shares, None)?;
    Ok(GeneratedShamirKitBytes {
        set_id_hex: res.set_id_hex,
        threshold: res.threshold,
        total_shares: res.total_shares,
        shares_utf8: res.shares.into_iter().map(|s| s.into_bytes()).collect(),
    })
}

pub fn revoke_shamir_kit(
    session: &VaultSession,
    master_password_bytes: Vec<u8>,
) -> Result<bool, MobileError> {
    let pw = require_real_pw(session, master_password_bytes)?;
    Ok(revoke_shamir_recovery_kit(session, &pw)?)
}

/// Recover vault from `M` `NKSH1:` shares without forcing a password reset (`optional_new_pw`).
pub fn shamir_unlock_optional_reset(
    cfg: &AppConfig,
    shares_bytes: Vec<Vec<u8>>,
    optional_new_pw_bytes: Option<Vec<u8>>,
) -> Result<VaultSession, MobileError> {
    let mut raw_shares = Vec::with_capacity(shares_bytes.len());
    for s in shares_bytes {
        raw_shares.push(secret_utf8(s)?.to_string());
    }
    let (parsed, set_id, threshold) = validate_share_inputs(&raw_shares)?;
    let set_hex = hex::encode(set_id);

    #[derive(Deserialize)]
    struct RecoverySlotRecord {
        set_id_hex: String,
        threshold: u8,
        expected_commitment_hex: String,
        wrapped_dek: Vec<u8>,
        wrapped_pq_sk: Vec<u8>,
        wrapped_sig_sk: Vec<u8>,
    }

    let db = Database::open(cfg.paths.db_path())?;
    let slot: RecoverySlotRecord =
        db.get_setting("recovery_slot_v1")?
            .ok_or_else(|| MobileError::AuthFailed {
                msg: "No active Shamir Recovery Kit slot configured on this vault.".into(),
            })?;
    if slot.set_id_hex != set_hex || slot.threshold != threshold {
        return Err(MobileError::AuthFailed {
            msg: "Shamir shares belong to an older revoked kit.".into(),
        });
    }
    let coords: Vec<(u8, [u8; 32])> = parsed.iter().map(|s| (s.x, *s.y)).collect();
    let recovery_secret = apm_crypto::shamir::combine_shares_32(&coords, threshold)?;
    let mut material = Zeroizing::new(Vec::with_capacity(45));
    material.extend_from_slice(b"nk-rec-commit");
    material.extend_from_slice(recovery_secret.as_ref());
    let actual_commit = hex::encode(sha3_256_digest(&material));
    if !constant_time_eq(
        actual_commit.as_bytes(),
        slot.expected_commitment_hex.as_bytes(),
    ) {
        return Err(MobileError::AuthFailed {
            msg: "Shamir recovery secret commitment mismatch.".into(),
        });
    }
    let sealed_keyring = db
        .get_vault_keys()?
        .ok_or_else(|| MobileError::AuthFailed {
            msg: "Vault keyring missing.".into(),
        })?;
    let keys = UnlockedVaultKeys::unseal_from_recovery(
        &recovery_secret,
        &set_id,
        &sealed_keyring,
        &slot.wrapped_dek,
        &slot.wrapped_pq_sk,
        &slot.wrapped_sig_sk,
    )?;
    let opt_pw = match optional_new_pw_bytes {
        Some(b) => Some(secret_utf8(b)?),
        None => None,
    };
    let session = VaultSession::unlock_from_verified_recovery_optional_reset(
        db,
        keys,
        cfg,
        opt_pw.as_ref().map(|z| z.as_str()),
    )?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "SHAMIR_RECOVERY_UNLOCK",
        "critical",
        &format!("Vault unlocked via Shamir Recovery (set {set_hex})"),
    );
    Ok(session)
}

// ==================== DURESS VAULT ====================

pub fn duress_is_configured_safe(cfg: &AppConfig, session: &VaultSession) -> bool {
    if session.is_duress {
        return false; // Plausible deniability: NEVER reveal duress exists from inside decoy!
    }
    is_duress_configured(&cfg.paths)
}

pub fn set_duress_password(
    cfg: &AppConfig,
    session: &VaultSession,
    local_state: &LocalStateDb,
    current_password_bytes: Vec<u8>,
    duress_password_bytes: Vec<u8>,
    seed_realistic: bool,
) -> Result<(), MobileError> {
    let cur = require_real_pw(session, current_password_bytes)?;
    let duress = secret_utf8(duress_password_bytes)?;
    configure_duress_vault(&cfg.paths, session, &cur, &duress, seed_realistic)?;
    // Immediately upgrade the newly created `decoy.db` to `user_version = 3` so its schema matches
    // the real vault identically (plausible deniability!).
    let decoy_cfg = AppConfig::for_db_file(apm_core::duress::decoy_db_path(&cfg.paths));
    let decoy_session = VaultSession::unlock(&decoy_cfg, &duress)?;
    if decoy_session.db.schema_version()? < apm_core::sync_delta::SYNC_SCHEMA_VERSION {
        let dev_id = local_state.get_or_create_device_id()?;
        apm_core::sync_delta::migrate_db_to_v3_sync_schema(
            &decoy_session.db,
            decoy_session.dek(),
            &dev_id,
        )?;
    }
    Ok(())
}

pub fn remove_duress_password(
    cfg: &AppConfig,
    session: &VaultSession,
    current_password_bytes: Vec<u8>,
) -> Result<(), MobileError> {
    let cur = require_real_pw(session, current_password_bytes)?;
    disable_duress_vault(&cfg.paths, session, &cur)?;
    Ok(())
}

// ==================== `pepper.key` RECOVERY EXPORT ====================

pub fn export_pepper_file(
    cfg: &AppConfig,
    session: &VaultSession,
    master_password_bytes: Vec<u8>,
    bio_verified: bool,
    dest_path: &str,
) -> Result<(), MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "pepper.key export unavailable in this session".into(),
        });
    }
    if !bio_verified {
        let _ = require_real_pw(session, master_password_bytes)?;
    }
    let trimmed = dest_path.trim();
    if trimmed.is_empty() {
        return Err(MobileError::InvalidInput {
            msg: "destination path cannot be empty".into(),
        });
    }
    let src = cfg.paths.pepper_file();
    let pepper_bytes = Zeroizing::new(std::fs::read(&src).map_err(|e| MobileError::Internal {
        msg: format!("failed reading pepper.key: {e}"),
    })?);
    let dest = PathBuf::from(trimmed);
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| MobileError::Internal {
            msg: format!("failed creating export parent dir: {e}"),
        })?;
    }
    let tmp = PathBuf::from(format!("{}.tmp.{}", dest.display(), Uuid::new_v4()));
    std::fs::write(&tmp, pepper_bytes.as_slice()).map_err(|e| MobileError::Internal {
        msg: format!("failed writing pepper.key export: {e}"),
    })?;
    let _ = restrict_file_to_owner(&tmp);
    replace_file_safely(&tmp, &dest).map_err(|e| MobileError::Internal {
        msg: format!("failed committing pepper.key export: {e}"),
    })?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "PEPPER_EXPORTED",
        "warn",
        "Device pepper.key exported for offline recovery backup",
    );
    Ok(())
}
