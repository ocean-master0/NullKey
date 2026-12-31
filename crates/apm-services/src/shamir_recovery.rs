//! Shamir's Secret Sharing Emergency Paper & QR Recovery Kit (`Doc 24`).
//!
//! Splits a 32-byte `recovery_secret` wrapped into a revocable `recovery_slot_v1` inside
//! `passwords.db` (`settings`), independently of `pepper.key` so recovery succeeds on a clean PC
//! from only `passwords.db` + any `M` valid `NKSH1:` shares.

use std::collections::HashSet;
use std::path::Path;

use apm_core::audit_log::append_sealed_audit_event;
use apm_core::auth::VaultSession;
use apm_core::config::AppConfig;
use apm_core::db::Database;
use apm_crypto::UnlockedVaultKeys;
use apm_crypto::kdf::{constant_time_eq, sha3_256_digest};
use apm_crypto::memlock::random_bytes;
use apm_crypto::shamir::{
    ParsedShamirShare, combine_shares_32, format_nksh1_share, parse_nksh1_share, split_secret_32,
};
use chrono::Utc;
#[cfg(feature = "desktop-full")]
use lopdf::content::{Content, Operation};
#[cfg(feature = "desktop-full")]
use lopdf::xref::XrefType;
#[cfg(feature = "desktop-full")]
use lopdf::{Document, Object, Stream, dictionary};
#[cfg(feature = "desktop-full")]
use qrcode::{Color, QrCode};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Result, ServiceError};

const SETTING_RECOVERY_SLOT: &str = "recovery_slot_v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedRecoverySlot {
    set_id_hex: String,
    threshold: u8,
    total_shares: u8,
    expected_commitment_hex: String,
    wrapped_dek: Vec<u8>,
    wrapped_pq_sk: Vec<u8>,
    wrapped_sig_sk: Vec<u8>,
    pq_fingerprint: String,
    created_at_utc: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoverySlotStatusView {
    pub configured: bool,
    pub set_id_hex: Option<String>,
    pub threshold: u8,
    pub total_shares: u8,
    pub created_at_utc: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedRecoveryKitResult {
    pub set_id_hex: String,
    pub threshold: u8,
    pub total_shares: u8,
    pub shares: Vec<String>,
    pub pdf_path: Option<String>,
}

fn recovery_commitment(recovery_secret: &[u8; 32]) -> String {
    let mut material = Zeroizing::new(Vec::with_capacity(45));
    material.extend_from_slice(b"nk-rec-commit");
    material.extend_from_slice(recovery_secret);
    hex::encode(sha3_256_digest(&material))
}

pub fn get_recovery_slot_status(session: &VaultSession) -> Result<RecoverySlotStatusView> {
    if session.is_duress {
        return Ok(RecoverySlotStatusView {
            configured: false,
            set_id_hex: None,
            threshold: 0,
            total_shares: 0,
            created_at_utc: None,
        });
    }
    let stored: Option<PersistedRecoverySlot> = session.db.get_setting(SETTING_RECOVERY_SLOT)?;
    match stored {
        Some(slot) => Ok(RecoverySlotStatusView {
            configured: true,
            set_id_hex: Some(slot.set_id_hex),
            threshold: slot.threshold,
            total_shares: slot.total_shares,
            created_at_utc: Some(slot.created_at_utc),
        }),
        None => Ok(RecoverySlotStatusView {
            configured: false,
            set_id_hex: None,
            threshold: 0,
            total_shares: 0,
            created_at_utc: None,
        }),
    }
}

pub fn vault_has_recovery_slot(cfg: &AppConfig) -> bool {
    if !cfg.paths.db_path().exists() {
        return false;
    }
    Database::open(cfg.paths.db_path())
        .ok()
        .and_then(|db| {
            db.get_setting::<PersistedRecoverySlot>(SETTING_RECOVERY_SLOT)
                .ok()
        })
        .flatten()
        .is_some()
}

pub fn revoke_shamir_recovery_kit(session: &VaultSession, current_password: &str) -> Result<bool> {
    if session.is_duress || !session.verify_master_password(current_password)? {
        return Err(ServiceError::Authentication(
            "Current master password is incorrect.".into(),
        ));
    }
    session.db.delete_setting(SETTING_RECOVERY_SLOT)?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "SHAMIR_KIT_REVOKED",
        "warn",
        "Revoked active Shamir recovery kit slot",
    );
    Ok(true)
}

pub fn generate_shamir_recovery_kit(
    session: &VaultSession,
    current_password: &str,
    threshold: u8,
    total_shares: u8,
    pdf_dest: Option<&Path>,
) -> Result<GeneratedRecoveryKitResult> {
    if session.is_duress || !session.verify_master_password(current_password)? {
        return Err(ServiceError::Authentication(
            "Current master password is incorrect.".into(),
        ));
    }

    let set_id = random_bytes::<8>()?;
    let set_id_hex = hex::encode(set_id);
    let recovery_secret = Zeroizing::new(random_bytes::<32>()?);
    let expected_commitment_hex = recovery_commitment(&recovery_secret);

    let (wrapped_dek, wrapped_pq_sk, wrapped_sig_sk) = session
        .keys()
        .seal_secrets_for_recovery(&recovery_secret, &set_id)?;

    let split = split_secret_32(&recovery_secret, threshold, total_shares)?;
    let shares: Vec<String> = split
        .into_iter()
        .map(|(x, y)| format_nksh1_share(&set_id, threshold, total_shares, x, &y))
        .collect();

    let created_at_utc = Utc::now().format("%Y-%m-%d %H:%M UTC").to_string();
    let fp = session.pq_fingerprint();

    // Persist `recovery_slot_v1` in SQLite BEFORE writing paper recovery PDF to disk (`BUG-072`)
    // so a DB failure never creates valid-looking printed shares for an unpersisted slot.
    let slot = PersistedRecoverySlot {
        set_id_hex: set_id_hex.clone(),
        threshold,
        total_shares,
        expected_commitment_hex,
        wrapped_dek,
        wrapped_pq_sk,
        wrapped_sig_sk,
        pq_fingerprint: fp.clone(),
        created_at_utc: created_at_utc.clone(),
    };
    session.db.save_setting(SETTING_RECOVERY_SLOT, &slot)?;

    let pdf_path = if let Some(dest) = pdf_dest {
        #[cfg(feature = "desktop-full")]
        {
            if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            let pdf_bytes = render_recovery_kit_pdf_bytes(
                &shares,
                &set_id_hex,
                threshold,
                total_shares,
                &fp,
                &created_at_utc,
            )?;
            let tmp_pdf = std::path::PathBuf::from(format!(
                "{}.tmp.{}",
                dest.display(),
                uuid::Uuid::new_v4()
            ));
            if let Err(e) = std::fs::write(&tmp_pdf, &pdf_bytes) {
                let _ = std::fs::remove_file(&tmp_pdf);
                return Err(e.into());
            }
            apm_core::fs_security::replace_file_safely(&tmp_pdf, dest)?;
            Some(dest.to_string_lossy().into_owned())
        }
        #[cfg(not(feature = "desktop-full"))]
        {
            let _ = dest;
            return Err(ServiceError::Export(
                "Shamir PDF rendering is only available in desktop builds; display/print shares directly on mobile.".into(),
            ));
        }
    } else {
        None
    };

    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "SHAMIR_KIT_CREATED",
        "warn",
        &format!("Generated {threshold}-of-{total_shares} Shamir Recovery Kit (set {set_id_hex})"),
    );

    Ok(GeneratedRecoveryKitResult {
        set_id_hex,
        threshold,
        total_shares,
        shares,
        pdf_path,
    })
}

pub fn validate_share_inputs(
    raw_shares: &[String],
) -> Result<(Vec<ParsedShamirShare>, [u8; 8], u8)> {
    let mut parsed = Vec::new();
    let mut seen_x = HashSet::new();

    for raw in raw_shares {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let sh = parse_nksh1_share(trimmed)?;
        if !seen_x.insert(sh.x) {
            return Err(ServiceError::Authentication(format!(
                "Duplicate Shamir Share #{} detected. Enter distinct shares.",
                sh.x
            )));
        }
        parsed.push(sh);
    }

    let first = parsed.first().ok_or_else(|| {
        ServiceError::Authentication("Provide at least 2 valid NKSH1 Shamir shares.".into())
    })?;
    let set_id = first.set_id;
    let threshold = first.threshold;
    let total = first.total_shares;

    for sh in &parsed[1..] {
        if sh.set_id != set_id || sh.threshold != threshold || sh.total_shares != total {
            return Err(ServiceError::Authentication(
                "Entered shares belong to different Recovery Kit sets (Set ID mismatch).".into(),
            ));
        }
    }

    if parsed.len() < threshold as usize {
        return Err(ServiceError::Authentication(format!(
            "Need at least {threshold} distinct shares for Set {} (entered {}).",
            hex::encode(set_id),
            parsed.len()
        )));
    }

    Ok((parsed, set_id, threshold))
}

/// Reconstructs the revocable `recovery_secret` from `M` shares, verifies against `recovery_slot_v1`,
/// resets Master Password cleanly, and returns an unlocked real `VaultSession`.
pub fn recover_vault_with_shares(
    cfg: &AppConfig,
    raw_shares: &[String],
    new_master_password: &str,
) -> Result<VaultSession> {
    let (parsed, set_id, threshold) = validate_share_inputs(raw_shares)?;
    let set_hex = hex::encode(set_id);

    let db = Database::open(cfg.paths.db_path())?;
    let slot: PersistedRecoverySlot = db.get_setting(SETTING_RECOVERY_SLOT)?.ok_or_else(|| {
        ServiceError::Authentication(
            "No active Shamir Recovery Kit slot is configured on this vault.".into(),
        )
    })?;

    if slot.set_id_hex != set_hex || slot.threshold != threshold {
        return Err(ServiceError::Authentication(
            "These Shamir shares belong to an older revoked Recovery Kit (Set ID mismatch).".into(),
        ));
    }

    let coords: Vec<(u8, [u8; 32])> = parsed.iter().map(|s| (s.x, *s.y)).collect();
    let recovery_secret = combine_shares_32(&coords, threshold)?;
    let actual_commit = recovery_commitment(&recovery_secret);

    if !constant_time_eq(
        actual_commit.as_bytes(),
        slot.expected_commitment_hex.as_bytes(),
    ) {
        return Err(ServiceError::Authentication(
            "Shamir recovery secret commitment mismatch — check share integrity.".into(),
        ));
    }

    let sealed_keyring = db
        .get_vault_keys()?
        .ok_or_else(|| ServiceError::Authentication("Vault keyring missing.".into()))?;

    let keys = UnlockedVaultKeys::unseal_from_recovery(
        &recovery_secret,
        &set_id,
        &sealed_keyring,
        &slot.wrapped_dek,
        &slot.wrapped_pq_sk,
        &slot.wrapped_sig_sk,
    )?;

    let session = VaultSession::unlock_from_verified_recovery(db, keys, cfg, new_master_password)?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "SHAMIR_RECOVERY_UNLOCK",
        "critical",
        &format!(
            "Vault unlocked & Master Password reset via {threshold}-of-{} Shamir Recovery (set {set_hex})",
            slot.total_shares
        ),
    );
    Ok(session)
}

/// Renders an unencrypted printable A4 PDF containing 1 clearly sectioned page per share
/// with crisp vector QR code + monospace checksummed `NKSH1` fallback string.
#[cfg(feature = "desktop-full")]
pub fn render_recovery_kit_pdf_bytes(
    shares: &[String],
    set_id_hex: &str,
    threshold: u8,
    total_shares: u8,
    pq_fingerprint: &str,
    created_at_utc: &str,
) -> Result<Vec<u8>> {
    const A4_W: f64 = 595.28;
    const A4_H: f64 = 841.89;
    const MARGIN: f64 = 48.0;

    let mut doc = Document::with_version("1.7");
    doc.reference_table.cross_reference_type = XrefType::CrossReferenceTable;
    let pages_id = doc.new_object_id();

    let mono_font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Courier",
        "Encoding" => "WinAnsiEncoding",
    });
    let bold_font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica-Bold",
        "Encoding" => "WinAnsiEncoding",
    });
    let sans_font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
        "Encoding" => "WinAnsiEncoding",
    });
    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! {
            "F1" => mono_font_id,
            "F2" => bold_font_id,
            "F3" => sans_font_id,
        },
    });

    let mut page_ids = Vec::with_capacity(shares.len());

    for (idx, share_str) in shares.iter().enumerate() {
        let share_num = idx + 1;
        let mut ops = Vec::new();
        let mut y = A4_H - 64.0;

        let push_text =
            |ops: &mut Vec<Operation>, font: &[u8], size: f64, x: f64, y_pos: f64, txt: &str| {
                ops.push(Operation::new("BT", vec![]));
                ops.push(Operation::new(
                    "Tf",
                    vec![Object::Name(font.to_vec()), Object::Real(size)],
                ));
                ops.push(Operation::new(
                    "Td",
                    vec![Object::Real(x), Object::Real(y_pos)],
                ));
                ops.push(Operation::new(
                    "Tj",
                    vec![Object::string_literal(txt.as_bytes().to_vec())],
                ));
                ops.push(Operation::new("ET", vec![]));
            };

        push_text(
            &mut ops,
            b"F2",
            18.0,
            MARGIN,
            y,
            &format!("NullKey Emergency Recovery Share {share_num} of {total_shares}"),
        );
        y -= 24.0;
        push_text(
            &mut ops,
            b"F3",
            11.0,
            MARGIN,
            y,
            &format!(
                "Threshold: Any {threshold} of {total_shares} shares required  |  Set ID: {set_id_hex}  |  Created: {created_at_utc}"
            ),
        );
        y -= 16.0;
        push_text(
            &mut ops,
            b"F3",
            10.5,
            MARGIN,
            y,
            &format!("Vault PQ Fingerprint: {pq_fingerprint}"),
        );
        y -= 28.0;

        // Draw scannable vector QR code directly in PDF coordinates
        let code = QrCode::new(share_str.as_bytes())
            .map_err(|e| ServiceError::Export(format!("QR encode error: {e}")))?;
        let width = code.width();
        let qr_box_pt = 220.0;
        let module_pt = qr_box_pt / (width as f64);
        let qr_x0 = MARGIN;
        let qr_top = y;

        ops.push(Operation::new("q", vec![]));
        ops.push(Operation::new(
            "rg",
            vec![Object::Real(0.0), Object::Real(0.0), Object::Real(0.0)],
        ));
        for row in 0..width {
            for col in 0..width {
                if code[(col, row)] == Color::Dark {
                    let rx = qr_x0 + (col as f64) * module_pt;
                    let ry = qr_top - ((row + 1) as f64) * module_pt;
                    ops.push(Operation::new(
                        "re",
                        vec![
                            Object::Real(rx),
                            Object::Real(ry),
                            Object::Real(module_pt + 0.05),
                            Object::Real(module_pt + 0.05),
                        ],
                    ));
                    ops.push(Operation::new("f", vec![]));
                }
            }
        }
        ops.push(Operation::new("Q", vec![]));

        y = qr_top - qr_box_pt - 28.0;
        push_text(
            &mut ops,
            b"F2",
            11.0,
            MARGIN,
            y,
            "Checksummed Manual Recovery String (NKSH1):",
        );
        y -= 18.0;
        for chunk in share_str.as_bytes().chunks(68) {
            let line = String::from_utf8_lossy(chunk).into_owned();
            push_text(&mut ops, b"F1", 9.5, MARGIN, y, &line);
            y -= 14.0;
        }

        y -= 18.0;
        push_text(
            &mut ops,
            b"F3",
            10.0,
            MARGIN,
            y,
            "SECURITY WARNING: Store each numbered share sheet in a separate physical location.",
        );
        y -= 14.0;
        push_text(
            &mut ops,
            b"F3",
            10.0,
            MARGIN,
            y,
            &format!(
                "Fewer than {threshold} shares reveal zero cryptographic information. Generating a new kit revokes Set {set_id_hex}."
            ),
        );

        let content_bytes = Content { operations: ops }
            .encode()
            .map_err(|e| ServiceError::Export(format!("PDF encode error: {e}")))?;
        let content_id = doc.add_object(Stream::new(dictionary! {}, content_bytes));
        let page_id = doc.add_object(dictionary! {
            "Type" => "Page",
            "Parent" => pages_id,
            "MediaBox" => vec![0.into(), 0.into(), (A4_W).into(), (A4_H).into()],
            "Contents" => content_id,
            "Resources" => resources_id,
        });
        page_ids.push(page_id);
    }

    let kids: Vec<Object> = page_ids.iter().copied().map(Object::Reference).collect();
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => kids,
            "Count" => page_ids.len() as i64,
        }),
    );
    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    doc.trailer.set("Root", catalog_id);
    doc.compress();

    let mut out = Vec::new();
    doc.save_to(&mut out)
        .map_err(|e| ServiceError::Export(format!("PDF save failed: {e}")))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use apm_core::config::{PathConfig, SecurityConfig};
    use apm_core::passwords::{get_decrypted_password, save_password};
    use tempfile::TempDir;

    fn test_cfg(dir: &Path) -> AppConfig {
        let paths = PathConfig::from_base(dir);
        paths.ensure_dirs().unwrap();
        AppConfig {
            security: SecurityConfig::default(),
            paths,
        }
    }

    #[test]
    fn recovery_kit_recovers_without_pepper_file_and_revokes_previous_kits() {
        let dir = TempDir::new().unwrap();
        let cfg = test_cfg(dir.path());
        let old_pw = "Original#Strong99Vault!";
        let new_pw = "Recovered#Strong99Vault!!";

        let session = VaultSession::create_new(&cfg, old_pw).unwrap();
        let pid = save_password(
            &session.db,
            session.dek(),
            "github.com",
            "dev",
            "MySecret!Token",
            "notes",
            false,
        )
        .unwrap();

        #[cfg(feature = "desktop-full")]
        let kit_a = {
            let pdf_file = dir.path().join("recovery_kit.pdf");
            let kit =
                generate_shamir_recovery_kit(&session, old_pw, 3, 5, Some(&pdf_file)).unwrap();
            assert_eq!(kit.shares.len(), 5);
            assert!(pdf_file.exists());
            let pdf_mem = std::fs::read(&pdf_file).unwrap();
            let doc = Document::load_mem(&pdf_mem).unwrap();
            assert_eq!(doc.get_pages().len(), 5);
            kit
        };
        #[cfg(not(feature = "desktop-full"))]
        let kit_a = {
            let kit = generate_shamir_recovery_kit(&session, old_pw, 3, 5, None).unwrap();
            assert_eq!(kit.shares.len(), 5);
            kit
        };

        // Generating Kit B must automatically revoke Kit A!
        let kit_b = generate_shamir_recovery_kit(&session, old_pw, 2, 3, None).unwrap();
        assert_ne!(kit_a.set_id_hex, kit_b.set_id_hex);
        drop(session);

        // Simulate PC rebuild where pepper.key is gone and only passwords.db + paper shares remain
        let _ = std::fs::remove_file(cfg.paths.pepper_file());

        // Old Kit A shares must fail cleanly
        assert!(recover_vault_with_shares(&cfg, &kit_a.shares[..3], new_pw).is_err());

        // Any 2 of 3 shares from Kit B recover the vault & reset Master Password cleanly
        let recovered = recover_vault_with_shares(
            &cfg,
            &[kit_b.shares[0].clone(), kit_b.shares[2].clone()],
            new_pw,
        )
        .unwrap();
        let dec = get_decrypted_password(&recovered.db, recovered.dek(), pid).unwrap();
        assert_eq!(dec.password.as_str(), "MySecret!Token");
        drop(recovered);

        // Confirm unlocking with new Master Password works & old password is rejected
        assert!(VaultSession::unlock(&cfg, old_pw).is_err());
        assert!(VaultSession::unlock(&cfg, new_pw).is_ok());
    }
}
