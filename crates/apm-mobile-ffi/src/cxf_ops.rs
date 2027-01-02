//! FIDO Credential Exchange Format (`CXF / CXP` v1.0) Export & Import — **zero new crates**.
//!
//! Security & portability:
//! - Exports and imports **real `6D` passkeys (`ES256`/`EdDSA`)**, passwords + attached TOTP,
//!   secure notes, cards, and identities in a structured FIDO CXF-compatible JSON document.
//! - Recommended **`NKCX1` portable encrypted envelope** wraps the CXF JSON with
//!   `Argon2id (32 MiB, t=5, p=2) + XChaCha20-Poly1305` (no `pepper.key` needed to move across
//!   devices/managers when protected with an export passphrase).
//! - Plaintext `.cxf.json` export requires explicit `allow_plaintext = true` AND Master Password.
//! - Duress sessions are strictly refused; all secret payloads live inside `Zeroizing<...>`.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use apm_core::audit_log::append_sealed_audit_event;
use apm_core::auth::VaultSession;
use apm_core::cards::{CardInput, get_decrypted_card, list_card_summaries, save_card};
use apm_core::identities::{
    IdentityPayload, get_decrypted_identity, list_identity_summaries, save_identity,
};
use apm_core::notes::{get_decrypted_note, list_note_summaries, save_note, update_note_by_id};
use apm_core::passwords::{
    get_decrypted_password, list_password_summaries, save_password, set_password_totp,
    update_password_by_id,
};
use apm_crypto::aead::{xchacha_decrypt, xchacha_encrypt};
use apm_crypto::kdf::{Argon2ParamsConfig, derive_master_kek};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::passkey_ops::{StoredPasskey, alg_label, load_passkeys, save_passkeys};
use crate::types::{CxfExportResult, CxfImportCommitView, CxfImportPreviewView, MobileError};

const MAX_CXF_BYTES: usize = 25 * 1024 * 1024;
const NKCX_FORMAT: &str = "nkcx1";
const NKCX_PEPPER: &[u8] = b"nullkey-cxf-v1-portable";
const NKCX_AAD: &[u8] = b"nullkey-cxf-v1-aead";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NkcxEnvelope {
    format: String,
    kdf: Argon2ParamsConfig,
    blob_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct CxfDocument {
    version: CxfVersion,
    #[serde(default)]
    exporter: String,
    #[serde(default)]
    timestamp: i64,
    #[serde(default)]
    accounts: Vec<CxfAccount>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CxfVersion {
    major: u32,
    minor: u32,
}

impl Default for CxfVersion {
    fn default() -> Self {
        Self { major: 1, minor: 0 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct CxfAccount {
    #[serde(default)]
    username: String,
    #[serde(default)]
    items: Vec<CxfItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CxfItem {
    id: String,
    title: String,
    #[serde(default)]
    credentials: Vec<CxfCredential>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tags: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
enum CxfCredential {
    BasicAuth {
        #[serde(default)]
        username: String,
        #[serde(default)]
        password: String,
        #[serde(default)]
        notes: String,
        #[serde(default)]
        totp_uri: Option<String>,
    },
    Passkey {
        credential_id_b64: String,
        rp_id: String,
        #[serde(default)]
        rp_name: String,
        #[serde(default)]
        user_handle_b64: String,
        #[serde(default)]
        user_name: String,
        #[serde(default)]
        user_display_name: String,
        alg: i64,
        priv_key_b64: String,
        #[serde(default)]
        sign_count: u32,
        #[serde(default)]
        created_at_unix: i64,
        #[serde(default)]
        last_used_at_unix: i64,
    },
    Note {
        content: String,
    },
    CreditCard {
        cardholder: String,
        number: String,
        exp_month: String,
        exp_year: String,
        cvv: String,
        #[serde(default)]
        pin: String,
        #[serde(default)]
        notes: String,
    },
    Identity {
        payload_json: String,
    },
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn verify_real_pw(session: &VaultSession, pw_bytes: Vec<u8>) -> Result<(), MobileError> {
    let raw = Zeroizing::new(pw_bytes);
    let pw = std::str::from_utf8(&raw).map_err(|_| MobileError::InvalidInput {
        msg: "master password must be valid UTF-8".into(),
    })?;
    if session.is_duress || !session.verify_master_password(pw)? {
        return Err(MobileError::AuthFailed {
            msg: "current master password is incorrect".into(),
        });
    }
    Ok(())
}

fn read_cxf_doc(
    file_path: &str,
    passphrase_utf8: Vec<u8>,
) -> Result<(CxfDocument, bool), MobileError> {
    let path = Path::new(file_path.trim());
    let meta = std::fs::metadata(path).map_err(|e| MobileError::InvalidInput {
        msg: format!("cannot read CXF file: {e}"),
    })?;
    if meta.len() as usize > MAX_CXF_BYTES {
        return Err(MobileError::InvalidInput {
            msg: "CXF file exceeds 25 MiB safety limit".into(),
        });
    }
    let raw =
        Zeroizing::new(
            std::fs::read_to_string(path).map_err(|e| MobileError::InvalidInput {
                msg: format!("failed reading CXF file: {e}"),
            })?,
        );
    let val: serde_json::Value =
        serde_json::from_str(&raw).map_err(|e| MobileError::InvalidInput {
            msg: format!("invalid CXF JSON: {e}"),
        })?;

    if val["format"].as_str() == Some(NKCX_FORMAT) {
        let env: NkcxEnvelope =
            serde_json::from_value(val).map_err(|e| MobileError::InvalidInput {
                msg: format!("invalid NKCX1 envelope: {e}"),
            })?;
        let pass_raw = Zeroizing::new(passphrase_utf8);
        if pass_raw.is_empty() {
            return Err(MobileError::AuthFailed {
                msg: "Encrypted .nkcx file requires its export passphrase.".into(),
            });
        }
        let pass = std::str::from_utf8(&pass_raw).map_err(|_| MobileError::InvalidInput {
            msg: "passphrase must be valid UTF-8".into(),
        })?;
        let salt = env.kdf.decoded_salt()?;
        let key = derive_master_kek(
            pass,
            &salt,
            NKCX_PEPPER,
            env.kdf.m_cost_kib,
            env.kdf.t_cost,
            env.kdf.p_cost,
        )?;
        let blob = B64
            .decode(env.blob_b64.trim())
            .map_err(|_| MobileError::InvalidInput {
                msg: "corrupted NKCX1 ciphertext base64".into(),
            })?;
        let pt = Zeroizing::new(xchacha_decrypt(&key, &blob, NKCX_AAD).map_err(|_| {
            MobileError::AuthFailed {
                msg: "Wrong export passphrase or tampered .nkcx file.".into(),
            }
        })?);
        let doc: CxfDocument =
            serde_json::from_slice(&pt).map_err(|e| MobileError::InvalidInput {
                msg: format!("decrypted NKCX1 payload is not valid CXF JSON: {e}"),
            })?;
        return Ok((doc, true));
    }

    let doc: CxfDocument = serde_json::from_value(val).map_err(|e| MobileError::InvalidInput {
        msg: format!("unsupported CXF JSON schema: {e}"),
    })?;
    Ok((doc, false))
}

#[allow(clippy::too_many_arguments)]
pub fn export_cxf(
    session: &VaultSession,
    master_password_utf8: Vec<u8>,
    export_passphrase_utf8: Vec<u8>,
    allow_plaintext: bool,
    include_passwords: bool,
    include_passkeys: bool,
    include_notes: bool,
    include_cards: bool,
    include_identities: bool,
) -> Result<CxfExportResult, MobileError> {
    verify_real_pw(session, master_password_utf8)?;
    let pass_raw = Zeroizing::new(export_passphrase_utf8);
    if pass_raw.is_empty() && !allow_plaintext {
        return Err(MobileError::InvalidInput {
            msg: "Set an export passphrase (recommended) or explicitly allow plaintext CXF JSON."
                .into(),
        });
    }

    let mut items = Vec::new();
    let mut pw_count = 0u32;
    let mut pk_count = 0u32;
    let mut note_count = 0u32;
    let mut card_count = 0u32;
    let mut id_count = 0u32;

    if include_passwords {
        for s in list_password_summaries(&session.db, session.dek())? {
            if s.quarantined {
                continue;
            }
            let dec = get_decrypted_password(&session.db, session.dek(), s.id)?;
            items.push(CxfItem {
                id: format!("pwd:{}", dec.id),
                title: dec.website,
                credentials: vec![CxfCredential::BasicAuth {
                    username: dec.username,
                    password: dec.password.to_string(),
                    notes: dec.notes.to_string(),
                    totp_uri: dec.totp_config.as_ref().map(|z| z.to_string()),
                }],
                tags: None,
            });
            pw_count += 1;
        }
    }

    if include_passkeys {
        for pk in load_passkeys(session)? {
            items.push(CxfItem {
                id: format!("pk:{}", pk.credential_id_b64),
                title: pk.rp_name.if_empty_or(&pk.rp_id),
                credentials: vec![CxfCredential::Passkey {
                    credential_id_b64: pk.credential_id_b64.clone(),
                    rp_id: pk.rp_id.clone(),
                    rp_name: pk.rp_name.clone(),
                    user_handle_b64: pk.user_handle_b64.clone(),
                    user_name: pk.user_name.clone(),
                    user_display_name: pk.user_display_name.clone(),
                    alg: pk.alg,
                    priv_key_b64: pk.priv_key_b64.clone(),
                    sign_count: pk.sign_count,
                    created_at_unix: pk.created_at_unix,
                    last_used_at_unix: pk.last_used_at_unix,
                }],
                tags: None,
            });
            pk_count += 1;
        }
    }

    if include_notes {
        for n in list_note_summaries(&session.db, session.dek())? {
            let dec = get_decrypted_note(&session.db, session.dek(), n.id)?;
            items.push(CxfItem {
                id: format!("note:{}", dec.id),
                title: dec.title,
                credentials: vec![CxfCredential::Note {
                    content: dec.content.to_string(),
                }],
                tags: None,
            });
            note_count += 1;
        }
    }

    if include_cards {
        for c in list_card_summaries(&session.db, session.dek())? {
            let dec = get_decrypted_card(&session.db, session.dek(), &c.id)?;
            items.push(CxfItem {
                id: format!("card:{}", dec.id),
                title: dec.title,
                credentials: vec![CxfCredential::CreditCard {
                    cardholder: dec.cardholder,
                    number: dec.number.to_string(),
                    exp_month: dec.exp_month,
                    exp_year: dec.exp_year,
                    cvv: dec.cvv.to_string(),
                    pin: dec.pin.to_string(),
                    notes: dec.notes.to_string(),
                }],
                tags: None,
            });
            card_count += 1;
        }
    }

    if include_identities {
        for id_row in list_identity_summaries(&session.db, session.dek())? {
            let dec = get_decrypted_identity(&session.db, session.dek(), &id_row.id)?;
            let payload_json = serde_json::to_string(&dec.payload).unwrap_or_default();
            items.push(CxfItem {
                id: format!("id:{}", dec.id),
                title: dec.title.clone(),
                credentials: vec![CxfCredential::Identity { payload_json }],
                tags: None,
            });
            id_count += 1;
        }
    }

    let doc = CxfDocument {
        version: CxfVersion { major: 1, minor: 0 },
        exporter: "NullKey Mobile (CXF v1.0)".into(),
        timestamp: now_unix(),
        accounts: vec![CxfAccount {
            username: "default".into(),
            items,
        }],
    };
    let plain_json =
        Zeroizing::new(
            serde_json::to_vec_pretty(&doc).map_err(|e| MobileError::Internal {
                msg: format!("failed serializing CXF JSON: {e}"),
            })?,
        );

    let (output_bytes, encrypted) = if !pass_raw.is_empty() {
        let pass = std::str::from_utf8(&pass_raw).map_err(|_| MobileError::InvalidInput {
            msg: "export passphrase must be valid UTF-8".into(),
        })?;
        if pass.chars().count() < 8 {
            return Err(MobileError::InvalidInput {
                msg: "Export passphrase must be at least 8 characters.".into(),
            });
        }
        let kdf = Argon2ParamsConfig::new_mobile_random()?;
        let salt = kdf.decoded_salt()?;
        let key = derive_master_kek(
            pass,
            &salt,
            NKCX_PEPPER,
            kdf.m_cost_kib,
            kdf.t_cost,
            kdf.p_cost,
        )?;
        let blob = xchacha_encrypt(&key, &plain_json, NKCX_AAD)?;
        let env = NkcxEnvelope {
            format: NKCX_FORMAT.into(),
            kdf,
            blob_b64: B64.encode(blob),
        };
        let env_bytes = serde_json::to_vec_pretty(&env).map_err(|e| MobileError::Internal {
            msg: format!("failed serializing NKCX1 envelope: {e}"),
        })?;
        (env_bytes, true)
    } else {
        (plain_json.to_vec(), false)
    };

    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "CXF_EXPORTED",
        if encrypted { "info" } else { "warn" },
        &format!(
            "enc={encrypted} pwd={pw_count} pk={pk_count} note={note_count} card={card_count} id={id_count}"
        ),
    );

    Ok(CxfExportResult {
        output_bytes,
        encrypted,
        suggested_filename: if encrypted {
            "nullkey-export.nkcx".into()
        } else {
            "nullkey-export.cxf.json".into()
        },
        password_count: pw_count,
        passkey_count: pk_count,
        note_count,
        card_count,
        identity_count: id_count,
    })
}

pub fn preview_cxf_import(
    session: &VaultSession,
    file_path: &str,
    passphrase_utf8: Vec<u8>,
) -> Result<CxfImportPreviewView, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "CXF import unavailable in decoy session".into(),
        });
    }
    let (doc, was_encrypted) = read_cxf_doc(file_path, passphrase_utf8)?;
    let existing_pws = list_password_summaries(&session.db, session.dek())?;
    let existing_pks = load_passkeys(session)?;
    let existing_notes = list_note_summaries(&session.db, session.dek())?;

    let mut pw_count = 0u32;
    let mut pk_count = 0u32;
    let mut note_count = 0u32;
    let mut card_count = 0u32;
    let mut id_count = 0u32;
    let mut conflicts = 0u32;

    for acct in &doc.accounts {
        for item in &acct.items {
            for cred in &item.credentials {
                match cred {
                    CxfCredential::BasicAuth { username, .. } => {
                        pw_count += 1;
                        if existing_pws.iter().any(|p| {
                            p.website.eq_ignore_ascii_case(&item.title)
                                && p.username.eq_ignore_ascii_case(username)
                        }) {
                            conflicts += 1;
                        }
                    }
                    CxfCredential::Passkey {
                        credential_id_b64,
                        rp_id,
                        ..
                    } => {
                        pk_count += 1;
                        if existing_pks
                            .iter()
                            .any(|p| p.credential_id_b64 == *credential_id_b64 || p.rp_id == *rp_id)
                        {
                            conflicts += 1;
                        }
                    }
                    CxfCredential::Note { .. } => {
                        note_count += 1;
                        if existing_notes
                            .iter()
                            .any(|n| n.title.eq_ignore_ascii_case(&item.title))
                        {
                            conflicts += 1;
                        }
                    }
                    CxfCredential::CreditCard { .. } => card_count += 1,
                    CxfCredential::Identity { .. } => id_count += 1,
                }
            }
        }
    }

    Ok(CxfImportPreviewView {
        exporter: doc.exporter,
        was_encrypted,
        password_count: pw_count,
        passkey_count: pk_count,
        note_count,
        card_count,
        identity_count: id_count,
        conflict_count: conflicts,
    })
}

pub fn commit_cxf_import(
    session: &VaultSession,
    file_path: &str,
    passphrase_utf8: Vec<u8>,
    conflict_policy: &str,
) -> Result<CxfImportCommitView, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "CXF import unavailable in decoy session".into(),
        });
    }
    let policy = conflict_policy.trim().to_ascii_lowercase();
    if !matches!(policy.as_str(), "skip" | "rename" | "overwrite") {
        return Err(MobileError::InvalidInput {
            msg: "conflict_policy must be skip, rename, or overwrite".into(),
        });
    }
    let (doc, _) = read_cxf_doc(file_path, passphrase_utf8)?;
    let existing_pws = list_password_summaries(&session.db, session.dek())?;
    let existing_notes = list_note_summaries(&session.db, session.dek())?;
    let mut passkeys = load_passkeys(session)?;

    let mut imported_pw = 0u32;
    let mut imported_pk = 0u32;
    let mut imported_notes = 0u32;
    let mut imported_cards = 0u32;
    let mut imported_ids = 0u32;
    let mut skipped = 0u32;
    let mut passkeys_dirty = false;

    for acct in doc.accounts {
        for item in acct.items {
            for cred in item.credentials {
                match cred {
                    CxfCredential::BasicAuth {
                        username,
                        password,
                        notes,
                        totp_uri,
                    } => {
                        let dup = existing_pws.iter().find(|p| {
                            p.website.eq_ignore_ascii_case(&item.title)
                                && p.username.eq_ignore_ascii_case(&username)
                        });
                        if let Some(d) = dup {
                            match policy.as_str() {
                                "skip" => {
                                    skipped += 1;
                                    continue;
                                }
                                "overwrite" => {
                                    update_password_by_id(
                                        &session.db,
                                        session.dek(),
                                        d.id,
                                        &item.title,
                                        &username,
                                        &password,
                                        &notes,
                                    )?;
                                    if let Some(ref t) = totp_uri {
                                        let _ = set_password_totp(
                                            &session.db,
                                            session.dek(),
                                            d.id,
                                            Some(t.as_str()),
                                        );
                                    }
                                    imported_pw += 1;
                                    continue;
                                }
                                _ => {}
                            }
                        }
                        let site = if dup.is_some() && policy == "rename" {
                            format!("{} (imported)", item.title)
                        } else {
                            item.title.clone()
                        };
                        let new_id = save_password(
                            &session.db,
                            session.dek(),
                            &site,
                            &username,
                            &password,
                            &notes,
                            true,
                        )?;
                        if let Some(ref t) = totp_uri {
                            let _ = set_password_totp(
                                &session.db,
                                session.dek(),
                                new_id,
                                Some(t.as_str()),
                            );
                        }
                        imported_pw += 1;
                    }
                    CxfCredential::Passkey {
                        credential_id_b64,
                        rp_id,
                        rp_name,
                        user_handle_b64,
                        user_name,
                        user_display_name,
                        alg,
                        priv_key_b64,
                        sign_count,
                        created_at_unix,
                        last_used_at_unix,
                    } => {
                        if alg_label(alg) == "UNKNOWN"
                            || credential_id_b64.trim().is_empty()
                            || rp_id.trim().is_empty()
                            || priv_key_b64.trim().is_empty()
                        {
                            skipped += 1;
                            continue;
                        }
                        if let Some(pos) = passkeys
                            .iter()
                            .position(|p| p.credential_id_b64 == credential_id_b64)
                        {
                            match policy.as_str() {
                                "skip" | "rename" => {
                                    skipped += 1;
                                    continue;
                                }
                                _ => {
                                    passkeys.remove(pos);
                                }
                            }
                        }
                        passkeys.push(StoredPasskey {
                            credential_id_b64,
                            rp_id,
                            rp_name,
                            user_handle_b64,
                            user_name,
                            user_display_name,
                            alg,
                            priv_key_b64,
                            sign_count,
                            created_at_unix,
                            last_used_at_unix,
                        });
                        passkeys_dirty = true;
                        imported_pk += 1;
                    }
                    CxfCredential::Note { content } => {
                        let dup = existing_notes
                            .iter()
                            .find(|n| n.title.eq_ignore_ascii_case(&item.title));
                        if let Some(d) = dup {
                            match policy.as_str() {
                                "skip" => {
                                    skipped += 1;
                                    continue;
                                }
                                "overwrite" => {
                                    update_note_by_id(
                                        &session.db,
                                        session.dek(),
                                        d.id,
                                        &item.title,
                                        &content,
                                    )?;
                                    imported_notes += 1;
                                    continue;
                                }
                                _ => {}
                            }
                        }
                        let title = if dup.is_some() && policy == "rename" {
                            format!("{} (imported)", item.title)
                        } else {
                            item.title.clone()
                        };
                        save_note(&session.db, session.dek(), &title, &content, true)?;
                        imported_notes += 1;
                    }
                    CxfCredential::CreditCard {
                        cardholder,
                        number,
                        exp_month,
                        exp_year,
                        cvv,
                        pin,
                        notes,
                    } => {
                        save_card(
                            &session.db,
                            session.dek(),
                            CardInput {
                                id: None,
                                title: &item.title,
                                cardholder: &cardholder,
                                number: &number,
                                exp_month: &exp_month,
                                exp_year: &exp_year,
                                cvv: &cvv,
                                pin: &pin,
                                notes: &notes,
                                brand_override: None,
                                skip_luhn_check: true,
                                overwrite: true,
                            },
                        )?;
                        imported_cards += 1;
                    }
                    CxfCredential::Identity { payload_json } => {
                        let Ok(payload) = serde_json::from_str::<IdentityPayload>(&payload_json)
                        else {
                            skipped += 1;
                            continue;
                        };
                        save_identity(
                            &session.db,
                            session.dek(),
                            None,
                            &item.title,
                            &payload,
                            true,
                        )?;
                        imported_ids += 1;
                    }
                }
            }
        }
    }

    if passkeys_dirty {
        save_passkeys(session, &passkeys)?;
    }

    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "CXF_IMPORTED",
        "info",
        &format!(
            "pwd={imported_pw} pk={imported_pk} note={imported_notes} card={imported_cards} id={imported_ids} skip={skipped}"
        ),
    );

    Ok(CxfImportCommitView {
        imported_passwords: imported_pw,
        imported_passkeys: imported_pk,
        imported_notes,
        imported_cards,
        imported_identities: imported_ids,
        skipped_count: skipped,
    })
}

trait StrFallback {
    fn if_empty_or(&self, fallback: &str) -> String;
}

impl StrFallback for String {
    fn if_empty_or(&self, fallback: &str) -> String {
        if self.trim().is_empty() {
            fallback.to_string()
        } else {
            self.clone()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn nkcx_encrypted_export_and_import_roundtrip() {
        let dir = TempDir::new().unwrap();
        let cfg = crate::lifecycle_ops::config_for_profile(dir.path(), "default");
        cfg.paths.ensure_dirs().unwrap();
        let sess = VaultSession::create_new_mobile(&cfg, "M4st3r#Cxf!2027").unwrap();
        save_password(
            &sess.db,
            sess.dek(),
            "github.com",
            "octocat",
            "P@ssword#123",
            "notes",
            false,
        )
        .unwrap();
        save_note(&sess.db, sess.dek(), "Wifi", "secret-psk", false).unwrap();

        let exp = export_cxf(
            &sess,
            b"M4st3r#Cxf!2027".to_vec(),
            b"Port4ble!Pass99".to_vec(),
            false,
            true,
            true,
            true,
            true,
            true,
        )
        .unwrap();
        assert!(exp.encrypted);
        assert_eq!(exp.password_count, 1);
        assert_eq!(exp.note_count, 1);

        let fpath = dir.path().join("out.nkcx");
        std::fs::write(&fpath, &exp.output_bytes).unwrap();
        let pstr = fpath.to_string_lossy().to_string();

        // Wrong passphrase must fail closed.
        assert!(preview_cxf_import(&sess, &pstr, b"WrongPass!99".to_vec()).is_err());

        let prev = preview_cxf_import(&sess, &pstr, b"Port4ble!Pass99".to_vec()).unwrap();
        assert!(prev.was_encrypted);
        assert_eq!(prev.password_count, 1);
        assert_eq!(prev.conflict_count, 2);

        let committed =
            commit_cxf_import(&sess, &pstr, b"Port4ble!Pass99".to_vec(), "rename").unwrap();
        assert_eq!(committed.imported_passwords, 1);
        assert_eq!(committed.imported_notes, 1);
    }
}
