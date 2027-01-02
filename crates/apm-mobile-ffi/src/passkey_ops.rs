//! `Phase 6D` Android Passkeys (`WebAuthn L2/L3`, `ES256` P-256 via `ring` & `EdDSA` Ed25519).
//!
//! Security & compatibility architecture (inspired by Google Password Manager):
//! - **Zero new crates:** Reuses `ring 0.17.14` (`ECDSA_P256_SHA256_ASN1_SIGNING`), `ed25519-dalek`,
//!   `sha2`, `psl`, `base64`, and ~60 lines of deterministic RFC 7049 / CTAP2 canonical CBOR.
//! - **Zero Desktop schema break:** Encrypted inside `settings["mobile_passkeys_v1"]` using
//!   `XChaCha20-Poly1305` under `VaultDEK` (`CTX_PASSKEY`). `PRAGMA user_version` stays untouched.
//! - **Syncable passkey flags:** `0x5D` (`UP|UV|BE|BS|AT`) on Create, `0x1D` (`UP|UV|BE|BS`) on Get.
//! - **Spoof-proof RP/Origin guard:** Trusted browser origins verified against
//!   `autofill_ops::is_trusted_browser()` + `psl::domain()` registrable domain match; native apps
//!   bind strictly to `android:apk-key-hash:<b64url(sha256_cert_bytes)>`.
//! - **Duress isolation:** Always empty / refused in decoy sessions.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use apm_core::audit_log::append_sealed_audit_event;
use apm_core::auth::VaultSession;
use apm_core::local_state::LocalStateDb;
use apm_crypto::aead::{decrypt_v3_field_b64, encrypt_v3_field_b64};
use apm_crypto::memlock::random_bytes;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64URL};
use ed25519_dalek::{Signer as _, SigningKey};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::autofill_ops::{is_trusted_browser, normalize_cert_hex};
use crate::types::{
    MobileError, PasskeyAssertResult, PasskeyCreatePreviewView, PasskeyCreateResult,
    PasskeyGetMatchRequest, PasskeySummaryView,
};

const SETTING_PASSKEYS: &str = "mobile_passkeys_v1";
const CTX_PASSKEY: &[u8] = b"apm/v3/passkey";
const AAD_PASSKEY: &[u8] = b"mobile_passkeys_v1";
const MAX_PASSKEYS: usize = 2_000;
const COSE_ALG_ES256: i64 = -7;
const COSE_ALG_EDDSA: i64 = -8;
/// Fixed 16-byte recognizable AAGUID: `"NullKey-Passkey1"`.
const NULLKEY_AAGUID: [u8; 16] = *b"NullKey-Passkey1";
/// `UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10) | AT (0x40)` = `0x5D` (syncable passkey create).
const FLAG_CREATE_SYNCABLE: u8 = 0x5D;
/// `UP (0x01) | UV (0x04) | BE (0x08) | BS (0x10)` = `0x1D` (syncable passkey assertion).
const FLAG_GET_SYNCABLE: u8 = 0x1D;

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub(crate) struct StoredPasskey {
    pub(crate) credential_id_b64: String,
    pub(crate) rp_id: String,
    pub(crate) rp_name: String,
    pub(crate) user_handle_b64: String,
    pub(crate) user_name: String,
    pub(crate) user_display_name: String,
    /// `-7` (`ES256` P-256 PKCS#8 DER) or `-8` (`EdDSA` 32B Ed25519 seed).
    pub(crate) alg: i64,
    pub(crate) priv_key_b64: String,
    #[zeroize(skip)]
    pub(crate) sign_count: u32,
    #[zeroize(skip)]
    pub(crate) created_at_unix: i64,
    #[zeroize(skip)]
    pub(crate) last_used_at_unix: i64,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub(crate) fn alg_label(alg: i64) -> &'static str {
    match alg {
        COSE_ALG_ES256 => "ES256",
        COSE_ALG_EDDSA => "EdDSA",
        _ => "UNKNOWN",
    }
}

fn to_summary(p: &StoredPasskey) -> PasskeySummaryView {
    PasskeySummaryView {
        credential_id_b64: p.credential_id_b64.clone(),
        rp_id: p.rp_id.clone(),
        rp_name: p.rp_name.clone(),
        user_name: p.user_name.clone(),
        user_display_name: p.user_display_name.clone(),
        algorithm_name: alg_label(p.alg).into(),
        sign_count: p.sign_count,
        created_at_unix: p.created_at_unix,
        last_used_at_unix: p.last_used_at_unix,
    }
}

pub(crate) fn load_passkeys(session: &VaultSession) -> Result<Vec<StoredPasskey>, MobileError> {
    if session.is_duress {
        return Ok(Vec::new());
    }
    let Some(enc) = session.db.get_setting::<String>(SETTING_PASSKEYS)? else {
        return Ok(Vec::new());
    };
    let json = decrypt_v3_field_b64(&enc, session.dek(), CTX_PASSKEY, AAD_PASSKEY)?;
    let list: Vec<StoredPasskey> =
        serde_json::from_str(&json).map_err(|e| MobileError::Internal {
            msg: format!("corrupted passkey store: {e}"),
        })?;
    Ok(list)
}

pub(crate) fn save_passkeys(
    session: &VaultSession,
    list: &[StoredPasskey],
) -> Result<(), MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Passkeys are unavailable in decoy session".into(),
        });
    }
    if list.len() > MAX_PASSKEYS {
        return Err(MobileError::InvalidInput {
            msg: "Passkey storage limit (2,000) reached".into(),
        });
    }
    let json = Zeroizing::new(
        serde_json::to_string(list).map_err(|e| MobileError::Internal {
            msg: format!("failed serializing passkeys: {e}"),
        })?,
    );
    let enc = encrypt_v3_field_b64(&json, session.dek(), CTX_PASSKEY, AAD_PASSKEY)?;
    session.db.save_setting(SETTING_PASSKEYS, &enc)?;
    Ok(())
}

// ==================== DETERMINISTIC CBOR ENCODER (CTAP2 / RFC 7049 §3.9) ====================

pub(crate) fn cbor_head(major: u8, val: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if val < 24 {
        out.push(prefix | (val as u8));
    } else if val <= u8::MAX as u64 {
        out.push(prefix | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(prefix | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(prefix | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

pub(crate) fn cbor_int(val: i64, out: &mut Vec<u8>) {
    if val >= 0 {
        cbor_head(0, val as u64, out);
    } else {
        cbor_head(1, (-1 - val) as u64, out);
    }
}

pub(crate) fn cbor_bytes(data: &[u8], out: &mut Vec<u8>) {
    cbor_head(2, data.len() as u64, out);
    out.extend_from_slice(data);
}

pub(crate) fn cbor_text(text: &str, out: &mut Vec<u8>) {
    cbor_head(3, text.len() as u64, out);
    out.extend_from_slice(text.as_bytes());
}

fn cose_key_p256(uncompressed_pub: &[u8]) -> Result<Vec<u8>, MobileError> {
    if uncompressed_pub.len() != 65 || uncompressed_pub[0] != 0x04 {
        return Err(MobileError::Internal {
            msg: "invalid P-256 uncompressed public key".into(),
        });
    }
    let x = &uncompressed_pub[1..33];
    let y = &uncompressed_pub[33..65];
    let mut out = Vec::with_capacity(80);
    // Canonical CTAP2 map order by encoded key bytes: 1 (0x01), 3 (0x03), -1 (0x20), -2 (0x21), -3 (0x22)
    cbor_head(5, 5, &mut out);
    cbor_int(1, &mut out);
    cbor_int(2, &mut out); // kty: EC2
    cbor_int(3, &mut out);
    cbor_int(COSE_ALG_ES256, &mut out); // alg: ES256 (-7)
    cbor_int(-1, &mut out);
    cbor_int(1, &mut out); // crv: P-256
    cbor_int(-2, &mut out);
    cbor_bytes(x, &mut out);
    cbor_int(-3, &mut out);
    cbor_bytes(y, &mut out);
    Ok(out)
}

fn cose_key_ed25519(pub_bytes: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    // Canonical order: 1, 3, -1, -2
    cbor_head(5, 4, &mut out);
    cbor_int(1, &mut out);
    cbor_int(1, &mut out); // kty: OKP
    cbor_int(3, &mut out);
    cbor_int(COSE_ALG_EDDSA, &mut out); // alg: EdDSA (-8)
    cbor_int(-1, &mut out);
    cbor_int(6, &mut out); // crv: Ed25519
    cbor_int(-2, &mut out);
    cbor_bytes(pub_bytes, &mut out);
    out
}

fn encode_none_attestation_object(auth_data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(auth_data.len() + 32);
    // Canonical order by byte length then lex: "fmt" (3), "attStmt" (7), "authData" (8)
    cbor_head(5, 3, &mut out);
    cbor_text("fmt", &mut out);
    cbor_text("none", &mut out);
    cbor_text("attStmt", &mut out);
    cbor_head(5, 0, &mut out);
    cbor_text("authData", &mut out);
    cbor_bytes(auth_data, &mut out);
    out
}

// ==================== ORIGIN & RP ID VALIDATION ====================

fn extract_host_from_https_origin(origin: &str) -> Option<String> {
    let rest = origin.trim().strip_prefix("https://")?;
    let host_port = rest.split(['/', '?', '#']).next()?;
    let host = if host_port.starts_with('[') {
        host_port.split(']').next()?.trim_start_matches('[')
    } else {
        host_port.split(':').next()?
    };
    let clean = host.trim().to_ascii_lowercase();
    if clean.is_empty() { None } else { Some(clean) }
}

fn rp_id_matches_host(rp_id: &str, host: &str) -> bool {
    let rp = rp_id.trim().trim_end_matches('.').to_ascii_lowercase();
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if rp.is_empty() || h.is_empty() {
        return false;
    }
    if rp == h {
        return true;
    }
    if !h.ends_with(&format!(".{rp}")) {
        return false;
    }
    // Reject public suffixes (e.g., rp_id = "com" or "co.uk" must never match "github.com").
    match psl::domain(rp.as_bytes()) {
        Some(dom) => dom.as_bytes() == rp.as_bytes(),
        None => rp == "localhost",
    }
}

fn resolve_origin_and_verify_rp(
    app_files_dir: Option<&Path>,
    local_state: &LocalStateDb,
    caller_package: &str,
    caller_cert_sha256: &str,
    verified_origin: Option<&str>,
    rp_id: &str,
) -> Result<(String, bool), MobileError> {
    let clean_rp = rp_id.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean_rp.is_empty() || clean_rp.contains(['/', '\\', ' ', ':']) {
        return Err(MobileError::InvalidInput {
            msg: "Invalid WebAuthn rpId".into(),
        });
    }

    let browser_trusted = is_trusted_browser(
        app_files_dir,
        local_state,
        caller_package,
        caller_cert_sha256,
    );
    if browser_trusted && let Some(raw_origin) = verified_origin.filter(|s| !s.trim().is_empty()) {
        let origin = raw_origin.trim().trim_end_matches('/').to_string();
        let host =
            extract_host_from_https_origin(&origin).ok_or_else(|| MobileError::AuthFailed {
                msg: "Browser passkey origin must use https://".into(),
            })?;
        if !rp_id_matches_host(&clean_rp, &host) {
            return Err(MobileError::AuthFailed {
                msg: format!("Passkey rpId '{clean_rp}' does not match browser origin '{host}'"),
            });
        }
        return Ok((origin, true));
    }

    // Native Android app caller (Credential Manager validates assetlinks.json on OS side).
    let cert_hex =
        normalize_cert_hex(caller_cert_sha256).ok_or_else(|| MobileError::AuthFailed {
            msg: "Missing or invalid calling app signing certificate SHA-256".into(),
        })?;
    let cert_bytes = hex::decode(&cert_hex).map_err(|_| MobileError::AuthFailed {
        msg: "Invalid calling app certificate hex".into(),
    })?;
    Ok((
        format!("android:apk-key-hash:{}", B64URL.encode(cert_bytes)),
        false,
    ))
}

fn select_algorithm(req_val: &serde_json::Value) -> Result<i64, MobileError> {
    let Some(arr) = req_val["pubKeyCredParams"].as_array() else {
        return Ok(COSE_ALG_ES256);
    };
    if arr.is_empty() {
        return Ok(COSE_ALG_ES256);
    }
    let has_es256 = arr
        .iter()
        .any(|p| p["alg"].as_i64() == Some(COSE_ALG_ES256));
    if has_es256 {
        return Ok(COSE_ALG_ES256);
    }
    let has_eddsa = arr
        .iter()
        .any(|p| p["alg"].as_i64() == Some(COSE_ALG_EDDSA));
    if has_eddsa {
        return Ok(COSE_ALG_EDDSA);
    }
    Err(MobileError::InvalidInput {
        msg: "Unsupported passkey algorithm (RP must allow ES256 or EdDSA)".into(),
    })
}

fn decode_challenge_b64url(req_val: &serde_json::Value) -> Result<Vec<u8>, MobileError> {
    let ch = req_val["challenge"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| MobileError::InvalidInput {
            msg: "WebAuthn request missing challenge".into(),
        })?;
    B64URL
        .decode(ch.trim_end_matches('=').as_bytes())
        .or_else(|_| B64_STD.decode(ch.as_bytes()))
        .map_err(|_| MobileError::InvalidInput {
            msg: "Invalid base64url challenge in WebAuthn request".into(),
        })
}

fn build_client_data_json(kind: &str, challenge_bytes: &[u8], origin: &str) -> String {
    serde_json::json!({
        "type": kind,
        "challenge": B64URL.encode(challenge_bytes),
        "origin": origin,
        "crossOrigin": false,
    })
    .to_string()
}

fn hash_and_client_data(
    kind: &str,
    challenge_bytes: &[u8],
    origin: &str,
    client_data_hash: Option<&[u8]>,
) -> Result<(String, [u8; 32]), MobileError> {
    let cdj = build_client_data_json(kind, challenge_bytes, origin);
    if let Some(provided) = client_data_hash {
        let arr: [u8; 32] = provided.try_into().map_err(|_| MobileError::InvalidInput {
            msg: "clientDataHash must be exactly 32 bytes".into(),
        })?;
        Ok((cdj, arr))
    } else {
        let digest: [u8; 32] = Sha256::digest(cdj.as_bytes()).into();
        Ok((cdj, digest))
    }
}

// ==================== PUBLIC FFI OPERATIONS ====================

pub fn list_passkeys(session: &VaultSession) -> Result<Vec<PasskeySummaryView>, MobileError> {
    let mut items: Vec<PasskeySummaryView> =
        load_passkeys(session)?.iter().map(to_summary).collect();
    items.sort_by(|a, b| {
        b.last_used_at_unix
            .cmp(&a.last_used_at_unix)
            .then_with(|| a.rp_id.cmp(&b.rp_id))
    });
    Ok(items)
}

pub fn delete_passkey(
    session: &VaultSession,
    credential_id_b64: &str,
) -> Result<bool, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Passkeys are unavailable in decoy session".into(),
        });
    }
    let target = credential_id_b64.trim();
    let mut list = load_passkeys(session)?;
    let before = list.len();
    let mut removed_rp = String::new();
    list.retain(|p| {
        if p.credential_id_b64 == target {
            removed_rp = p.rp_id.clone();
            false
        } else {
            true
        }
    });
    if list.len() == before {
        return Ok(false);
    }
    save_passkeys(session, &list)?;
    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "PASSKEY_DELETED",
        "info",
        &format!("rp={removed_rp}"),
    );
    Ok(true)
}

pub fn preview_create(
    app_files_dir: Option<&Path>,
    local_state: &LocalStateDb,
    request_json: &str,
    caller_package: &str,
    caller_cert_sha256: &str,
    verified_origin: Option<&str>,
) -> Result<PasskeyCreatePreviewView, MobileError> {
    let req: serde_json::Value =
        serde_json::from_str(request_json).map_err(|e| MobileError::InvalidInput {
            msg: format!("Malformed WebAuthn create JSON: {e}"),
        })?;
    let rp_id = req["rp"]["id"]
        .as_str()
        .or_else(|| req["rpId"].as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let (effective_origin, is_browser_verified) = resolve_origin_and_verify_rp(
        app_files_dir,
        local_state,
        caller_package,
        caller_cert_sha256,
        verified_origin,
        &rp_id,
    )?;
    let alg = select_algorithm(&req)?;
    let rp_name = req["rp"]["name"].as_str().unwrap_or(&rp_id).to_string();
    let user_name = req["user"]["name"].as_str().unwrap_or("").to_string();
    let user_display_name = req["user"]["displayName"]
        .as_str()
        .unwrap_or(&user_name)
        .to_string();
    Ok(PasskeyCreatePreviewView {
        rp_id,
        rp_name,
        user_name,
        user_display_name,
        selected_algorithm: alg_label(alg).into(),
        effective_origin,
        is_browser_verified,
        caller_package: caller_package.trim().to_string(),
    })
}

#[allow(clippy::too_many_arguments)]
pub fn create_passkey(
    session: &VaultSession,
    app_files_dir: Option<&Path>,
    local_state: &LocalStateDb,
    request_json: &str,
    client_data_hash: Option<&[u8]>,
    caller_package: &str,
    caller_cert_sha256: &str,
    verified_origin: Option<&str>,
) -> Result<PasskeyCreateResult, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Passkeys are unavailable in decoy session".into(),
        });
    }
    let req: serde_json::Value =
        serde_json::from_str(request_json).map_err(|e| MobileError::InvalidInput {
            msg: format!("Malformed WebAuthn create JSON: {e}"),
        })?;
    let rp_id = req["rp"]["id"]
        .as_str()
        .or_else(|| req["rpId"].as_str())
        .unwrap_or("")
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let (origin, _browser) = resolve_origin_and_verify_rp(
        app_files_dir,
        local_state,
        caller_package,
        caller_cert_sha256,
        verified_origin,
        &rp_id,
    )?;
    let alg = select_algorithm(&req)?;
    let challenge = decode_challenge_b64url(&req)?;
    let rp_name = req["rp"]["name"].as_str().unwrap_or(&rp_id).to_string();
    let user_name = req["user"]["name"].as_str().unwrap_or("").to_string();
    let user_display_name = req["user"]["displayName"]
        .as_str()
        .unwrap_or(&user_name)
        .to_string();
    let user_handle_b64 = req["user"]["id"]
        .as_str()
        .unwrap_or("")
        .trim_end_matches('=')
        .to_string();

    let mut list = load_passkeys(session)?;

    // Check `excludeCredentials` per WebAuthn L2 §5.1.3.
    if let Some(excl) = req["excludeCredentials"].as_array() {
        for item in excl {
            if let Some(id_str) = item["id"].as_str() {
                let norm = id_str.trim().trim_end_matches('=');
                if list
                    .iter()
                    .any(|p| p.rp_id == rp_id && p.credential_id_b64 == norm)
                {
                    return Err(MobileError::InvalidInput {
                        msg: "A passkey for this account already exists in NullKey.".into(),
                    });
                }
            }
        }
    }

    let cred_id = random_bytes::<32>()?;
    let cred_id_b64 = B64URL.encode(cred_id);
    let rng = SystemRandom::new();

    let (priv_key_b64, cose_pub) = if alg == COSE_ALG_ES256 {
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).map_err(|_| {
                MobileError::Internal {
                    msg: "failed generating P-256 passkey".into(),
                }
            })?;
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .map_err(|_| MobileError::Internal {
                msg: "failed loading generated P-256 passkey".into(),
            })?;
        let cose = cose_key_p256(kp.public_key().as_ref())?;
        (Zeroizing::new(B64_STD.encode(pkcs8.as_ref())), cose)
    } else {
        let seed = Zeroizing::new(random_bytes::<32>()?);
        let sk = SigningKey::from_bytes(&seed);
        let pub_bytes = sk.verifying_key().to_bytes();
        let cose = cose_key_ed25519(&pub_bytes);
        (Zeroizing::new(B64_STD.encode(seed.as_slice())), cose)
    };

    // Build `authData`: rpIdHash (32) || flags (1) || signCount (4) || aaguid (16) || credIdLen (2) || credId (32) || cosePub
    let rp_hash: [u8; 32] = Sha256::digest(rp_id.as_bytes()).into();
    let mut auth_data = Vec::with_capacity(32 + 1 + 4 + 16 + 2 + 32 + cose_pub.len());
    auth_data.extend_from_slice(&rp_hash);
    auth_data.push(FLAG_CREATE_SYNCABLE);
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&NULLKEY_AAGUID);
    auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&cred_id);
    auth_data.extend_from_slice(&cose_pub);

    let attestation_obj = encode_none_attestation_object(&auth_data);
    let (cdj, _cd_hash) =
        hash_and_client_data("webauthn.create", &challenge, &origin, client_data_hash)?;

    let now = now_unix();
    // Replace existing passkey only when same (rp_id, user_handle) is intentionally re-registered.
    if !user_handle_b64.is_empty() {
        list.retain(|p| !(p.rp_id == rp_id && p.user_handle_b64 == user_handle_b64));
    }
    list.push(StoredPasskey {
        credential_id_b64: cred_id_b64.clone(),
        rp_id: rp_id.clone(),
        rp_name,
        user_handle_b64,
        user_name: user_name.clone(),
        user_display_name,
        alg,
        priv_key_b64: priv_key_b64.to_string(),
        sign_count: 0,
        created_at_unix: now,
        last_used_at_unix: now,
    });
    save_passkeys(session, &list)?;

    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "PASSKEY_CREATED",
        "info",
        &format!("rp={rp_id} alg={}", alg_label(alg)),
    );

    let resp_json = serde_json::json!({
        "id": cred_id_b64,
        "rawId": cred_id_b64,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": {
            "clientDataJSON": B64URL.encode(cdj.as_bytes()),
            "attestationObject": B64URL.encode(&attestation_obj),
            "transports": ["internal", "hybrid"],
            "authenticatorData": B64URL.encode(&auth_data),
            "publicKeyAlgorithm": alg,
        },
        "clientExtensionResults": {},
    })
    .to_string();

    Ok(PasskeyCreateResult {
        registration_response_json: resp_json,
        credential_id_b64: cred_id_b64,
        rp_id,
        user_name,
    })
}

pub fn match_for_get(
    session: &VaultSession,
    app_files_dir: Option<&Path>,
    local_state: &LocalStateDb,
    req: &PasskeyGetMatchRequest,
) -> Result<Vec<PasskeySummaryView>, MobileError> {
    if session.is_duress {
        return Ok(Vec::new());
    }
    let parsed: serde_json::Value =
        serde_json::from_str(&req.request_json).map_err(|e| MobileError::InvalidInput {
            msg: format!("Malformed WebAuthn get JSON: {e}"),
        })?;
    let rp_id = parsed["rpId"]
        .as_str()
        .unwrap_or("")
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    resolve_origin_and_verify_rp(
        app_files_dir,
        local_state,
        &req.caller_package,
        &req.caller_cert_sha256,
        req.verified_origin.as_deref(),
        &rp_id,
    )?;

    let allow_ids: Option<Vec<String>> = parsed["allowCredentials"].as_array().and_then(|arr| {
        if arr.is_empty() {
            None
        } else {
            Some(
                arr.iter()
                    .filter_map(|c| c["id"].as_str())
                    .map(|s| s.trim().trim_end_matches('=').to_string())
                    .collect(),
            )
        }
    });

    let mut matches: Vec<PasskeySummaryView> = load_passkeys(session)?
        .into_iter()
        .filter(|p| {
            p.rp_id == rp_id
                && allow_ids
                    .as_ref()
                    .is_none_or(|ids| ids.contains(&p.credential_id_b64))
        })
        .map(|p| to_summary(&p))
        .collect();
    matches.sort_by(|a, b| b.last_used_at_unix.cmp(&a.last_used_at_unix));
    Ok(matches)
}

#[allow(clippy::too_many_arguments)]
pub fn assert_passkey(
    session: &VaultSession,
    app_files_dir: Option<&Path>,
    local_state: &LocalStateDb,
    credential_id_b64: &str,
    request_json: &str,
    client_data_hash: Option<&[u8]>,
    caller_package: &str,
    caller_cert_sha256: &str,
    verified_origin: Option<&str>,
) -> Result<PasskeyAssertResult, MobileError> {
    if session.is_duress {
        return Err(MobileError::AuthFailed {
            msg: "Passkeys are unavailable in decoy session".into(),
        });
    }
    let parsed: serde_json::Value =
        serde_json::from_str(request_json).map_err(|e| MobileError::InvalidInput {
            msg: format!("Malformed WebAuthn get JSON: {e}"),
        })?;
    let rp_id = parsed["rpId"]
        .as_str()
        .unwrap_or("")
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let (origin, _browser) = resolve_origin_and_verify_rp(
        app_files_dir,
        local_state,
        caller_package,
        caller_cert_sha256,
        verified_origin,
        &rp_id,
    )?;
    let challenge = decode_challenge_b64url(&parsed)?;

    let target_id = credential_id_b64.trim().trim_end_matches('=');
    let mut list = load_passkeys(session)?;
    let idx = list
        .iter()
        .position(|p| p.credential_id_b64 == target_id && p.rp_id == rp_id)
        .ok_or_else(|| MobileError::NotFound {
            msg: "Matching passkey not found for this site".into(),
        })?;

    let next_count = list[idx].sign_count.saturating_add(1);
    let (cdj, cd_hash) =
        hash_and_client_data("webauthn.get", &challenge, &origin, client_data_hash)?;

    let rp_hash: [u8; 32] = Sha256::digest(rp_id.as_bytes()).into();
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&rp_hash);
    auth_data.push(FLAG_GET_SYNCABLE);
    auth_data.extend_from_slice(&next_count.to_be_bytes());

    let mut signed_msg = Vec::with_capacity(auth_data.len() + 32);
    signed_msg.extend_from_slice(&auth_data);
    signed_msg.extend_from_slice(&cd_hash);

    let priv_bytes = Zeroizing::new(B64_STD.decode(list[idx].priv_key_b64.as_bytes()).map_err(
        |_| MobileError::Internal {
            msg: "corrupted passkey private key".into(),
        },
    )?);
    let sig_bytes: Vec<u8> = if list[idx].alg == COSE_ALG_ES256 {
        let rng = SystemRandom::new();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &priv_bytes, &rng)
            .map_err(|_| MobileError::Internal {
                msg: "failed loading P-256 passkey for signing".into(),
            })?;
        kp.sign(&rng, &signed_msg)
            .map_err(|_| MobileError::Internal {
                msg: "failed signing passkey assertion".into(),
            })?
            .as_ref()
            .to_vec()
    } else {
        let seed: [u8; 32] =
            priv_bytes
                .as_slice()
                .try_into()
                .map_err(|_| MobileError::Internal {
                    msg: "invalid Ed25519 passkey seed length".into(),
                })?;
        let sk = SigningKey::from_bytes(&seed);
        sk.sign(&signed_msg).to_bytes().to_vec()
    };

    list[idx].sign_count = next_count;
    list[idx].last_used_at_unix = now_unix();
    let user_handle_b64 = list[idx].user_handle_b64.clone();
    let user_name = list[idx].user_name.clone();
    let cred_id_b64 = list[idx].credential_id_b64.clone();
    save_passkeys(session, &list)?;

    let _ = append_sealed_audit_event(
        &session.db,
        session.dek(),
        "PASSKEY_USED",
        "info",
        &format!("rp={rp_id} count={next_count}"),
    );

    let mut response = serde_json::json!({
        "clientDataJSON": B64URL.encode(cdj.as_bytes()),
        "authenticatorData": B64URL.encode(&auth_data),
        "signature": B64URL.encode(&sig_bytes),
    });
    if !user_handle_b64.is_empty() {
        response["userHandle"] = serde_json::Value::String(user_handle_b64);
    }

    let resp_json = serde_json::json!({
        "id": cred_id_b64,
        "rawId": cred_id_b64,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": response,
        "clientExtensionResults": {},
    })
    .to_string();

    Ok(PasskeyAssertResult {
        assertion_response_json: resp_json,
        credential_id_b64: cred_id_b64,
        rp_id,
        user_name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
    use tempfile::TempDir;

    fn setup() -> (TempDir, LocalStateDb, VaultSession) {
        let dir = TempDir::new().unwrap();
        let cfg = crate::lifecycle_ops::config_for_profile(dir.path(), "default");
        cfg.paths.ensure_dirs().unwrap();
        let local = LocalStateDb::open(&cfg.paths.base_dir.join("local_state.db")).unwrap();
        let sess = VaultSession::create_new_mobile(&cfg, "M4st3r#Vault!2027").unwrap();
        (dir, local, sess)
    }

    #[test]
    fn es256_passkey_create_assert_and_verify_signature() {
        let (_dir, local, sess) = setup();
        let chrome_pkg = "com.android.chrome";
        let chrome_cert = "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83";
        let create_json = serde_json::json!({
            "rp": { "id": "github.com", "name": "GitHub" },
            "user": { "id": B64URL.encode(b"user-42"), "name": "dev@github.com", "displayName": "Dev" },
            "challenge": B64URL.encode(b"challenge-create-123456"),
            "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
        })
        .to_string();

        let created = create_passkey(
            &sess,
            None,
            &local,
            &create_json,
            None,
            chrome_pkg,
            chrome_cert,
            Some("https://login.github.com"),
        )
        .unwrap();
        assert_eq!(created.rp_id, "github.com");

        // Duplicate excluded credential must fail.
        let excl_json = serde_json::json!({
            "rp": { "id": "github.com", "name": "GitHub" },
            "user": { "id": B64URL.encode(b"user-99"), "name": "other", "displayName": "Other" },
            "challenge": B64URL.encode(b"challenge-dup"),
            "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }],
            "excludeCredentials": [{ "type": "public-key", "id": created.credential_id_b64 }],
        })
        .to_string();
        assert!(
            create_passkey(
                &sess,
                None,
                &local,
                &excl_json,
                None,
                chrome_pkg,
                chrome_cert,
                Some("https://github.com"),
            )
            .is_err()
        );

        // Match & assert with browser-supplied clientDataHash.
        let get_json = serde_json::json!({
            "rpId": "github.com",
            "challenge": B64URL.encode(b"challenge-get-abcdef"),
            "allowCredentials": [{ "type": "public-key", "id": created.credential_id_b64 }],
        })
        .to_string();
        let matches = match_for_get(
            &sess,
            None,
            &local,
            &PasskeyGetMatchRequest {
                request_json: get_json.clone(),
                caller_package: chrome_pkg.into(),
                caller_cert_sha256: chrome_cert.into(),
                verified_origin: Some("https://github.com".into()),
            },
        )
        .unwrap();
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].algorithm_name, "ES256");

        let cd_hash = [0xABu8; 32];
        let asserted = assert_passkey(
            &sess,
            None,
            &local,
            &created.credential_id_b64,
            &get_json,
            Some(&cd_hash),
            chrome_pkg,
            chrome_cert,
            Some("https://github.com"),
        )
        .unwrap();

        let resp: serde_json::Value =
            serde_json::from_str(&asserted.assertion_response_json).unwrap();
        let auth_data = B64URL
            .decode(resp["response"]["authenticatorData"].as_str().unwrap())
            .unwrap();
        let sig = B64URL
            .decode(resp["response"]["signature"].as_str().unwrap())
            .unwrap();
        assert_eq!(auth_data[32], FLAG_GET_SYNCABLE);
        assert_eq!(u32::from_be_bytes(auth_data[33..37].try_into().unwrap()), 1);

        // Cryptographically verify assertion signature against stored P-256 public key.
        let stored = load_passkeys(&sess).unwrap();
        let pkcs8 = B64_STD.decode(stored[0].priv_key_b64.as_bytes()).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(
            &ECDSA_P256_SHA256_ASN1_SIGNING,
            &pkcs8,
            &SystemRandom::new(),
        )
        .unwrap();
        let mut msg = auth_data;
        msg.extend_from_slice(&cd_hash);
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, kp.public_key().as_ref())
            .verify(&msg, &sig)
            .unwrap();
    }

    #[test]
    fn rejects_spoofed_origin_and_public_suffix_rp() {
        let (_dir, local, sess) = setup();
        let chrome_pkg = "com.android.chrome";
        let chrome_cert = "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83";
        let evil_json = serde_json::json!({
            "rp": { "id": "github.com", "name": "GitHub" },
            "user": { "id": "YWJj", "name": "bob", "displayName": "Bob" },
            "challenge": B64URL.encode(b"chal"),
        })
        .to_string();
        assert!(
            create_passkey(
                &sess,
                None,
                &local,
                &evil_json,
                None,
                chrome_pkg,
                chrome_cert,
                Some("https://evil.example"),
            )
            .is_err()
        );

        let tld_json = serde_json::json!({
            "rp": { "id": "com", "name": "TLD" },
            "user": { "id": "YWJj", "name": "bob", "displayName": "Bob" },
            "challenge": B64URL.encode(b"chal"),
        })
        .to_string();
        assert!(
            create_passkey(
                &sess,
                None,
                &local,
                &tld_json,
                None,
                chrome_pkg,
                chrome_cert,
                Some("https://github.com"),
            )
            .is_err()
        );
    }

    #[test]
    fn eddsa_passkey_roundtrip_and_delete() {
        let (_dir, local, sess) = setup();
        let json = serde_json::json!({
            "rp": { "id": "example.com", "name": "Example" },
            "user": { "id": B64URL.encode(b"ed-user"), "name": "alice@example.com", "displayName": "Alice" },
            "challenge": B64URL.encode(b"ed-chal"),
            "pubKeyCredParams": [{ "type": "public-key", "alg": -8 }],
        })
        .to_string();
        let created = create_passkey(
            &sess,
            None,
            &local,
            &json,
            None,
            "com.example.nativeapp",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            None,
        )
        .unwrap();
        assert_eq!(list_passkeys(&sess).unwrap()[0].algorithm_name, "EdDSA");
        assert!(delete_passkey(&sess, &created.credential_id_b64).unwrap());
        assert!(list_passkeys(&sess).unwrap().is_empty());
    }
}
