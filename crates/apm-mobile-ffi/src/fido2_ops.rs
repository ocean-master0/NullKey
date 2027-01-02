//! `Phase 6E (Part 1)` CTAP2 `hmac-secret` Hardware Unlock (`USB-C` / `NFC`).
//!
//! Security architecture:
//! - Reuses **existing `apm_core::hardware_unlock`** (`HardwareSlotKind::Fido2HmacSecret`) so
//!   hardware slots survive Master Password rotation and respect `bypass_totp` / Step-2 2FA.
//! - Pure-Rust CTAP2 CBOR command builders & response parsers (`0x04` GetInfo, `0x06` ClientPIN
//!   key agreement + PIN token, `0x01` MakeCredential w/ `hmac-secret`, `0x02` GetAssertion w/
//!   `hmac-secret` `pinUvAuthProtocol = 2` using `ring` P-256 ECDH + `AES-256-CBC` + `HMAC-SHA256`).
//! - Zero external HID/NFC crates: Android `Fido2Transport.kt` handles native `IsoDep` (NFC) and
//!   `UsbManager` (`CTAPHID` 64-byte packets).

use aes::Aes256;
use aes::cipher::{Block, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use apm_core::auth::VaultSession;
use apm_core::config::AppConfig;
use apm_core::db::Database;
use apm_core::hardware_unlock::{
    HardwareKeyProvider, HardwareSlotKind, HardwareSlotRecord, enroll_hardware_slot_with_id,
    generate_slot_id, list_hardware_slots, load_hardware_slot_record, revoke_hardware_slot,
    unlock_session_with_hardware_provider,
};
use apm_crypto::kdf::{constant_time_eq, expand_v1_hkdf_sha256, hmac_sha256};
use apm_crypto::memlock::random_bytes;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey};
use ring::rand::SystemRandom;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::passkey_ops::{cbor_bytes, cbor_head, cbor_int, cbor_text};
use crate::types::{
    Fido2AssertionRequestView, Fido2SlotSummaryView, Fido2UnlockParamsView, MobileError,
};

type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

pub const FIDO2_RP_ID: &str = "nullkey.local";
const CTAP_CMD_MAKE_CREDENTIAL: u8 = 0x01;
const CTAP_CMD_GET_ASSERTION: u8 = 0x02;
const CTAP_CMD_GET_INFO: u8 = 0x04;
const CTAP_CMD_CLIENT_PIN: u8 = 0x06;
const PIN_UV_PROTOCOL_V2: i64 = 2;

struct RawSecretProvider(Zeroizing<[u8; 32]>);

impl HardwareKeyProvider for RawSecretProvider {
    fn unseal_hw_secret(
        &self,
        _slot: &HardwareSlotRecord,
        _pepper: &[u8],
    ) -> apm_core::error::Result<Zeroizing<[u8; 32]>> {
        Ok(self.0.clone())
    }
}

/// CTAP2 `pinUvAuthProtocol = 2` AES-256-CBC (no padding; input MUST be multiple of 16 bytes).
pub(crate) fn ctap_aes256_cbc_encrypt(
    key: &[u8; 32],
    iv: &[u8; 16],
    plaintext: &[u8],
) -> Result<Vec<u8>, MobileError> {
    if !plaintext.len().is_multiple_of(16) {
        return Err(MobileError::InvalidInput {
            msg: "CTAP2 AES-CBC plaintext must be a multiple of 16 bytes".into(),
        });
    }
    let mut enc = Aes256CbcEnc::new(key.into(), iv.into());
    let mut out = plaintext.to_vec();
    for chunk in out.chunks_exact_mut(16) {
        let mut blk = Block::<Aes256>::from(<[u8; 16]>::try_from(&*chunk).unwrap_or([0u8; 16]));
        enc.encrypt_block(&mut blk);
        chunk.copy_from_slice(&blk);
    }
    Ok(out)
}

pub(crate) fn ctap_aes256_cbc_decrypt(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, MobileError> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(MobileError::InvalidInput {
            msg: "CTAP2 AES-CBC ciphertext length invalid".into(),
        });
    }
    let mut dec = Aes256CbcDec::new(key.into(), iv.into());
    let mut out = Zeroizing::new(ciphertext.to_vec());
    for chunk in out.chunks_exact_mut(16) {
        let mut blk = Block::<Aes256>::from(<[u8; 16]>::try_from(&*chunk).unwrap_or([0u8; 16]));
        dec.decrypt_block(&mut blk);
        chunk.copy_from_slice(&blk);
    }
    Ok(out)
}

/// Derive CTAP2 `pinUvAuthProtocol = 2` `(hmac_key[32], aes_key[32])` via HKDF-SHA256.
pub(crate) fn ctap_kdf_v2(
    shared_secret: &[u8],
) -> Result<(Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), MobileError> {
    let prk = Zeroizing::new(hmac_sha256(&[0u8; 32], shared_secret)?);
    let hmac_key = expand_v1_hkdf_sha256(prk.as_slice(), b"CTAP2 HMAC key")?;
    let aes_key = expand_v1_hkdf_sha256(prk.as_slice(), b"CTAP2 AES key")?;
    Ok((hmac_key, aes_key))
}

/// Perform CTAP2 P-256 ECDH key agreement with an authenticator's `(x, y)` coordinates.
fn p256_ecdh_v2(
    peer_x: &[u8; 32],
    peer_y: &[u8; 32],
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>), MobileError> {
    let rng = SystemRandom::new();
    let eph = EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng).map_err(|_| {
        MobileError::Internal {
            msg: "failed generating P-256 key agreement pair".into(),
        }
    })?;
    let my_pub = eph
        .compute_public_key()
        .map_err(|_| MobileError::Internal {
            msg: "failed computing P-256 public key".into(),
        })?;
    let mut peer_uncompressed = [0u8; 65];
    peer_uncompressed[0] = 0x04;
    peer_uncompressed[1..33].copy_from_slice(peer_x);
    peer_uncompressed[33..65].copy_from_slice(peer_y);
    let peer_pk = UnparsedPublicKey::new(&agreement::ECDH_P256, &peer_uncompressed);
    let (hmac_key, aes_key) = agreement::agree_ephemeral(eph, &peer_pk, |ss| {
        let z = Sha256::digest(ss);
        ctap_kdf_v2(&z)
    })
    .map_err(|_| MobileError::AuthFailed {
        msg: "CTAP2 authenticator key agreement failed".into(),
    })??;
    Ok((my_pub.as_ref().to_vec(), hmac_key, aes_key))
}

fn encode_cose_p256_ecdh(uncompressed_pub: &[u8], out: &mut Vec<u8>) -> Result<(), MobileError> {
    if uncompressed_pub.len() != 65 || uncompressed_pub[0] != 0x04 {
        return Err(MobileError::Internal {
            msg: "invalid P-256 public key".into(),
        });
    }
    cbor_head(5, 5, out);
    cbor_int(1, out);
    cbor_int(2, out); // EC2
    cbor_int(3, out);
    cbor_int(-25, out); // ECDH-ES+HKDF-256
    cbor_int(-1, out);
    cbor_int(1, out); // P-256
    cbor_int(-2, out);
    cbor_bytes(&uncompressed_pub[1..33], out);
    cbor_int(-3, out);
    cbor_bytes(&uncompressed_pub[33..65], out);
    Ok(())
}

// ==================== CTAP2 COMMAND BUILDERS ====================

pub fn build_get_info_cmd() -> Vec<u8> {
    vec![CTAP_CMD_GET_INFO]
}

pub fn build_get_key_agreement_cmd() -> Vec<u8> {
    let mut out = vec![CTAP_CMD_CLIENT_PIN];
    cbor_head(5, 2, &mut out);
    cbor_int(1, &mut out);
    cbor_int(PIN_UV_PROTOCOL_V2, &mut out);
    cbor_int(2, &mut out);
    cbor_int(0x02, &mut out); // getKeyAgreement
    out
}

pub fn build_make_credential_hmac_secret_cmd(
    user_label: &str,
    client_data_hash_32: &[u8],
) -> Result<Vec<u8>, MobileError> {
    let cd_hash: [u8; 32] =
        client_data_hash_32
            .try_into()
            .map_err(|_| MobileError::InvalidInput {
                msg: "client_data_hash must be 32 bytes".into(),
            })?;
    let uid = random_bytes::<16>()?;
    let mut out = Vec::with_capacity(160);
    out.push(CTAP_CMD_MAKE_CREDENTIAL);
    cbor_head(5, 6, &mut out);
    // 1: clientDataHash
    cbor_int(1, &mut out);
    cbor_bytes(&cd_hash, &mut out);
    // 2: rp
    cbor_int(2, &mut out);
    cbor_head(5, 2, &mut out);
    cbor_text("id", &mut out);
    cbor_text(FIDO2_RP_ID, &mut out);
    cbor_text("name", &mut out);
    cbor_text("NullKey Vault", &mut out);
    // 3: user
    cbor_int(3, &mut out);
    cbor_head(5, 3, &mut out);
    cbor_text("id", &mut out);
    cbor_bytes(&uid, &mut out);
    cbor_text("name", &mut out);
    cbor_text(user_label.trim(), &mut out);
    cbor_text("displayName", &mut out);
    cbor_text(user_label.trim(), &mut out);
    // 4: pubKeyCredParams (ES256)
    cbor_int(4, &mut out);
    cbor_head(4, 1, &mut out);
    cbor_head(5, 2, &mut out);
    cbor_text("alg", &mut out);
    cbor_int(-7, &mut out);
    cbor_text("type", &mut out);
    cbor_text("public-key", &mut out);
    // 6: extensions { "hmac-secret": true }
    cbor_int(6, &mut out);
    cbor_head(5, 1, &mut out);
    cbor_text("hmac-secret", &mut out);
    out.push(0xF5); // CBOR true
    // 7: options { "rk": false, "uv": false }
    cbor_int(7, &mut out);
    cbor_head(5, 2, &mut out);
    cbor_text("rk", &mut out);
    out.push(0xF4); // false
    cbor_text("uv", &mut out);
    out.push(0xF4); // false
    Ok(out)
}

/// Build CTAP2 `authenticatorGetAssertion` with encrypted `hmac-secret` salt input (`protocol=2`).
pub fn build_get_assertion_hmac_secret_cmd(
    credential_id: &[u8],
    salt_32: &[u8],
    auth_key_x: &[u8],
    auth_key_y: &[u8],
) -> Result<Fido2AssertionRequestView, MobileError> {
    let salt: [u8; 32] = salt_32.try_into().map_err(|_| MobileError::InvalidInput {
        msg: "salt must be 32 bytes".into(),
    })?;
    let px: [u8; 32] = auth_key_x
        .try_into()
        .map_err(|_| MobileError::InvalidInput {
            msg: "authenticator X coord must be 32 bytes".into(),
        })?;
    let py: [u8; 32] = auth_key_y
        .try_into()
        .map_err(|_| MobileError::InvalidInput {
            msg: "authenticator Y coord must be 32 bytes".into(),
        })?;

    let (my_pub, hmac_key, aes_key) = p256_ecdh_v2(&px, &py)?;
    let iv = random_bytes::<16>()?;
    let enc_salt_body = ctap_aes256_cbc_encrypt(&aes_key, &iv, &salt)?;
    let mut salt_enc = Vec::with_capacity(16 + enc_salt_body.len());
    salt_enc.extend_from_slice(&iv);
    salt_enc.extend_from_slice(&enc_salt_body);
    let salt_auth = hmac_sha256(&*hmac_key, &salt_enc)?;

    let cd_hash: [u8; 32] = Sha256::digest(b"nullkey-fido2-hmac-secret-v1").into();
    let mut out = Vec::with_capacity(240);
    out.push(CTAP_CMD_GET_ASSERTION);
    cbor_head(5, 5, &mut out);
    // 1: rpId
    cbor_int(1, &mut out);
    cbor_text(FIDO2_RP_ID, &mut out);
    // 2: clientDataHash
    cbor_int(2, &mut out);
    cbor_bytes(&cd_hash, &mut out);
    // 3: allowList
    cbor_int(3, &mut out);
    cbor_head(4, 1, &mut out);
    cbor_head(5, 2, &mut out);
    cbor_text("id", &mut out);
    cbor_bytes(credential_id, &mut out);
    cbor_text("type", &mut out);
    cbor_text("public-key", &mut out);
    // 4: extensions { "hmac-secret": { 1: keyAgreement, 2: saltEnc, 3: saltAuth, 4: 2 } }
    cbor_int(4, &mut out);
    cbor_head(5, 1, &mut out);
    cbor_text("hmac-secret", &mut out);
    cbor_head(5, 4, &mut out);
    cbor_int(1, &mut out);
    encode_cose_p256_ecdh(&my_pub, &mut out)?;
    cbor_int(2, &mut out);
    cbor_bytes(&salt_enc, &mut out);
    cbor_int(3, &mut out);
    cbor_bytes(&salt_auth, &mut out);
    cbor_int(4, &mut out);
    cbor_int(PIN_UV_PROTOCOL_V2, &mut out);
    // 5: options { "up": true, "uv": false }
    cbor_int(5, &mut out);
    cbor_head(5, 2, &mut out);
    cbor_text("up", &mut out);
    out.push(0xF5);
    cbor_text("uv", &mut out);
    out.push(0xF4);

    Ok(Fido2AssertionRequestView {
        ctap2_command: out,
        aes_key: aes_key.to_vec(),
        hmac_key: hmac_key.to_vec(),
    })
}

/// Decrypt a CTAP2 `hmac-secret` response output (`iv(16) || ct(32)`) into the 32B hardware secret.
pub fn decrypt_hmac_secret_output(
    aes_key: &[u8],
    encrypted_output: &[u8],
) -> Result<Vec<u8>, MobileError> {
    let key: [u8; 32] = aes_key.try_into().map_err(|_| MobileError::InvalidInput {
        msg: "aes_key must be 32 bytes".into(),
    })?;
    if encrypted_output.len() < 48 {
        return Err(MobileError::InvalidInput {
            msg: "hmac-secret output too short (need >= 48 bytes)".into(),
        });
    }
    let iv: [u8; 16] = encrypted_output[..16]
        .try_into()
        .map_err(|_| MobileError::Internal {
            msg: "invalid IV slice".into(),
        })?;
    let pt = ctap_aes256_cbc_decrypt(&key, &iv, &encrypted_output[16..48])?;
    Ok(pt.to_vec())
}

// ==================== HARDWARE SLOT WRAPPERS (`apm_core::hardware_unlock`) ====================

pub fn list_fido2_slots(session: &VaultSession) -> Result<Vec<Fido2SlotSummaryView>, MobileError> {
    if session.is_duress {
        return Ok(Vec::new());
    }
    let rows = list_hardware_slots(&session.db)?;
    Ok(rows
        .into_iter()
        .filter(|s| s.slot_kind == HardwareSlotKind::Fido2HmacSecret)
        .map(|s| Fido2SlotSummaryView {
            id: s.id,
            label: s.label,
            bypass_totp: s.bypass_totp,
            enabled: s.enabled,
            created_at: s.created_at,
            last_used_at: s.last_used_at,
        })
        .collect())
}

pub fn list_locked_fido2_params(
    cfg: &AppConfig,
) -> Result<Vec<Fido2UnlockParamsView>, MobileError> {
    if !cfg.paths.db_path().exists() {
        return Ok(Vec::new());
    }
    let db = Database::open_readonly(cfg.paths.db_path())?;
    let slots = list_hardware_slots(&db)?;
    let mut out = Vec::new();
    for s in slots {
        if s.enabled
            && s.slot_kind == HardwareSlotKind::Fido2HmacSecret
            && let Some(rec) = load_hardware_slot_record(&db, &s.id)?
        {
            out.push(Fido2UnlockParamsView {
                slot_id: rec.id,
                label: rec.label,
                credential_id_b64: B64.encode(&rec.credential_id),
                salt_b64: B64.encode(rec.salt),
            });
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub fn enroll_fido2_slot(
    session: &VaultSession,
    master_password_utf8: Vec<u8>,
    label: &str,
    credential_id: &[u8],
    salt_32: &[u8],
    raw_hw_secret_32: Vec<u8>,
    bypass_totp: bool,
) -> Result<String, MobileError> {
    let raw_pw = Zeroizing::new(master_password_utf8);
    let pw = std::str::from_utf8(&raw_pw).map_err(|_| MobileError::InvalidInput {
        msg: "master password must be valid UTF-8".into(),
    })?;
    if session.is_duress || !session.verify_master_password(pw)? {
        return Err(MobileError::AuthFailed {
            msg: "current master password is incorrect".into(),
        });
    }
    let salt: [u8; 32] = salt_32.try_into().map_err(|_| MobileError::InvalidInput {
        msg: "salt must be 32 bytes".into(),
    })?;
    let sec_vec = Zeroizing::new(raw_hw_secret_32);
    let sec: [u8; 32] = sec_vec
        .as_slice()
        .try_into()
        .map_err(|_| MobileError::InvalidInput {
            msg: "raw_hw_secret must be 32 bytes".into(),
        })?;
    let slot_id = generate_slot_id();
    let summary = enroll_hardware_slot_with_id(
        session,
        slot_id,
        HardwareSlotKind::Fido2HmacSecret,
        label,
        credential_id,
        &salt,
        &sec,
        bypass_totp,
    )?;
    Ok(summary.id)
}

pub fn unlock_with_fido2_secret(
    cfg: &AppConfig,
    slot_id: &str,
    raw_hw_secret_32: Vec<u8>,
) -> Result<(VaultSession, bool), MobileError> {
    let sec_vec = Zeroizing::new(raw_hw_secret_32);
    let sec: [u8; 32] = sec_vec
        .as_slice()
        .try_into()
        .map_err(|_| MobileError::InvalidInput {
            msg: "raw_hw_secret must be 32 bytes".into(),
        })?;
    let provider = RawSecretProvider(Zeroizing::new(sec));
    let (session, bypass_totp, _) =
        unlock_session_with_hardware_provider(cfg, slot_id.trim(), &provider)?;
    Ok((session, bypass_totp))
}

pub fn revoke_fido2_slot(
    session: &VaultSession,
    master_password_utf8: Vec<u8>,
    slot_id: &str,
) -> Result<bool, MobileError> {
    let raw_pw = Zeroizing::new(master_password_utf8);
    let pw = std::str::from_utf8(&raw_pw).map_err(|_| MobileError::InvalidInput {
        msg: "master password must be valid UTF-8".into(),
    })?;
    Ok(revoke_hardware_slot(session, pw, slot_id.trim())?.is_some())
}

pub(crate) fn _keep_constant_time_eq_ref(a: &[u8], b: &[u8]) -> bool {
    constant_time_eq(a, b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn ctap2_aes_cbc_v2_and_kdf_roundtrip() {
        let (hmac_k, aes_k) = ctap_kdf_v2(&[0x42u8; 32]).unwrap();
        let iv = [0x11u8; 16];
        let pt = [0xABu8; 32];
        let ct = ctap_aes256_cbc_encrypt(&aes_k, &iv, &pt).unwrap();
        let mut combined = iv.to_vec();
        combined.extend_from_slice(&ct);
        let dec = decrypt_hmac_secret_output(&*aes_k, &combined).unwrap();
        assert_eq!(dec, pt);
        assert_eq!(hmac_k.len(), 32);
    }

    #[test]
    fn fido2_slot_enroll_unlock_and_revoke_roundtrip() {
        let dir = TempDir::new().unwrap();
        let cfg = crate::lifecycle_ops::config_for_profile(dir.path(), "default");
        cfg.paths.ensure_dirs().unwrap();
        let sess = VaultSession::create_new_mobile(&cfg, "M4st3r#Fido!2027").unwrap();
        let salt = [7u8; 32];
        let secret = [9u8; 32];
        let slot_id = enroll_fido2_slot(
            &sess,
            b"M4st3r#Fido!2027".to_vec(),
            "YubiKey 5 NFC",
            b"cred-1234",
            &salt,
            secret.to_vec(),
            false,
        )
        .unwrap();
        assert_eq!(list_fido2_slots(&sess).unwrap().len(), 1);
        drop(sess);

        assert_eq!(list_locked_fido2_params(&cfg).unwrap().len(), 1);
        assert!(unlock_with_fido2_secret(&cfg, &slot_id, vec![0u8; 32]).is_err());
        let (unlocked, bypass) = unlock_with_fido2_secret(&cfg, &slot_id, secret.to_vec()).unwrap();
        assert!(!bypass);
        assert!(revoke_fido2_slot(&unlocked, b"M4st3r#Fido!2027".to_vec(), &slot_id).unwrap());
    }
}
