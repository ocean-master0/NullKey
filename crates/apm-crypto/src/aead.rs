use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use aes_gcm_siv::Aes256GcmSiv;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::kdf::hkdf_sha3_256;
use crate::memlock::random_bytes;

/// Version byte for V2 Rust randomized field ciphertext (`XChaCha20-Poly1305`).
pub const FIELD_V3_VERSION_BYTE: u8 = 0x03;
const XCHACHA_NONCE_LEN: usize = 24;
const AES_GCM_NONCE_LEN: usize = 12;

/// Derive a domain-separated 32-byte field key from `vault_dek`.
pub fn derive_v3_field_key(vault_dek: &[u8; 32], context: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut info = Vec::with_capacity(13 + context.len());
    info.extend_from_slice(b"apm/v3/field/");
    info.extend_from_slice(context);
    hkdf_sha3_256(vault_dek, None, &info)
}

/// Encrypt a sensitive field with `0x03 || nonce(24B) || XChaCha20-Poly1305(field_key, nonce, pt, aad)`.
pub fn encrypt_v3_field(
    plaintext: &str,
    vault_dek: &[u8; 32],
    context: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    let field_key = derive_v3_field_key(vault_dek, context)?;
    let cipher = XChaCha20Poly1305::new_from_slice(field_key.as_ref())
        .map_err(|e| CryptoError::Encryption(e.to_string()))?;
    let nonce_bytes = random_bytes::<XCHACHA_NONCE_LEN>()?;
    let nonce = XNonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad,
            },
        )
        .map_err(|e| CryptoError::Encryption(e.to_string()))?;

    let mut out = Vec::with_capacity(1 + XCHACHA_NONCE_LEN + ct.len());
    out.push(FIELD_V3_VERSION_BYTE);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a `0x03` field ciphertext with strict AAD validation (fail-closed).
pub fn decrypt_v3_field(
    encrypted: &[u8],
    vault_dek: &[u8; 32],
    context: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<String>> {
    if encrypted.len() < 1 + XCHACHA_NONCE_LEN + 16 || encrypted[0] != FIELD_V3_VERSION_BYTE {
        return Err(CryptoError::InvalidFormat(
            "expected v3 field format (0x03)".into(),
        ));
    }
    let field_key = derive_v3_field_key(vault_dek, context)?;
    let cipher = XChaCha20Poly1305::new_from_slice(field_key.as_ref())
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce_arr: [u8; XCHACHA_NONCE_LEN] = encrypted[1..1 + XCHACHA_NONCE_LEN]
        .try_into()
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce = XNonce::from(nonce_arr);
    let pt_bytes = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &encrypted[1 + XCHACHA_NONCE_LEN..],
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let text = String::from_utf8(pt_bytes).map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(Zeroizing::new(text))
}

/// Encode `0x03` field bytes as base64 for SQLite TEXT storage.
pub fn encrypt_v3_field_b64(
    plaintext: &str,
    vault_dek: &[u8; 32],
    context: &[u8],
    aad: &[u8],
) -> Result<String> {
    let raw = encrypt_v3_field(plaintext, vault_dek, context, aad)?;
    Ok(STANDARD.encode(raw))
}

/// Decode base64 and decrypt a `0x03` field (fail-closed).
pub fn decrypt_v3_field_b64(
    encoded: &str,
    vault_dek: &[u8; 32],
    context: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<String>> {
    let raw = STANDARD
        .decode(encoded)
        .map_err(|e| CryptoError::InvalidFormat(format!("invalid base64: {e}")))?;
    decrypt_v3_field(&raw, vault_dek, context, aad)
}

/// Raw `XChaCha20-Poly1305` encrypt helper returning `nonce(24B) || ct_and_tag`.
pub fn xchacha_encrypt(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| CryptoError::Encryption(e.to_string()))?;
    let nonce_bytes = random_bytes::<XCHACHA_NONCE_LEN>()?;
    let nonce = XNonce::from(nonce_bytes);
    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| CryptoError::Encryption(e.to_string()))?;
    let mut out = Vec::with_capacity(XCHACHA_NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Raw `XChaCha20-Poly1305` decrypt helper expecting `nonce(24B) || ct_and_tag`.
pub fn xchacha_decrypt(key: &[u8; 32], data: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if data.len() < XCHACHA_NONCE_LEN + 16 {
        return Err(CryptoError::DecryptionFailed);
    }
    let cipher =
        XChaCha20Poly1305::new_from_slice(key).map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce_arr: [u8; XCHACHA_NONCE_LEN] = data[..XCHACHA_NONCE_LEN]
        .try_into()
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce = XNonce::from(nonce_arr);
    let pt = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &data[XCHACHA_NONCE_LEN..],
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(Zeroizing::new(pt))
}

/// `AES-256-GCM` decrypt helper given explicit 12-byte nonce, ciphertext, and AAD.
pub fn aes256_gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let nonce_arr: [u8; AES_GCM_NONCE_LEN] = nonce
        .try_into()
        .map_err(|_| CryptoError::InvalidFormat("aes-gcm nonce must be 12 bytes".into()))?;
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError::DecryptionFailed)?;
    let pt = cipher
        .decrypt(
            &AesNonce::from(nonce_arr),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(Zeroizing::new(pt))
}

/// `AES-256-GCM-SIV` misuse-resistant AEAD encrypt (`nonce(12B) || ct_and_tag`).
pub fn aes256_gcm_siv_encrypt(key: &[u8; 32], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher =
        Aes256GcmSiv::new_from_slice(key).map_err(|e| CryptoError::Encryption(e.to_string()))?;
    let nonce_bytes = random_bytes::<AES_GCM_NONCE_LEN>()?;
    let ct = cipher
        .encrypt(
            &aes_gcm_siv::Nonce::from(nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| CryptoError::Encryption(e.to_string()))?;
    let mut out = Vec::with_capacity(AES_GCM_NONCE_LEN + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// `AES-256-GCM-SIV` decrypt (`nonce(12B) || ct_and_tag`).
pub fn aes256_gcm_siv_decrypt(
    key: &[u8; 32],
    data: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if data.len() < AES_GCM_NONCE_LEN + 16 {
        return Err(CryptoError::DecryptionFailed);
    }
    let nonce_arr: [u8; AES_GCM_NONCE_LEN] = data[..AES_GCM_NONCE_LEN]
        .try_into()
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let cipher = Aes256GcmSiv::new_from_slice(key).map_err(|_| CryptoError::DecryptionFailed)?;
    let pt = cipher
        .decrypt(
            &aes_gcm_siv::Nonce::from(nonce_arr),
            Payload {
                msg: &data[AES_GCM_NONCE_LEN..],
                aad,
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(Zeroizing::new(pt))
}

/// Centralized HKDF-SHA3-256 context + AEAD AAD registry (`Doc 15`) preventing domain collisions.
pub mod domains {
    pub const CTX_WEBSITE: &[u8] = b"website";
    pub const AAD_WEBSITE: &[u8] = b"passwords:website:3";

    pub const CTX_USERNAME: &[u8] = b"username";
    pub const AAD_USERNAME: &[u8] = b"passwords:username:3";

    pub const CTX_PASSWORD: &[u8] = b"password";
    pub const AAD_PASSWORD: &[u8] = b"passwords:password:3";

    pub const CTX_NOTES: &[u8] = b"notes";
    pub const AAD_NOTES: &[u8] = b"passwords:notes:3";

    pub const CTX_TWOFA: &[u8] = b"twofa";
    pub const AAD_TWOFA_SECRET: &[u8] = b"settings:twofa_secret_key:3";

    pub const CTX_BEHAVIORAL: &[u8] = b"behavioral_profile";
    pub const AAD_BEHAVIORAL: &[u8] = b"settings:behavioral_profile_v1";

    pub const CTX_PASSWORD_TOTP: &[u8] = b"password_totp";
    pub const AAD_PASSWORD_TOTP: &[u8] = b"passwords:totp_secret:3";

    pub const CTX_PASSWORD_HISTORY: &[u8] = b"password_history";
    pub const CTX_AUDIT_CHAIN: &[u8] = b"audit_chain";
    pub const CTX_VAULT_FILE: &[u8] = b"vault_file_chunk";
    pub const CTX_HARDWARE_UNLOCK: &[u8] = b"vault_keys_hw_slot";
    pub const CTX_SHAMIR_MAC: &[u8] = b"shamir_share_mac";
    pub const CTX_SSH_AGENT_META: &[u8] = b"ssh_agent_meta";
    pub const CTX_VAULT_CARDS: &[u8] = b"vault_cards";
    pub const CTX_VAULT_IDENTITY: &[u8] = b"vault_identity";
    pub const CTX_CUSTOM_FIELDS: &[u8] = b"custom_fields";
}

#[cfg(test)]
mod domain_tests {
    use std::collections::HashSet;

    use super::domains::*;

    #[test]
    fn registered_crypto_contexts_and_aads_never_collide() {
        let contexts = [
            CTX_WEBSITE,
            CTX_USERNAME,
            CTX_PASSWORD,
            CTX_NOTES,
            CTX_TWOFA,
            CTX_BEHAVIORAL,
            CTX_PASSWORD_TOTP,
            CTX_PASSWORD_HISTORY,
            CTX_AUDIT_CHAIN,
            CTX_VAULT_FILE,
            CTX_HARDWARE_UNLOCK,
            CTX_SHAMIR_MAC,
            CTX_SSH_AGENT_META,
            CTX_VAULT_CARDS,
            CTX_VAULT_IDENTITY,
            CTX_CUSTOM_FIELDS,
        ];
        let unique_ctx: HashSet<&[u8]> = contexts.into_iter().collect();
        assert_eq!(unique_ctx.len(), 16);

        let aads = [
            AAD_WEBSITE,
            AAD_USERNAME,
            AAD_PASSWORD,
            AAD_NOTES,
            AAD_TWOFA_SECRET,
            AAD_BEHAVIORAL,
            AAD_PASSWORD_TOTP,
        ];
        let unique_aad: HashSet<&[u8]> = aads.into_iter().collect();
        assert_eq!(unique_aad.len(), 7);
    }
}
