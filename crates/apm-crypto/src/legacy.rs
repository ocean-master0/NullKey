//! Read-only compatibility decoders for Python V1 vault artifacts:
//! - `0x01` AES-256-GCM password & file formats
//! - `0x02` HKDF-SHA256 domain-separated field format (randomized & deterministic)
//! - Legacy Python Fernet (`gAAAA...` / `Z0FBQUFB...`)
//! - Legacy Master Password verifiers (Argon2id PHC + PBKDF2-SHA256 32/48/64-byte hashes)

use aes::cipher::{BlockModeDecrypt, KeyIvInit, block_padding::Pkcs7};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE},
};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::aead::aes256_gcm_decrypt;
use crate::error::{CryptoError, Result};
use crate::kdf::{derive_v1_pbkdf2_key, expand_v1_hkdf_sha256, verify_argon2_phc};
use crate::memlock::constant_time_eq;

pub const V1_AES256_VERSION_BYTE: u8 = 0x01;
pub const V1_FIELD_VERSION_BYTE: u8 = 0x02;
const V1_NONCE_LEN: usize = 12;

type Aes128CbcDec = cbc::Decryptor<aes::Aes128>;
type HmacSha256 = Hmac<Sha256>;

/// Python `derive_field_key(master_key, context)` exact equivalent.
pub fn derive_v1_field_key(master_key: &[u8; 32], context: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut info = Vec::with_capacity(6 + context.len());
    info.extend_from_slice(b"field/");
    info.extend_from_slice(context);
    expand_v1_hkdf_sha256(master_key, &info)
}

/// Decrypt a Python `Fernet` token (`gAAAA...`) given the 32-byte raw master key.
pub fn decrypt_fernet_token(token: &[u8], raw_key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
    let token_str = std::str::from_utf8(token).map_err(|_| CryptoError::DecryptionFailed)?;
    let decoded = URL_SAFE
        .decode(token_str.trim())
        .map_err(|_| CryptoError::DecryptionFailed)?;

    if decoded.len() < 73 || decoded[0] != 0x80 {
        return Err(CryptoError::DecryptionFailed);
    }

    let mac_offset = decoded.len() - 32;
    let body = &decoded[..mac_offset];
    let provided_hmac = &decoded[mac_offset..];

    let signing_key = &raw_key[..16];
    let encryption_key: &[u8; 16] = raw_key[16..32]
        .try_into()
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let mut mac = <HmacSha256 as KeyInit>::new_from_slice(signing_key)
        .map_err(|_| CryptoError::DecryptionFailed)?;
    mac.update(body);
    mac.verify_slice(provided_hmac)
        .map_err(|_| CryptoError::DecryptionFailed)?;

    let iv: &[u8; 16] = decoded[9..25]
        .try_into()
        .map_err(|_| CryptoError::DecryptionFailed)?;
    let ciphertext = &decoded[25..mac_offset];
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(CryptoError::DecryptionFailed);
    }

    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let pt = Aes128CbcDec::new(encryption_key.into(), iv.into())
        .decrypt_padded::<Pkcs7>(buf.as_mut())
        .map_err(|_| CryptoError::DecryptionFailed)?;

    Ok(Zeroizing::new(pt.to_vec()))
}

/// Decrypt a V1 password blob (`0x01` AES-256-GCM or legacy Fernet `gAAAA...`).
pub fn decrypt_v1_password_bytes(
    encrypted: &[u8],
    master_key: &[u8; 32],
) -> Result<Zeroizing<String>> {
    if encrypted.first() == Some(&V1_AES256_VERSION_BYTE) {
        if encrypted.len() < 1 + V1_NONCE_LEN + 16 {
            return Err(CryptoError::DecryptionFailed);
        }
        let nonce = &encrypted[1..1 + V1_NONCE_LEN];
        let ct = &encrypted[1 + V1_NONCE_LEN..];
        let pt = aes256_gcm_decrypt(master_key, nonce, ct, b"")?;
        let text = String::from_utf8(pt.to_vec()).map_err(|_| CryptoError::DecryptionFailed)?;
        return Ok(Zeroizing::new(text));
    }

    let pt = decrypt_fernet_token(encrypted, master_key)?;
    let text = String::from_utf8(pt.to_vec()).map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(Zeroizing::new(text))
}

/// Python `decode_password(value)` + `decrypt_password(...)` exact equivalent.
pub fn decrypt_v1_password_from_storage(
    stored: &str,
    master_key: &[u8; 32],
) -> Result<Zeroizing<String>> {
    if stored.starts_with("gAAAA") {
        return decrypt_v1_password_bytes(stored.as_bytes(), master_key);
    }
    let bytes = match STANDARD.decode(stored) {
        Ok(b) => b,
        Err(_) => stored.as_bytes().to_vec(),
    };
    decrypt_v1_password_bytes(&bytes, master_key)
}

/// Decrypt a V1 `0x02` field (`encrypt_field` / `encrypt_field_deterministic`).
pub fn decrypt_v2_field(
    encrypted: &[u8],
    master_key: &[u8; 32],
    context: &[u8],
) -> Result<Zeroizing<String>> {
    if encrypted.len() < 1 + V1_NONCE_LEN + 16 || encrypted[0] != V1_FIELD_VERSION_BYTE {
        return Err(CryptoError::InvalidFormat(
            "expected v2 field format (0x02)".into(),
        ));
    }
    let field_key = derive_v1_field_key(master_key, context)?;
    let nonce = &encrypted[1..1 + V1_NONCE_LEN];
    let ct = &encrypted[1 + V1_NONCE_LEN..];
    let pt = aes256_gcm_decrypt(&field_key, nonce, ct, context)?;
    let text = String::from_utf8(pt.to_vec()).map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(Zeroizing::new(text))
}

/// Represents a stored V1 field value: decrypted encrypted blob or legacy plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V1FieldValue {
    Plaintext(String),
    WasPlaintext(String),
}

/// Decrypt a V1 stored field (`passwords.website`, `username`, `notes`, `secure_notes.title`).
pub fn decrypt_v1_field_from_storage(
    stored: &str,
    master_key: &[u8; 32],
    context: &[u8],
) -> Result<V1FieldValue> {
    if let Ok(raw) = STANDARD.decode(stored)
        && raw.first() == Some(&V1_FIELD_VERSION_BYTE)
        && raw.len() >= 1 + V1_NONCE_LEN + 16
    {
        let pt = decrypt_v2_field(&raw, master_key, context)?;
        return Ok(V1FieldValue::Plaintext(pt.to_string()));
    }
    Ok(V1FieldValue::WasPlaintext(stored.to_owned()))
}

/// Decrypt a V1 stored secure-note content supporting `0x02`, `0x01`, Fernet (`gAAAA`/`Z0FBQUFB`),
/// and legacy plaintext (`AUD-012` fail-closed).
pub fn decrypt_v1_note_content_from_storage(
    stored: &str,
    master_key: &[u8; 32],
) -> Result<V1FieldValue> {
    if stored.is_empty() {
        return Ok(V1FieldValue::WasPlaintext(String::new()));
    }
    let decoded = STANDARD.decode(stored).ok();
    if let Some(ref raw) = decoded {
        if raw.first() == Some(&V1_FIELD_VERSION_BYTE) && raw.len() >= 1 + V1_NONCE_LEN + 16 {
            let pt = decrypt_v2_field(raw, master_key, b"note-content")?;
            return Ok(V1FieldValue::Plaintext(pt.to_string()));
        }
        if raw.first() == Some(&V1_AES256_VERSION_BYTE) && raw.len() >= 1 + V1_NONCE_LEN + 16 {
            let pt = decrypt_v1_password_bytes(raw, master_key)?;
            return Ok(V1FieldValue::Plaintext(pt.to_string()));
        }
        if raw.starts_with(b"gAAAA") {
            let pt = decrypt_fernet_token(raw, master_key)?;
            let s = String::from_utf8(pt.to_vec()).map_err(|_| CryptoError::DecryptionFailed)?;
            return Ok(V1FieldValue::Plaintext(s));
        }
    }
    if stored.starts_with("gAAAA") {
        let pt = decrypt_fernet_token(stored.as_bytes(), master_key)?;
        let s = String::from_utf8(pt.to_vec()).map_err(|_| CryptoError::DecryptionFailed)?;
        return Ok(V1FieldValue::Plaintext(s));
    }
    if stored.starts_with("Z0FBQUFB") {
        let cleaned: String = stored.chars().filter(|c| !c.is_whitespace()).collect();
        let outer = STANDARD
            .decode(&cleaned)
            .or_else(|_| STANDARD_NO_PAD.decode(cleaned.trim_end_matches('=')))
            .map_err(|_| CryptoError::DecryptionFailed)?;
        let pt = decrypt_fernet_token(&outer, master_key)?;
        let s = String::from_utf8(pt.to_vec()).map_err(|_| CryptoError::DecryptionFailed)?;
        return Ok(V1FieldValue::Plaintext(s));
    }
    Ok(V1FieldValue::WasPlaintext(stored.to_owned()))
}

/// Decrypt a V1 encrypted export file (`0x01 || salt(16B) || nonce(12B) || AES-256-GCM` or legacy `salt(16B) || Fernet`).
pub fn decrypt_v1_file(
    encrypted_data: &[u8],
    password: &str,
    pbkdf2_iterations: u32,
) -> Result<Zeroizing<String>> {
    if encrypted_data.len() < 17 {
        return Err(CryptoError::InvalidFormat(
            "encrypted file too short".into(),
        ));
    }
    if encrypted_data[0] == V1_AES256_VERSION_BYTE {
        if encrypted_data.len() >= 1 + 16 + V1_NONCE_LEN + 16 {
            let salt = &encrypted_data[1..17];
            let nonce = &encrypted_data[17..17 + V1_NONCE_LEN];
            let ct = &encrypted_data[17 + V1_NONCE_LEN..];
            let key = derive_v1_pbkdf2_key(password, salt, pbkdf2_iterations, b"vault")?;
            if let Ok(pt) = aes256_gcm_decrypt(&key, nonce, ct, b"") {
                let s =
                    String::from_utf8(pt.to_vec()).map_err(|_| CryptoError::DecryptionFailed)?;
                return Ok(Zeroizing::new(s));
            }
        }
        // If AES-256-GCM did not match, check whether this is a legacy Fernet export whose random
        // salt happened to start with `0x01` (~1/256 files; `BUG-015`).
        if !(encrypted_data.len() >= 116 && &encrypted_data[16..21] == b"gAAAA") {
            return Err(CryptoError::DecryptionFailed);
        }
    }

    let salt = &encrypted_data[..16];
    let fernet_token = &encrypted_data[16..];
    let key = derive_v1_pbkdf2_key(password, salt, pbkdf2_iterations, b"vault")?;
    let pt = decrypt_fernet_token(fernet_token, &key)?;
    let s = String::from_utf8(pt.to_vec()).map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(Zeroizing::new(s))
}

/// Verify a master password against Python V1 `master_auth` bytes (Argon2id PHC or legacy PBKDF2-SHA256).
pub fn verify_v1_master_password(
    password: &str,
    stored_hash: &[u8],
    salt: &[u8],
    pbkdf2_iterations: u32,
) -> Result<bool> {
    if stored_hash.starts_with(b"$argon2id$")
        || stored_hash.starts_with(b"$argon2i$")
        || stored_hash.starts_with(b"$argon2d$")
    {
        let phc = std::str::from_utf8(stored_hash)
            .map_err(|_| CryptoError::InvalidFormat("invalid utf8 in argon2 hash".into()))?;
        return Ok(verify_argon2_phc(password, phc));
    }

    let hash_only = match stored_hash.len() {
        32 => stored_hash,
        48 => &stored_hash[16..],
        64 => &stored_hash[32..],
        other => {
            return Err(CryptoError::InvalidFormat(format!(
                "invalid legacy hash length: {other}"
            )));
        }
    };
    if salt.is_empty() {
        return Err(CryptoError::InvalidFormat(
            "salt required for legacy PBKDF2 verification".into(),
        ));
    }

    let key = derive_v1_pbkdf2_key(password, salt, pbkdf2_iterations, b"vault")?;
    let fernet_key_b64 = URL_SAFE.encode(*key);
    let digest = Sha256::digest(fernet_key_b64.as_bytes());
    Ok(constant_time_eq(&digest, hash_only))
}
