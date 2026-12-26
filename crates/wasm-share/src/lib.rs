//! Browser-side E2EE share encryptor/decryptor compiled to both host `rlib` and `wasm32-unknown-unknown`.

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::Hmac;
use pbkdf2::pbkdf2;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Default PBKDF2-HMAC-SHA256 iterations matching V1 `SHARING_PBKDF2_ITERATIONS`.
pub const DEFAULT_SHARE_PBKDF2_ITERATIONS: u32 = 600_000;
/// Upper bound on PBKDF2 iterations to prevent browser/WASM CPU DoS (`BUG-029`).
pub const MAX_SHARE_PBKDF2_ITERATIONS: u32 = 5_000_000;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const MIN_CIPHERTEXT_LEN: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareCryptoError {
    InvalidBase64,
    InvalidFormat,
    InvalidIterations,
    KeyDerivationFailed,
    EncryptionFailed,
    DecryptionFailed,
    InvalidUtf8,
}

impl core::fmt::Display for ShareCryptoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidBase64 => write!(f, "invalid base64 share payload"),
            Self::InvalidFormat => write!(f, "invalid share blob format"),
            Self::InvalidIterations => write!(f, "pbkdf2 iterations must be >= 1"),
            Self::KeyDerivationFailed => write!(f, "key derivation failed"),
            Self::EncryptionFailed => write!(f, "share encryption failed"),
            Self::DecryptionFailed => write!(f, "share decryption failed"),
            Self::InvalidUtf8 => write!(f, "decrypted share payload is not valid UTF-8"),
        }
    }
}

impl std::error::Error for ShareCryptoError {}

/// Derive a 32-byte AES-256-GCM key using PBKDF2-HMAC-SHA256.
fn derive_share_aes_key(
    fragment_key: &str,
    salt: &[u8],
    iterations: u32,
) -> Result<Zeroizing<[u8; 32]>, ShareCryptoError> {
    if iterations == 0 || iterations > MAX_SHARE_PBKDF2_ITERATIONS || fragment_key.is_empty() {
        return Err(ShareCryptoError::InvalidIterations);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::<Hmac<Sha256>>(fragment_key.as_bytes(), salt, iterations, &mut *key)
        .map_err(|_| ShareCryptoError::KeyDerivationFailed)?;
    Ok(key)
}

/// Encrypt share plaintext as base64(`salt(16B) || nonce(12B) || aes256gcm_ct`).
pub fn encrypt_share_blob(
    plaintext: &str,
    fragment_key: &str,
    salt: &[u8; SALT_LEN],
    nonce: &[u8; NONCE_LEN],
    iterations: u32,
) -> Result<String, ShareCryptoError> {
    let aes_key = derive_share_aes_key(fragment_key, salt, iterations)?;
    let cipher = Aes256Gcm::new((&*aes_key).into());
    let ct = cipher
        .encrypt(&Nonce::from(*nonce), plaintext.as_bytes())
        .map_err(|_| ShareCryptoError::EncryptionFailed)?;

    let mut combined = Zeroizing::new(Vec::with_capacity(SALT_LEN + NONCE_LEN + ct.len()));
    combined.extend_from_slice(salt);
    combined.extend_from_slice(nonce);
    combined.extend_from_slice(&ct);
    Ok(STANDARD.encode(&*combined))
}

const MAX_ENCRYPTED_B64_BYTES: usize = 8 * 1024 * 1024;
const MAX_FRAGMENT_KEY_BYTES: usize = 1024;

/// Decrypt base64(`salt(16B) || nonce(12B) || aes256gcm_ct`) using the URL `#fragment` key.
pub fn decrypt_share_blob(
    encrypted_b64: &str,
    fragment_key: &str,
    iterations: u32,
) -> Result<Zeroizing<String>, ShareCryptoError> {
    let trimmed = encrypted_b64.trim();
    if trimmed.len() > MAX_ENCRYPTED_B64_BYTES || fragment_key.len() > MAX_FRAGMENT_KEY_BYTES {
        return Err(ShareCryptoError::InvalidFormat);
    }
    let raw = STANDARD
        .decode(trimmed)
        .map_err(|_| ShareCryptoError::InvalidBase64)?;
    if raw.len() < SALT_LEN + NONCE_LEN + MIN_CIPHERTEXT_LEN {
        return Err(ShareCryptoError::InvalidFormat);
    }

    let salt = &raw[..SALT_LEN];
    let nonce_bytes: [u8; NONCE_LEN] = raw[SALT_LEN..SALT_LEN + NONCE_LEN]
        .try_into()
        .map_err(|_| ShareCryptoError::InvalidFormat)?;
    let ct = &raw[SALT_LEN + NONCE_LEN..];

    let aes_key = derive_share_aes_key(fragment_key, salt, iterations)?;
    let cipher = Aes256Gcm::new((&*aes_key).into());
    let pt_bytes = Zeroizing::new(
        cipher
            .decrypt(&Nonce::from(nonce_bytes), ct)
            .map_err(|_| ShareCryptoError::DecryptionFailed)?,
    );
    let text = core::str::from_utf8(pt_bytes.as_slice())
        .map_err(|_| ShareCryptoError::InvalidUtf8)?
        .to_owned();
    Ok(Zeroizing::new(text))
}

#[cfg(target_arch = "wasm32")]
#[allow(unsafe_code)]
mod wasm_abi {
    use core::{ptr, slice};
    use zeroize::Zeroize;

    use super::decrypt_share_blob;

    #[unsafe(no_mangle)]
    pub extern "C" fn wasm_alloc(len: usize) -> *mut u8 {
        if len == 0 {
            return ptr::null_mut();
        }
        let mut buf = vec![0u8; len].into_boxed_slice();
        let ptr = buf.as_mut_ptr();
        core::mem::forget(buf);
        ptr
    }

    /// # Safety
    /// Caller must pass a `(ptr, len)` pair originally returned by `wasm_alloc` or `wasm_decrypt_share`.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn wasm_free(ptr: *mut u8, len: usize) {
        if ptr.is_null() || len == 0 {
            return;
        }
        // SAFETY: `ptr..ptr+len` was allocated by `Box<[u8]>` via `wasm_alloc` / `into_boxed_slice`.
        let mut boxed = unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(ptr, len)) };
        boxed.zeroize();
    }

    /// # Safety
    /// Pointers `blob_ptr..+blob_len`, `key_ptr..+key_len`, and `out_len_ptr` must be valid WASM linear memory.
    #[unsafe(no_mangle)]
    pub unsafe extern "C" fn wasm_decrypt_share(
        blob_ptr: *const u8,
        blob_len: usize,
        key_ptr: *const u8,
        key_len: usize,
        iterations: u32,
        out_len_ptr: *mut u32,
    ) -> *mut u8 {
        if blob_ptr.is_null()
            || key_ptr.is_null()
            || out_len_ptr.is_null()
            || blob_len > super::MAX_ENCRYPTED_B64_BYTES
            || key_len > super::MAX_FRAGMENT_KEY_BYTES
            || blob_len > isize::MAX as usize
            || key_len > isize::MAX as usize
        {
            return ptr::null_mut();
        }
        // SAFETY: Validated non-null pointers for caller-allocated linear memory ranges.
        let blob_bytes = unsafe { slice::from_raw_parts(blob_ptr, blob_len) };
        let key_bytes = unsafe { slice::from_raw_parts(key_ptr, key_len) };
        let Ok(blob_str) = core::str::from_utf8(blob_bytes) else {
            return ptr::null_mut();
        };
        let Ok(key_str) = core::str::from_utf8(key_bytes) else {
            return ptr::null_mut();
        };
        let Ok(plaintext) = decrypt_share_blob(blob_str, key_str, iterations) else {
            return ptr::null_mut();
        };

        let Ok(len) = u32::try_from(plaintext.len()) else {
            return ptr::null_mut();
        };
        let pt_bytes = plaintext.as_bytes().to_vec().into_boxed_slice();
        let ptr = Box::into_raw(pt_bytes) as *mut u8;
        // SAFETY: Caller passed a valid writable 4-byte buffer pointer in linear memory; write_unaligned
        // avoids UB if `out_len_ptr` came from `wasm_alloc(4)` (`align = 1`; `BUG-029`).
        unsafe {
            ptr::write_unaligned(out_len_ptr, len);
        }
        ptr
    }
}
