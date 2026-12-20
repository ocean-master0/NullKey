//! Chunked stream cipher (`NKFILE1`) for `Doc 22` Encrypted Document & SSH Key Locker.
//!
//! Format:
//! - 16-byte header: `b"NKFILE1\0"` (8B) || `chunk_size_u32_le` (4B) || `flags_u32_le` (4B, must be 0)
//! - Sequence of framed chunks (`idx = 0, 1, ...`):
//!   `[nonce: 24B][ct_len_u32_le: 4B][XChaCha20-Poly1305 ciphertext + 16B tag]`
//! - Every chunk authenticates `AAD = format!("file:{file_id}:chunk:{idx}:final:{is_final}")`,
//!   preventing chunk reordering, silent middle deletion, or EOF truncation attacks.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::aead::domains::CTX_VAULT_FILE;
use crate::error::{CryptoError, Result};
use crate::kdf::hkdf_sha3_256;
use crate::memlock::random_bytes;

pub const NKFILE_MAGIC: &[u8; 8] = b"NKFILE1\0";
pub const NKFILE_HEADER_LEN: usize = 16;
pub const DEFAULT_FILE_CHUNK_SIZE: usize = 64 * 1024;
pub const MAX_FILE_CHUNK_SIZE: usize = 1024 * 1024;
const XCHACHA_NONCE_LEN: usize = 24;
const AEAD_TAG_LEN: usize = 16;

/// Derives the per-file symmetric encryption key from `vault_dek`.
pub fn derive_vault_file_key(vault_dek: &[u8; 32], file_id: &str) -> Result<Zeroizing<[u8; 32]>> {
    let mut info = Vec::with_capacity(CTX_VAULT_FILE.len() + 1 + file_id.len());
    info.extend_from_slice(CTX_VAULT_FILE);
    info.push(b':');
    info.extend_from_slice(file_id.as_bytes());
    hkdf_sha3_256(vault_dek, None, &info)
}

/// Formats the 16-byte `NKFILE1` header.
pub fn encode_nkfile_header(chunk_size: u32) -> [u8; NKFILE_HEADER_LEN] {
    assert!(
        chunk_size > 0 && (chunk_size as usize) <= MAX_FILE_CHUNK_SIZE,
        "NKFILE1 chunk_size must be in 1..={MAX_FILE_CHUNK_SIZE} (got {chunk_size})"
    );
    let mut hdr = [0u8; NKFILE_HEADER_LEN];
    hdr[..8].copy_from_slice(NKFILE_MAGIC);
    hdr[8..12].copy_from_slice(&chunk_size.to_le_bytes());
    hdr[12..16].copy_from_slice(&0u32.to_le_bytes());
    hdr
}

/// Validates and parses the 16-byte `NKFILE1` header, returning `chunk_size`.
pub fn decode_nkfile_header(header: &[u8]) -> Result<usize> {
    if header.len() != NKFILE_HEADER_LEN || &header[..8] != NKFILE_MAGIC {
        return Err(CryptoError::InvalidFormat(
            "invalid NKFILE1 header magic".into(),
        ));
    }
    let chunk_size = u32::from_le_bytes([header[8], header[9], header[10], header[11]]) as usize;
    let flags = u32::from_le_bytes([header[12], header[13], header[14], header[15]]);
    if flags != 0 || chunk_size == 0 || chunk_size > MAX_FILE_CHUNK_SIZE {
        return Err(CryptoError::InvalidFormat(
            "unsupported NKFILE1 parameters".into(),
        ));
    }
    Ok(chunk_size)
}

/// Builds deterministic AAD binding `file_id`, `chunk_idx`, and `is_final` (`0` or `1`).
pub fn chunk_aad(file_id: &str, chunk_idx: u64, is_final: bool) -> String {
    let fin = u8::from(is_final);
    format!("file:{file_id}:chunk:{chunk_idx}:final:{fin}")
}

/// Encrypts a single plaintext chunk and returns `[nonce(24B)][ct_len_le(4B)][ciphertext]`.
pub fn seal_file_chunk(
    file_key: &[u8; 32],
    file_id: &str,
    chunk_idx: u64,
    is_final: bool,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(file_key)
        .map_err(|e| CryptoError::Encryption(e.to_string()))?;
    let nonce_bytes = random_bytes::<XCHACHA_NONCE_LEN>()?;
    let nonce = XNonce::from(nonce_bytes);
    let aad = chunk_aad(file_id, chunk_idx, is_final);

    let ct = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|e| CryptoError::Encryption(e.to_string()))?;

    let ct_len = u32::try_from(ct.len())
        .map_err(|_| CryptoError::InvalidFormat("chunk ciphertext too large".into()))?;
    let mut framed = Vec::with_capacity(XCHACHA_NONCE_LEN + 4 + ct.len());
    framed.extend_from_slice(&nonce_bytes);
    framed.extend_from_slice(&ct_len.to_le_bytes());
    framed.extend_from_slice(&ct);
    Ok(framed)
}

/// Decrypts a framed chunk payload (`nonce + ct`) verifying index & final flag AAD.
pub fn open_file_chunk(
    file_key: &[u8; 32],
    file_id: &str,
    chunk_idx: u64,
    is_final: bool,
    nonce_bytes: &[u8; XCHACHA_NONCE_LEN],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if ciphertext.len() < AEAD_TAG_LEN {
        return Err(CryptoError::DecryptionFailed);
    }
    let cipher =
        XChaCha20Poly1305::new_from_slice(file_key).map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce = XNonce::from(*nonce_bytes);
    let aad = chunk_aad(file_id, chunk_idx, is_final);
    let pt = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CryptoError::DecryptionFailed)?;
    Ok(Zeroizing::new(pt))
}
