//! Fixed-stride random-access chunked AEAD format (`NKFILE2`) for `Spec 34` Quantum Safe.
//!
//! Format:
//! - 48-byte header:
//!   - `magic` (`[u8; 8]`): `b"NKFILE2\0"`
//!   - `version` (`u16 LE`): `2`
//!   - `flags` (`u16 LE`): `0` (reserved)
//!   - `chunk_size` (`u32 LE`): `65_536` (64 KiB) or `1_048_576` (1 MiB) (up to `MAX_NKFILE2_CHUNK_SIZE`)
//!   - `plain_size` (`u64 LE`): exact plaintext byte length
//!   - `base_nonce` (`[u8; 24]`): random CSPRNG 24-byte nonce prefix per file
//! - Chunk `i` (`0..total_chunks`):
//!   - `nonce_i = base_nonce XOR (i as u64 LE placed in bytes 16..24)` (unique per chunk)
//!   - `stored_stride = chunk_size + 16` (final chunk is `final_plain_len + 16`)
//!   - `AAD = "nksafe2:{safe_id}:{entry_id}:chunk:{i}:final:{0|1}:size:{plain_size}"`
//!
//! Because every chunk sits at a deterministic disk offset (`48 + i * (chunk_size + 16)`),
//! HTTP `Range: bytes=start-end` video/audio seeking decrypts only the touched chunks in `O(1)`.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::kdf::hkdf_sha3_256;
use crate::memlock::random_bytes;

pub const NKFILE2_MAGIC: &[u8; 8] = b"NKFILE2\0";
pub const NKFILE2_VERSION: u16 = 2;
pub const NKFILE2_HEADER_LEN: usize = 48;
pub const NKFILE2_NONCE_LEN: usize = 24;
pub const NKFILE2_TAG_LEN: usize = 16;
pub const NKFILE2_SMALL_CHUNK_SIZE: u32 = 64 * 1024; // 64 KiB (<= 4 MiB files)
pub const NKFILE2_LARGE_CHUNK_SIZE: u32 = 1024 * 1024; // 1 MiB (> 4 MiB files)
pub const NKFILE2_LARGE_THRESHOLD_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_NKFILE2_CHUNK_SIZE: u32 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NkFile2Header {
    pub version: u16,
    pub flags: u16,
    pub chunk_size: u32,
    pub plain_size: u64,
    pub base_nonce: [u8; NKFILE2_NONCE_LEN],
}

impl NkFile2Header {
    pub fn new(plain_size: u64) -> Result<Self> {
        let chunk_size = if plain_size > NKFILE2_LARGE_THRESHOLD_BYTES {
            NKFILE2_LARGE_CHUNK_SIZE
        } else {
            NKFILE2_SMALL_CHUNK_SIZE
        };
        Self::with_chunk_size(plain_size, chunk_size)
    }

    pub fn with_chunk_size(plain_size: u64, chunk_size: u32) -> Result<Self> {
        if chunk_size == 0 || chunk_size > MAX_NKFILE2_CHUNK_SIZE {
            return Err(CryptoError::InvalidFormat(
                "NKFILE2 chunk_size out of allowed bounds".into(),
            ));
        }
        Ok(Self {
            version: NKFILE2_VERSION,
            flags: 0,
            chunk_size,
            plain_size,
            base_nonce: random_bytes::<NKFILE2_NONCE_LEN>()?,
        })
    }

    pub fn encode(&self) -> [u8; NKFILE2_HEADER_LEN] {
        let mut out = [0u8; NKFILE2_HEADER_LEN];
        out[0..8].copy_from_slice(NKFILE2_MAGIC);
        out[8..10].copy_from_slice(&self.version.to_le_bytes());
        out[10..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.chunk_size.to_le_bytes());
        out[16..24].copy_from_slice(&self.plain_size.to_le_bytes());
        out[24..48].copy_from_slice(&self.base_nonce);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != NKFILE2_HEADER_LEN || &bytes[0..8] != NKFILE2_MAGIC {
            return Err(CryptoError::InvalidFormat(
                "invalid NKFILE2 header magic".into(),
            ));
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        let flags = u16::from_le_bytes([bytes[10], bytes[11]]);
        let chunk_size = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let plain_size = u64::from_le_bytes(bytes[16..24].try_into().expect("8 bytes"));
        let base_nonce: [u8; NKFILE2_NONCE_LEN] = bytes[24..48].try_into().expect("24 bytes");
        if version != NKFILE2_VERSION
            || flags != 0
            || chunk_size == 0
            || chunk_size > MAX_NKFILE2_CHUNK_SIZE
        {
            return Err(CryptoError::InvalidFormat(
                "unsupported NKFILE2 header parameters".into(),
            ));
        }
        Ok(Self {
            version,
            flags,
            chunk_size,
            plain_size,
            base_nonce,
        })
    }

    pub fn total_chunks(&self) -> u64 {
        if self.plain_size == 0 {
            return 0;
        }
        self.plain_size.div_ceil(u64::from(self.chunk_size))
    }

    /// Disk byte offset where chunk `chunk_idx` begins.
    pub fn chunk_disk_offset(&self, chunk_idx: u64) -> Option<u64> {
        let stride = u64::from(self.chunk_size).checked_add(NKFILE2_TAG_LEN as u64)?;
        let rel = chunk_idx.checked_mul(stride)?;
        (NKFILE2_HEADER_LEN as u64).checked_add(rel)
    }

    /// Exact expected plaintext length for chunk `chunk_idx`.
    pub fn chunk_plain_len(&self, chunk_idx: u64) -> Option<usize> {
        let total = self.total_chunks();
        if chunk_idx >= total {
            return None;
        }
        let cs = u64::from(self.chunk_size);
        let start = chunk_idx.checked_mul(cs)?;
        let remaining = self.plain_size.checked_sub(start)?;
        usize::try_from(remaining.min(cs)).ok()
    }

    /// Exact expected ciphertext+tag byte length stored on disk for chunk `chunk_idx`.
    pub fn chunk_cipher_len(&self, chunk_idx: u64) -> Option<usize> {
        self.chunk_plain_len(chunk_idx)?
            .checked_add(NKFILE2_TAG_LEN)
    }

    /// Total expected `.nkblob` size on disk (excluding optional padding trailer).
    pub fn expected_blob_size(&self) -> Option<u64> {
        let total = self.total_chunks();
        let tags = total.checked_mul(NKFILE2_TAG_LEN as u64)?;
        (NKFILE2_HEADER_LEN as u64)
            .checked_add(self.plain_size)?
            .checked_add(tags)
    }
}

/// Derives domain-separated per-file symmetric encryption key from `safe_master_key`.
pub fn derive_safe_file_key(
    safe_master_key: &[u8; 32],
    safe_id: &str,
    entry_id: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    let info = format!("nullkey/nksafe/v1/file:{safe_id}:{entry_id}");
    hkdf_sha3_256(safe_master_key, None, info.as_bytes())
}

/// Derives domain-separated manifest encryption key from `safe_master_key`.
pub fn derive_safe_manifest_key(
    safe_master_key: &[u8; 32],
    safe_id: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    let info = format!("nullkey/nksafe/v1/manifest:{safe_id}");
    hkdf_sha3_256(safe_master_key, None, info.as_bytes())
}

/// Deterministic unique per-chunk nonce: `base_nonce XOR (chunk_idx LE in bytes 16..24)`.
pub fn nkfile2_chunk_nonce(base_nonce: &[u8; NKFILE2_NONCE_LEN], chunk_idx: u64) -> XNonce {
    let mut nonce = *base_nonce;
    let idx_bytes = chunk_idx.to_le_bytes();
    for i in 0..8 {
        nonce[16 + i] ^= idx_bytes[i];
    }
    XNonce::from(nonce)
}

/// Deterministic AAD binding `safe_id`, `entry_id`, `chunk_idx`, `is_final`, and `plain_size`.
pub fn nkfile2_chunk_aad(
    safe_id: &str,
    entry_id: &str,
    chunk_idx: u64,
    is_final: bool,
    plain_size: u64,
) -> String {
    let fin = u8::from(is_final);
    format!("nksafe2:{safe_id}:{entry_id}:chunk:{chunk_idx}:final:{fin}:size:{plain_size}")
}

/// Encrypts a single `NKFILE2` chunk and returns `ciphertext || 16B Poly1305 tag`.
pub fn seal_nkfile2_chunk(
    file_key: &[u8; 32],
    header: &NkFile2Header,
    safe_id: &str,
    entry_id: &str,
    chunk_idx: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let total = header.total_chunks();
    if chunk_idx >= total {
        return Err(CryptoError::InvalidFormat(
            "NKFILE2 chunk index out of range".into(),
        ));
    }
    let expected_len = header
        .chunk_plain_len(chunk_idx)
        .ok_or_else(|| CryptoError::InvalidFormat("NKFILE2 chunk length overflow".into()))?;
    if plaintext.len() != expected_len {
        return Err(CryptoError::InvalidFormat(
            "NKFILE2 chunk plaintext length mismatch".into(),
        ));
    }
    let is_final = chunk_idx + 1 == total;
    let cipher = XChaCha20Poly1305::new_from_slice(file_key)
        .map_err(|e| CryptoError::Encryption(e.to_string()))?;
    let nonce = nkfile2_chunk_nonce(&header.base_nonce, chunk_idx);
    let aad = nkfile2_chunk_aad(safe_id, entry_id, chunk_idx, is_final, header.plain_size);
    cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|e| CryptoError::Encryption(e.to_string()))
}

/// Decrypts and authenticates a single `NKFILE2` chunk (`ciphertext || 16B tag`).
pub fn open_nkfile2_chunk(
    file_key: &[u8; 32],
    header: &NkFile2Header,
    safe_id: &str,
    entry_id: &str,
    chunk_idx: u64,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let total = header.total_chunks();
    if chunk_idx >= total || ciphertext.len() < NKFILE2_TAG_LEN {
        return Err(CryptoError::DecryptionFailed);
    }
    let expected_ct_len = header
        .chunk_cipher_len(chunk_idx)
        .ok_or(CryptoError::DecryptionFailed)?;
    if ciphertext.len() != expected_ct_len {
        return Err(CryptoError::DecryptionFailed);
    }
    let is_final = chunk_idx + 1 == total;
    let cipher =
        XChaCha20Poly1305::new_from_slice(file_key).map_err(|_| CryptoError::DecryptionFailed)?;
    let nonce = nkfile2_chunk_nonce(&header.base_nonce, chunk_idx);
    let aad = nkfile2_chunk_aad(safe_id, entry_id, chunk_idx, is_final, header.plain_size);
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteRangeParse {
    None,
    Range(u64, u64),
    Unsatisfiable,
}

/// Parses a single HTTP `Range: bytes=start-end` header safely.
pub fn parse_http_byte_range(range_header: Option<&str>, total_size: u64) -> ByteRangeParse {
    let Some(raw) = range_header else {
        return ByteRangeParse::None;
    };
    let trimmed = raw.trim();
    let Some(spec) = trimmed.strip_prefix("bytes=") else {
        return ByteRangeParse::None;
    };
    if spec.contains(',') {
        return ByteRangeParse::None;
    }
    if total_size == 0 {
        return ByteRangeParse::Unsatisfiable;
    }
    let Some((start_s, end_s)) = spec.split_once('-') else {
        return ByteRangeParse::Unsatisfiable;
    };
    if start_s.is_empty() {
        let Ok(suffix) = end_s.trim().parse::<u64>() else {
            return ByteRangeParse::Unsatisfiable;
        };
        if suffix == 0 {
            return ByteRangeParse::Unsatisfiable;
        }
        let start = total_size.saturating_sub(suffix);
        return ByteRangeParse::Range(start, total_size - 1);
    }
    let Ok(start) = start_s.trim().parse::<u64>() else {
        return ByteRangeParse::Unsatisfiable;
    };
    if start >= total_size {
        return ByteRangeParse::Unsatisfiable;
    }
    let end = if end_s.trim().is_empty() {
        total_size - 1
    } else {
        let Ok(parsed) = end_s.trim().parse::<u64>() else {
            return ByteRangeParse::Unsatisfiable;
        };
        if parsed < start {
            return ByteRangeParse::Unsatisfiable;
        }
        parsed.min(total_size - 1)
    };
    ByteRangeParse::Range(start, end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip_and_zero_byte_file() {
        let hdr = NkFile2Header::new(0).unwrap();
        assert_eq!(hdr.total_chunks(), 0);
        assert_eq!(hdr.expected_blob_size(), Some(NKFILE2_HEADER_LEN as u64));
        let enc = hdr.encode();
        let dec = NkFile2Header::decode(&enc).unwrap();
        assert_eq!(dec, hdr);

        let mut bad = enc;
        bad[0] ^= 0x01;
        assert!(NkFile2Header::decode(&bad).is_err());
    }

    #[test]
    fn multi_chunk_seek_math_nonce_uniqueness_and_tamper_rejection() {
        let smk = [7u8; 32];
        let fk = derive_safe_file_key(&smk, "safe-1", "entry-1").unwrap();
        let fk_other = derive_safe_file_key(&smk, "safe-1", "entry-2").unwrap();
        assert_ne!(&*fk, &*fk_other);

        let hdr = NkFile2Header::with_chunk_size(100, 32).unwrap();
        assert_eq!(hdr.total_chunks(), 4); // 32 + 32 + 32 + 4
        assert_eq!(hdr.chunk_disk_offset(0), Some(48));
        assert_eq!(hdr.chunk_disk_offset(1), Some(48 + 48));
        assert_eq!(hdr.chunk_plain_len(3), Some(4));
        assert_eq!(hdr.expected_blob_size(), Some(48 + 100 + 4 * 16));

        let n0 = nkfile2_chunk_nonce(&hdr.base_nonce, 0);
        let n1 = nkfile2_chunk_nonce(&hdr.base_nonce, 1);
        assert_ne!(n0.as_slice(), n1.as_slice());

        let ct0 = seal_nkfile2_chunk(&fk, &hdr, "safe-1", "entry-1", 0, &[1u8; 32]).unwrap();
        let pt0 = open_nkfile2_chunk(&fk, &hdr, "safe-1", "entry-1", 0, &ct0).unwrap();
        assert_eq!(&pt0[..], &[1u8; 32]);

        // Reorder / swap chunk index or entry_id or bit flip must fail
        assert!(open_nkfile2_chunk(&fk, &hdr, "safe-1", "entry-1", 1, &ct0).is_err());
        assert!(open_nkfile2_chunk(&fk, &hdr, "safe-1", "entry-2", 0, &ct0).is_err());
        let mut flipped = ct0.clone();
        flipped[10] ^= 0x80;
        assert!(open_nkfile2_chunk(&fk, &hdr, "safe-1", "entry-1", 0, &flipped).is_err());
    }

    #[test]
    fn http_byte_range_parser_covers_valid_and_invalid_ranges() {
        assert_eq!(parse_http_byte_range(None, 1000), ByteRangeParse::None);
        assert_eq!(
            parse_http_byte_range(Some("bytes=0-99"), 1000),
            ByteRangeParse::Range(0, 99)
        );
        assert_eq!(
            parse_http_byte_range(Some("bytes=500-"), 1000),
            ByteRangeParse::Range(500, 999)
        );
        assert_eq!(
            parse_http_byte_range(Some("bytes=-200"), 1000),
            ByteRangeParse::Range(800, 999)
        );
        assert_eq!(
            parse_http_byte_range(Some("bytes=900-5000"), 1000),
            ByteRangeParse::Range(900, 999)
        );
        assert_eq!(
            parse_http_byte_range(Some("bytes=1000-"), 1000),
            ByteRangeParse::Unsatisfiable
        );
        assert_eq!(
            parse_http_byte_range(Some("bytes=200-100"), 1000),
            ByteRangeParse::Unsatisfiable
        );
        assert_eq!(
            parse_http_byte_range(Some("bytes=0-0"), 0),
            ByteRangeParse::Unsatisfiable
        );
    }
}
