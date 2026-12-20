//! Pure-Rust Constant-Time Shamir's Secret Sharing over GF(256) (`Doc 24`).
//!
//! Security invariants:
//! - Uses AES irreducible polynomial `x^8 + x^4 + x^3 + x + 1` (`0x11B`).
//! - Zero secret-dependent lookup tables (`exp`/`log` tables are avoided to prevent cache-timing).
//!   Multiplication uses branchless 8-iteration Russian Peasant Multiplication; inversion computes
//!   `a^254` in 8 iterations.
//! - Polynomial coefficients are generated via OS CSPRNG (`random_bytes`).
//! - Never splits raw `vault_dek` directly; splits an ephemeral `recovery_secret` wrapped into a
//!   revocable recovery slot (`NKSH1` share encoding + IEEE CRC-32 typo checksum).

use apm_crypto_types::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use zeroize::Zeroizing;

use crate::error::{CryptoError, Result};
use crate::memlock::random_bytes;

mod apm_crypto_types {
    pub const MIN_THRESHOLD: u8 = 2;
    pub const MAX_SHARES: u8 = 16;
}

/// Branchless, constant-time multiplication in GF(2^8) modulo `x^8 + x^4 + x^3 + x + 1` (`0x11B`).
#[inline]
pub fn gf256_mul(mut a: u8, mut b: u8) -> u8 {
    let mut acc: u8 = 0;
    for _ in 0..8 {
        // Mask = 0xFF if LSB(b) == 1 else 0x00
        let b_lsb = 0u8.wrapping_sub(b & 1);
        acc ^= a & b_lsb;

        // Mask = 0xFF if MSB(a) == 1 else 0x00
        let hi_bit = 0u8.wrapping_sub((a >> 7) & 1);
        a = (a << 1) ^ (0x1Bu8 & hi_bit);
        b >>= 1;
    }
    acc
}

/// Multiplicative inverse in GF(2^8) via Fermat's Little Theorem (`a^254`) without secret branches.
#[inline]
pub fn gf256_inv(a: u8) -> Result<u8> {
    if a == 0 {
        return Err(CryptoError::InvalidFormat(
            "cannot invert zero in GF(256) (duplicate share coordinate)".into(),
        ));
    }
    // 254 = 11111110_2 = a^2 * a^4 * a^8 * a^16 * a^32 * a^64 * a^128
    let mut acc: u8 = 1;
    let mut sq = a;
    for bit in 0..8 {
        if bit > 0 {
            acc = gf256_mul(acc, sq);
        }
        sq = gf256_mul(sq, sq);
    }
    Ok(acc)
}

/// Splits a 32-byte `secret` into `total_shares` shares requiring any `threshold` shares to reconstruct.
pub fn split_secret_32(
    secret: &[u8; 32],
    threshold: u8,
    total_shares: u8,
) -> Result<Vec<(u8, Zeroizing<[u8; 32]>)>> {
    if threshold < MIN_THRESHOLD || threshold > total_shares || total_shares > MAX_SHARES {
        return Err(CryptoError::InvalidFormat(format!(
            "invalid Shamir parameters: require 2 <= M ({threshold}) <= N ({total_shares}) <= 16"
        )));
    }

    // Generate M - 1 random coefficient vectors [a_1 .. a_{M-1}] across 32 byte positions
    let mut coeffs: Vec<Zeroizing<[u8; 32]>> = Vec::with_capacity((threshold - 1) as usize);
    for _ in 1..threshold {
        coeffs.push(Zeroizing::new(random_bytes::<32>()?));
    }

    let mut out = Vec::with_capacity(total_shares as usize);
    for x in 1..=total_shares {
        let mut share_y = Zeroizing::new([0u8; 32]);
        for byte_idx in 0..32 {
            // Horner's method: y = secret[j] + x*(a_1 + x*(a_2 + ...))
            let mut val: u8 = 0;
            for coeff_vec in coeffs.iter().rev() {
                val = gf256_mul(val, x) ^ coeff_vec[byte_idx];
            }
            share_y[byte_idx] = gf256_mul(val, x) ^ secret[byte_idx];
        }
        out.push((x, share_y));
    }
    Ok(out)
}

/// Combines at least `threshold` distinct Shamir shares using Lagrange interpolation at `x = 0`.
pub fn combine_shares_32(shares: &[(u8, [u8; 32])], threshold: u8) -> Result<Zeroizing<[u8; 32]>> {
    if threshold < MIN_THRESHOLD || shares.len() < threshold as usize {
        return Err(CryptoError::InvalidFormat(format!(
            "need at least {threshold} distinct Shamir shares (got {})",
            shares.len()
        )));
    }

    // Validate coordinates and uniqueness across ALL supplied shares (not only `..threshold`).
    for (i, (xi, _)) in shares.iter().enumerate() {
        if *xi == 0 || *xi > MAX_SHARES {
            return Err(CryptoError::InvalidFormat(format!(
                "invalid Shamir share coordinate x={xi}"
            )));
        }
        for (j, (xj, _)) in shares.iter().enumerate() {
            if i != j && xi == xj {
                return Err(CryptoError::InvalidFormat(format!(
                    "duplicate Shamir share #{xi} provided"
                )));
            }
        }
    }

    let subset = &shares[..threshold as usize];
    let mut secret = Zeroizing::new([0u8; 32]);
    for (i, (xi, yi)) in subset.iter().enumerate() {
        // Compute Lagrange basis L_i(0) = prod_{j != i} (x_j / (x_j ^ x_i))
        let mut basis: u8 = 1;
        for (j, (xj, _)) in subset.iter().enumerate() {
            if i == j {
                continue;
            }
            let num = *xj;
            let den = *xj ^ *xi;
            let inv_den = gf256_inv(den)?;
            basis = gf256_mul(basis, gf256_mul(num, inv_den));
        }

        for (b, sec_byte) in secret.iter_mut().enumerate() {
            *sec_byte ^= gf256_mul(yi[b], basis);
        }
    }

    // Verify any extra shares lie on the exact same threshold-degree polynomial (`BUG-030`).
    for extra in &shares[threshold as usize..] {
        let mut alt = Zeroizing::new([0u8; 32]);
        let mut check_set = Vec::with_capacity(threshold as usize);
        check_set.extend_from_slice(&subset[..threshold as usize - 1]);
        check_set.push(*extra);
        for (i, (xi, yi)) in check_set.iter().enumerate() {
            let mut basis: u8 = 1;
            for (j, (xj, _)) in check_set.iter().enumerate() {
                if i == j {
                    continue;
                }
                let inv_den = gf256_inv(*xj ^ *xi)?;
                basis = gf256_mul(basis, gf256_mul(*xj, inv_den));
            }
            for (b, sec_byte) in alt.iter_mut().enumerate() {
                *sec_byte ^= gf256_mul(yi[b], basis);
            }
        }
        if !crate::memlock::constant_time_eq(alt.as_slice(), secret.as_slice()) {
            return Err(CryptoError::InvalidFormat(
                "inconsistent Shamir share provided beyond threshold".into(),
            ));
        }
    }
    Ok(secret)
}

#[derive(Debug, Clone)]
pub struct ParsedShamirShare {
    pub set_id: [u8; 8],
    pub threshold: u8,
    pub total_shares: u8,
    pub x: u8,
    pub y: Zeroizing<[u8; 32]>,
}

/// Standard IEEE 802.3 CRC-32 computed cleanly in pure Rust for paper typo detection.
fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

/// Formats a Shamir share cleanly as `NKSH1:<set_id_hex>:<m>:<n>:<x>:<y_url_b64>:<crc32_hex>`.
pub fn format_nksh1_share(
    set_id: &[u8; 8],
    threshold: u8,
    total_shares: u8,
    x: u8,
    y: &[u8; 32],
) -> String {
    let body = format!(
        "NKSH1:{}:{}:{}:{}:{}",
        hex::encode(set_id),
        threshold,
        total_shares,
        x,
        URL_SAFE_NO_PAD.encode(y)
    );
    let crc = crc32_ieee(body.as_bytes());
    format!("{body}:{crc:08x}")
}

/// Parses and CRC-validates an `NKSH1:` Shamir share string.
pub fn parse_nksh1_share(raw: &str) -> Result<ParsedShamirShare> {
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() != 7 || parts[0] != "NKSH1" {
        return Err(CryptoError::InvalidFormat(
            "invalid Shamir share format (expected NKSH1:...)".into(),
        ));
    }

    let body = parts[..6].join(":");
    let expected_crc = crc32_ieee(body.as_bytes());
    let provided_crc = u32::from_str_radix(parts[6], 16)
        .map_err(|_| CryptoError::InvalidFormat("invalid Shamir share CRC32 checksum".into()))?;
    if expected_crc != provided_crc {
        return Err(CryptoError::InvalidFormat(
            "Shamir share checksum mismatch (check for typos in copied text)".into(),
        ));
    }

    let set_bytes = hex::decode(parts[1])
        .map_err(|_| CryptoError::InvalidFormat("invalid Shamir set_id hex".into()))?;
    let set_id: [u8; 8] = set_bytes
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidFormat("invalid Shamir set_id length".into()))?;

    let threshold: u8 = parts[2]
        .parse()
        .map_err(|_| CryptoError::InvalidFormat("invalid Shamir threshold M".into()))?;
    let total_shares: u8 = parts[3]
        .parse()
        .map_err(|_| CryptoError::InvalidFormat("invalid Shamir total_shares N".into()))?;
    let x: u8 = parts[4]
        .parse()
        .map_err(|_| CryptoError::InvalidFormat("invalid Shamir share index x".into()))?;

    if threshold < MIN_THRESHOLD
        || threshold > total_shares
        || total_shares > MAX_SHARES
        || x == 0
        || x > total_shares
    {
        return Err(CryptoError::InvalidFormat(
            "Shamir share parameters out of valid range".into(),
        ));
    }

    let y_bytes = URL_SAFE_NO_PAD
        .decode(parts[5])
        .map_err(|_| CryptoError::InvalidFormat("invalid Shamir share payload encoding".into()))?;
    let y_arr: [u8; 32] = y_bytes
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::InvalidFormat("invalid Shamir share payload length".into()))?;

    Ok(ParsedShamirShare {
        set_id,
        threshold,
        total_shares,
        x,
        y: Zeroizing::new(y_arr),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_and_combine_works_for_any_m_subset_and_rejects_fewer_or_duplicates() {
        let secret = [0xA7u8; 32];
        let shares = split_secret_32(&secret, 3, 5).unwrap();
        assert_eq!(shares.len(), 5);

        // Subset {2, 4, 5}
        let subset_a = vec![
            (shares[1].0, *shares[1].1),
            (shares[3].0, *shares[3].1),
            (shares[4].0, *shares[4].1),
        ];
        assert_eq!(*combine_shares_32(&subset_a, 3).unwrap(), secret);

        // Subset {1, 3, 4}
        let subset_b = vec![
            (shares[0].0, *shares[0].1),
            (shares[2].0, *shares[2].1),
            (shares[3].0, *shares[3].1),
        ];
        assert_eq!(*combine_shares_32(&subset_b, 3).unwrap(), secret);

        // M - 1 = 2 shares must fail
        assert!(combine_shares_32(&subset_a[..2], 3).is_err());

        // Duplicate share #2 rejected cleanly without division-by-zero
        let dup = vec![
            (shares[1].0, *shares[1].1),
            (shares[1].0, *shares[1].1),
            (shares[2].0, *shares[2].1),
        ];
        assert!(combine_shares_32(&dup, 3).is_err());
    }

    #[test]
    fn nksh1_share_format_roundtrips_and_detects_single_char_typos() {
        let set_id = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0];
        let y = [0x5Cu8; 32];
        let encoded = format_nksh1_share(&set_id, 3, 5, 2, &y);
        let parsed = parse_nksh1_share(&encoded).unwrap();
        assert_eq!(parsed.set_id, set_id);
        assert_eq!(parsed.threshold, 3);
        assert_eq!(parsed.total_shares, 5);
        assert_eq!(parsed.x, 2);
        assert_eq!(*parsed.y, y);

        // Flip 1 hex digit or payload char
        let mut mutated = encoded.clone().into_bytes();
        let last = mutated.len() - 1;
        mutated[last] = if mutated[last] == b'0' { b'1' } else { b'0' };
        assert!(parse_nksh1_share(&String::from_utf8(mutated).unwrap()).is_err());
    }
}
