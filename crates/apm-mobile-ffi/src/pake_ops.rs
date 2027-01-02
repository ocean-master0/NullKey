//! `Phase 6E (Part 2)` Camera-Free LAN Pairing via **Ristretto255 SPAKE2 PAKE** (RFC 9382).
//!
//! Security properties:
//! - **Zero new crates:** Uses locked `curve25519-dalek 5.1.0` (`RistrettoPoint`, `Scalar`),
//!   `sha2::Sha512` (`0.11.3`), and `apm_crypto::kdf::hkdf_sha3_256`.
//! - Both peers derive `M` and `N` deterministically via `from_uniform_bytes` (no unknown dlog).
//! - Rejects identity points (`== RistrettoPoint::default()`), short codes (`< 6` chars), and
//!   non-private LAN hosts (`apm_services::sync_p2p::validate_lan_host_ip`).
//! - Outputs a **256-bit `psk_b64`** (ready to feed straight into `nk-lan-p2p v2` `ML-KEM-1024 + X25519`)
//!   AND a **6-digit SAS verification code** so both humans confirm zero MITM!

use apm_crypto::kdf::{hkdf_sha3_256, hmac_sha3_256};
use apm_crypto::memlock::random_bytes;
use apm_services::sync_p2p::validate_lan_host_ip;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::types::{MobileError, PakeFinishResultView, PakeStartView};

const CONTEXT_LABEL: &[u8] = b"nullkey-spake2-ristretto255-v1";
type PakeOutputs = (Zeroizing<[u8; 32]>, String, [u8; 32]);

fn generator_point(label: &[u8]) -> RistrettoPoint {
    let digest: [u8; 64] = Sha512::digest(label).into();
    RistrettoPoint::from_uniform_bytes(&digest)
}

fn password_scalar(pairing_code: &str) -> Result<Scalar, MobileError> {
    let normalized: String = pairing_code
        .trim()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if normalized.chars().count() < 6 {
        return Err(MobileError::InvalidInput {
            msg: "Pairing code must be at least 6 characters/digits.".into(),
        });
    }
    let mut h = Sha512::new();
    h.update(b"nullkey-spake2-pw-v1");
    h.update(normalized.as_bytes());
    let wide: [u8; 64] = h.finalize().into();
    Ok(Scalar::from_bytes_mod_order_wide(&wide))
}

fn push_lp(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn derive_session_outputs(
    p_client: &[u8; 32],
    p_server: &[u8; 32],
    shared_k: &[u8; 32],
    w_bytes: &[u8; 32],
) -> Result<PakeOutputs, MobileError> {
    let mut transcript = Zeroizing::new(Vec::with_capacity(256));
    push_lp(&mut transcript, CONTEXT_LABEL);
    push_lp(&mut transcript, p_client);
    push_lp(&mut transcript, p_server);
    push_lp(&mut transcript, shared_k);
    push_lp(&mut transcript, w_bytes);
    let tt_digest: [u8; 64] = Sha512::digest(&*transcript).into();

    let psk = hkdf_sha3_256(&tt_digest, None, b"nk-pake-psk-v1")?;
    let sas_raw = hmac_sha3_256(&*psk, b"nk-pake-sas-v1")?;
    let sas_num = u32::from_be_bytes([sas_raw[0], sas_raw[1], sas_raw[2], sas_raw[3]]) % 1_000_000;
    let confirm_key = hkdf_sha3_256(&tt_digest, None, b"nk-pake-confirm-v1")?;
    Ok((psk, format!("{sas_num:06}"), *confirm_key))
}

pub(crate) fn pake_client_finish_with_key(
    pairing_code: &str,
    client_public_b64: &str,
    client_ephemeral_b64: &str,
    server_public_b64: &str,
) -> Result<PakeOutputs, MobileError> {
    let w = password_scalar(pairing_code)?;
    let n = generator_point(b"NullKey-SPAKE2-N-v1");
    let x_bytes = Zeroizing::new(B64.decode(client_ephemeral_b64.trim()).map_err(|_| {
        MobileError::InvalidInput {
            msg: "invalid PAKE ephemeral state".into(),
        }
    })?);
    let x_arr: [u8; 32] = x_bytes
        .as_slice()
        .try_into()
        .map_err(|_| MobileError::InvalidInput {
            msg: "PAKE ephemeral state must be 32 bytes".into(),
        })?;
    let x = Scalar::from_canonical_bytes(x_arr)
        .into_option()
        .ok_or_else(|| MobileError::InvalidInput {
            msg: "non-canonical PAKE scalar".into(),
        })?;
    let pa: [u8; 32] = B64
        .decode(client_public_b64.trim())
        .map_err(|_| MobileError::InvalidInput {
            msg: "invalid client PAKE public message".into(),
        })?
        .as_slice()
        .try_into()
        .map_err(|_| MobileError::InvalidInput {
            msg: "client PAKE public message must be 32 bytes".into(),
        })?;
    let pb: [u8; 32] = B64
        .decode(server_public_b64.trim())
        .map_err(|_| MobileError::InvalidInput {
            msg: "invalid server PAKE public message".into(),
        })?
        .as_slice()
        .try_into()
        .map_err(|_| MobileError::InvalidInput {
            msg: "server PAKE public message must be 32 bytes".into(),
        })?;
    let p_b = CompressedRistretto(pb)
        .decompress()
        .ok_or_else(|| MobileError::AuthFailed {
            msg: "invalid Ristretto point from peer".into(),
        })?;
    let shared_point = x * (p_b - w * n);
    if shared_point == RistrettoPoint::default() {
        return Err(MobileError::AuthFailed {
            msg: "degenerate PAKE shared point rejected".into(),
        });
    }
    derive_session_outputs(&pa, &pb, &shared_point.compress().0, &w.to_bytes())
}

/// Start client side of SPAKE2 pairing (returns ephemeral scalar secret + public message `pA`).
pub fn pake_client_start(pairing_code: &str) -> Result<PakeStartView, MobileError> {
    let w = password_scalar(pairing_code)?;
    let m = generator_point(b"NullKey-SPAKE2-M-v1");
    let x_wide = Zeroizing::new(random_bytes::<64>()?);
    let x = Scalar::from_bytes_mod_order_wide(&x_wide);
    let p_a = (x * RISTRETTO_BASEPOINT_POINT + w * m).compress().0;
    Ok(PakeStartView {
        public_msg_b64: B64.encode(p_a),
        ephemeral_state_b64: B64.encode(x.to_bytes()),
    })
}

/// Finish client side using server's `pB` message; derives `psk_b64` + 6-digit `sas_code` + confirm MAC.
pub fn pake_client_finish(
    pairing_code: &str,
    client_public_b64: &str,
    client_ephemeral_b64: &str,
    server_public_b64: &str,
) -> Result<PakeFinishResultView, MobileError> {
    let w = password_scalar(pairing_code)?;
    let n = generator_point(b"NullKey-SPAKE2-N-v1");

    let x_bytes = Zeroizing::new(B64.decode(client_ephemeral_b64.trim()).map_err(|_| {
        MobileError::InvalidInput {
            msg: "invalid PAKE ephemeral state".into(),
        }
    })?);
    let x_arr: [u8; 32] = x_bytes
        .as_slice()
        .try_into()
        .map_err(|_| MobileError::InvalidInput {
            msg: "PAKE ephemeral state must be 32 bytes".into(),
        })?;
    let x = Scalar::from_canonical_bytes(x_arr)
        .into_option()
        .ok_or_else(|| MobileError::InvalidInput {
            msg: "non-canonical PAKE scalar".into(),
        })?;

    let pa_vec = B64
        .decode(client_public_b64.trim())
        .map_err(|_| MobileError::InvalidInput {
            msg: "invalid client PAKE public message".into(),
        })?;
    let pa: [u8; 32] = pa_vec
        .as_slice()
        .try_into()
        .map_err(|_| MobileError::InvalidInput {
            msg: "client PAKE public message must be 32 bytes".into(),
        })?;

    let pb_vec = B64
        .decode(server_public_b64.trim())
        .map_err(|_| MobileError::InvalidInput {
            msg: "invalid server PAKE public message".into(),
        })?;
    let pb: [u8; 32] = pb_vec
        .as_slice()
        .try_into()
        .map_err(|_| MobileError::InvalidInput {
            msg: "server PAKE public message must be 32 bytes".into(),
        })?;
    let p_b = CompressedRistretto(pb)
        .decompress()
        .ok_or_else(|| MobileError::AuthFailed {
            msg: "invalid Ristretto point from peer".into(),
        })?;

    let shared_point = x * (p_b - w * n);
    if shared_point == RistrettoPoint::default() {
        return Err(MobileError::AuthFailed {
            msg: "degenerate PAKE shared point rejected".into(),
        });
    }
    let k_bytes = shared_point.compress().0;
    let (psk, sas_code, confirm_key) = derive_session_outputs(&pa, &pb, &k_bytes, &w.to_bytes())?;
    let confirm_mac = hmac_sha3_256(&confirm_key, b"client-confirm")?;

    Ok(PakeFinishResultView {
        psk_b64: B64.encode(*psk),
        sas_code,
        confirm_mac_b64: B64.encode(confirm_mac),
    })
}

/// Validates an mDNS-discovered LAN IP strictly (same policy as QR LAN P2P: private CIDRs only).
pub fn is_valid_mdns_lan_ip(host_ip: &str) -> bool {
    validate_lan_host_ip(host_ip).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server_exchange(pairing_code: &str, client_pub_b64: &str) -> (String, String, String) {
        let w = password_scalar(pairing_code).unwrap();
        let m = generator_point(b"NullKey-SPAKE2-M-v1");
        let n = generator_point(b"NullKey-SPAKE2-N-v1");
        let y_wide = random_bytes::<64>().unwrap();
        let y = Scalar::from_bytes_mod_order_wide(&y_wide);
        let p_b = (y * RISTRETTO_BASEPOINT_POINT + w * n).compress().0;
        let pa: [u8; 32] = B64.decode(client_pub_b64).unwrap().try_into().unwrap();
        let p_a = CompressedRistretto(pa).decompress().unwrap();
        let k = (y * (p_a - w * m)).compress().0;
        let (psk, sas, _) = derive_session_outputs(&pa, &p_b, &k, &w.to_bytes()).unwrap();
        (B64.encode(p_b), B64.encode(*psk), sas)
    }

    #[test]
    fn spake2_derives_identical_psk_and_sas_and_rejects_wrong_code() {
        let start = pake_client_start("482-915").unwrap();
        let (pb, srv_psk, srv_sas) = server_exchange("482915", &start.public_msg_b64);
        let cli_ok = pake_client_finish(
            "482-915",
            &start.public_msg_b64,
            &start.ephemeral_state_b64,
            &pb,
        )
        .unwrap();
        assert_eq!(cli_ok.psk_b64, srv_psk);
        assert_eq!(cli_ok.sas_code, srv_sas);

        let cli_bad = pake_client_finish(
            "000-000",
            &start.public_msg_b64,
            &start.ephemeral_state_b64,
            &pb,
        )
        .unwrap();
        assert_ne!(cli_bad.psk_b64, srv_psk);
        assert_ne!(cli_bad.sas_code, srv_sas);

        assert!(is_valid_mdns_lan_ip("192.168.1.42"));
        assert!(!is_valid_mdns_lan_ip("127.0.0.1"));
        assert!(!is_valid_mdns_lan_ip("8.8.8.8"));
    }
}
