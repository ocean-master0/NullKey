//! Shared length-prefixed wire-framing helpers for the PQC AI Gateway v3.0 protocol.
//!
//! Used identically by both `apm-gateway` (server) and `apm-services` (client) so request AAD,
//! HMAC-SHA3-256 signing inputs, and response signature transcripts never drift out of sync.

pub const GATEWAY_V3_VERSION: &str = "3.0";
pub const GATEWAY_V3_AAD_PREFIX: &[u8] = b"apm-ai-v3:";

#[inline]
fn push_length_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("gateway wire field exceeds u32::MAX");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// Canonical length-prefixed v3.0 request AAD binding `device_id` and `request_id`.
pub fn v3_request_aad(device_id: &str, request_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        GATEWAY_V3_AAD_PREFIX.len() + 8 + device_id.len() + request_id.len(),
    );
    out.extend_from_slice(GATEWAY_V3_AAD_PREFIX);
    push_length_prefixed(&mut out, device_id.as_bytes());
    push_length_prefixed(&mut out, request_id.as_bytes());
    out
}

/// Canonical length-prefixed v3.0 request HMAC message binding protocol fields & ciphertext.
pub fn v3_hmac_signing_input(
    version: &str,
    device_id: &str,
    request_id: &str,
    timestamp: i64,
    nonce_b64: &str,
    encrypted_payload_b64: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        28 + version.len()
            + device_id.len()
            + request_id.len()
            + nonce_b64.len()
            + encrypted_payload_b64.len(),
    );
    push_length_prefixed(&mut out, version.as_bytes());
    push_length_prefixed(&mut out, device_id.as_bytes());
    push_length_prefixed(&mut out, request_id.as_bytes());
    out.extend_from_slice(&timestamp.to_be_bytes());
    push_length_prefixed(&mut out, nonce_b64.as_bytes());
    push_length_prefixed(&mut out, encrypted_payload_b64.as_bytes());
    out
}

/// Canonical v3.0 response signature message binding nonce, ciphertext, and AAD.
pub fn v3_response_sig_input(nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nonce.len() + ciphertext.len() + aad.len());
    out.extend_from_slice(nonce);
    out.extend_from_slice(ciphertext);
    out.extend_from_slice(aad);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_prefixing_prevents_delimiter_collisions() {
        assert_ne!(v3_request_aad("a:b", "c"), v3_request_aad("a", "b:c"));
        assert_ne!(v3_request_aad("ab", "c"), v3_request_aad("a", "bc"));
        assert_ne!(
            v3_hmac_signing_input(GATEWAY_V3_VERSION, "a:b", "c", 100, "n", "p"),
            v3_hmac_signing_input(GATEWAY_V3_VERSION, "a", "b:c", 100, "n", "p")
        );
        assert_ne!(
            v3_hmac_signing_input(GATEWAY_V3_VERSION, "d", "r", 100, "n1", "2p"),
            v3_hmac_signing_input(GATEWAY_V3_VERSION, "d", "r", 100, "n12", "p")
        );
    }
}
