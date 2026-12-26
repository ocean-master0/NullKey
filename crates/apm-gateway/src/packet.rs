use aes_gcm::aead::{Aead as _, KeyInit as _};
use aes_gcm::{Aes256Gcm, Nonce as AesNonce};
use apm_crypto::aead::{aes256_gcm_decrypt, xchacha_decrypt, xchacha_encrypt};
use apm_crypto::kdf::{hmac_sha3_256, hmac_sha256, sha3_256_digest};
use apm_crypto::memlock::{constant_time_eq, os_rng, random_bytes};
use apm_crypto::pqc::{
    HybridKemCiphertext, HybridKemKeypair, HybridSignature, HybridSigningKeypair,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rsa::pkcs8::EncodePublicKey;
use rsa::{Oaep, PrivateKey, PublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::error::{GatewayError, Result};
use crate::rate_limit::ReplayCache;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicKeyResponse {
    pub version: String,
    pub mlkem1024_pk_b64: String,
    pub x25519_pk_b64: String,
    pub mldsa65_vk_b64: String,
    pub ed25519_vk_b64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legacy_rsa_pem: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedResponseV3 {
    pub nonce: String,
    pub encrypted_data: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mldsa65_sig: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ed25519_sig: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GatewayPacketV3 {
    pub version: String,
    pub device_id: String,
    pub request_id: String,
    pub timestamp: i64,
    pub nonce: String,
    pub eph_x25519_pk: String,
    pub mlkem1024_ct: String,
    pub encrypted_payload: String,
    pub payload_hash: String,
    pub signature: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GatewayPacketV2 {
    pub version: String,
    pub device_id: String,
    pub request_id: String,
    pub timestamp: i64,
    pub nonce: String,
    pub encrypted_key: String,
    pub encrypted_payload: String,
    pub payload_hash: Option<String>,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecryptedRequest {
    pub operation: String,
    pub data: Value,
}

pub enum SessionResponseMode {
    V3Pqc { aad: Vec<u8> },
    LegacyV2,
}

pub struct ProcessedRequest {
    pub request_id: String,
    pub device_id: String,
    pub payload: DecryptedRequest,
    pub session_key: Zeroizing<[u8; 32]>,
    pub response_mode: SessionResponseMode,
}

pub struct GatewayKeyRing {
    pub kem: HybridKemKeypair,
    pub signing: HybridSigningKeypair,
    pub legacy_rsa_sk: Option<PrivateKey>,
    pub legacy_rsa_pem: Option<String>,
}

impl GatewayKeyRing {
    pub fn generate(allow_legacy_v2: bool) -> Result<Self> {
        let kem = HybridKemKeypair::generate();
        let signing = HybridSigningKeypair::generate();
        let (legacy_rsa_sk, legacy_rsa_pem) = if allow_legacy_v2 {
            let mut rng = os_rng();
            let sk = PrivateKey::new(&mut rng, 2048)
                .map_err(|e| GatewayError::Config(format!("failed generating RSA key: {e}")))?;
            let pk = PublicKey::from(&sk);
            let pem = pk
                .to_public_key_pem(rsa::pkcs8::LineEnding::LF)
                .map_err(|e| GatewayError::Config(format!("failed exporting RSA PEM: {e}")))?;
            (Some(sk), Some(pem))
        } else {
            (None, None)
        };
        Ok(Self {
            kem,
            signing,
            legacy_rsa_sk,
            legacy_rsa_pem,
        })
    }

    pub fn public_key_response(&self) -> PublicKeyResponse {
        PublicKeyResponse {
            version: "3.0".to_string(),
            mlkem1024_pk_b64: STANDARD.encode(&self.kem.public_key().mlkem1024_pk),
            x25519_pk_b64: STANDARD.encode(self.kem.public_key().x25519_pk),
            mldsa65_vk_b64: STANDARD.encode(&self.signing.verifying_key().mldsa65_vk),
            ed25519_vk_b64: STANDARD.encode(self.signing.verifying_key().ed25519_vk),
            legacy_rsa_pem: self.legacy_rsa_pem.clone(),
        }
    }
}

pub use apm_crypto::gateway_wire::{v3_hmac_signing_input, v3_request_aad, v3_response_sig_input};

pub fn process_incoming_packet(
    raw_json: &Value,
    keyring: &GatewayKeyRing,
    hmac_secret: &[u8],
    replay_cache: &mut ReplayCache,
    allow_legacy_v2: bool,
) -> Result<ProcessedRequest> {
    let version = raw_json
        .get("version")
        .and_then(|v| v.as_str())
        .ok_or_else(|| GatewayError::BadRequest("missing protocol version".into()))?;

    match version {
        "3.0" => {
            let pkt: GatewayPacketV3 = serde_json::from_value(raw_json.clone())
                .map_err(|e| GatewayError::BadRequest(format!("malformed v3.0 packet: {e}")))?;
            process_v3_packet(pkt, keyring, hmac_secret, replay_cache)
        }
        "2.0" => {
            if !allow_legacy_v2 {
                return Err(GatewayError::Unauthorized(
                    "legacy v2.0 RSA protocol disabled; upgrade client to v3.0 Post-Quantum".into(),
                ));
            }
            let pkt: GatewayPacketV2 = serde_json::from_value(raw_json.clone())
                .map_err(|e| GatewayError::BadRequest(format!("malformed v2.0 packet: {e}")))?;
            process_v2_packet(pkt, keyring, hmac_secret, replay_cache)
        }
        other => Err(GatewayError::BadRequest(format!(
            "unsupported protocol version: {other}"
        ))),
    }
}

fn process_v3_packet(
    pkt: GatewayPacketV3,
    keyring: &GatewayKeyRing,
    hmac_secret: &[u8],
    replay_cache: &mut ReplayCache,
) -> Result<ProcessedRequest> {
    if pkt.device_id.trim().is_empty()
        || pkt.request_id.trim().is_empty()
        || pkt.nonce.trim().is_empty()
    {
        return Err(GatewayError::BadRequest("incomplete v3.0 metadata".into()));
    }

    // Check HMAC BEFORE replay recording? Or timestamp -> HMAC -> replay so unauthenticated floods don't pollute cache!
    let msg = v3_hmac_signing_input(
        &pkt.version,
        &pkt.device_id,
        &pkt.request_id,
        pkt.timestamp,
        &pkt.nonce,
        &pkt.encrypted_payload,
    );
    let expected_mac = hmac_sha3_256(hmac_secret, &msg)?;
    let provided_mac = STANDARD
        .decode(pkt.signature.trim())
        .map_err(|_| GatewayError::Unauthorized("invalid base64 HMAC signature".into()))?;
    if !constant_time_eq(&expected_mac, &provided_mac) {
        return Err(GatewayError::Unauthorized("HMAC-SHA3-256 mismatch".into()));
    }

    // Check freshness & duplicate before expensive ML-KEM decapsulation without burning the nonce (`P1-15`).
    if !replay_cache.is_fresh_unused(&pkt.nonce, pkt.timestamp) {
        return Err(GatewayError::Unauthorized(
            "expired timestamp or replay nonce detected".into(),
        ));
    }

    let nonce_bytes = STANDARD
        .decode(pkt.nonce.trim())
        .map_err(|_| GatewayError::BadRequest("invalid nonce base64".into()))?;
    if nonce_bytes.len() != 24 {
        return Err(GatewayError::BadRequest(
            "v3.0 nonce must be 24 bytes for XChaCha20-Poly1305".into(),
        ));
    }

    let eph_pk_bytes = STANDARD
        .decode(pkt.eph_x25519_pk.trim())
        .map_err(|_| GatewayError::BadRequest("invalid eph_x25519_pk base64".into()))?;
    let eph_x25519_pk: [u8; 32] = eph_pk_bytes
        .as_slice()
        .try_into()
        .map_err(|_| GatewayError::BadRequest("eph_x25519_pk must be 32 bytes".into()))?;
    let mlkem1024_ct = STANDARD
        .decode(pkt.mlkem1024_ct.trim())
        .map_err(|_| GatewayError::BadRequest("invalid mlkem1024_ct base64".into()))?;

    let session_key = keyring.kem.decapsulate(&HybridKemCiphertext {
        eph_x25519_pk,
        mlkem1024_ct,
    })?;

    let ct_bytes = STANDARD
        .decode(pkt.encrypted_payload.trim())
        .map_err(|_| GatewayError::BadRequest("invalid encrypted_payload base64".into()))?;
    let mut aead_blob = Vec::with_capacity(24 + ct_bytes.len());
    aead_blob.extend_from_slice(&nonce_bytes);
    aead_blob.extend_from_slice(&ct_bytes);

    let aad = v3_request_aad(&pkt.device_id, &pkt.request_id);
    let plaintext = xchacha_decrypt(&session_key, &aead_blob, &aad)
        .map_err(|_| GatewayError::Unauthorized("v3.0 AEAD decryption failed".into()))?;

    let expected_hash = sha3_256_digest(&plaintext);
    let provided_hash = STANDARD
        .decode(pkt.payload_hash.trim())
        .map_err(|_| GatewayError::BadRequest("invalid payload_hash base64".into()))?;
    if !constant_time_eq(&expected_hash, &provided_hash) {
        return Err(GatewayError::Unauthorized(
            "payload SHA3-256 mismatch".into(),
        ));
    }

    let payload: DecryptedRequest = serde_json::from_slice(&plaintext)
        .map_err(|e| GatewayError::BadRequest(format!("invalid decrypted JSON payload: {e}")))?;

    // Record nonce only after full KEM + AEAD + SHA3-256 verification succeeds (`P1-15`).
    if !replay_cache.verify_and_record(&pkt.nonce, pkt.timestamp) {
        return Err(GatewayError::Unauthorized(
            "expired timestamp or replay nonce detected".into(),
        ));
    }

    Ok(ProcessedRequest {
        request_id: pkt.request_id,
        device_id: pkt.device_id,
        payload,
        session_key,
        response_mode: SessionResponseMode::V3Pqc { aad },
    })
}

fn process_v2_packet(
    pkt: GatewayPacketV2,
    keyring: &GatewayKeyRing,
    hmac_secret: &[u8],
    replay_cache: &mut ReplayCache,
) -> Result<ProcessedRequest> {
    let rsa_sk = keyring
        .legacy_rsa_sk
        .as_ref()
        .ok_or_else(|| GatewayError::Config("legacy RSA key missing".into()))?;

    let msg = format!("{}:{}:{}", pkt.timestamp, pkt.nonce, pkt.encrypted_payload);
    let expected_mac = hmac_sha256(hmac_secret, msg.as_bytes())?;
    let provided_mac = STANDARD
        .decode(pkt.signature.trim())
        .map_err(|_| GatewayError::Unauthorized("invalid legacy HMAC base64".into()))?;
    if !constant_time_eq(&expected_mac, &provided_mac) {
        return Err(GatewayError::Unauthorized(
            "legacy HMAC-SHA256 mismatch".into(),
        ));
    }

    // Check freshness & duplicate before expensive ML-KEM decapsulation without burning the nonce (`P1-15`).
    if !replay_cache.is_fresh_unused(&pkt.nonce, pkt.timestamp) {
        return Err(GatewayError::Unauthorized(
            "expired timestamp or replay nonce detected".into(),
        ));
    }

    let enc_key = STANDARD
        .decode(pkt.encrypted_key.trim())
        .map_err(|_| GatewayError::BadRequest("invalid encrypted_key base64".into()))?;
    let key_vec = Zeroizing::new(
        rsa_sk
            .decrypt(Oaep::<Sha256>::new(), &enc_key)
            .map_err(|_| GatewayError::Unauthorized("RSA-OAEP decrypt failed".into()))?,
    );
    let session_key_arr: [u8; 32] = key_vec
        .as_slice()
        .try_into()
        .map_err(|_| GatewayError::Unauthorized("legacy session key must be 32 bytes".into()))?;
    let session_key = Zeroizing::new(session_key_arr);

    let nonce_bytes = STANDARD
        .decode(pkt.nonce.trim())
        .map_err(|_| GatewayError::BadRequest("invalid legacy nonce base64".into()))?;
    let ct_bytes = STANDARD
        .decode(pkt.encrypted_payload.trim())
        .map_err(|_| GatewayError::BadRequest("invalid encrypted_payload base64".into()))?;

    let plaintext = aes256_gcm_decrypt(&session_key, &nonce_bytes, &ct_bytes, b"")
        .map_err(|_| GatewayError::Unauthorized("legacy AES-GCM decryption failed".into()))?;

    if let Some(ref hash_b64) = pkt.payload_hash {
        let mut hasher = Sha256::new();
        hasher.update(&*plaintext);
        let expected = hasher.finalize();
        let provided = STANDARD
            .decode(hash_b64.trim())
            .map_err(|_| GatewayError::BadRequest("invalid payload_hash base64".into()))?;
        if !constant_time_eq(expected.as_slice(), &provided) {
            return Err(GatewayError::Unauthorized("legacy SHA-256 mismatch".into()));
        }
    }

    let payload: DecryptedRequest = serde_json::from_slice(&plaintext)
        .map_err(|e| GatewayError::BadRequest(format!("invalid JSON payload: {e}")))?;

    Ok(ProcessedRequest {
        request_id: pkt.request_id,
        device_id: pkt.device_id,
        payload,
        session_key,
        response_mode: SessionResponseMode::LegacyV2,
    })
}

/// Encrypt & sign gateway response according to negotiated request protocol (`v3.0` or `v2.0`).
pub fn encrypt_outgoing_response(
    response_json: &Value,
    session_key: &[u8; 32],
    mode: &SessionResponseMode,
    keyring: &GatewayKeyRing,
) -> Result<EncryptedResponseV3> {
    let plaintext = Zeroizing::new(
        serde_json::to_vec(response_json)
            .map_err(|e| GatewayError::Config(format!("failed serializing response JSON: {e}")))?,
    );

    match mode {
        SessionResponseMode::V3Pqc { aad } => {
            let blob = xchacha_encrypt(session_key, &plaintext, aad)?;
            let (nonce, ct) = blob.split_at(24);
            let sig_msg = v3_response_sig_input(nonce, ct, aad);
            let HybridSignature {
                mldsa65_sig,
                ed25519_sig,
            } = keyring.signing.sign(&sig_msg)?;
            Ok(EncryptedResponseV3 {
                nonce: STANDARD.encode(nonce),
                encrypted_data: STANDARD.encode(ct),
                mldsa65_sig: Some(STANDARD.encode(mldsa65_sig)),
                ed25519_sig: Some(STANDARD.encode(ed25519_sig)),
            })
        }
        SessionResponseMode::LegacyV2 => {
            let nonce = random_bytes::<12>()?;
            let cipher = Aes256Gcm::new_from_slice(session_key)
                .map_err(|_| GatewayError::Config("invalid AES key".into()))?;
            let ct = cipher
                .encrypt(&AesNonce::from(nonce), plaintext.as_slice())
                .map_err(|_| GatewayError::Config("AES-GCM response encrypt failed".into()))?;
            Ok(EncryptedResponseV3 {
                nonce: STANDARD.encode(nonce),
                encrypted_data: STANDARD.encode(ct),
                mldsa65_sig: None,
                ed25519_sig: None,
            })
        }
    }
}
