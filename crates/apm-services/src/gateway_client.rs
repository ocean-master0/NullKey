use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use apm_crypto::aead::{xchacha_decrypt, xchacha_encrypt};
use apm_crypto::kdf::{hmac_sha3_256, sha3_256_digest};
use apm_crypto::memlock::{constant_time_eq, random_bytes};
use apm_crypto::pqc::{
    HybridKemPublicKey, HybridSignature, HybridVerifyingKey, TlsX25519MlKem768ClientState,
    X25519MLKEM768_CLIENT_SHARE_LEN, X25519MLKEM768_SERVER_SHARE_LEN,
    tls_x25519mlkem768_client_finish, tls_x25519mlkem768_client_start,
    tls_x25519mlkem768_server_accept,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::Client;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{
    ActiveKeyExchange, CompletedKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup,
    WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature,
};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, NamedGroup,
    RootCertStore, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{Result, ServiceError};

// ==================== Hybrid X25519MLKEM768 TLS Key Exchange ====================

#[derive(Debug)]
struct ClientX25519MlKem768Group;

static CLIENT_X25519_MLKEM768: &dyn SupportedKxGroup = &ClientX25519MlKem768Group;

struct ClientActiveX25519MlKem768 {
    state: TlsX25519MlKem768ClientState,
}

impl std::fmt::Debug for ClientActiveX25519MlKem768 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientActiveX25519MlKem768")
            .finish_non_exhaustive()
    }
}

impl SupportedKxGroup for ClientX25519MlKem768Group {
    fn start(&self) -> std::result::Result<Box<dyn ActiveKeyExchange>, TlsError> {
        Ok(Box::new(ClientActiveX25519MlKem768 {
            state: tls_x25519mlkem768_client_start(),
        }))
    }

    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> std::result::Result<CompletedKeyExchange, TlsError> {
        if peer_pub_key.len() != X25519MLKEM768_CLIENT_SHARE_LEN {
            return Err(TlsError::General(
                "invalid X25519MLKEM768 share length".into(),
            ));
        }
        let (server_share, secret) = tls_x25519mlkem768_server_accept(peer_pub_key)
            .map_err(|_| TlsError::General("X25519MLKEM768 server accept failed".into()))?;
        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key: server_share,
            secret: SharedSecret::from(secret.as_ref()),
        })
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

impl ActiveKeyExchange for ClientActiveX25519MlKem768 {
    fn complete(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> std::result::Result<SharedSecret, TlsError> {
        if peer_pub_key.len() != X25519MLKEM768_SERVER_SHARE_LEN {
            return Err(TlsError::General(
                "invalid X25519MLKEM768 server share length".into(),
            ));
        }
        let secret = tls_x25519mlkem768_client_finish(self.state, peer_pub_key)
            .map_err(|_| TlsError::General("X25519MLKEM768 client finish failed".into()))?;
        Ok(SharedSecret::from(secret.as_ref()))
    }

    fn pub_key(&self) -> &[u8] {
        &self.state.client_share
    }

    fn ffdhe_group(&self) -> Option<rustls::ffdhe_groups::FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[allow(deprecated)] // Wrapping ring's classical provider to prepend X25519MLKEM768 PQC group.
fn client_pqc_tls_provider() -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::ring::default_provider();
    let mut kx = vec![CLIENT_X25519_MLKEM768];
    kx.extend(provider.kx_groups);
    provider.kx_groups = kx;
    Arc::new(provider)
}

#[derive(Debug)]
struct PinnedCertVerifier {
    expected_sha256: Option<[u8; 32]>,
    allow_insecure_local: bool,
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        if let Some(expected) = self.expected_sha256 {
            let mut actual = [0u8; 32];
            actual.copy_from_slice(&Sha256::digest(end_entity.as_ref()));
            if !constant_time_eq(&actual, &expected) {
                return Err(TlsError::InvalidCertificate(
                    CertificateError::ApplicationVerificationFailure,
                ));
            }
            return Ok(ServerCertVerified::assertion());
        }
        if self.allow_insecure_local {
            return Ok(ServerCertVerified::assertion());
        }
        Err(TlsError::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

// ==================== PQC Gateway Wire Protocol Client ====================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayPublicBundle {
    pub version: String,
    pub mlkem1024_pk_b64: String,
    pub x25519_pk_b64: String,
    pub mldsa65_vk_b64: String,
    pub ed25519_vk_b64: String,
}

impl GatewayPublicBundle {
    pub fn to_crypto_keys(&self) -> Result<(HybridKemPublicKey, HybridVerifyingKey)> {
        let mlkem1024_pk = STANDARD
            .decode(self.mlkem1024_pk_b64.trim())
            .map_err(|e| ServiceError::Gateway(format!("invalid mlkem1024_pk b64: {e}")))?;
        let x25519_vec = STANDARD
            .decode(self.x25519_pk_b64.trim())
            .map_err(|e| ServiceError::Gateway(format!("invalid x25519_pk b64: {e}")))?;
        let x25519_pk: [u8; 32] = x25519_vec
            .as_slice()
            .try_into()
            .map_err(|_| ServiceError::Gateway("x25519_pk must be 32 bytes".into()))?;

        let mldsa65_vk = STANDARD
            .decode(self.mldsa65_vk_b64.trim())
            .map_err(|e| ServiceError::Gateway(format!("invalid mldsa65_vk b64: {e}")))?;
        let ed_vec = STANDARD
            .decode(self.ed25519_vk_b64.trim())
            .map_err(|e| ServiceError::Gateway(format!("invalid ed25519_vk b64: {e}")))?;
        let ed25519_vk: [u8; 32] = ed_vec
            .as_slice()
            .try_into()
            .map_err(|_| ServiceError::Gateway("ed25519_vk must be 32 bytes".into()))?;

        Ok((
            HybridKemPublicKey {
                mlkem1024_pk,
                x25519_pk,
            },
            HybridVerifyingKey {
                mldsa65_vk,
                ed25519_vk,
            },
        ))
    }
}

#[derive(Debug, Clone)]
pub struct GatewayClientConfig {
    pub gateway_url: String,
    pub hmac_secret: Zeroizing<Vec<u8>>,
    pub device_id: String,
    pub expected_cert_sha256: Option<String>,
    pub verify_tls: bool,
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
}

impl GatewayClientConfig {
    pub fn from_env() -> Result<Option<Self>> {
        let url = std::env::var("AI_GATEWAY_URL")
            .unwrap_or_default()
            .trim()
            .to_string();
        let hmac = std::env::var("AI_GATEWAY_HMAC_SECRET")
            .or_else(|_| std::env::var("AI_GATEWAY_API_KEY"))
            .unwrap_or_default()
            .trim()
            .to_string();
        if url.is_empty() || hmac.is_empty() {
            return Ok(None);
        }

        let is_local = is_loopback_gateway_url(&url)?;
        if !url.to_ascii_lowercase().starts_with("https://") {
            return Err(ServiceError::Gateway(
                "AI_GATEWAY_URL must use https:// scheme".into(),
            ));
        }
        let verify_tls = env_bool("AI_GATEWAY_VERIFY_TLS", !is_local);
        let pin = std::env::var("AI_GATEWAY_CERT_SHA256")
            .ok()
            .map(|s| normalize_hex(&s))
            .filter(|s| !s.is_empty());

        Ok(Some(Self {
            gateway_url: url.trim_end_matches('/').to_string(),
            hmac_secret: Zeroizing::new(hmac.into_bytes()),
            device_id: Uuid::new_v4().to_string(),
            expected_cert_sha256: pin,
            verify_tls,
            connect_timeout: Duration::from_secs(
                std::env::var("AI_GATEWAY_CONNECT_TIMEOUT")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(10),
            ),
            request_timeout: Duration::from_secs(
                std::env::var("AI_GATEWAY_TIMEOUT")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(700),
            ),
        }))
    }
}

pub struct PqcGatewayClient {
    base_url: String,
    hmac_secret: Zeroizing<Vec<u8>>,
    device_id: String,
    http: Client,
    server_kem_pk: Option<HybridKemPublicKey>,
    server_sig_vk: Option<HybridVerifyingKey>,
}

impl PqcGatewayClient {
    /// Build a PQC Gateway client enforcing verified/pinned TLS on non-loopback hosts.
    pub fn new(cfg: GatewayClientConfig, bundle: Option<GatewayPublicBundle>) -> Result<Self> {
        let is_local = is_loopback_gateway_url(&cfg.gateway_url)?;
        if !cfg.gateway_url.to_ascii_lowercase().starts_with("https://") {
            return Err(ServiceError::Gateway(
                "AI gateway URL must use https:// scheme (plaintext http:// is refused)".into(),
            ));
        }
        if !is_local && (!cfg.verify_tls || cfg.expected_cert_sha256.is_none()) {
            return Err(ServiceError::Gateway(
                "non-loopback AI gateway requires AI_GATEWAY_VERIFY_TLS=1 and AI_GATEWAY_CERT_SHA256 certificate pinning".into(),
            ));
        }

        let expected_sha = match cfg.expected_cert_sha256.as_deref() {
            Some(hex_str) => Some(decode_sha256_hex(hex_str)?),
            None => None,
        };

        let provider = client_pqc_tls_provider();
        let client_config = if expected_sha.is_some() || !cfg.verify_tls {
            let verifier = Arc::new(PinnedCertVerifier {
                expected_sha256: expected_sha,
                allow_insecure_local: is_local && !cfg.verify_tls,
                algs: provider.signature_verification_algorithms,
            });
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| ServiceError::Gateway(format!("rustls protocol error: {e}")))?
                .dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth()
        } else {
            ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| ServiceError::Gateway(format!("rustls protocol error: {e}")))?
                .with_root_certificates(RootCertStore::empty())
                .with_no_client_auth()
        };

        let http = Client::builder()
            .https_only(true)
            .use_preconfigured_tls(client_config)
            .connect_timeout(cfg.connect_timeout)
            .timeout(cfg.request_timeout)
            .build()
            .map_err(|e| {
                ServiceError::Gateway(format!("failed building gateway HTTP client: {e}"))
            })?;

        let (server_kem_pk, server_sig_vk) = match bundle {
            Some(b) => {
                let (k, v) = b.to_crypto_keys()?;
                (Some(k), Some(v))
            }
            None => (None, None),
        };

        Ok(Self {
            base_url: cfg.gateway_url.trim_end_matches('/').to_string(),
            hmac_secret: cfg.hmac_secret,
            device_id: cfg.device_id,
            http,
            server_kem_pk,
            server_sig_vk,
        })
    }

    pub fn gateway_url(&self) -> &str {
        &self.base_url
    }

    /// Query `GET /health` over the pinned Hybrid PQC TLS connection.
    pub async fn health(&self) -> Result<Value> {
        let resp = self
            .http
            .get(format!("{}/health", self.base_url))
            .send()
            .await?
            .error_for_status()?;
        Ok(resp.json().await?)
    }

    /// Fetch and store the gateway's Hybrid ML-KEM-1024 + ML-DSA-65 public identity bundle.
    pub async fn fetch_public_keys(&mut self) -> Result<GatewayPublicBundle> {
        let resp = self
            .http
            .get(format!("{}/api/v1/public-key", self.base_url))
            .send()
            .await?
            .error_for_status()?;
        let bundle: GatewayPublicBundle = resp.json().await?;
        let (kem_pk, sig_vk) = bundle.to_crypto_keys()?;
        self.server_kem_pk = Some(kem_pk);
        self.server_sig_vk = Some(sig_vk);
        Ok(bundle)
    }

    /// Send a `v3.0` Hybrid PQC (`ML-KEM-1024 + X25519`, `XChaCha20-Poly1305`, `HMAC-SHA3-256`)
    /// AI request and verify the gateway's dual `ML-DSA-65 + Ed25519` response signature.
    pub async fn send_v3(&self, operation: &str, data: &Value) -> Result<Value> {
        let kem_pk = self
            .server_kem_pk
            .as_ref()
            .ok_or_else(|| ServiceError::Gateway("gateway public KEM key not loaded".into()))?;
        let sig_vk = self
            .server_sig_vk
            .as_ref()
            .ok_or_else(|| ServiceError::Gateway("gateway verifying key not loaded".into()))?;

        let (kem_ct, session_key) = kem_pk.encapsulate()?;
        let request_id = Uuid::new_v4().to_string();
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;

        let plaintext = Zeroizing::new(
            serde_json::to_vec(&json!({
                "operation": operation,
                "data": data,
            }))
            .map_err(|e| ServiceError::Gateway(format!("serialize error: {e}")))?,
        );
        let payload_hash = sha3_256_digest(&plaintext);
        let aad = apm_crypto::gateway_wire::v3_request_aad(&self.device_id, &request_id);

        let blob = xchacha_encrypt(&session_key, &plaintext, &aad)?;
        let (nonce_bytes, ct_bytes) = blob.split_at(24);
        let nonce_b64 = STANDARD.encode(nonce_bytes);
        let enc_payload_b64 = STANDARD.encode(ct_bytes);

        let mac_msg = apm_crypto::gateway_wire::v3_hmac_signing_input(
            apm_crypto::gateway_wire::GATEWAY_V3_VERSION,
            &self.device_id,
            &request_id,
            timestamp,
            &nonce_b64,
            &enc_payload_b64,
        );
        let signature = hmac_sha3_256(&self.hmac_secret, &mac_msg)?;

        let packet = json!({
            "version": "3.0",
            "device_id": self.device_id,
            "request_id": request_id,
            "timestamp": timestamp,
            "nonce": nonce_b64,
            "eph_x25519_pk": STANDARD.encode(kem_ct.eph_x25519_pk),
            "mlkem1024_ct": STANDARD.encode(&kem_ct.mlkem1024_ct),
            "encrypted_payload": enc_payload_b64,
            "payload_hash": STANDARD.encode(payload_hash),
            "signature": STANDARD.encode(signature),
        });

        let resp = self
            .http
            .post(format!("{}/api/v1/ai", self.base_url))
            .json(&packet)
            .send()
            .await?;

        let status = resp.status();
        let body: Value = resp.json().await?;
        if !status.is_success() || body.get("status").and_then(|s| s.as_str()) != Some("success") {
            let err_msg = body
                .get("error")
                .and_then(|e| e.as_str())
                .unwrap_or("unknown gateway error");
            return Err(ServiceError::Gateway(format!(
                "gateway returned {status}: {err_msg}"
            )));
        }

        let encrypted = body.get("encrypted").ok_or_else(|| {
            ServiceError::Gateway(
                "gateway returned unencrypted response — rejecting fail-closed".into(),
            )
        })?;
        let resp_nonce = STANDARD
            .decode(
                encrypted
                    .get("nonce")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
            )
            .map_err(|_| ServiceError::Gateway("invalid response nonce b64".into()))?;
        let resp_ct = STANDARD
            .decode(
                encrypted
                    .get("encrypted_data")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
            )
            .map_err(|_| ServiceError::Gateway("invalid response encrypted_data b64".into()))?;
        let mldsa65_sig = STANDARD
            .decode(
                encrypted
                    .get("mldsa65_sig")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
            )
            .map_err(|_| ServiceError::Gateway("missing response mldsa65_sig".into()))?;
        let ed25519_sig = STANDARD
            .decode(
                encrypted
                    .get("ed25519_sig")
                    .and_then(|v| v.as_str())
                    .unwrap_or(""),
            )
            .map_err(|_| ServiceError::Gateway("missing response ed25519_sig".into()))?;

        let sig_msg =
            apm_crypto::gateway_wire::v3_response_sig_input(&resp_nonce, &resp_ct, &aad);
        sig_vk.verify(
            &sig_msg,
            &HybridSignature {
                mldsa65_sig,
                ed25519_sig,
            },
        )?;

        if resp_nonce.len() != 24 {
            return Err(ServiceError::Gateway(
                "response nonce must be 24 bytes".into(),
            ));
        }
        let mut aead_blob = Vec::with_capacity(24 + resp_ct.len());
        aead_blob.extend_from_slice(&resp_nonce);
        aead_blob.extend_from_slice(&resp_ct);
        let resp_pt = xchacha_decrypt(&session_key, &aead_blob, &aad)?;
        let parsed: Value = serde_json::from_slice(&resp_pt)
            .map_err(|e| ServiceError::Gateway(format!("invalid decrypted JSON: {e}")))?;
        Ok(parsed)
    }

    /// Send an arbitrary raw packet (for legacy `v2.0` rejection & negative tests).
    pub async fn send_raw_packet(
        &self,
        raw_packet: &Value,
    ) -> Result<(reqwest::StatusCode, Value)> {
        let resp = self
            .http
            .post(format!("{}/api/v1/ai", self.base_url))
            .json(raw_packet)
            .send()
            .await?;
        let status = resp.status();
        let val = resp.json().await?;
        Ok((status, val))
    }

    /// Build a dummy nonce helper for negative client tests.
    pub fn random_nonce_b64() -> Result<String> {
        let bytes = random_bytes::<24>()?;
        Ok(STANDARD.encode(bytes))
    }
}

pub fn is_loopback_gateway_url(url: &str) -> Result<bool> {
    let parsed = Url::parse(url)
        .map_err(|e| ServiceError::Gateway(format!("invalid gateway URL '{url}': {e}")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| ServiceError::Gateway("gateway URL missing host".into()))?
        .trim_matches(['[', ']'])
        .to_ascii_lowercase();
    Ok(matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1"))
}

fn env_bool(key: &str, default: bool) -> bool {
    std::env::var(key)
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(default)
}

fn normalize_hex(input: &str) -> String {
    input
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn decode_sha256_hex(hex_str: &str) -> Result<[u8; 32]> {
    let normalized = normalize_hex(hex_str);
    let raw = hex::decode(normalized)
        .map_err(|_| ServiceError::Gateway("invalid SHA-256 certificate pin hex".into()))?;
    raw.as_slice()
        .try_into()
        .map_err(|_| ServiceError::Gateway("certificate pin must be 32-byte SHA-256".into()))
}
