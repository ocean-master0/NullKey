use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::{ConnectInfo, Extension, State};
use axum::http::StatusCode;
use axum::response::Json;
use axum::routing::{get, post};
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as HyperAutoBuilder;
use hyper_util::service::TowerToHyperService;
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;
use tower::Service;
use zeroize::Zeroizing;

use crate::error::{GatewayError, Result};
use crate::nvidia::{NvidiaClient, NvidiaConfig};
use crate::packet::{
    GatewayKeyRing, PublicKeyResponse, encrypt_outgoing_response, process_incoming_packet,
};
use crate::pq_tls::{generate_dev_tls_identity, pqc_tls_provider};
use crate::rate_limit::{
    DEFAULT_RATE_LIMIT_MAX, DEFAULT_RATE_LIMIT_WINDOW_SECS, RateLimiter, ReplayCache,
};

#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub host: String,
    pub port: u16,
    pub hmac_secret: Zeroizing<Vec<u8>>,
    pub allow_legacy_v2: bool,
    pub rate_limit_max: usize,
    pub dev_tls: bool,
    pub cert_path: Option<PathBuf>,
    pub key_path: Option<PathBuf>,
    pub nvidia: NvidiaConfig,
}

pub fn validate_hmac_secret(raw: &str) -> Result<Zeroizing<Vec<u8>>> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || matches!(
            trimmed,
            "change-me-in-production" | "your-shared-secret-change-me"
        )
    {
        return Err(GatewayError::Config(
            "AI_GATEWAY_HMAC_SECRET must be set to a strong non-default secret".into(),
        ));
    }
    Ok(Zeroizing::new(trimmed.as_bytes().to_vec()))
}

pub struct GatewayState {
    pub keyring: GatewayKeyRing,
    pub hmac_secret: Zeroizing<Vec<u8>>,
    pub nvidia: NvidiaClient,
    pub allow_legacy_v2: bool,
    pub rate_limiter: Mutex<RateLimiter>,
    pub replay_cache: Mutex<ReplayCache>,
    pub last_kx_group: Mutex<Option<String>>,
}

impl GatewayState {
    pub fn from_config(cfg: &GatewayConfig) -> Result<Self> {
        let keyring = GatewayKeyRing::generate(cfg.allow_legacy_v2)?;
        Ok(Self {
            keyring,
            hmac_secret: cfg.hmac_secret.clone(),
            nvidia: NvidiaClient::new(cfg.nvidia.clone()),
            allow_legacy_v2: cfg.allow_legacy_v2,
            rate_limiter: Mutex::new(RateLimiter::new(
                cfg.rate_limit_max,
                DEFAULT_RATE_LIMIT_WINDOW_SECS,
            )),
            replay_cache: Mutex::new(ReplayCache::default()),
            last_kx_group: Mutex::new(None),
        })
    }
}

pub fn build_router(state: Arc<GatewayState>) -> Router {
    Router::new()
        .route("/health", get(handle_health))
        .route("/api/v1/public-key", get(handle_public_key))
        .route("/api/v1/ai", post(handle_ai))
        .with_state(state)
}

async fn handle_health() -> Json<Value> {
    Json(json!({
        "status": "healthy",
        "timestamp": ReplayCache::unix_now(),
        "version": "3.0",
        "pqc": "ML-KEM-1024+X25519",
    }))
}

async fn handle_public_key(State(state): State<Arc<GatewayState>>) -> Json<PublicKeyResponse> {
    Json(state.keyring.public_key_response())
}

async fn handle_ai(
    State(state): State<Arc<GatewayState>>,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    packet_result: std::result::Result<Json<Value>, axum::extract::rejection::JsonRejection>,
) -> std::result::Result<(StatusCode, Json<Value>), GatewayError> {
    let client_ip = connect_info
        .map(|Extension(ci)| ci.0.ip().to_string())
        .unwrap_or_else(|| "local".to_string());

    {
        let mut rl = state
            .rate_limiter
            .lock()
            .map_err(|_| GatewayError::Config("rate limiter mutex poisoned".into()))?;
        if !rl.allow(&client_ip) {
            return Err(GatewayError::RateLimited);
        }
    }

    let Json(raw_json) =
        packet_result.map_err(|e| GatewayError::BadRequest(format!("invalid JSON body: {e}")))?;

    let state_crypto = Arc::clone(&state);
    let processed = tokio::task::spawn_blocking(move || {
        // Keep replay mutex and PQ decapsulation inside dedicated blocking thread off async workers (`BUG-055`).
        let mut replay = state_crypto
            .replay_cache
            .lock()
            .map_err(|_| GatewayError::Config("replay cache mutex poisoned".into()))?;
        process_incoming_packet(
            &raw_json,
            &state_crypto.keyring,
            &state_crypto.hmac_secret,
            &mut replay,
            state_crypto.allow_legacy_v2,
        )
    })
    .await
    .map_err(|e| GatewayError::Config(format!("gateway crypto task failed: {e}")))??;

    tracing::info!(
        request_id = %processed.request_id,
        device_id = %processed.device_id,
        operation = %processed.payload.operation,
        "processed encrypted gateway request"
    );

    let ai_resp = state
        .nvidia
        .call_or_fallback(&processed.payload.operation, &processed.payload.data)
        .await
        .ok_or_else(|| {
            GatewayError::Upstream(format!(
                "unsupported AI operation '{}'",
                processed.payload.operation
            ))
        })?;

    let resp_value = serde_json::to_value(&ai_resp)
        .map_err(|e| GatewayError::Config(format!("serialize response error: {e}")))?;
    let encrypted = encrypt_outgoing_response(
        &resp_value,
        &processed.session_key,
        &processed.response_mode,
        &state.keyring,
    )?;

    Ok((
        StatusCode::OK,
        Json(json!({
            "status": "success",
            "encrypted": encrypted,
        })),
    ))
}

pub struct RunningHttpsGateway {
    pub addr: SocketAddr,
    pub public_keys: PublicKeyResponse,
    pub cert_sha256: String,
    pub state: Arc<GatewayState>,
    pub join_handle: tokio::task::JoinHandle<()>,
}

/// Start HTTPS Axum server configured with Hybrid Post-Quantum `X25519MLKEM768` TLS 1.3.
pub async fn start_https_gateway(
    cfg: GatewayConfig,
    mut shutdown_rx: oneshot::Receiver<()>,
) -> Result<RunningHttpsGateway> {
    let state = Arc::new(GatewayState::from_config(&cfg)?);
    let (cert_chain, key_der, cert_sha256) = resolve_tls_identity(&cfg)?;

    let server_config = ServerConfig::builder_with_provider(pqc_tls_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| GatewayError::Config(format!("tls protocol error: {e}")))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key_der)
        .map_err(|e| GatewayError::Config(format!("tls cert error: {e}")))?;

    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let bind_addr: SocketAddr = format!("{}:{}", cfg.host, cfg.port)
        .parse()
        .map_err(|e| GatewayError::Config(format!("invalid listen address: {e}")))?;
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| GatewayError::Config(format!("failed binding {bind_addr}: {e}")))?;
    let actual_addr = listener
        .local_addr()
        .map_err(|e| GatewayError::Config(format!("local_addr failed: {e}")))?;

    let app = build_router(Arc::clone(&state));
    let state_for_loop = Arc::clone(&state);
    let public_keys = state.keyring.public_key_response();

    let conn_limit = Arc::new(tokio::sync::Semaphore::new(256));
    let join_handle = tokio::spawn(async move {
        let http_builder = HyperAutoBuilder::new(TokioExecutor::new());
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    let Ok((tcp_stream, remote_addr)) = accepted else {
                        break;
                    };
                    let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                        continue;
                    };
                    let acceptor = acceptor.clone();
                    let mut svc = app.clone().into_service();
                    let state_ref = Arc::clone(&state_for_loop);
                    let builder = http_builder.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        // Enforce TLS handshake & HTTP connection timeouts to prevent Slowloris DoS (`BUG-022`).
                        let Ok(Ok(tls_stream)) = tokio::time::timeout(
                            std::time::Duration::from_secs(10),
                            acceptor.accept(tcp_stream),
                        )
                        .await
                        else {
                            return;
                        };
                        if let Some(kx) = tls_stream.get_ref().1.negotiated_key_exchange_group()
                            && let Ok(mut guard) = state_ref.last_kx_group.lock()
                        {
                            *guard = Some(format!("{:?}", kx.name()));
                        }
                        let io = TokioIo::new(tls_stream);
                        let tower_svc = tower::service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                            req.extensions_mut().insert(ConnectInfo(remote_addr));
                            svc.call(req)
                        });
                        let hyper_svc = TowerToHyperService::new(tower_svc);
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_secs(120),
                            builder.serve_connection(io, hyper_svc),
                        )
                        .await;
                    });
                }
            }
        }
    });

    Ok(RunningHttpsGateway {
        addr: actual_addr,
        public_keys,
        cert_sha256,
        state,
        join_handle,
    })
}

fn resolve_tls_identity(
    cfg: &GatewayConfig,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>, String)> {
    if cfg.dev_tls {
        let (cert, key, fp) = generate_dev_tls_identity()
            .map_err(|e| GatewayError::Config(format!("dev cert generation failed: {e}")))?;
        return Ok((vec![cert], key, fp));
    }
    let Some(ref cert_path) = cfg.cert_path else {
        return Err(GatewayError::Config(
            "AI_GATEWAY_CERT_PATH missing in production mode (or enable --dev / AI_GATEWAY_DEV=1)"
                .into(),
        ));
    };
    let Some(ref key_path) = cfg.key_path else {
        return Err(GatewayError::Config(
            "AI_GATEWAY_KEY_PATH missing in production mode".into(),
        ));
    };

    let cert_pem = std::fs::read_to_string(cert_path)
        .map_err(|e| GatewayError::Config(format!("cannot read TLS cert: {e}")))?;
    let key_pem = std::fs::read_to_string(key_path)
        .map_err(|e| GatewayError::Config(format!("cannot read TLS key: {e}")))?;

    let certs = pem_to_certs_der(&cert_pem)?;
    let key = pem_to_key_der(&key_pem)?;

    let mut digest = [0u8; 32];
    digest.copy_from_slice(&Sha256::digest(certs[0].as_ref()));
    let fp_hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    Ok((certs, key, fp_hex))
}

pub fn pem_to_certs_der(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    use rsa::pkcs8::der::pem::decode_vec;
    let mut certs = Vec::new();
    let mut rest = pem;
    let end_marker = "-----END CERTIFICATE-----";
    while let Some(begin_idx) = rest.find("-----BEGIN ") {
        let after_begin = &rest[begin_idx..];
        let Some(end_line_start) = after_begin.find(end_marker) else {
            break;
        };
        let block_end = end_line_start + end_marker.len();
        let block = &after_begin[..block_end];
        let (label, der) = decode_vec(block.as_bytes())
            .map_err(|e| GatewayError::Config(format!("invalid TLS cert PEM: {e}")))?;
        if !label.contains("CERTIFICATE") {
            return Err(GatewayError::Config(
                "expected CERTIFICATE PEM block".into(),
            ));
        }
        certs.push(CertificateDer::from(der));
        rest = &after_begin[block_end..];
    }
    if certs.is_empty() {
        let (label, der) = decode_vec(pem.as_bytes())
            .map_err(|e| GatewayError::Config(format!("invalid TLS cert PEM: {e}")))?;
        if !label.contains("CERTIFICATE") {
            return Err(GatewayError::Config(
                "expected CERTIFICATE PEM block".into(),
            ));
        }
        certs.push(CertificateDer::from(der));
    }
    Ok(certs)
}

pub fn pem_to_key_der(pem: &str) -> Result<PrivateKeyDer<'static>> {
    use rsa::pkcs8::der::pem::decode_vec;
    let (label, der) = decode_vec(pem.as_bytes())
        .map_err(|e| GatewayError::Config(format!("invalid TLS key PEM: {e}")))?;
    if label == "RSA PRIVATE KEY" || label.contains("RSA PRIVATE KEY") {
        return Ok(PrivateKeyDer::Pkcs1(der.into()));
    }
    if label == "EC PRIVATE KEY" || label.contains("EC PRIVATE KEY") {
        return Ok(PrivateKeyDer::Sec1(der.into()));
    }
    if label == "PRIVATE KEY" || label.contains("PRIVATE KEY") {
        return Ok(PrivateKeyDer::Pkcs8(der.into()));
    }
    Err(GatewayError::Config(format!(
        "unsupported TLS private key PEM label: {label}"
    )))
}

pub fn default_gateway_config_for_tests(hmac_secret: &str, allow_legacy_v2: bool) -> GatewayConfig {
    GatewayConfig {
        host: "127.0.0.1".into(),
        port: 0,
        hmac_secret: validate_hmac_secret(hmac_secret).expect("valid test hmac secret"),
        allow_legacy_v2,
        rate_limit_max: DEFAULT_RATE_LIMIT_MAX,
        dev_tls: true,
        cert_path: None,
        key_path: None,
        nvidia: NvidiaConfig {
            api_key: String::new(),
            ..NvidiaConfig::default()
        },
    }
}
