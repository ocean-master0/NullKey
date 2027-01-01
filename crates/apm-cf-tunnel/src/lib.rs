//! Pure-Rust ephemeral Cloudflare Quick Tunnel wrapper (`Phase 1` spike).
//!
//! Security & mobile design goals:
//! - Zero external Go binary (`cloudflared` is NOT bundled or downloaded).
//! - Pure-Rust `quinn` + `rustls` (`ring` backend, no `aws-lc-rs`, no C++/protoc).
//! - Validates returned tunnel URLs strictly against `https://*.trycloudflare.com`.
//! - Maps QUIC/UDP dial timeouts cleanly to [`CfTunnelError::UdpBlocked`].
//! - Bounds graceful shutdown (upstream `shutdown_with` uses a 30s internal grace).

use std::time::Duration;

use cloudflare_quick_tunnel::{QuickTunnelHandle, QuickTunnelManager, TunnelError};
use thiserror::Error;
use uuid::Uuid;

pub const DEFAULT_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(25);
pub const DEFAULT_SHUTDOWN_GRACE: Duration = Duration::from_secs(6);
pub const DEFAULT_MOBILE_HA_CONNECTIONS: u8 = 1;
pub const MAX_MOBILE_HA_CONNECTIONS: u8 = 2;
pub const DEFAULT_USER_AGENT: &str = "NullKey-QuickShare/1.0";

const TRYCLOUDFLARE_SUFFIX: &str = ".trycloudflare.com";

#[derive(Debug, Clone)]
pub struct CfTunnelConfig {
    pub local_port: u16,
    pub discovery_timeout: Duration,
    pub shutdown_grace: Duration,
    pub ha_connections: u8,
    pub user_agent: String,
}

impl CfTunnelConfig {
    pub fn new(local_port: u16) -> Self {
        Self {
            local_port,
            discovery_timeout: DEFAULT_DISCOVERY_TIMEOUT,
            shutdown_grace: DEFAULT_SHUTDOWN_GRACE,
            ha_connections: DEFAULT_MOBILE_HA_CONNECTIONS,
            user_agent: DEFAULT_USER_AGENT.to_string(),
        }
    }

    pub fn normalized(mut self) -> Result<Self, CfTunnelError> {
        if self.local_port == 0 {
            return Err(CfTunnelError::InvalidConfig(
                "local_port must be in 1..=65535".into(),
            ));
        }
        self.discovery_timeout = self
            .discovery_timeout
            .clamp(Duration::from_secs(5), Duration::from_secs(45));
        self.shutdown_grace = self
            .shutdown_grace
            .clamp(Duration::from_secs(1), Duration::from_secs(10));
        self.ha_connections = self.ha_connections.clamp(1, MAX_MOBILE_HA_CONNECTIONS);
        if self.user_agent.trim().is_empty() {
            self.user_agent = DEFAULT_USER_AGENT.to_string();
        }
        Ok(self)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CfTunnelMetrics {
    pub streams_total: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub reconnects: u64,
}

#[derive(Debug, Error)]
pub enum CfTunnelError {
    #[error("invalid tunnel configuration: {0}")]
    InvalidConfig(String),

    #[error("unexpected tunnel URL from provisioning API: {0}")]
    InvalidPublicUrl(String),

    #[error("Cloudflare edge discovery failed: {0}")]
    DiscoveryFailed(String),

    #[error(
        "QUIC/UDP 7844 handshake failed (network may block UDP — switch to Self-Hosted Relay): {0}"
    )]
    UdpBlocked(String),

    #[error("Cloudflare quick-tunnel provisioning failed: {0}")]
    ApiFailed(String),

    #[error("Cloudflare edge registration failed: {0}")]
    RegisterFailed(String),

    #[error("tunnel shutdown exceeded grace timeout")]
    ShutdownTimeout,

    #[error("internal tunnel error: {0}")]
    Internal(String),
}

pub struct CfTunnelHandle {
    pub public_url: String,
    pub tunnel_id: Uuid,
    pub edge_location: String,
    shutdown_grace: Duration,
    inner: Option<QuickTunnelHandle>,
}

impl CfTunnelHandle {
    pub fn metrics(&self) -> CfTunnelMetrics {
        let Some(ref h) = self.inner else {
            return CfTunnelMetrics::default();
        };
        let m = h.metrics();
        CfTunnelMetrics {
            streams_total: m.streams_total,
            bytes_in: m.bytes_in,
            bytes_out: m.bytes_out,
            reconnects: m.reconnects,
        }
    }

    /// Gracefully stop the tunnel, bounded strictly by `shutdown_grace` so UI/FGS
    /// revocation never hangs waiting on upstream's 30s default grace window.
    pub async fn shutdown(mut self) -> Result<(), CfTunnelError> {
        let Some(inner) = self.inner.take() else {
            return Ok(());
        };
        let grace = self.shutdown_grace;
        match tokio::time::timeout(grace, inner.shutdown_with(grace)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(classify_tunnel_error(e)),
            Err(_) => Err(CfTunnelError::ShutdownTimeout),
        }
    }
}

/// Strictly validate that a provisioned quick-tunnel URL uses `https://` and a
/// valid `*.trycloudflare.com` hostname with no userinfo, path, query, fragment, or port.
pub fn validate_quick_tunnel_url(raw: &str) -> Result<String, CfTunnelError> {
    let trimmed = raw.trim().trim_end_matches('/');
    let Some(host) = trimmed.strip_prefix("https://") else {
        return Err(CfTunnelError::InvalidPublicUrl(
            "URL must start with https://".into(),
        ));
    };
    if host.contains(['/', '?', '#', '@', ':', '\\']) || host.is_empty() {
        return Err(CfTunnelError::InvalidPublicUrl(
            "URL must contain only a clean hostname".into(),
        ));
    }
    let lower = host.to_ascii_lowercase();
    let Some(sub) = lower.strip_suffix(TRYCLOUDFLARE_SUFFIX) else {
        return Err(CfTunnelError::InvalidPublicUrl(
            "hostname must end with .trycloudflare.com".into(),
        ));
    };
    if sub.is_empty() || sub.len() > 128 {
        return Err(CfTunnelError::InvalidPublicUrl(
            "invalid subdomain length".into(),
        ));
    }
    let valid_labels = sub.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    if !valid_labels {
        return Err(CfTunnelError::InvalidPublicUrl(
            "invalid DNS label characters".into(),
        ));
    }
    Ok(format!("https://{lower}"))
}

pub fn classify_tunnel_error(err: TunnelError) -> CfTunnelError {
    match err {
        TunnelError::Discovery(msg) => CfTunnelError::DiscoveryFailed(msg),
        TunnelError::QuicDial { attempts, last } => {
            CfTunnelError::UdpBlocked(format!("after {attempts} attempt(s): {last}"))
        }
        TunnelError::Api(e) => CfTunnelError::ApiFailed(e.without_url().to_string()),
        TunnelError::ApiBusiness(errs) => {
            CfTunnelError::ApiFailed(format!("{} API error(s)", errs.len()))
        }
        TunnelError::ApiNonJson { status, .. } => {
            CfTunnelError::ApiFailed(format!("unexpected HTTP {status} from provisioning API"))
        }
        TunnelError::Register(msg) => CfTunnelError::RegisterFailed(msg),
        TunnelError::PermanentFailure(n) => {
            CfTunnelError::UdpBlocked(format!("tunnel dropped after {n} reconnect attempt(s)"))
        }
        TunnelError::Shutdown => CfTunnelError::Internal("tunnel shut down".into()),
        TunnelError::Internal(msg) => {
            if msg.contains("discovery_timeout") {
                CfTunnelError::UdpBlocked(msg)
            } else {
                CfTunnelError::Internal(msg)
            }
        }
    }
}

/// Start an ephemeral Cloudflare quick tunnel forwarding HTTPS traffic to `127.0.0.1:local_port`.
pub async fn start_quick_tunnel(config: CfTunnelConfig) -> Result<CfTunnelHandle, CfTunnelError> {
    let cfg = config.normalized()?;
    let handle = QuickTunnelManager::new(cfg.local_port)
        .with_timeout(cfg.discovery_timeout)
        .with_ha_connections(cfg.ha_connections)
        .with_user_agent(cfg.user_agent)
        .start()
        .await
        .map_err(classify_tunnel_error)?;

    let public_url = match validate_quick_tunnel_url(&handle.url) {
        Ok(u) => u,
        Err(e) => {
            let _ = tokio::time::timeout(Duration::from_secs(3), handle.shutdown()).await;
            return Err(e);
        }
    };

    Ok(CfTunnelHandle {
        public_url,
        tunnel_id: handle.tunnel_id,
        edge_location: handle.location.clone(),
        shutdown_grace: cfg.shutdown_grace,
        inner: Some(handle),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_expected_trycloudflare_urls() {
        assert_eq!(
            validate_quick_tunnel_url("https://bright-emerald-owl.trycloudflare.com/").unwrap(),
            "https://bright-emerald-owl.trycloudflare.com"
        );
        assert!(validate_quick_tunnel_url("http://bright-emerald-owl.trycloudflare.com").is_err());
        assert!(validate_quick_tunnel_url("https://evil.example.com").is_err());
        assert!(
            validate_quick_tunnel_url("https://trycloudflare.com").is_err(),
            "bare apex must be rejected"
        );
        assert!(validate_quick_tunnel_url("https://a.trycloudflare.com@evil.com").is_err());
        assert!(validate_quick_tunnel_url("https://a.trycloudflare.com:8443").is_err());
        assert!(validate_quick_tunnel_url("https://bad-.trycloudflare.com").is_err());
    }

    #[test]
    fn config_normalization_rejects_zero_port_and_clamps_bounds() {
        assert!(CfTunnelConfig::new(0).normalized().is_err());
        let mut cfg = CfTunnelConfig::new(8080);
        cfg.discovery_timeout = Duration::from_secs(1);
        cfg.shutdown_grace = Duration::from_secs(90);
        cfg.ha_connections = 9;
        cfg.user_agent = "   ".into();
        let norm = cfg.normalized().unwrap();
        assert_eq!(norm.discovery_timeout, Duration::from_secs(5));
        assert_eq!(norm.shutdown_grace, Duration::from_secs(10));
        assert_eq!(norm.ha_connections, MAX_MOBILE_HA_CONNECTIONS);
        assert_eq!(norm.user_agent, DEFAULT_USER_AGENT);
    }

    #[test]
    fn classifies_quic_failures_as_udp_blocked() {
        let err = classify_tunnel_error(TunnelError::QuicDial {
            attempts: 3,
            last: "handshake timed out".into(),
        });
        assert!(matches!(err, CfTunnelError::UdpBlocked(_)));
        let err2 = classify_tunnel_error(TunnelError::Discovery("no SRV records".into()));
        assert!(matches!(err2, CfTunnelError::DiscoveryFailed(_)));
    }

    /// Gated live spike test: set `NULLKEY_LIVE_CF_TUNNEL_TEST=1` to verify a real
    /// `https://*.trycloudflare.com` QUIC + Cap'n Proto tunnel against a loopback server.
    #[tokio::test]
    #[ignore]
    async fn live_trycloudflare_loopback_roundtrip() {
        if std::env::var_os("NULLKEY_LIVE_CF_TUNNEL_TEST").is_none() {
            return;
        }
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let port = listener.local_addr().expect("local addr").port();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    let body = "nullkey-cf-spike-ok";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let handle = start_quick_tunnel(CfTunnelConfig::new(port))
            .await
            .expect("quick tunnel start");
        assert!(handle.public_url.ends_with(TRYCLOUDFLARE_SUFFIX));
        let _ = handle.shutdown().await;
        server.abort();
    }
}
