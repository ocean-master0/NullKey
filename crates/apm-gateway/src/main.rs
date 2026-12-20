//! Standalone Post-Quantum AI Gateway binary (`apm-gateway`).

use std::path::PathBuf;
use std::process::ExitCode;

use apm_gateway::nvidia::NvidiaConfig;
use apm_gateway::server::{GatewayConfig, start_https_gateway, validate_hmac_secret};
use clap::Parser;
use tokio::sync::oneshot;

#[derive(Parser)]
#[command(
    name = "apm-gateway",
    version,
    about = "Post-Quantum Encrypted AI Gateway (ML-KEM-1024 + X25519 + X25519MLKEM768 TLS)"
)]
struct Args {
    #[arg(long, env = "AI_GATEWAY_HOST", default_value = "127.0.0.1")]
    host: String,
    #[arg(long, env = "AI_GATEWAY_PORT", default_value_t = 8443)]
    port: u16,
    #[arg(long, env = "AI_GATEWAY_HMAC_SECRET")]
    hmac_secret: String,
    #[arg(long, env = "AI_GATEWAY_ALLOW_LEGACY_V2", default_value_t = false)]
    allow_legacy_v2: bool,
    #[arg(long, env = "AI_GATEWAY_RATE_LIMIT", default_value_t = 60)]
    rate_limit: usize,
    #[arg(long = "dev", env = "AI_GATEWAY_DEV", default_value_t = false)]
    dev_tls: bool,
    #[arg(long, env = "AI_GATEWAY_CERT_PATH")]
    cert_path: Option<PathBuf>,
    #[arg(long, env = "AI_GATEWAY_KEY_PATH")]
    key_path: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let _ = dotenvy::dotenv();
    let _ = dotenvy::from_filename(".env_gateway");
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let args = Args::parse();
    let hmac_secret = match validate_hmac_secret(&args.hmac_secret) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("critical: {err}");
            return ExitCode::FAILURE;
        }
    };

    let cfg = GatewayConfig {
        host: args.host,
        port: args.port,
        hmac_secret,
        allow_legacy_v2: args.allow_legacy_v2,
        rate_limit_max: args.rate_limit,
        dev_tls: args.dev_tls,
        cert_path: args.cert_path,
        key_path: args.key_path,
        nvidia: NvidiaConfig::from_env(),
    };

    let (_tx, rx) = oneshot::channel();
    match start_https_gateway(cfg, rx).await {
        Ok(running) => {
            tracing::info!(
                addr = %running.addr,
                cert_sha256 = %running.cert_sha256,
                allow_legacy_v2 = args.allow_legacy_v2,
                "Post-Quantum AI Gateway listening over HTTPS (X25519MLKEM768 preferred)"
            );
            println!("Listening on https://{}", running.addr);
            println!("Leaf Cert SHA-256: {}", running.cert_sha256);
            println!(
                "ML-KEM-1024 + X25519 Public Key Bundle Ready (v{})",
                running.public_keys.version
            );
            let _ = tokio::signal::ctrl_c().await;
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("gateway startup failed: {err}");
            ExitCode::FAILURE
        }
    }
}
