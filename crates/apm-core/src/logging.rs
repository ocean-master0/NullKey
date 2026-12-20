use std::path::Path;

use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::EnvFilter;

const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "secret",
    "key",
    "token",
    "otp",
    "master_password",
    "pin",
    "auth",
    "credential",
];

/// Redact sensitive key-value pairs before logging (`logger.py` parity).
pub fn redact_kv<'a>(pairs: &[(&'a str, &'a str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| {
            let lower = k.to_ascii_lowercase();
            if SENSITIVE_KEYS.iter().any(|sk| lower.contains(sk)) {
                format!("{k}=***REDACTED***")
            } else {
                format!("{k}={v}")
            }
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

/// Emit a redacted security audit event.
pub fn log_security_event(event: &str, pairs: &[(&str, &str)]) {
    let extra = redact_kv(pairs);
    tracing::warn!(target: "security", "SECURITY: {} | {}", event, extra);
}

/// Emit a redacted sensitive-operation audit event.
pub fn log_sensitive_operation(operation: &str, success: bool, pairs: &[(&str, &str)]) {
    let status = if success { "SUCCESS" } else { "FAILED" };
    let extra = redact_kv(pairs);
    if success {
        tracing::info!(target: "security", "OPERATION: {} - {} | {}", operation, status, extra);
    } else {
        tracing::error!(target: "security", "OPERATION: {} - {} | {}", operation, status, extra);
    }
}

/// Initialize rotating daily file + filtered console logging. Keep the returned `WorkerGuard` alive.
pub fn init_logging(log_dir: &Path) -> WorkerGuard {
    let file_appender = tracing_appender::rolling::daily(log_dir, "password_manager.log");
    let (non_blocking, guard) = tracing_appender::non_blocking(file_appender);

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(non_blocking)
        .with_ansi(false)
        .try_init();

    guard
}
