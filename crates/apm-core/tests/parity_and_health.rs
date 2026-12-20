use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::Deserialize;
use zeroize::Zeroizing;

use apm_core::auth::{AuthAttemptTracker, login_backoff_seconds};
use apm_core::error::VaultError;
use apm_core::health::{HealthVaultItem, analyze_vault_health};
use apm_core::logging::redact_kv;
use apm_core::password_utils::{
    calculate_password_strength, calculate_strength_from_metadata, generate_password,
};

#[derive(Deserialize)]
struct GoldenVectors {
    password_strength_vectors: Vec<StrengthVector>,
    health_input: BTreeMap<String, String>,
    health_report: GoldenHealthReport,
}

#[derive(Deserialize)]
struct StrengthVector {
    password: String,
    score: u8,
}

#[derive(Deserialize)]
struct GoldenHealthReport {
    score: u8,
    total: usize,
    missing: Vec<String>,
    breakdown: GoldenBreakdown,
}

#[derive(Deserialize)]
struct GoldenBreakdown {
    weak: usize,
    fair: usize,
    strong: usize,
    missing: usize,
}

fn load_vectors() -> GoldenVectors {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("golden")
        .join("python_vectors.json");
    let raw = std::fs::read_to_string(&path).expect("read golden json");
    serde_json::from_str(&raw).expect("parse golden json")
}

#[test]
fn password_strength_matches_python_v1_exactly() {
    let v = load_vectors();
    for case in &v.password_strength_vectors {
        let rust_score = calculate_password_strength(&case.password);
        assert_eq!(
            rust_score, case.score,
            "strength mismatch for password {:?}",
            case.password
        );
    }
    assert_eq!(
        calculate_strength_from_metadata(0, true, true, true, true),
        0
    );
    assert!(calculate_strength_from_metadata(16, true, true, true, true) >= 85);
}

#[test]
fn vault_health_matches_python_v1_exactly() {
    let v = load_vectors();
    let items: Vec<HealthVaultItem> = v
        .health_input
        .iter()
        .map(|(site, pwd)| HealthVaultItem {
            site: site.clone(),
            password: Zeroizing::new(pwd.clone()),
            is_stale: false,
        })
        .collect();

    let report = analyze_vault_health(&items);
    assert_eq!(report.score, v.health_report.score);
    assert_eq!(report.total, v.health_report.total);
    assert_eq!(report.missing, v.health_report.missing);
    assert_eq!(report.breakdown.weak, v.health_report.breakdown.weak);
    assert_eq!(report.breakdown.fair, v.health_report.breakdown.fair);
    assert_eq!(report.breakdown.strong, v.health_report.breakdown.strong);
    assert_eq!(report.breakdown.missing, v.health_report.breakdown.missing);
    assert_eq!(report.reused_groups.len(), 1);
    assert_eq!(report.reused_groups[0], vec!["github.com", "gitlab.com"]);
}

#[test]
fn generator_enforces_min_length_and_class_diversity() {
    let pwd = generate_password(8, true, true, true, true).unwrap();
    assert_eq!(pwd.chars().count(), 12);
    assert!(pwd.chars().any(|c| c.is_ascii_uppercase()));
    assert!(pwd.chars().any(|c| c.is_ascii_lowercase()));
    assert!(pwd.chars().any(|c| c.is_ascii_digit()));
    assert!(pwd.chars().any(|c| !c.is_alphanumeric()));

    let long_pwd = generate_password(24, true, true, true, true).unwrap();
    assert_eq!(long_pwd.chars().count(), 24);
    assert!(calculate_password_strength(&long_pwd) >= 80);
}

#[test]
fn login_backoff_and_redaction() {
    assert_eq!(login_backoff_seconds(1), 1);
    assert_eq!(login_backoff_seconds(2), 2);
    assert_eq!(login_backoff_seconds(3), 4);
    assert_eq!(login_backoff_seconds(5), 16);
    assert_eq!(login_backoff_seconds(6), 30);
    assert_eq!(login_backoff_seconds(9), 30);

    let mut tracker = AuthAttemptTracker::new(5);
    for expected_rem in (1..=4).rev() {
        match tracker.record_failure() {
            VaultError::MasterPasswordInvalid {
                attempts_remaining, ..
            } => assert_eq!(attempts_remaining, expected_rem),
            other => panic!("unexpected error: {other:?}"),
        }
    }
    assert!(matches!(tracker.record_failure(), VaultError::LockedOut));

    let redacted = redact_kv(&[("user", "aarav"), ("master_password", "supersecret")]);
    assert_eq!(redacted, "user=aarav | master_password=***REDACTED***");
}
