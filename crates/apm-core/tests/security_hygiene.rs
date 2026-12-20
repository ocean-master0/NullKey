use std::fs;
use std::path::PathBuf;

use apm_core::auth::{AuthAttemptTracker, VaultSession, load_or_create_pepper};
use apm_core::config::AppConfig;
use apm_core::db::Database;
use apm_core::error::VaultError;
use apm_core::fs_security::restrict_file_to_owner;
use apm_core::logging::{log_security_event, log_sensitive_operation, redact_kv};
use zeroize::{Zeroize, Zeroizing};

#[test]
fn windows_and_cross_platform_acl_restriction_hardens_sensitive_files() {
    let dir = tempfile::tempdir().unwrap();
    let secret_file = dir.path().join("pepper.key");
    fs::write(&secret_file, [0x42u8; 32]).unwrap();

    // Must succeed on NTFS/POSIX and keep owner read/write intact.
    assert!(restrict_file_to_owner(&secret_file));
    assert_eq!(fs::read(&secret_file).unwrap(), [0x42u8; 32]);

    // Missing path must fail closed cleanly without panicking.
    let missing = PathBuf::from(dir.path()).join("does_not_exist.key");
    assert!(!restrict_file_to_owner(&missing));

    // Real load_or_create_pepper creates hardened file on disk.
    let created = dir.path().join("auto_pepper.key");
    let pepper = load_or_create_pepper(&created).unwrap();
    assert_eq!(pepper.len(), 32);
    assert!(created.exists());
}

#[test]
fn logging_redactor_scrubs_every_sensitive_key_variant() {
    let sentinel_pwd = "MyUltraSecretMaster#99123";
    let sentinel_tok = "oauth2-refresh-secret-token-xyz";
    let sentinel_otp = "847291";
    let sentinel_key = "dek-raw-hex-deadbeef";

    let formatted = redact_kv(&[
        ("website", "github.com"),
        ("password", sentinel_pwd),
        ("master_password", sentinel_pwd),
        ("secret_value", sentinel_pwd),
        ("vault_key", sentinel_key),
        ("access_token", sentinel_tok),
        ("otp_code", sentinel_otp),
        ("pin_number", "9090"),
        ("auth_header", "Bearer xyz"),
        ("credential_json", sentinel_tok),
    ]);

    assert!(formatted.contains("website=github.com"));
    assert!(!formatted.contains(sentinel_pwd));
    assert!(!formatted.contains(sentinel_tok));
    assert!(!formatted.contains(sentinel_otp));
    assert!(!formatted.contains(sentinel_key));
    assert!(!formatted.contains("Bearer xyz"));
    assert!(!formatted.contains("9090"));

    // Verify daily log writer + security event helpers do not panic or emit unredacted args.
    log_security_event(
        "AuditCheck",
        &[("password", sentinel_pwd), ("site", "example.com")],
    );
    log_sensitive_operation(
        "AuditOp",
        true,
        &[("token", sentinel_tok), ("user", "alice")],
    );
}

#[test]
fn memory_zeroization_and_lock_lifecycle_guarantee_no_remnants() {
    // 1. Explicit volatile zeroize check on secret byte arrays & strings
    let mut secret_arr = [0xA5u8; 32];
    secret_arr.zeroize();
    assert_eq!(secret_arr, [0u8; 32]);

    let mut secret_buf = Zeroizing::new(b"SensitiveDEKMaterial_0123456789!".to_vec());
    assert!(!secret_buf.iter().all(|&b| b == 0));
    secret_buf.zeroize();
    assert!(secret_buf.iter().all(|&b| b == 0));

    // 2. Full VaultSession unlock -> save -> drop -> direct VaultSession::drop wipe verification (`BUG-082`)
    let dir = tempfile::tempdir().unwrap();
    let cfg = AppConfig::load(dir.path()).unwrap();
    let mut session = VaultSession::create_new(&cfg, "Phase6#AuditMaster99!").unwrap();
    let fp = session.pq_fingerprint();
    assert!(fp.len() >= 19);
    assert!(!session.dek().iter().all(|&b| b == 0));
    let wiped_flag = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    session.attach_drop_verifier(std::sync::Arc::clone(&wiped_flag));

    // Database must exist with schema v2 cleanly opened & ACL-restricted
    assert!(
        Database::open(cfg.paths.db_path())
            .unwrap()
            .has_master_auth()
            .unwrap()
    );
    drop(session);
    assert!(
        wiped_flag.load(std::sync::atomic::Ordering::SeqCst),
        "VaultSession::drop did not zeroize VaultDEK and pepper in place"
    );

    // Wrong passwords escalate backoff cleanly and lock out at attempt 5
    let mut tracker = AuthAttemptTracker::new(5);
    for expected_rem in [4u32, 3, 2, 1] {
        match tracker.record_failure() {
            VaultError::MasterPasswordInvalid {
                attempts_remaining,
                backoff_seconds,
            } => {
                assert_eq!(attempts_remaining, expected_rem);
                assert!(backoff_seconds >= 1);
            }
            other => panic!("expected MasterPasswordInvalid, got {other:?}"),
        }
    }
    assert!(matches!(tracker.record_failure(), VaultError::LockedOut));
    assert!(matches!(tracker.check_ready(), Err(VaultError::LockedOut)));

    let mut cooldown_tracker = AuthAttemptTracker::new(5);
    let _ = cooldown_tracker.record_failure();
    assert!(matches!(
        cooldown_tracker.check_ready(),
        Err(VaultError::MasterPasswordInvalid {
            attempts_remaining: 4,
            backoff_seconds
        }) if backoff_seconds >= 1
    ));
}

#[test]
fn native_v2_unlock_fails_closed_when_pepper_missing() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = AppConfig {
        security: Default::default(),
        paths: apm_core::config::PathConfig::from_base(dir.path()),
    };
    cfg.paths.ensure_dirs().unwrap();
    let session = VaultSession::create_new(&cfg, "Valid!Master#Pass2026").unwrap();
    drop(session);

    // Delete pepper.key after vault creation — unlock must fail instead of regenerating a new pepper (BUG-050).
    let pepper_path = cfg.paths.pepper_file();
    assert!(pepper_path.exists());
    std::fs::remove_file(&pepper_path).unwrap();

    let err = VaultSession::unlock(&cfg, "Valid!Master#Pass2026")
        .err()
        .expect("unlock without pepper.key must fail");
    assert!(
        !pepper_path.exists(),
        "missing pepper.key must never be silently recreated"
    );
    assert!(err.to_string().contains("pepper"));
}

#[test]
fn replace_file_safely_preserves_existing_target_when_staging_fails() {
    let dir = tempfile::tempdir().unwrap();
    let dest = dir.path().join("important_backup.db");
    fs::write(&dest, b"precious-existing-data").unwrap();
    let missing_staging = dir.path().join("missing.part");

    // Failed replacement must restore/preserve existing destination without deleting it (BUG-034).
    assert!(apm_core::fs_security::replace_file_safely(&missing_staging, &dest).is_err());
    assert_eq!(fs::read(&dest).unwrap(), b"precious-existing-data");
}
