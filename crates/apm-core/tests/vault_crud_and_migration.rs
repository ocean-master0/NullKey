use std::path::PathBuf;

use apm_core::backup_codes::{
    add_backup_codes, create_backup_platform, delete_backup_platform, list_backup_codes,
    list_backup_platforms, set_backup_code_used,
};
use apm_core::config::AppConfig;
use apm_core::db::Database;
use apm_core::error::VaultError;
use apm_core::notes::{delete_note, get_decrypted_note, list_note_summaries, save_note};
use apm_core::passwords::{
    delete_password, get_decrypted_password, list_password_summaries, repair_password,
    save_password,
};
use apm_core::vault::VaultSession;
use apm_crypto::aead::decrypt_v3_field_b64;
use tempfile::TempDir;

fn test_config(dir: &TempDir) -> AppConfig {
    let mut cfg = AppConfig {
        security: Default::default(),
        paths: apm_core::config::PathConfig::from_base(dir.path()),
    };
    cfg.paths.data_dir = dir.path().join("data");
    cfg.paths.export_dir = dir.path().join("exports");
    cfg.paths.log_dir = dir.path().join("logs");
    cfg.paths.ensure_dirs().unwrap();
    cfg
}

#[test]
fn fresh_v2_vault_crud_rotation_backup_restore() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(&dir);

    let session = VaultSession::create_new(&cfg, "Correct!Horse#Battery2026").unwrap();
    let dek = *session.dek();
    let fp = session.pq_fingerprint();
    assert!(fp.starts_with("PQ-"));

    // Passwords CRUD + duplicate protection
    let id = save_password(
        &session.db,
        &dek,
        "github.com",
        "aarav",
        "Pass123!@#",
        "dev note",
        false,
    )
    .unwrap();
    assert!(matches!(
        save_password(&session.db, &dek, "  GitHub.com ", "a", "b", "", false),
        Err(VaultError::DuplicateEntry(_))
    ));
    save_password(
        &session.db,
        &dek,
        "github.com",
        "aarav2",
        "NewPass123!@#",
        "updated",
        true,
    )
    .unwrap();

    let summaries = list_password_summaries(&session.db, &dek).unwrap();
    assert_eq!(summaries.len(), 1);
    let dec = get_decrypted_password(&session.db, &dek, id).unwrap();
    assert_eq!(dec.username, "aarav2");
    assert_eq!(dec.password.as_str(), "NewPass123!@#");

    // Notes CRUD
    let note_id = save_note(&session.db, &dek, "WiFi", "Pass999!", false).unwrap();
    assert_eq!(list_note_summaries(&session.db, &dek).unwrap().len(), 1);
    let dec_note = get_decrypted_note(&session.db, &dek, note_id).unwrap();
    assert_eq!(dec_note.content.as_str(), "Pass999!");

    // Backup codes CRUD
    let pid = create_backup_platform(
        &session.db,
        &dek,
        "GitHub",
        &["AAA-111".into(), "AAA-111".into(), "BBB-222".into()],
        Some(id),
    )
    .unwrap();
    add_backup_codes(&session.db, &dek, &pid, &["CCC-333".into()]).unwrap();
    let codes = list_backup_codes(&session.db, &dek, &pid).unwrap();
    assert_eq!(codes.len(), 3);
    set_backup_code_used(&session.db, codes[0].id, true).unwrap();
    let platforms = list_backup_platforms(&session.db).unwrap();
    assert_eq!(platforms[0].remaining, 2);
    assert_eq!(platforms[0].used, 1);

    // Online backup before delete, then delete + restore
    let backup_file = dir.path().join("snapshot.db");
    let stats = session.db.create_vault_backup(&backup_file).unwrap();
    assert_eq!(stats.passwords, 1);
    assert_eq!(stats.notes, 1);
    assert_eq!(stats.backup_codes, 3);

    assert!(delete_password(&session.db, id).unwrap());
    assert!(delete_note(&session.db, note_id).unwrap());
    assert!(delete_backup_platform(&session.db, &pid).unwrap());
    assert_eq!(list_password_summaries(&session.db, &dek).unwrap().len(), 0);

    let pre_snap = dir.path().join("pre_restore.db");
    let restored = session
        .db
        .restore_vault_backup(&backup_file, Some(&pre_snap))
        .unwrap();
    assert_eq!(restored.passwords, 1);
    assert!(pre_snap.exists());

    // Master password rotation keeps DEK & PQ fingerprint identical
    session
        .rotate_master_password(
            "Correct!Horse#Battery2026",
            "Rotated!Horse#Battery99",
            8,
            40,
        )
        .unwrap();
    drop(session);

    assert!(VaultSession::unlock(&cfg, "Correct!Horse#Battery2026").is_err());
    let reopened = VaultSession::unlock(&cfg, "Rotated!Horse#Battery99").unwrap();
    assert_eq!(reopened.pq_fingerprint(), fp);
    assert_eq!(*reopened.dek(), dek);
}

#[test]
fn python_v1_sample_db_migrates_losslessly_and_quarantines_corrupted_row() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(&dir);

    let v1_fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("golden")
        .join("v1_sample.db");
    std::fs::copy(&v1_fixture, cfg.paths.db_path()).unwrap();

    // Wrong password must fail BEFORE modifying schema_version
    assert!(VaultSession::unlock(&cfg, "wrong-password").is_err());
    assert_eq!(
        Database::open(cfg.paths.db_path())
            .unwrap()
            .schema_version()
            .unwrap(),
        1
    );

    // Unlock triggers atomic V1 -> V2 PQC migration
    let session = VaultSession::unlock(&cfg, "correct horse battery staple").unwrap();
    assert!(session.migrated_from_v1);
    assert_eq!(session.quarantined_count, 1);
    assert_eq!(session.db.schema_version().unwrap(), 2);

    // Verify pre-migration backup exists
    let backups: Vec<_> = std::fs::read_dir(cfg.paths.backups_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .collect();
    assert_eq!(backups.len(), 1);

    // Verify passwords (github.com, legacy.example.com, broken.example.com quarantined)
    let pwds = list_password_summaries(&session.db, session.dek()).unwrap();
    assert_eq!(pwds.len(), 3);

    let github = pwds.iter().find(|p| p.website == "github.com").unwrap();
    assert!(!github.quarantined);
    let github_dec = get_decrypted_password(&session.db, session.dek(), github.id).unwrap();
    assert_eq!(github_dec.username, "aarav@example.com");
    assert_eq!(github_dec.password.as_str(), "S3cur3!Vault#Pass99");
    assert_eq!(
        github_dec.notes.as_str(),
        "Primary developer account — 2FA enabled"
    );

    let legacy = pwds
        .iter()
        .find(|p| p.website == "legacy.example.com")
        .unwrap();
    assert!(!legacy.quarantined);
    let legacy_dec = get_decrypted_password(&session.db, session.dek(), legacy.id).unwrap();
    assert_eq!(legacy_dec.username, "legacy_user");
    assert_eq!(legacy_dec.password.as_str(), "LegacyFernet!23");

    let broken = pwds
        .iter()
        .find(|p| p.website == "broken.example.com")
        .unwrap();
    assert!(broken.quarantined);
    assert!(get_decrypted_password(&session.db, session.dek(), broken.id).is_err());

    // Repair quarantined row
    repair_password(&session.db, session.dek(), broken.id, "RepairedPass!2026").unwrap();
    let repaired = get_decrypted_password(&session.db, session.dek(), broken.id).unwrap();
    assert_eq!(repaired.password.as_str(), "RepairedPass!2026");

    // Verify notes (WiFi Home v2 + Old Recovery v1)
    let notes = list_note_summaries(&session.db, session.dek()).unwrap();
    assert_eq!(notes.len(), 2);
    let wifi = notes.iter().find(|n| n.title == "WiFi Home").unwrap();
    let wifi_dec = get_decrypted_note(&session.db, session.dek(), wifi.id).unwrap();
    assert_eq!(
        wifi_dec.content.as_str(),
        "SSID: HomeNet\nPass: WiFi-Pass-9876!"
    );
    let old = notes.iter().find(|n| n.title == "Old Recovery").unwrap();
    let old_dec = get_decrypted_note(&session.db, session.dek(), old.id).unwrap();
    assert_eq!(old_dec.content.as_str(), "Legacy recovery phrase");

    // Verify backup codes
    let platforms = list_backup_platforms(&session.db).unwrap();
    assert_eq!(platforms.len(), 1);
    assert_eq!(platforms[0].remaining, 1);
    assert_eq!(platforms[0].used, 1);
    let codes = list_backup_codes(&session.db, session.dek(), &platforms[0].platform_id).unwrap();
    assert_eq!(codes[0].code, "CODE-1111-AAAA");
    assert!(!codes[0].is_used);
    assert_eq!(codes[1].code, "CODE-2222-BBBB");
    assert!(codes[1].is_used);

    // Verify 2FA secret migrated to 0x03 under VaultDEK
    let enc_2fa: String = session
        .db
        .get_setting("twofa_secret_key")
        .unwrap()
        .expect("twofa_secret_key present");
    let plain_2fa = decrypt_v3_field_b64(
        &enc_2fa,
        session.dek(),
        b"twofa",
        b"settings:twofa_secret_key:3",
    )
    .unwrap();
    assert_eq!(plain_2fa.as_str(), "JBSWY3DPEHPK3PXP");

    // Subsequent unlock runs as native V2 without re-migrating
    drop(session);
    let second = VaultSession::unlock(&cfg, "correct horse battery staple").unwrap();
    assert!(!second.migrated_from_v1);
}

#[test]
fn v1_migration_handles_blind_index_collisions_unreadable_metadata_and_broken_2fa() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(&dir);

    let v1_fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("golden")
        .join("v1_sample.db");
    std::fs::copy(&v1_fixture, cfg.paths.db_path()).unwrap();

    // Inject: (1) two entries whose websites normalize to identical blind indexes,
    // (2) a row with undecryptable V1 metadata (BUG-032), and
    // (3) a corrupted V1 twofa_secret_key (BUG-053).
    {
        let conn = rusqlite::Connection::open(cfg.paths.db_path()).unwrap();
        conn.execute(
            "INSERT INTO passwords (website, username, password, notes)
             VALUES ('CollisionSite', 'alice', 'secret1', ''),
                    ('collisionsite ', 'bob', 'secret2', '')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO passwords (website, username, password, notes)
             VALUES ('AgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC',
                     'AgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC',
                     'Z0FBQUFBaW52YWxpZGZlcm5ldHRva2VuMDEyMzQ1Njc4OWFi', '')",
            [],
        )
        .unwrap();
        conn.execute(
            "UPDATE settings SET value = '\"Z0FBQUFBaW52YWxpZGZlcm5ldHRva2VuMDEyMzQ1Njc4OWFi\"' WHERE key = 'twofa_secret_key'",
            [],
        )
        .unwrap();
    }

    let session = VaultSession::unlock(&cfg, "correct horse battery staple").unwrap();
    assert!(session.migrated_from_v1);
    assert_eq!(session.db.schema_version().unwrap(), 2);

    // Both collision rows must survive cleanly without UNIQUE constraint failure (BUG-010)
    let pwds = list_password_summaries(&session.db, session.dek()).unwrap();
    assert!(
        pwds.iter().any(|p| p.website == "CollisionSite"),
        "first colliding website must migrate"
    );
    assert!(
        pwds.iter().any(|p| p.website == "collisionsite "),
        "second colliding website must migrate without losing whitespace/label"
    );

    // Broken-metadata quarantined row must have readable fallback metadata and be repairable to valid V3 (BUG-032)
    let broken_meta = pwds
        .iter()
        .find(|p| p.quarantined && p.website.starts_with("<Unavailable #"))
        .expect("broken metadata row should be quarantined with readable V3 placeholder");
    repair_password(
        &session.db,
        session.dek(),
        broken_meta.id,
        "NewRepaired#Pass9",
    )
    .unwrap();
    let repaired = get_decrypted_password(&session.db, session.dek(), broken_meta.id).unwrap();
    assert!(!repaired.quarantined);
    assert_eq!(repaired.password.as_str(), "NewRepaired#Pass9");

    // Corrupted V1 2FA secret must have been safely quarantined (set to null) instead of aborting migration (BUG-053)
    let twofa: Option<String> = session.db.get_setting("twofa_secret_key").unwrap();
    assert_eq!(twofa, None);
}

#[test]
fn rejects_future_schema_version_without_mutating_db() {
    let dir = TempDir::new().unwrap();
    let cfg = test_config(&dir);
    let db_path = cfg.paths.db_path();

    // Create a minimal future-version (v4) vault database (v3 sync schema is now supported).
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE passwords (id INTEGER PRIMARY KEY);
             CREATE TABLE secure_notes (id INTEGER PRIMARY KEY);
             CREATE TABLE backup_codes (id INTEGER PRIMARY KEY);
             CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
             CREATE TABLE master_auth (id INTEGER PRIMARY KEY, password_hash BLOB, salt BLOB);
             INSERT INTO master_auth (id, password_hash, salt) VALUES (1, X'01', X'02');
             PRAGMA user_version = 4;",
        )
        .unwrap();
    }

    assert!(matches!(
        Database::open(&db_path),
        Err(VaultError::UnsupportedSchemaVersion {
            found: 4,
            max_supported: 3,
        })
    ));
    assert!(matches!(
        Database::validate_vault_backup(&db_path),
        Err(VaultError::UnsupportedSchemaVersion {
            found: 4,
            max_supported: 3,
        })
    ));
    assert!(matches!(
        VaultSession::unlock(&cfg, "any-password"),
        Err(VaultError::UnsupportedSchemaVersion {
            found: 4,
            max_supported: 3,
        })
    ));

    // Verify user_version, columns, and WAL sidecar were NOT mutated.
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    let ver: u32 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(ver, 4);
    let cols: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('passwords')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(cols, 1);
    let wal_path = std::path::PathBuf::from(format!("{}-wal", db_path.display()));
    assert!(!wal_path.exists());
}
