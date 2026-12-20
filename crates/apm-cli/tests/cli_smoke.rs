use std::path::Path;
use std::process::Command;

use apm_core::auth::VaultSession;
use apm_core::config::AppConfig;
use apm_core::notes::save_note;
use apm_core::passwords::save_password;
use apm_crypto::envelope::decrypt_pq_file;
use tempfile::TempDir;

fn cli_cmd(cwd: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_apm-cli"));
    cmd.current_dir(cwd);
    cmd
}

#[test]
fn cli_smoke_all_8_subcommands_and_path_secret_guards() {
    let root = TempDir::new().unwrap();
    let scratch_cwd = root.path().join("cwd");
    std::fs::create_dir_all(&scratch_cwd).unwrap();

    // 1. Missing --db on read/target commands MUST fail without creating empty files or stray dirs (`BUG-048`).
    let missing_db = root.path().join("nonexistent_vault.db");
    let dummy_bak = root.path().join("dummy_backup.db");
    for args in [
        vec!["status", "--db", missing_db.to_str().unwrap()],
        vec!["verify", "--db", missing_db.to_str().unwrap()],
        vec![
            "backup",
            "--db",
            missing_db.to_str().unwrap(),
            "--out",
            dummy_bak.to_str().unwrap(),
        ],
        vec![
            "restore",
            "--db",
            missing_db.to_str().unwrap(),
            "--from",
            dummy_bak.to_str().unwrap(),
        ],
    ] {
        let out = cli_cmd(&scratch_cwd).args(&args).output().unwrap();
        assert!(
            !out.status.success(),
            "expected failure for missing DB on {args:?}"
        );
        assert!(
            !missing_db.exists(),
            "command unexpectedly created missing DB: {}",
            missing_db.display()
        );
    }
    assert!(
        !scratch_cwd.join("data").exists(),
        "stray ./data folder created in CWD"
    );

    // Seed a vault at a CUSTOM non-default filename (`custom_store.db`).
    let custom_dir = root.path().join("vault_home");
    let data_dir = custom_dir.join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let custom_db = data_dir.join("custom_store.db");
    let master_pw = "CliSmoke!Master#2026";
    {
        let cfg = AppConfig::for_db_file(&custom_db);
        cfg.paths.ensure_dirs().unwrap();
        let session = VaultSession::create_new(&cfg, master_pw).unwrap();
        save_password(
            &session.db,
            session.dek(),
            "github.com",
            "cli-user",
            "CliEntry!Secret99",
            "smoke note",
            false,
        )
        .unwrap();
        save_note(
            &session.db,
            session.dek(),
            "SSH Key Note",
            "id_ed25519 body",
            false,
        )
        .unwrap();
    }

    // 2. status on custom DB
    let st_out = cli_cmd(&scratch_cwd)
        .args(["status", "--db", custom_db.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        st_out.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&st_out.stderr)
    );
    let st_stdout = String::from_utf8_lossy(&st_out.stdout);
    assert!(st_stdout.contains("Passwords:             1"));
    assert!(st_stdout.contains("Secure notes:          1"));

    // 3. verify on custom DB
    let ver_out = cli_cmd(&scratch_cwd)
        .args(["verify", "--db", custom_db.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(ver_out.status.success());
    assert!(String::from_utf8_lossy(&ver_out.stdout).contains("Verified OK"));

    // 4. backup + restore on custom DB
    let backup_file = root.path().join("custom_backup.db");
    let bak_out = cli_cmd(&scratch_cwd)
        .args([
            "backup",
            "--db",
            custom_db.to_str().unwrap(),
            "--out",
            backup_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        bak_out.status.success(),
        "backup failed: {}",
        String::from_utf8_lossy(&bak_out.stderr)
    );
    assert!(backup_file.is_file());

    let snapshot_file = root.path().join("pre_restore_snapshot.db");
    let res_out = cli_cmd(&scratch_cwd)
        .args([
            "restore",
            "--db",
            custom_db.to_str().unwrap(),
            "--from",
            backup_file.to_str().unwrap(),
            "--snapshot",
            snapshot_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        res_out.status.success(),
        "restore failed: {}",
        String::from_utf8_lossy(&res_out.stderr)
    );
    assert!(snapshot_file.is_file());

    // 5. migrate subcommand converts real Python V1 fixture -> V2, and rejects already-V2 DB cleanly
    let v1_fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("golden")
        .join("v1_sample.db");
    let v1_dir = root.path().join("v1_mig").join("data");
    std::fs::create_dir_all(&v1_dir).unwrap();
    let v1_db = v1_dir.join("legacy_v1.db");
    let v1_pepper = v1_dir.join("pepper.key");
    std::fs::copy(&v1_fixture, &v1_db).unwrap();

    let mig_out = cli_cmd(&scratch_cwd)
        .args([
            "migrate",
            "--db",
            v1_db.to_str().unwrap(),
            "--pepper",
            v1_pepper.to_str().unwrap(),
            "--master-password",
            "correct horse battery staple",
        ])
        .output()
        .unwrap();
    assert!(
        mig_out.status.success(),
        "migrate failed: {}",
        String::from_utf8_lossy(&mig_out.stderr)
    );
    let mig_json: serde_json::Value =
        serde_json::from_slice(&mig_out.stdout).expect("migrate output is JSON");
    assert_eq!(mig_json["passwords_migrated"], serde_json::json!(2));
    assert_eq!(mig_json["quarantined_entries"], serde_json::json!(1));

    // Re-running migrate on V2 DB fails cleanly
    let mig_again = cli_cmd(&scratch_cwd)
        .args([
            "migrate",
            "--db",
            v1_db.to_str().unwrap(),
            "--pepper",
            v1_pepper.to_str().unwrap(),
            "--master-password",
            "correct horse battery staple",
        ])
        .output()
        .unwrap();
    assert!(!mig_again.status.success());

    // 6. pq-keygen persists BOTH public JSON and password-encrypted secret keystore (`BUG-029`).
    let kp_dir = root.path().join("pq_identity");
    let kg_out = cli_cmd(&scratch_cwd)
        .args([
            "pq-keygen",
            "--out-dir",
            kp_dir.to_str().unwrap(),
            "--passphrase",
            "KeyPass!2026",
        ])
        .output()
        .unwrap();
    assert!(
        kg_out.status.success(),
        "pq-keygen failed: {}",
        String::from_utf8_lossy(&kg_out.stderr)
    );
    assert!(kp_dir.join("pq_public.json").is_file());
    let enc_sec = std::fs::read(kp_dir.join("pq_secret.enc")).unwrap();
    let dec_sec = decrypt_pq_file(&enc_sec, "KeyPass!2026").unwrap();
    let sec_json: serde_json::Value = serde_json::from_slice(&dec_sec).unwrap();
    assert!(sec_json["kem_secret_b64"].as_str().is_some());
    assert!(sec_json["sig_secret_b64"].as_str().is_some());

    // 7. export (txt + pqvault) from custom DB filename (`BUG-048`) & 8. decrypt-export (`BUG-047`).
    let exp_txt = root.path().join("export.enc.txt");
    let ex_txt_out = cli_cmd(&scratch_cwd)
        .args([
            "export",
            "--db",
            custom_db.to_str().unwrap(),
            "--format",
            "txt",
            "--out",
            exp_txt.to_str().unwrap(),
            "--master-password",
            master_pw,
            "--export-password",
            "FileExport!99",
        ])
        .output()
        .unwrap();
    assert!(
        ex_txt_out.status.success(),
        "export txt failed: {}",
        String::from_utf8_lossy(&ex_txt_out.stderr)
    );

    let dec_txt_file = root.path().join("plain_export.txt");
    let de_txt_out = cli_cmd(&scratch_cwd)
        .args([
            "decrypt-export",
            "--input",
            exp_txt.to_str().unwrap(),
            "--password",
            "FileExport!99",
            "--iterations",
            "600000",
            "--out",
            dec_txt_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        de_txt_out.status.success(),
        "decrypt-export txt failed: {}",
        String::from_utf8_lossy(&de_txt_out.stderr)
    );
    let plain_txt = std::fs::read_to_string(&dec_txt_file).unwrap();
    assert!(plain_txt.contains("CliEntry!Secret99"));
    assert!(plain_txt.contains("id_ed25519 body"));

    let exp_pq = root.path().join("vault_export.pqvault");
    let ex_pq_out = cli_cmd(&scratch_cwd)
        .args([
            "export",
            "--db",
            custom_db.to_str().unwrap(),
            "--format",
            "pqvault",
            "--out",
            exp_pq.to_str().unwrap(),
            "--master-password",
            master_pw,
        ])
        .output()
        .unwrap();
    assert!(
        ex_pq_out.status.success(),
        "export pqvault failed: {}",
        String::from_utf8_lossy(&ex_pq_out.stderr)
    );

    let de_pq_out = cli_cmd(&scratch_cwd)
        .args([
            "decrypt-export",
            "--input",
            exp_pq.to_str().unwrap(),
            "--db",
            custom_db.to_str().unwrap(),
            "--master-password",
            master_pw,
        ])
        .output()
        .unwrap();
    assert!(
        de_pq_out.status.success(),
        "decrypt-export pqvault failed: {}",
        String::from_utf8_lossy(&de_pq_out.stderr)
    );
    assert!(String::from_utf8_lossy(&de_pq_out.stdout).contains("CliEntry!Secret99"));
    assert!(
        !scratch_cwd.join("data").exists(),
        "stray ./data folder created during CLI run"
    );
}

#[cfg(windows)]
#[test]
fn cli_run_injects_nk_secrets_masks_output_and_preserves_disk_and_exit_code() {
    use apm_core::cards::{CardInput, save_card};
    use apm_core::custom_fields::{
        CustomFieldInput, CustomFieldType, ParentKind, replace_custom_fields,
    };
    use apm_core::identities::{IdentityPayload, save_identity};
    use apm_core::passwords::set_password_totp;
    use std::collections::BTreeSet;
    use zeroize::Zeroizing;

    let root = TempDir::new().unwrap();
    let scratch_cwd = root.path().join("project");
    std::fs::create_dir_all(&scratch_cwd).unwrap();

    let custom_db = root.path().join("vault").join("dev.db");
    let master_pw = "RunInjector!Master#2026";
    {
        let cfg = AppConfig::for_db_file(&custom_db);
        cfg.paths.ensure_dirs().unwrap();
        let session = VaultSession::create_new(&cfg, master_pw).unwrap();
        let gh_id = save_password(
            &session.db,
            session.dek(),
            "github.com",
            "nullkey-bot",
            "SuperGitHubToken#991",
            "ci token",
            false,
        )
        .unwrap();
        set_password_totp(&session.db, session.dek(), gh_id, Some("JBSWY3DPEHPK3PXP")).unwrap();
        save_password(
            &session.db,
            session.dek(),
            "prod-db",
            "app",
            "PgPass$2026",
            "",
            false,
        )
        .unwrap();
        save_note(
            &session.db,
            session.dek(),
            "stripe-webhook",
            "whsec_test_998877",
            false,
        )
        .unwrap();
        let card_id = save_card(
            &session.db,
            session.dek(),
            CardInput {
                id: None,
                title: "CorpVisa",
                cardholder: "Aarav",
                number: "4111111111111111",
                exp_month: "08",
                exp_year: "2028",
                cvv: "731",
                pin: "9421",
                notes: "",
                brand_override: None,
                skip_luhn_check: false,
                overwrite: false,
            },
        )
        .unwrap();
        replace_custom_fields(
            &session.db,
            session.dek(),
            ParentKind::Card,
            &card_id,
            &[CustomFieldInput {
                label: "Routing".into(),
                value: Zeroizing::new("ROUTE#4411".into()),
                field_type: CustomFieldType::Hidden,
            }],
        )
        .unwrap();
        save_identity(
            &session.db,
            session.dek(),
            None,
            "StudioWifi",
            &IdentityPayload::Wifi {
                ssid: "Studio_5G".into(),
                security: "WPA3".into(),
                password: "WifiKey#2026".into(),
                hidden: false,
                router_admin_url: "".into(),
                notes: "".into(),
            },
            false,
        )
        .unwrap();
    }

    let env_path = scratch_cwd.join(".env.vault");
    let env_contents = "\
GH_TOKEN=nk://passwords/github.com/password
GH_USER=nk://passwords/github.com/username
GH_OTP=nk://passwords/github.com/totp
GH_OTP_Q=nk://passwords/github.com?totp=live
DATABASE_URL=postgres://app:nk://passwords/prod-db/password@db.internal:5432/app
STRIPE_WH=nk://notes/stripe-webhook/content
CARD_PIN=nk://cards/CorpVisa/pin
WIFI_PW=nk://identities/StudioWifi/ssid_password
CUSTOM_ROUTE=nk://custom/card/CorpVisa/Routing
";
    std::fs::write(&env_path, env_contents).unwrap();

    let files_before: BTreeSet<_> = std::fs::read_dir(&scratch_cwd)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();

    // 1. Default run masks resolved secret values in child stdout/stderr.
    let masked_out = cli_cmd(&scratch_cwd)
        .args([
            "run",
            "--db",
            custom_db.to_str().unwrap(),
            "--env-file",
            env_path.to_str().unwrap(),
            "--master-password",
            master_pw,
            "--",
            "cmd",
            "/C",
            "echo TOKEN=%GH_TOKEN% DB=%DATABASE_URL% WH=%STRIPE_WH%",
        ])
        .output()
        .unwrap();
    assert!(
        masked_out.status.success(),
        "masked run failed: {}",
        String::from_utf8_lossy(&masked_out.stderr)
    );
    let masked_stdout = String::from_utf8_lossy(&masked_out.stdout);
    assert!(
        masked_stdout.contains("[NK_REDACTED]"),
        "stdout={masked_stdout}"
    );
    assert!(!masked_stdout.contains("SuperGitHubToken#991"));
    assert!(!masked_stdout.contains("PgPass$2026"));
    assert!(!masked_stdout.contains("whsec_test_998877"));
    assert!(!masked_stdout.contains("9421"));
    assert!(!masked_stdout.contains("WifiKey#2026"));

    // 2. --no-mask-output exposes resolved values including inline URL & live 6-digit TOTP.
    let raw_out = cli_cmd(&scratch_cwd)
        .args([
            "run",
            "--db",
            custom_db.to_str().unwrap(),
            "-e",
            env_path.to_str().unwrap(),
            "--master-password",
            master_pw,
            "--no-mask-output",
            "--",
            "cmd",
            "/C",
            "echo TOKEN=%GH_TOKEN% USER=%GH_USER% OTP=%GH_OTP% OTPQ=%GH_OTP_Q% DB=%DATABASE_URL% WH=%STRIPE_WH% CPIN=%CARD_PIN% WFPW=%WIFI_PW% CROUTE=%CUSTOM_ROUTE%",
        ])
        .output()
        .unwrap();
    assert!(raw_out.status.success());
    let raw_stdout = String::from_utf8_lossy(&raw_out.stdout);
    assert!(
        raw_stdout.contains("TOKEN=SuperGitHubToken#991"),
        "{raw_stdout}"
    );
    assert!(raw_stdout.contains("USER=nullkey-bot"), "{raw_stdout}");
    assert!(
        raw_stdout.contains("DB=postgres://app:PgPass$2026@db.internal:5432/app"),
        "{raw_stdout}"
    );
    assert!(raw_stdout.contains("WH=whsec_test_998877"), "{raw_stdout}");
    assert!(raw_stdout.contains("CPIN=9421"), "{raw_stdout}");
    assert!(raw_stdout.contains("WFPW=WifiKey#2026"), "{raw_stdout}");
    assert!(raw_stdout.contains("CROUTE=ROUTE#4411"), "{raw_stdout}");
    let otp_part = raw_stdout
        .split("OTP=")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .unwrap_or("");
    assert_eq!(otp_part.len(), 6, "expected 6-digit OTP, got '{otp_part}'");
    assert!(otp_part.chars().all(|c| c.is_ascii_digit()));
    let otpq_part = raw_stdout
        .split("OTPQ=")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .unwrap_or("");
    assert_eq!(
        otpq_part.len(),
        6,
        "expected 6-digit OTPQ, got '{otpq_part}'"
    );
    assert!(otpq_part.chars().all(|c| c.is_ascii_digit()));

    // Verify zero temp files & untouched .env.vault template on disk.
    let files_after: BTreeSet<_> = std::fs::read_dir(&scratch_cwd)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(files_before, files_after);
    assert_eq!(std::fs::read_to_string(&env_path).unwrap(), env_contents);
    assert!(std::env::var("GH_TOKEN").is_err());

    // 3. Unresolved nk:// reference fails BEFORE spawning child.
    let bad_env = scratch_cwd.join(".env.bad");
    std::fs::write(&bad_env, "MISSING=nk://passwords/does-not-exist/password\n").unwrap();
    let marker = scratch_cwd.join("should_not_exist.txt");
    let bad_out = cli_cmd(&scratch_cwd)
        .args([
            "run",
            "--db",
            custom_db.to_str().unwrap(),
            "--env-file",
            bad_env.to_str().unwrap(),
            "--master-password",
            master_pw,
            "--",
            "cmd",
            "/C",
            &format!("echo ran > \"{}\"", marker.display()),
        ])
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
    assert!(
        !marker.exists(),
        "child ran despite unresolved nk:// reference"
    );

    // 4. Child non-zero exit code forwarding.
    let code_out = cli_cmd(&scratch_cwd)
        .args([
            "run",
            "--db",
            custom_db.to_str().unwrap(),
            "--env-file",
            env_path.to_str().unwrap(),
            "--master-password",
            master_pw,
            "--",
            "cmd",
            "/C",
            "exit 42",
        ])
        .output()
        .unwrap();
    assert_eq!(code_out.status.code(), Some(42));
}

#[cfg(windows)]
#[test]
fn cli_run_handles_utf8_nk_ref_multiline_masking_and_warns_secret_flag() {
    let root = TempDir::new().unwrap();
    let scratch_cwd = root.path().join("utf8_proj");
    std::fs::create_dir_all(&scratch_cwd).unwrap();

    let custom_db = root.path().join("vault").join("utf8.db");
    let master_pw = "Utf8Cli#Master!2026";
    {
        let cfg = AppConfig::for_db_file(&custom_db);
        cfg.paths.ensure_dirs().unwrap();
        let session = VaultSession::create_new(&cfg, master_pw).unwrap();
        save_note(
            &session.db,
            session.dek(),
            "Café: Key",
            "LINE_ONE_SECRET_991\nLINE_TWO_SECRET_882",
            false,
        )
        .unwrap();
    }

    // %C3%A9 == UTF-8 "é", colon preserved inside title
    let env_path = scratch_cwd.join(".env.utf8");
    std::fs::write(&env_path, "MULTI=nk://notes/Caf%C3%A9:%20Key/content\n").unwrap();

    let out = cli_cmd(&scratch_cwd)
        .args([
            "run",
            "--db",
            custom_db.to_str().unwrap(),
            "--env-file",
            env_path.to_str().unwrap(),
            "--master-password",
            master_pw,
            "--",
            "powershell",
            "-NoProfile",
            "-Command",
            "Write-Output $env:MULTI",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("LINE_ONE_SECRET_991"),
        "leaked line 1: {stdout}"
    );
    assert!(
        !stdout.contains("LINE_TWO_SECRET_882"),
        "leaked line 2: {stdout}"
    );
    assert!(
        stdout.contains("[NK_REDACTED]"),
        "expected redaction marker: {stdout}"
    );
    assert!(
        stderr.contains("warning: secret passed as CLI argument"),
        "expected CLI secret flag warning: {stderr}"
    );
}
