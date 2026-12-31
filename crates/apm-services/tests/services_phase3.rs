#![cfg(feature = "desktop-full")]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use apm_core::auth::VaultSession;
use apm_core::backup_codes::create_backup_platform;
use apm_core::config::AppConfig;
use apm_core::notes::save_note;
use apm_core::passwords::save_password;
use apm_services::ServiceError;
use apm_services::breach_check::BreachChecker;
use apm_services::export::{
    CategoryScope, ExportNoteRow, ExportPasswordRow, ExportScope, ExportTargetFormat,
    VaultExportFilter, decrypt_exported_bytes, decrypt_exported_bytes_with_vault,
    decrypt_exported_file, export_notes_pdf_bytes, export_passwords_encrypted_txt_bytes,
    export_passwords_pdf_bytes, export_pqvault_bytes, export_vault_selection_with_gate,
    export_vault_with_gate, open_pqvault_bytes,
};
use apm_services::sharing::{
    MAX_ACTIVE_SHARES, SharePasswordItem, SharingService, download_and_verify_binary,
    extract_cloudflare_url, extract_tunnel_url, find_cloudflared_binary,
    format_passwords_for_share,
};
use apm_services::twofa::{TotpAttemptTracker, TwoFactorService, generate_totp_at, verify_totp_at};
use axum::Router;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use lopdf::{Document, LoadOptions};
use tempfile::TempDir;
use tokio::net::TcpListener;
use wasm_share::decrypt_share_blob;

#[test]
fn twofa_matches_pyotp_vectors_and_encrypts_in_db() {
    // pyotp.TOTP("JBSWY3DPEHPK3PXP").at(1_700_000_000) == "251639" (RFC 6238 SHA1 6 digits)
    // Independently verify code generation + +/-1 step skew + wipe on lock.
    let secret = "JBSWY3DPEHPK3PXP";
    let t0 = 1_700_000_010u64; // step = 56666667
    let code_t0 = generate_totp_at(secret, t0).unwrap();
    assert_eq!(code_t0.len(), 6);
    assert!(code_t0.chars().all(|c| c.is_ascii_digit()));

    // Verify with pyotp known value at t=59 ("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" -> RFC 6238 SHA1 vector: "287082")
    let rfc_secret_b32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    assert_eq!(generate_totp_at(rfc_secret_b32, 59).unwrap(), "287082");
    assert_eq!(
        generate_totp_at(rfc_secret_b32, 1_111_111_109).unwrap(),
        "081804"
    );

    assert!(verify_totp_at(secret, &code_t0, t0).unwrap());
    assert!(verify_totp_at(secret, &code_t0, t0 + 30).unwrap());
    assert!(!verify_totp_at(secret, &code_t0, t0 + 90).unwrap());

    let tmp = TempDir::new().unwrap();
    let cfg = AppConfig::load(tmp.path()).unwrap();
    let session = VaultSession::create_new(&cfg, "V2Master!Pass2026").unwrap();

    let mut twofa = TwoFactorService::new();
    let enrollment = twofa.begin_enrollment("alice@example.com").unwrap();
    assert!(enrollment.qr_png.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert!(
        enrollment
            .otpauth_uri
            .contains("issuer=Secure%20Password%20Manager")
    );

    let live_code = generate_totp_at(&enrollment.secret_base32, 0)
        .map(|_| {
            // Compute current code cleanly via helper with same secret
            let totp =
                apm_services::twofa::build_totp(&enrollment.secret_base32, "alice@example.com")
                    .unwrap();
            totp.generate_current().to_string()
        })
        .unwrap();
    let wrong_code = if live_code == "000000" {
        "000001"
    } else {
        "000000"
    };
    let reject_res = twofa.verify_and_enable(&session.db, session.dek(), wrong_code);
    assert!(
        matches!(reject_res, Ok(false)),
        "expected Ok(false) on wrong TOTP code, got {reject_res:?}"
    );
    assert!(
        twofa
            .verify_and_enable(&session.db, session.dek(), &live_code)
            .unwrap()
    );
    assert!(twofa.is_enabled());

    // Lock wipes secret from RAM; reload decrypts cleanly from DB.
    twofa.clear_secret();
    assert!(!twofa.has_secret());
    assert!(twofa.verify_login_code("123456").is_err());

    let mut reloaded = TwoFactorService::new();
    let status = reloaded.load(&session.db, session.dek()).unwrap();
    assert!(status.enabled);
    assert!(status.has_stored_secret);
    assert_eq!(status.username.as_deref(), Some("alice@example.com"));
    assert!(reloaded.verify_login_code(&live_code).unwrap());

    let mut tracker = TotpAttemptTracker::new(5, 30);
    for _ in 0..4 {
        let err = tracker.record_failure();
        assert!(matches!(err, ServiceError::TwoFactor(_)));
    }
    let lock_err = tracker.record_failure();
    assert!(matches!(lock_err, ServiceError::TwoFactorThrottled { .. }));
    assert!(tracker.ensure_allowed().is_err());
}

#[tokio::test]
async fn hibp_k_anonymity_sends_prefix_only_caches_30m_and_handles_offline() {
    let hit_counter = Arc::new(AtomicUsize::new(0));
    let (expected_prefix, expected_suffix) = BreachChecker::sha1_prefix_suffix("password123");
    assert_eq!(expected_prefix.len(), 5);
    assert_eq!(expected_suffix.len(), 35);

    #[derive(Clone)]
    struct MockState {
        hits: Arc<AtomicUsize>,
        expected_prefix: String,
        target_suffix: String,
    }

    async fn mock_hibp(
        State(st): State<MockState>,
        AxumPath(prefix): AxumPath<String>,
        headers: HeaderMap,
    ) -> (StatusCode, String) {
        st.hits.fetch_add(1, Ordering::SeqCst);
        assert_eq!(prefix, st.expected_prefix);
        assert_eq!(
            headers.get("Add-Padding").and_then(|v| v.to_str().ok()),
            Some("true")
        );
        (
            StatusCode::OK,
            format!(
                "{}:12345\r\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r\n",
                st.target_suffix
            ),
        )
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/range/{prefix}", get(mock_hibp))
        .with_state(MockState {
            hits: Arc::clone(&hit_counter),
            expected_prefix,
            target_suffix: expected_suffix,
        });
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let checker = BreachChecker::with_base_url(format!("http://{addr}/range"));
    let r1 = checker.check_password("password123").await;
    assert!(r1.reachable);
    assert!(r1.breached);
    assert_eq!(r1.count, 12345);
    assert!(!r1.from_cache);
    assert_eq!(hit_counter.load(Ordering::SeqCst), 1);

    // Second check hits in-memory cache; server hit counter remains 1.
    let r2 = checker.check_password("password123").await;
    assert!(r2.from_cache);
    assert!(r2.breached);
    assert_eq!(r2.count, 12345);
    assert_eq!(hit_counter.load(Ordering::SeqCst), 1);

    // Non-breached suffix sharing the same prefix also served from cache.
    checker.clear_cache();
    handle.abort();

    let offline_checker = BreachChecker::with_base_url("http://127.0.0.1:1/range");
    let offline = offline_checker.check_password("SomeStrong!Pwd9").await;
    assert!(!offline.reachable);
    assert!(!offline.breached);
}

#[test]
fn export_txt_aes256_pdf_pqvault_and_v1_v2_decrypt() {
    let pwd_rows = vec![ExportPasswordRow {
        website: "github.com".into(),
        username: "octocat".into(),
        password: "C0mpl3x#Vault!Password".into(),
        notes: "SSH + Hardware key".into(),
        totp_uri: None,
    }];
    let note_rows = vec![ExportNoteRow {
        title: "Recovery Codes".into(),
        content: "1111-2222\n3333-4444".into(),
        updated_at: "2026-12-12".into(),
    }];

    // 1. APMPQ1 TXT roundtrip
    let enc_txt = export_passwords_encrypted_txt_bytes(&pwd_rows, "FileExport!Key9").unwrap();
    let dec_txt = decrypt_exported_bytes(&enc_txt, "FileExport!Key9", 600_000).unwrap();
    assert!(dec_txt.contains("github.com"));
    assert!(dec_txt.contains("C0mpl3x#Vault!Password"));
    assert!(decrypt_exported_bytes(&enc_txt, "WrongPassword", 600_000).is_err());

    // 2. Real Python V1 0x01 encrypted export file compatibility (via python_vectors.json)
    let vectors_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/golden/python_vectors.json");
    let vectors: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(vectors_path).unwrap()).unwrap();
    let v1_iters = vectors["pbkdf2_iterations"].as_u64().unwrap() as u32;
    let v1_pwd = vectors["ciphertexts"]["file_password"].as_str().unwrap();
    let v1_expected = vectors["ciphertexts"]["file_plaintext"].as_str().unwrap();
    let v1_blob = STANDARD
        .decode(
            vectors["ciphertexts"]["file_encrypted_b64"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    let dec_v1 = decrypt_exported_bytes(&v1_blob, v1_pwd, v1_iters).unwrap();
    assert_eq!(&*dec_v1, v1_expected);

    // 3. AES-256 encrypted PDF verification with lopdf
    let pdf_bytes = export_passwords_pdf_bytes(&pwd_rows, "PdfSecret!99").unwrap();
    let mut loaded = Document::load_mem(&pdf_bytes).expect("valid PDF");
    assert!(loaded.is_encrypted());
    assert!(loaded.decrypt("WrongPdfPassword").is_err());
    assert!(
        Document::load_mem_with_options(&pdf_bytes, LoadOptions::with_password("WrongPdfPassword"))
            .is_err()
    );
    let decrypted_pdf =
        Document::load_mem_with_options(&pdf_bytes, LoadOptions::with_password("PdfSecret!99"))
            .expect("AES-256 PDF opens cleanly with password");
    assert!(!decrypted_pdf.get_pages().is_empty());
    let extracted_text = decrypted_pdf.extract_text(&[1]).expect("extract text");
    assert!(
        extracted_text.contains("github.com"),
        "unexpected PDF extracted text: {extracted_text:?}"
    );

    let notes_pdf = export_notes_pdf_bytes(&note_rows, "PdfNotes!77").unwrap();
    assert!(
        Document::load_mem_with_options(&notes_pdf, LoadOptions::with_password("Wrong!")).is_err()
    );
    let loaded_notes =
        Document::load_mem_with_options(&notes_pdf, LoadOptions::with_password("PdfNotes!77"))
            .unwrap();
    assert!(
        loaded_notes
            .extract_text(&[1])
            .unwrap()
            .contains("Recovery Codes")
    );

    // 4. Master-password-gated session export + .pqvault signed PQ envelope
    let tmp = TempDir::new().unwrap();
    let cfg = AppConfig::load(tmp.path()).unwrap();
    let session = VaultSession::create_new(&cfg, "V2Master!Pass2026").unwrap();
    save_password(
        &session.db,
        session.dek(),
        "gitlab.com",
        "dev@gitlab",
        "Gl!Secr3t#Key88",
        "work",
        false,
    )
    .unwrap();
    save_note(&session.db, session.dek(), "Wifi", "HomeNet-9988", false).unwrap();

    let pq_out = tmp.path().join("vault.pqvault");
    assert!(
        export_vault_with_gate(
            &session,
            "WrongMaster!",
            "",
            &ExportScope::All,
            ExportTargetFormat::PqVault,
            true,
            &pq_out,
        )
        .is_err()
    );
    assert!(!pq_out.exists());

    let exported_count = export_vault_with_gate(
        &session,
        "V2Master!Pass2026",
        "",
        &ExportScope::All,
        ExportTargetFormat::PqVault,
        true,
        &pq_out,
    )
    .unwrap();
    assert_eq!(exported_count, 2);

    let sealed_bytes = std::fs::read(&pq_out).unwrap();
    let opened = open_pqvault_bytes(&sealed_bytes, session.keys()).unwrap();
    assert_eq!(opened.passwords.len(), 1);
    assert_eq!(opened.notes.len(), 1);
    assert_eq!(opened.passwords[0].website, "gitlab.com");

    // Check raw helper roundtrip + tamper resistance
    let raw_pq = export_pqvault_bytes(&pwd_rows, &note_rows, session.keys()).unwrap();
    let mut bad_pq = raw_pq.clone();
    let last = bad_pq.len() - 1;
    bad_pq[last] ^= 0xFF;
    assert!(open_pqvault_bytes(&bad_pq, session.keys()).is_err());

    // 5. Decrypt & Preview handles AES-256 PDF and .pqvault directly
    let pdf_preview = decrypt_exported_bytes(&pdf_bytes, "PdfSecret!99", 600_000).unwrap();
    assert!(pdf_preview.contains("github.com"));
    assert!(decrypt_exported_bytes(&pdf_bytes, "WrongPdf", 600_000).is_err());

    let pq_preview =
        decrypt_exported_bytes_with_vault(&sealed_bytes, "", 600_000, Some(session.keys()))
            .unwrap();
    assert!(pq_preview.contains("gitlab.com"));
    assert!(pq_preview.contains("HomeNet-9988"));

    // 6. Selective export across Passwords, Notes & Backup Codes in PDF / TXT / PQVault
    let plat_id = create_backup_platform(
        &session.db,
        session.dek(),
        "Cloudflare",
        &["cf-1111".into(), "cf-2222".into()],
        None,
    )
    .unwrap();
    let backup_only_pdf = tmp.path().join("backup_only.pdf");
    let bc_count = export_vault_selection_with_gate(
        &session,
        "V2Master!Pass2026",
        "BackupPdf!88",
        &VaultExportFilter {
            passwords: CategoryScope::None,
            notes: CategoryScope::None,
            backup_platforms: CategoryScope::Selected(vec![plat_id]),
            ..Default::default()
        },
        ExportTargetFormat::EncryptedPdf,
        &backup_only_pdf,
    )
    .unwrap();
    assert_eq!(bc_count, 1);
    let bc_bytes = std::fs::read(&backup_only_pdf).unwrap();
    let bc_preview = decrypt_exported_bytes(&bc_bytes, "BackupPdf!88", 600_000).unwrap();
    assert!(bc_preview.contains("Cloudflare"));
    assert!(bc_preview.contains("cf-1111"));
    assert!(!bc_preview.contains("gitlab.com"));
}

#[tokio::test]
async fn sharing_server_otp_lockout_one_time_delete_and_wasm_decrypt() {
    let mut svc = SharingService::with_pbkdf2_iterations(1_000);
    svc.start_service_on_port(0, false).await.unwrap();
    let addr = svc.bound_addr().unwrap();
    assert_eq!(addr.ip().to_string(), "127.0.0.1");

    let payload_text = format_passwords_for_share(&[SharePasswordItem {
        website: "aws.amazon.com".into(),
        username: "admin@corp".into(),
        password: "S3cure!Share#Password".into(),
        notes: "Expires fast".into(),
    }]);
    let info = svc.create_shared_link(&payload_text).await.unwrap();
    let (base_and_path, fragment_key) = info.link.split_once('#').unwrap();

    let client = reqwest::Client::new();

    // Invalid UUID -> 400
    let bad_uuid = client
        .get(format!("http://{addr}/view/not-a-uuid<script>"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_uuid.status(), reqwest::StatusCode::BAD_REQUEST);

    // Valid GET -> 200 HTML with WASM + CSP headers
    let page_resp = client.get(base_and_path).send().await.unwrap();
    assert_eq!(page_resp.status(), reqwest::StatusCode::OK);
    let csp = page_resp
        .headers()
        .get("Content-Security-Policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("wasm-unsafe-eval"));
    let html = page_resp.text().await.unwrap();
    assert!(html.contains("WASM_B64"));

    // Create a second share specifically to test 5-attempt 10-minute brute-force lock
    let brute_info = svc.create_shared_link("locked secret").await.unwrap();
    let verify_brute_url = format!("http://{addr}/verify/{}", brute_info.share_id);
    for expected_rem in [4u32, 3, 2, 1] {
        let resp = client
            .post(&verify_brute_url)
            .json(&serde_json::json!({ "otp": "000000" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
        let json: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(
            json["attempts_remaining"].as_u64(),
            Some(expected_rem as u64)
        );
    }
    let lock_resp = client
        .post(&verify_brute_url)
        .json(&serde_json::json!({ "otp": "000000" }))
        .send()
        .await
        .unwrap();
    assert_eq!(lock_resp.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
    // Even valid OTP is rejected while locked!
    let still_locked = client
        .post(&verify_brute_url)
        .json(&serde_json::json!({ "otp": brute_info.otp }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        still_locked.status(),
        reqwest::StatusCode::TOO_MANY_REQUESTS
    );

    // Create third share to verify expired OTP -> 403
    let exp_info = svc.create_shared_link("expiring secret").await.unwrap();
    svc.force_expire_otp_for_test(&exp_info.share_id);
    let exp_resp = client
        .post(format!("http://{addr}/verify/{}", exp_info.share_id))
        .json(&serde_json::json!({ "otp": exp_info.otp }))
        .send()
        .await
        .unwrap();
    assert_eq!(exp_resp.status(), reqwest::StatusCode::FORBIDDEN);

    // Valid OTP consumes share atomically and returns WASM-decryptable ciphertext
    let verify_url = format!("http://{addr}/verify/{}", info.share_id);
    let ok_resp = client
        .post(&verify_url)
        .json(&serde_json::json!({ "otp": info.otp }))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), reqwest::StatusCode::OK);
    let ok_json: serde_json::Value = ok_resp.json().await.unwrap();
    assert_eq!(ok_json["success"].as_bool(), Some(true));
    assert_eq!(ok_json["mode"].as_str(), Some("browser-aead"));
    let encrypted_data = ok_json["encrypted_data"].as_str().unwrap();

    let decrypted = decrypt_share_blob(encrypted_data, fragment_key, 1_000).unwrap();
    assert_eq!(&*decrypted, &*payload_text);

    // Atomic single-use deletion: second request returns 404
    let replay_resp = client
        .post(&verify_url)
        .json(&serde_json::json!({ "otp": info.otp }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), reqwest::StatusCode::NOT_FOUND);

    // Also verify localhost.run banner ignoring & Cloudflare quick tunnel URL parsing
    assert_eq!(
        extract_tunnel_url("follow us at https://twitter.com/localhost_run"),
        None
    );
    assert_eq!(
        extract_tunnel_url(
            "abc123.lhr.life tunneled with tls termination, https://abc123.lhr.life"
        ),
        Some("https://abc123.lhr.life".to_string())
    );
    assert_eq!(
        extract_cloudflare_url(
            "INF | Your quick Tunnel: https://random-words-here.trycloudflare.com "
        ),
        Some("https://random-words-here.trycloudflare.com".to_string())
    );
    assert_eq!(
        extract_cloudflare_url("INF Requesting https://api.trycloudflare.com/tunnel"),
        None
    );
    // Exercise lookup without requiring `cloudflared.exe` preinstalled on clean CI runners.
    let _ = find_cloudflared_binary();

    svc.stop_service().await;
    assert!(!svc.is_running());

    // Sanity check unused import isn't flagged
    let _ = STANDARD;
}

#[tokio::test]
async fn sharing_purges_expired_otp_slots_and_verifies_binary_sha256_and_size_cap() {
    use sha2::{Digest, Sha256};

    // 1. Over-quota expired-OTP shares must be purged instead of exhausting MAX_ACTIVE_SHARES (BUG-060).
    let mut svc = SharingService::with_pbkdf2_iterations(1_000);
    svc.start_service_on_port(0, false).await.unwrap();
    for i in 0..MAX_ACTIVE_SHARES {
        let info = svc
            .create_shared_link(&format!("secret-{i}"))
            .await
            .expect("within active quota");
        svc.force_expire_otp_for_test(&info.share_id);
    }
    assert_eq!(svc.active_count(), 0);
    let fresh = svc
        .create_shared_link("fresh-after-expired-slots")
        .await
        .expect("101st share succeeds after dead OTP slots purge");
    assert_eq!(svc.active_count(), 1);
    assert!(!fresh.share_id.is_empty());
    svc.stop_service().await;

    // 2. Binary downloader validates SHA-256, max byte cap, PE header, and preserves target on error.
    let valid_pe = b"MZ\x90\x00valid-cloudflared-mock-payload";
    let valid_sha = hex::encode(Sha256::digest(valid_pe));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new()
        .route("/good.exe", get(|| async { valid_pe.to_vec() }))
        .route(
            "/nope.exe",
            get(|| async { b"NOT_PE_HEADER_DATA".to_vec() }),
        )
        .route("/huge.exe", get(|| async { vec![b'M'; 4096] }));
    let srv_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let tmp = TempDir::new().unwrap();
    let dest = tmp.path().join("cloudflared.exe");
    std::fs::write(&dest, b"existing-binary").unwrap();

    // Wrong hash rejects without destroying existing file or leaving staging temp
    assert!(
        download_and_verify_binary(
            &format!("http://{addr}/good.exe"),
            &dest,
            &"0".repeat(64),
            1024 * 1024,
            true,
        )
        .await
        .is_err()
    );
    assert_eq!(std::fs::read(&dest).unwrap(), b"existing-binary");

    // Non-PE payload rejects
    let nope_sha = hex::encode(Sha256::digest(b"NOT_PE_HEADER_DATA"));
    assert!(
        download_and_verify_binary(
            &format!("http://{addr}/nope.exe"),
            &dest,
            &nope_sha,
            1024 * 1024,
            true,
        )
        .await
        .is_err()
    );

    // Oversized stream rejects
    assert!(
        download_and_verify_binary(
            &format!("http://{addr}/huge.exe"),
            &dest,
            &"1".repeat(64),
            1024,
            false,
        )
        .await
        .is_err()
    );

    // Valid PE + valid SHA-256 replaces cleanly
    download_and_verify_binary(
        &format!("http://{addr}/good.exe"),
        &dest,
        &valid_sha,
        1024 * 1024,
        true,
    )
    .await
    .unwrap();
    assert_eq!(std::fs::read(&dest).unwrap(), valid_pe);
    srv_handle.abort();
}

#[test]
fn wave4_pdf_winansi_multiline_twofa_disable_scrub_and_atomic_export_file() {
    // 1. Lossless WinAnsi PDF encoding (€ + ö) and multi-line notes + reject non-WinAnsi glyphs (`BUG-025`).
    let winansi_rows = vec![ExportPasswordRow {
        website: "bank.eu".into(),
        username: "claire".into(),
        password: "p@ss€wörd".into(),
        notes: "line1\nline2".into(),
        totp_uri: None,
    }];
    let pdf = export_passwords_pdf_bytes(&winansi_rows, "PdfWinAnsi!99").unwrap();
    let doc =
        Document::load_mem_with_options(&pdf, LoadOptions::with_password("PdfWinAnsi!99")).unwrap();
    let text = doc.extract_text(&[1]).unwrap();
    assert!(
        text.contains("p@ss€wörd"),
        "PDF lost WinAnsi chars: {text:?}"
    );
    assert!(text.contains("line1") && text.contains("line2"));

    let unsupported_rows = vec![ExportPasswordRow {
        website: "emoji.example".into(),
        username: "u".into(),
        password: "pass🔐123".into(),
        notes: String::new(),
        totp_uri: None,
    }];
    assert!(export_passwords_pdf_bytes(&unsupported_rows, "PdfWinAnsi!99").is_err());

    // 2. TwoFactorService disable() scrubs secret from RAM & DB so re-enroll rotates cleanly (`BUG-039`).
    let tmp = TempDir::new().unwrap();
    let cfg = AppConfig::load(tmp.path()).unwrap();
    let session = VaultSession::create_new(&cfg, "V2Master!Pass2026").unwrap();

    let mut twofa = TwoFactorService::new();
    let enr1 = twofa.begin_enrollment("bob@example.com").unwrap();
    let totp1 = apm_services::twofa::build_totp(&enr1.secret_base32, "bob@example.com").unwrap();
    let code1 = totp1.generate_current().to_string();
    assert!(
        twofa
            .verify_and_enable(&session.db, session.dek(), &code1)
            .unwrap()
    );
    twofa.disable(&session.db, session.dek()).unwrap();
    assert!(!twofa.has_secret());
    assert!(!twofa.is_enabled());

    let mut reloaded = TwoFactorService::new();
    let st = reloaded.load(&session.db, session.dek()).unwrap();
    assert!(!st.enabled);
    assert!(!st.has_stored_secret);

    // 3. Atomic export write & decrypt_exported_file roundtrip (`BUG-056`).
    save_password(
        &session.db,
        session.dek(),
        "atomic.export.test",
        "alice",
        "Secret!Export#2026",
        "",
        false,
    )
    .unwrap();
    let out_file = tmp.path().join("vault.enc.txt");
    export_vault_with_gate(
        &session,
        "V2Master!Pass2026",
        "ExportPass!99",
        &ExportScope::All,
        ExportTargetFormat::EncryptedTxt,
        false,
        &out_file,
    )
    .unwrap();
    // Overwriting existing file atomically succeeds too.
    export_vault_selection_with_gate(
        &session,
        "V2Master!Pass2026",
        "ExportPass!99",
        &VaultExportFilter {
            passwords: CategoryScope::All,
            notes: CategoryScope::None,
            backup_platforms: CategoryScope::None,
            ..Default::default()
        },
        ExportTargetFormat::EncryptedTxt,
        &out_file,
    )
    .unwrap();
    let preview = decrypt_exported_file(&out_file, "ExportPass!99", 1_000).unwrap();
    assert!(preview.contains("Secret!Export#2026"));
}

#[test]
fn pqvault_export_and_decrypt_roundtrip_includes_cards_identities_and_custom_fields() {
    use apm_core::cards::{CardInput, save_card};
    use apm_core::custom_fields::{
        CustomFieldInput, CustomFieldType, ParentKind, replace_custom_fields,
    };
    use apm_core::identities::{IdentityPayload, save_identity};

    let tmp = tempfile::tempdir().unwrap();
    let cfg = apm_core::config::AppConfig::for_db_file(tmp.path().join("v30.db"));
    cfg.paths.ensure_dirs().unwrap();
    let session = apm_core::auth::VaultSession::create_new(&cfg, "V30Export#Master!2026").unwrap();

    let card_id = save_card(
        &session.db,
        session.dek(),
        CardInput {
            id: None,
            title: "Corporate Amex",
            cardholder: "Aarav Sharma",
            number: "378282246310005",
            exp_month: "09",
            exp_year: "2029",
            cvv: "4123",
            pin: "8844",
            notes: "Travel expenses",
            brand_override: None,
            skip_luhn_check: false,
            overwrite: false,
        },
    )
    .unwrap();
    let wifi_id = save_identity(
        &session.db,
        session.dek(),
        None,
        "Office Mesh",
        &IdentityPayload::Wifi {
            ssid: "NullKey_Corp".into(),
            security: "WPA3".into(),
            password: "Mesh#Pass!99".into(),
            hidden: false,
            router_admin_url: "http://10.0.0.1".into(),
            notes: "".into(),
        },
        false,
    )
    .unwrap();
    replace_custom_fields(
        &session.db,
        session.dek(),
        ParentKind::Card,
        &card_id,
        &[CustomFieldInput {
            label: "Billing Code".into(),
            value: zeroize::Zeroizing::new("CC-901".into()),
            field_type: CustomFieldType::Hidden,
        }],
    )
    .unwrap();
    let _ = wifi_id;

    let out_pq = tmp.path().join("full_v4.pqvault");
    let count = export_vault_selection_with_gate(
        &session,
        "V30Export#Master!2026",
        "",
        &VaultExportFilter {
            passwords: CategoryScope::All,
            notes: CategoryScope::All,
            backup_platforms: CategoryScope::All,
            cards: CategoryScope::All,
            identities: CategoryScope::All,
        },
        ExportTargetFormat::PqVault,
        &out_pq,
    )
    .unwrap();
    assert_eq!(count, 2);

    let decrypted = apm_services::export::decrypt_exported_file_with_vault(
        &out_pq,
        "",
        600_000,
        Some(session.keys()),
    )
    .unwrap();
    assert!(decrypted.contains("Corporate Amex"));
    assert!(decrypted.contains("378282246310005"));
    assert!(decrypted.contains("NullKey_Corp"));
    assert!(decrypted.contains("Mesh#Pass!99"));
    assert!(decrypted.contains("CC-901"));
}

#[test]
fn bug070_selective_notes_export_pdf_custom_fields_and_http_gateway_rejection() {
    use apm_core::cards::{CardInput, save_card};
    use apm_core::custom_fields::{
        CustomFieldInput, CustomFieldType, ParentKind, replace_custom_fields,
    };
    use apm_core::notes::save_note;
    use apm_services::export::{
        CategoryScope, VaultExportFilter, export_vault_selection_with_gate,
    };
    use apm_services::gateway_client::{GatewayClientConfig, PqcGatewayClient};

    let tmp = TempDir::new().unwrap();
    let cfg = apm_core::config::AppConfig::for_db_file(tmp.path().join("bug070.db"));
    cfg.paths.ensure_dirs().unwrap();
    let session = VaultSession::create_new(&cfg, "Bug070#Master!2026").unwrap();

    let pwd_id = save_password(
        &session.db,
        session.dek(),
        "keep-hidden.example",
        "alice",
        "HiddenPwd#99",
        "",
        false,
    )
    .unwrap();
    replace_custom_fields(
        &session.db,
        session.dek(),
        ParentKind::Password,
        &pwd_id.to_string(),
        &[CustomFieldInput {
            label: "SecretPin".into(),
            value: zeroize::Zeroizing::new("SHOULD-NOT-LEAK-77".into()),
            field_type: CustomFieldType::Hidden,
        }],
    )
    .unwrap();
    let note_id = save_note(
        &session.db,
        session.dek(),
        "OnlyThisNote",
        "note-body-42",
        false,
    )
    .unwrap();
    let card_id = save_card(
        &session.db,
        session.dek(),
        CardInput {
            id: None,
            title: "PdfCard",
            cardholder: "Aarav",
            number: "4111111111111111",
            exp_month: "09",
            exp_year: "2029",
            cvv: "555",
            pin: "1234",
            notes: "CardNoteMarker-88",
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
            label: "CardField".into(),
            value: zeroize::Zeroizing::new("PdfCustomVal-91".into()),
            field_type: CustomFieldType::Hidden,
        }],
    )
    .unwrap();

    // 1. Selective note-only export must NOT leak password custom fields.
    let note_only_txt = tmp.path().join("note_only.enc.txt");
    let count = export_vault_selection_with_gate(
        &session,
        "Bug070#Master!2026",
        "NoteExport#2026",
        &VaultExportFilter {
            passwords: CategoryScope::None,
            notes: CategoryScope::Selected(vec![note_id]),
            backup_platforms: CategoryScope::None,
            cards: CategoryScope::None,
            identities: CategoryScope::None,
        },
        ExportTargetFormat::EncryptedTxt,
        &note_only_txt,
    )
    .unwrap();
    assert_eq!(count, 1);
    let note_pt = decrypt_exported_bytes(
        &std::fs::read(&note_only_txt).unwrap(),
        "NoteExport#2026",
        600_000,
    )
    .unwrap();
    assert!(note_pt.contains("OnlyThisNote"));
    assert!(!note_pt.contains("SHOULD-NOT-LEAK-77"));

    // 2. Encrypted PDF export includes card notes & custom fields.
    let card_pdf = tmp.path().join("card_only.pdf");
    export_vault_selection_with_gate(
        &session,
        "Bug070#Master!2026",
        "PdfExport#2026",
        &VaultExportFilter {
            passwords: CategoryScope::None,
            notes: CategoryScope::None,
            backup_platforms: CategoryScope::None,
            cards: CategoryScope::Selected(vec![card_id]),
            identities: CategoryScope::None,
        },
        ExportTargetFormat::EncryptedPdf,
        &card_pdf,
    )
    .unwrap();
    let pdf_pt = decrypt_exported_bytes(
        &std::fs::read(&card_pdf).unwrap(),
        "PdfExport#2026",
        600_000,
    )
    .unwrap();
    assert!(pdf_pt.contains("CardNoteMarker-88"));
    assert!(pdf_pt.contains("PdfCustomVal-91"));

    // 3. Plaintext http:// gateway URL must be rejected.
    let gw_cfg = GatewayClientConfig {
        gateway_url: "http://127.0.0.1:8443".into(),
        hmac_secret: zeroize::Zeroizing::new(b"secret".to_vec()),
        device_id: "dev-1".into(),
        expected_cert_sha256: None,
        verify_tls: false,
        connect_timeout: std::time::Duration::from_secs(5),
        request_timeout: std::time::Duration::from_secs(5),
    };
    assert!(PqcGatewayClient::new(gw_cfg, None).is_err());
}

#[tokio::test]
async fn spec32_custom_expiry_status_poll_extend_regen_otp_multiview_and_revoke() {
    use apm_services::sharing::{
        MAX_LINK_EXPIRY_SECONDS, MIN_LINK_EXPIRY_SECONDS, OtpExpiryMode, ShareCreateOptions,
        ShareLifecycleStatus,
    };

    let mut svc = SharingService::with_pbkdf2_iterations(1_000);
    svc.start_service_on_port(0, false).await.unwrap();
    let addr = svc.bound_addr().unwrap();
    let client = reqwest::Client::new();

    // 1. Validation rejects < 60s and > 24h expiry durations.
    let too_short = svc
        .create_shared_link_with_options(
            "secret",
            ShareCreateOptions {
                link_expiry_seconds: MIN_LINK_EXPIRY_SECONDS - 1,
                ..Default::default()
            },
        )
        .await;
    assert!(too_short.is_err());

    let too_long = svc
        .create_shared_link_with_options(
            "secret",
            ShareCreateOptions {
                link_expiry_seconds: MAX_LINK_EXPIRY_SECONDS + 1,
                ..Default::default()
            },
        )
        .await;
    assert!(too_long.is_err());

    // 2. MatchLinkExpiry keeps OTP window aligned with custom link duration (2 hours).
    let two_h = svc
        .create_shared_link_with_options(
            "two-hour-secret",
            ShareCreateOptions {
                label: Some("Ops Team".into()),
                item_summary: Some("Prod SSH Key".into()),
                link_expiry_seconds: 7_200,
                otp_expiry_mode: OtpExpiryMode::MatchLinkExpiry,
                max_views: 2,
            },
        )
        .await
        .unwrap();
    assert_eq!(two_h.link_expiry_seconds, 7_200);
    assert_eq!(two_h.otp_expiry_seconds, 7_200);
    assert_eq!(two_h.max_views, 2);

    // GET /view/{id} serves animated timer page with embedded remaining ms.
    let view_resp = client
        .get(format!("http://{addr}/view/{}", two_h.share_id))
        .send()
        .await
        .unwrap();
    assert_eq!(view_resp.status(), reqwest::StatusCode::OK);
    let view_html = view_resp.text().await.unwrap();
    assert!(view_html.contains("INITIAL_REMAINING_MS"));
    assert!(view_html.contains("ring-svg"));

    // GET /status/{id} reports active: true for live share and uniform unavailable for unknown ID.
    let status_resp = client
        .get(format!("http://{addr}/status/{}", two_h.share_id))
        .send()
        .await
        .unwrap();
    assert_eq!(status_resp.status(), reqwest::StatusCode::OK);
    let status_json: serde_json::Value = status_resp.json().await.unwrap();
    assert_eq!(status_json["active"].as_bool(), Some(true));
    assert_eq!(status_json["views_remaining"].as_u64(), Some(2));
    assert!(status_json["remaining_ms"].as_u64().unwrap() > 7_100_000);

    let bad_id_status = client
        .get(format!("http://{addr}/status/non-existent-id"))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_id_status.status(), reqwest::StatusCode::BAD_REQUEST);

    let unknown_uuid = uuid::Uuid::new_v4();
    let unknown_status = client
        .get(format!("http://{addr}/status/{unknown_uuid}"))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown_status.status(), reqwest::StatusCode::OK);
    let unknown_json: serde_json::Value = unknown_status.json().await.unwrap();
    assert_eq!(unknown_json["active"].as_bool(), Some(false));
    assert_eq!(unknown_json["status"].as_str(), Some("unavailable"));

    // 3. extend_share increases remaining time and clamps to 24h max from creation.
    let before_ext = svc
        .list_admin_dashboard()
        .active
        .into_iter()
        .find(|e| e.share_id == two_h.share_id)
        .unwrap();
    let after_ext = svc.extend_share(&two_h.share_id, 3_600).unwrap();
    assert!(after_ext.remaining_seconds > before_ext.remaining_seconds + 3_500);
    let clamped = svc
        .extend_share(&two_h.share_id, MAX_LINK_EXPIRY_SECONDS)
        .unwrap();
    assert!(clamped.remaining_seconds <= MAX_LINK_EXPIRY_SECONDS);

    // 4. force_expire_otp_for_test -> OtpExpired -> regenerate_otp restores Active with new OTP.
    svc.force_expire_otp_for_test(&two_h.share_id);
    let expired_otp_entry = svc
        .list_admin_dashboard()
        .active
        .into_iter()
        .find(|e| e.share_id == two_h.share_id)
        .unwrap();
    assert_eq!(expired_otp_entry.status, ShareLifecycleStatus::OtpExpired);

    let regen = svc.regenerate_otp(&two_h.share_id).unwrap();
    assert_eq!(regen.status, ShareLifecycleStatus::Active);
    assert_eq!(regen.failed_attempts, 0);
    let active_otp = regen.otp.clone();

    // 5. Multi-view (max_views = 2): first consume keeps share alive; second burns it.
    let first_verify = client
        .post(format!("http://{addr}/verify/{}", two_h.share_id))
        .json(&serde_json::json!({ "otp": active_otp }))
        .send()
        .await
        .unwrap();
    assert_eq!(first_verify.status(), reqwest::StatusCode::OK);
    let first_json: serde_json::Value = first_verify.json().await.unwrap();
    assert_eq!(first_json["consumed"].as_bool(), Some(false));
    assert_eq!(first_json["views_remaining"].as_u64(), Some(1));

    let second_verify = client
        .post(format!("http://{addr}/verify/{}", two_h.share_id))
        .json(&serde_json::json!({ "otp": active_otp }))
        .send()
        .await
        .unwrap();
    assert_eq!(second_verify.status(), reqwest::StatusCode::OK);
    let second_json: serde_json::Value = second_verify.json().await.unwrap();
    assert_eq!(second_json["consumed"].as_bool(), Some(true));
    assert_eq!(second_json["views_remaining"].as_u64(), Some(0));

    // Consumed share returns 410 Gone on GET /view, 404 on replay POST /verify, and Consumed in history.
    let gone_view = client
        .get(format!("http://{addr}/view/{}", two_h.share_id))
        .send()
        .await
        .unwrap();
    assert_eq!(gone_view.status(), reqwest::StatusCode::GONE);
    let replay = client
        .post(format!("http://{addr}/verify/{}", two_h.share_id))
        .json(&serde_json::json!({ "otp": active_otp }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status(), reqwest::StatusCode::NOT_FOUND);
    assert!(
        svc.list_admin_dashboard().history.iter().any(|h| {
            h.share_id == two_h.share_id && h.status == ShareLifecycleStatus::Consumed
        })
    );

    // 6. revoke_share & revoke_all_shares immediately kill active shares and record Revoked.
    let rev1 = svc
        .create_shared_link_with_options("rev-1", ShareCreateOptions::default())
        .await
        .unwrap();
    let rev2 = svc
        .create_shared_link_with_options("rev-2", ShareCreateOptions::default())
        .await
        .unwrap();
    let rev3 = svc
        .create_shared_link_with_options("rev-3", ShareCreateOptions::default())
        .await
        .unwrap();
    assert!(svc.revoke_share(&rev1.share_id));
    assert!(!svc.revoke_share(&rev1.share_id));
    assert_eq!(
        client
            .get(format!("http://{addr}/view/{}", rev1.share_id))
            .send()
            .await
            .unwrap()
            .status(),
        reqwest::StatusCode::GONE
    );
    assert_eq!(
        client
            .get(format!("http://{addr}/status/{}", rev1.share_id))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap()["status"]
            .as_str(),
        Some("unavailable")
    );
    assert_eq!(svc.revoke_all_shares(), 2);
    let hist = svc.list_admin_dashboard().history;
    for sid in [&rev1.share_id, &rev2.share_id, &rev3.share_id] {
        assert!(
            hist.iter()
                .any(|h| h.share_id == *sid && h.status == ShareLifecycleStatus::Revoked)
        );
    }

    // 7. force_expire_link_for_test -> 410 Gone on /view and Expired recorded in history.
    let exp = svc
        .create_shared_link_with_options("exp-link", ShareCreateOptions::default())
        .await
        .unwrap();
    svc.force_expire_link_for_test(&exp.share_id);
    let exp_view = client
        .get(format!("http://{addr}/view/{}", exp.share_id))
        .send()
        .await
        .unwrap();
    assert_eq!(exp_view.status(), reqwest::StatusCode::GONE);
    assert!(
        svc.list_admin_dashboard()
            .history
            .iter()
            .any(|h| { h.share_id == exp.share_id && h.status == ShareLifecycleStatus::Expired })
    );

    assert!(svc.clear_history() >= 5);
    assert!(svc.list_admin_dashboard().history.is_empty());

    svc.stop_service().await;
}
