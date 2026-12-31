# NullKey Mobile — MVP Technical Specification (`MVP_TECH_D0C v2.1`)

**Document Version:** `2.1` (Round-2 Verified) | **Status:** Implementation-Ready  
**MVP Target Release:** `mobile-v1.0.0` (Android 10–16 / API 29–36, `com.nullkey.vault`)  
**Companion Docs:** [`NULLKEY_MOBILE_MASTER_PLAN.md`](./NULLKEY_MOBILE_MASTER_PLAN.md) · [`prd doc.md`](./prd%20doc.md) · [`architecture doc.md`](./architecture%20doc.md) · [`system design doc.md`](./system%20design%20doc.md)

---

## Verified Build & Core Prerequisites (`M0 / Phase 0`)

1. **`crates/apm-crypto`:**
   - Add canonical length-prefixed **`signing_fingerprint_v2()`** (`SHA3-256(u32_be(len)||mldsa65_vk||u32_be(len)||ed25519_vk)`).
   - Add **`ephemeral_hybrid_kem_generate()`** (fresh per-session `ML-KEM-1024 + X25519`, asserting `was_contributory()`!).
   - Recommend mobile default **`Argon2id 32–48 MiB` (+ higher `t_cost`)** for future iOS AutoFill extension compatibility (~50–100 MB Jetsam ceiling!).
2. **`crates/apm-core`:**
   - **12-step SQLite table-rebuild migration** (creates `passwords.pre_aad_v4.db` pre-snapshot, drops inline `UNIQUE` on `website`/`title`/`website_blind_idx`/`title_blind_idx`/`(password_id, seq)`/`(parent_kind, parent_id, seq)`, nullable blind-idx columns for tombstone scrub, replaces **`idx_passwords_blind_idx`** / **`idx_notes_blind_idx`** with **partial unique indexes `WHERE deleted_at_hlc IS NULL`**, sets `updated_hlc NOT NULL DEFAULT '0000000000000000:00000000:00000000'`, skips `crypto_version == 0` quarantined rows, bumps `PRAGMA user_version`!).
   - **Canonical `sync_uuid`:** UUID-PK tables (`vault_cards`, `vault_identities`, `entry_custom_fields`) set **`sync_uuid := id`**; integer-PK tables (`passwords`, `secure_notes`, `backup_codes`, `password_history`) backfill **once** on canonical DB before Phone bootstrap (Phone inherits exact IDs — **never** derived from mutable `blind_idx` or `VaultDEK`!).
   - **Sync-Safe AAD v4:** Binds `password_history`, `entry_custom_fields`, **and `backup_codes.encrypted_code`** to `sync_uuid` (replacing integer FKs & table-wide `AAD_BACKUP_CODE`!).
   - **Split epochs:** `vault_keys.pwd_wrap_epoch` (master wrap) vs `vault_keys.dek_epoch` (`VaultDEK` + PQ keys) + old-key-signed **`KeyRotationCert`**.
   - **`login_2fa_state`** (`totp_enabled`, `totp_username`, `totp_secret_enc`, `totp_epoch`, `recovery_batch_epoch`; user-confirm on `1 -> 0` sync!) + **non-synced `local_auth_throttle`** table!
   - **`login_2fa_recovery_codes`** (monotonic `used_at_unix` & `batch_epoch` latches; constant-time full-table scan!), **`qsafe_anchors`** (raw 32B `BLOB` `manifest_sha256`), `paired_devices`, `network_activity_log`, `is_conflict_archive = 1` exemption.
   - Fix `passwords.rs:244` (allow standalone TOTP entry without forcing non-empty password!), `auth.rs:440` (duress collision check), `auth.rs:365` (make password reset optional on TOTP-bypass Shamir unlock!), `duress.rs` (separate decoy pepper or re-wrap policy + timing flatten + hide sibling profiles in `is_duress`!).
3. **`crates/apm-services` (`Cargo.lock`-Verified Dependencies!):**
   - Current `Cargo.toml:10` has `default = []`; when making desktop-only deps (`candle-*`, `tokenizers`, `axum`, `rsa`, `zip`, `native-tls`, `EMBEDDED_WASM_BYTES`) **`optional = true`**, explicitly add **`features = ["desktop-full"]`** to `apm-ui/src-tauri/Cargo.toml:20` AND `apm-cli/Cargo.toml:12`!
   - **KEEP `zstd` on `mobile`** (used unconditionally by `.pqbak`!) and replace unbounded `decode_all` with **`Decoder::take(MAX_DECOMPRESSED_BYTES)`**!
   - Gate **`lopdf`** behind a feature (render Shamir PDF natively in Kotlin `PdfDocument` — warning users about `PrintManager` cloud spoolers!).
   - Fix **`breach_check.rs:107,118`**: `Add-Padding: true` is *already* sent at line 101 — **fix the REAL leak by calling `err.without_url()`** before `tracing::warn!`, update `User-Agent: NullKey-Mobile/1.0`, route via `OutboundNetGuard`, log bucketed `bytes_rx`!
   - **`sync_p2p.rs`:** `mode: "pair" | "sync"`, **`mac_init`** authenticates `ClientHello` before `ML-KEM`/`ML-DSA` alloc, **AEAD-hidden `signing_vks` / `device_id` / `phone_sig`**, directional **`k_confirm_p2d`/`k_confirm_d2p`**, consume `SHA3-256(psk)` only after confirm, strict private-CIDR IP-literals (`no DNS`, `<= 8`), `pepper.key` E2EE bootstrap transfer/re-wrap!
4. **Root `Cargo.toml` Profile & `apm-mobile-ffi` (`UniFFI v0.33.0`):**
   - Add **`[profile.mobile-release]`** (`strip = "none"` — overriding root `strip = true` so unstripped `.so` is archived in CI *before* running `llvm-strip`!).
   - Depend on **`jni = "0.22.4"`** (matching `rustls-platform-verifier 0.7.1`, NOT `0.21`!), **`rustls` (`ring` provider)**, **`rxing`/`rqrr`** pure-Rust QR.
   - Gradle Android artifact is **`rustls-platform-verifier-android:0.2.0`** (from `github.com/rustls/rustls-platform-verifier` `maven-archive` branch or vendored from cargo cache — NOT `0.7.1` on Maven Central!).
   - **Startup order in `NullKeyApp.kt`:** `System.loadLibrary("apm_mobile_ffi")` → **`rustls::crypto::ring::default_provider().install_default()`** → **`rustls_platform_verifier::android::init_with_refs(...)`**!

---

## Canonical UniFFI `v0.33.0` API Contract (`crates/apm-mobile-ffi/src/lib.rs`)

> **Mandatory Invariants:**
> - **ALL secrets use `Vec<u8>` (`ByteArray`)** wiped in `finally { bytes.fill(0) }` → `Zeroizing<Vec<u8>>` inside Rust.
> - **Every unlocked mutation/read accepts `expected_epoch: u64`**, checked against `session_epoch: AtomicU64`.
> - **Bootstrap & cold restore** are separate **locked-callable** methods (never overloaded onto unlocked `expected_epoch` methods!).
> - **Destructive / weakening actions** require **`master_password` re-auth**.
> - **Cancel handles** let Predictive Back abort slow Argon2id / P2P cleanly!

```rust
#[derive(uniffi::Record)]
pub struct MobileEngineConstants {
    pub default_argon2_kib: u32,    // 32_768..=49_152 (iOS Jetsam safe!)
    pub max_argon2_kib: u32,        // 131_072 (warn > 65_536; refuse > 262_144)
    pub sync_pqbak_max_bytes: u64,  // 64 * 1024 * 1024
    pub browser_allowlist_ver: u32,
}

#[derive(uniffi::Enum)]
pub enum MobileUnlockOutcome {
    Unlocked {
        profile_id: String,
        session_epoch: u64,
        pwd_wrap_epoch: u64,
        dek_epoch: u64,
        is_duress: bool,
        pq_fingerprint_sha3: String,
        tamper_alert: bool,
        twofa_disabled_by_sync_alert: bool,
        recovery_codes_remaining: Option<u32>,
    },
    TotpRequired { session_epoch: u64, cooldown_secs: u64 },
}

#[derive(uniffi::Enum)]
pub enum PasswordRotationMode {
    QuickRewrap,     // Bumps pwd_wrap_epoch ONLY — keeps offline Phone edits; warns old DB/.pqbak NOT revoked!
    FullKeyRotation, // Bumps dek_epoch — rotates DEK+PQ keys, re-seals audit/2FA, revokes slots, emits KeyRotationCert!
}

#[derive(uniffi::Object)]
pub struct MobileVaultEngine {
    // session: RwLock<Option<VaultSession>>
    // session_epoch: AtomicU64
    // active_sync_cancel: Arc<AtomicBool>
    // net_rt: OnceLock<tokio::runtime::Runtime> (lazy — zero cold Autofill wake cost!)
}

#[uniffi::export]
impl MobileVaultEngine {
    #[uniffi::constructor]
    pub fn open(app_files_dir: String) -> Result<Arc<Self>, MobileError>;
    pub fn constants(&self) -> MobileEngineConstants;

    // Auth, Lock, Biometrics (32B raw_hw_secret) & Dual-Epoch Rotation
    pub fn auth_status(&self) -> AuthStatusView;
    pub fn create_vault(&self, master_password: Vec<u8>) -> Result<MobileUnlockOutcome, MobileError>;
    pub fn unlock_vault(&self, master_password: Vec<u8>) -> Result<MobileUnlockOutcome, MobileError>;
    pub fn verify_login_totp(&self, pending_epoch: u64, code: Vec<u8>) -> Result<MobileUnlockOutcome, MobileError>;
    pub fn unlock_with_shamir(&self, shares: Vec<Vec<u8>>, optional_new_pw: Option<Vec<u8>>) -> Result<MobileUnlockOutcome, MobileError>; // Does NOT force pw reset!
    pub fn enroll_biometric_slot(&self, expected_epoch: u64, master_password: Vec<u8>, raw_hw_secret: Vec<u8>, profile_id: String, bypass_totp: bool) -> Result<String, MobileError>;
    pub fn unlock_with_biometric_secret(&self, raw_hw_secret: Vec<u8>, profile_id: String) -> Result<MobileUnlockOutcome, MobileError>;
    pub fn revoke_biometric_slot(&self, expected_epoch: u64, master_password: Vec<u8>, slot_id: String) -> Result<(), MobileError>;
    pub fn rotate_master_password(&self, expected_epoch: u64, current_pw: Vec<u8>, new_pw: Vec<u8>, mode: PasswordRotationMode) -> Result<RotationResultView, MobileError>;
    pub fn touch_activity(&self);
    pub fn current_session_epoch(&self) -> u64;
    pub fn lock_vault(&self); // Pure Rust: bumps epoch + zeroizes keys (Kotlin calls ClipboardShield.clearNow()!)
    pub fn is_unlocked(&self) -> bool;

    // Synced Login 2FA (pending cleanup!) & Emergency Recovery Codes
    pub fn twofa_status(&self, expected_epoch: u64) -> Result<TwoFaStatusView, MobileError>;
    pub fn twofa_begin_enroll(&self, expected_epoch: u64, master_password: Vec<u8>, account_label: String) -> Result<TwoFaEnrollView, MobileError>;
    pub fn twofa_verify_enable(&self, expected_epoch: u64, code: Vec<u8>) -> Result<(), MobileError>;
    pub fn twofa_cancel_enroll(&self, expected_epoch: u64); // Clears pending secret on Back / lock / switch!
    pub fn twofa_disable(&self, expected_epoch: u64, master_password: Vec<u8>, code: Vec<u8>) -> Result<(), MobileError>;
    pub fn twofa_recovery_status(&self, expected_epoch: u64) -> Result<TwoFaRecoveryStatusView, MobileError>;
    pub fn twofa_recovery_generate(&self, expected_epoch: u64, master_password: Vec<u8>, count: u8) -> Result<TwoFaRecoveryBatchView, MobileError>; // count in 1..=20
    pub fn twofa_recovery_verify_login(&self, pending_epoch: u64, recovery_code: Vec<u8>) -> Result<MobileUnlockOutcome, MobileError>; // Constant-time ALL rows + monotonic used latch!
    pub fn twofa_recovery_revoke(&self, expected_epoch: u64, master_password: Vec<u8>) -> Result<(), MobileError>;

    // Shamir Recovery Kit (re-auth REQUIRED!)
    pub fn recovery_has_slot(&self, expected_epoch: u64) -> Result<bool, MobileError>;
    pub fn recovery_status(&self, expected_epoch: u64) -> Result<RecoveryStatusView, MobileError>;
    pub fn recovery_generate_kit(&self, expected_epoch: u64, master_password: Vec<u8>, threshold: u8, total_shares: u8) -> Result<RecoveryKitView, MobileError>;
    pub fn recovery_revoke_kit(&self, expected_epoch: u64, master_password: Vec<u8>) -> Result<(), MobileError>;

    // Multi-Profile (hidden sibling profiles in duress; re-auth on delete!)
    pub fn list_profiles(&self) -> Result<Vec<ProfileSummaryView>, MobileError>;
    pub fn create_profile(&self, name: String, color: String) -> Result<ProfileSummaryView, MobileError>;
    pub fn switch_profile(&self, profile_id: String) -> Result<(), MobileError>;
    pub fn rename_profile(&self, expected_epoch: u64, profile_id: String, name: String) -> Result<(), MobileError>;
    pub fn delete_profile(&self, expected_epoch: u64, master_password: Vec<u8>, profile_id: String, confirm_name: String) -> Result<(), MobileError>;

    // Settings & Duress (weakening toggles require master_password!)
    pub fn get_settings_overview(&self, expected_epoch: u64) -> Result<SettingsOverviewView, MobileError>;
    pub fn set_auto_lock_secs(&self, expected_epoch: u64, secs: u64, master_password: Option<Vec<u8>>) -> Result<(), MobileError>; // master_password required to INCREASE timer!
    pub fn set_theme(&self, expected_epoch: u64, theme: String) -> Result<(), MobileError>;
    pub fn set_capture_protection(&self, expected_epoch: u64, enabled: bool, master_password: Vec<u8>) -> Result<(), MobileError>;
    pub fn set_lock_on_screen_off(&self, expected_epoch: u64, enabled: bool) -> Result<(), MobileError>;
    pub fn duress_status(&self, expected_epoch: u64) -> Result<DuressStatusView, MobileError>; // ALWAYS false in duress!
    pub fn configure_duress(&self, expected_epoch: u64, master_password: Vec<u8>, duress_password: Vec<u8>) -> Result<(), MobileError>;
    pub fn disable_duress(&self, expected_epoch: u64, master_password: Vec<u8>) -> Result<(), MobileError>;

    // Vault CRUD (AAD v4, explicit category on reveal!)
    pub fn list_summaries(&self, expected_epoch: u64, category: String, query: String) -> Result<Vec<ItemSummary>, MobileError>;
    pub fn get_password_info(&self, expected_epoch: u64, sync_uuid: String) -> Result<PasswordInfoView, MobileError>;
    pub fn reveal_item(&self, expected_epoch: u64, category: String, sync_uuid: String) -> Result<ItemDetailBytes, MobileError>;
    pub fn save_password(&self, expected_epoch: u64, input: PasswordInputBytes) -> Result<String, MobileError>;
    pub fn set_password_totp(&self, expected_epoch: u64, sync_uuid: String, secret_uri: Option<Vec<u8>>) -> Result<(), MobileError>;
    pub fn repair_password(&self, expected_epoch: u64, sync_uuid: String) -> Result<RepairResultView, MobileError>;
    pub fn list_password_history(&self, expected_epoch: u64, sync_uuid: String) -> Result<Vec<PasswordHistoryMeta>, MobileError>;
    pub fn reveal_password_history(&self, expected_epoch: u64, history_uuid: String) -> Result<Vec<u8>, MobileError>;
    pub fn restore_password_history(&self, expected_epoch: u64, sync_uuid: String, history_uuid: String) -> Result<(), MobileError>;
    pub fn save_card(&self, expected_epoch: u64, input: CardInputBytes) -> Result<String, MobileError>;
    pub fn save_note(&self, expected_epoch: u64, input: NoteInputBytes) -> Result<String, MobileError>;
    pub fn save_identity(&self, expected_epoch: u64, input: IdentityInputBytes) -> Result<String, MobileError>;
    pub fn get_identity_wifi_qr(&self, expected_epoch: u64, sync_uuid: String) -> Result<Vec<u8>, MobileError>;
    pub fn delete_item(&self, expected_epoch: u64, category: String, sync_uuid: String) -> Result<(), MobileError>;

    // Backup Codes (initial_codes matches backup_codes.rs!) & Custom Fields
    pub fn list_backup_platforms(&self, expected_epoch: u64) -> Result<Vec<BackupPlatformView>, MobileError>;
    pub fn list_backup_codes(&self, expected_epoch: u64, platform_uuid: String) -> Result<Vec<BackupCodeViewBytes>, MobileError>;
    pub fn create_backup_platform(&self, expected_epoch: u64, name: String, linked_password_uuid: Option<String>, initial_codes: Vec<Vec<u8>>) -> Result<String, MobileError>;
    pub fn add_backup_codes(&self, expected_epoch: u64, platform_uuid: String, codes: Vec<Vec<u8>>) -> Result<(), MobileError>;
    pub fn toggle_backup_code_used(&self, expected_epoch: u64, code_uuid: String, used: bool) -> Result<(), MobileError>;
    pub fn delete_backup_platform(&self, expected_epoch: u64, platform_uuid: String) -> Result<(), MobileError>;
    pub fn list_custom_fields(&self, expected_epoch: u64, parent_category: String, parent_uuid: String) -> Result<Vec<CustomFieldViewBytes>, MobileError>;
    pub fn save_custom_field(&self, expected_epoch: u64, input: CustomFieldInputBytes) -> Result<String, MobileError>;
    pub fn delete_custom_field(&self, expected_epoch: u64, field_uuid: String) -> Result<(), MobileError>;
    pub fn get_custom_field_live_otp(&self, expected_epoch: u64, field_uuid: String) -> Result<LiveTotpViewBytes, MobileError>;

    // Autofill, Generator, Candidate Breach Check & Fixed QR Decoder!
    pub fn match_autofill_target(&self, expected_epoch: u64, req: AutofillTargetRequest) -> Result<AutofillMatchResult, MobileError>;
    pub fn autofill_reveal_login(&self, expected_epoch: u64, sync_uuid: String) -> Result<AutofillCredentialBytes, MobileError>;
    pub fn generate_password(&self, opts: GeneratorOptions) -> Result<Vec<u8>, MobileError>; // Works locked!
    pub fn score_password(&self, candidate: Vec<u8>) -> PasswordScoreView;
    pub fn check_url_phishing(&self, input: String) -> DomainRiskView;
    pub fn decode_qr_luma(&self, width: u32, height: u32, row_stride: u32, rotation_degrees: u32, y_plane: Vec<u8>) -> Result<Option<String>, MobileError>; // Handles padding, rotation & inverted dark QR!

    // Site TOTP (standalone TOTP rows allowed in passwords!), Health, Privacy & Audit
    pub fn list_totp_entries(&self, expected_epoch: u64) -> Result<Vec<TotpEntryView>, MobileError>;
    pub fn add_totp_from_uri(&self, expected_epoch: u64, otpauth_uri: Vec<u8>) -> Result<String, MobileError>; // Upserts/dedups issuer:account cleanly!
    pub fn get_live_totp(&self, expected_epoch: u64, sync_uuid: String) -> Result<LiveTotpViewBytes, MobileError>;
    pub fn run_health_audit(&self, expected_epoch: u64) -> Result<HealthAuditView, MobileError>;
    pub fn check_breach_for_entry(&self, expected_epoch: u64, sync_uuid: String) -> Result<BreachView, MobileError>;
    pub fn check_breach_for_candidate(&self, expected_epoch: u64, candidate: Vec<u8>) -> Result<BreachView, MobileError>; // Pre-save leak check!
    pub fn set_strict_offline_mode(&self, expected_epoch: u64, enabled: bool, master_password: Option<Vec<u8>>) -> Result<(), MobileError>; // Re-auth to disable!
    pub fn list_network_activity(&self, expected_epoch: u64, limit: u32) -> Result<Vec<NetworkLogEntry>, MobileError>;
    pub fn list_audit_events(&self, expected_epoch: u64, limit: u32) -> Result<AuditListView, MobileError>;
    pub fn acknowledge_audit_alerts(&self, expected_epoch: u64, master_password: Vec<u8>) -> Result<(), MobileError>;

    // v1.0 Zero-Cloud Sync — Cleanly Split Locked Bootstrap vs Unlocked Sync + Cancel!
    pub fn bootstrap_profile_from_lan_qr(&self, qr_payload_json: String, device_label: String, profile_name: String) -> Result<BootstrapResultView, MobileError>; // Callable LOCKED on fresh Phone!
    pub fn sync_lan_p2p(&self, expected_epoch: u64, qr_payload_json: String, device_label: String) -> Result<SyncSummary, MobileError>;
    pub fn sync_lan_p2p_paired(&self, expected_epoch: u64, host: String, port: u16, expected_device_id: String) -> Result<SyncSummary, MobileError>; // QR-less IK repeat sync!
    pub fn cancel_active_sync(&self); // Aborts running P2P/bootstrap cleanly!
    pub fn export_pqbak_file(&self, expected_epoch: u64, master_password: Vec<u8>, dest_path: String) -> Result<String, MobileError>;
    pub fn import_pqbak_file(&self, expected_epoch: u64, expected_profile_id: String, src_path: String) -> Result<PqbakMergeResult, MobileError>;
    pub fn restore_profile_from_pqbak(&self, src_path: String, master_password: Vec<u8>, pepper_key_bytes: Vec<u8>, profile_name: String, allow_gdrive_archive: bool) -> Result<BootstrapResultView, MobileError>; // Cold restore!
    pub fn list_paired_devices(&self, expected_epoch: u64) -> Result<Vec<PairedDeviceView>, MobileError>;
    pub fn revoke_paired_device(&self, expected_epoch: u64, master_password: Vec<u8>, device_id: String) -> Result<(), MobileError>;
}
```

### Phase 5 (`v1.1`) Extensions
- **5A Quantum Safe:** `qsafe_*` (raw 32B `BLOB` `qsafe_anchors`, `SafeStorage` trait, `openProxyFileDescriptor` + LRU / PDFium, Media3 ring cache `<= 24 MiB`, Coil 3 `allowHardware(false)`).
- **5B Share Relay:** `share_status`, `share_create`, `share_list`, `share_extend`, `share_regenerate_otp`, `share_revoke`, `share_revoke_all`, `share_clear_history`.
- **5C Write-Once Syncthing:** `sync_merge_peer_pqbak_path(expected_epoch, expected_profile_id, peer_file_path)` (bounded `zstd`, `<= 64 MiB`).
- **5D Utilities:** `import_existing_profile`, `create_local_backup`, `rewrite_note_offline`, `analyze_password_offline`, `suggest_passwords_offline`, `security_audit_offline`, `list_crash_reports`, `record_frontend_crash_report`, `clear_crash_reports`, `verify_release_update` *(omitted in `-Pfdroid`)*.

---

## Android Manifest, Release & CI Gates

- **Single-process rule:** NO `android:process=":autofill"`.
- **`shortcuts.xml`:** `${applicationId}` placeholder; *Lock Now* uses zero-UI trampoline (`excludeFromRecents="true"`, `taskAffinity=""`).
- **`LockVaultTileService` / `GeneratorTileService`:** API 34+ `startActivityAndCollapse(PendingIntent)` (`FLAG_IMMUTABLE`).
- **`NullKeyCredentialProvider`:** `FLAG_MUTABLE | FLAG_UPDATE_CURRENT` (**`PasswordCredential` only in `v1.0`**).
- **APK Signature Scheme v3 lineage** configured from first GitHub release; **F-Droid vs GitHub key-mismatch export warning** surfaced in docs/onboarding.
- **CI Gates:** `cargo test --workspace`, `cargo check -p apm-services --no-default-features --features mobile`, `llvm-objdump -p` (`align 2**14`), **`nm -D`** symbol hygiene, **Android 15/16 16 KB page-size runtime emulator test (`getconf PAGE_SIZE == 16384`)**, offline `cargo vendor` check, `-Pfdroid` flavor build, archive unstripped `.so` from `[profile.mobile-release]`.
