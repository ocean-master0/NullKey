use std::time::{Duration, Instant};

use apm_core::db::Database;
use apm_core::logging::{log_security_event, log_sensitive_operation};
use apm_crypto::aead::{decrypt_v3_field_b64, encrypt_v3_field_b64};
use qrcode::{Color as QrColor, QrCode};
use totp_rs::{Algorithm, Builder, Secret, Totp};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Result, ServiceError};

const TWOFA_ISSUER: &str = "Secure Password Manager";
const CONTEXT_TWOFA: &[u8] = b"twofa";
const AAD_TWOFA_SECRET: &[u8] = b"settings:twofa_secret_key:3";

const SETTING_ENABLED: &str = "twofa_enabled";
const SETTING_USERNAME: &str = "twofa_username";
const SETTING_SECRET: &str = "twofa_secret_key";

const QR_QUIET_ZONE_MODULES: usize = 4;
const QR_BOX_SIZE_PX: usize = 6;

#[derive(Debug, Clone)]
pub struct TotpEnrollment {
    pub qr_png: Vec<u8>,
    pub secret_base32: Zeroizing<String>,
    pub otpauth_uri: String,
    pub username: String,
}

#[derive(Debug, Clone)]
pub struct TotpStatus {
    pub enabled: bool,
    pub username: Option<String>,
    pub has_stored_secret: bool,
}

/// Manages 2FA TOTP configuration, QR code rendering, encrypted secret storage, and lock wipe.
#[derive(Default)]
pub struct TwoFactorService {
    enabled: bool,
    username: Option<String>,
    decrypted_secret_b32: Option<Zeroizing<String>>,
}

impl Drop for TwoFactorService {
    fn drop(&mut self) {
        self.clear_secret();
    }
}

impl TwoFactorService {
    pub fn new() -> Self {
        Self::default()
    }

    /// Load 2FA metadata and decrypt stored secret using the unlocked `VaultDEK`.
    pub fn load(&mut self, db: &Database, vault_dek: &[u8; 32]) -> Result<TotpStatus> {
        let enabled: bool = db.get_setting(SETTING_ENABLED)?.unwrap_or(false);
        let username: Option<String> = db.get_setting(SETTING_USERNAME)?;
        let enc_secret: Option<String> = db.get_setting(SETTING_SECRET)?;

        self.enabled = enabled;
        self.username = username.clone();
        self.decrypted_secret_b32 = None;

        let has_stored_secret = enc_secret.as_ref().is_some_and(|s| !s.is_empty());
        if let Some(enc) = enc_secret.filter(|s| !s.is_empty()) {
            let dec = decrypt_v3_field_b64(&enc, vault_dek, CONTEXT_TWOFA, AAD_TWOFA_SECRET)
                .map_err(|e| {
                    ServiceError::TwoFactor(format!("failed to decrypt 2FA secret: {e}"))
                })?;
            self.decrypted_secret_b32 = Some(dec);
        }

        Ok(TotpStatus {
            enabled,
            username,
            has_stored_secret,
        })
    }

    /// Wipe in-memory decrypted TOTP secret on vault lock (retains encrypted DB settings).
    pub fn clear_secret(&mut self) {
        if let Some(mut s) = self.decrypted_secret_b32.take() {
            s.zeroize();
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn username(&self) -> Option<&str> {
        self.username.as_deref()
    }

    pub fn has_secret(&self) -> bool {
        self.decrypted_secret_b32.is_some()
    }

    /// Begin TOTP enrollment for `username`: generates a 160-bit CSPRNG secret if missing
    /// and renders an A4-crisp PNG QR code matching V1 provisioning URI format.
    pub fn begin_enrollment(&mut self, username: &str) -> Result<TotpEnrollment> {
        let clean_user = username.trim();
        if clean_user.is_empty() || clean_user.contains(':') {
            return Err(ServiceError::TwoFactor(
                "2FA username must be non-empty and must not contain ':'".into(),
            ));
        }

        if self.decrypted_secret_b32.is_none() {
            let secret = Secret::generate();
            self.decrypted_secret_b32 = Some(Zeroizing::new(secret.to_base32()));
        }
        self.username = Some(clean_user.to_string());

        let secret_b32 = self
            .decrypted_secret_b32
            .as_ref()
            .expect("secret set above")
            .clone();
        let totp = build_totp(&secret_b32, clean_user)?;
        let otpauth_uri = totp
            .to_url()
            .map_err(|e| ServiceError::TwoFactor(format!("failed to build otpauth URL: {e}")))?;
        let qr_png = render_qr_png(&otpauth_uri)?;

        Ok(TotpEnrollment {
            qr_png,
            secret_base32: secret_b32,
            otpauth_uri,
            username: clean_user.to_string(),
        })
    }

    /// Verify a 6-digit TOTP code (`±1` step window) during enrollment; if valid, enable 2FA
    /// and persist the `0x03`-encrypted TOTP secret under `VaultDEK`.
    pub fn verify_and_enable(
        &mut self,
        db: &Database,
        vault_dek: &[u8; 32],
        code: &str,
    ) -> Result<bool> {
        let Some(ref secret_b32) = self.decrypted_secret_b32 else {
            return Ok(false);
        };
        let account = self.username.as_deref().unwrap_or("vault-user");
        let totp = build_totp(secret_b32, account)?;
        let valid = check_totp_code(&totp, code);

        if valid {
            self.enabled = true;
            self.persist(db, vault_dek)?;
            log_sensitive_operation("Enable 2FA", true, &[("alg", "SHA1-6digits")]);
        } else {
            log_security_event("2FA Enrollment Verification Failed", &[]);
        }
        Ok(valid)
    }

    /// Verify a 6-digit TOTP code during login (`±1` step window). Fails closed if 2FA is
    /// enabled but secret material is missing.
    pub fn verify_login_code(&self, code: &str) -> Result<bool> {
        if !self.enabled {
            return Ok(true);
        }
        let Some(ref secret_b32) = self.decrypted_secret_b32 else {
            log_security_event("2FA Enabled Without Secret", &[]);
            return Err(ServiceError::TwoFactor(
                "2FA is enabled but secret key is missing".into(),
            ));
        };
        let account = self.username.as_deref().unwrap_or("vault-user");
        let totp = build_totp(secret_b32, account)?;
        Ok(check_totp_code(&totp, code))
    }

    /// Disable 2FA and scrub stored & in-memory TOTP secret so re-enrolling generates a fresh seed (`BUG-039`).
    pub fn disable(&mut self, db: &Database, vault_dek: &[u8; 32]) -> Result<()> {
        self.enabled = false;
        self.decrypted_secret_b32 = None;
        self.username = None;
        self.persist(db, vault_dek)?;
        log_security_event("2FA Disabled", &[]);
        Ok(())
    }

    /// Persist current 2FA state into SQLite `settings` using `0x03` AEAD for the TOTP secret.
    pub fn persist(&self, db: &Database, vault_dek: &[u8; 32]) -> Result<()> {
        db.save_setting(SETTING_ENABLED, &self.enabled)?;
        match &self.username {
            Some(user) => db.save_setting(SETTING_USERNAME, user)?,
            None => db.delete_setting(SETTING_USERNAME)?,
        }

        match &self.decrypted_secret_b32 {
            Some(sec) => {
                let encrypted =
                    encrypt_v3_field_b64(sec, vault_dek, CONTEXT_TWOFA, AAD_TWOFA_SECRET)?;
                db.save_setting(SETTING_SECRET, &encrypted)?;
            }
            None => db.delete_setting(SETTING_SECRET)?,
        }
        Ok(())
    }
}

/// Parse a Base32 TOTP secret (normalized) into a `totp_rs::Totp` configured identically to V1 `pyotp`.
pub fn build_totp(secret_b32: &str, account_name: &str) -> Result<Totp> {
    let normalized: String = secret_b32
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let secret = Secret::try_from_base32(&normalized)
        .map_err(|e| ServiceError::TwoFactor(format!("invalid base32 TOTP secret: {e:?}")))?;
    let account = if account_name.is_empty() {
        "vault-user"
    } else {
        account_name
    };
    Ok(Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(secret)
        .with_account_name(account)
        .with_issuer(Some(TWOFA_ISSUER))
        .build_noncompliant())
}

/// Generate a 6-digit TOTP code for an explicit Unix timestamp (useful for `pyotp`/RFC vectors).
pub fn generate_totp_at(secret_b32: &str, unix_secs: u64) -> Result<String> {
    let totp = build_totp(secret_b32, "vector")?;
    Ok(totp.generate(unix_secs).to_string())
}

/// Verify a 6-digit TOTP code for an explicit Unix timestamp (`±1` step skew).
pub fn verify_totp_at(secret_b32: &str, code: &str, unix_secs: u64) -> Result<bool> {
    let totp = build_totp(secret_b32, "vector")?;
    let trimmed = code.trim();
    if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(false);
    }
    Ok(totp.check(trimmed, unix_secs).is_some())
}

fn check_totp_code(totp: &Totp, code: &str) -> bool {
    let trimmed = code.trim();
    if trimmed.len() != 6 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    totp.check_current(trimmed).is_some()
}

/// Render `data` as a crisp monochrome PNG QR code (`box_size = 6`, `border = 4`).
pub fn render_qr_png(data: &str) -> Result<Vec<u8>> {
    let code = QrCode::new(data.as_bytes())
        .map_err(|e| ServiceError::TwoFactor(format!("QR encoding failed: {e}")))?;
    let modules = code.width();
    let total_modules = modules + (2 * QR_QUIET_ZONE_MODULES);
    let img_px = total_modules * QR_BOX_SIZE_PX;

    let mut pixels = vec![0xFFu8; img_px * img_px];
    for my in 0..modules {
        for mx in 0..modules {
            if code[(mx, my)] == QrColor::Dark {
                let start_y = (my + QR_QUIET_ZONE_MODULES) * QR_BOX_SIZE_PX;
                let start_x = (mx + QR_QUIET_ZONE_MODULES) * QR_BOX_SIZE_PX;
                for dy in 0..QR_BOX_SIZE_PX {
                    let row = (start_y + dy) * img_px;
                    pixels[row + start_x..row + start_x + QR_BOX_SIZE_PX].fill(0x00);
                }
            }
        }
    }

    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, img_px as u32, img_px as u32);
        encoder.set_color(png::ColorType::Grayscale);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder
            .write_header()
            .map_err(|e| ServiceError::TwoFactor(format!("PNG header error: {e}")))?;
        writer
            .write_image_data(&pixels)
            .map_err(|e| ServiceError::TwoFactor(format!("PNG write error: {e}")))?;
    }
    Ok(out)
}

/// Enforces `max_attempts` (default 5) before a 30-second cooldown during TOTP login challenges.
#[derive(Debug, Clone)]
pub struct TotpAttemptTracker {
    attempts: u32,
    max_attempts: u32,
    cooldown: Duration,
    locked_until: Option<Instant>,
}

impl Default for TotpAttemptTracker {
    fn default() -> Self {
        Self::new(5, 30)
    }
}

impl TotpAttemptTracker {
    pub fn new(max_attempts: u32, cooldown_seconds: u64) -> Self {
        Self {
            attempts: 0,
            max_attempts: max_attempts.max(1),
            cooldown: Duration::from_secs(cooldown_seconds),
            locked_until: None,
        }
    }

    pub fn ensure_allowed(&mut self) -> Result<()> {
        if let Some(until) = self.locked_until {
            let now = Instant::now();
            if now < until {
                let remaining = (until - now).as_secs().max(1);
                return Err(ServiceError::TwoFactorThrottled {
                    retry_after_seconds: remaining,
                });
            }
            self.locked_until = None;
            self.attempts = 0;
        }
        Ok(())
    }

    /// Record a failed TOTP check; returns remaining attempts or triggers cooldown error.
    pub fn record_failure(&mut self) -> ServiceError {
        self.attempts += 1;
        if self.attempts >= self.max_attempts {
            self.locked_until = Some(Instant::now() + self.cooldown);
            ServiceError::TwoFactorThrottled {
                retry_after_seconds: self.cooldown.as_secs(),
            }
        } else {
            let remaining = self.max_attempts - self.attempts;
            ServiceError::TwoFactor(format!(
                "invalid 2FA code ({remaining} attempt(s) remaining)"
            ))
        }
    }

    pub fn reset(&mut self) {
        self.attempts = 0;
        self.locked_until = None;
    }
}
