use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use apm_core::config::PathConfig;
use apm_core::db::{Database, VaultBackupStats};
use apm_core::fs_security::restrict_file_to_owner;
use apm_core::logging::log_sensitive_operation;
use apm_crypto::UnlockedVaultKeys;
use apm_crypto::envelope::{open_pq_envelope, seal_pq_envelope};
use apm_crypto::memlock::random_bytes;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use regex::Regex;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{Result, ServiceError};

pub const DRIVE_APP_FOLDER_NAME: &str = "Secure Password Manager";
pub const PQBAK_DEFAULT_FILENAME: &str = "vault_backup.pqbak";
pub const PQBAK_AAD: &[u8] = b"apm/v3/gdrive-pqbak";
pub const MIN_AUTO_SYNC_MINUTES: u64 = 5;
pub const MAX_AUTO_SYNC_MINUTES: u64 = 120;
pub const MAX_DRIVE_DOWNLOAD_BYTES: u64 = 128 * 1024 * 1024;

const DEFAULT_OAUTH_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
const DEFAULT_OAUTH_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const DEFAULT_DRIVE_API_BASE: &str = "https://www.googleapis.com/drive/v3";
const DEFAULT_DRIVE_UPLOAD_BASE: &str = "https://www.googleapis.com/upload/drive/v3";
const DRIVE_SCOPE: &str = "https://www.googleapis.com/auth/drive.file";

static SAFE_FILENAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[\w\-. ()\[\]@#&+%=,]+$").unwrap());

#[derive(Debug, Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct DriveOAuthToken {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub token_type: Option<String>,
    pub expires_at: u64,
    pub client_id: String,
    pub client_secret: String,
    pub token_uri: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveClientSecrets {
    pub client_id: String,
    pub client_secret: String,
    pub auth_uri: Option<String>,
    pub token_uri: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudFileInfo {
    pub id: String,
    pub name: String,
    #[serde(rename = "modifiedTime")]
    pub modified_time: Option<String>,
    pub size: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutoSyncConfig {
    pub enabled: bool,
    pub interval_minutes: u64,
    pub updated_at: String,
}

impl Default for AutoSyncConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_minutes: 30,
            updated_at: Utc::now().to_rfc3339(),
        }
    }
}

impl AutoSyncConfig {
    pub fn validated(enabled: bool, interval_minutes: u64) -> Result<Self> {
        if !(MIN_AUTO_SYNC_MINUTES..=MAX_AUTO_SYNC_MINUTES).contains(&interval_minutes) {
            return Err(ServiceError::GoogleDrive(format!(
                "auto-sync interval must be between {MIN_AUTO_SYNC_MINUTES} and {MAX_AUTO_SYNC_MINUTES} minutes"
            )));
        }
        Ok(Self {
            enabled,
            interval_minutes,
            updated_at: Utc::now().to_rfc3339(),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SyncLogEntry {
    pub timestamp: String,
    pub action: String,
    pub success: bool,
    pub detail: String,
}

#[derive(Clone, Default)]
pub struct SyncActivityLog {
    entries: Arc<Mutex<VecDeque<SyncLogEntry>>>,
}

impl SyncActivityLog {
    pub fn record(&self, action: impl Into<String>, success: bool, detail: impl Into<String>) {
        if let Ok(mut guard) = self.entries.lock() {
            if guard.len() >= 100 {
                guard.pop_front();
            }
            guard.push_back(SyncLogEntry {
                timestamp: Utc::now().to_rfc3339(),
                action: action.into(),
                success,
                detail: detail.into(),
            });
        }
    }

    pub fn list(&self) -> Vec<SyncLogEntry> {
        self.entries
            .lock()
            .map(|g| g.iter().cloned().collect())
            .unwrap_or_default()
    }
}

struct TempFileCleanup(PathBuf);

impl Drop for TempFileCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        // Clean up any `.part` staging file left by an aborted SQLite backup (`BUG-020`).
        let part_legacy = PathBuf::from(format!("{}.part", self.0.display()));
        let _ = std::fs::remove_file(part_legacy);
        if let (Some(parent), Some(name)) = (self.0.parent(), self.0.file_name()) {
            let prefix = format!("{}.part.", name.to_string_lossy());
            if let Ok(entries) = std::fs::read_dir(parent) {
                for entry in entries.flatten() {
                    if entry.file_name().to_string_lossy().starts_with(&prefix) {
                        let _ = std::fs::remove_file(entry.path());
                    }
                }
            }
        }
    }
}

/// Choose a vault-private staging folder (sibling `backups/` dir next to `data/` if possible)
/// instead of shared world-listable `std::env::temp_dir()` (`BUG-020`).
fn vault_private_stage_dir(db: &Database) -> PathBuf {
    if let Some(parent) = db.db_path().parent()
        && !parent.as_os_str().is_empty()
    {
        return parent.to_path_buf();
    }
    std::env::temp_dir()
}

/// Snapshot SQLite DB using `rusqlite::backup::Backup`, compress with `zstd`,
/// and seal inside a `0x04` Hybrid Post-Quantum envelope (`ML-KEM-1024 + X25519` + `ML-DSA-65 + Ed25519`).
pub fn create_pqbak_bytes(db: &Database, keys: &UnlockedVaultKeys) -> Result<Vec<u8>> {
    let stage_dir = vault_private_stage_dir(db);
    std::fs::create_dir_all(&stage_dir)?;
    let unique = uuid::Uuid::new_v4();
    let snap_path = stage_dir.join(format!("apm_pqbak_src_{unique}.db"));
    let _guard = TempFileCleanup(snap_path.clone());

    db.create_vault_backup(&snap_path)?;
    let _ = restrict_file_to_owner(&snap_path);

    let sqlite_bytes = Zeroizing::new(std::fs::read(&snap_path)?);

    let compressed = Zeroizing::new(
        zstd::stream::encode_all(sqlite_bytes.as_slice(), 6)
            .map_err(|e| ServiceError::GoogleDrive(format!("zstd compression failed: {e}")))?,
    );
    let sealed = seal_pq_envelope(
        &compressed,
        PQBAK_AAD,
        keys.kem_keypair.public_key(),
        &keys.signing_keypair,
    )?;
    Ok(sealed)
}

/// Maximum accepted compressed `.pqbak` input (`64 MiB`) and bounded decompressed output (`256 MiB`).
pub const MAX_PQBAK_COMPRESSED_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_PQBAK_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;

/// Verify dual `ML-DSA-65 + Ed25519` signature, decapsulate Hybrid KEM, decrypt `XChaCha20-Poly1305`,
/// and decompress `zstd` payload into raw SQLite DB bytes with strict decompression-bomb bounds.
pub fn open_pqbak_bytes(pqbak: &[u8], keys: &UnlockedVaultKeys) -> Result<Zeroizing<Vec<u8>>> {
    if pqbak.len() > MAX_PQBAK_COMPRESSED_BYTES {
        return Err(ServiceError::GoogleDrive(
            "pqbak archive exceeds 64 MiB compressed safety limit".into(),
        ));
    }
    let compressed = open_pq_envelope(
        pqbak,
        PQBAK_AAD,
        &keys.kem_keypair,
        keys.signing_keypair.verifying_key(),
    )?;
    let mut decoder = zstd::stream::Decoder::new(compressed.as_slice())
        .map_err(|e| ServiceError::GoogleDrive(format!("zstd decoder init failed: {e}")))?;
    let mut sqlite_bytes = Zeroizing::new(Vec::new());
    use std::io::Read;
    decoder
        .by_ref()
        .take((MAX_PQBAK_DECOMPRESSED_BYTES + 1) as u64)
        .read_to_end(&mut sqlite_bytes)
        .map_err(|e| ServiceError::GoogleDrive(format!("zstd decompression failed: {e}")))?;
    if sqlite_bytes.len() > MAX_PQBAK_DECOMPRESSED_BYTES {
        return Err(ServiceError::GoogleDrive(
            "pqbak payload exceeded 256 MiB decompressed safety limit".into(),
        ));
    }
    Ok(sqlite_bytes)
}

/// Validate a decrypted `.pqbak`, save a local pre-restore snapshot, and restore live SQLite DB atomically.
pub fn restore_vault_from_pqbak_bytes(
    db: &Database,
    keys: &UnlockedVaultKeys,
    pqbak: &[u8],
    backups_dir: &Path,
) -> Result<(VaultBackupStats, PathBuf)> {
    let sqlite_bytes = open_pqbak_bytes(pqbak, keys)?;
    std::fs::create_dir_all(backups_dir)?;
    let unique = uuid::Uuid::new_v4();
    let candidate_path = backups_dir.join(format!("apm_pqbak_restore_{unique}.db"));
    let _guard = TempFileCleanup(candidate_path.clone());
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&candidate_path)?;
        let _ = restrict_file_to_owner(&candidate_path);
        f.write_all(sqlite_bytes.as_slice())?;
        f.flush()?;
    }

    Database::validate_vault_backup(&candidate_path)?;

    let snapshot_name = format!(
        "passwords.pre_cloud_restore.{}.db",
        Utc::now().format("%Y%m%dT%H%M%SZ")
    );
    let snapshot_path = backups_dir.join(snapshot_name);

    let stats = db.restore_vault_backup(&candidate_path, Some(&snapshot_path))?;
    Ok((stats, snapshot_path))
}

pub fn validate_drive_filename(name: &str) -> Result<()> {
    if name.is_empty() || !SAFE_FILENAME_RE.is_match(name) {
        let preview: String = name.chars().take(50).collect();
        return Err(ServiceError::GoogleDrive(format!(
            "invalid characters in Drive file name: {preview}"
        )));
    }
    Ok(())
}

/// Google Drive API v3 client with OAuth 2.0 JSON token lifecycle and injectable endpoints for testing.
pub struct GoogleDriveClient {
    http: Client,
    token_path: PathBuf,
    legacy_pickle_path: PathBuf,
    oauth_token_url: String,
    drive_api_base: String,
    drive_upload_base: String,
    token: Option<DriveOAuthToken>,
    folder_id: Option<String>,
    pub activity_log: SyncActivityLog,
}

impl GoogleDriveClient {
    pub fn from_paths(paths: &PathConfig) -> Self {
        Self::new(
            paths.data_dir.join("drive_token.json"),
            paths.data_dir.join("drive_token.pickle"),
            DEFAULT_OAUTH_TOKEN_URL,
            DEFAULT_DRIVE_API_BASE,
            DEFAULT_DRIVE_UPLOAD_BASE,
        )
    }

    pub fn new(
        token_path: PathBuf,
        legacy_pickle_path: PathBuf,
        oauth_token_url: impl Into<String>,
        drive_api_base: impl Into<String>,
        drive_upload_base: impl Into<String>,
    ) -> Self {
        let http = Client::builder()
            .timeout(Duration::from_secs(60))
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            http,
            token_path,
            legacy_pickle_path,
            oauth_token_url: oauth_token_url.into().trim_end_matches('/').to_string(),
            drive_api_base: drive_api_base.into().trim_end_matches('/').to_string(),
            drive_upload_base: drive_upload_base.into().trim_end_matches('/').to_string(),
            token: None,
            folder_id: None,
            activity_log: SyncActivityLog::default(),
        }
    }

    pub fn is_authenticated(&self) -> bool {
        self.token.is_some()
    }

    pub fn folder_id(&self) -> Option<&str> {
        self.folder_id.as_deref()
    }

    /// Load `credentials.json` or `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` env vars.
    pub fn load_client_secrets(credentials_file: Option<&Path>) -> Result<DriveClientSecrets> {
        if let (Ok(id), Ok(secret)) = (
            std::env::var("GOOGLE_CLIENT_ID"),
            std::env::var("GOOGLE_CLIENT_SECRET"),
        ) && !id.trim().is_empty()
            && !secret.trim().is_empty()
        {
            return Ok(DriveClientSecrets {
                client_id: id.trim().to_string(),
                client_secret: secret.trim().to_string(),
                auth_uri: Some(DEFAULT_OAUTH_AUTH_URL.to_string()),
                token_uri: Some(DEFAULT_OAUTH_TOKEN_URL.to_string()),
            });
        }

        let path = credentials_file.ok_or_else(|| {
            ServiceError::GoogleDrive("Google OAuth credentials not configured".into())
        })?;
        let raw = std::fs::read_to_string(path).map_err(|e| {
            ServiceError::GoogleDrive(format!("cannot read {}: {e}", path.display()))
        })?;
        let parsed: Value = serde_json::from_str(&raw)
            .map_err(|e| ServiceError::GoogleDrive(format!("invalid credentials.json: {e}")))?;
        let section = parsed
            .get("installed")
            .or_else(|| parsed.get("web"))
            .unwrap_or(&parsed);
        let client_id = section
            .get("client_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ServiceError::GoogleDrive("missing client_id in credentials.json".into())
            })?;
        let client_secret = section
            .get("client_secret")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ServiceError::GoogleDrive("missing client_secret in credentials.json".into())
            })?;

        let auth_uri = section
            .get("auth_uri")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        if let Some(ref u) = auth_uri
            && !is_allowed_google_oauth_url(u)
        {
            return Err(ServiceError::GoogleDrive(
                "credentials.json auth_uri must be an https:// Google OAuth URL".into(),
            ));
        }
        let token_uri = section
            .get("token_uri")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);
        if let Some(ref u) = token_uri
            && !is_allowed_google_oauth_url(u)
        {
            return Err(ServiceError::GoogleDrive(
                "credentials.json token_uri must be an https:// Google OAuth URL".into(),
            ));
        }

        Ok(DriveClientSecrets {
            client_id: client_id.to_string(),
            client_secret: client_secret.to_string(),
            auth_uri,
            token_uri,
        })
    }

    /// Load existing JSON token (refusing unsafe V1 `.pickle`), refreshing if near expiry.
    pub async fn load_or_refresh_token(&mut self) -> Result<bool> {
        if !self.token_path.exists() {
            if self.legacy_pickle_path.exists() {
                tracing::warn!(
                    path = %self.legacy_pickle_path.display(),
                    "Legacy Google Drive .pickle token ignored for security; re-authentication required"
                );
            }
            return Ok(false);
        }

        let raw = std::fs::read_to_string(&self.token_path)?;
        let tok: DriveOAuthToken = serde_json::from_str(&raw)
            .map_err(|e| ServiceError::GoogleDrive(format!("invalid drive_token.json: {e}")))?;
        self.token = Some(tok);
        self.ensure_valid_access_token().await?;
        Ok(true)
    }

    pub fn set_token_and_save(&mut self, token: DriveOAuthToken) -> Result<()> {
        if let Some(parent) = self.token_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        let serialized = Zeroizing::new(
            serde_json::to_string_pretty(&token)
                .map_err(|e| ServiceError::GoogleDrive(format!("token serialize error: {e}")))?,
        );
        let staging = self.token_path.with_extension("json.tmp");
        std::fs::write(&staging, serialized.as_bytes())?;
        let _ = apm_core::fs_security::restrict_file_to_owner(&staging);
        apm_core::fs_security::replace_file_safely(&staging, &self.token_path)?;
        self.token = Some(token);
        Ok(())
    }

    /// Execute an interactive loopback OAuth2 PKCE Desktop flow via system browser callback.
    pub async fn run_loopback_oauth_flow(
        &mut self,
        secrets: &DriveClientSecrets,
        open_browser: impl FnOnce(&str),
    ) -> Result<()> {
        let verifier = URL_SAFE_NO_PAD.encode(random_bytes::<32>()?);
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let state_token = URL_SAFE_NO_PAD.encode(random_bytes::<16>()?);

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let redirect_uri = format!("http://127.0.0.1:{port}/callback");
        let auth_base = secrets
            .auth_uri
            .as_deref()
            .unwrap_or(DEFAULT_OAUTH_AUTH_URL);

        let auth_url = url::Url::parse_with_params(
            auth_base,
            &[
                ("client_id", secrets.client_id.as_str()),
                ("redirect_uri", redirect_uri.as_str()),
                ("response_type", "code"),
                ("scope", DRIVE_SCOPE),
                ("access_type", "offline"),
                ("prompt", "consent"),
                ("state", state_token.as_str()),
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
            ],
        )
        .map_err(|e| ServiceError::GoogleDrive(format!("failed constructing auth URL: {e}")))?;

        open_browser(auth_url.as_str());

        // Accept multiple loopback connections so stray `/favicon.ico` or preconnect sockets never abort OAuth (`BUG-053`).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(180);
        let (code, returned_state) = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return Err(ServiceError::GoogleDrive(
                    "OAuth loopback callback timed out".into(),
                ));
            }
            let (mut stream, _) = tokio::time::timeout(remaining, listener.accept())
                .await
                .map_err(|_| {
                    ServiceError::GoogleDrive("OAuth loopback callback timed out".into())
                })??;

            let mut line = String::new();
            let reader = BufReader::new(&mut stream);
            let mut limited = reader.take(8192);
            match tokio::time::timeout(Duration::from_secs(5), limited.read_line(&mut line)).await {
                Ok(Ok(n)) if n > 0 => {}
                _ => continue,
            }
            let req_path = line.split_whitespace().nth(1).unwrap_or("/");
            let Ok(callback_url) = url::Url::parse(&format!("http://127.0.0.1:{port}{req_path}"))
            else {
                continue;
            };
            if callback_url.path() != "/callback" {
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                continue;
            }
            let mut found_code = None;
            let mut found_state = None;
            for (k, v) in callback_url.query_pairs() {
                if k == "code" {
                    found_code = Some(v.into_owned());
                } else if k == "state" {
                    found_state = Some(v.into_owned());
                }
            }
            let state_ok = found_state.as_deref().is_some_and(|s| {
                apm_crypto::memlock::constant_time_eq(s.as_bytes(), state_token.as_bytes())
            });
            let ok = state_ok && found_code.is_some();
            let (status_line, body) = if ok {
                (
                    "HTTP/1.1 200 OK",
                    "<html><body><h2>Google Drive connected to NullKey. You may close this tab.</h2></body></html>",
                )
            } else {
                (
                    "HTTP/1.1 400 Bad Request",
                    "<html><body><h2>OAuth verification failed. Please retry from NullKey.</h2></body></html>",
                )
            };
            let http_reply = format!(
                "{status_line}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(http_reply.as_bytes()).await;
            if ok {
                break (found_code, found_state);
            }
            continue;
        };

        if !returned_state.as_deref().is_some_and(|s| {
            apm_crypto::memlock::constant_time_eq(s.as_bytes(), state_token.as_bytes())
        }) {
            return Err(ServiceError::GoogleDrive(
                "OAuth CSRF state mismatch".into(),
            ));
        }
        let auth_code = code.ok_or_else(|| {
            ServiceError::GoogleDrive("OAuth callback did not contain authorization code".into())
        })?;

        let token_uri = secrets
            .token_uri
            .as_deref()
            .unwrap_or(&self.oauth_token_url);
        let resp = self
            .http
            .post(token_uri)
            .form(&[
                ("code", auth_code.as_str()),
                ("client_id", secrets.client_id.as_str()),
                ("client_secret", secrets.client_secret.as_str()),
                ("redirect_uri", redirect_uri.as_str()),
                ("grant_type", "authorization_code"),
                ("code_verifier", verifier.as_str()),
            ])
            .send()
            .await?
            .error_for_status()?;
        let val: Value = resp.json().await?;
        let access = val
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ServiceError::GoogleDrive("missing access_token in OAuth reply".into())
            })?;
        let expires_in = val
            .get("expires_in")
            .and_then(|v| v.as_u64())
            .unwrap_or(3600);
        let refresh = val
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .map(ToString::to_string);

        self.set_token_and_save(DriveOAuthToken {
            access_token: access.to_string(),
            refresh_token: refresh,
            token_type: Some("Bearer".into()),
            expires_at: unix_now() + expires_in,
            client_id: secrets.client_id.clone(),
            client_secret: secrets.client_secret.clone(),
            token_uri: token_uri.to_string(),
        })?;
        self.activity_log
            .record("OAuth Authenticate", true, "Google Drive connected");
        Ok(())
    }

    async fn ensure_valid_access_token(&mut self) -> Result<String> {
        let tok = self
            .token
            .as_ref()
            .ok_or_else(|| ServiceError::GoogleDrive("Google Drive not authenticated".into()))?
            .clone();

        if unix_now() + 60 < tok.expires_at {
            return Ok(tok.access_token.clone());
        }

        let Some(ref refresh_tok) = tok.refresh_token else {
            return Err(ServiceError::GoogleDrive(
                "Drive access token expired and no refresh_token present".into(),
            ));
        };

        let token_endpoint = if tok.token_uri.is_empty() || tok.token_uri == self.oauth_token_url {
            self.oauth_token_url.as_str()
        } else if is_allowed_google_oauth_url(&tok.token_uri) {
            tok.token_uri.as_str()
        } else {
            return Err(ServiceError::GoogleDrive(
                "Blocked untrusted token_uri in stored Drive credentials.".into(),
            ));
        };
        let resp = self
            .http
            .post(token_endpoint)
            .form(&[
                ("client_id", tok.client_id.as_str()),
                ("client_secret", tok.client_secret.as_str()),
                ("refresh_token", refresh_tok.as_str()),
                ("grant_type", "refresh_token"),
            ])
            .send()
            .await?
            .error_for_status()?;
        let val: Value = resp.json().await?;
        let new_access = val
            .get("access_token")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ServiceError::GoogleDrive("token refresh returned no access_token".into())
            })?
            .to_string();
        let expires_in = val
            .get("expires_in")
            .and_then(|v| v.as_u64())
            .unwrap_or(3600);

        let updated = DriveOAuthToken {
            access_token: new_access.clone(),
            refresh_token: tok.refresh_token.clone(),
            token_type: tok.token_type.clone(),
            expires_at: unix_now() + expires_in,
            client_id: tok.client_id.clone(),
            client_secret: tok.client_secret.clone(),
            token_uri: tok.token_uri.clone(),
        };
        self.set_token_and_save(updated)?;
        Ok(new_access)
    }

    /// Find `'Secure Password Manager'` Drive folder or create it cleanly.
    pub async fn ensure_app_folder(&mut self) -> Result<String> {
        if let Some(ref fid) = self.folder_id {
            return Ok(fid.clone());
        }
        let access = self.ensure_valid_access_token().await?;
        let q = format!(
            "name='{DRIVE_APP_FOLDER_NAME}' and mimeType='application/vnd.google-apps.folder' and trashed=false"
        );
        let resp = self
            .http
            .get(format!("{}/files", self.drive_api_base))
            .bearer_auth(&access)
            .query(&[
                ("q", q.as_str()),
                ("spaces", "drive"),
                ("fields", "files(id,name)"),
            ])
            .send()
            .await?
            .error_for_status()?;
        let val: Value = resp.json().await?;
        if let Some(existing_id) = val
            .get("files")
            .and_then(|f| f.as_array())
            .and_then(|arr| arr.first())
            .and_then(|item| item.get("id"))
            .and_then(|id| id.as_str())
        {
            self.folder_id = Some(existing_id.to_string());
            return Ok(existing_id.to_string());
        }

        let created = self
            .http
            .post(format!("{}/files", self.drive_api_base))
            .bearer_auth(&access)
            .query(&[("fields", "id")])
            .json(&json!({
                "name": DRIVE_APP_FOLDER_NAME,
                "mimeType": "application/vnd.google-apps.folder",
            }))
            .send()
            .await?
            .error_for_status()?;
        let created_val: Value = created.json().await?;
        let folder_id = created_val
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ServiceError::GoogleDrive("Drive folder create returned no id".into()))?
            .to_string();
        self.folder_id = Some(folder_id.clone());
        Ok(folder_id)
    }

    pub async fn list_files(&mut self) -> Result<Vec<CloudFileInfo>> {
        let folder_id = self.ensure_app_folder().await?;
        let access = self.ensure_valid_access_token().await?;
        let q = format!("'{folder_id}' in parents and trashed=false");
        let resp = self
            .http
            .get(format!("{}/files", self.drive_api_base))
            .bearer_auth(&access)
            .query(&[
                ("q", q.as_str()),
                ("spaces", "drive"),
                ("fields", "files(id,name,modifiedTime,size)"),
            ])
            .send()
            .await?
            .error_for_status()?;
        let val: Value = resp.json().await?;
        let files: Vec<CloudFileInfo> =
            serde_json::from_value(val.get("files").cloned().unwrap_or_else(|| json!([])))
                .map_err(|e| ServiceError::GoogleDrive(format!("invalid Drive file list: {e}")))?;
        Ok(files)
    }

    pub async fn find_file(&mut self, file_name: &str) -> Result<Option<CloudFileInfo>> {
        validate_drive_filename(file_name)?;
        let files = self.list_files().await?;
        Ok(files.into_iter().find(|f| f.name == file_name))
    }

    /// Snapshot SQLite online backup, Zstd-compress, PQ-seal (`0x04`), and upload to Google Drive.
    pub async fn upload_pqbak_backup(
        &mut self,
        db: &Database,
        keys: &UnlockedVaultKeys,
        file_name: &str,
    ) -> Result<String> {
        validate_drive_filename(file_name)?;
        let pqbak = create_pqbak_bytes(db, keys)?;
        self.upload_presealed_pqbak(pqbak, file_name).await
    }

    /// Upload an already sealed `.pqbak` byte buffer (`BUG-037` lets background worker build it off-lock).
    pub async fn upload_presealed_pqbak(
        &mut self,
        pqbak: Vec<u8>,
        file_name: &str,
    ) -> Result<String> {
        validate_drive_filename(file_name)?;
        let folder_id = self.ensure_app_folder().await?;
        let existing = self.find_file(file_name).await?;
        let access = self.ensure_valid_access_token().await?;

        let boundary = format!("apm_boundary_{}", uuid::Uuid::new_v4().simple());
        let meta = if existing.is_some() {
            json!({ "name": file_name })
        } else {
            json!({ "name": file_name, "parents": [folder_id] })
        };
        let meta_json = serde_json::to_string(&meta)
            .map_err(|e| ServiceError::GoogleDrive(format!("meta serialize error: {e}")))?;

        let mut body = Vec::with_capacity(meta_json.len() + pqbak.len() + 256);
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{meta_json}\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(&pqbak);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let req = match existing {
            Some(ref info) => self.http.patch(format!(
                "{}/files/{}?uploadType=multipart&fields=id",
                self.drive_upload_base, info.id
            )),
            None => self.http.post(format!(
                "{}/files?uploadType=multipart&fields=id",
                self.drive_upload_base
            )),
        };

        let resp = req
            .bearer_auth(&access)
            .header(
                "Content-Type",
                format!("multipart/related; boundary={boundary}"),
            )
            .body(body)
            .send()
            .await?
            .error_for_status()?;
        let val: Value = resp.json().await?;
        let id = val
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ServiceError::GoogleDrive("Drive upload returned no id".into()))?
            .to_string();

        log_sensitive_operation("Drive PQBak Upload", true, &[("file", file_name)]);
        self.activity_log
            .record("Upload PQBak", true, format!("Uploaded {file_name} ({id})"));
        Ok(id)
    }

    pub async fn download_file_bytes(&mut self, file_name: &str) -> Result<Vec<u8>> {
        validate_drive_filename(file_name)?;
        let info = self.find_file(file_name).await?.ok_or_else(|| {
            ServiceError::GoogleDrive(format!("file '{file_name}' not found in Drive app folder"))
        })?;
        let access = self.ensure_valid_access_token().await?;
        let mut resp = self
            .http
            .get(format!(
                "{}/files/{}?alt=media",
                self.drive_api_base, info.id
            ))
            .bearer_auth(&access)
            .send()
            .await?
            .error_for_status()?;
        if let Some(len) = resp.content_length()
            && len > MAX_DRIVE_DOWNLOAD_BYTES
        {
            return Err(ServiceError::GoogleDrive(format!(
                "Drive file size ({len} bytes) exceeds {MAX_DRIVE_DOWNLOAD_BYTES} byte limit"
            )));
        }
        let mut out = Vec::with_capacity(
            resp.content_length()
                .map(|n| n.min(4 * 1024 * 1024) as usize)
                .unwrap_or(0),
        );
        while let Some(chunk) = resp.chunk().await? {
            if out.len().saturating_add(chunk.len()) > MAX_DRIVE_DOWNLOAD_BYTES as usize {
                return Err(ServiceError::GoogleDrive(format!(
                    "Drive file download exceeded {MAX_DRIVE_DOWNLOAD_BYTES} byte limit"
                )));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    /// Download `.pqbak`, verify `ML-DSA-65 + Ed25519`, decrypt, validate SQLite, snapshot current DB, and restore.
    pub async fn restore_pqbak_from_drive(
        &mut self,
        db: &Database,
        keys: &UnlockedVaultKeys,
        file_name: &str,
        backups_dir: &Path,
    ) -> Result<(VaultBackupStats, PathBuf)> {
        let pqbak = self.download_file_bytes(file_name).await?;
        let (stats, snapshot_path) = restore_vault_from_pqbak_bytes(db, keys, &pqbak, backups_dir)?;
        log_sensitive_operation("Drive PQBak Restore", true, &[("file", file_name)]);
        self.activity_log.record(
            "Restore PQBak",
            true,
            format!("Restored {file_name} ({} passwords)", stats.passwords),
        );
        Ok((stats, snapshot_path))
    }

    pub async fn delete_file(&mut self, file_name: &str) -> Result<bool> {
        validate_drive_filename(file_name)?;
        let Some(info) = self.find_file(file_name).await? else {
            return Ok(false);
        };
        let access = self.ensure_valid_access_token().await?;
        self.http
            .delete(format!("{}/files/{}", self.drive_api_base, info.id))
            .bearer_auth(&access)
            .send()
            .await?
            .error_for_status()?;
        self.activity_log
            .record("Delete Cloud File", true, format!("Deleted {file_name}"));
        Ok(true)
    }
}

/// Spawn a periodic background auto-sync worker serialized on `sync_lock` and cleanly cancelled via `shutdown_rx`.
pub fn spawn_auto_sync_worker(
    interval_minutes: u64,
    client: Arc<tokio::sync::Mutex<GoogleDriveClient>>,
    db_path: PathBuf,
    keys: Arc<UnlockedVaultKeys>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<tokio::task::JoinHandle<()>> {
    let cfg = AutoSyncConfig::validated(true, interval_minutes)?;
    let handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(cfg.interval_minutes * 60));
        ticker.tick().await; // skip immediate first tick at startup
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let db_path_clone = db_path.clone();
                    let keys_clone = Arc::clone(&keys);
                    let prep_res = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                        let db = Database::open(&db_path_clone)?;
                        create_pqbak_bytes(&db, &keys_clone)
                    })
                    .await;
                    match prep_res {
                        Ok(Ok(pqbak)) => {
                            let mut guard = client.lock().await;
                            if let Err(err) = guard.upload_presealed_pqbak(pqbak, PQBAK_DEFAULT_FILENAME).await {
                                guard.activity_log.record("Auto-Sync", false, err.to_string());
                            }
                        }
                        Ok(Err(err)) => {
                            let guard = client.lock().await;
                            guard.activity_log.record("Auto-Sync", false, format!("Snapshot failed: {err}"));
                        }
                        Err(join_err) => {
                            let guard = client.lock().await;
                            guard.activity_log.record("Auto-Sync", false, format!("Auto-sync task error: {join_err}"));
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });
    Ok(handle)
}

pub fn is_allowed_google_oauth_url(raw: &str) -> bool {
    let Ok(parsed) = url::Url::parse(raw) else {
        return false;
    };
    if parsed.scheme() != "https" {
        return false;
    }
    let Some(host) = parsed.host_str().map(str::to_ascii_lowercase) else {
        return false;
    };
    matches!(
        host.as_str(),
        "accounts.google.com" | "oauth2.googleapis.com" | "www.googleapis.com"
    )
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
