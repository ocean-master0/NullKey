//! Quantum Safe (`Spec 34`): External Multi-Drive Post-Quantum File & Folder Vault.
//!
//! Disk layout inside a user-chosen Safe directory (e.g. `D:\MyQuantumSafe\`):
//! - `safe.header.json`: Non-secret header + version + wrapped SMK slots (Argon2id + optional Hybrid PQ envelope)
//! - `manifest.nkidx`: XChaCha20-Poly1305 encrypted (and optionally ML-DSA-65 + Ed25519 signed) virtual tree
//! - `blobs/<uuid>.nkblob`: Fixed-stride `NKFILE2` encrypted file chunks (zero real filenames on disk)
//! - `.staging/`: Atomic temp staging area auto-cleaned on open/unlock

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use apm_core::fs_security::{replace_file_safely, restrict_file_to_owner};
use apm_crypto::aead::{xchacha_decrypt, xchacha_encrypt};
use apm_crypto::envelope::{open_pq_envelope, seal_pq_envelope};
use apm_crypto::kdf::{Argon2ParamsConfig, derive_master_kek, validate_argon2_bounds};
use apm_crypto::memlock::{constant_time_eq, random_bytes};
use apm_crypto::nkfile2::{
    NKFILE2_HEADER_LEN, NKFILE2_TAG_LEN, NkFile2Header, derive_safe_file_key,
    derive_safe_manifest_key, open_nkfile2_chunk, seal_nkfile2_chunk,
};
use apm_crypto::pqc::{HybridKemKeypair, HybridSigningKeypair, HybridVerifyingKey};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{Result, ServiceError};
use crate::shredder::{remove_empty_dirs_bottom_up, shred_verified_user_file};

pub const SAFE_HEADER_FILE: &str = "safe.header.json";
pub const SAFE_MANIFEST_FILE: &str = "manifest.nkidx";
pub const SAFE_BLOBS_DIR: &str = "blobs";
pub const SAFE_STAGING_DIR: &str = ".staging";
pub const SAFE_FORMAT_VERSION: u32 = 1;
pub const MAX_TEXT_PREVIEW_BYTES: u64 = 2 * 1024 * 1024; // 2 MiB inline viewer cap
pub const HEX_PEEK_BYTES: usize = 512;

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn system_time_to_unix(t: std::io::Result<SystemTime>) -> i64 {
    t.ok()
        .and_then(|st| st.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or_else(unix_now)
}

fn long_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let raw = path.to_string_lossy();
        if raw.len() >= 240 && !raw.starts_with(r"\\?\") {
            return PathBuf::from(format!(r"\\?\{raw}"));
        }
    }
    path.to_path_buf()
}

fn is_reserved_windows_name(name: &str) -> bool {
    let stem = name
        .split('.')
        .next()
        .unwrap_or(name)
        .trim()
        .to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

pub fn sanitize_entry_name(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains(['/', '\\', '\0'])
        || trimmed.contains(':')
        || is_reserved_windows_name(trimmed)
    {
        return Err(ServiceError::Export(format!("Invalid entry name: '{raw}'")));
    }
    if trimmed.len() > 220 {
        return Err(ServiceError::Export("Entry name exceeds 220 bytes.".into()));
    }
    Ok(trimmed.to_string())
}

pub fn infer_content_type(name: &str) -> (&'static str, &'static str) {
    let ext = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("mp4" | "m4v") => ("video/mp4", "video"),
        Some("webm") => ("video/webm", "video"),
        Some("mov") => ("video/quicktime", "video"),
        Some("mkv") => ("video/x-matroska", "video"),
        Some("avi") => ("video/x-msvideo", "video"),
        Some("mp3") => ("audio/mpeg", "audio"),
        Some("wav") => ("audio/wav", "audio"),
        Some("ogg") => ("audio/ogg", "audio"),
        Some("flac") => ("audio/flac", "audio"),
        Some("m4a") => ("audio/mp4", "audio"),
        Some("png") => ("image/png", "image"),
        Some("jpg" | "jpeg") => ("image/jpeg", "image"),
        Some("webp") => ("image/webp", "image"),
        Some("gif") => ("image/gif", "image"),
        Some("bmp") => ("image/bmp", "image"),
        Some("svg") => ("image/svg+xml", "image"),
        Some("pdf") => ("application/pdf", "pdf"),
        Some("txt" | "md" | "log" | "csv" | "ini" | "conf") => {
            ("text/plain; charset=utf-8", "text")
        }
        Some("json") => ("application/json; charset=utf-8", "text"),
        Some("yaml" | "yml" | "toml" | "xml") => ("text/plain; charset=utf-8", "text"),
        Some("key" | "pem" | "pub" | "asc" | "csr" | "ppk" | "env") => {
            ("text/plain; charset=utf-8", "key")
        }
        Some("jks" | "keystore" | "pfx" | "p12" | "kdbx") => ("application/octet-stream", "key"),
        Some("zip" | "7z" | "rar" | "tar" | "gz") => ("application/octet-stream", "archive"),
        _ => ("application/octet-stream", "other"),
    }
}

pub fn is_text_previewable(category: &str, name: &str, plain_size: u64) -> bool {
    if plain_size > MAX_TEXT_PREVIEW_BYTES {
        return false;
    }
    if category == "text" {
        return true;
    }
    let ext = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    matches!(
        ext.as_deref(),
        Some("key" | "pem" | "pub" | "asc" | "csr" | "env")
    )
}

pub fn is_sensitive_export_ext(name: &str) -> bool {
    let ext = Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    matches!(
        ext.as_deref(),
        Some("key" | "pem" | "jks" | "keystore" | "pfx" | "p12" | "env" | "kdbx")
    )
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SafeProtectionMode {
    /// SMK sealed under BOTH `Argon2id(safe_password)` AND Vault Hybrid PQ Key (`ML-KEM-1024 + X25519`).
    #[default]
    DualLock,
    /// Portable: SMK sealed under `Argon2id(safe_password)` so the Safe opens on any NullKey install.
    PortablePassword,
    /// Vault-bound: Vault Hybrid PQ Key wraps SMK; Safe password provides fast second gate.
    VaultBound,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum SourceDeleteMode {
    #[default]
    Keep,
    StandardDelete,
    MultiPassShred,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExportCollisionPolicy {
    #[default]
    Rename,
    Skip,
    Overwrite,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeHeader {
    pub format_version: u32,
    pub safe_id: String,
    pub label: String,
    pub mode: SafeProtectionMode,
    pub pad_small_files: bool,
    pub created_at_unix: i64,
    /// Argon2id parameters & base64 salt used to derive the Safe password KEK.
    pub kdf_params_json: String,
    /// Slot A: `SMK` encrypted under `Argon2id(safe_password)`.
    pub wrapped_smk_password_b64: String,
    /// Slot B (DualLock / VaultBound): `SMK` wrapped in Hybrid PQ envelope (`ML-KEM-1024 + X25519` + `ML-DSA-65 + Ed25519`).
    #[serde(default)]
    pub wrapped_smk_pq_b64: Option<String>,
    /// Verifying key bytes (base64) for verifying signed manifests in DualLock / VaultBound modes.
    #[serde(default)]
    pub mldsa65_vk_b64: Option<String>,
    #[serde(default)]
    pub ed25519_vk_b64: Option<String>,
    /// When `true`, password slot AEAD AAD binds `mode`, `kdf_params_json`, and PQ slot hashes (`P1-01`).
    #[serde(default)]
    pub pwd_slot_binds_mode: bool,
    /// `3` enables canonical length-prefixed `header_pwd_aad_v3` binding all header fields (`Phase 5A`).
    #[serde(default)]
    pub pwd_aad_version: u8,
}

/// Platform-agnostic random-access storage boundary for Quantum Safe (`.nksafe`).
/// Allows Android SAF / USB-C OTG FD-backed adapters without coupling core crypto to POSIX paths.
pub trait SafeStorage: Send + Sync {
    fn exists(&self, rel_path: &str) -> bool;
    fn read_all(&self, rel_path: &str) -> Result<Vec<u8>>;
    fn read_exact_at(&self, rel_path: &str, offset: u64, len: usize) -> Result<Vec<u8>>;
    fn write_atomic(&self, rel_path: &str, bytes: &[u8]) -> Result<()>;
}

/// Default POSIX/local-filesystem implementation of [`SafeStorage`].
#[derive(Debug, Clone)]
pub struct LocalFsSafeStorage {
    root_dir: PathBuf,
}

impl LocalFsSafeStorage {
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
        }
    }

    fn resolve_safe(&self, rel_path: &str) -> Result<PathBuf> {
        let trimmed = rel_path.trim().trim_start_matches(['/', '\\']);
        if trimmed.is_empty()
            || trimmed.contains('\0')
            || Path::new(trimmed).components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir
                        | std::path::Component::RootDir
                        | std::path::Component::Prefix(_)
                )
            })
        {
            return Err(ServiceError::Export(format!(
                "Blocked unsafe SafeStorage relative path: '{rel_path}'"
            )));
        }
        Ok(self.root_dir.join(trimmed))
    }
}

impl SafeStorage for LocalFsSafeStorage {
    fn exists(&self, rel_path: &str) -> bool {
        self.resolve_safe(rel_path).is_ok_and(|p| p.exists())
    }

    fn read_all(&self, rel_path: &str) -> Result<Vec<u8>> {
        let path = self.resolve_safe(rel_path)?;
        Ok(fs::read(long_path(&path))?)
    }

    fn read_exact_at(&self, rel_path: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        let path = self.resolve_safe(rel_path)?;
        let mut f = File::open(long_path(&path))?;
        f.seek(SeekFrom::Start(offset))?;
        let mut buf = vec![0u8; len];
        f.read_exact(&mut buf)?;
        Ok(buf)
    }

    fn write_atomic(&self, rel_path: &str, bytes: &[u8]) -> Result<()> {
        let path = self.resolve_safe(rel_path)?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(long_path(parent))?;
        }
        write_atomic_bytes(&self.root_dir, &path, bytes)
    }
}

/// Random-access `SafeStorage` backed by pre-opened OS file descriptors (`ParcelFileDescriptor`
/// on Android USB-C OTG / SD SAF trees via `pread`, zero POSIX directory path assumption).
pub struct FdSafeStorage {
    files: Mutex<HashMap<String, Arc<File>>>,
}

impl Default for FdSafeStorage {
    fn default() -> Self {
        Self::new()
    }
}

impl FdSafeStorage {
    pub fn new() -> Self {
        Self {
            files: Mutex::new(HashMap::new()),
        }
    }

    /// Normalize a relative Safe path (`blobs/<uuid>.nkblob`) and block traversal.
    pub fn normalize_rel_path(rel_path: &str) -> Result<String> {
        let trimmed = rel_path.trim().trim_start_matches(['/', '\\']);
        if trimmed.is_empty()
            || trimmed.contains('\0')
            || Path::new(trimmed).components().any(|c| {
                matches!(
                    c,
                    std::path::Component::ParentDir
                        | std::path::Component::RootDir
                        | std::path::Component::Prefix(_)
                )
            })
        {
            return Err(ServiceError::Export(format!(
                "Blocked unsafe FdSafeStorage relative path: '{rel_path}'"
            )));
        }
        Ok(trimmed.replace('\\', "/"))
    }

    pub fn insert_file(&self, rel_path: &str, file: File) -> Result<()> {
        let key = Self::normalize_rel_path(rel_path)?;
        let mut guard = self
            .files
            .lock()
            .map_err(|_| ServiceError::Export("FdSafeStorage lock poisoned".into()))?;
        guard.insert(key, Arc::new(file));
        Ok(())
    }

    /// Wrap a raw Unix FD (detached from Android `ParcelFileDescriptor.detachFd()`).
    ///
    /// # Safety
    /// Caller transfers unique ownership of an open, seekable file descriptor.
    #[cfg(unix)]
    #[allow(unsafe_code)]
    pub unsafe fn insert_raw_fd(
        &self,
        rel_path: &str,
        raw_fd: std::os::unix::io::RawFd,
    ) -> Result<()> {
        use std::os::unix::io::FromRawFd;
        let file = unsafe { File::from_raw_fd(raw_fd) };
        self.insert_file(rel_path, file)
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.files.lock() {
            guard.clear();
        }
    }

    fn get_file(&self, rel_path: &str) -> Result<Arc<File>> {
        let key = Self::normalize_rel_path(rel_path)?;
        let guard = self
            .files
            .lock()
            .map_err(|_| ServiceError::Export("FdSafeStorage lock poisoned".into()))?;
        guard
            .get(&key)
            .cloned()
            .ok_or_else(|| ServiceError::Export(format!("FD not registered for '{key}'")))
    }
}

impl SafeStorage for FdSafeStorage {
    fn exists(&self, rel_path: &str) -> bool {
        Self::normalize_rel_path(rel_path).is_ok_and(|k| {
            self.files
                .lock()
                .map(|g| g.contains_key(&k))
                .unwrap_or(false)
        })
    }

    fn read_all(&self, rel_path: &str) -> Result<Vec<u8>> {
        let file = self.get_file(rel_path)?;
        let len = file.metadata()?.len();
        if len > 128 * 1024 * 1024 {
            return Err(ServiceError::Export(
                "FdSafeStorage read_all exceeded 128 MiB cap".into(),
            ));
        }
        self.read_exact_at(rel_path, 0, len as usize)
    }

    fn read_exact_at(&self, rel_path: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        let file = self.get_file(rel_path)?;
        let mut buf = vec![0u8; len];
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            file.read_exact_at(&mut buf, offset)?;
        }
        #[cfg(not(unix))]
        {
            let mut f = file.try_clone()?;
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(&mut buf)?;
        }
        Ok(buf)
    }

    fn write_atomic(&self, _rel_path: &str, _bytes: &[u8]) -> Result<()> {
        Err(ServiceError::Export(
            "FdSafeStorage is read-only; stage mutations via SAF write-once temp document".into(),
        ))
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SafeEntryKind {
    File,
    Folder,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeEntry {
    pub id: String,
    pub parent_id: Option<String>,
    pub kind: SafeEntryKind,
    pub name: String,
    pub content_type: String,
    pub category: String,
    pub plain_size: u64,
    pub stored_size: u64,
    pub chunk_count: u64,
    pub chunk_size: u32,
    pub sha256_hex: String,
    /// Relative path inside `blobs/` (e.g. `9f3a...nkblob`), `None` for folders.
    pub blob_name: Option<String>,
    pub created_at_unix: i64,
    pub modified_at_unix: i64,
    #[serde(default)]
    pub no_copy: bool,
    #[serde(default)]
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeManifest {
    pub safe_id: String,
    pub manifest_seq: u64,
    pub updated_at_unix: i64,
    pub entries: Vec<SafeEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeAnchor {
    pub safe_id: String,
    pub manifest_seq: u64,
    pub manifest_sha256: String,
    pub blob_count: usize,
    pub total_plain_bytes: u64,
    pub last_verified_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeRegistryEntry {
    pub safe_id: String,
    pub label: String,
    pub path: String,
    pub mode: SafeProtectionMode,
    pub created_at_unix: i64,
    pub last_opened_unix: Option<i64>,
    #[serde(default)]
    pub mirror_path: Option<String>,
    #[serde(default = "default_true")]
    pub monitor_enabled: bool,
    #[serde(default = "default_true")]
    pub handle_lock_enabled: bool,
    #[serde(default)]
    pub ntfs_acl_shield: bool,
    #[serde(default)]
    pub protected_view_default: bool,
    #[serde(default)]
    pub anchor: Option<SafeAnchor>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SafeIntegrityReport {
    pub safe_id: String,
    pub ok: bool,
    pub manifest_seq: u64,
    pub anchor_rollback_detected: bool,
    pub manifest_hash_mismatch: bool,
    pub missing_blobs: Vec<String>,
    pub unexpected_files: Vec<String>,
    pub corrupted_blobs: Vec<String>,
    pub checked_entries: usize,
    pub checked_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeTransferProgress {
    pub op_id: String,
    pub phase: String,
    pub current_name: String,
    pub files_done: usize,
    pub files_total: usize,
    pub bytes_done: u64,
    pub bytes_total: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeEncryptResult {
    pub added_files: usize,
    pub added_folders: usize,
    pub skipped_symlinks: usize,
    pub deleted_sources: usize,
    pub delete_errors: Vec<String>,
    pub mirror_synced: usize,
    pub anchor: SafeAnchor,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeExportResult {
    pub exported_files: usize,
    pub skipped_existing: usize,
    pub warnings: Vec<String>,
    pub dest_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeTextPreview {
    pub entry_id: String,
    pub name: String,
    pub content: String,
    pub truncated: bool,
    pub no_copy: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeBinaryPeek {
    pub entry_id: String,
    pub name: String,
    pub plain_size: u64,
    pub sha256_hex: String,
    pub content_type: String,
    pub hex_preview: String,
    pub no_copy: bool,
}

/// In-memory handle to an unlocked Safe (`Zeroizing` `SMK`, wiped immediately on drop/lock).
pub struct UnlockedSafe {
    pub safe_id: String,
    pub root_dir: PathBuf,
    pub header: SafeHeader,
    pub manifest: SafeManifest,
    pub smk: Zeroizing<[u8; 32]>,
    pub manifest_sha256: String,
    pub signing_keypair: Option<HybridSigningKeypair>,
}

impl UnlockedSafe {
    /// Creates an isolated working clone (cloning signing keys & Zeroizing SMK) so long
    /// encrypt operations can run in the background without removing the Safe from reads/previews.
    pub fn snapshot_clone(&self) -> Result<Self> {
        let signer_clone = match &self.signing_keypair {
            Some(kp) => Some(HybridSigningKeypair::from_secret_bytes(
                &kp.to_secret_bytes(),
            )?),
            None => None,
        };
        Ok(Self {
            safe_id: self.safe_id.clone(),
            root_dir: self.root_dir.clone(),
            header: self.header.clone(),
            manifest: self.manifest.clone(),
            smk: Zeroizing::new(*self.smk),
            manifest_sha256: self.manifest_sha256.clone(),
            signing_keypair: signer_clone,
        })
    }

    pub fn to_anchor(&self) -> SafeAnchor {
        let blob_count = self
            .manifest
            .entries
            .iter()
            .filter(|e| e.kind == SafeEntryKind::File)
            .count();
        let total_plain_bytes = self
            .manifest
            .entries
            .iter()
            .filter(|e| e.kind == SafeEntryKind::File)
            .map(|e| e.plain_size)
            .fold(0u64, u64::saturating_add);
        SafeAnchor {
            safe_id: self.safe_id.clone(),
            manifest_seq: self.manifest.manifest_seq,
            manifest_sha256: self.manifest_sha256.clone(),
            blob_count,
            total_plain_bytes,
            last_verified_unix: unix_now(),
        }
    }

    pub fn entry(&self, entry_id: &str) -> Option<&SafeEntry> {
        self.manifest.entries.iter().find(|e| e.id == entry_id)
    }

    pub fn blob_path(&self, entry: &SafeEntry) -> Result<PathBuf> {
        let name = entry
            .blob_name
            .as_deref()
            .ok_or_else(|| ServiceError::Export("Folder entry has no encrypted blob.".into()))?;
        let file_only = Path::new(name)
            .file_name()
            .ok_or_else(|| ServiceError::Export("Invalid blob filename.".into()))?;
        Ok(self.root_dir.join(SAFE_BLOBS_DIR).join(file_only))
    }
}

fn manifest_aad(safe_id: &str) -> String {
    format!("nksafe:v1:manifest:{safe_id}")
}

fn header_pq_aad(safe_id: &str) -> String {
    format!("nksafe:v1:header_smk:{safe_id}")
}

fn header_pwd_aad(safe_id: &str) -> String {
    format!("nksafe:v1:pwd_smk:{safe_id}")
}

fn header_pwd_aad_v2(
    safe_id: &str,
    mode: SafeProtectionMode,
    kdf_params_json: &str,
    wrapped_smk_pq_b64: Option<&str>,
    mldsa65_vk_b64: Option<&str>,
    ed25519_vk_b64: Option<&str>,
) -> String {
    let mode_str = match mode {
        SafeProtectionMode::PortablePassword => "portable_password",
        SafeProtectionMode::DualLock => "dual_lock",
        SafeProtectionMode::VaultBound => "vault_bound",
    };
    let mut hasher = Sha256::new();
    hasher.update(kdf_params_json.as_bytes());
    hasher.update([0]);
    hasher.update(wrapped_smk_pq_b64.unwrap_or("").as_bytes());
    hasher.update([0]);
    hasher.update(mldsa65_vk_b64.unwrap_or("").as_bytes());
    hasher.update([0]);
    hasher.update(ed25519_vk_b64.unwrap_or("").as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("nksafe:v2:pwd_smk:{safe_id}:{mode_str}:{digest}")
}

/// Canonical length-prefixed `header_pwd_aad_v3` (`Phase 5A` spec): binds every header field.
#[allow(clippy::too_many_arguments)]
pub fn header_pwd_aad_v3(
    format_version: u32,
    mode: SafeProtectionMode,
    pad_small_files: bool,
    created_at_unix: i64,
    kdf_params_json: &str,
    wrapped_smk_pq_b64: Option<&str>,
    mldsa65_vk_b64: Option<&str>,
    ed25519_vk_b64: Option<&str>,
) -> Vec<u8> {
    let mode_str = match mode {
        SafeProtectionMode::PortablePassword => "portable_password",
        SafeProtectionMode::DualLock => "dual_lock",
        SafeProtectionMode::VaultBound => "vault_bound",
    };
    let mut buf = Vec::with_capacity(256 + kdf_params_json.len());
    apm_crypto::pqc::push_length_prefixed(&mut buf, b"nk-qsafe-hdr-v3");
    apm_crypto::pqc::push_length_prefixed(&mut buf, &format_version.to_be_bytes());
    apm_crypto::pqc::push_length_prefixed(&mut buf, mode_str.as_bytes());
    apm_crypto::pqc::push_length_prefixed(&mut buf, &[u8::from(pad_small_files)]);
    apm_crypto::pqc::push_length_prefixed(&mut buf, &created_at_unix.to_be_bytes());
    apm_crypto::pqc::push_length_prefixed(&mut buf, kdf_params_json.as_bytes());
    apm_crypto::pqc::push_length_prefixed(&mut buf, wrapped_smk_pq_b64.unwrap_or("").as_bytes());
    apm_crypto::pqc::push_length_prefixed(&mut buf, mldsa65_vk_b64.unwrap_or("").as_bytes());
    apm_crypto::pqc::push_length_prefixed(&mut buf, ed25519_vk_b64.unwrap_or("").as_bytes());
    buf
}

pub fn read_safe_header(root_dir: &Path) -> Result<SafeHeader> {
    let hdr_path = root_dir.join(SAFE_HEADER_FILE);
    let raw = fs::read_to_string(&hdr_path).map_err(|e| {
        ServiceError::Export(format!(
            "Cannot read Safe header ({}): {e}",
            hdr_path.display()
        ))
    })?;
    let hdr: SafeHeader = serde_json::from_str(&raw)
        .map_err(|e| ServiceError::Export(format!("Invalid Safe header JSON: {e}")))?;
    if hdr.format_version != SAFE_FORMAT_VERSION {
        return Err(ServiceError::Export(format!(
            "Unsupported Safe format version: {}",
            hdr.format_version
        )));
    }
    Ok(hdr)
}

fn write_atomic_bytes(root_dir: &Path, target: &Path, bytes: &[u8]) -> Result<()> {
    let staging_dir = root_dir.join(SAFE_STAGING_DIR);
    fs::create_dir_all(&staging_dir)?;
    let tmp = staging_dir.join(format!("{}.tmp", Uuid::new_v4()));
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    let _ = restrict_file_to_owner(&tmp);
    replace_file_safely(&tmp, target)?;
    let _ = restrict_file_to_owner(target);
    Ok(())
}

fn seal_and_write_manifest(
    root_dir: &Path,
    safe_id: &str,
    smk: &[u8; 32],
    manifest: &SafeManifest,
    signer: Option<&HybridSigningKeypair>,
) -> Result<String> {
    let key = derive_safe_manifest_key(smk, safe_id)?;
    let json = serde_json::to_vec(manifest)
        .map_err(|e| ServiceError::Export(format!("Manifest encode error: {e}")))?;
    let ct = xchacha_encrypt(&key, &json, manifest_aad(safe_id).as_bytes())?;

    // Envelope: [has_sig: u8][ct_len: u64 LE][ct][optional mldsa65+ed25519 sig]
    let mut out = Vec::with_capacity(1 + 8 + ct.len());
    if let Some(kp) = signer {
        out.push(1u8);
        out.extend_from_slice(&(ct.len() as u64).to_le_bytes());
        out.extend_from_slice(&ct);
        let sig = kp.sign(&ct)?;
        out.extend_from_slice(&sig.mldsa65_sig);
        out.extend_from_slice(&sig.ed25519_sig);
    } else {
        out.push(0u8);
        out.extend_from_slice(&(ct.len() as u64).to_le_bytes());
        out.extend_from_slice(&ct);
    }

    let hash_hex = hex::encode(Sha256::digest(&out));
    write_atomic_bytes(root_dir, &root_dir.join(SAFE_MANIFEST_FILE), &out)?;
    Ok(hash_hex)
}

fn open_and_verify_manifest(
    root_dir: &Path,
    hdr: &SafeHeader,
    smk: &[u8; 32],
) -> Result<(SafeManifest, String)> {
    let path = root_dir.join(SAFE_MANIFEST_FILE);
    let raw = fs::read(&path).map_err(|e| {
        ServiceError::Export(format!("Safe manifest missing ({}): {e}", path.display()))
    })?;
    open_and_verify_manifest_bytes(&raw, hdr, smk)
}

fn open_and_verify_manifest_bytes(
    raw: &[u8],
    hdr: &SafeHeader,
    smk: &[u8; 32],
) -> Result<(SafeManifest, String)> {
    if raw.len() < 9 {
        return Err(ServiceError::Export("Safe manifest truncated.".into()));
    }
    let has_sig = raw[0] == 1;
    let ct_len = u64::from_le_bytes(raw[1..9].try_into().expect("8 bytes")) as usize;
    let ct_end = 9usize
        .checked_add(ct_len)
        .filter(|&e| e <= raw.len())
        .ok_or_else(|| ServiceError::Export("Safe manifest length invalid.".into()))?;
    let ct = &raw[9..ct_end];
    let sig_bytes = &raw[ct_end..];

    if hdr.mode != SafeProtectionMode::PortablePassword {
        let vk_mldsa = STANDARD
            .decode(hdr.mldsa65_vk_b64.as_deref().unwrap_or(""))
            .map_err(|_| ServiceError::Export("Missing PQ verifying key in Safe header.".into()))?;
        let vk_ed_vec = STANDARD
            .decode(hdr.ed25519_vk_b64.as_deref().unwrap_or(""))
            .map_err(|_| ServiceError::Export("Missing Ed25519 verifying key.".into()))?;
        let vk_ed: [u8; 32] = vk_ed_vec
            .as_slice()
            .try_into()
            .map_err(|_| ServiceError::Export("Invalid Ed25519 key length.".into()))?;
        if !has_sig || sig_bytes.is_empty() {
            return Err(ServiceError::Export(
                "Safe manifest signature is missing (possible tampering).".into(),
            ));
        }
        let expected_vk = HybridVerifyingKey {
            mldsa65_vk: vk_mldsa,
            ed25519_vk: vk_ed,
        };
        let ed_len = apm_crypto::pqc::ED25519_SIG_LEN;
        let ml_len = apm_crypto::pqc::MLDSA65_SIG_LEN;
        if sig_bytes.len() != ml_len + ed_len {
            return Err(ServiceError::Export(
                "Safe manifest signature length invalid.".into(),
            ));
        }
        let sig = apm_crypto::pqc::HybridSignature {
            mldsa65_sig: sig_bytes[..ml_len].to_vec(),
            ed25519_sig: sig_bytes[ml_len..].to_vec(),
        };
        expected_vk.verify(ct, &sig)?;
    }

    let key = derive_safe_manifest_key(smk, &hdr.safe_id)?;
    let pt = xchacha_decrypt(&key, ct, manifest_aad(&hdr.safe_id).as_bytes())?;
    let manifest: SafeManifest = serde_json::from_slice(&pt)
        .map_err(|e| ServiceError::Export(format!("Corrupt Safe manifest JSON: {e}")))?;
    if manifest.safe_id != hdr.safe_id {
        return Err(ServiceError::Export(
            "Safe manifest ID does not match header (possible swap attack).".into(),
        ));
    }
    let hash_hex = hex::encode(Sha256::digest(&raw));
    Ok((manifest, hash_hex))
}

pub fn cleanup_staging_dir(root_dir: &Path) {
    let staging = root_dir.join(SAFE_STAGING_DIR);
    if let Ok(entries) = fs::read_dir(&staging) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_file() {
                let _ = fs::remove_file(p);
            }
        }
    }
}

/// Creates a new Quantum Safe container on any user-chosen directory (`C:`, `D:`, external USB).
pub fn create_safe(
    root_dir: &Path,
    label: &str,
    safe_password: &str,
    mode: SafeProtectionMode,
    pad_small_files: bool,
    vault_kem: Option<&HybridKemKeypair>,
    vault_signer: Option<&HybridSigningKeypair>,
) -> Result<UnlockedSafe> {
    let clean_label = label.trim();
    if clean_label.is_empty() || clean_label.len() > 80 {
        return Err(ServiceError::Export(
            "Safe label must be between 1 and 80 characters.".into(),
        ));
    }
    if safe_password.len() < 8 {
        return Err(ServiceError::Export(
            "Safe password must be at least 8 characters.".into(),
        ));
    }
    if mode != SafeProtectionMode::PortablePassword
        && (vault_kem.is_none() || vault_signer.is_none())
    {
        return Err(ServiceError::Export(
            "Vault PQ keys are required for Dual-Lock / Vault-Bound Safes.".into(),
        ));
    }

    fs::create_dir_all(root_dir.join(SAFE_BLOBS_DIR))?;
    fs::create_dir_all(root_dir.join(SAFE_STAGING_DIR))?;
    if root_dir.join(SAFE_HEADER_FILE).exists() {
        return Err(ServiceError::Export(
            "This folder already contains a Quantum Safe. Use 'Open Existing Safe' instead.".into(),
        ));
    }

    let safe_id = Uuid::new_v4().to_string();
    let smk = Zeroizing::new(random_bytes::<32>()?);

    let kdf_params = Argon2ParamsConfig::new_random()?;
    let salt = kdf_params.decoded_salt()?;
    let pwd_kek = derive_master_kek(
        safe_password,
        &salt,
        safe_id.as_bytes(),
        kdf_params.m_cost_kib,
        kdf_params.t_cost,
        kdf_params.p_cost,
    )?;
    let kdf_params_json =
        serde_json::to_string(&kdf_params).map_err(|e| ServiceError::Export(e.to_string()))?;

    let (wrapped_pq, mldsa_vk, ed_vk, signer_clone) = match (mode, vault_kem, vault_signer) {
        (SafeProtectionMode::PortablePassword, _, _) => (None, None, None, None),
        (_, Some(kem), Some(signer)) => {
            let env = seal_pq_envelope(
                &*smk,
                header_pq_aad(&safe_id).as_bytes(),
                kem.public_key(),
                signer,
            )?;
            let sig_bytes = signer.to_secret_bytes();
            let cloned = HybridSigningKeypair::from_secret_bytes(&sig_bytes)?;
            (
                Some(STANDARD.encode(env)),
                Some(STANDARD.encode(&signer.verifying_key().mldsa65_vk)),
                Some(STANDARD.encode(signer.verifying_key().ed25519_vk)),
                Some(cloned),
            )
        }
        _ => unreachable!("checked above"),
    };

    let now = unix_now();
    let pwd_aad = header_pwd_aad_v3(
        SAFE_FORMAT_VERSION,
        mode,
        pad_small_files,
        now,
        &kdf_params_json,
        wrapped_pq.as_deref(),
        mldsa_vk.as_deref(),
        ed_vk.as_deref(),
    );
    let wrapped_pwd = xchacha_encrypt(&pwd_kek, &*smk, &pwd_aad)?;

    let header = SafeHeader {
        format_version: SAFE_FORMAT_VERSION,
        safe_id: safe_id.clone(),
        label: clean_label.to_string(),
        mode,
        pad_small_files,
        created_at_unix: now,
        kdf_params_json,
        wrapped_smk_password_b64: STANDARD.encode(wrapped_pwd),
        wrapped_smk_pq_b64: wrapped_pq,
        mldsa65_vk_b64: mldsa_vk,
        ed25519_vk_b64: ed_vk,
        pwd_slot_binds_mode: true,
        pwd_aad_version: 3,
    };

    let hdr_bytes =
        serde_json::to_vec_pretty(&header).map_err(|e| ServiceError::Export(e.to_string()))?;
    write_atomic_bytes(root_dir, &root_dir.join(SAFE_HEADER_FILE), &hdr_bytes)?;

    let manifest = SafeManifest {
        safe_id: safe_id.clone(),
        manifest_seq: 1,
        updated_at_unix: now,
        entries: Vec::new(),
    };
    let manifest_sha256 =
        seal_and_write_manifest(root_dir, &safe_id, &smk, &manifest, signer_clone.as_ref())?;

    Ok(UnlockedSafe {
        safe_id,
        root_dir: root_dir.to_path_buf(),
        header,
        manifest,
        smk,
        manifest_sha256,
        signing_keypair: signer_clone,
    })
}

/// Unlocks an existing Quantum Safe, verifying password, optional Hybrid PQ slot, manifest signature,
/// and anti-rollback anchor.
pub fn unlock_safe(
    root_dir: &Path,
    safe_password: &str,
    vault_kem: Option<&HybridKemKeypair>,
    vault_signer: Option<&HybridSigningKeypair>,
    anchor: Option<&SafeAnchor>,
) -> Result<(UnlockedSafe, Option<String>)> {
    if !root_dir.is_dir() {
        return Err(ServiceError::Export(format!(
            "Safe directory not found or drive disconnected: {}",
            root_dir.display()
        )));
    }
    cleanup_staging_dir(root_dir);
    let hdr = read_safe_header(root_dir)?;

    let kdf_params: Argon2ParamsConfig = serde_json::from_str(&hdr.kdf_params_json)
        .map_err(|e| ServiceError::Export(format!("Invalid Safe KDF params: {e}")))?;
    validate_argon2_bounds(kdf_params.m_cost_kib, kdf_params.t_cost, kdf_params.p_cost)?;
    let salt = kdf_params.decoded_salt()?;
    let pwd_kek = derive_master_kek(
        safe_password,
        &salt,
        hdr.safe_id.as_bytes(),
        kdf_params.m_cost_kib,
        kdf_params.t_cost,
        kdf_params.p_cost,
    )?;

    // Block downgrade tampering on both legacy v1 and v2 headers (`P1-01`).
    if hdr.mode == SafeProtectionMode::PortablePassword
        && (hdr.wrapped_smk_pq_b64.is_some()
            || hdr.mldsa65_vk_b64.is_some()
            || hdr.ed25519_vk_b64.is_some())
    {
        return Err(ServiceError::Export(
            "Safe mode downgrade tampering detected (PQ keys present in portable mode).".into(),
        ));
    }

    let wrapped_pwd = STANDARD
        .decode(&hdr.wrapped_smk_password_b64)
        .map_err(|_| ServiceError::Export("Corrupt password key slot in Safe header.".into()))?;
    let pwd_aad_bytes: Vec<u8> = if hdr.pwd_aad_version >= 3 {
        header_pwd_aad_v3(
            hdr.format_version,
            hdr.mode,
            hdr.pad_small_files,
            hdr.created_at_unix,
            &hdr.kdf_params_json,
            hdr.wrapped_smk_pq_b64.as_deref(),
            hdr.mldsa65_vk_b64.as_deref(),
            hdr.ed25519_vk_b64.as_deref(),
        )
    } else if hdr.pwd_slot_binds_mode {
        header_pwd_aad_v2(
            &hdr.safe_id,
            hdr.mode,
            &hdr.kdf_params_json,
            hdr.wrapped_smk_pq_b64.as_deref(),
            hdr.mldsa65_vk_b64.as_deref(),
            hdr.ed25519_vk_b64.as_deref(),
        )
        .into_bytes()
    } else {
        header_pwd_aad(&hdr.safe_id).into_bytes()
    };
    let smk_vec = xchacha_decrypt(&pwd_kek, &wrapped_pwd, &pwd_aad_bytes)
        .map_err(|_| ServiceError::Export("Incorrect Safe password or header tampered.".into()))?;
    let smk_arr: [u8; 32] = smk_vec
        .as_slice()
        .try_into()
        .map_err(|_| ServiceError::Export("Invalid Safe master key length.".into()))?;
    let smk = Zeroizing::new(smk_arr);

    let signer_clone = if hdr.mode != SafeProtectionMode::PortablePassword {
        let kem = vault_kem.ok_or_else(|| {
            ServiceError::Export("This Safe requires the unlocked NullKey Vault PQ keys.".into())
        })?;
        let signer = vault_signer.ok_or_else(|| {
            ServiceError::Export("This Safe requires the unlocked NullKey signing key.".into())
        })?;
        let env_b64 = hdr
            .wrapped_smk_pq_b64
            .as_deref()
            .ok_or_else(|| ServiceError::Export("Safe PQ envelope missing.".into()))?;
        let env_bytes = STANDARD
            .decode(env_b64)
            .map_err(|_| ServiceError::Export("Corrupt PQ envelope base64.".into()))?;
        let pq_smk = open_pq_envelope(
            &env_bytes,
            header_pq_aad(&hdr.safe_id).as_bytes(),
            kem,
            signer.verifying_key(),
        )
        .map_err(|_| {
            ServiceError::Export(
                "Vault PQ key does not match this Safe (belongs to another vault or tampered)."
                    .into(),
            )
        })?;
        if !constant_time_eq(pq_smk.as_slice(), smk.as_slice()) {
            return Err(ServiceError::Export(
                "Dual-Lock integrity mismatch between password and PQ key slots.".into(),
            ));
        }
        let sig_bytes = signer.to_secret_bytes();
        Some(HybridSigningKeypair::from_secret_bytes(&sig_bytes)?)
    } else {
        None
    };

    let (manifest, manifest_sha256) = open_and_verify_manifest(root_dir, &hdr, &smk)?;

    let mut warning = None;
    if let Some(anc) = anchor
        && anc.safe_id == hdr.safe_id
    {
        if manifest.manifest_seq < anc.manifest_seq {
            warning = Some(format!(
                "ROLLBACK ALERT: Safe manifest sequence ({}) is older than expected anchor ({}).",
                manifest.manifest_seq, anc.manifest_seq
            ));
        } else if manifest.manifest_seq == anc.manifest_seq
            && manifest_sha256 != anc.manifest_sha256
        {
            warning =
                Some("TAMPER ALERT: Safe manifest hash differs from recorded Vault anchor!".into());
        }
    }

    Ok((
        UnlockedSafe {
            safe_id: hdr.safe_id.clone(),
            root_dir: root_dir.to_path_buf(),
            header: hdr,
            manifest,
            smk,
            manifest_sha256,
            signing_keypair: signer_clone,
        },
        warning,
    ))
}

/// Fail-closed mobile/strict unlock enforcing an upper Argon2id RAM limit (`max_kdf_m_cost_kib`)
/// and hard-rejecting manifest rollback or divergent same-sequence forks against `qsafe_anchors`.
pub fn unlock_safe_strict(
    root_dir: &Path,
    safe_password: &str,
    vault_kem: Option<&HybridKemKeypair>,
    vault_signer: Option<&HybridSigningKeypair>,
    anchor: Option<&SafeAnchor>,
    max_kdf_m_cost_kib: u32,
) -> Result<UnlockedSafe> {
    let hdr = read_safe_header(root_dir)?;
    let kdf_params: Argon2ParamsConfig = serde_json::from_str(&hdr.kdf_params_json)
        .map_err(|e| ServiceError::Export(format!("Invalid Safe KDF params: {e}")))?;
    if kdf_params.m_cost_kib > max_kdf_m_cost_kib {
        return Err(ServiceError::Export(format!(
            "Safe KDF requires {} KiB RAM (exceeds mobile safety limit {} KiB).",
            kdf_params.m_cost_kib, max_kdf_m_cost_kib
        )));
    }
    let (safe, warning) = unlock_safe(root_dir, safe_password, vault_kem, vault_signer, anchor)?;
    if let Some(msg) = warning {
        return Err(ServiceError::Export(format!(
            "Safe locked (fail-closed anti-rollback/fork): {msg}"
        )));
    }
    Ok(safe)
}

/// Fail-closed unlock strictly through a [`SafeStorage`] backend (e.g. Android USB-C OTG / SD SAF
/// `FdSafeStorage` backed by `ParcelFileDescriptor` + `pread`), avoiding POSIX directory paths.
pub fn unlock_safe_with_storage<S: SafeStorage>(
    storage: &S,
    root_label: &Path,
    safe_password: &str,
    vault_kem: Option<&HybridKemKeypair>,
    vault_signer: Option<&HybridSigningKeypair>,
    anchor: Option<&SafeAnchor>,
    max_kdf_m_cost_kib: u32,
) -> Result<UnlockedSafe> {
    let hdr_bytes = storage.read_all(SAFE_HEADER_FILE)?;
    let hdr: SafeHeader = serde_json::from_slice(&hdr_bytes)
        .map_err(|e| ServiceError::Export(format!("Corrupt Safe header JSON: {e}")))?;
    let kdf_params: Argon2ParamsConfig = serde_json::from_str(&hdr.kdf_params_json)
        .map_err(|e| ServiceError::Export(format!("Invalid Safe KDF params: {e}")))?;
    if kdf_params.m_cost_kib > max_kdf_m_cost_kib {
        return Err(ServiceError::Export(format!(
            "Safe KDF requires {} KiB RAM (exceeds mobile safety limit {} KiB).",
            kdf_params.m_cost_kib, max_kdf_m_cost_kib
        )));
    }
    validate_argon2_bounds(kdf_params.m_cost_kib, kdf_params.t_cost, kdf_params.p_cost)?;
    if hdr.mode == SafeProtectionMode::PortablePassword
        && (hdr.wrapped_smk_pq_b64.is_some()
            || hdr.mldsa65_vk_b64.is_some()
            || hdr.ed25519_vk_b64.is_some())
    {
        return Err(ServiceError::Export(
            "Safe mode downgrade tampering detected (PQ keys present in portable mode).".into(),
        ));
    }
    let salt = kdf_params.decoded_salt()?;
    let pwd_kek = derive_master_kek(
        safe_password,
        &salt,
        hdr.safe_id.as_bytes(),
        kdf_params.m_cost_kib,
        kdf_params.t_cost,
        kdf_params.p_cost,
    )?;
    let wrapped_pwd = STANDARD
        .decode(&hdr.wrapped_smk_password_b64)
        .map_err(|_| ServiceError::Export("Corrupt password key slot in Safe header.".into()))?;
    let pwd_aad_bytes: Vec<u8> = if hdr.pwd_aad_version >= 3 {
        header_pwd_aad_v3(
            hdr.format_version,
            hdr.mode,
            hdr.pad_small_files,
            hdr.created_at_unix,
            &hdr.kdf_params_json,
            hdr.wrapped_smk_pq_b64.as_deref(),
            hdr.mldsa65_vk_b64.as_deref(),
            hdr.ed25519_vk_b64.as_deref(),
        )
    } else if hdr.pwd_slot_binds_mode {
        header_pwd_aad_v2(
            &hdr.safe_id,
            hdr.mode,
            &hdr.kdf_params_json,
            hdr.wrapped_smk_pq_b64.as_deref(),
            hdr.mldsa65_vk_b64.as_deref(),
            hdr.ed25519_vk_b64.as_deref(),
        )
        .into_bytes()
    } else {
        header_pwd_aad(&hdr.safe_id).into_bytes()
    };
    let smk_vec = xchacha_decrypt(&pwd_kek, &wrapped_pwd, &pwd_aad_bytes)
        .map_err(|_| ServiceError::Export("Incorrect Safe password or header tampered.".into()))?;
    let smk_arr: [u8; 32] = smk_vec
        .as_slice()
        .try_into()
        .map_err(|_| ServiceError::Export("Invalid Safe master key length.".into()))?;
    let smk = Zeroizing::new(smk_arr);

    let signer_clone = if hdr.mode != SafeProtectionMode::PortablePassword {
        let kem = vault_kem.ok_or_else(|| {
            ServiceError::Export("This Safe requires the unlocked NullKey Vault PQ keys.".into())
        })?;
        let signer = vault_signer.ok_or_else(|| {
            ServiceError::Export("This Safe requires the unlocked NullKey signing key.".into())
        })?;
        let env_b64 = hdr
            .wrapped_smk_pq_b64
            .as_deref()
            .ok_or_else(|| ServiceError::Export("Safe PQ envelope missing.".into()))?;
        let env_bytes = STANDARD
            .decode(env_b64)
            .map_err(|_| ServiceError::Export("Corrupt PQ envelope base64.".into()))?;
        let pq_smk = open_pq_envelope(
            &env_bytes,
            header_pq_aad(&hdr.safe_id).as_bytes(),
            kem,
            signer.verifying_key(),
        )
        .map_err(|_| {
            ServiceError::Export(
                "Vault PQ key does not match this Safe (belongs to another vault or tampered)."
                    .into(),
            )
        })?;
        if !constant_time_eq(pq_smk.as_slice(), smk.as_slice()) {
            return Err(ServiceError::Export(
                "Dual-Lock integrity mismatch between password and PQ key slots.".into(),
            ));
        }
        let sig_bytes = signer.to_secret_bytes();
        Some(HybridSigningKeypair::from_secret_bytes(&sig_bytes)?)
    } else {
        None
    };

    let manifest_raw = storage.read_all(SAFE_MANIFEST_FILE)?;
    let (manifest, manifest_sha256) = open_and_verify_manifest_bytes(&manifest_raw, &hdr, &smk)?;

    if let Some(anc) = anchor
        && anc.safe_id == hdr.safe_id
    {
        if manifest.manifest_seq < anc.manifest_seq {
            return Err(ServiceError::Export(format!(
                "Safe locked (fail-closed anti-rollback): manifest seq {} < anchor {}",
                manifest.manifest_seq, anc.manifest_seq
            )));
        }
        if manifest.manifest_seq == anc.manifest_seq && manifest_sha256 != anc.manifest_sha256 {
            return Err(ServiceError::Export(
                "Safe locked (fail-closed fork): manifest SHA-256 differs from Vault anchor."
                    .into(),
            ));
        }
    }

    Ok(UnlockedSafe {
        safe_id: hdr.safe_id.clone(),
        root_dir: root_label.to_path_buf(),
        header: hdr,
        manifest,
        smk,
        manifest_sha256,
        signing_keypair: signer_clone,
    })
}

fn read_full_or_eof(reader: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    Ok(filled)
}

fn encrypt_and_verify_single_file(
    safe: &UnlockedSafe,
    source_path: &Path,
    entry_id: &str,
    blob_name: &str,
    mut on_bytes: impl FnMut(u64),
    cancel: &AtomicBool,
) -> Result<(u64, u64, u64, u32, String)> {
    let src_lp = long_path(source_path);
    let meta = fs::symlink_metadata(&src_lp).map_err(|e| {
        ServiceError::Export(format!("Cannot inspect {}: {e}", source_path.display()))
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(ServiceError::Export("Source is not a regular file.".into()));
    }

    let plain_size = meta.len();
    let header = NkFile2Header::new(plain_size)?;
    let chunk_size = header.chunk_size;
    let total_chunks = header.total_chunks();
    let file_key = derive_safe_file_key(&safe.smk, &safe.safe_id, entry_id)?;

    let staging_path = safe
        .root_dir
        .join(SAFE_STAGING_DIR)
        .join(format!("{entry_id}.nkpart"));
    fs::create_dir_all(safe.root_dir.join(SAFE_STAGING_DIR))?;

    let expected_sha256 = {
        #[cfg(windows)]
        let opened = {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&src_lp)?
        };
        #[cfg(not(windows))]
        let opened = File::open(&src_lp)?;

        let mut reader = BufReader::new(opened);
        let out_file = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&staging_path)?;
        let _ = restrict_file_to_owner(&staging_path);
        let mut writer = BufWriter::new(out_file);
        writer.write_all(&header.encode())?;

        let mut hasher = Sha256::new();
        let mut buf = Zeroizing::new(vec![0u8; chunk_size as usize]);
        let mut written_plain = 0u64;

        for idx in 0..total_chunks {
            if cancel.load(Ordering::Acquire) {
                let _ = fs::remove_file(&staging_path);
                return Err(ServiceError::Export("Encryption cancelled by user.".into()));
            }
            let expected_len = header
                .chunk_plain_len(idx)
                .ok_or_else(|| ServiceError::Export("Chunk length overflow.".into()))?;
            let read_len = read_full_or_eof(&mut reader, &mut buf[..expected_len])?;
            if read_len != expected_len {
                let _ = fs::remove_file(&staging_path);
                return Err(ServiceError::Export(
                    "Source file changed size while encrypting.".into(),
                ));
            }
            hasher.update(&buf[..read_len]);
            let ct = seal_nkfile2_chunk(
                &file_key,
                &header,
                &safe.safe_id,
                entry_id,
                idx,
                &buf[..read_len],
            )?;
            writer.write_all(&ct)?;
            written_plain += read_len as u64;
            on_bytes(read_len as u64);
        }

        if written_plain != plain_size {
            let _ = fs::remove_file(&staging_path);
            return Err(ServiceError::Export(
                "Unexpected EOF during encryption.".into(),
            ));
        }

        // Optional small-file size padding trailer (random CSPRNG bytes after authenticated chunks; ignored by NKFILE2 seek math).
        let mut stored_size = header
            .expected_blob_size()
            .unwrap_or(NKFILE2_HEADER_LEN as u64);
        if safe.header.pad_small_files && stored_size < 64 * 1024 {
            let bucket = if stored_size <= 16 * 1024 {
                16 * 1024
            } else {
                64 * 1024
            };
            let pad_len = (bucket - stored_size) as usize;
            if pad_len > 0 {
                let pad = random_bytes::<4096>()?;
                let mut rem = pad_len;
                while rem > 0 {
                    let take = rem.min(pad.len());
                    writer.write_all(&pad[..take])?;
                    rem -= take;
                }
                stored_size = bucket;
            }
        }
        writer.flush()?;
        writer.get_ref().sync_all()?;
        let _ = stored_size;
        hex::encode(hasher.finalize())
    };

    // Mandatory Step 3: full read-back AEAD tag & SHA-256 verification before committing/deleting source!
    {
        let mut verify_reader = BufReader::new(File::open(&staging_path)?);
        let mut hdr_buf = [0u8; NKFILE2_HEADER_LEN];
        verify_reader.read_exact(&mut hdr_buf)?;
        let decoded_hdr = NkFile2Header::decode(&hdr_buf)?;
        if decoded_hdr != header {
            let _ = fs::remove_file(&staging_path);
            return Err(ServiceError::Export(
                "Read-back verification failed: NKFILE2 header mismatch.".into(),
            ));
        }
        let mut verify_hasher = Sha256::new();
        for idx in 0..total_chunks {
            if cancel.load(Ordering::Acquire) {
                let _ = fs::remove_file(&staging_path);
                return Err(ServiceError::Export(
                    "Verification cancelled by user.".into(),
                ));
            }
            let ct_len = decoded_hdr
                .chunk_cipher_len(idx)
                .ok_or_else(|| ServiceError::Export("Verify chunk overflow.".into()))?;
            let mut ct_buf = vec![0u8; ct_len];
            verify_reader.read_exact(&mut ct_buf)?;
            let pt = open_nkfile2_chunk(
                &file_key,
                &decoded_hdr,
                &safe.safe_id,
                entry_id,
                idx,
                &ct_buf,
            )
            .map_err(|_| {
                let _ = fs::remove_file(&staging_path);
                ServiceError::Export("Read-back verification failed: Poly1305 tag invalid.".into())
            })?;
            verify_hasher.update(&pt);
        }
        let verified_sha = hex::encode(verify_hasher.finalize());
        if verified_sha != expected_sha256 {
            let _ = fs::remove_file(&staging_path);
            return Err(ServiceError::Export(
                "Read-back verification failed: SHA-256 mismatch.".into(),
            ));
        }
    }

    let final_blob = safe.root_dir.join(SAFE_BLOBS_DIR).join(blob_name);
    let stored_size = fs::metadata(&staging_path)?.len();
    fs::rename(&staging_path, &final_blob).map_err(|e| {
        let _ = fs::remove_file(&staging_path);
        ServiceError::Io(e)
    })?;
    let _ = restrict_file_to_owner(&final_blob);

    Ok((
        plain_size,
        stored_size,
        total_chunks,
        chunk_size,
        expected_sha256,
    ))
}

/// Required free space formula from Spec 34 §6.1: `source_size * 1.05 + 16 MiB`.
pub fn required_disk_bytes(plain_bytes: u64) -> u64 {
    plain_bytes
        .saturating_add(plain_bytes / 20)
        .saturating_add(16 * 1024 * 1024)
}

/// Validates that the destination drive has enough free space before starting encryption or export.
pub fn check_disk_space_preflight(
    required_bytes: u64,
    available_bytes: Option<u64>,
    drive_label: &str,
) -> Result<()> {
    if let Some(free) = available_bytes
        && free < required_bytes
    {
        let req_mb = (required_bytes as f64) / (1024.0 * 1024.0);
        let free_mb = (free as f64) / (1024.0 * 1024.0);
        return Err(ServiceError::Export(format!(
            "Insufficient free disk space on {drive_label}: need {req_mb:.1} MiB (incl. 5% + 16 MiB buffer), only {free_mb:.1} MiB available."
        )));
    }
    Ok(())
}

/// Estimates total plaintext bytes for the selected files/folders (and checks containment against `safe_root`).
pub fn estimate_sources_bytes(sources: &[PathBuf], safe_root: &Path) -> Result<u64> {
    let (_, _, total_bytes, _) = collect_walk_plan(sources, safe_root)?;
    Ok(total_bytes)
}

/// Estimates total plaintext bytes that `export_safe_entries` will write.
pub fn estimate_export_bytes(safe: &UnlockedSafe, entry_ids: &[String]) -> u64 {
    let entries = if entry_ids.is_empty() {
        safe.manifest.entries.clone()
    } else {
        collect_descendants(safe, entry_ids)
    };
    entries
        .iter()
        .filter(|e| e.kind == SafeEntryKind::File)
        .map(|e| e.plain_size)
        .fold(0u64, u64::saturating_add)
}

type WalkPlan = (Vec<(PathBuf, Option<String>)>, Vec<PathBuf>, u64, usize);

fn collect_walk_plan(sources: &[PathBuf], safe_root: &Path) -> Result<WalkPlan> {
    let safe_canon = fs::canonicalize(safe_root).unwrap_or_else(|_| safe_root.to_path_buf());
    // `(source_path, relative_virtual_dir_components)`
    let mut files = Vec::new();
    let mut dirs_to_remove = Vec::new();
    let mut total_bytes = 0u64;
    let mut skipped_symlinks = 0usize;

    fn walk_dir(
        dir: &Path,
        rel_prefix: &str,
        safe_canon: &Path,
        files: &mut Vec<(PathBuf, Option<String>)>,
        dirs_to_remove: &mut Vec<PathBuf>,
        total_bytes: &mut u64,
        skipped_symlinks: &mut usize,
    ) -> Result<()> {
        let dir_canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        if dir_canon == *safe_canon
            || safe_canon.starts_with(&dir_canon)
            || dir_canon.starts_with(safe_canon)
        {
            return Err(ServiceError::Export(
                "Cannot encrypt a folder that contains (or sits inside) the target Quantum Safe."
                    .into(),
            ));
        }
        dirs_to_remove.push(dir.to_path_buf());
        for item in fs::read_dir(long_path(dir))? {
            let item = item?;
            let path = item.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() {
                *skipped_symlinks += 1;
                continue;
            }
            let name = item.file_name().to_string_lossy().to_string();
            let rel = if rel_prefix.is_empty() {
                name.clone()
            } else {
                format!("{rel_prefix}/{name}")
            };
            if meta.is_dir() {
                walk_dir(
                    &path,
                    &rel,
                    safe_canon,
                    files,
                    dirs_to_remove,
                    total_bytes,
                    skipped_symlinks,
                )?;
            } else if meta.is_file() {
                *total_bytes = total_bytes.saturating_add(meta.len());
                files.push((path, Some(rel_prefix.to_string())));
            }
        }
        Ok(())
    }

    for src in sources {
        let meta = fs::symlink_metadata(long_path(src)).map_err(|e| {
            ServiceError::Export(format!("Cannot access source {}: {e}", src.display()))
        })?;
        if meta.file_type().is_symlink() {
            skipped_symlinks += 1;
            continue;
        }
        if meta.is_dir() {
            let root_name = src.file_name().and_then(|n| n.to_str()).unwrap_or("Folder");
            walk_dir(
                src,
                root_name,
                &safe_canon,
                &mut files,
                &mut dirs_to_remove,
                &mut total_bytes,
                &mut skipped_symlinks,
            )?;
        } else if meta.is_file() {
            let src_canon = fs::canonicalize(src).unwrap_or_else(|_| src.to_path_buf());
            if src_canon.starts_with(&safe_canon) {
                return Err(ServiceError::Export(
                    "Source file is already inside this Quantum Safe.".into(),
                ));
            }
            total_bytes = total_bytes.saturating_add(meta.len());
            files.push((src.to_path_buf(), None));
        }
    }

    Ok((files, dirs_to_remove, total_bytes, skipped_symlinks))
}

#[allow(clippy::too_many_arguments)]
pub fn encrypt_paths_into_safe(
    safe: &mut UnlockedSafe,
    parent_folder_id: Option<String>,
    sources: &[PathBuf],
    delete_mode: SourceDeleteMode,
    protected_paths: &[PathBuf],
    mirror_path: Option<&Path>,
    no_copy_default: bool,
    op_id: &str,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(SafeTransferProgress),
) -> Result<SafeEncryptResult> {
    let (file_plan, mut dirs_to_remove, total_bytes, skipped_symlinks) =
        collect_walk_plan(sources, &safe.root_dir)?;
    if file_plan.is_empty() && dirs_to_remove.is_empty() {
        return Err(ServiceError::Export(
            "No regular files or folders selected.".into(),
        ));
    }

    let files_total = file_plan.len();
    let mut bytes_done = 0u64;
    let mut added_files = 0usize;
    let mut added_folders = 0usize;
    let mut folder_map: HashMap<(Option<String>, String), String> = HashMap::new();
    let mut created_blobs = Vec::new();
    let mut verified_sources = Vec::new();

    // Ensure virtual folder hierarchy helper
    let ensure_folder_chain = |safe: &mut UnlockedSafe,
                               folder_map: &mut HashMap<(Option<String>, String), String>,
                               added_folders: &mut usize,
                               base_parent: Option<String>,
                               rel_dir: &str|
     -> Result<Option<String>> {
        let mut current = base_parent;
        for seg in rel_dir.split('/').filter(|s| !s.is_empty()) {
            let clean = sanitize_entry_name(seg)?;
            let key = (current.clone(), clean.to_ascii_lowercase());
            if let Some(existing_id) = folder_map.get(&key) {
                current = Some(existing_id.clone());
                continue;
            }
            if let Some(found) = safe.manifest.entries.iter().find(|e| {
                e.kind == SafeEntryKind::Folder
                    && e.parent_id == current
                    && e.name.eq_ignore_ascii_case(&clean)
            }) {
                folder_map.insert(key, found.id.clone());
                current = Some(found.id.clone());
                continue;
            }
            let fid = Uuid::new_v4().to_string();
            let now = unix_now();
            safe.manifest.entries.push(SafeEntry {
                id: fid.clone(),
                parent_id: current.clone(),
                kind: SafeEntryKind::Folder,
                name: clean,
                content_type: "inode/directory".into(),
                category: "folder".into(),
                plain_size: 0,
                stored_size: 0,
                chunk_count: 0,
                chunk_size: 0,
                sha256_hex: String::new(),
                blob_name: None,
                created_at_unix: now,
                modified_at_unix: now,
                no_copy: false,
                notes: String::new(),
            });
            folder_map.insert(key, fid.clone());
            *added_folders += 1;
            current = Some(fid);
        }
        Ok(current)
    };

    for (idx, (src_path, rel_dir_opt)) in file_plan.iter().enumerate() {
        let raw_name = src_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("file.bin");
        let name = sanitize_entry_name(raw_name)?;
        let target_parent = match rel_dir_opt {
            Some(rel) => ensure_folder_chain(
                safe,
                &mut folder_map,
                &mut added_folders,
                parent_folder_id.clone(),
                rel,
            )?,
            None => parent_folder_id.clone(),
        };

        let entry_id = Uuid::new_v4().to_string();
        let blob_name = format!("{}.nkblob", Uuid::new_v4());
        let (content_type, category) = infer_content_type(&name);
        let modified =
            system_time_to_unix(fs::metadata(long_path(src_path)).and_then(|m| m.modified()));

        let res = encrypt_and_verify_single_file(
            safe,
            src_path,
            &entry_id,
            &blob_name,
            |delta| {
                bytes_done = bytes_done.saturating_add(delta);
                on_progress(SafeTransferProgress {
                    op_id: op_id.to_string(),
                    phase: "encrypting".into(),
                    current_name: name.clone(),
                    files_done: idx,
                    files_total,
                    bytes_done,
                    bytes_total: total_bytes,
                });
            },
            cancel,
        );

        let (plain_size, stored_size, chunk_count, chunk_size, sha256_hex) = match res {
            Ok(tuple) => tuple,
            Err(err) => {
                // Roll back uncommitted newly created blobs from this cancelled/failed batch.
                for b in created_blobs {
                    let _ = fs::remove_file(safe.root_dir.join(SAFE_BLOBS_DIR).join(b));
                }
                return Err(err);
            }
        };

        let now = unix_now();
        safe.manifest.entries.push(SafeEntry {
            id: entry_id,
            parent_id: target_parent,
            kind: SafeEntryKind::File,
            name: name.clone(),
            content_type: content_type.into(),
            category: category.into(),
            plain_size,
            stored_size,
            chunk_count,
            chunk_size,
            sha256_hex,
            blob_name: Some(blob_name.clone()),
            created_at_unix: now,
            modified_at_unix: modified,
            no_copy: no_copy_default,
            notes: String::new(),
        });
        created_blobs.push(blob_name);
        verified_sources.push(src_path.clone());
        added_files += 1;

        on_progress(SafeTransferProgress {
            op_id: op_id.to_string(),
            phase: "verified".into(),
            current_name: name,
            files_done: idx + 1,
            files_total,
            bytes_done,
            bytes_total: total_bytes,
        });
    }

    safe.manifest.manifest_seq += 1;
    safe.manifest.updated_at_unix = unix_now();
    safe.manifest_sha256 = seal_and_write_manifest(
        &safe.root_dir,
        &safe.safe_id,
        &safe.smk,
        &safe.manifest,
        safe.signing_keypair.as_ref(),
    )?;

    // Optional mirror sync (encrypted blobs + manifest only)
    let mirror_synced = match mirror_path {
        Some(mp) => sync_mirror_dir(&safe.root_dir, mp).unwrap_or(0),
        None => 0,
    };

    // Mandatory Step 5: Delete or shred original sources ONLY after commit succeeded.
    let mut deleted_sources = 0usize;
    let mut delete_errors = Vec::new();
    if delete_mode != SourceDeleteMode::Keep {
        for src in &verified_sources {
            let outcome = match delete_mode {
                SourceDeleteMode::MultiPassShred => shred_verified_user_file(src, protected_paths),
                SourceDeleteMode::StandardDelete => fs::remove_file(long_path(src)).map_err(|e| {
                    ServiceError::Export(format!("Delete failed {}: {e}", src.display()))
                }),
                SourceDeleteMode::Keep => Ok(()),
            };
            match outcome {
                Ok(()) => deleted_sources += 1,
                Err(err) => delete_errors.push(err.to_string()),
            }
        }
        if delete_errors.is_empty() && !dirs_to_remove.is_empty() {
            remove_empty_dirs_bottom_up(&mut dirs_to_remove);
        }
    }

    Ok(SafeEncryptResult {
        added_files,
        added_folders,
        skipped_symlinks,
        deleted_sources,
        delete_errors,
        mirror_synced,
        anchor: safe.to_anchor(),
    })
}

/// O(1) random-access byte-range reader routed through [`SafeStorage`] (used by Android Media3,
/// `openProxyFileDescriptor` PDF, and Coil 3 with zero plaintext temp files on disk).
pub fn read_entry_range_with_storage(
    storage: &dyn SafeStorage,
    safe: &UnlockedSafe,
    entry_id: &str,
    start: u64,
    end_inclusive: u64,
) -> Result<Zeroizing<Vec<u8>>> {
    let entry = safe
        .entry(entry_id)
        .ok_or_else(|| ServiceError::Export("Safe entry not found.".into()))?;
    if entry.kind != SafeEntryKind::File {
        return Err(ServiceError::Export("Cannot stream a folder entry.".into()));
    }
    if entry.plain_size == 0 {
        return Ok(Zeroizing::new(Vec::new()));
    }
    if start >= entry.plain_size || end_inclusive < start {
        return Err(ServiceError::Export(
            "Requested byte range out of bounds.".into(),
        ));
    }
    let clamped_end = end_inclusive.min(entry.plain_size - 1);
    let total_want = (clamped_end - start + 1) as usize;
    let blob_name = entry
        .blob_name
        .as_deref()
        .ok_or_else(|| ServiceError::Export("Safe file entry missing blob_name.".into()))?;
    let rel_blob = format!("{SAFE_BLOBS_DIR}/{blob_name}");

    let hdr_buf = storage.read_exact_at(&rel_blob, 0, NKFILE2_HEADER_LEN)?;
    let header = NkFile2Header::decode(&hdr_buf)?;
    let file_key = derive_safe_file_key(&safe.smk, &safe.safe_id, entry_id)?;

    let cs = u64::from(header.chunk_size);
    let first_chunk = start / cs;
    let last_chunk = clamped_end / cs;

    let mut out = Zeroizing::new(Vec::with_capacity(total_want));
    for idx in first_chunk..=last_chunk {
        let disk_off = header
            .chunk_disk_offset(idx)
            .ok_or_else(|| ServiceError::Export("Disk offset overflow.".into()))?;
        let ct_len = header
            .chunk_cipher_len(idx)
            .ok_or_else(|| ServiceError::Export("Cipher chunk overflow.".into()))?;
        let ct_buf = storage.read_exact_at(&rel_blob, disk_off, ct_len)?;
        let pt = open_nkfile2_chunk(&file_key, &header, &safe.safe_id, entry_id, idx, &ct_buf)?;

        let chunk_global_start = idx * cs;
        let slice_start = start.saturating_sub(chunk_global_start) as usize;
        let slice_end = ((clamped_end - chunk_global_start) as usize + 1).min(pt.len());
        if slice_start < slice_end {
            out.extend_from_slice(&pt[slice_start..slice_end]);
        }
    }

    Ok(out)
}

/// O(1) random-access byte-range reader for `nksafe://` streaming video/audio/PDF/image previews.
pub fn read_entry_range(
    safe: &UnlockedSafe,
    entry_id: &str,
    start: u64,
    end_inclusive: u64,
) -> Result<Zeroizing<Vec<u8>>> {
    let storage = LocalFsSafeStorage::new(&safe.root_dir);
    read_entry_range_with_storage(&storage, safe, entry_id, start, end_inclusive)
}

pub fn read_entry_text_preview(safe: &UnlockedSafe, entry_id: &str) -> Result<SafeTextPreview> {
    let entry = safe
        .entry(entry_id)
        .ok_or_else(|| ServiceError::Export("Safe entry not found.".into()))?;
    if entry.kind != SafeEntryKind::File {
        return Err(ServiceError::Export(
            "Cannot preview a folder as text.".into(),
        ));
    }
    let truncated = entry.plain_size > MAX_TEXT_PREVIEW_BYTES;
    let bytes = if entry.plain_size == 0 {
        Zeroizing::new(Vec::new())
    } else {
        let end = entry.plain_size.min(MAX_TEXT_PREVIEW_BYTES) - 1;
        read_entry_range(safe, entry_id, 0, end)?
    };
    let text = String::from_utf8_lossy(&bytes).into_owned();
    Ok(SafeTextPreview {
        entry_id: entry.id.clone(),
        name: entry.name.clone(),
        content: text,
        truncated,
        no_copy: entry.no_copy,
    })
}

pub fn read_entry_hex_peek(safe: &UnlockedSafe, entry_id: &str) -> Result<SafeBinaryPeek> {
    let entry = safe
        .entry(entry_id)
        .ok_or_else(|| ServiceError::Export("Safe entry not found.".into()))?;
    if entry.kind != SafeEntryKind::File {
        return Err(ServiceError::Export(
            "Cannot inspect a folder header.".into(),
        ));
    }
    let bytes = if entry.plain_size == 0 {
        Zeroizing::new(Vec::new())
    } else {
        let end = entry.plain_size.min(HEX_PEEK_BYTES as u64) - 1;
        read_entry_range(safe, entry_id, 0, end)?
    };
    let mut lines = Vec::new();
    for (i, row) in bytes.chunks(16).enumerate() {
        let hex_part = row
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(" ");
        let ascii: String = row
            .iter()
            .map(|&b| {
                if (0x20..=0x7E).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        lines.push(format!("{:04X}: {hex_part:<47}  {ascii}", i * 16));
    }
    Ok(SafeBinaryPeek {
        entry_id: entry.id.clone(),
        name: entry.name.clone(),
        plain_size: entry.plain_size,
        sha256_hex: entry.sha256_hex.clone(),
        content_type: entry.content_type.clone(),
        hex_preview: lines.join("\n"),
        no_copy: entry.no_copy,
    })
}

fn build_virtual_rel_path(safe: &UnlockedSafe, entry_id: &str) -> Result<PathBuf> {
    let mut parts = Vec::new();
    let mut cursor = Some(entry_id.to_string());
    let mut seen = HashSet::new();
    while let Some(id) = cursor {
        if !seen.insert(id.clone()) {
            return Err(ServiceError::Export(
                "Cycle detected in Safe folder tree.".into(),
            ));
        }
        let e = safe
            .entry(&id)
            .ok_or_else(|| ServiceError::Export("Dangling parent reference in manifest.".into()))?;
        let clean = sanitize_entry_name(&e.name)?;
        parts.push(clean);
        cursor = e.parent_id.clone();
    }
    parts.reverse();
    let mut p = PathBuf::new();
    for part in parts {
        p.push(part);
    }
    Ok(p)
}

fn collect_descendants(safe: &UnlockedSafe, roots: &[String]) -> Vec<SafeEntry> {
    let mut selected = HashSet::new();
    let mut stack: Vec<String> = roots.to_vec();
    while let Some(id) = stack.pop() {
        if !selected.insert(id.clone()) {
            continue;
        }
        for e in &safe.manifest.entries {
            if e.parent_id.as_deref() == Some(id.as_str()) {
                stack.push(e.id.clone());
            }
        }
    }
    safe.manifest
        .entries
        .iter()
        .filter(|e| selected.contains(&e.id))
        .cloned()
        .collect()
}

fn resolve_collision(dest: PathBuf, policy: ExportCollisionPolicy) -> Option<PathBuf> {
    if !dest.exists() {
        return Some(dest);
    }
    match policy {
        ExportCollisionPolicy::Overwrite => Some(dest),
        ExportCollisionPolicy::Skip => None,
        ExportCollisionPolicy::Rename => {
            let parent = dest.parent().unwrap_or_else(|| Path::new("."));
            let stem = dest.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
            let ext = dest.extension().and_then(|e| e.to_str());
            for i in 1..10_000 {
                let candidate_name = match ext {
                    Some(e) => format!("{stem} ({i}).{e}"),
                    None => format!("{stem} ({i})"),
                };
                let candidate = parent.join(candidate_name);
                if !candidate.exists() {
                    return Some(candidate);
                }
            }
            None
        }
    }
}

/// Decrypts & exports selected files/folders (or the entire Safe when `entry_ids` is empty)
/// to any user-chosen destination folder with SHA-256 verification and Zip-Slip protection.
#[allow(clippy::too_many_arguments)]
pub fn export_safe_entries(
    safe: &UnlockedSafe,
    entry_ids: &[String],
    dest_dir: &Path,
    collision: ExportCollisionPolicy,
    op_id: &str,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(SafeTransferProgress),
) -> Result<SafeExportResult> {
    fs::create_dir_all(long_path(dest_dir))?;
    let dest_canon = fs::canonicalize(dest_dir).unwrap_or_else(|_| dest_dir.to_path_buf());
    let entries = if entry_ids.is_empty() {
        safe.manifest.entries.clone()
    } else {
        collect_descendants(safe, entry_ids)
    };

    let files: Vec<SafeEntry> = entries
        .iter()
        .filter(|e| e.kind == SafeEntryKind::File)
        .cloned()
        .collect();
    if let Some(protected) = files.iter().find(|f| f.no_copy) {
        return Err(ServiceError::Export(format!(
            "Export blocked: '{}' is marked no_copy (protected view only).",
            protected.name
        )));
    }
    let folders: Vec<SafeEntry> = entries
        .iter()
        .filter(|e| e.kind == SafeEntryKind::Folder)
        .cloned()
        .collect();

    for folder in &folders {
        let rel = build_virtual_rel_path(safe, &folder.id)?;
        let out_dir = dest_canon.join(rel);
        fs::create_dir_all(long_path(&out_dir))?;
    }

    let total_bytes: u64 = files
        .iter()
        .map(|f| f.plain_size)
        .fold(0u64, u64::saturating_add);
    let mut bytes_done = 0u64;
    let mut exported_files = 0usize;
    let mut skipped_existing = 0usize;
    let mut warnings = Vec::new();

    for (idx, entry) in files.iter().enumerate() {
        if cancel.load(Ordering::Acquire) {
            return Err(ServiceError::Export("Export cancelled by user.".into()));
        }
        let rel = build_virtual_rel_path(safe, &entry.id)?;
        let raw_dest = dest_canon.join(&rel);
        if !raw_dest.starts_with(&dest_canon) {
            return Err(ServiceError::Export(
                "Blocked unsafe export path traversal.".into(),
            ));
        }
        if let Some(parent) = raw_dest.parent() {
            fs::create_dir_all(long_path(parent))?;
        }
        let Some(final_dest) = resolve_collision(raw_dest, collision) else {
            skipped_existing += 1;
            continue;
        };

        let blob_path = safe.blob_path(entry)?;
        let mut reader = BufReader::new(File::open(&blob_path).map_err(|e| {
            ServiceError::Export(format!("Encrypted blob missing for '{}': {e}", entry.name))
        })?);
        let mut hdr_buf = [0u8; NKFILE2_HEADER_LEN];
        reader.read_exact(&mut hdr_buf)?;
        let hdr = NkFile2Header::decode(&hdr_buf)?;
        let file_key = derive_safe_file_key(&safe.smk, &safe.safe_id, &entry.id)?;

        let tmp_dest = final_dest.with_extension(format!("nkexp.{}.tmp", Uuid::new_v4()));
        let mut hasher = Sha256::new();
        {
            let out_file = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(long_path(&tmp_dest))?;
            let mut writer = BufWriter::new(out_file);
            for c_idx in 0..hdr.total_chunks() {
                if cancel.load(Ordering::Acquire) {
                    let _ = fs::remove_file(&tmp_dest);
                    return Err(ServiceError::Export("Export cancelled by user.".into()));
                }
                let ct_len = hdr
                    .chunk_cipher_len(c_idx)
                    .ok_or_else(|| ServiceError::Export("Chunk length invalid.".into()))?;
                let mut ct_buf = vec![0u8; ct_len];
                reader.read_exact(&mut ct_buf)?;
                let pt =
                    open_nkfile2_chunk(&file_key, &hdr, &safe.safe_id, &entry.id, c_idx, &ct_buf)
                        .map_err(|_| {
                        let _ = fs::remove_file(&tmp_dest);
                        ServiceError::Export(format!(
                            "Tampered blob detected for '{}'.",
                            entry.name
                        ))
                    })?;
                hasher.update(&pt);
                writer.write_all(&pt)?;
                bytes_done = bytes_done.saturating_add(pt.len() as u64);
                on_progress(SafeTransferProgress {
                    op_id: op_id.to_string(),
                    phase: "exporting".into(),
                    current_name: entry.name.clone(),
                    files_done: idx,
                    files_total: files.len(),
                    bytes_done,
                    bytes_total: total_bytes,
                });
            }
            writer.flush()?;
            writer.get_ref().sync_all()?;
        }

        let got_sha = hex::encode(hasher.finalize());
        if !entry.sha256_hex.is_empty() && got_sha != entry.sha256_hex {
            let _ = fs::remove_file(&tmp_dest);
            return Err(ServiceError::Export(format!(
                "SHA-256 verification failed for '{}'. Export aborted.",
                entry.name
            )));
        }

        replace_file_safely(&tmp_dest, &final_dest)?;
        if is_sensitive_export_ext(&entry.name) {
            let _ = restrict_file_to_owner(&final_dest);
        }
        exported_files += 1;
    }

    if exported_files > 0 {
        warnings
            .push("Plaintext copies were exported. Delete them once you finish using them.".into());
    }

    Ok(SafeExportResult {
        exported_files,
        skipped_existing,
        warnings,
        dest_dir: dest_dir.display().to_string(),
    })
}

pub fn create_virtual_folder(
    safe: &mut UnlockedSafe,
    parent_id: Option<String>,
    name: &str,
    mirror_path: Option<&Path>,
) -> Result<(SafeEntry, SafeAnchor)> {
    let clean = sanitize_entry_name(name)?;
    if safe.manifest.entries.iter().any(|e| {
        e.kind == SafeEntryKind::Folder
            && e.parent_id == parent_id
            && e.name.eq_ignore_ascii_case(&clean)
    }) {
        return Err(ServiceError::Export(format!(
            "Folder '{clean}' already exists here."
        )));
    }
    let now = unix_now();
    let entry = SafeEntry {
        id: Uuid::new_v4().to_string(),
        parent_id,
        kind: SafeEntryKind::Folder,
        name: clean,
        content_type: "inode/directory".into(),
        category: "folder".into(),
        plain_size: 0,
        stored_size: 0,
        chunk_count: 0,
        chunk_size: 0,
        sha256_hex: String::new(),
        blob_name: None,
        created_at_unix: now,
        modified_at_unix: now,
        no_copy: false,
        notes: String::new(),
    };
    safe.manifest.entries.push(entry.clone());
    safe.manifest.manifest_seq += 1;
    safe.manifest.updated_at_unix = now;
    safe.manifest_sha256 = seal_and_write_manifest(
        &safe.root_dir,
        &safe.safe_id,
        &safe.smk,
        &safe.manifest,
        safe.signing_keypair.as_ref(),
    )?;
    if let Some(mp) = mirror_path {
        let _ = sync_mirror_dir(&safe.root_dir, mp);
    }
    Ok((entry, safe.to_anchor()))
}

pub fn rename_safe_entry(
    safe: &mut UnlockedSafe,
    entry_id: &str,
    new_name: &str,
    mirror_path: Option<&Path>,
) -> Result<SafeAnchor> {
    let clean = sanitize_entry_name(new_name)?;
    let entry = safe
        .manifest
        .entries
        .iter_mut()
        .find(|e| e.id == entry_id)
        .ok_or_else(|| ServiceError::Export("Safe entry not found.".into()))?;
    entry.name = clean;
    entry.modified_at_unix = unix_now();
    safe.manifest.manifest_seq += 1;
    safe.manifest.updated_at_unix = unix_now();
    safe.manifest_sha256 = seal_and_write_manifest(
        &safe.root_dir,
        &safe.safe_id,
        &safe.smk,
        &safe.manifest,
        safe.signing_keypair.as_ref(),
    )?;
    if let Some(mp) = mirror_path {
        let _ = sync_mirror_dir(&safe.root_dir, mp);
    }
    Ok(safe.to_anchor())
}

pub fn set_entry_no_copy(
    safe: &mut UnlockedSafe,
    entry_id: &str,
    no_copy: bool,
    mirror_path: Option<&Path>,
) -> Result<SafeAnchor> {
    let entry = safe
        .manifest
        .entries
        .iter_mut()
        .find(|e| e.id == entry_id)
        .ok_or_else(|| ServiceError::Export("Safe entry not found.".into()))?;
    entry.no_copy = no_copy;
    safe.manifest.manifest_seq += 1;
    safe.manifest.updated_at_unix = unix_now();
    safe.manifest_sha256 = seal_and_write_manifest(
        &safe.root_dir,
        &safe.safe_id,
        &safe.smk,
        &safe.manifest,
        safe.signing_keypair.as_ref(),
    )?;
    if let Some(mp) = mirror_path {
        let _ = sync_mirror_dir(&safe.root_dir, mp);
    }
    Ok(safe.to_anchor())
}

pub fn delete_safe_entries(
    safe: &mut UnlockedSafe,
    entry_ids: &[String],
    mirror_path: Option<&Path>,
) -> Result<(usize, SafeAnchor)> {
    let doomed = collect_descendants(safe, entry_ids);
    let doomed_ids: HashSet<String> = doomed.iter().map(|e| e.id.clone()).collect();
    let mut removed_blobs = 0usize;
    for e in &doomed {
        if let Some(ref b) = e.blob_name {
            let p = safe.root_dir.join(SAFE_BLOBS_DIR).join(b);
            if p.exists() {
                let _ = fs::remove_file(&p);
                removed_blobs += 1;
            }
            if let Some(mp) = mirror_path {
                let mp_blob = mp.join(SAFE_BLOBS_DIR).join(b);
                if mp_blob.exists() {
                    let _ = fs::remove_file(&mp_blob);
                }
            }
        }
    }
    safe.manifest
        .entries
        .retain(|e| !doomed_ids.contains(&e.id));
    safe.manifest.manifest_seq += 1;
    safe.manifest.updated_at_unix = unix_now();
    safe.manifest_sha256 = seal_and_write_manifest(
        &safe.root_dir,
        &safe.safe_id,
        &safe.smk,
        &safe.manifest,
        safe.signing_keypair.as_ref(),
    )?;
    if let Some(mp) = mirror_path {
        let _ = sync_mirror_dir(&safe.root_dir, mp);
        let expected_blobs: HashSet<String> = safe
            .manifest
            .entries
            .iter()
            .filter_map(|e| e.blob_name.clone())
            .collect();
        let _ = prune_mirror_stale_blobs(&safe.root_dir, mp, &expected_blobs);
    }
    Ok((removed_blobs, safe.to_anchor()))
}

/// Verifies Safe integrity (header, manifest rollback anchor, missing blobs, injected extra files,
/// and optional deep AEAD check across every chunk).
pub fn verify_safe_integrity(
    safe: &UnlockedSafe,
    anchor: Option<&SafeAnchor>,
    deep_chunk_check: bool,
) -> SafeIntegrityReport {
    let mut report = SafeIntegrityReport {
        safe_id: safe.safe_id.clone(),
        ok: true,
        manifest_seq: safe.manifest.manifest_seq,
        checked_at_unix: unix_now(),
        ..Default::default()
    };

    if let Some(anc) = anchor
        && anc.safe_id == safe.safe_id
    {
        if safe.manifest.manifest_seq < anc.manifest_seq {
            report.anchor_rollback_detected = true;
            report.ok = false;
        }
        if safe.manifest.manifest_seq == anc.manifest_seq
            && safe.manifest_sha256 != anc.manifest_sha256
        {
            report.manifest_hash_mismatch = true;
            report.ok = false;
        }
    }

    let mut expected_blobs = HashSet::new();
    for entry in &safe.manifest.entries {
        if entry.kind != SafeEntryKind::File {
            continue;
        }
        report.checked_entries += 1;
        let Some(ref blob_name) = entry.blob_name else {
            report.missing_blobs.push(entry.name.clone());
            report.ok = false;
            continue;
        };
        expected_blobs.insert(blob_name.clone());
        let p = safe.root_dir.join(SAFE_BLOBS_DIR).join(blob_name);
        if !p.is_file() {
            report
                .missing_blobs
                .push(format!("{} ({blob_name})", entry.name));
            report.ok = false;
            continue;
        }
        let min_len = (NKFILE2_HEADER_LEN as u64)
            .saturating_add(entry.plain_size)
            .saturating_add(entry.chunk_count.saturating_mul(NKFILE2_TAG_LEN as u64));
        let meta_len = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        if meta_len < min_len {
            report
                .corrupted_blobs
                .push(format!("{} (truncated)", entry.name));
            report.ok = false;
            continue;
        }
        if deep_chunk_check {
            let mut ok = true;
            if let Ok(mut f) = File::open(&p) {
                let mut hdr_buf = [0u8; NKFILE2_HEADER_LEN];
                if f.read_exact(&mut hdr_buf).is_ok()
                    && let Ok(hdr) = NkFile2Header::decode(&hdr_buf)
                    && let Ok(fk) = derive_safe_file_key(&safe.smk, &safe.safe_id, &entry.id)
                {
                    let mut hasher = Sha256::new();
                    for idx in 0..hdr.total_chunks() {
                        let Some(ct_len) = hdr.chunk_cipher_len(idx) else {
                            ok = false;
                            break;
                        };
                        let mut ct_buf = vec![0u8; ct_len];
                        if f.read_exact(&mut ct_buf).is_err() {
                            ok = false;
                            break;
                        }
                        match open_nkfile2_chunk(&fk, &hdr, &safe.safe_id, &entry.id, idx, &ct_buf)
                        {
                            Ok(pt) => hasher.update(&pt),
                            Err(_) => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if ok
                        && !entry.sha256_hex.is_empty()
                        && hex::encode(hasher.finalize()) != entry.sha256_hex
                    {
                        ok = false;
                    }
                } else {
                    ok = false;
                }
            } else {
                ok = false;
            }
            if !ok {
                report.corrupted_blobs.push(entry.name.clone());
                report.ok = false;
            }
        }
    }

    if let Ok(rd) = fs::read_dir(safe.root_dir.join(SAFE_BLOBS_DIR)) {
        for item in rd.flatten() {
            let name = item.file_name().to_string_lossy().to_string();
            if !expected_blobs.contains(&name) {
                report.unexpected_files.push(name);
                report.ok = false;
            }
        }
    }

    report
}

fn normalize_mirror_path(path: &Path) -> PathBuf {
    let raw = if path.exists() {
        fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    } else if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
        fs::canonicalize(parent)
            .map(|p| p.join(name))
            .unwrap_or_else(|_| path.to_path_buf())
    } else {
        path.to_path_buf()
    };
    #[cfg(windows)]
    {
        let s = raw.to_string_lossy().to_ascii_lowercase();
        let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s).trim_end_matches('\\');
        PathBuf::from(stripped)
    }
    #[cfg(not(windows))]
    {
        raw
    }
}

fn ensure_disjoint_mirror_dirs(primary_root: &Path, mirror_root: &Path) -> Result<()> {
    let p = normalize_mirror_path(primary_root);
    let m = normalize_mirror_path(mirror_root);
    if p == m || m.starts_with(&p) || p.starts_with(&m) {
        return Err(ServiceError::Export(
            "Mirror folder must be separate from (and not nested inside) the primary Safe folder."
                .into(),
        ));
    }
    Ok(())
}

fn file_sha256_hex(path: &Path) -> Result<String> {
    let mut reader = BufReader::new(File::open(long_path(path))?);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn files_differ_sha256(src: &Path, dst: &Path) -> bool {
    let Ok(sm) = fs::metadata(long_path(src)) else {
        return false;
    };
    let Ok(dm) = fs::metadata(long_path(dst)) else {
        return true;
    };
    if sm.len() != dm.len() {
        return true;
    }
    match (file_sha256_hex(src), file_sha256_hex(dst)) {
        (Ok(a), Ok(b)) => a != b,
        _ => true,
    }
}

fn copy_file_atomic(src: &Path, dst: &Path) -> Result<()> {
    let parent = dst.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(long_path(parent))?;
    let tmp = parent.join(format!(".nkmir_{}.tmp", Uuid::new_v4()));
    let copy_res = (|| -> Result<()> {
        let mut reader = BufReader::new(File::open(long_path(src))?);
        let mut writer = BufWriter::new(
            OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(long_path(&tmp))?,
        );
        std::io::copy(&mut reader, &mut writer)?;
        writer.flush()?;
        writer.get_ref().sync_all()?;
        Ok(())
    })();
    if let Err(err) = copy_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    replace_file_safely(&tmp, dst)?;
    let _ = restrict_file_to_owner(dst);
    Ok(())
}

/// Syncs encrypted header, manifest, and missing/changed `.nkblob` files to a Shadow Mirror folder
/// using canonical disjoint-path checks, streaming SHA-256 comparison, and atomic temp-rename writes.
pub fn sync_mirror_dir(primary_root: &Path, mirror_root: &Path) -> Result<usize> {
    ensure_disjoint_mirror_dirs(primary_root, mirror_root)?;
    fs::create_dir_all(mirror_root.join(SAFE_BLOBS_DIR))?;
    let mut synced = 0usize;

    for meta_file in [SAFE_HEADER_FILE, SAFE_MANIFEST_FILE] {
        let src = primary_root.join(meta_file);
        if src.is_file() {
            let dst = mirror_root.join(meta_file);
            if files_differ_sha256(&src, &dst) {
                copy_file_atomic(&src, &dst)?;
                synced += 1;
            }
        }
    }

    let primary_blobs = primary_root.join(SAFE_BLOBS_DIR);
    if primary_blobs.is_dir() {
        for item in fs::read_dir(&primary_blobs)? {
            let item = item?;
            let src = item.path();
            if !src.is_file() {
                continue;
            }
            let dst = mirror_root.join(SAFE_BLOBS_DIR).join(item.file_name());
            if files_differ_sha256(&src, &dst) {
                copy_file_atomic(&src, &dst)?;
                synced += 1;
            }
        }
    }
    Ok(synced)
}

/// Removes `.nkblob` files from `mirror_root/blobs/` that are no longer listed in the
/// decrypted `SafeManifest` (only called after an authorized `delete_safe_entries` commit).
pub fn prune_mirror_stale_blobs(
    primary_root: &Path,
    mirror_root: &Path,
    expected_blobs: &HashSet<String>,
) -> usize {
    if ensure_disjoint_mirror_dirs(primary_root, mirror_root).is_err() {
        return 0;
    }
    let mirror_blobs = mirror_root.join(SAFE_BLOBS_DIR);
    let Ok(rd) = fs::read_dir(&mirror_blobs) else {
        return 0;
    };
    let mut pruned = 0usize;
    for item in rd.flatten() {
        let name = item.file_name().to_string_lossy().to_string();
        if name.ends_with(".nkblob") && !expected_blobs.contains(&name) {
            let p = item.path();
            if p.is_file() && fs::remove_file(&p).is_ok() {
                pruned += 1;
            }
        }
    }
    pruned
}

/// Restores missing or in-place corrupted encrypted blobs (and header/manifest when missing or
/// mismatched against the expected Vault anchor SHA-256) from a Shadow Mirror.
/// When `allowed_blobs` is `Some`, only blobs listed in the verified manifest are restored so
/// deleted/orphan mirror blobs are never resurrected as unexpected files.
pub fn restore_from_mirror_dir_checked(
    primary_root: &Path,
    mirror_root: &Path,
    expected_manifest_sha256: Option<&str>,
    allowed_blobs: Option<&HashSet<String>>,
) -> Result<usize> {
    if !mirror_root.is_dir() {
        return Err(ServiceError::Export(
            "Shadow Mirror folder is not accessible.".into(),
        ));
    }
    ensure_disjoint_mirror_dirs(primary_root, mirror_root)?;
    fs::create_dir_all(primary_root.join(SAFE_BLOBS_DIR))?;
    let mut restored = 0usize;

    let hdr_src = mirror_root.join(SAFE_HEADER_FILE);
    let hdr_dst = primary_root.join(SAFE_HEADER_FILE);
    if hdr_src.is_file() && (!hdr_dst.is_file() || files_differ_sha256(&hdr_src, &hdr_dst)) {
        // Only overwrite an existing header when missing or invalid JSON so Auto-Heal never downgrades valid metadata.
        let should_restore_hdr = !hdr_dst.is_file() || read_safe_header(primary_root).is_err();
        if should_restore_hdr {
            copy_file_atomic(&hdr_src, &hdr_dst)?;
            restored += 1;
        }
    }

    let man_src = mirror_root.join(SAFE_MANIFEST_FILE);
    let man_dst = primary_root.join(SAFE_MANIFEST_FILE);
    if man_src.is_file() {
        let should_restore_man = if !man_dst.is_file() {
            true
        } else if let Some(expected_sha) = expected_manifest_sha256 {
            let primary_ok = file_sha256_hex(&man_dst)
                .map(|h| h == expected_sha)
                .unwrap_or(false);
            let mirror_ok = file_sha256_hex(&man_src)
                .map(|h| h == expected_sha)
                .unwrap_or(false);
            !primary_ok && mirror_ok
        } else {
            false
        };
        if should_restore_man {
            copy_file_atomic(&man_src, &man_dst)?;
            restored += 1;
        }
    }

    let mirror_blobs = mirror_root.join(SAFE_BLOBS_DIR);
    if mirror_blobs.is_dir() {
        for item in fs::read_dir(&mirror_blobs)? {
            let item = item?;
            let src = item.path();
            if !src.is_file() {
                continue;
            }
            let name = item.file_name().to_string_lossy().to_string();
            if let Some(allowed) = allowed_blobs
                && !allowed.contains(&name)
            {
                continue;
            }
            let dst = primary_root.join(SAFE_BLOBS_DIR).join(item.file_name());
            if files_differ_sha256(&src, &dst) {
                copy_file_atomic(&src, &dst)?;
                restored += 1;
            }
        }
    }
    Ok(restored)
}

/// Restores missing or corrupted encrypted blobs (and missing header/manifest) from a Shadow Mirror.
pub fn restore_from_mirror_dir(primary_root: &Path, mirror_root: &Path) -> Result<usize> {
    restore_from_mirror_dir_checked(primary_root, mirror_root, None, None)
}

// ---------- Ephemeral 256-bit Preview Token Registry ----------

#[derive(Debug, Clone)]
pub struct PreviewTokenMeta {
    pub safe_id: String,
    pub entry_id: String,
    pub content_type: String,
    pub plain_size: u64,
    pub no_copy: bool,
}

#[derive(Clone, Default)]
pub struct PreviewTokenManager {
    tokens: Arc<Mutex<HashMap<String, (PreviewTokenMeta, i64)>>>,
}

const PREVIEW_TOKEN_TTL_SECS: i64 = 600;

impl PreviewTokenManager {
    pub fn issue(&self, meta: PreviewTokenMeta) -> Result<String> {
        let bytes = random_bytes::<32>()?;
        let token = hex::encode(bytes);
        let now = unix_now();
        let mut guard = self
            .tokens
            .lock()
            .map_err(|_| ServiceError::Export("preview token mutex poisoned".into()))?;
        guard.retain(|_, (_, exp)| *exp > now);
        guard.insert(token.clone(), (meta, now + PREVIEW_TOKEN_TTL_SECS));
        Ok(token)
    }

    pub fn lookup(&self, token: &str) -> Option<PreviewTokenMeta> {
        let now = unix_now();
        let mut guard = self.tokens.lock().ok()?;
        let (meta, exp) = guard.get(token)?;
        if *exp <= now {
            guard.remove(token);
            return None;
        }
        Some(meta.clone())
    }

    pub fn revoke_token(&self, token: &str) {
        if let Ok(mut guard) = self.tokens.lock() {
            guard.remove(token);
        }
    }

    pub fn revoke_safe(&self, safe_id: &str) {
        if let Ok(mut guard) = self.tokens.lock() {
            guard.retain(|_, (v, _)| v.safe_id != safe_id);
        }
    }

    pub fn revoke_all(&self) {
        if let Ok(mut guard) = self.tokens.lock() {
            guard.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn dual_lock_create_encrypt_range_verify_shred_export_and_rollback() {
        let safe_dir = TempDir::new().unwrap();
        let src_dir = TempDir::new().unwrap();
        let export_dir = TempDir::new().unwrap();
        let mirror_dir = TempDir::new().unwrap();

        let kem = HybridKemKeypair::generate();
        let sig = HybridSigningKeypair::generate();

        // Create Dual-Lock Safe
        let mut safe = create_safe(
            safe_dir.path(),
            "My Safe",
            "SuperStrongSafe#2026",
            SafeProtectionMode::DualLock,
            true,
            Some(&kem),
            Some(&sig),
        )
        .unwrap();

        // Create sample nested folder with a .key file and binary payload
        let sub = src_dir.path().join("certs");
        fs::create_dir_all(&sub).unwrap();
        let key_file = sub.join("server.key");
        let payload =
            b"-----BEGIN PRIVATE KEY-----\nSECRET-MATERIAL-0123456789\n-----END PRIVATE KEY-----\n";
        fs::write(&key_file, payload).unwrap();

        let cancel = AtomicBool::new(false);
        let enc_res = encrypt_paths_into_safe(
            &mut safe,
            None,
            &[src_dir.path().to_path_buf()],
            SourceDeleteMode::MultiPassShred,
            &[],
            Some(mirror_dir.path()),
            true,
            "op-1",
            &cancel,
            |_| {},
        )
        .unwrap();
        assert_eq!(enc_res.added_files, 1);
        assert_eq!(enc_res.deleted_sources, 1);
        assert!(!key_file.exists(), "verified .key file should be shredded");

        // Zero real filename leaked on disk
        let blob_names: Vec<String> = fs::read_dir(safe_dir.path().join(SAFE_BLOBS_DIR))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(blob_names.len(), 1);
        assert!(!blob_names[0].contains("server"));

        let file_entry = safe
            .manifest
            .entries
            .iter()
            .find(|e| e.kind == SafeEntryKind::File)
            .unwrap()
            .clone();

        // Random-access Range read
        let slice = read_entry_range(&safe, &file_entry.id, 10, 29).unwrap();
        assert_eq!(&slice[..], &payload[10..30]);

        // Deep integrity check passes
        let rep = verify_safe_integrity(&safe, Some(&enc_res.anchor), true);
        assert!(rep.ok);

        // Wrong password fails
        assert!(
            unlock_safe(
                safe_dir.path(),
                "WrongPassword!",
                Some(&kem),
                Some(&sig),
                None
            )
            .is_err()
        );

        // Export to custom folder matches bytes & SHA-256
        let exp = export_safe_entries(
            &safe,
            std::slice::from_ref(&file_entry.id),
            export_dir.path(),
            ExportCollisionPolicy::Rename,
            "op-2",
            &cancel,
            |_| {},
        )
        .unwrap();
        assert_eq!(exp.exported_files, 1);
        let restored = export_dir
            .path()
            .join(src_dir.path().file_name().unwrap())
            .join("certs")
            .join("server.key");
        assert_eq!(fs::read(&restored).unwrap(), payload);

        // Delete blob from primary -> integrity detects missing -> mirror restores cleanly
        let blob_path = safe.blob_path(&file_entry).unwrap();
        fs::remove_file(&blob_path).unwrap();
        let bad_rep = verify_safe_integrity(&safe, Some(&enc_res.anchor), false);
        assert!(!bad_rep.ok);
        assert_eq!(bad_rep.missing_blobs.len(), 1);

        assert!(restore_from_mirror_dir(safe_dir.path(), mirror_dir.path()).unwrap() >= 1);
        assert!(verify_safe_integrity(&safe, Some(&enc_res.anchor), true).ok);
    }

    #[test]
    fn portable_safe_opens_without_vault_pq_keys_and_blocks_traversal_names() {
        assert!(sanitize_entry_name("../evil.txt").is_err());
        assert!(sanitize_entry_name("CON.txt").is_err());

        let safe_dir = TempDir::new().unwrap();
        let safe = create_safe(
            safe_dir.path(),
            "Travel USB",
            "PortablePass#99",
            SafeProtectionMode::PortablePassword,
            false,
            None,
            None,
        )
        .unwrap();
        drop(safe);

        let (reopened, warn) =
            unlock_safe(safe_dir.path(), "PortablePass#99", None, None, None).unwrap();
        assert!(warn.is_none());
        assert_eq!(reopened.header.label, "Travel USB");
    }

    #[test]
    fn mirror_heals_same_size_corruption_blocks_nested_mirror_and_enforces_disk_preflight() {
        let safe_dir = TempDir::new().unwrap();
        let mirror_dir = TempDir::new().unwrap();
        let src_dir = TempDir::new().unwrap();
        let nested_mirror = safe_dir.path().join("mirror_inside");

        // Disjoint mirror check blocks same folder and nested subfolder
        assert!(sync_mirror_dir(safe_dir.path(), safe_dir.path()).is_err());
        assert!(sync_mirror_dir(safe_dir.path(), &nested_mirror).is_err());

        // Disk space preflight enforces 1.05x + 16 MiB
        let req = required_disk_bytes(100 * 1024 * 1024);
        assert!(req >= 121 * 1024 * 1024);
        assert!(check_disk_space_preflight(req, Some(req - 1), "D:\\").is_err());
        assert!(check_disk_space_preflight(req, Some(req), "D:\\").is_ok());

        let mut safe = create_safe(
            safe_dir.path(),
            "Mirror Test",
            "MirrorPass#2026",
            SafeProtectionMode::PortablePassword,
            false,
            None,
            None,
        )
        .unwrap();
        let doc = src_dir.path().join("secret.txt");
        fs::write(&doc, b"mirror-verified-payload-123456").unwrap();

        let cancel = AtomicBool::new(false);
        let enc = encrypt_paths_into_safe(
            &mut safe,
            None,
            &[doc],
            SourceDeleteMode::Keep,
            &[],
            Some(mirror_dir.path()),
            false,
            "op-m",
            &cancel,
            |_| {},
        )
        .unwrap();
        assert!(enc.mirror_synced >= 2);

        let entry = safe
            .manifest
            .entries
            .iter()
            .find(|e| e.kind == SafeEntryKind::File)
            .unwrap()
            .clone();
        let blob_path = safe.blob_path(&entry).unwrap();

        // Corrupt 1 byte IN-PLACE (exact same file length!)
        let mut raw = fs::read(&blob_path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xFF;
        fs::write(&blob_path, &raw).unwrap();
        assert!(!verify_safe_integrity(&safe, Some(&enc.anchor), true).ok);

        // Auto-Heal detects SHA-256 mismatch even with identical size and restores cleanly!
        let restored = restore_from_mirror_dir_checked(
            safe_dir.path(),
            mirror_dir.path(),
            Some(&enc.anchor.manifest_sha256),
            None,
        )
        .unwrap();
        assert!(restored >= 1);
        assert!(verify_safe_integrity(&safe, Some(&enc.anchor), true).ok);

        // Deleted blob pruned from mirror cannot be resurrected as an unexpected file
        let blob_name = entry.blob_name.clone().unwrap();
        let mut stale_allowed = HashSet::new();
        stale_allowed.insert("other.nkblob".to_string());
        let pruned = prune_mirror_stale_blobs(safe_dir.path(), mirror_dir.path(), &stale_allowed);
        assert_eq!(pruned, 1);
        assert!(
            !mirror_dir
                .path()
                .join(SAFE_BLOBS_DIR)
                .join(blob_name)
                .exists()
        );
    }
}

#[cfg(test)]
mod phase5a_tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn header_pwd_aad_v3_is_length_prefixed_and_field_sensitive() {
        let a = header_pwd_aad_v3(
            1,
            SafeProtectionMode::DualLock,
            true,
            1_700_000_000,
            "{\"m\":32768}",
            Some("pq"),
            Some("ml"),
            Some("ed"),
        );
        let b = header_pwd_aad_v3(
            1,
            SafeProtectionMode::DualLock,
            true,
            1_700_000_000,
            "{\"m\":32768}",
            Some("pq"),
            Some("ml"),
            Some("ed"),
        );
        let c = header_pwd_aad_v3(
            1,
            SafeProtectionMode::DualLock,
            false,
            1_700_000_000,
            "{\"m\":32768}",
            Some("pq"),
            Some("ml"),
            Some("ed"),
        );
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn unlock_safe_strict_fails_closed_on_rollback_fork_and_no_copy_blocks_export() {
        let safe_dir = TempDir::new().unwrap();
        let src_dir = TempDir::new().unwrap();
        let out_dir = TempDir::new().unwrap();
        let sample = src_dir.path().join("secret.txt");
        fs::write(&sample, b"quantum-safe-payload").unwrap();

        let mut safe = create_safe(
            safe_dir.path(),
            "MobileSafe",
            "Str0ng#SafePass99",
            SafeProtectionMode::PortablePassword,
            false,
            None,
            None,
        )
        .unwrap();
        assert_eq!(safe.header.pwd_aad_version, 3);

        let cancel = AtomicBool::new(false);
        let enc = encrypt_paths_into_safe(
            &mut safe,
            None,
            &[sample],
            SourceDeleteMode::Keep,
            &[],
            None,
            true, // no_copy = true
            "op-1",
            &cancel,
            |_| {},
        )
        .unwrap();
        assert_eq!(enc.added_files, 1);
        let entry_id = safe.manifest.entries[0].id.clone();

        // Storage trait random-access read works identically to LocalFs.
        let storage = LocalFsSafeStorage::new(safe_dir.path());
        let slice = read_entry_range_with_storage(&storage, &safe, &entry_id, 8, 11).unwrap();
        assert_eq!(slice.as_slice(), b"safe");

        // Rust-level no_copy enforcement rejects export.
        assert!(
            export_safe_entries(
                &safe,
                &[entry_id],
                out_dir.path(),
                ExportCollisionPolicy::Rename,
                "exp-1",
                &cancel,
                |_| {},
            )
            .is_err()
        );

        // Matching anchor passes.
        assert!(
            unlock_safe_strict(
                safe_dir.path(),
                "Str0ng#SafePass99",
                None,
                None,
                Some(&enc.anchor),
                262_144,
            )
            .is_ok()
        );

        // Higher anchor seq triggers fail-closed rollback rejection.
        let mut rolled = enc.anchor.clone();
        rolled.manifest_seq += 5;
        assert!(
            unlock_safe_strict(
                safe_dir.path(),
                "Str0ng#SafePass99",
                None,
                None,
                Some(&rolled),
                262_144,
            )
            .is_err()
        );

        // Same seq with divergent SHA-256 triggers fail-closed fork rejection.
        let mut forked = enc.anchor;
        forked.manifest_sha256 = "0".repeat(64);
        assert!(
            unlock_safe_strict(
                safe_dir.path(),
                "Str0ng#SafePass99",
                None,
                None,
                Some(&forked),
                262_144,
            )
            .is_err()
        );

        // Tight mobile KDF cap rejects safe if header m_cost exceeds cap.
        assert!(
            unlock_safe_strict(safe_dir.path(), "Str0ng#SafePass99", None, None, None, 1024,)
                .is_err()
        );
    }
}
