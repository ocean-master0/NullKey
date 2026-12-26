//! On-demand official `llama.cpp` GPU AI Engine (`Spec 35`).
//!
//! Runs `llama-server.exe` strictly as a hardened local loopback child process:
//! - Portable custom root folder (`C:`, `D:`, or any drive):
//!   `<root>/.nullkey_ai_marker.json`
//!   `<root>/engine/llama-server.exe` (+ backend DLLs & `engine-manifest.json`)
//!   `<root>/models/<model-id>/<model>.gguf`
//!   `<root>/.staging/`
//! - Official pinned `ggml-org/llama.cpp` release (`b13718`) with hardcoded SHA-256 verification.
//! - Vulkan default (~29.7 MB — works on NVIDIA RTX, AMD Radeon, AND Intel Arc/Iris),
//!   CPU fallback (~26.5 MB), and optional CUDA 12.4 bundle for peak NVIDIA speed.
//! - Hardened runtime: `127.0.0.1:<ephemeral>`, fresh 256-bit Bearer key passed via a short-lived
//!   owner-only `--api-key-file` (deleted right after startup), `--no-webui`, Windows Job Object
//!   (`KILL_ON_JOB_CLOSE`), idle VRAM auto-unload, and instant kill on vault lock / exit.
//! - 1-click Clean Uninstall deletes `engine/`, `models/`, and `.staging/` safely after marker
//!   and drive-root/OS/vault-dir containment checks.

use std::fs::{self, File};
use std::io::{BufWriter, Read, Write};
use std::net::TcpListener;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use apm_core::fs_security::{replace_file_safely, restrict_file_to_owner};
use apm_crypto::memlock::random_bytes;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, RwLock};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;
use zip::ZipArchive;

use crate::error::{Result, ServiceError};
use crate::local_llm::{detect_system_gpu, validate_writable_dir};
use crate::sanitize::redact_sensitive;

pub const LLAMA_CPP_RELEASE_TAG: &str = "b13718";
pub const AI_MARKER_FILE: &str = ".nullkey_ai_marker.json";
pub const ENGINE_MANIFEST_FILE: &str = "engine-manifest.json";
pub const ENGINE_DIR_NAME: &str = "engine";
pub const MODELS_DIR_NAME: &str = "models";
pub const STAGING_DIR_NAME: &str = ".staging";
pub const DEFAULT_IDLE_UNLOAD_SECS: u64 = 5 * 60;
pub const APP_MARKER_ID: &str = "com.nullkey.vault";

pub const DEFAULT_LLAMA_MODEL_ID: &str = "qwen2.5-3b-instruct-q4";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum LlamaBackend {
    #[default]
    Auto,
    Vulkan,
    Cuda,
    Cpu,
}

impl LlamaBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Vulkan => "vulkan",
            Self::Cuda => "cuda",
            Self::Cpu => "cpu",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct EngineArchiveSpec {
    filename: &'static str,
    url: &'static str,
    sha256: &'static str,
    size_bytes: u64,
}

// Official pinned `ggml-org/llama.cpp` b13718 Windows x64 archives (verified via GitHub Releases API).
const VULKAN_ARCHIVE: EngineArchiveSpec = EngineArchiveSpec {
    filename: "llama-b13718-bin-win-vulkan-x64.zip",
    url: "https://github.com/ggml-org/llama.cpp/releases/download/b13718/llama-b13718-bin-win-vulkan-x64.zip",
    sha256: "5d23e70dfc05201518b05ec7d5b3f475c8a068febf9faf86e79d6d717597f5af",
    size_bytes: 31_191_918,
};

const CPU_ARCHIVE: EngineArchiveSpec = EngineArchiveSpec {
    filename: "llama-b13718-bin-win-cpu-x64.zip",
    url: "https://github.com/ggml-org/llama.cpp/releases/download/b13718/llama-b13718-bin-win-cpu-x64.zip",
    sha256: "ca89c205048e38ec40f2408b8b9d1b5092db20c12e1ad4c71596c2c6f96a5c78",
    size_bytes: 27_791_604,
};

const CUDA_ARCHIVE: EngineArchiveSpec = EngineArchiveSpec {
    filename: "llama-b13718-bin-win-cuda-12.4-x64.zip",
    url: "https://github.com/ggml-org/llama.cpp/releases/download/b13718/llama-b13718-bin-win-cuda-12.4-x64.zip",
    sha256: "bef620e2868ccc8826c800d74545df261291cd049a501afc9ce07708d61ca49e",
    size_bytes: 392_403_381,
};

const CUDART_ARCHIVE: EngineArchiveSpec = EngineArchiveSpec {
    filename: "cudart-llama-bin-win-cuda-12.4-x64.zip",
    url: "https://github.com/ggml-org/llama.cpp/releases/download/b13718/cudart-llama-bin-win-cuda-12.4-x64.zip",
    sha256: "8c79a9b226de4b3cacfd1f83d24f962d0773be79f1e7b75c6af4ded7e32ae1d6",
    size_bytes: 391_443_627,
};

fn archives_for_backend(backend: LlamaBackend) -> Vec<EngineArchiveSpec> {
    match backend {
        LlamaBackend::Auto | LlamaBackend::Vulkan => vec![VULKAN_ARCHIVE],
        LlamaBackend::Cpu => vec![CPU_ARCHIVE],
        LlamaBackend::Cuda => vec![CUDA_ARCHIVE, CUDART_ARCHIVE],
    }
}

#[derive(Debug, Clone)]
pub struct LlamaModelSpec {
    pub id: &'static str,
    pub display_name: &'static str,
    pub description: &'static str,
    pub gguf_filename: &'static str,
    pub url: &'static str,
    pub sha256: &'static str,
    pub size_bytes: u64,
    pub estimated_vram_mb: u64,
    pub recommended: bool,
}

impl LlamaModelSpec {
    pub fn model_subdir(&self, root_dir: &Path) -> PathBuf {
        root_dir.join(MODELS_DIR_NAME).join(self.id)
    }

    pub fn gguf_path(&self, root_dir: &Path) -> PathBuf {
        self.model_subdir(root_dir).join(self.gguf_filename)
    }

    pub fn is_installed(&self, root_dir: &Path) -> bool {
        self.gguf_path(root_dir).is_file()
    }

    pub fn to_view(&self, root_dir: &Path) -> LlamaModelSpecView {
        LlamaModelSpecView {
            id: self.id.to_string(),
            display_name: self.display_name.to_string(),
            description: self.description.to_string(),
            gguf_filename: self.gguf_filename.to_string(),
            size_bytes: self.size_bytes,
            estimated_vram_mb: self.estimated_vram_mb,
            recommended: self.recommended,
            installed: self.is_installed(root_dir),
        }
    }
}

// Verified official GGUF digests from Hugging Face API.
pub const LLAMA_MODEL_CATALOG: &[LlamaModelSpec] = &[
    LlamaModelSpec {
        id: DEFAULT_LLAMA_MODEL_ID,
        display_name: "Qwen 2.5 3B Instruct (Q4_K_M)",
        description: "Recommended for 4 GB VRAM (RTX 2050) — sharp Hinglish, English, security Q&A & note rewriting.",
        gguf_filename: "qwen2.5-3b-instruct-q4_k_m.gguf",
        url: "https://huggingface.co/Qwen/Qwen2.5-3B-Instruct-GGUF/resolve/main/qwen2.5-3b-instruct-q4_k_m.gguf",
        sha256: "626b4a6678b86442240e33df819e00132d3ba7dddfe1cdc4fbb18e0a9615c62d",
        size_bytes: 2_104_932_768,
        estimated_vram_mb: 2_650,
        recommended: true,
    },
    LlamaModelSpec {
        id: "llama-3.2-3b-instruct-q4",
        display_name: "Llama 3.2 3B Instruct (Q4_K_M)",
        description: "Crisp English explanations, concise summaries, and high-quality Secure Note polishing.",
        gguf_filename: "Llama-3.2-3B-Instruct-Q4_K_M.gguf",
        url: "https://huggingface.co/bartowski/Llama-3.2-3B-Instruct-GGUF/resolve/main/Llama-3.2-3B-Instruct-Q4_K_M.gguf",
        sha256: "6c1a2b41161032677be168d354123594c0e6e67d2b9227c84f296ad037c728ff",
        size_bytes: 2_019_377_696,
        estimated_vram_mb: 2_700,
        recommended: false,
    },
    LlamaModelSpec {
        id: "gemma-3-1b-it-q4",
        display_name: "Google Gemma 3 1B Instruct (Q4_K_M)",
        description: "Fast lightweight GPU/CPU option — reuses existing downloaded Gemma 3 1B file.",
        gguf_filename: "gemma-3-1b-it-Q4_K_M.gguf",
        url: "https://huggingface.co/unsloth/gemma-3-1b-it-GGUF/resolve/main/gemma-3-1b-it-Q4_K_M.gguf",
        sha256: "8270790f3ab69fdfe860b7b64008d9a19986d8df7e407bb018184caa08798ebd",
        size_bytes: 806_058_272,
        estimated_vram_mb: 1_200,
        recommended: false,
    },
    LlamaModelSpec {
        id: "gemma-3-270m-it-q4",
        display_name: "Google Gemma 3 270M Instruct (Q4_K_M)",
        description: "Ultra-lightweight model for low-RAM systems.",
        gguf_filename: "gemma-3-270m-it-Q4_K_M.gguf",
        url: "https://huggingface.co/unsloth/gemma-3-270m-it-GGUF/resolve/main/gemma-3-270m-it-Q4_K_M.gguf",
        sha256: "b1baabd6b729e4041822220d3e648e00d99cac5df86b10dffb77bcccf0688e39",
        size_bytes: 253_115_424,
        estimated_vram_mb: 420,
        recommended: false,
    },
];

pub fn find_llama_model_spec(model_id: &str) -> Option<&'static LlamaModelSpec> {
    LLAMA_MODEL_CATALOG.iter().find(|m| m.id == model_id)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlamaModelSpecView {
    pub id: String,
    pub display_name: String,
    pub description: String,
    pub gguf_filename: String,
    pub size_bytes: u64,
    pub estimated_vram_mb: u64,
    pub recommended: bool,
    pub installed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineProgress {
    pub stage: String,
    pub label: String,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub percent: f32,
    pub speed_mbps: f64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiMarker {
    pub app_id: String,
    pub schema_version: u32,
    pub created_at_unix: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineManifest {
    pub release_tag: String,
    pub backend: LlamaBackend,
    pub installed_at_unix: i64,
    pub archive_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlamaEngineStatus {
    pub root_dir: String,
    pub engine_installed: bool,
    pub engine_version: Option<String>,
    pub installed_backend: Option<LlamaBackend>,
    pub backend_preference: LlamaBackend,
    pub selected_model_id: String,
    pub selected_model_name: String,
    pub selected_model_installed: bool,
    pub running: bool,
    pub installing: bool,
    pub disk_used_bytes: u64,
    pub engine_bytes: u64,
    pub models_bytes: u64,
    pub gpu_detected: bool,
    pub gpu_name: Option<String>,
    pub gpu_vram_mb: Option<u64>,
    pub last_error: Option<String>,
    pub idle_unload_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanUninstallReport {
    pub root_dir: String,
    pub removed_bytes: u64,
    pub engine_removed: bool,
    pub models_removed: bool,
    pub root_removed: bool,
    pub remaining_errors: Vec<String>,
}

#[derive(Debug, Clone)]
struct LlamaEngineConfig {
    root_dir: PathBuf,
    backend_preference: LlamaBackend,
    selected_model_id: String,
    idle_unload_secs: u64,
}

#[cfg(windows)]
struct WinJobObject(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
#[allow(unsafe_code)]
// SAFETY: Windows Job Object handles are kernel objects safe to move/drop across threads.
unsafe impl Send for WinJobObject {}
#[cfg(windows)]
#[allow(unsafe_code)]
// SAFETY: Handle is never mutated after construction except in Drop.
unsafe impl Sync for WinJobObject {}

#[cfg(windows)]
impl WinJobObject {
    fn create_kill_on_close() -> Option<Self> {
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };
        #[allow(unsafe_code)]
        // SAFETY: Standard Win32 Job Object creation with zeroed struct and correct struct size.
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return None;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&info).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                windows_sys::Win32::Foundation::CloseHandle(job);
                return None;
            }
            Some(Self(job))
        }
    }

    fn assign_child(&self, child: &Child) {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        #[allow(unsafe_code)]
        // SAFETY: Both `self.0` and `child.as_raw_handle()` are valid open kernel handles.
        unsafe {
            let _ = AssignProcessToJobObject(self.0, child.as_raw_handle());
        }
    }
}

#[cfg(windows)]
impl Drop for WinJobObject {
    fn drop(&mut self) {
        #[allow(unsafe_code)]
        // SAFETY: Handle created by `CreateJobObjectW` and owned exclusively by `Self`.
        unsafe {
            if !self.0.is_null() {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

struct RunningLlamaServer {
    child: Child,
    #[cfg(windows)]
    _job: Option<WinJobObject>,
    port: u16,
    api_key: Zeroizing<String>,
    model_id: String,
    root_dir: PathBuf,
    backend: LlamaBackend,
    last_used: Instant,
}

impl RunningLlamaServer {
    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for RunningLlamaServer {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct LlamaEngineService {
    config: RwLock<LlamaEngineConfig>,
    server: Mutex<Option<RunningLlamaServer>>,
    install_cancel: Mutex<Option<CancellationToken>>,
    installing: AtomicBool,
    lock_epoch: AtomicU64,
    last_error: RwLock<Option<String>>,
    http: Client,
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn dir_size_bytes(path: &Path) -> u64 {
    if !path.is_dir() {
        return 0;
    }
    let mut total = 0u64;
    if let Ok(rd) = fs::read_dir(path) {
        for item in rd.flatten() {
            let p = item.path();
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.file_type().is_symlink() {
                    continue;
                }
                if meta.is_file() {
                    total = total.saturating_add(meta.len());
                } else if meta.is_dir() {
                    total = total.saturating_add(dir_size_bytes(&p));
                }
            }
        }
    }
    total
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn normalized_lower_path(path: &Path) -> String {
    let lex = lexical_normalize(path);
    // Canonicalize the nearest existing ancestor so non-existent child paths resolve
    // Windows 8.3 short names (e.g. `RUNNER~1` -> `runneradmin`) and junctions consistently.
    let resolved = if lex.exists() {
        fs::canonicalize(&lex).unwrap_or(lex)
    } else {
        let mut tail = Vec::new();
        let mut cur = lex.as_path();
        while !cur.exists() {
            let Some(name) = cur.file_name() else {
                break;
            };
            tail.push(name.to_os_string());
            let Some(parent) = cur.parent() else {
                break;
            };
            cur = parent;
        }
        let mut base = if cur.exists() {
            fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf())
        } else {
            cur.to_path_buf()
        };
        for seg in tail.into_iter().rev() {
            base.push(seg);
        }
        base
    };
    let s = resolved.to_string_lossy().replace('/', "\\").to_lowercase();
    s.strip_prefix(r"\\?\")
        .unwrap_or(&s)
        .trim_end_matches('\\')
        .to_string()
}

fn is_path_within(child: &str, parent: &str) -> bool {
    if child == parent {
        return true;
    }
    child
        .strip_prefix(parent)
        .is_some_and(|rest| rest.starts_with('\\'))
}

fn is_forbidden_root_dir(dir: &Path, vault_protected_dirs: &[PathBuf]) -> bool {
    let clean = normalized_lower_path(dir);

    // Never allow drive roots like `c:` or `d:`, UNC share roots, or `/`.
    if clean.is_empty() || clean == "\\" || clean == "/" {
        return true;
    }
    #[cfg(windows)]
    {
        if clean.len() == 2 && clean.as_bytes()[1] == b':' {
            return true;
        }
        if clean.starts_with(r"\\") {
            return true;
        }
        for sys in [
            r"c:\windows",
            r"c:\program files",
            r"c:\program files (x86)",
            r"c:\programdata",
        ] {
            if is_path_within(&clean, sys) {
                return true;
            }
        }
        // Block `C:\Users` itself and `%USERPROFILE%` root, while allowing dedicated subfolders
        // like `C:\Users\Alice\NullKeyAI` (and CI `TempDir` paths inside `AppData\Local\Temp`).
        if clean == r"c:\users" {
            return true;
        }
        if let Ok(prof) = std::env::var("USERPROFILE") {
            let p_clean = normalized_lower_path(Path::new(&prof));
            if clean == p_clean {
                return true;
            }
        }
    }

    for prot in vault_protected_dirs {
        let p_clean = normalized_lower_path(prot);
        if !p_clean.is_empty()
            && (is_path_within(&clean, &p_clean) || is_path_within(&p_clean, &clean))
        {
            return true;
        }
    }
    false
}

fn is_symlink_or_reparse(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

fn write_marker(root_dir: &Path) -> Result<()> {
    let marker = AiMarker {
        app_id: APP_MARKER_ID.to_string(),
        schema_version: 1,
        created_at_unix: unix_now(),
    };
    let json = serde_json::to_vec_pretty(&marker)
        .map_err(|e| ServiceError::Ai(format!("Marker encode error: {e}")))?;
    let path = root_dir.join(AI_MARKER_FILE);
    fs::write(&path, json)?;
    Ok(())
}

fn verify_marker(root_dir: &Path) -> bool {
    if is_symlink_or_reparse(root_dir) {
        return false;
    }
    let path = root_dir.join(AI_MARKER_FILE);
    if is_symlink_or_reparse(&path) {
        return false;
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    serde_json::from_str::<AiMarker>(&raw).is_ok_and(|m| m.app_id == APP_MARKER_ID)
}

fn read_engine_manifest(root_dir: &Path) -> Option<EngineManifest> {
    let path = root_dir.join(ENGINE_DIR_NAME).join(ENGINE_MANIFEST_FILE);
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn server_binary_path(root_dir: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        root_dir.join(ENGINE_DIR_NAME).join("llama-server.exe")
    }
    #[cfg(not(windows))]
    {
        root_dir.join(ENGINE_DIR_NAME).join("llama-server")
    }
}

pub fn cleanup_staging(root_dir: &Path) {
    let staging = root_dir.join(STAGING_DIR_NAME);
    if staging.is_dir() {
        let _ = fs::remove_dir_all(&staging);
    }
}

/// Safe ZIP extractor with strict Zip-Slip, symlink, and decompression-bomb protections.
pub fn extract_engine_zip_safe(zip_path: &Path, dest_dir: &Path) -> Result<usize> {
    const MAX_ZIP_ENTRIES: usize = 256;
    const MAX_ENTRY_BYTES: u64 = 512 * 1024 * 1024;
    const MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

    fs::create_dir_all(dest_dir)?;
    let dest_canon = fs::canonicalize(dest_dir).unwrap_or_else(|_| dest_dir.to_path_buf());
    let file = File::open(zip_path)?;
    let mut archive = ZipArchive::new(file)
        .map_err(|e| ServiceError::Ai(format!("Corrupt engine zip archive: {e}")))?;
    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(ServiceError::Ai(
            "Archive contains too many entries; aborted for safety.".into(),
        ));
    }

    let mut extracted = 0usize;
    let mut total_written = 0u64;
    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| ServiceError::Ai(format!("Zip entry read error: {e}")))?;
        if entry.is_dir() {
            continue;
        }
        if entry.is_symlink() {
            return Err(ServiceError::Ai(
                "Blocked symlink entry inside downloaded zip archive.".into(),
            ));
        }
        if entry.size() > MAX_ENTRY_BYTES {
            return Err(ServiceError::Ai(
                "Archive entry exceeds safety size limit.".into(),
            ));
        }
        let Some(raw_path) = entry.enclosed_name() else {
            return Err(ServiceError::Ai(
                "Blocked unsafe path traversal entry inside downloaded zip.".into(),
            ));
        };
        if raw_path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
        {
            return Err(ServiceError::Ai(
                "Blocked parent/prefix path traversal entry inside zip.".into(),
            ));
        }

        // Flatten nested archive root directories so `llama-server.exe` + DLLs live directly inside `engine/`.
        let Some(file_name) = raw_path.file_name() else {
            continue;
        };
        let fname_lower = file_name.to_string_lossy().to_ascii_lowercase();
        if !fname_lower.ends_with(".exe")
            && !fname_lower.ends_with(".dll")
            && fname_lower != "llama-server"
        {
            continue;
        }

        let target = dest_canon.join(file_name);
        if !target.starts_with(&dest_canon) || is_symlink_or_reparse(&target) {
            return Err(ServiceError::Ai(
                "Blocked Zip-Slip or symlink escape outside engine directory.".into(),
            ));
        }

        let mut out = BufWriter::new(File::create(&target)?);
        let mut limited = (&mut entry).take(MAX_ENTRY_BYTES + 1);
        let copied = std::io::copy(&mut limited, &mut out)?;
        if copied > MAX_ENTRY_BYTES {
            drop(out);
            let _ = fs::remove_file(&target);
            return Err(ServiceError::Ai(
                "Decompressed archive entry exceeded safety limit.".into(),
            ));
        }
        total_written = total_written.saturating_add(copied);
        if total_written > MAX_TOTAL_BYTES {
            drop(out);
            let _ = fs::remove_file(&target);
            return Err(ServiceError::Ai(
                "Total decompressed archive exceeded safety limit.".into(),
            ));
        }
        out.flush()?;
        let _ = restrict_file_to_owner(&target);
        extracted += 1;
    }
    Ok(extracted)
}

fn verify_sha256_file(path: &Path, expected_hex: &str) -> Result<bool> {
    if !path.is_file() {
        return Ok(false);
    }
    let mut reader = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()).eq_ignore_ascii_case(expected_hex))
}

fn pick_ephemeral_port() -> Result<u16> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .map_err(|e| ServiceError::Ai(format!("Failed to reserve localhost port: {e}")))?;
    let port = listener
        .local_addr()
        .map_err(|e| ServiceError::Ai(format!("Failed reading reserved port: {e}")))?
        .port();
    Ok(port)
}

impl LlamaEngineService {
    pub fn default_root_dir(base_dir: &Path) -> PathBuf {
        base_dir.join("llama_ai")
    }

    pub fn new(root_dir: PathBuf, selected_model_id: Option<String>) -> Self {
        let model_id = selected_model_id
            .filter(|id| find_llama_model_spec(id).is_some())
            .unwrap_or_else(|| DEFAULT_LLAMA_MODEL_ID.to_string());
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(45))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent("NullKey/2.3.0 (Native llama.cpp Loopback)")
            .build()
            .unwrap_or_else(|_| Client::new());

        Self {
            config: RwLock::new(LlamaEngineConfig {
                root_dir,
                backend_preference: LlamaBackend::Auto,
                selected_model_id: model_id,
                idle_unload_secs: DEFAULT_IDLE_UNLOAD_SECS,
            }),
            server: Mutex::new(None),
            install_cancel: Mutex::new(None),
            installing: AtomicBool::new(false),
            lock_epoch: AtomicU64::new(0),
            last_error: RwLock::new(None),
            http,
        }
    }

    pub fn catalog(&self, root_dir: &Path) -> Vec<LlamaModelSpecView> {
        LLAMA_MODEL_CATALOG
            .iter()
            .map(|m| m.to_view(root_dir))
            .collect()
    }

    pub async fn status(&self) -> LlamaEngineStatus {
        let cfg = self.config.read().await.clone();
        let gpu = detect_system_gpu();
        let manifest = read_engine_manifest(&cfg.root_dir);
        let engine_installed = server_binary_path(&cfg.root_dir).is_file();
        let spec = find_llama_model_spec(&cfg.selected_model_id).unwrap_or(&LLAMA_MODEL_CATALOG[0]);
        let running = self
            .server
            .try_lock()
            .ok()
            .and_then(|mut g| g.as_mut().map(RunningLlamaServer::is_alive))
            .unwrap_or(false);
        let engine_bytes = dir_size_bytes(&cfg.root_dir.join(ENGINE_DIR_NAME));
        let models_bytes = dir_size_bytes(&cfg.root_dir.join(MODELS_DIR_NAME));
        let last_error = self.last_error.read().await.clone();

        LlamaEngineStatus {
            root_dir: cfg.root_dir.to_string_lossy().into_owned(),
            engine_installed,
            engine_version: manifest.as_ref().map(|m| m.release_tag.clone()),
            installed_backend: manifest.map(|m| m.backend),
            backend_preference: cfg.backend_preference,
            selected_model_id: spec.id.to_string(),
            selected_model_name: spec.display_name.to_string(),
            selected_model_installed: spec.is_installed(&cfg.root_dir),
            running,
            installing: self.installing.load(Ordering::SeqCst),
            disk_used_bytes: engine_bytes.saturating_add(models_bytes),
            engine_bytes,
            models_bytes,
            gpu_detected: gpu.detected,
            gpu_name: gpu.name.clone(),
            gpu_vram_mb: gpu.vram_mb,
            last_error,
            idle_unload_secs: cfg.idle_unload_secs,
        }
    }

    pub async fn is_ready(&self) -> bool {
        let cfg = self.config.read().await;
        server_binary_path(&cfg.root_dir).is_file()
            && find_llama_model_spec(&cfg.selected_model_id)
                .is_some_and(|s| s.is_installed(&cfg.root_dir))
    }

    pub async fn configure(
        &self,
        root_dir: Option<PathBuf>,
        backend: Option<LlamaBackend>,
        model_id: Option<String>,
        vault_protected_dirs: &[PathBuf],
    ) -> Result<LlamaEngineStatus> {
        if self.installing.load(Ordering::SeqCst) {
            return Err(ServiceError::Ai(
                "Cancel active download/install before changing AI folder or settings.".into(),
            ));
        }
        if let Some(ref dir) = root_dir {
            if is_forbidden_root_dir(dir, vault_protected_dirs) {
                return Err(ServiceError::Ai(
                    "Choose a dedicated subfolder (e.g. D:\\NullKeyAI), not a drive root, system folder, or vault DB folder.".into(),
                ));
            }
            validate_writable_dir(dir)?;
        }
        if let Some(ref id) = model_id
            && find_llama_model_spec(id).is_none()
        {
            return Err(ServiceError::Ai(format!(
                "Unknown llama.cpp model id: {id}"
            )));
        }

        self.unload().await;
        {
            let mut cfg = self.config.write().await;
            if let Some(dir) = root_dir {
                cfg.root_dir = dir;
            }
            if let Some(b) = backend {
                cfg.backend_preference = b;
            }
            if let Some(id) = model_id {
                cfg.selected_model_id = id;
            }
        }
        *self.last_error.write().await = None;
        Ok(self.status().await)
    }

    pub async fn configure_from_saved(
        &self,
        root_dir: Option<PathBuf>,
        backend: Option<LlamaBackend>,
        model_id: Option<String>,
    ) {
        let mut cfg = self.config.write().await;
        if let Some(dir) = root_dir {
            cfg.root_dir = dir;
        }
        if let Some(b) = backend {
            cfg.backend_preference = b;
        }
        if let Some(id) = model_id
            && find_llama_model_spec(&id).is_some()
        {
            cfg.selected_model_id = id;
        }
    }

    pub async fn cancel_install(&self) {
        if let Some(tok) = self.install_cancel.lock().await.take() {
            tok.cancel();
        }
    }

    /// Stops `llama-server.exe` immediately and frees GPU VRAM & RAM.
    pub async fn unload(&self) {
        self.lock_epoch.fetch_add(1, Ordering::SeqCst);
        let mut guard = self.server.lock().await;
        if let Some(mut srv) = guard.take() {
            srv.stop();
        }
    }

    /// Called by the background idle monitor to free GPU VRAM after `idle_unload_secs`.
    pub async fn unload_if_idle(&self) -> bool {
        let idle_limit = Duration::from_secs(self.config.read().await.idle_unload_secs.max(60));
        let mut guard = self.server.lock().await;
        if let Some(ref srv) = *guard
            && srv.last_used.elapsed() >= idle_limit
        {
            if let Some(mut dying) = guard.take() {
                dying.stop();
            }
            return true;
        }
        false
    }

    /// Downloads & SHA-256 verifies official `llama.cpp` binaries into `<root_dir>/engine/`.
    pub async fn install_engine<F>(
        &self,
        backend_req: LlamaBackend,
        target_dir: Option<PathBuf>,
        vault_protected_dirs: &[PathBuf],
        mut on_progress: F,
    ) -> Result<LlamaEngineStatus>
    where
        F: FnMut(EngineProgress) + Send,
    {
        if self.installing.swap(true, Ordering::SeqCst) {
            return Err(ServiceError::Ai(
                "An engine or model installation is already running.".into(),
            ));
        }

        let res = self
            .install_engine_inner(
                backend_req,
                target_dir,
                vault_protected_dirs,
                &mut on_progress,
            )
            .await;
        self.installing.store(false, Ordering::SeqCst);
        *self.install_cancel.lock().await = None;
        res
    }

    async fn install_engine_inner<F>(
        &self,
        backend_req: LlamaBackend,
        target_dir: Option<PathBuf>,
        vault_protected_dirs: &[PathBuf],
        on_progress: &mut F,
    ) -> Result<LlamaEngineStatus>
    where
        F: FnMut(EngineProgress) + Send,
    {
        let root_dir = match target_dir {
            Some(ref d) => d.clone(),
            None => self.config.read().await.root_dir.clone(),
        };
        if is_forbidden_root_dir(&root_dir, vault_protected_dirs) {
            return Err(ServiceError::Ai(
                "Choose a dedicated subfolder (e.g. D:\\NullKeyAI), not a drive root, OS folder, or vault DB folder.".into(),
            ));
        }
        validate_writable_dir(&root_dir)?;
        cleanup_staging(&root_dir);
        let staging = root_dir.join(STAGING_DIR_NAME);
        let engine_dir = root_dir.join(ENGINE_DIR_NAME);
        fs::create_dir_all(&staging)?;

        let effective_backend = if backend_req == LlamaBackend::Auto {
            if detect_system_gpu().detected {
                LlamaBackend::Vulkan
            } else {
                LlamaBackend::Cpu
            }
        } else {
            backend_req
        };

        let archives = archives_for_backend(effective_backend);
        let total_all: u64 = archives.iter().map(|a| a.size_bytes).sum();
        let cancel = CancellationToken::new();
        *self.install_cancel.lock().await = Some(cancel.clone());
        *self.last_error.write().await = None;

        let result: Result<String> = async {
            let mut offset = 0u64;
            let mut primary_sha = String::new();
            let extract_stage = staging.join("extracted");
            fs::create_dir_all(&extract_stage)?;

            for spec in &archives {
                let zip_dest = staging.join(spec.filename);
                download_verified_stream(
                    &self.http,
                    spec.url,
                    &zip_dest,
                    spec.sha256,
                    spec.size_bytes,
                    offset,
                    total_all,
                    &format!("Downloading {}", spec.filename),
                    &cancel,
                    on_progress,
                )
                .await?;
                if primary_sha.is_empty() {
                    primary_sha = spec.sha256.to_string();
                }

                on_progress(EngineProgress {
                    stage: "extracting".into(),
                    label: format!("Extracting {}…", spec.filename),
                    downloaded_bytes: offset + spec.size_bytes,
                    total_bytes: total_all,
                    percent: 98.0,
                    speed_mbps: 0.0,
                    error: None,
                });

                let zip_c = zip_dest.clone();
                let ext_c = extract_stage.clone();
                tokio::task::spawn_blocking(move || extract_engine_zip_safe(&zip_c, &ext_c))
                    .await
                    .map_err(|e| ServiceError::Ai(format!("Extract task error: {e}")))??;
                let _ = fs::remove_file(&zip_dest);
                offset = offset.saturating_add(spec.size_bytes);
            }

            // Stop any running server before atomically swapping binaries on Windows (`P2-06`).
            self.unload().await;
            let backup_dir = root_dir.join(STAGING_DIR_NAME).join("engine_prev.bak");
            let had_prev = engine_dir.exists();
            if had_prev {
                let _ = fs::remove_dir_all(&backup_dir);
                fs::rename(&engine_dir, &backup_dir)?;
            }
            if let Err(e) = fs::rename(&extract_stage, &engine_dir) {
                if had_prev && backup_dir.exists() {
                    let _ = fs::rename(&backup_dir, &engine_dir);
                }
                return Err(ServiceError::Ai(format!(
                    "Failed activating new llama.cpp engine binaries: {e}"
                )));
            }
            let _ = fs::remove_dir_all(&backup_dir);
            write_marker(&root_dir)?;
            let manifest = EngineManifest {
                release_tag: LLAMA_CPP_RELEASE_TAG.to_string(),
                backend: effective_backend,
                installed_at_unix: unix_now(),
                archive_sha256: primary_sha.clone(),
            };
            let man_bytes = serde_json::to_vec_pretty(&manifest)
                .map_err(|e| ServiceError::Ai(e.to_string()))?;
            fs::write(engine_dir.join(ENGINE_MANIFEST_FILE), man_bytes)?;
            cleanup_staging(&root_dir);
            Ok(primary_sha)
        }
        .await;

        match result {
            Ok(_) => {
                {
                    let mut cfg = self.config.write().await;
                    cfg.root_dir = root_dir;
                    cfg.backend_preference = backend_req;
                }
                on_progress(EngineProgress {
                    stage: "completed".into(),
                    label: format!(
                        "Installed llama.cpp {LLAMA_CPP_RELEASE_TAG} ({})",
                        effective_backend.as_str().to_uppercase()
                    ),
                    downloaded_bytes: total_all,
                    total_bytes: total_all,
                    percent: 100.0,
                    speed_mbps: 0.0,
                    error: None,
                });
                Ok(self.status().await)
            }
            Err(err) => {
                cleanup_staging(&root_dir);
                let cancelled = cancel.is_cancelled();
                let msg = err.to_string();
                *self.last_error.write().await = if cancelled { None } else { Some(msg.clone()) };
                on_progress(EngineProgress {
                    stage: if cancelled { "cancelled" } else { "failed" }.into(),
                    label: if cancelled {
                        "Engine install cancelled".into()
                    } else {
                        "Engine install failed".into()
                    },
                    downloaded_bytes: 0,
                    total_bytes: total_all,
                    percent: 0.0,
                    speed_mbps: 0.0,
                    error: (!cancelled).then_some(msg),
                });
                Err(err)
            }
        }
    }

    /// Downloads & SHA-256 verifies a GGUF model into `<root_dir>/models/<model_id>/`.
    pub async fn download_model<F>(
        &self,
        model_id: &str,
        target_dir: Option<PathBuf>,
        vault_protected_dirs: &[PathBuf],
        mut on_progress: F,
    ) -> Result<LlamaEngineStatus>
    where
        F: FnMut(EngineProgress) + Send,
    {
        let spec = find_llama_model_spec(model_id)
            .ok_or_else(|| ServiceError::Ai(format!("Unknown model '{model_id}'")))?;
        if self.installing.swap(true, Ordering::SeqCst) {
            return Err(ServiceError::Ai(
                "An engine or model installation is already running.".into(),
            ));
        }

        let res = async {
            let root_dir = match target_dir {
                Some(ref d) => d.clone(),
                None => self.config.read().await.root_dir.clone(),
            };
            if is_forbidden_root_dir(&root_dir, vault_protected_dirs) {
                return Err(ServiceError::Ai(
                    "Choose a dedicated subfolder (e.g. D:\\NullKeyAI).".into(),
                ));
            }
            validate_writable_dir(&root_dir)?;
            let dest = spec.gguf_path(&root_dir);
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            let cancel = CancellationToken::new();
            *self.install_cancel.lock().await = Some(cancel.clone());
            *self.last_error.write().await = None;

            let check_dest = dest.clone();
            let valid =
                tokio::task::spawn_blocking(move || verify_sha256_file(&check_dest, spec.sha256))
                    .await
                    .map_err(|e| ServiceError::Ai(format!("Hash task error: {e}")))??;
            if !valid {
                download_verified_stream(
                    &self.http,
                    spec.url,
                    &dest,
                    spec.sha256,
                    spec.size_bytes,
                    0,
                    spec.size_bytes,
                    &format!("Downloading {}", spec.display_name),
                    &cancel,
                    &mut on_progress,
                )
                .await?;
            }
            write_marker(&root_dir)?;
            self.unload().await;
            {
                let mut cfg = self.config.write().await;
                cfg.root_dir = root_dir;
                cfg.selected_model_id = spec.id.to_string();
            }
            on_progress(EngineProgress {
                stage: "completed".into(),
                label: format!("{} ready", spec.display_name),
                downloaded_bytes: spec.size_bytes,
                total_bytes: spec.size_bytes,
                percent: 100.0,
                speed_mbps: 0.0,
                error: None,
            });
            Ok(self.status().await)
        }
        .await;

        self.installing.store(false, Ordering::SeqCst);
        *self.install_cancel.lock().await = None;
        if let Err(ref e) = res {
            let msg = e.to_string();
            let is_cancel = msg.to_ascii_lowercase().contains("cancel");
            *self.last_error.write().await = if is_cancel { None } else { Some(msg.clone()) };
            on_progress(EngineProgress {
                stage: if is_cancel { "cancelled" } else { "failed" }.into(),
                label: if is_cancel {
                    "Download cancelled".into()
                } else {
                    "Model download failed".into()
                },
                downloaded_bytes: 0,
                total_bytes: spec.size_bytes,
                percent: 0.0,
                speed_mbps: 0.0,
                error: if is_cancel { None } else { Some(msg) },
            });
        }
        res
    }

    pub async fn delete_engine_only(&self) -> Result<u64> {
        if self.installing.load(Ordering::SeqCst) {
            return Err(ServiceError::Ai(
                "Cannot delete engine while an installation or download is active.".into(),
            ));
        }
        self.unload().await;
        let root_dir = self.config.read().await.root_dir.clone();
        if !verify_marker(&root_dir) {
            return Err(ServiceError::Ai(
                "Safety guard: '.nullkey_ai_marker.json' missing or invalid — refusing delete."
                    .into(),
            ));
        }
        let eng = root_dir.join(ENGINE_DIR_NAME);
        if is_symlink_or_reparse(&eng) {
            return Err(ServiceError::Ai(
                "Safety guard: refusing to follow symlink for engine directory.".into(),
            ));
        }
        let bytes = dir_size_bytes(&eng);
        if eng.exists() {
            remove_dir_with_retry(&eng)?;
        }
        Ok(bytes)
    }

    pub async fn delete_model_only(&self, model_id: &str) -> Result<u64> {
        if self.installing.load(Ordering::SeqCst) {
            return Err(ServiceError::Ai(
                "Cannot delete models while an installation or download is active.".into(),
            ));
        }
        let spec = find_llama_model_spec(model_id)
            .ok_or_else(|| ServiceError::Ai(format!("Unknown model '{model_id}'")))?;
        self.unload().await;
        let root_dir = self.config.read().await.root_dir.clone();
        if !verify_marker(&root_dir) {
            return Err(ServiceError::Ai(
                "Safety guard: '.nullkey_ai_marker.json' missing or invalid — refusing delete."
                    .into(),
            ));
        }
        let dir = spec.model_subdir(&root_dir);
        if is_symlink_or_reparse(&dir) {
            return Err(ServiceError::Ai(
                "Safety guard: refusing to follow symlink for model directory.".into(),
            ));
        }
        let bytes = dir_size_bytes(&dir);
        if dir.exists() {
            remove_dir_with_retry(&dir)?;
        }
        Ok(bytes)
    }

    /// 1-click Clean Uninstall (`Spec 35` §6):
    /// Cancels downloads, waits for active install task to exit, terminates `llama-server.exe`,
    /// verifies `.nullkey_ai_marker.json` and path guards, deletes `engine/`, `models/`, and `.staging/`.
    pub async fn clean_uninstall_all(
        &self,
        vault_protected_dirs: &[PathBuf],
    ) -> Result<CleanUninstallReport> {
        self.cancel_install().await;
        let wait_deadline = Instant::now() + Duration::from_secs(10);
        while self.installing.load(Ordering::SeqCst) && Instant::now() < wait_deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        if self.installing.load(Ordering::SeqCst) {
            return Err(ServiceError::Ai(
                "Timed out waiting for active AI download/install to stop. Please retry.".into(),
            ));
        }
        self.unload().await;
        let root_dir = self.config.read().await.root_dir.clone();
        clean_uninstall_dir(&root_dir, vault_protected_dirs)
    }

    /// Ensures `llama-server.exe` is running on an ephemeral `127.0.0.1` port with a fresh
    /// 256-bit Bearer key and returns chat completion text.
    pub async fn generate_chat(
        &self,
        system_prompt: &str,
        history: &[(String, String)],
        user_prompt: &str,
        max_tokens: usize,
    ) -> Result<String> {
        let start_epoch = self.lock_epoch.load(Ordering::SeqCst);
        let (port, api_key) = self.ensure_server_running().await?;

        let mut msgs = vec![json!({ "role": "system", "content": system_prompt })];
        for (role, content) in history.iter().rev().take(6).rev() {
            msgs.push(json!({
                "role": if role == "assistant" { "assistant" } else { "user" },
                "content": redact_sensitive(content),
            }));
        }
        msgs.push(json!({ "role": "user", "content": redact_sensitive(user_prompt) }));

        let resp = self
            .http
            .post(format!("http://127.0.0.1:{port}/v1/chat/completions"))
            .bearer_auth(api_key.as_str())
            .json(&json!({
                "messages": msgs,
                "max_tokens": max_tokens.clamp(32, 700),
                "temperature": 0.45,
                "top_p": 0.85,
                "repeat_penalty": 1.18,
                "stream": false
            }))
            .send()
            .await
            .map_err(|e| ServiceError::Ai(format!("llama-server request failed: {e}")))?;

        if !resp.status().is_success() {
            let code = resp.status();
            return Err(ServiceError::Ai(format!(
                "llama-server returned HTTP {code}"
            )));
        }

        if self.lock_epoch.load(Ordering::SeqCst) != start_epoch {
            return Err(ServiceError::Ai(
                "Vault locked during AI generation.".into(),
            ));
        }

        if let Some(ref mut srv) = *self.server.lock().await {
            srv.last_used = Instant::now();
        }

        const MAX_CHAT_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
        let mut raw_bytes = Vec::new();
        let mut resp = resp;
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| ServiceError::Ai(format!("Failed reading llama-server reply: {e}")))?
        {
            if raw_bytes.len().saturating_add(chunk.len()) > MAX_CHAT_RESPONSE_BYTES {
                return Err(ServiceError::Ai(
                    "llama-server response exceeded safety limit.".into(),
                ));
            }
            raw_bytes.extend_from_slice(&chunk);
        }
        let body: Value = serde_json::from_slice(&raw_bytes)
            .map_err(|e| ServiceError::Ai(format!("Invalid llama-server JSON: {e}")))?;
        let text = body
            .pointer("/choices/0/message/content")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        Ok(text)
    }

    async fn ensure_server_running(&self) -> Result<(u16, Zeroizing<String>)> {
        let cfg = self.config.read().await.clone();
        let bin = server_binary_path(&cfg.root_dir);
        if !bin.is_file() {
            return Err(ServiceError::Ai(
                "llama.cpp engine is not installed.".into(),
            ));
        }
        let spec = find_llama_model_spec(&cfg.selected_model_id)
            .ok_or_else(|| ServiceError::Ai("Invalid llama.cpp model selected.".into()))?;
        let model_path = spec.gguf_path(&cfg.root_dir);
        if !model_path.is_file() {
            return Err(ServiceError::Ai(format!(
                "Model {} is not downloaded.",
                spec.display_name
            )));
        }

        let mut guard = self.server.lock().await;
        if let Some(ref mut srv) = *guard {
            if srv.is_alive()
                && srv.model_id == spec.id
                && srv.root_dir == cfg.root_dir
                && srv.backend == cfg.backend_preference
            {
                srv.last_used = Instant::now();
                return Ok((srv.port, srv.api_key.clone()));
            }
            srv.stop();
            *guard = None;
        }

        struct KeyFileGuard(PathBuf);
        impl Drop for KeyFileGuard {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }

        let port = pick_ephemeral_port()?;
        let api_key = Zeroizing::new(hex::encode(random_bytes::<32>()?));
        let key_dir = cfg.root_dir.join(STAGING_DIR_NAME);
        fs::create_dir_all(&key_dir)?;
        let key_file = key_dir.join(format!(".nkkey_{}.tmp", uuid::Uuid::new_v4()));
        fs::write(&key_file, api_key.as_bytes())?;
        let key_guard = KeyFileGuard(key_file.clone());
        let _ = restrict_file_to_owner(&key_file);

        let gpu = detect_system_gpu();
        let gpu_layers = match cfg.backend_preference {
            LlamaBackend::Cpu => "0",
            _ if gpu.detected => "99",
            _ => "0",
        };

        let engine_dir = cfg.root_dir.join(ENGINE_DIR_NAME);
        let mut cmd = Command::new(&bin);
        cmd.current_dir(&engine_dir)
            .arg("-m")
            .arg(&model_path)
            .arg("--host")
            .arg("127.0.0.1")
            .arg("--port")
            .arg(port.to_string())
            .arg("--api-key-file")
            .arg(&key_file)
            .arg("--no-webui")
            .arg("-c")
            .arg("4096")
            .arg("-np")
            .arg("1")
            .arg("-ngl")
            .arg(gpu_layers)
            .arg("--timeout")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                let _ = fs::remove_file(&key_file);
                return Err(ServiceError::Ai(format!(
                    "Failed starting llama-server.exe: {err}"
                )));
            }
        };

        #[cfg(windows)]
        let job = WinJobObject::create_kill_on_close();
        #[cfg(windows)]
        if let Some(ref j) = job {
            j.assign_child(&child);
        }

        // Wait up to 20s for `/health` readiness before deleting the short-lived API key file.
        let health_url = format!("http://127.0.0.1:{port}/health");
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut ready = false;
        while Instant::now() < deadline {
            if !matches!(child.try_wait(), Ok(None)) {
                break;
            }
            if let Ok(r) = self
                .http
                .get(&health_url)
                .bearer_auth(api_key.as_str())
                .send()
                .await
                && r.status().is_success()
            {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        drop(key_guard);

        if !ready {
            let _ = child.kill();
            let _ = child.wait();
            return Err(ServiceError::Ai(
                "llama-server failed to become ready (check GPU drivers or switch backend to CPU)."
                    .into(),
            ));
        }

        *guard = Some(RunningLlamaServer {
            child,
            #[cfg(windows)]
            _job: job,
            port,
            api_key: api_key.clone(),
            model_id: spec.id.to_string(),
            root_dir: cfg.root_dir,
            backend: cfg.backend_preference,
            last_used: Instant::now(),
        });
        Ok((port, api_key))
    }
}

/// Removes `engine/`, `models/`, `.staging/`, and marker file from a verified NullKey AI folder.
pub fn clean_uninstall_dir(
    root_dir: &Path,
    vault_protected_dirs: &[PathBuf],
) -> Result<CleanUninstallReport> {
    if is_forbidden_root_dir(root_dir, vault_protected_dirs) {
        return Err(ServiceError::Ai(
            "Refusing to uninstall from a drive root, OS folder, or NullKey vault folder.".into(),
        ));
    }
    if !root_dir.exists() {
        return Ok(CleanUninstallReport {
            root_dir: root_dir.to_string_lossy().into_owned(),
            removed_bytes: 0,
            engine_removed: false,
            models_removed: false,
            root_removed: false,
            remaining_errors: Vec::new(),
        });
    }
    if is_symlink_or_reparse(root_dir) {
        return Err(ServiceError::Ai(
            "Safety guard: refusing to uninstall from a symlink/junction directory.".into(),
        ));
    }
    if !verify_marker(root_dir) {
        return Err(ServiceError::Ai(
            "Safety guard: '.nullkey_ai_marker.json' missing or invalid in this folder — refusing automatic delete.".into(),
        ));
    }

    let mut remaining_errors = Vec::new();
    let mut removed_bytes = 0u64;
    let mut engine_removed = false;
    let mut models_removed = false;

    for (name, flag) in [
        (ENGINE_DIR_NAME, &mut engine_removed),
        (MODELS_DIR_NAME, &mut models_removed),
    ] {
        let p = root_dir.join(name);
        if p.exists() {
            let sz = dir_size_bytes(&p);
            match remove_dir_with_retry(&p) {
                Ok(()) => {
                    removed_bytes = removed_bytes.saturating_add(sz);
                    *flag = true;
                }
                Err(e) => remaining_errors.push(format!("Failed removing {name}/: {e}")),
            }
        }
    }

    let staging = root_dir.join(STAGING_DIR_NAME);
    if staging.exists() {
        let sz = dir_size_bytes(&staging);
        if remove_dir_with_retry(&staging).is_ok() {
            removed_bytes = removed_bytes.saturating_add(sz);
        }
    }

    let marker = root_dir.join(AI_MARKER_FILE);
    if marker.is_file() {
        let _ = fs::remove_file(&marker);
    }

    // Remove root folder only if completely empty (never delete unrelated user files).
    let root_removed = fs::read_dir(root_dir)
        .map(|mut rd| rd.next().is_none())
        .unwrap_or(false)
        && fs::remove_dir(root_dir).is_ok();

    Ok(CleanUninstallReport {
        root_dir: root_dir.to_string_lossy().into_owned(),
        removed_bytes,
        engine_removed,
        models_removed,
        root_removed,
        remaining_errors,
    })
}

fn remove_dir_with_retry(path: &Path) -> std::io::Result<()> {
    let mut last_err = None;
    for attempt in 0..3 {
        match fs::remove_dir_all(path) {
            Ok(()) => return Ok(()),
            Err(e) => {
                last_err = Some(e);
                if attempt < 2 {
                    std::thread::sleep(Duration::from_millis(150));
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("remove_dir_all failed")))
}

#[allow(clippy::too_many_arguments)]
async fn download_verified_stream<F>(
    _http: &Client,
    url: &str,
    dest_path: &Path,
    expected_sha256: &str,
    expected_size_bytes: u64,
    offset_bytes: u64,
    total_combined_bytes: u64,
    label: &str,
    cancel: &CancellationToken,
    on_progress: &mut F,
) -> Result<()>
where
    F: FnMut(EngineProgress) + Send,
{
    let part_path = PathBuf::from(format!(
        "{}.part.{}",
        dest_path.display(),
        uuid::Uuid::new_v4()
    ));
    let dl_http = Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .https_only(true)
        .user_agent("NullKey/2.3.0 (Native llama.cpp Downloader)")
        .build()
        .map_err(|e| ServiceError::Ai(format!("HTTP client error: {e}")))?;

    let mut resp = tokio::select! {
        _ = cancel.cancelled() => return Err(ServiceError::Ai("Download cancelled.".into())),
        r = dl_http.get(url).send() => r.map_err(|e| ServiceError::Ai(format!("Download failed: {e}")))?,
    };
    if !resp.status().is_success() {
        return Err(ServiceError::Ai(format!(
            "Download returned HTTP {}",
            resp.status()
        )));
    }
    let max_bytes = expected_size_bytes.saturating_add(32 * 1024 * 1024);
    if let Some(cl) = resp.content_length()
        && cl > max_bytes
    {
        return Err(ServiceError::Ai(
            "Remote file size exceeds expected safety limit.".into(),
        ));
    }

    let mut file = BufWriter::new(File::create(&part_path)?);
    let mut hasher = Sha256::new();
    let mut written = 0u64;
    let started = Instant::now();
    let mut last_emit = Instant::now();

    loop {
        let next = tokio::select! {
            _ = cancel.cancelled() => {
                drop(file);
                let _ = fs::remove_file(&part_path);
                return Err(ServiceError::Ai("Download cancelled.".into()));
            }
            c = tokio::time::timeout(Duration::from_secs(45), resp.chunk()) => {
                match c {
                    Ok(Ok(val)) => val,
                    Ok(Err(e)) => {
                        drop(file);
                        let _ = fs::remove_file(&part_path);
                        return Err(ServiceError::Ai(format!("Stream error: {e}")));
                    }
                    Err(_) => {
                        drop(file);
                        let _ = fs::remove_file(&part_path);
                        return Err(ServiceError::Ai("Download stalled (no data for 45s).".into()));
                    }
                }
            }
        };
        let Some(chunk) = next else {
            break;
        };
        written = written.saturating_add(chunk.len() as u64);
        if written > max_bytes {
            drop(file);
            let _ = fs::remove_file(&part_path);
            return Err(ServiceError::Ai(
                "Downloaded file exceeded expected safety limit.".into(),
            ));
        }
        hasher.update(&chunk);
        file.write_all(&chunk)?;

        if last_emit.elapsed() >= Duration::from_millis(200) {
            let elapsed = started.elapsed().as_secs_f64().max(0.05);
            let done = offset_bytes.saturating_add(written);
            on_progress(EngineProgress {
                stage: "downloading".into(),
                label: label.to_string(),
                downloaded_bytes: done,
                total_bytes: total_combined_bytes,
                percent: ((done as f64 / total_combined_bytes.max(1) as f64) * 100.0).min(97.0)
                    as f32,
                speed_mbps: ((written as f64 / (1024.0 * 1024.0)) / elapsed * 10.0).round() / 10.0,
                error: None,
            });
            last_emit = Instant::now();
        }
    }
    file.flush()?;
    file.get_ref().sync_all()?;
    drop(file);

    on_progress(EngineProgress {
        stage: "verifying".into(),
        label: format!("Verifying SHA-256 ({label})…"),
        downloaded_bytes: offset_bytes.saturating_add(written),
        total_bytes: total_combined_bytes,
        percent: 97.5,
        speed_mbps: 0.0,
        error: None,
    });

    let actual_sha = hex::encode(hasher.finalize());
    if !actual_sha.eq_ignore_ascii_case(expected_sha256) {
        let _ = fs::remove_file(&part_path);
        return Err(ServiceError::Ai(format!(
            "SHA-256 verification failed for {label}! Expected {expected_sha256}, got {actual_sha}"
        )));
    }
    replace_file_safely(&part_path, dest_path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn clean_uninstall_requires_marker_and_removes_engine_and_models_safely() {
        let root = TempDir::new().unwrap();
        let vault_dir = TempDir::new().unwrap();

        // Refuses without marker
        fs::create_dir_all(root.path().join(ENGINE_DIR_NAME)).unwrap();
        assert!(clean_uninstall_dir(root.path(), &[vault_dir.path().to_path_buf()]).is_err());

        // Refuses vault directory itself
        write_marker(vault_dir.path()).unwrap();
        assert!(clean_uninstall_dir(vault_dir.path(), &[vault_dir.path().to_path_buf()]).is_err());

        // Removes engine/, models/, .staging/ and keeps unrelated user file untouched
        write_marker(root.path()).unwrap();
        fs::create_dir_all(root.path().join(MODELS_DIR_NAME).join("m1")).unwrap();
        fs::create_dir_all(root.path().join(STAGING_DIR_NAME)).unwrap();
        fs::write(
            root.path().join(ENGINE_DIR_NAME).join("llama-server.exe"),
            vec![1u8; 64],
        )
        .unwrap();
        fs::write(
            root.path().join(MODELS_DIR_NAME).join("m1").join("a.gguf"),
            vec![2u8; 128],
        )
        .unwrap();
        fs::write(
            root.path().join(STAGING_DIR_NAME).join("tmp.part"),
            vec![3u8; 16],
        )
        .unwrap();
        let keep_file = root.path().join("my_notes.txt");
        fs::write(&keep_file, b"keep me").unwrap();

        let rep = clean_uninstall_dir(root.path(), &[vault_dir.path().to_path_buf()]).unwrap();
        assert!(rep.engine_removed);
        assert!(rep.models_removed);
        assert!(!rep.root_removed);
        assert_eq!(rep.removed_bytes, 64 + 128 + 16);
        assert!(keep_file.exists());
        assert!(!root.path().join(ENGINE_DIR_NAME).exists());
        assert!(!root.path().join(MODELS_DIR_NAME).exists());
    }

    #[test]
    fn zip_extract_blocks_traversal_and_extracts_server_binary() {
        let dir = TempDir::new().unwrap();
        let zip_path = dir.path().join("bad.zip");
        {
            let f = File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("../evil.exe", opts).unwrap();
            zw.write_all(b"boom").unwrap();
            zw.finish().unwrap();
        }
        assert!(extract_engine_zip_safe(&zip_path, &dir.path().join("out")).is_err());

        let good_zip = dir.path().join("good.zip");
        {
            let f = File::create(&good_zip).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("sub/llama-server.exe", opts).unwrap();
            zw.write_all(b"binary").unwrap();
            zw.start_file("sub/README.txt", opts).unwrap();
            zw.write_all(b"ignored").unwrap();
            zw.finish().unwrap();
        }
        let n = extract_engine_zip_safe(&good_zip, &dir.path().join("good_out")).unwrap();
        assert_eq!(n, 1);
        assert!(
            dir.path()
                .join("good_out")
                .join("llama-server.exe")
                .is_file()
        );
    }

    #[test]
    fn forbidden_root_allows_default_llama_ai_but_blocks_vault_subtrees_and_parents() {
        let root = TempDir::new().unwrap();
        let vault_root = root.path().join("NullKey");
        let data_dir = vault_root.join("data");
        let backups_dir = vault_root.join("backups");
        let profiles_dir = vault_root.join("profiles");
        let protected = vec![data_dir.clone(), backups_dir, profiles_dir];

        let default_ai = LlamaEngineService::default_root_dir(&vault_root);
        assert!(!is_forbidden_root_dir(&default_ai, &protected));
        assert!(!is_forbidden_root_dir(
            &vault_root.join("models"),
            &protected
        ));

        // Vault root itself, parents, data/, and data/llama_ai must ALL be blocked.
        assert!(is_forbidden_root_dir(&vault_root, &protected));
        assert!(is_forbidden_root_dir(root.path(), &protected));
        assert!(is_forbidden_root_dir(&data_dir, &protected));
        assert!(is_forbidden_root_dir(
            &data_dir.join("llama_ai"),
            &protected
        ));
    }
}
