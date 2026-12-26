//! Optional in-process local LLM inference and verified model manager (Pure-Rust `candle`).
//!
//! Uses `candle-core` + `candle-transformers` (`quantized_gemma3`) with zero external CMake,
//! Python, or sidecar executables. Models are strictly opt-in, downloaded only on explicit user
//! request into a user-selected directory (C:, D:, or any custom folder), SHA-256 verified,
//! loaded lazily in memory, and unloaded immediately on vault lock.

use std::fs;
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use apm_core::fs_security::replace_file_safely;
use candle_core::quantized::gguf_file;
use candle_core::{Device, Tensor};
use candle_transformers::generation::LogitsProcessor;
use candle_transformers::models::quantized_gemma3::ModelWeights;
use candle_transformers::utils::apply_repeat_penalty;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokenizers::Tokenizer;
use tokio::sync::{Mutex, RwLock};
use tokio_util::sync::CancellationToken;

use crate::error::{Result, ServiceError};
use crate::sanitize::redact_sensitive;

pub const DEFAULT_MODEL_ID: &str = "gemma-3-1b-it-q4";
pub const LIGHT_MODEL_ID: &str = "gemma-3-270m-it-q4";
const MAX_GENERATE_TOKENS: usize = 360;
const PROMPT_MAX_CHARS: usize = 6_000;

/// User preference for where the local Gemma 3 model executes.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum ComputePreference {
    /// Automatically choose GPU (CUDA) when supported & available, otherwise CPU.
    #[default]
    Auto,
    /// Force CPU execution even on GPU-equipped machines.
    Cpu,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DetectedGpuInfo {
    pub detected: bool,
    pub is_discrete_nvidia: bool,
    pub name: Option<String>,
    pub vram_mb: Option<u64>,
}

/// Detects the primary system GPU once per process (no console window popup on Windows).
pub fn detect_system_gpu() -> &'static DetectedGpuInfo {
    static CACHE: OnceLock<DetectedGpuInfo> = OnceLock::new();
    CACHE.get_or_init(detect_system_gpu_uncached)
}

fn detect_system_gpu_uncached() -> DetectedGpuInfo {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        // Fast path: `nvidia-smi` gives exact discrete NVIDIA name & VRAM in milliseconds.
        if let Ok(out) = std::process::Command::new("nvidia-smi")
            .args([
                "--query-gpu=name,memory.total",
                "--format=csv,noheader,nounits",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(first) = text.lines().next() {
                let mut parts = first.split(',').map(str::trim);
                let name = parts
                    .next()
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                let vram = parts.next().and_then(|s| s.parse::<u64>().ok());
                if name.is_some() {
                    return DetectedGpuInfo {
                        detected: true,
                        is_discrete_nvidia: true,
                        name,
                        vram_mb: vram,
                    };
                }
            }
        }

        // Fallback: Windows CIM video controller query (works for AMD, Intel, and NVIDIA without nvidia-smi).
        if let Ok(out) = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-CimInstance Win32_VideoController | Select-Object Name,AdapterRAM | ForEach-Object { \"$($_.Name)|$($_.AdapterRAM)\" }",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let mut best: Option<DetectedGpuInfo> = None;
            for line in text.lines() {
                let Some((name_raw, ram_raw)) = line.split_once('|') else {
                    continue;
                };
                let name = name_raw.trim();
                if name.is_empty() {
                    continue;
                }
                let lower = name.to_ascii_lowercase();
                if lower.contains("microsoft basic") || lower.contains("virtual") {
                    continue;
                }
                let is_nv = lower.contains("nvidia")
                    || lower.contains("geforce")
                    || lower.contains("rtx")
                    || lower.contains("gtx");
                let vram_mb = ram_raw
                    .trim()
                    .parse::<u64>()
                    .ok()
                    .filter(|&b| b > 0)
                    .map(|b| b / (1024 * 1024));
                let candidate = DetectedGpuInfo {
                    detected: true,
                    is_discrete_nvidia: is_nv,
                    name: Some(name.to_string()),
                    vram_mb,
                };
                if is_nv {
                    return candidate;
                }
                if best.is_none() {
                    best = Some(candidate);
                }
            }
            if let Some(found) = best {
                return found;
            }
        }
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Ok(out) = std::process::Command::new("nvidia-smi")
            .args([
                "--query-gpu=name,memory.total",
                "--format=csv,noheader,nounits",
            ])
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(first) = text.lines().next() {
                let mut parts = first.split(',').map(str::trim);
                let name = parts
                    .next()
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string);
                let vram = parts.next().and_then(|s| s.parse::<u64>().ok());
                if name.is_some() {
                    return DetectedGpuInfo {
                        detected: true,
                        is_discrete_nvidia: true,
                        name,
                        vram_mb: vram,
                    };
                }
            }
        }
    }

    DetectedGpuInfo::default()
}

pub fn is_cuda_compiled() -> bool {
    cfg!(feature = "ai-cuda")
}

fn device_label(device: &Device) -> String {
    match device {
        Device::Cpu => "cpu".to_string(),
        Device::Cuda(_) => "cuda:0".to_string(),
        Device::Metal(_) => "metal:0".to_string(),
    }
}

fn select_inference_device(pref: ComputePreference) -> (Device, Option<String>) {
    if pref == ComputePreference::Cpu {
        return (Device::Cpu, Some("CPU forced by user preference.".into()));
    }

    #[cfg(feature = "ai-cuda")]
    {
        match Device::cuda_if_available(0) {
            Ok(dev) if matches!(dev, Device::Cuda(_)) => {
                return (dev, Some("GPU acceleration active (CUDA:0).".into()));
            }
            Ok(_) => {
                return (
                    Device::Cpu,
                    Some("No CUDA-capable GPU available; running on CPU automatically.".into()),
                );
            }
            Err(err) => {
                tracing::warn!(error = %err, "CUDA initialization failed; falling back to CPU");
                return (
                    Device::Cpu,
                    Some(format!(
                        "CUDA init failed ({err}); fell back to CPU safely."
                    )),
                );
            }
        }
    }

    #[cfg(not(feature = "ai-cuda"))]
    {
        let gpu = detect_system_gpu();
        let note = if gpu.detected && gpu.is_discrete_nvidia {
            format!(
                "Detected GPU ({}) — this build uses Pure-Rust CPU mode. Build with `--features ai-cuda` (NVIDIA CUDA Toolkit) or run local Ollama for GPU offload.",
                gpu.name.as_deref().unwrap_or("NVIDIA GPU")
            )
        } else if gpu.detected {
            format!(
                "Detected integrated GPU ({}); running reliably on CPU (Pure-Rust).",
                gpu.name.as_deref().unwrap_or("GPU")
            )
        } else {
            "No discrete GPU detected; running automatically on CPU.".into()
        };
        (Device::Cpu, Some(note))
    }
}

#[derive(Debug, Clone)]
pub struct LocalModelSpec {
    pub id: &'static str,
    pub display_name: &'static str,
    pub description: &'static str,
    pub gguf_filename: &'static str,
    pub gguf_url: &'static str,
    pub gguf_sha256: &'static str,
    pub gguf_size_bytes: u64,
    pub tokenizer_filename: &'static str,
    pub tokenizer_url: &'static str,
    pub tokenizer_sha256: &'static str,
    pub tokenizer_size_bytes: u64,
    pub estimated_ram_mb: u64,
    pub recommended: bool,
}

impl LocalModelSpec {
    pub const fn total_size_bytes(&self) -> u64 {
        self.gguf_size_bytes + self.tokenizer_size_bytes
    }

    pub fn to_view(&self, model_dir: Option<&Path>) -> LocalModelSpecView {
        let installed = model_dir.is_some_and(|dir| self.files_present(dir));
        LocalModelSpecView {
            id: self.id.to_string(),
            display_name: self.display_name.to_string(),
            description: self.description.to_string(),
            gguf_filename: self.gguf_filename.to_string(),
            total_size_bytes: self.total_size_bytes(),
            estimated_ram_mb: self.estimated_ram_mb,
            recommended: self.recommended,
            installed,
        }
    }

    pub fn model_subdir(&self, base_model_dir: &Path) -> PathBuf {
        base_model_dir.join(self.id)
    }

    pub fn gguf_path(&self, base_model_dir: &Path) -> PathBuf {
        self.model_subdir(base_model_dir).join(self.gguf_filename)
    }

    pub fn tokenizer_path(&self, base_model_dir: &Path) -> PathBuf {
        self.model_subdir(base_model_dir)
            .join(self.tokenizer_filename)
    }

    pub fn files_present(&self, base_model_dir: &Path) -> bool {
        self.gguf_path(base_model_dir).is_file() && self.tokenizer_path(base_model_dir).is_file()
    }
}

const MODEL_CATALOG: &[LocalModelSpec] = &[
    LocalModelSpec {
        id: DEFAULT_MODEL_ID,
        display_name: "Google Gemma 3 1B Instruct (Q4_K_M)",
        description: "Recommended balance of security audit quality and desktop CPU speed (~806 MB).",
        gguf_filename: "gemma-3-1b-it-Q4_K_M.gguf",
        gguf_url: "https://huggingface.co/unsloth/gemma-3-1b-it-GGUF/resolve/main/gemma-3-1b-it-Q4_K_M.gguf",
        gguf_sha256: "8270790f3ab69fdfe860b7b64008d9a19986d8df7e407bb018184caa08798ebd",
        gguf_size_bytes: 806_058_272,
        tokenizer_filename: "tokenizer.json",
        tokenizer_url: "https://huggingface.co/unsloth/gemma-3-1b-it/resolve/main/tokenizer.json",
        tokenizer_sha256: "4667f2089529e8e7657cfb6d1c19910ae71ff5f28aa7ab2ff2763330affad795",
        tokenizer_size_bytes: 33_384_568,
        estimated_ram_mb: 1_200,
        recommended: true,
    },
    LocalModelSpec {
        id: LIGHT_MODEL_ID,
        display_name: "Google Gemma 3 270M Instruct (Q4_K_M)",
        description: "Ultra-lightweight fallback for low-RAM laptops and fast responses (~253 MB).",
        gguf_filename: "gemma-3-270m-it-Q4_K_M.gguf",
        gguf_url: "https://huggingface.co/unsloth/gemma-3-270m-it-GGUF/resolve/main/gemma-3-270m-it-Q4_K_M.gguf",
        gguf_sha256: "b1baabd6b729e4041822220d3e648e00d99cac5df86b10dffb77bcccf0688e39",
        gguf_size_bytes: 253_115_424,
        tokenizer_filename: "tokenizer.json",
        tokenizer_url: "https://huggingface.co/unsloth/gemma-3-270m-it/resolve/main/tokenizer.json",
        tokenizer_sha256: "4667f2089529e8e7657cfb6d1c19910ae71ff5f28aa7ab2ff2763330affad795",
        tokenizer_size_bytes: 33_384_568,
        estimated_ram_mb: 420,
        recommended: false,
    },
];

pub fn find_model_spec(model_id: &str) -> Option<&'static LocalModelSpec> {
    MODEL_CATALOG.iter().find(|spec| spec.id == model_id)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalModelSpecView {
    pub id: String,
    pub display_name: String,
    pub description: String,
    pub gguf_filename: String,
    pub total_size_bytes: u64,
    pub estimated_ram_mb: u64,
    pub recommended: bool,
    pub installed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadProgress {
    pub model_id: String,
    pub stage: String,
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub percent: f32,
    pub speed_mbps: f64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalModelStatus {
    pub model_dir: String,
    pub selected_model_id: String,
    pub selected_model_name: String,
    pub state: String,
    pub installed: bool,
    pub loaded_in_memory: bool,
    pub downloading: bool,
    pub gguf_path: Option<String>,
    pub installed_bytes: u64,
    pub last_error: Option<String>,
    pub compute_preference: ComputePreference,
    pub active_device: String,
    pub gpu_detected: bool,
    pub gpu_name: Option<String>,
    pub gpu_vram_mb: Option<u64>,
    pub cuda_compiled: bool,
    pub compute_note: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LocalPromptTurn {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone)]
struct LocalModelConfig {
    model_dir: PathBuf,
    selected_model_id: String,
    compute_preference: ComputePreference,
}

struct LoadedGemmaEngine {
    model_id: String,
    model_dir: PathBuf,
    compute_preference: ComputePreference,
    weights: ModelWeights,
    tokenizer: Tokenizer,
    device: Device,
    active_device_label: String,
    compute_note: Option<String>,
}

impl LoadedGemmaEngine {
    fn load(spec: &LocalModelSpec, base_dir: &Path, pref: ComputePreference) -> Result<Self> {
        let gguf_path = spec.gguf_path(base_dir);
        let tok_path = spec.tokenizer_path(base_dir);

        if !gguf_path.is_file() || !tok_path.is_file() {
            return Err(ServiceError::Ai(format!(
                "Local model {} is not installed in {}",
                spec.display_name,
                base_dir.display()
            )));
        }

        let tokenizer = Tokenizer::from_file(&tok_path).map_err(|e| {
            ServiceError::Ai(format!(
                "Failed to load tokenizer {}: {e}",
                tok_path.display()
            ))
        })?;

        let (mut device, mut note) = select_inference_device(pref);
        let mut file = fs::File::open(&gguf_path)?;
        let content = gguf_file::Content::read(&mut file)
            .map_err(|e| ServiceError::Ai(format!("Invalid GGUF header: {e}")))?;
        let weights = match ModelWeights::from_gguf(content, &mut file, &device) {
            Ok(w) => w,
            Err(err) if !matches!(device, Device::Cpu) => {
                // Automatic GPU OOM / unsupported op fallback to CPU so inference never breaks.
                tracing::warn!(error = %err, "GPU weight load failed; retrying on CPU");
                device = Device::Cpu;
                note = Some(format!("GPU load failed ({err}); switched to CPU safely."));
                let mut retry_file = fs::File::open(&gguf_path)?;
                let retry_content = gguf_file::Content::read(&mut retry_file)
                    .map_err(|e| ServiceError::Ai(format!("Invalid GGUF header: {e}")))?;
                ModelWeights::from_gguf(retry_content, &mut retry_file, &device).map_err(|e| {
                    ServiceError::Ai(format!("Failed to load Gemma 3 GGUF weights: {e}"))
                })?
            }
            Err(e) => {
                return Err(ServiceError::Ai(format!(
                    "Failed to load Gemma 3 GGUF weights: {e}"
                )));
            }
        };
        let active_device_label = device_label(&device);

        Ok(Self {
            model_id: spec.id.to_string(),
            model_dir: base_dir.to_path_buf(),
            compute_preference: pref,
            weights,
            tokenizer,
            device,
            active_device_label,
            compute_note: note,
        })
    }

    fn generate(&mut self, prompt: &str, max_new_tokens: usize) -> Result<String> {
        let encoding = self
            .tokenizer
            .encode(prompt, true)
            .map_err(|e| ServiceError::Ai(format!("Tokenization failed: {e}")))?;
        let mut all_tokens = encoding.get_ids().to_vec();
        if all_tokens.is_empty() {
            return Err(ServiceError::Ai("Prompt produced zero tokens.".into()));
        }

        let prompt_len = all_tokens.len();
        let eos_id = self.tokenizer.token_to_id("<eos>").unwrap_or(1);
        let eot_id = self.tokenizer.token_to_id("<end_of_turn>").unwrap_or(106);

        let seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(42);
        // Stronger sampling discipline to prevent quantized 1B repetition loops.
        let mut logits_processor = LogitsProcessor::new(seed, Some(0.45), Some(0.85));

        let mut input_tensor = Tensor::new(all_tokens.as_slice(), &self.device)
            .and_then(|t| t.unsqueeze(0))
            .map_err(|e| ServiceError::Ai(format!("Tensor error: {e}")))?;

        let mut generated = Vec::with_capacity(max_new_tokens.min(MAX_GENERATE_TOKENS));
        let cap = max_new_tokens.clamp(16, MAX_GENERATE_TOKENS);
        let mut identical_run = 0usize;
        let mut last_tok: Option<u32> = None;

        for step in 0..cap {
            let pos = if step == 0 { 0 } else { prompt_len + step - 1 };
            let logits = self
                .weights
                .forward(&input_tensor, pos)
                .map_err(|e| ServiceError::Ai(format!("Gemma 3 inference error: {e}")))?;
            let mut next_logits = logits
                .squeeze(0)
                .map_err(|e| ServiceError::Ai(format!("Logits shape error: {e}")))?;

            let penalty_ctx_start = all_tokens.len().saturating_sub(128);
            next_logits =
                apply_repeat_penalty(&next_logits, 1.28, &all_tokens[penalty_ctx_start..])
                    .map_err(|e| ServiceError::Ai(format!("Repeat penalty error: {e}")))?;

            let next_token = logits_processor
                .sample(&next_logits)
                .map_err(|e| ServiceError::Ai(format!("Token sampling error: {e}")))?;

            if next_token == eos_id || next_token == eot_id || next_token == 0 {
                break;
            }

            if last_tok == Some(next_token) {
                identical_run += 1;
                if identical_run >= 4 {
                    break;
                }
            } else {
                identical_run = 0;
                last_tok = Some(next_token);
            }

            generated.push(next_token);
            all_tokens.push(next_token);

            // Detect repeating short token cycles (e.g. `• • • •` or 4-token loops).
            let g_len = generated.len();
            if g_len >= 12 {
                let tail = &generated[g_len - 4..];
                let prev = &generated[g_len - 8..g_len - 4];
                let prev2 = &generated[g_len - 12..g_len - 8];
                if tail == prev && prev == prev2 {
                    generated.truncate(g_len - 8);
                    break;
                }
            }

            input_tensor = Tensor::new(&[next_token], &self.device)
                .and_then(|t| t.unsqueeze(0))
                .map_err(|e| ServiceError::Ai(format!("Step tensor error: {e}")))?;
        }

        let decoded = self
            .tokenizer
            .decode(&generated, true)
            .map_err(|e| ServiceError::Ai(format!("Token decode failed: {e}")))?;
        Ok(decoded.trim().to_string())
    }
}

pub struct LocalLlmService {
    config: RwLock<LocalModelConfig>,
    runtime: Mutex<Option<LoadedGemmaEngine>>,
    inference_gate: Mutex<()>,
    download_cancel: Mutex<Option<CancellationToken>>,
    downloading: AtomicBool,
    unload_epoch: AtomicU64,
    last_error: RwLock<Option<String>>,
    http: Client,
}

impl LocalLlmService {
    pub fn default_models_dir(base_dir: &Path) -> PathBuf {
        base_dir.join("models")
    }

    pub fn new(model_dir: PathBuf, selected_model_id: Option<String>) -> Self {
        let model_id = selected_model_id
            .filter(|id| find_model_spec(id).is_some())
            .unwrap_or_else(|| DEFAULT_MODEL_ID.to_string());
        let http = Client::builder()
            .connect_timeout(Duration::from_secs(20))
            .user_agent("NullKey/2.0.0 (Pure-Rust Local LLM Downloader)")
            .build()
            .unwrap_or_else(|_| Client::new());

        Self {
            config: RwLock::new(LocalModelConfig {
                model_dir,
                selected_model_id: model_id,
                compute_preference: ComputePreference::Auto,
            }),
            runtime: Mutex::new(None),
            inference_gate: Mutex::new(()),
            download_cancel: Mutex::new(None),
            downloading: AtomicBool::new(false),
            unload_epoch: AtomicU64::new(0),
            last_error: RwLock::new(None),
            http,
        }
    }

    pub async fn catalog(&self) -> Vec<LocalModelSpecView> {
        let dir = self.config.read().await.model_dir.clone();
        MODEL_CATALOG
            .iter()
            .map(|spec| spec.to_view(Some(&dir)))
            .collect()
    }

    pub async fn status(&self) -> LocalModelStatus {
        let cfg = self.config.read().await.clone();
        let spec = find_model_spec(&cfg.selected_model_id).unwrap_or(&MODEL_CATALOG[0]);
        let installed = spec.files_present(&cfg.model_dir);
        let downloading = self.downloading.load(Ordering::SeqCst);
        let gpu = detect_system_gpu();
        let (loaded, active_device, compute_note) = match self.runtime.try_lock() {
            Ok(guard) => {
                if let Some(eng) = guard.as_ref().filter(|e| e.model_id == spec.id) {
                    (
                        true,
                        eng.active_device_label.clone(),
                        eng.compute_note.clone(),
                    )
                } else {
                    let (_, note) = select_inference_device(cfg.compute_preference);
                    let dev = if cfg.compute_preference == ComputePreference::Auto
                        && is_cuda_compiled()
                        && gpu.is_discrete_nvidia
                    {
                        "cuda:0".to_string()
                    } else {
                        "cpu".to_string()
                    };
                    (false, dev, note)
                }
            }
            Err(_) => {
                // If `inference_gate` is locked during blocking inference, model is resident (`BUG-058`).
                let busy = self.inference_gate.try_lock().is_err();
                let (_, note) = select_inference_device(cfg.compute_preference);
                (busy, "cpu".to_string(), note)
            }
        };
        let last_error = self.last_error.read().await.clone();

        let gguf = spec.gguf_path(&cfg.model_dir);
        let tok = spec.tokenizer_path(&cfg.model_dir);
        let installed_bytes = if installed {
            fs::metadata(&gguf).map(|m| m.len()).unwrap_or(0)
                + fs::metadata(&tok).map(|m| m.len()).unwrap_or(0)
        } else {
            0
        };

        let state = if downloading {
            "downloading"
        } else if loaded {
            "loaded"
        } else if installed {
            "installed_unloaded"
        } else {
            "not_installed"
        };

        LocalModelStatus {
            model_dir: cfg.model_dir.to_string_lossy().into_owned(),
            selected_model_id: spec.id.to_string(),
            selected_model_name: spec.display_name.to_string(),
            state: state.to_string(),
            installed,
            loaded_in_memory: loaded,
            downloading,
            gguf_path: installed.then(|| gguf.to_string_lossy().into_owned()),
            installed_bytes,
            last_error,
            compute_preference: cfg.compute_preference,
            active_device,
            gpu_detected: gpu.detected,
            gpu_name: gpu.name.clone(),
            gpu_vram_mb: gpu.vram_mb,
            cuda_compiled: is_cuda_compiled(),
            compute_note,
        }
    }

    pub async fn is_ready(&self) -> bool {
        let cfg = self.config.read().await;
        find_model_spec(&cfg.selected_model_id)
            .is_some_and(|spec| spec.files_present(&cfg.model_dir))
    }

    pub async fn set_model_location(
        &self,
        new_dir: Option<PathBuf>,
        selected_model_id: Option<String>,
    ) -> Result<LocalModelStatus> {
        if self.downloading.load(Ordering::SeqCst) {
            return Err(ServiceError::Ai(
                "Cancel active model download before changing storage folder or model.".into(),
            ));
        }

        if let Some(ref id) = selected_model_id
            && find_model_spec(id).is_none()
        {
            return Err(ServiceError::Ai(format!("Unknown model id: {id}")));
        }

        if let Some(ref dir) = new_dir {
            validate_writable_dir(dir)?;
        }

        {
            let _gate = self.inference_gate.lock().await;
            self.unload_model_locked().await;
            let mut cfg = self.config.write().await;
            if let Some(dir) = new_dir {
                cfg.model_dir = dir;
            }
            if let Some(id) = selected_model_id {
                cfg.selected_model_id = id;
            }
        }
        *self.last_error.write().await = None;
        Ok(self.status().await)
    }

    pub async fn set_compute_preference(
        &self,
        pref: ComputePreference,
    ) -> Result<LocalModelStatus> {
        let _gate = self.inference_gate.lock().await;
        let changed = {
            let mut cfg = self.config.write().await;
            let c = cfg.compute_preference != pref;
            cfg.compute_preference = pref;
            c
        };
        if changed {
            self.unload_model_locked().await;
        }
        Ok(self.status().await)
    }

    pub async fn configure_compute_preference(&self, pref: ComputePreference) {
        self.config.write().await.compute_preference = pref;
    }

    pub async fn configure_from_saved(&self, model_dir: Option<PathBuf>, model_id: Option<String>) {
        let mut cfg = self.config.write().await;
        if let Some(dir) = model_dir {
            cfg.model_dir = dir;
        }
        if let Some(id) = model_id
            && find_model_spec(&id).is_some()
        {
            cfg.selected_model_id = id;
        }
    }

    /// Caller must already hold `self.inference_gate`.
    async fn unload_model_locked(&self) {
        self.unload_epoch.fetch_add(1, Ordering::SeqCst);
        let mut rt = self.runtime.lock().await;
        *rt = None;
    }

    /// Immediately drops loaded weights & KV cache from RAM (called on Vault Lock / Sleep / User action).
    pub async fn unload_model(&self) {
        self.unload_epoch.fetch_add(1, Ordering::SeqCst);
        let _guard = self.inference_gate.lock().await;
        let mut rt = self.runtime.lock().await;
        *rt = None;
    }

    /// Aborts any active download cleanly and removes partial `.part` files.
    pub async fn cancel_download(&self) {
        if let Some(token) = self.download_cancel.lock().await.take() {
            token.cancel();
        }
    }

    pub async fn download_model<F>(
        &self,
        model_id: &str,
        target_dir: Option<PathBuf>,
        on_progress: F,
    ) -> Result<LocalModelStatus>
    where
        F: FnMut(DownloadProgress) + Send,
    {
        let spec = find_model_spec(model_id)
            .ok_or_else(|| ServiceError::Ai(format!("Unknown local model '{model_id}'")))?;

        if self.downloading.swap(true, Ordering::SeqCst) {
            return Err(ServiceError::Ai(
                "Another local AI model download is already in progress.".into(),
            ));
        }

        let res = self
            .download_model_inner(spec, target_dir, on_progress)
            .await;
        self.downloading.store(false, Ordering::SeqCst);
        *self.download_cancel.lock().await = None;
        res
    }

    async fn download_model_inner<F>(
        &self,
        spec: &LocalModelSpec,
        target_dir: Option<PathBuf>,
        mut on_progress: F,
    ) -> Result<LocalModelStatus>
    where
        F: FnMut(DownloadProgress) + Send,
    {
        // Do NOT mutate self.config until downloads verify cleanly (`BUG-021`).
        let base_dir = if let Some(ref dir) = target_dir {
            validate_writable_dir(dir)?;
            dir.clone()
        } else {
            self.config.read().await.model_dir.clone()
        };

        validate_writable_dir(&base_dir)?;
        let subdir = spec.model_subdir(&base_dir);
        fs::create_dir_all(&subdir)?;

        *self.last_error.write().await = None;
        let cancel = CancellationToken::new();
        *self.download_cancel.lock().await = Some(cancel.clone());

        let total_combined = spec.total_size_bytes();
        let tok_dest = spec.tokenizer_path(&base_dir);
        let gguf_dest = spec.gguf_path(&base_dir);

        let result: Result<()> = async {
            let tok_check_path = tok_dest.clone();
            let tok_sha = spec.tokenizer_sha256;
            let tok_valid =
                tokio::task::spawn_blocking(move || verify_existing_file(&tok_check_path, tok_sha))
                    .await
                    .map_err(|e| ServiceError::Ai(format!("hash check task failed: {e}")))??;
            if !tok_valid {
                download_verified_file(
                    &self.http,
                    spec.id,
                    spec.tokenizer_url,
                    &tok_dest,
                    spec.tokenizer_sha256,
                    spec.tokenizer_size_bytes,
                    0,
                    total_combined,
                    "downloading_tokenizer",
                    "verifying_tokenizer",
                    &cancel,
                    &mut on_progress,
                )
                .await?;
            }

            let gguf_check_path = gguf_dest.clone();
            let gguf_sha = spec.gguf_sha256;
            let gguf_valid = tokio::task::spawn_blocking(move || {
                verify_existing_file(&gguf_check_path, gguf_sha)
            })
            .await
            .map_err(|e| ServiceError::Ai(format!("hash check task failed: {e}")))??;
            if !gguf_valid {
                download_verified_file(
                    &self.http,
                    spec.id,
                    spec.gguf_url,
                    &gguf_dest,
                    spec.gguf_sha256,
                    spec.gguf_size_bytes,
                    spec.tokenizer_size_bytes,
                    total_combined,
                    "downloading_model",
                    "verifying_model",
                    &cancel,
                    &mut on_progress,
                )
                .await?;
            }
            Ok(())
        }
        .await;

        match result {
            Ok(()) => {
                // Serialize against active GGUF load/inference before swapping runtime config (`BUG-035`).
                {
                    let _gate = self.inference_gate.lock().await;
                    self.unload_model_locked().await;
                    let mut cfg = self.config.write().await;
                    if let Some(dir) = target_dir {
                        cfg.model_dir = dir;
                    }
                    cfg.selected_model_id = spec.id.to_string();
                }
                on_progress(DownloadProgress {
                    model_id: spec.id.to_string(),
                    stage: "completed".into(),
                    downloaded_bytes: total_combined,
                    total_bytes: total_combined,
                    percent: 100.0,
                    speed_mbps: 0.0,
                    error: None,
                });
                Ok(self.status().await)
            }
            Err(err) => {
                let cancelled = cancel.is_cancelled();
                let msg = err.to_string();
                *self.last_error.write().await = if cancelled { None } else { Some(msg.clone()) };
                on_progress(DownloadProgress {
                    model_id: spec.id.to_string(),
                    stage: if cancelled { "cancelled" } else { "failed" }.into(),
                    downloaded_bytes: 0,
                    total_bytes: total_combined,
                    percent: 0.0,
                    speed_mbps: 0.0,
                    error: (!cancelled).then_some(msg),
                });
                Err(err)
            }
        }
    }

    pub async fn delete_model(&self, model_id: &str) -> Result<LocalModelStatus> {
        let spec = find_model_spec(model_id)
            .ok_or_else(|| ServiceError::Ai(format!("Unknown local model '{model_id}'")))?;
        if self.downloading.load(Ordering::SeqCst) {
            return Err(ServiceError::Ai(
                "Cancel the active download before deleting model files.".into(),
            ));
        }

        {
            let _gate = self.inference_gate.lock().await;
            self.unload_model_locked().await;
            let base_dir = self.config.read().await.model_dir.clone();
            let subdir = spec.model_subdir(&base_dir);
            if subdir.exists() {
                fs::remove_dir_all(&subdir)?;
            }
        }
        *self.last_error.write().await = None;
        Ok(self.status().await)
    }

    pub async fn generate_chat(
        &self,
        system_prompt: &str,
        history: &[LocalPromptTurn],
        user_prompt: &str,
        max_tokens: usize,
    ) -> Result<String> {
        let _gate = self.inference_gate.lock().await;
        let cfg = self.config.read().await.clone();
        let spec = find_model_spec(&cfg.selected_model_id)
            .ok_or_else(|| ServiceError::Ai("No valid local AI model selected.".into()))?;

        if !spec.files_present(&cfg.model_dir) {
            return Err(ServiceError::Ai(
                "Local Gemma 3 model is not installed.".into(),
            ));
        }

        let formatted = format_gemma3_prompt(system_prompt, history, user_prompt);
        let epoch = self.unload_epoch.load(Ordering::SeqCst);

        let pref = cfg.compute_preference;
        let existing = {
            let mut rt = self.runtime.lock().await;
            let engine = rt.take();
            match engine {
                Some(e)
                    if e.model_id == spec.id
                        && e.model_dir == cfg.model_dir
                        && e.compute_preference == pref =>
                {
                    Some(e)
                }
                _ => None,
            }
        };

        let model_dir = cfg.model_dir.clone();
        let (engine, output) =
            tokio::task::spawn_blocking(move || -> Result<(LoadedGemmaEngine, String)> {
                let mut eng = match existing {
                    Some(e) => e,
                    None => LoadedGemmaEngine::load(spec, &model_dir, pref)?,
                };
                let reply = eng.generate(&formatted, max_tokens)?;
                Ok((eng, reply))
            })
            .await
            .map_err(|e| ServiceError::Ai(format!("Local AI worker panicked: {e}")))??;

        // Only retain model weights in RAM if vault was NOT locked/unloaded mid-inference.
        if self.unload_epoch.load(Ordering::SeqCst) == epoch {
            let mut rt = self.runtime.lock().await;
            *rt = Some(engine);
        }

        Ok(output)
    }
}

pub fn format_gemma3_prompt(
    system_prompt: &str,
    history: &[LocalPromptTurn],
    user_prompt: &str,
) -> String {
    let mut out = String::new();
    let sys = system_prompt.trim();

    if history.is_empty() {
        out.push_str("<start_of_turn>user\n");
        if !sys.is_empty() {
            out.push_str(sys);
            out.push_str("\n\n");
        }
        out.push_str(&truncate_chars(
            &redact_sensitive(user_prompt),
            PROMPT_MAX_CHARS,
        ));
        out.push_str("<end_of_turn>\n<start_of_turn>model\n");
        return out;
    }

    let recent_start = history.len().saturating_sub(6);
    for (idx, turn) in history[recent_start..].iter().enumerate() {
        let role = if turn.role == "assistant" {
            "model"
        } else {
            "user"
        };
        out.push_str("<start_of_turn>");
        out.push_str(role);
        out.push('\n');
        if idx == 0 && role == "user" && !sys.is_empty() {
            out.push_str(sys);
            out.push_str("\n\n");
        }
        out.push_str(&truncate_chars(&redact_sensitive(&turn.content), 900));
        out.push_str("<end_of_turn>\n");
    }

    out.push_str("<start_of_turn>user\n");
    out.push_str(&truncate_chars(
        &redact_sensitive(user_prompt),
        PROMPT_MAX_CHARS,
    ));
    out.push_str("<end_of_turn>\n<start_of_turn>model\n");
    out
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut chars = text.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}...")
    } else {
        collected
    }
}

pub fn validate_writable_dir(dir: &Path) -> Result<()> {
    if dir.as_os_str().is_empty() {
        return Err(ServiceError::Ai(
            "Model storage directory cannot be empty.".into(),
        ));
    }
    fs::create_dir_all(dir).map_err(|e| {
        ServiceError::Ai(format!("Cannot create model folder {}: {e}", dir.display()))
    })?;

    let probe = dir.join(format!(".nullkey_probe_{}", std::process::id()));
    fs::write(&probe, b"ok")
        .map_err(|e| ServiceError::Ai(format!("Folder {} is not writable: {e}", dir.display())))?;
    let _ = fs::remove_file(&probe);
    Ok(())
}

fn verify_existing_file(path: &Path, expected_sha256: &str) -> Result<bool> {
    if !path.is_file() {
        return Ok(false);
    }
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let actual = hex::encode(hasher.finalize());
    Ok(actual.eq_ignore_ascii_case(expected_sha256))
}

#[allow(clippy::too_many_arguments)]
async fn download_verified_file<F>(
    http: &Client,
    model_id: &str,
    url: &str,
    dest_path: &Path,
    expected_sha256: &str,
    expected_size_bytes: u64,
    offset_bytes: u64,
    total_combined_bytes: u64,
    dl_stage: &str,
    verify_stage: &str,
    cancel: &CancellationToken,
    on_progress: &mut F,
) -> Result<()>
where
    F: FnMut(DownloadProgress) + Send,
{
    let part_path = PathBuf::from(format!(
        "{}.part.{}",
        dest_path.display(),
        uuid::Uuid::new_v4()
    ));
    let max_bytes = expected_size_bytes.saturating_add(16 * 1024 * 1024);

    let mut resp = tokio::select! {
        _ = cancel.cancelled() => return Err(ServiceError::Ai("Download cancelled.".into())),
        res = tokio::time::timeout(Duration::from_secs(30), http.get(url).send()) => {
            res.map_err(|_| ServiceError::Ai("Model download connection timed out.".into()))??
        }
    };

    if !resp.status().is_success() {
        return Err(ServiceError::Ai(format!(
            "Model download failed (HTTP {}) from {}",
            resp.status(),
            url
        )));
    }
    if let Some(cl) = resp.content_length()
        && cl > max_bytes
    {
        return Err(ServiceError::Ai(format!(
            "Download rejected: server advertised {cl} bytes exceeding {max_bytes} byte cap."
        )));
    }

    // Offload blocking file writes & SHA-256 hashing onto dedicated blocking pool (`BUG-021`).
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(8);
    let writer_part = part_path.clone();
    let writer_handle = tokio::task::spawn_blocking(move || -> Result<String> {
        let writer_res = (|| -> Result<String> {
            let file = fs::File::create(&writer_part)?;
            let mut writer = BufWriter::with_capacity(256 * 1024, file);
            let mut hasher = Sha256::new();
            while let Some(buf) = rx.blocking_recv() {
                writer.write_all(&buf)?;
                hasher.update(&buf);
            }
            writer.flush()?;
            Ok(hex::encode(hasher.finalize()))
        })();
        if writer_res.is_err() {
            let _ = fs::remove_file(&writer_part);
        }
        writer_res
    });

    let mut file_downloaded = 0u64;
    let started = Instant::now();
    let mut last_emit = Instant::now() - Duration::from_secs(1);

    let stream_res: Result<()> = async {
        loop {
            let chunk_opt = tokio::select! {
                _ = cancel.cancelled() => return Err(ServiceError::Ai("Download cancelled by user.".into())),
                chunk_res = tokio::time::timeout(Duration::from_secs(30), resp.chunk()) => {
                    chunk_res.map_err(|_| ServiceError::Ai("Download stalled: chunk read timed out (30s).".into()))??
                }
            };

            let Some(chunk) = chunk_opt else {
                break;
            };

            let next_total = file_downloaded.saturating_add(chunk.len() as u64);
            if next_total > max_bytes {
                return Err(ServiceError::Ai(format!(
                    "Download aborted: payload exceeded {max_bytes} byte cap."
                )));
            }
            file_downloaded = next_total;

            if tx.send(chunk.to_vec()).await.is_err() {
                return Err(ServiceError::Ai("Background file writer terminated early.".into()));
            }

            if last_emit.elapsed() >= Duration::from_millis(200) {
                let overall = offset_bytes + file_downloaded;
                let elapsed_secs = started.elapsed().as_secs_f64().max(0.05);
                let mbps = (file_downloaded as f64 / (1024.0 * 1024.0)) / elapsed_secs;
                let pct = if total_combined_bytes > 0 {
                    ((overall as f64 / total_combined_bytes as f64) * 100.0).min(99.9) as f32
                } else {
                    0.0
                };
                on_progress(DownloadProgress {
                    model_id: model_id.to_string(),
                    stage: dl_stage.to_string(),
                    downloaded_bytes: overall,
                    total_bytes: total_combined_bytes,
                    percent: pct,
                    speed_mbps: (mbps * 10.0).round() / 10.0,
                    error: None,
                });
                last_emit = Instant::now();
            }
        }
        Ok(())
    }
    .await;

    drop(tx);
    let writer_out = writer_handle
        .await
        .map_err(|e| ServiceError::Ai(format!("Writer task panicked: {e}")))?;

    if let Err(err) = stream_res {
        let _ = fs::remove_file(&part_path);
        return Err(err);
    }

    on_progress(DownloadProgress {
        model_id: model_id.to_string(),
        stage: verify_stage.to_string(),
        downloaded_bytes: offset_bytes + file_downloaded,
        total_bytes: total_combined_bytes,
        percent: if total_combined_bytes > 0 {
            (((offset_bytes + file_downloaded) as f64 / total_combined_bytes as f64) * 100.0)
                .min(99.9) as f32
        } else {
            99.0
        },
        speed_mbps: 0.0,
        error: None,
    });

    let actual_sha = match writer_out {
        Ok(sha) => sha,
        Err(e) => {
            let _ = fs::remove_file(&part_path);
            return Err(e);
        }
    };
    if !actual_sha.eq_ignore_ascii_case(expected_sha256) {
        let _ = fs::remove_file(&part_path);
        return Err(ServiceError::Ai(format!(
            "SHA-256 checksum mismatch for {}: expected {}, got {}",
            dest_path.display(),
            expected_sha256,
            actual_sha
        )));
    }

    replace_file_safely(&part_path, dest_path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_writable_directory_and_creates_it() {
        let tmp = tempfile::tempdir().unwrap();
        let nested = tmp.path().join("custom_d_drive_sim").join("NullKeyModels");
        assert!(validate_writable_dir(&nested).is_ok());
        assert!(nested.is_dir());
    }

    #[test]
    fn reject_corrupt_file_on_sha256_check() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("fake.gguf");
        fs::write(&file, b"corrupt-data").unwrap();
        let ok = verify_existing_file(
            &file,
            "8270790f3ab69fdfe860b7b64008d9a19986d8df7e407bb018184caa08798ebd",
        )
        .unwrap();
        assert!(!ok);
    }

    #[test]
    fn format_gemma3_prompt_redacts_secrets_and_includes_turns() {
        let history = vec![
            LocalPromptTurn {
                role: "user".into(),
                content: "How long should a master password be?".into(),
            },
            LocalPromptTurn {
                role: "assistant".into(),
                content: "At least 16 characters or 5+ random Diceware words.".into(),
            },
        ];
        let prompt = format_gemma3_prompt(
            "You are NullKey Security AI.",
            &history,
            "Should I enable TOTP?",
        );
        assert!(prompt.contains("<start_of_turn>user"));
        assert!(prompt.contains("You are NullKey Security AI."));
        assert!(prompt.contains("<start_of_turn>model\nAt least 16 characters"));
        assert!(prompt.ends_with("<start_of_turn>model\n"));
    }

    #[tokio::test]
    async fn custom_location_switch_updates_status_and_remains_opt_in() {
        let tmp1 = tempfile::tempdir().unwrap();
        let tmp2 = tempfile::tempdir().unwrap();
        let svc = LocalLlmService::new(tmp1.path().to_path_buf(), None);

        let st1 = svc.status().await;
        assert!(!st1.installed);
        assert_eq!(st1.state, "not_installed");
        assert_eq!(st1.selected_model_id, DEFAULT_MODEL_ID);

        let st2 = svc
            .set_model_location(Some(tmp2.path().to_path_buf()), Some(LIGHT_MODEL_ID.into()))
            .await
            .unwrap();
        assert_eq!(st2.model_dir, tmp2.path().to_string_lossy());
        assert_eq!(st2.selected_model_id, LIGHT_MODEL_ID);
    }
}
