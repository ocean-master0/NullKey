# Spec 35 — Native GPU AI Engine (`llama.cpp` Vulkan / Optional CUDA)

**Status:** Planning Only (No Code Changes Yet — Awaiting Approval)  
**Target:** NullKey v2.3.x (Windows 10/11 x64 primary; core HTTP/process manager cross-platform)  
**Builds On:**
- `crates/apm-services/src/local_llm.rs` (GPU detection, `ComputePreference`, verified SHA-256 downloader, Pure-Rust `candle` CPU fallback)
- `crates/apm-services/src/ai_assistant.rs` (CSPRNG password router, security-only domain guard, degeneration detector, AI Note Polisher, metadata-only audit)
- `crates/apm-services/src/sanitize.rs` (`sanitize_ai_response_preserve_lines`, `is_degenerate_ai_output`, `redact_sensitive`)
- `crates/apm-ui/src-tauri/src/commands/ai.rs` & `src-tauri/src/state.rs` (vault lock invalidation & `lock_epoch` race protection)
- `crates/apm-ui/src-tauri/src/platform/windows.rs` (Win32 `available_disk_bytes`, `CREATE_NO_WINDOW`)
- `crates/apm-ui/frontend/src/features/ai/AiWorkspace.tsx` (Local Model C:/D: UI & Compute Engine card)

---

## 1. Goals & Why This Architecture Wins

NullKey v2.2.0 already auto-detects GPUs (e.g., `NVIDIA GeForce RTX 2050 · 4.0 GB VRAM`), routes passwords strictly to OS CSPRNG, prevents repetition loops, and polishes Secure Notes safely. However, in-process `candle-core` has two hard limits on Windows:
1. **CPU-Only by Default:** Enabling `candle-core/cuda` requires compile-time NVIDIA CUDA Toolkit (`nvcc`), breaks CI portability, supports **NVIDIA only** (zero AMD/Intel GPU support), and balloons the installer to **`200–500 MB`** with runtime DLLs (`cudart`/`cublas`).
2. **Limited Model Ecosystem:** `candle` only loads `Gemma 3 1B` (`Q4_K_M`), which struggles with complex Hinglish reasoning and long note rewriting compared to modern `3B` models.

### Solution: On-Demand Official `llama.cpp` Engine (`Vulkan` Default + Optional `CUDA`)
Same industry-standard architecture used by **LM Studio, Jan.ai, GPT4All, and AnythingLLM** — engineered to NullKey's zero-leak desktop security bar:

| Property | Value |
| --- | --- |
| **NullKey Main Installer Size** | Stays tiny (**`~9 MB`**) — zero CUDA DLL bloat, zero C++ compile in CI |
| **Ollama Required?** | **No** — zero external apps, zero background Windows services |
| **GPU Support** | **NVIDIA RTX/GTX, AMD Radeon, AND Intel Arc/Iris** via **Vulkan** (default ~15–25 MB zip); optional **CUDA** zip for NVIDIA peak speed |
| **Storage Location** | **User-chosen custom folder** on `C:`, `D:`, `E:`, or external SSD (e.g., `D:\NullKeyAI\`) |
| **Registry / PATH Pollution** | **Zero** — 100% self-contained portable folder |
| **1-Click Clean Uninstall** | Deletes **`engine\` AND `models\`** cleanly (after stopping process & verifying canonical path!) |
| **CPU Fallback** | Pure-Rust `candle` (`Gemma 3 1B`) + CSPRNG + deterministic security knowledge stay intact |

---

## 2. Portable Custom-Folder Disk Layout (`C:` / `D:` / Any Drive)

Users pick **one root folder** (e.g., `D:\NullKeyAI\`) in **AI Assistant → Local AI Engine**. NullKey manages everything strictly inside it:

```text
D:\NullKeyAI\                                 # User-selected custom directory (never AppData vault DB!)
├── .nullkey_ai_marker.json                   # Ownership marker (version, created_at, app_id="com.nullkey.vault")
├── engine\                                   # Managed llama.cpp binaries (100% removable)
│   ├── llama-server.exe                      # Official GitHub release binary (SHA-256 verified)
│   ├── ggml-vulkan.dll / *.dll               # Backend DLLs from the exact same verified archive
│   └── engine-manifest.json                  # Installed version tag, backend ("vulkan"|"cuda"|"cpu"), SHA-256
├── models\                                   # Managed GGUF weights (compatible with existing Gemma 3 files!)
│   ├── qwen2.5-3b-instruct-q4\
│   │   └── qwen2.5-3b-instruct-q4_k_m.gguf   # ~1.93 GB (Recommended for 4 GB VRAM like RTX 2050)
│   ├── llama-3.2-3b-instruct-q4\
│   │   └── llama-3.2-3b-instruct-q4_k_m.gguf # ~2.02 GB (Great concise English & Note Polishing)
│   └── gemma-3-1b-it-q4\
│       ├── gemma-3-1b-it-Q4_K_M.gguf         # ~806 MB (Legacy/low-VRAM fallback — reused seamlessly!)
│       └── tokenizer.json                    # Required only for Pure-Rust candle fallback
└── .staging\                                 # Temporary download/extract area (auto-cleaned on startup/cancel)
```

> **Safety Rule:** NullKey creates `.nullkey_ai_marker.json` inside the AI directory and **refuses** to install directly into drive roots (`C:\`, `D:\`), `C:\Windows\`, `C:\Program Files\`, NullKey's AppData vault directory, or any Quantum Safe folder.

---

## 3. Hardened Runtime Architecture & Process Security

Unlike a normal sidecar, `llama-server.exe` handles sensitive prompts (user security questions & non-secret note text). Therefore, **6 mandatory hardening layers** protect every session:

```mermaid
flowchart TB
    UI["React UI (AI Chat / Note Polisher)"] -->|Tauri IPC| CMD["commands/ai.rs"]
    CMD --> AI["AiAssistant Router"]
    AI -->|1. Password Gen?| CSPRNG["OS CSPRNG (Zero LLM!)"]
    AI -->|2. Remote Gateway?| GW["PQC Gateway (if configured)"]
    AI -->|3. GPU Engine Ready?| LE["llama_engine.rs (Managed Sidecar)"]
    AI -->|4. Candle Installed?| CANDLE["local_llm.rs (Pure-Rust CPU)"]
    AI -->|5. Ollama Set?| OLLAMA["Local Ollama (Optional)"]
    AI -->|6. Always Available| DET["Built-in Security Knowledge & Lossless Note Formatter"]
    LE -->|"127.0.0.1:<ephemeral> + 256-bit Bearer Token"| SRV["llama-server.exe (Bound to Win32 Job Object)"]
    SRV -->|"Vulkan / CUDA (-ngl 99)"| GPU["RTX 2050 / AMD / Intel GPU"]
```

### Mandatory 6 Security Controls for `llama-server.exe`
1. **Loopback-Only Ephemeral Port:** `--host 127.0.0.1 --port <os_assigned_free_port>` — **never** `0.0.0.0`, zero LAN exposure.
2. **Per-Launch 256-Bit API Key:** Generate a fresh CSPRNG 32-byte hex secret on **every** start and pass it via **`--api-key-file` / env var** (or restricted temp key file deleted immediately after startup — preferred over CLI args so other processes inspecting `GetCommandLineW` can't read the token!). All Rust HTTP requests send `Authorization: Bearer <token>`.
3. **Disable Built-in Web UI & Metrics:** Pass `--no-webui` (and restrict to `/v1/chat/completions` + `/health` only) — eliminates browser attack surface & CORS misuse.
4. **Windows Job Object (`KILL_ON_JOB_CLOSE`):** Bind the spawned `llama-server.exe` handle to a Win32 Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Even if `apm-ui.exe` crashes or is killed in Task Manager, the **Windows kernel immediately terminates `llama-server.exe`** — zero zombie processes, zero leaked VRAM!
5. **No Background Daemon + Instant Lock Kill:**
   - Spawned **lazily** on the first AI chat / note polish / audit call (not at app launch!).
   - Optional **Idle VRAM Unload** timer (default: `5 min` idle → gracefully kill process & free GPU VRAM).
   - Immediately killed & token zeroized on: **Vault Lock (`Ctrl+L`)**, **Profile Switch**, **System Suspend/Sleep**, **Win+L**, **App Exit**, **Duress Unlock**, or clicking **"Unload GPU/VRAM"**.
6. **Zero Raw Vault Secret Exposure (Unchanged Guarantee):**
   - Passwords saved in NullKey are **never** passed to `llama-server.exe` (Audit sends only `{ total, weak_count, medium_count, strong_count }`; Analyze sends metadata only).
   - Password generation **always** uses OS CSPRNG inside Rust (`ai_assistant.rs`).
   - Notes containing PEM keys (`-----BEGIN ...`), seed phrases, or high-entropy secret tokens bypass the LLM completely and use NullKey's lossless local formatter.
   - `redact_sensitive()` masks secret-like tokens before building chat prompts.
   - Prompt flag: `--no-mmap` option *(opt-in for maximum hygiene; note slightly slower load)* and disable prompt/slot disk caching (`--slot-save-path` unset!).

---

## 4. Pinned Binary Download & Supply-Chain Verification

Never download unverified executables! Follow the exact pattern from NullKey's `cloudflared` downloader:

1. **Pinned Official Release Table (`crates/apm-services/src/llama_engine.rs`):**
   - Exact pinned `llama.cpp` release tag (e.g., `bXXXX` from `https://github.com/ggml-org/llama.cpp/releases`).
   - Exact URLs + **hardcoded SHA-256 digests** + expected sizes for:
     - `windows-x64-vulkan` *(Default — works on NVIDIA RTX, AMD Radeon, Intel Arc/Iris)*
     - `windows-x64-cuda-12.4` *(Optional — peak NVIDIA speed; note cudart zip if required)*
     - `windows-x64-cpu-avx2` *(Fallback for systems with no GPU / broken Vulkan drivers)*
2. **Atomic Verified Install Pipeline:**
   - **Preflight Disk Check:** `available_disk_bytes()` verifies required space (`archive_size * 2.5 + 64 MiB`).
   - **HTTPS Download to `.staging\`:** TLS via `rustls` (no downgrade, redirects strictly validated to `github.com` / `objects.githubusercontent.com`), live progress + Cancel button (`CancellationToken`).
   - **Streaming SHA-256 Verification:** Reject & delete `.staging\` file immediately on mismatch.
   - **Safe Zip Extraction (Zip-Slip Guard):** Canonicalize every extracted path; reject `..`, drive letters, absolute paths, symlinks; extract only expected `.exe` / `.dll` files.
   - **Atomic Swap into `engine\`:** Terminate any running `llama-server.exe` first, replace `engine\` atomically, write `engine-manifest.json`, apply `restrict_file_to_owner()`.
   - **Clean `.staging\`** on success, failure, cancel, or next app startup.

> **Smart Driver Check:** Before launching `vulkan`, verify `vulkan-1.dll` loads cleanly (or run `llama-server.exe --version` smoke check under `CREATE_NO_WINDOW`). If Vulkan fails to init on an older driver/GPU, automatically offer/fallback to CPU (`--gpu-layers 0` or Pure-Rust `candle`).

---

## 5. Recommended Model Catalog (Tailored for `RTX 2050 · 4 GB VRAM`)

| Model ID | Model Name | Quant | Disk Size | Est. VRAM (4K ctx) | Best For |
| --- | --- | :---: | :---: | :---: | --- |
| **`qwen2.5-3b-instruct-q4`** *(Recommended Default)* | **Qwen 2.5 3B Instruct** | `Q4_K_M` | ~1.93 GB | ~2.6 GB | **Sharpest Hinglish + English + Security Q&A & Notes** (fits RTX 2050 4 GB easily!) |
| `llama-3.2-3b-instruct-q4` | **Llama 3.2 3B Instruct** | `Q4_K_M` | ~2.02 GB | ~2.7 GB | Crisp English rewriting, concise security summaries |
| `gemma-3-1b-it-q4` *(Lightweight / Legacy)* | **Gemma 3 1B Instruct** | `Q4_K_M` | ~806 MB | ~1.2 GB | Low-VRAM / CPU laptops; **reuses already downloaded file** |
| `gemma-3-270m-it-q4` | **Gemma 3 270M Instruct** | `Q4_K_M` | ~253 MB | ~420 MB | Ultra-light CPU fallback |

### Default Launch Flags (Tuned for 4 GB VRAM + Zero Loops)
- `-ngl 99` (when GPU active & VRAM >= model_vram + 512 MiB; else computed partial layers or `-ngl 0` CPU)
- `-c 4096` (4K context — plenty for chat + full Secure Notes without exhausting 4 GB VRAM)
- `-np 1` (single parallel slot — minimum VRAM usage)
- `--temp 0.45 --top-p 0.85 --repeat-penalty 1.18 --repeat-last-n 128`
- `--no-webui`
- `--timeout 30`
- On Windows: `CREATE_NO_WINDOW` (zero black console flash!)

---

## 6. 1-Click Clean Uninstall (`engine\` + `models\` Complete Removal)

The user explicitly requested: **1-click Clean Uninstall — pressing Delete wipes both `engine\` and `models\` completely!**

### Safe 6-Step Uninstall Sequence
1. **Explicit Confirmation Modal** *(in-app React modal — never `window.confirm`)*:
   - Shows exact root folder path (`D:\NullKeyAI\`), exact disk size to be freed (e.g., `1.95 GB`), and checkbox/clear breakdown:
     - `Remove llama.cpp engine (engine\)`
     - `Remove all downloaded models (models\)`
     - `Remove staging temp files (.staging\)`
     - *(Optionally: keep a separate "Delete Engine Only" / "Delete Model Only" button for power users, with **"Clean Uninstall All (Engine + Models)"** as the prominent 1-click action!)*
   - Clearly reassures: **"Your encrypted NullKey vault, passwords, notes, and Quantum Safe files will NOT be touched."**
2. **Stop Running Process:**
   - Cancel any active download (`CancellationToken`).
   - Stop `llama-server.exe` + wait up to `3s` for exit + force-kill via Job Object if stuck (releases Windows file locks on `.exe`/`.dll`/`.gguf`!).
   - Unload Pure-Rust `candle` weights if resident.
3. **Strict Path Containment & Marker Guard (Anti-Disaster Protection!):**
   - Canonicalize `ai_root_dir`.
   - **Refuse deletion** if path:
     - Is a drive root (`C:\`, `D:\`), system dir (`C:\Windows`, `C:\Program Files`, `%USERPROFILE%`), or NullKey vault `base_dir` / `passwords.db` parent!
     - Does **not** contain `.nullkey_ai_marker.json` with `app_id == "com.nullkey.vault"` (prevents accidentally wiping an unrelated user folder if they mistyped a path!).
4. **Delete Managed Subdirectories Only:**
   - Remove `engine\`, `models\`, `.staging\`, and `.nullkey_ai_marker.json`.
   - If the root directory (`D:\NullKeyAI\`) is now completely empty, remove the empty root folder too (if user had other unrelated files inside it, leave those untouched!).
   - Retry transient Windows file-lock errors up to 3× (`150ms` backoff).
5. **Reset State & Settings:**
   - Clear `SETTING_AI_MODEL_ID` / `SETTING_AI_MODEL_DIR` / `SETTING_LLAMA_BACKEND` in SQLite & `profiles.json` registry (`shared_ai_model_dir = None`).
   - Emit `ai-model-status-changed` so UI instantly transitions back to *"No local engine installed — CSPRNG & Offline Security Knowledge still active"*.
6. **Exact Space Freed Report:**
   - Return `{ removed_bytes, engine_removed, models_removed, root_removed, remaining_errors }`, shown in a clean emerald success toast: *"Clean uninstall complete — freed 1.96 GB (`engine\` & `models\` removed)."*

---

## 7. Unified AI Router Priority (`ai_assistant.rs`)

When the user sends a chat message, polishes a note, analyzes metadata, or runs a vault audit:

1. **Deterministic Security/CSPRNG Fast-Path (Always First!):**
   - Password/passphrase generation → **OS CSPRNG** (`0 ms`, zero hallucination).
   - Off-topic non-security prompts → polite refusal.
   - Notes containing private keys / seed phrases / dense tokens → lossless offline formatter.
2. **LLM Backend Priority (First Available & Healthy):**
   1. **PQC AI Gateway** *(if explicitly configured by user)*
   2. **Managed `llama.cpp` GPU Engine (`llama-server.exe`)** *(Vulkan / CUDA on `C:`/`D:`)* — primary fast GPU path!
   3. **Pure-Rust `candle` CPU** *(if `Gemma 3` installed without `llama.cpp`)*
   4. **Local Ollama** *(if `OLLAMA_HOST` env var explicitly set)*
3. **Quality Gate & Safety Net:**
   - Run `sanitize_ai_response_preserve_lines()` + `is_degenerate_ai_output()` on every reply.
   - If backend errors, times out, or produces loops → fall back gracefully to `fallback_security_answer()` / `deterministic_polish_note()`!

---

## 8. Modular File Plan & IPC Contract

### New / Updated Rust Modules
```text
crates/apm-services/src/
├── llama_engine.rs         # NEW: pinned release table, SHA-256 zip installer, Zip-Slip guard,
│                           #      Job Object process supervisor, loopback HTTP client (/v1/chat/completions),
│                           #      idle VRAM unloader, marker guard, 1-click clean_uninstall_all()
├── local_llm.rs            # Reuse detect_system_gpu(), ComputePreference, validate_writable_dir(), shared catalog
└── ai_assistant.rs         # Plug llama_engine into call_backend() + update status()/AiStatus

crates/apm-ui/src-tauri/src/
├── state.rs                # Hold Arc<LlamaEngineService>; kill cleanly in take_secrets_for_lock_with_reason()
├── commands/ai.rs          # New IPC commands below
└── main.rs                 # Register new IPC commands

crates/apm-ui/frontend/src/
├── lib/ipc.ts              # New TS types for LlamaEngineStatus, EngineBackend, UninstallReport
└── features/ai/
    ├── AiWorkspace.tsx     # Engine & GPU tab (choose C:/D:, backend badge, model cards, Clean Uninstall modal)
    └── LocalAiUninstallModal.tsx # NEW: confirmation modal showing exact path, freed GB, vault-safe notice
```

### New Tauri IPC Commands
| Command | Purpose |
| --- | --- |
| `ai_engine_status` | Returns GPU info, active backend (`vulkan`/`cuda`/`cpu`/`candle`), installed engine version, running/VRAM state, disk usage bytes |
| `ai_engine_install` | Downloads & SHA-256 verifies `llama.cpp` archive into `<custom_dir>\engine\` with progress events (`ai-engine-progress`) |
| `ai_engine_cancel_install` | Cancels active engine download/extract and cleans `.staging\` |
| `ai_engine_set_backend` | Switches `vulkan` / `cuda` / `cpu` / `auto` preference |
| `ai_engine_unload` | Stops `llama-server.exe` immediately and frees GPU VRAM |
| `ai_engine_uninstall_all` | **1-click Clean Uninstall:** stops server, verifies marker & path guards, deletes `engine\`, `models\`, `.staging\`, resets DB/registry settings, returns exact bytes freed |

---

## 9. UI / UX Design (Matching NullKey Obsidian + Emerald)

Inside **AI Assistant → Local AI Engine (C: / D:)**:
1. **Top Status Strip (Single Glance):**
   - `GPU: NVIDIA GeForce RTX 2050 (4.0 GB VRAM)` · `Engine: llama.cpp Vulkan vBXXXX` · `Active: GPU (0ms idle / Loaded)` · `Disk Used: 1.96 GB`
2. **Step 1 — Unified Storage Folder (`C:` / `D:` / Custom):**
   - Folder path input + **Browse (C: / D:)** + **Apply Path** + free-space badge.
3. **Step 2 — GPU Engine Setup Card:**
   - Auto-recommends **Vulkan (All GPUs — ~20 MB)** *(with optional toggle for NVIDIA CUDA / CPU-only)*.
   - **Install GPU Engine** button → live download/verify/extract progress bar → **Unload VRAM** when running.
4. **Step 3 — Smart Model Cards:**
   - **`Qwen 2.5 3B Instruct (Q4_K_M)`** *(Recommended badge — Best for Hinglish & Security, RTX 2050 friendly)*
   - **`Llama 3.2 3B Instruct (Q4_K_M)`**
   - **`Gemma 3 1B Instruct (Q4_K_M)`** *(Reuses existing file if already installed!)*
   - **`Gemma 3 270M Instruct (Q4_K_M)`**
5. **Danger / Maintenance Footer — 1-Click Clean Uninstall:**
   - Crisp secondary/danger button: **`Clean Uninstall AI (Delete Engine & Models)`**
   - Opens `LocalAiUninstallModal` showing exact folder path, GB to free, vault-safety guarantee, and **Confirm Delete Engine & Models**.

---

## 10. Edge Cases & Threat Model Checklist

| Scenario | Mitigation |
| --- | --- |
| **Antivirus flags downloaded `.exe`** | Catch spawn error cleanly, report exact path & SHA-256 verification status, fall back to `candle` CPU automatically |
| **NullKey crashes / Task Manager kill** | Win32 **Job Object (`KILL_ON_JOB_CLOSE`)** kills `llama-server.exe` instantly at kernel level |
| **Another local app tries to query `llama-server`** | Random `127.0.0.1:0` port + fresh 256-bit `--api-key-file` Bearer token + `--no-webui` |
| **Process command-line sniffing** | Pass API key via short-lived owner-only file (`--api-key-file`) — deleted right after server becomes healthy (never in `GetCommandLineW`!) |
| **Vulkan driver missing / outdated** | Pre-launch probe fails gracefully → clear banner + 1-click fallback to CPU (`-ngl 0` or `candle`) |
| **4 GB VRAM exceeded (e.g., user opens game while AI runs)** | Catch server OOM / HTTP 500 → retry once with reduced `-ngl` or CPU, or show *"Close GPU apps or click Unload VRAM"* |
| **User switches `D:` → `C:` or unplugs external drive** | Catch missing binary/model cleanly, stop server, reset status to `not_installed` without crashing |
| **Malicious / corrupted download** | Hardcoded SHA-256 mismatch aborts before extraction & wipes `.staging\` |
| **Zip-Slip path traversal in archive** | Canonicalize target path per zip entry; reject `..`, drive letters, absolute paths, symlinks |
| **Accidental Clean Uninstall on wrong folder** | Mandatory `.nullkey_ai_marker.json` verification + drive-root/OS/vault-dir blocklist + only deletes `engine\`, `models\`, `.staging\` |
| **Duress Mode** | Installing, changing dirs, launching GPU engine, or uninstalling AI is **blocked** in Duress Mode |

---

## 11. Phased Implementation & Test Plan

### Phase 1 — Core `llama_engine.rs` (Process + Security + Installer)
- Implement pinned release table, TLS + SHA-256 download, Zip-Slip-safe extractor, `.nullkey_ai_marker.json`, Windows Job Object wrapper, ephemeral loopback server + `--api-key-file`, `/v1/chat/completions` client, idle VRAM unloader, and `clean_uninstall_all()`.
- **Tests:** Zip-Slip rejection; SHA-256 mismatch rejection; marker guard refuses uninstall on folder without marker / drive root / vault dir; `clean_uninstall_all()` deletes `engine\`, `models\`, `.staging\`, removes empty root, leaves unrelated sibling file untouched; API key token header formatting.

### Phase 2 — Router Integration & `state.rs` Lock Safety
- Plug `LlamaEngineService` into `AiAssistant::call_backend()` (after CSPRNG & Gateway, before `candle` CPU & Ollama).
- Kill `llama-server.exe` inside `lock_vault_and_wipe` (`Ctrl+L`, idle, sleep, `Win+L`, profile switch, app exit).
- Persist root dir, selected model, backend preference, and idle VRAM timeout.
- **Tests:** Fallback ordering test (engine absent → `candle` / deterministic fallback); lock wipes/cancels cleanly.

### Phase 3 — Tauri IPC & Frontend UI
- Wire 6 new `ai_engine_*` IPC commands.
- Upgrade `AiWorkspace.tsx` (`Local AI Engine` tab) + create `LocalAiUninstallModal.tsx`.
- Update `local_llm.rs` compute badge to show real **`VULKAN GPU` / `CUDA GPU` / `CPU`** active status!
- **Verification:** `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test`, `npx tsc --noEmit`, `npm test`, `npm run build`.

### Phase 4 — Real Hardware Smoke Test (RTX 2050)
- Install Vulkan engine + `Qwen 2.5 3B Instruct (Q4_K_M)` to `D:\NullKeyAI\`.
- Confirm **GPU VRAM usage rises** in Task Manager (RTX 2050 active, fast tok/s!).
- Test English + Hinglish security Q&A, AI Note Polishing, `Ctrl+L` lock (verify `llama-server.exe` disappears immediately and VRAM drops to `0`).
- Test **1-click Clean Uninstall** (verify both `engine\` and `models\` deleted, exact GB freed reported, vault completely untouched).

---

## 12. Open Decisions Before Implementation

1. **Default GPU Backend:** Confirm **Vulkan** (recommended — works on RTX 2050 + AMD + Intel, ~20 MB, zero CUDA DLLs) as default, with optional CUDA zip selectable later?
2. **Default Recommended Model:** Confirm **`Qwen 2.5 3B Instruct (Q4_K_M)`** (~1.93 GB) as recommended alongside `Llama 3.2 3B` and existing `Gemma 3 1B`?
3. **Idle VRAM Auto-Unload Timer:** Default **`5 minutes`** (or `10 min` / `Never while unlocked`)?
4. **Uninstall Granularity:** Confirm **1-click `Clean Uninstall All (Engine + Models)`** as main button, plus small optional `Delete Model Only` / `Delete Engine Only` actions?
