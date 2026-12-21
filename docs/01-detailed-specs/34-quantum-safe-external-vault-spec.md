# Spec 34 — Quantum Safe (External Post-Quantum File & Folder Vault)

**Status:** Planning Only (No Code Changes Yet)  
**Target:** NullKey v2.x (Windows 10/11 x64 primary; core crypto/storage cross-platform)  
**Builds On:**
- `crates/apm-crypto/src/file_cipher.rs` (`NKFILE1` chunked AEAD pattern)
- `crates/apm-crypto/src/envelope.rs` (`ML-KEM-1024 + X25519` hybrid KEM, `ML-DSA-65 + Ed25519` signatures, `Argon2id`)
- `crates/apm-services/src/file_locker.rs` (`Doc 22` internal locker — kept intact for small SSH keys / vault-bound docs)
- `crates/apm-services/src/shredder.rs` (`Doc 20` multi-pass shredder — requires targeted `.key` path-policy refinement)
- `crates/apm-ui/src-tauri/src/platform/windows.rs` (`GetDiskFreeSpaceExW` free-space preflight)

---

## 1. Recommended Feature Names

| Option | Vibe | Best Fit |
| --- | --- | --- |
| **Quantum Safe** *(Recommended)* | Clear, trustworthy, brand-native (`NullKey Quantum Safe`) | Users instantly understand it stores encrypted files/folders on any drive with PQ security. |
| **NullSafe** | Short, sleek, matches `NullKey` naming | Great for sidebar/tab label if you prefer a 1-word product feel. |
| **CipherDrive** | Storage-focused, familiar like Veracrypt/BitLocker | Strong if positioned mainly as a `C:`/`D:`/USB encrypted folder locker. |
| **Deadbolt** | Aggressive security feel | Works well for high-security branding, slightly less descriptive for beginners. |
| **Obsidian Vault** | Aesthetic, matches NullKey dark UI | Overlaps slightly with "Vault" (passwords) and Obsidian note app. |

> **Recommendation:** Use **`Quantum Safe`** as the official feature name in docs & UI headers (short sidebar label: **`Quantum Safe`**).

---

## 2. Why Existing File Locker (`Doc 22`) Is Not Enough

| Capability | Current File Locker (`Doc 22`) | New **Quantum Safe** (`Spec 34`) |
| --- | --- | --- |
| **Storage Location** | Forced inside `<AppData>/data/files/` (`C:`) | **User-chosen folder on ANY drive** (`C:`, `D:`, `E:`, external SSD/USB) |
| **Max File Size** | Hard-capped at **50 MiB** (`MAX_VAULT_FILE_BYTES`) | **Streaming, no artificial 50 MiB cap** (multi-GB videos, archives, folders) |
| **Folder Encryption** | Refuses directories | **Full recursive folder trees** (structure preserved privately inside encrypted manifest) |
| **Crypto Format** | `NKFILE1` (`vault_dek` symmetric, variable-length sequential chunks) | **`NKSAFE1` + `NKFILE2`** (Hybrid **ML-KEM-1024 + X25519** + **ML-DSA-65 + Ed25519** + **Argon2id** separate password + **fixed-stride random-access XChaCha20-Poly1305** chunks) |
| **In-App Preview** | Text only (`<= 512 KiB`) | **Password-gated streaming preview:** Video (with seeking!), Audio, Images, PDF, Text/Code/Keys, safe metadata for `.jks`/binaries |
| **Source Deletion** | Shreds file (but blocks **all** `.key` extensions!) | **Verified Encrypt → Read-Back Check → Optional Shred/Delete** for user files & folders (including user `.key` & `.jks`, while protecting NullKey's own `pepper.key`/active `.db`) |
| **Export / Restore** | Single file only | **Single file, subfolder, or full Safe** decrypted to **any custom folder** with collision handling & SHA-256 verification |
| **Portability** | Tied to current vault DB | **Optional Portable Password Slot** lets you decrypt a Safe even on a new PC after installing NullKey |

---

## 3. Core Architecture Decision: Encrypted Container Strategy

When encrypting folders and large media (e.g., a 20 GB folder with videos, PDFs, `.key` files), there are three architectural designs:

1. **Single Monolithic Archive (`.zip` → encrypt):** ❌ Bad for preview — watching a 5 MB image or seeking inside a 200 MB video requires decrypting the whole 20 GB archive. Adding one file rewrites everything.
2. **Mirror Folder with `.enc` Extensions:** ❌ Leaks folder tree, file count, exact filenames (`tax_2026.pdf.enc`), and file sizes to anyone browsing `D:\`.
3. **Hybrid Opaque Safe Store *(Recommended — Industry Best Practice)*:** ✅
   ```text
   D:\MyQuantumSafe\                     # User-chosen directory on C:, D:, or USB
   ├── safe.header.json                  # Public non-secret format header + version + salt + PQ-wrapped & password-wrapped key slots + ML-DSA-65 signature
   ├── manifest.nkidx                    # Encrypted & signed virtual filesystem tree (real folder paths, filenames, MIME hints, sizes, SHA-256, timestamps, blob UUIDs)
   ├── blobs\
   │   ├── 9f3a81c4-....nkblob           # Fixed-stride NKFILE2 encrypted content (UUID hides real filename & folder!)
   │   ├── 2b7d0e11-....nkblob
   │   └── ...
   └── .staging\                         # Temporary atomic write area (auto-cleaned on startup/cancel)
   ```

### Why This Design Wins
- **Zero metadata leakage on disk:** Anyone opening `D:\MyQuantumSafe\` sees only random UUID `.nkblob` files and an encrypted `manifest.nkidx`. Real filenames, folder names, and hierarchy are hidden.
- **Instant preview & seeking:** Opening one video or PDF inside a 50 GB folder decrypts **only that file's requested `1 MiB` chunks** — zero wasted RAM or wait time.
- **Incremental updates:** Adding, renaming, moving, or deleting a file updates only that blob + re-seals the small `manifest.nkidx` (milliseconds!).
- **Crash safety:** All writes go to `.staging\` first, `fsync`, verify, and atomically rename into `blobs\` before updating `manifest.nkidx`.

---

## 4. Post-Quantum Cryptographic Design (`NKSAFE1` + `NKFILE2`)

### 4.1 Key Hierarchy (Defense-in-Depth + Portability)

Each Safe generates a random 32-byte **`safe_master_key` (`SMK`)** plus a dedicated **`safe_id` (UUID v4)**. Per-file keys are domain-separated via `HKDF-SHA3-256`:

```text
file_key = HKDF-SHA3-256(SMK, salt=None, info="nullkey/nksafe/v1/file:" || safe_id || ":" || entry_id)
manifest_key = HKDF-SHA3-256(SMK, salt=None, info="nullkey/nksafe/v1/manifest:" || safe_id)
```

Users choose one of **3 Protection Modes** when creating a Safe:

| Mode | How `SMK` Is Wrapped | Security / Trade-Off |
| --- | --- | --- |
| **Dual-Lock (Recommended Default)** | `SMK` sealed under **BOTH** (a) `Argon2id(safe_password)` **AND** (b) NullKey **Hybrid PQ Vault Key (`ML-KEM-1024 + X25519`)** | Even if someone knows your main Vault password, they still need the Safe password (and vice-versa). |
| **Portable PQ + Password** | Slot A: `Argon2id(safe_password)` + Slot B: Hybrid PQ envelope using a standalone exportable recovery key | Safe can be moved to a USB drive / another PC and opened in NullKey with the Safe password (even if the original PC is gone!). |
| **PQ Vault-Bound + Confirm Password** | Vault PQ keypair wraps `SMK`; Safe password adds fast re-auth layer | Strongest protection against stolen `D:\` drive alone (useless without both Vault + Safe password). |

### 4.2 Signature & Anti-Tampering (`ML-DSA-65 + Ed25519`)
- `safe.header.json` and `manifest.nkidx` are signed using NullKey's existing `HybridSigningKeypair` (`ML-DSA-65 + Ed25519`) in Vault-bound/Dual-Lock modes (or HMAC/key-bound AEAD tag in Portable mode), stopping offline tampering, silent file swaps, or rollback of the manifest to an older version (include monotonic `manifest_seq: u64`!).

### 4.3 `NKFILE2` — Fixed-Stride Random-Access Chunk Format (Video/Audio Seeking!)

Existing `NKFILE1` uses variable-length framing (`[nonce][ct_len][ct]`), which prevents $O(1)$ seeking inside large videos. **`NKFILE2`** fixes this with deterministic fixed-stride math:

```text
Header (48 bytes):
  magic          : [u8; 8]  = b"NKFILE2\0"
  version        : u16 LE   = 2
  flags          : u16 LE   = 0
  chunk_size     : u32 LE   = 65_536 (64 KiB, files <= 4 MiB) OR 1_048_576 (1 MiB, files > 4 MiB)
  plain_size     : u64 LE   = exact plaintext file length in bytes
  base_nonce     : [u8; 24] = random 24-byte CSPRNG nonce prefix per file (unique per entry_id)

Chunk i (i = 0 .. total_chunks - 1):
  plaintext_len  : min(chunk_size, plain_size - i * chunk_size)
  stored_stride  : chunk_size + 16 (except final chunk which is final_plain_len + 16)
  nonce_i        : base_nonce XOR (i as u64 LE padded into bytes 16..24)
                   (strictly unique per chunk; zero nonce reuse risk)
  ciphertext_i   : XChaCha20-Poly1305(file_key, nonce_i, plaintext_i, AAD)
  AAD            : "nksafe2:{safe_id}:{entry_id}:chunk:{i}:final:{0|1}:size:{plain_size}"
```

#### Seeking Math (`O(1)` Instant Video Scrubbing!)
To serve HTTP `Range: bytes=start-end` for a **10 GB encrypted `.mp4`**:
- `first_chunk = start / chunk_size`
- `last_chunk  = end / chunk_size`
- `disk_offset = 48 + first_chunk * (chunk_size + 16)`
- Seek directly to `disk_offset`, decrypt **only** chunks `first_chunk..=last_chunk` (typically 1–2 chunks = `1–2 MiB` RAM!), slice `[start..=end]`, and return `206 Partial Content`.
- **Tamper proof:** Any reordered, duplicated, modified, swapped, or truncated chunk fails its Poly1305 tag + `AAD` check immediately!
- **Zero-byte files:** Supported cleanly (`plain_size = 0`, 0 chunks, header authenticated inside `manifest.nkidx`).

### 4.4 Optional Filename/Size Padding (Privacy Polish)
- **Default:** Exact encrypted size in `NKFILE2` (zero wasted disk space for large videos!).
- **Optional "Hide Small File Sizes" toggle:** Pads files `< 64 KiB` (like `.key`, `.pem`, `.txt`) up to the nearest `16 KiB` or `64 KiB` bucket so an attacker browsing `D:\MyQuantumSafe\blobs\` cannot easily distinguish a `2 KiB` SSH key from a `50 KiB` certificate.

---

## 5. Secure Zero-Leak In-App Preview Architecture

### 5.1 Custom Protocol (`nksafe://`) vs Local HTTP Port
Use **Tauri v2 Custom Protocol (`nksafe://`)** instead of opening a local TCP port (`127.0.0.1:...`):
- **No listening socket** — other local apps/browsers on the PC cannot hit the preview URL.
- **Session-bound opaque token:** When the user unlocks a Safe and clicks **Preview**, Rust issues a short-lived random token: `nksafe://preview/<random-256bit-token>/<entry_id>`.
- **Mandatory strict response headers:**
  - `Cache-Control: no-store, no-cache, must-revalidate`
  - `Pragma: no-cache`
  - `X-Content-Type-Options: nosniff`
  - `Content-Disposition: inline`
  - `Accept-Ranges: bytes` (for streaming media)
- **CSP update (minimal):** Add `media-src 'self' nksafe:;` and adjust `img-src`/`frame-src` strictly to allow `nksafe:` (never `http:` or `*`).
- **Instant wipe:** Closing the preview modal, locking the Safe, locking NullKey (`Ctrl+L`), or hitting the **Safe Idle Timer** (default `5 min`) immediately **revokes all preview tokens** and zeroizes `SMK` in RAM — any open `<video>`/`<img>`/`<iframe>` stops working immediately.

> **Fallback Check (Implementation Phase):** WebView2's custom protocol Range Request handling should be smoke-tested early on Windows 11 with a `200 MB` `.mp4` seek test. If WebView2 restricts custom-scheme `<video>` seeking in a given runtime version, fall back cleanly to an authenticated loopback `axum` stream (`127.0.0.1:0`, random 256-bit Bearer/path token, CORS blocked, shut down immediately on preview close).

### 5.2 Format-by-Format Preview Matrix

| Format | Extensions | In-App Preview UX | Notes / Honest Limits |
| --- | --- | --- | --- |
| **Video** | `.mp4`, `.webm`, `.mov` *(H.264/VP9)* | `<video controls>` streaming via `nksafe://` (`206 Partial Content`, instant scrubbing) | `.mkv`/`.avi`/`.hevc` depend on Windows system codecs — if unsupported, show clean *"Codec not supported for in-app preview — click Decrypt & Export to open locally"*. |
| **Audio** | `.mp3`, `.wav`, `.ogg`, `.flac`, `.m4a` | Built-in compact `<audio controls>` player with track metadata & Safe timer | Streams chunks on demand; zero temp files on disk. |
| **Images** | `.png`, `.jpg`, `.jpeg`, `.webp`, `.gif`, `.bmp` | Zoomable/pan-able image viewer (`<img>` tag) | `.svg` rendered strictly inside sandboxed `<img>` (never inline DOM — blocks XSS scripts inside SVGs!). |
| **PDF** | `.pdf` | Sandboxed `<iframe>` / native WebView2 PDF viewer via `nksafe://` | Toolbar download/print warned (user can instead use *Decrypt & Export* explicitly). |
| **Text / Keys / Config** | `.txt`, `.md`, `.json`, `.csv`, `.log`, `.yaml`, `.xml`, `.env`, `.key`, `.pem`, `.pub`, `.asc`, `.csr`, `.ini`, `.conf` | Read-only syntax-neutral monospace viewer (UTF-8 safe, capped at `2 MiB` inline view) | Copy button uses NullKey's **Win32 Clipboard History Shield** + 30s auto-clear! |
| **Java Keystore / Binary** | `.jks`, `.keystore`, `.pfx`, `.p12`, `.kdbx`, `.zip`, `.7z`, `.exe`, unknown | Safe **Metadata Card** (original name, path, size, SHA-256, modified time, type badge) + optional read-only hex header peek (first 512 bytes) | Never auto-executes or auto-extracts untrusted archives! |
| **Folders** | Virtual folder nodes | Breadcrumb explorer, item counts, total size, search/filter, batch select for preview/export/delete | Navigate nested subfolders just like Windows Explorer inside NullKey. |

---

## 6. Safe Original-Source Deletion & Shredding Policy

Deleting original files/folders is **irreversible**, so it must be **fail-safe**:

### 6.1 Mandatory 5-Step Safety Sequence
1. **Preflight Check:** Verify free disk space on the target Safe drive (`GetDiskFreeSpaceExW` — require `source_size * 1.05 + 16 MiB` buffer). Reject if source is inside the target Safe folder (prevents infinite recursion!).
2. **Encrypt to `.staging\`:** Stream chunks with live progress bar + Pause/Cancel support. Reject symlinks / Windows NTFS junctions / reparse points (`FILE_FLAG_OPEN_REPARSE_POINT`).
3. **Full Read-Back Integrity Verification:** Before touching ANY original file, verify `NKFILE2` header + every chunk's Poly1305 tag + full plaintext **SHA-256 match** against the source hash computed during encryption, AND atomically commit `manifest.nkidx`.
4. **Explicit Confirmation (When Source Delete Is Checked):**
   - **Default:** Checkbox **"Securely delete original after verifying encryption"** is **OFF by default**.
   - If enabled, show a clear confirmation showing exact file/folder count + total size + honest **HDD vs SSD warning**.
   - For folders or `.key`/`.jks` files, require explicit confirmation click (or checkbox *"I understand deletion is permanent"*).
5. **Delete/Shred Execution:**
   - **Option A — Standard Delete (Fast)**
   - **Option B — Multi-Pass Shred (Best-Effort):** Zero pass → CSPRNG pass → `fsync` → rename to random `.nkshred_*.tmp` → unlink. Empty directories removed bottom-up after all files succeed.
   - Partial failures reported clearly per file (never silently swallow errors).

### 6.2 Resolving the `shredder.rs` `.key` Contradiction
Currently `crates/apm-services/src/shredder.rs:14` blocks ALL `.key` files globally (`BLOCKED_EXTENSIONS = ["db", "db-wal", "db-shm", "key", "exe", "dll", "sys"]`).
- **Fix (in implementation phase):** Replace blanket `.key` blocking with:
  1. **Always refuse** canonical paths matching NullKey's own runtime files (`pepper.key`, active `passwords.db*`, installed `apm-ui.exe`, Windows system dirs `C:\Windows\`, `C:\Program Files\`).
  2. **Allow** user-selected `.key`, `.pem`, `.jks`, `.pfx` files **exclusively** inside Quantum Safe's verified-shred flow (`shred_verified_user_file`) after Step 3 read-back SHA-256 verification succeeds.

### 6.3 Honest SSD / NVMe Warning (Copy for UI)
> *"Multi-pass shredding helps prevent recovery on traditional hard drives (HDD). On modern SSDs/NVMe drives, wear-leveling prevents software from guaranteeing physical cell overwrite. For maximum protection on SSDs, keep Windows BitLocker enabled on your drive and let TRIM run after deletion."*

---

## 7. Decrypt & Export to Custom Location

- Users can select **one file**, **multiple files**, **a single subfolder**, or the **entire Safe**.
- Choose **any custom destination folder** via native Windows folder picker (`D:\Exports\...`, USB drive, Desktop, etc.).
- **Security & Integrity Guards:**
  - **Path Traversal Guard (Zip-Slip Defense):** Canonicalize & validate every virtual path (`..`, absolute paths, drive letters `C:`, reserved Windows names `CON`, `NUL`, `PRN`, `AUX`, `COM1` rejected!).
  - **Collision Handling Option:** *Auto-rename (`file (1).pdf`)* *(default)*, *Skip existing*, or *Overwrite*.
  - **Atomic Write + SHA-256 Check:** Write to temp file → verify SHA-256 matches `manifest.nkidx` → `fsync` → move to final path.
  - **Owner-Only ACL:** Apply `restrict_file_to_owner` to exported sensitive files (e.g., `.key`, `.jks`, `.pem`).
  - **Optional Reminder Banner:** After exporting plaintext files, remind user: *"Remember to delete exported plaintext copies once finished."*

---

## 8. Edge Cases & Threat Model Checklist

| Threat / Edge Case | Defense |
| --- | --- |
| **USB / External Drive Disconnected Mid-Use** | Catch I/O errors cleanly, abort active stream, auto-lock Safe, clean stale `.staging` on next open — zero manifest corruption. |
| **Power Loss During Folder Encryption** | Original files untouched until commit completes; orphan `.staging\` files auto-detected & cleaned on next Safe unlock. |
| **Safe Located Inside Source Folder** | Canonical path containment check blocks encrypting `D:\Safe` into `D:\Safe` (infinite loop prevented). |
| **NTFS Junction / Symlink Escape** | Use `symlink_metadata` + `FILE_FLAG_OPEN_REPARSE_POINT`; skip/refuse symlinks by default with clear count in report. |
| **Very Long Windows Paths (`> 260` chars)** | Prefix long paths with `\\?\` when reading/exporting deep folder trees. |
| **Forgotten Safe Password** | Clear warning during creation; if **Dual-Lock** mode stores a Shamir-compatible recovery option or user saves the Safe password inside NullKey Passwords, recovery is straightforward. Zero backdoors exist. |
| **Duress Mode** | Real Safe locations registry is **encrypted / hidden** when unlocked with the Duress password — attacker sees an empty Quantum Safe workspace. |
| **App Unlocked, User Walks Away** | Independent **Safe Auto-Lock** (default `5 min` idle or closing Quantum Safe) + locks instantly on `Ctrl+L`, Windows Lock (`Win+L`), sleep, or Behavioral Biometrics v2 `AnomalyLock`. |
| **Same Drive / Low Space** | `GetDiskFreeSpaceExW` preflight check before starting encryption or decryption/export. |
| **Duplicate Files / Re-Import** | Deduplicate optional or warn with existing path; each entry still gets unique `entry_id` + unique `file_key` + unique `base_nonce`. |

---

## 8.5 Active Folder Monitor, Delete/Copy Shield & Anti-Rollback Protection

> **Honest Technical Boundary (Must Know):** No normal user-mode Windows app (`apm-ui.exe`) can **100% physically stop** an Administrator, a Linux live USB, or someone unplugging the drive from copying raw encrypted bytes or deleting a folder. True unbypassable OS-wide blocking requires a **signed Windows kernel-mode minifilter driver** (separate C/WDK project + EV certificate + Microsoft WHQL signing — noted as future Enterprise scope).
>
> Instead, **Quantum Safe** implements **5 real defense-in-depth layers** covering **prevention, real-time detection, cryptographic copy-uselessness, and recovery**:

### Layer 1 — Real-Time Filesystem Tamper Monitor (`ReadDirectoryChangesW` / `notify`)
- Whenever NullKey is running (including in System Tray), a lightweight async watcher monitors every registered Safe folder (`safe.header.json`, `manifest.nkidx`, and `blobs\`).
- **Events detected in real time (outside NullKey's own atomic write transactions):**
  - `SAFE_FILE_DELETED` (blob or manifest removed)
  - `SAFE_FILE_RENAMED` / `SAFE_FILE_MOVED`
  - `SAFE_FILE_MODIFIED` (unauthorized byte tampering)
  - `SAFE_UNEXPECTED_FILE_INJECTED` (unknown file/ransomware note dropped inside `blobs\`)
- **Automatic Reaction (Configurable):**
  1. Immediately record a **critical** event in NullKey's externally anchored **Tamper-Evident Audit Log**.
  2. Fire a high-priority **Windows desktop notification** + persistent **red Tamper Alert banner** inside Quantum Safe.
  3. Immediately **revoke active preview tokens** and **lock the affected Safe** (fail-closed!).
  4. Suppress false positives using an internal **NullKey Write Guard (`expected_ops`)** so NullKey's own encrypt/export/rename commits never trigger false alarms.

### Layer 2 — Windows Delete & Modify Shield (User-Mode Prevention)
Two **opt-in** hardening switches (with a clear **"Temporarily Unlock / Unmount for USB Eject"** control inside NullKey so users never lock themselves out):

1. **Active Handle Lock (`While NullKey Runs`):**
   - Keeps lightweight open handles on `safe.header.json`, `manifest.nkidx`, and the Safe directory with **restrictive Win32 `dwShareMode` (`FILE_SHARE_READ`, omitting `FILE_SHARE_DELETE` and `FILE_SHARE_WRITE`)**.
   - **Effect:** While NullKey is open (even in System Tray), normal Windows Explorer `Delete`, `Shift+Delete`, `Rename`, `Cut/Move`, and overwrite attempts fail immediately with *"Folder/File is in use by NullKey"*.
   - **USB Safety:** Automatically released during Safe unmount / app exit / Windows shutdown.
2. **NTFS Hardened ACL Shield (`Even When NullKey Is Closed`):**
   - Applies hardened owner-only NTFS DACL + optional explicit **`DENY` on `DELETE` / `FILE_DELETE_CHILD` / `WRITE_DATA`** ACEs for standard processes (protects against accidental delete, casual users, and non-elevated background apps/scripts).
   - **Safe Management:** NullKey temporarily suspends the ACE only while performing authorized actions (after verifying the **Safe Password**), then immediately re-applies the shield.
   - **Honest Limit:** An elevated Administrator can always take ownership and remove NTFS ACEs — which is why **Layers 1, 3, and 4** remain critical.

### Layer 3 — Cryptographic Anti-Copy Guarantee + Offline Tamper/Rollback Anchor
- **Copying Is Mathematically Useless:** Even if someone copies `D:\MyQuantumSafe\` to another PC or USB drive while NullKey is closed, **Dual-Lock (`ML-KEM-1024 + X25519` + `Argon2id` Safe Password)** makes every `.nkblob` and `manifest.nkidx` completely unreadable random ciphertext.
- **Offline Tamper & Rollback Detection:**
  - NullKey stores a small encrypted **Safe Anchor** inside its Vault DB (`safe_id`, latest monotonic `manifest_seq`, `manifest_sha256`, `blob_count`, `total_bytes`, `last_verified_at`).
  - Even if an attacker modifies files or rolls back `manifest.nkidx` to an older backup **while NullKey was completely closed**, unlocking or clicking **Verify Integrity** immediately detects:
    - Missing blobs
    - Extra injected files
    - Modified/corrupted headers or chunks (AEAD/signature mismatch)
    - Older rolled-back `manifest_seq`

### Layer 4 — Optional Shadow Mirror & 1-Click Auto-Heal
- Users can optionally link a **Secondary Mirror Folder** (e.g., primary on `D:\MyQuantumSafe\`, mirror on `C:\Backups\MySafeMirror\` or an external drive).
- Only encrypted `.nkblob` + `manifest.nkidx` files are synced (never plaintext!).
- If the Tamper Monitor detects a deleted or corrupted file on the primary drive, NullKey flags the exact entry and offers **1-Click Restore / Auto-Heal** from the SHA-256-verified mirror copy.

### Layer 5 — In-App Preview Copy/Screenshot Shield
- For sensitive files inside `PreviewModal`, users can mark an item or Safe as **"Protected View (No Copy)"**:
  - Disables text selection, right-click context menu, drag-out, and `Ctrl+C` / `Ctrl+S` inside the preview modal.
  - Enforces NullKey's existing Win32 **Screen-Capture Shield (`WDA_EXCLUDEFROMCAPTURE`)** while Preview is open.
  - When copy is allowed (e.g., copying a line from a `.key`/`.pem` text preview), it goes through **Win32 Clipboard History Shield (`Win+V` / Cloud Sync block) + 30s auto-clear**.
- **Honest Limit:** No software can stop someone holding a phone camera in front of the monitor.

### Phase 6 (Optional Future Enterprise Scope — Kernel Minifilter)
- Documented explicitly as **out of scope for pure-Rust Tauri v2**: blocking even elevated Admin `copy`/`delete` operations in real time requires a **signed Windows kernel-mode minifilter driver** (`fltmgr.sys`) with an EV Code-Signing certificate and Microsoft WHQL attestation.

---

## 9. UI / UX Plan (Premium Obsidian + Emerald Desktop Flow)

1. **Sidebar Entry:** New workspace **`Quantum Safe`** (alongside *Vault*, *Files*, etc.).
2. **Safe Registry Bar (Top):**
   - Switch between saved Safes across drives (e.g., `Personal Media (D:\VaultSafe)` · `Dev Keys (C:\Users\...\KeySafe)` · `Backup USB (E:\Safe)`).
   - **+ Create New Safe** (pick folder on any drive + set Safe Password + choose Protection Mode + optional size padding).
   - **Open Existing Safe** (attach an existing folder moved from another PC/USB!).
3. **Locked Safe Gate Screen:**
   - Displays Safe label, drive path, lock badge, last opened date.
   - Enter **Safe Password** (with optional eye toggle, single icon only) → **Unlock Safe**.
4. **Unlocked Safe Explorer:**
   - Left/Center: Breadcrumb path (`Root / Projects / Keys`), Search bar (searches decrypted manifest names/types only — fast!), Filter pills (*All*, *Video*, *Audio*, *PDF*, *Images*, *Keys*, *Docs*), Sort (*Name*, *Size*, *Date*).
   - Action toolbar: **+ Encrypt File**, **+ Encrypt Folder**, **New Virtual Folder**, **Export Selected**, **Lock Safe**.
   - **Drag-and-Drop Zone:** Drop any files/folders from Windows Explorer straight into the open Safe folder.
   - **Live Transfer Drawer (Bottom-Right):** Shows per-file progress, MB/s speed, SHA-256 verification checkmark, Cancel button, and clear summary after encryption/shredding/export.
5. **Encrypt Confirmation Modal:**
   - Shows target Safe folder, selected files/folders count & total size, free disk space on target drive, optional tags/notes.
   - Toggle: **Delete original after verified encryption** (*Standard Delete* vs *Multi-Pass Shred*) + honest SSD/NVMe note.
6. **In-App Preview Drawer / Fullscreen Modal:**
   - Renders Video / Audio / Image / PDF / Text/Key / Metadata Card cleanly with header showing filename, size, SHA-256 badge, **Decrypt & Export**, **Copy (if text & not No-Copy protected)**, and **Close Preview**.
   - Shows Safe Auto-Lock countdown badge, **Capture Shield** status, and **Lock Now** button.
7. **Shield & Tamper Monitor Panel (Inside Safe Settings):**
   - Live status pill: **Protected (Monitoring)** / **Tamper Alert** / **Shield Paused (USB Eject Safe)**.
   - Toggles:
     - **Real-Time Tamper Monitor** *(ON by default)*
     - **Active Handle Delete/Move Lock** *(ON by default while NullKey runs)*
     - **NTFS Hardened ACL Shield (Even When Closed)** *(opt-in with clear Unlock/Unmount button)*
     - **Protected View (No Copy / Capture Shield)** *(per Safe or per file)*
     - **Secondary Mirror Folder (Auto-Heal)** *(optional backup path picker)*
   - **Verify Integrity Now** button + compact **Tamper Events** log (exact timestamp, action type, affected blob ID, and *Restore from Mirror* button if available).
   - Honest 1-line note explaining user-mode protection vs. physical disk theft / Administrator limits.

---

## 10. Modular Code Structure (When Approved to Implement)

```text
crates/
├── apm-crypto/src/
│   └── nkfile2.rs                      # NKFILE2 header, fixed-stride seek math, seal/open chunk
├── apm-services/src/
│   ├── shredder.rs                     # Add path-aware shred_verified_user_file() (protects NullKey's own files)
│   ├── quantum_safe.rs                 # Safe registry, manifest.nkidx, Safe Anchor, folder walker, streaming encrypt/verify/export, token manager
│   └── safe_shield.rs                  # Real-time watcher (ReadDirectoryChangesW), active handle lock, NTFS ACL shield, mirror auto-heal
└── apm-ui/
    ├── src-tauri/src/
    │   ├── protocol_nksafe.rs          # Tauri v2 `nksafe://` protocol handler (HTTP 206 Range + no-store + token check)
    │   └── commands/
    │       └── quantum_safe.rs         # IPC commands (create/open/unlock/lock/browse/encrypt/preview/export/delete/rename)
    └── frontend/src/features/quantum-safe/
        ├── QuantumSafeWorkspace.tsx    # Top bar, explorer, drag-drop, toolbar
        ├── SafeLockScreen.tsx          # Safe password unlock gate + Create/Open wizards
        ├── EncryptModal.tsx            # File/folder picker, disk space check, shred options & SSD warning
        ├── PreviewModal.tsx            # Video/Audio/Image/PDF/Text/Metadata streaming previewer
        ├── ExportModal.tsx             # Destination folder picker & collision options
        └── TransferDrawer.tsx          # Live streaming progress + cancel + verify badges
```

> **Note:** Existing `file_locker.rs` (`Doc 22`) remains untouched for small vault-bound SSH keys (used by the built-in SSH Agent). Quantum Safe handles all external multi-drive large files, folders, and media.

---

## 11. Phased Implementation Plan & Test Strategy

### Phase 1 — Crypto & Manifest Core (`apm-crypto` + `apm-services`)
- Implement `nkfile2.rs` (`NKFILE2` fixed-stride header, nonce XOR uniqueness, chunk seal/open, random-access byte-range reader).
- Implement `quantum_safe.rs` (Safe creation, Dual-Lock / Portable PQ + Password key wrapping, encrypted `manifest.nkidx` with `ML-DSA-65 + Ed25519` & monotonic `manifest_seq`, streaming folder encryption, `.staging\` atomic commit, SHA-256 read-back verification).
- **Tests:** Roundtrip `0B` / `1B` / exact chunk boundary / multi-chunk files; random-access Range slicing across chunk boundaries; tamper/reorder/truncation/manifest rollback rejection; wrong password rejection; path-traversal rejection.

### Phase 2 — Safe Shredder Update & Export Engine
- Add path-aware `shred_verified_user_file()` in `shredder.rs` (protects NullKey's own `pepper.key`/active `.db`/system paths; permits verified user `.key`/`.jks`).
- Implement single/folder/full-Safe decrypt & export with collision handling, long-path `\\?\`, symlink refusal, and atomic SHA-256 verification.
- **Tests:** Encrypt `.key`/`.jks` → verify → shred succeeds; NullKey's own `pepper.key` always refused; recursive folder tree roundtrip with nested empty dirs; symlink skipped safely; collision auto-rename/skip/overwrite; source-inside-destination blocked.

### Phase 3 — Tauri v2 IPC & Streaming Preview Protocol
- Implement `protocol_nksafe.rs` (`nksafe://` with `206 Partial Content`, `no-store`, `nosniff`, 256-bit ephemeral token, instant revocation on lock/close) + smoke test MP4 seeking in WebView2.
- Implement `commands/quantum_safe.rs` with async `spawn_blocking` workers, Tauri progress/cancel events, Duress hiding, Behavioral Guard hooks, and sealed audit log events (`SAFE_CREATED`, `SAFE_UNLOCKED`, `SAFE_FILE_ENCRYPTED`, `SAFE_SOURCE_SHREDDED`, `SAFE_EXPORTED`, `SAFE_LOCKED`, `SAFE_TAMPER_DETECTED`, `SAFE_SHIELD_CHANGED`, `SAFE_MIRROR_RESTORED`).
- Implement `safe_shield.rs` watcher (`ReadDirectoryChangesW`), write-guard false-positive suppression, Win32 restrictive share-mode handle lock, opt-in NTFS ACL shield + safe unmount release, and mirror auto-heal.
- **Tests:** Token invalidation immediately returns `403`/`404` on lock; `Range` parser handles open/closed/out-of-bounds ranges safely; Duress mode cannot list real Safes; external delete/rename/inject triggers `SAFE_TAMPER_DETECTED` + preview lock; NullKey's own staging commits trigger zero false alerts; active handle lock blocks external delete while NullKey runs and releases cleanly on unmount; offline rollback of `manifest.nkidx` caught by Safe Anchor mismatch.

### Phase 4 — Premium Desktop UI (`features/quantum-safe/`)
- Build all 6 modular React components matching NullKey's Obsidian + Emerald design system + Vitest unit tests for path/filter/size helpers.
- Add keyboard shortcuts (`Esc` closes preview, `Space` quick preview, `Ctrl+L` locks vault + Safe).

### Phase 5 — Verification & Release Audit
- End-to-end manual test on Windows 11 across `C:` and `D:` drives: 1 GB+ `.mp4` seek preview, `.mp3` audio, `.pdf` document, `.png`/`.svg` image, `.key`/`.jks` encrypt + verify + shred + restore, external USB unplug error handling, full `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test`, `npm test`, `npm run build`.

---

## 12. Open Decisions Before Starting Implementation

1. **Feature Name:** Keep **`Quantum Safe`** or prefer **`NullSafe`** / **`CipherDrive`**?
2. **Default Protection Mode:** Should new Safes default to **Dual-Lock (Vault PQ Key + Separate Safe Password)** or **Portable PQ + Password** (so you can carry the Safe folder to another PC on a USB drive)?
3. **Thumbnail Previews:** Store small encrypted thumbnails inside `manifest.nkidx` for instant image/video grids (slightly larger manifest, prettier gallery) OR load thumbnails strictly on demand?
4. **Source Delete Default:** Confirm **"Delete original after verified encryption"** stays **OFF by default** (safest).
