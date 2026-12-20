# 22 — Encrypted Document & SSH Key Locker (`Vault Files`)

> **Status:** Architecture Specification (**Implemented (Audit Verified)**)  
> **Target Crates:** `apm-crypto`, `apm-core`, `apm-services`, `apm-ui`

---

## 1. Purpose & Problem Solved
Sensitive assets aren't always short text logins: private SSH keys (`.pem`, `id_ed25519`), crypto seed recovery PDFs, GPG keys, government ID scans, and tax documents often sit unencrypted on user drives. Adding a **stream-encrypted File Locker** protects binary files under NullKey's `vault_dek` without stuffing 20 MB blobs into SQLite.

---

## 2. Hybrid Metadata + Chunked Blob Storage Architecture

### 2.1 Why Blobs Stay Out of SQLite
Storing 25–100 MB binary blobs directly inside `passwords.db` bloats SQLite WAL files and slows `rusqlite::backup` snapshots. Instead:
- **SQLite (`vault_files` table)** stores small encrypted metadata only:
  ```sql
  CREATE TABLE IF NOT EXISTS vault_files (
      id TEXT PRIMARY KEY,              -- UUIDv4
      enc_filename TEXT NOT NULL,       -- V3 encrypted original filename
      enc_mime_hint TEXT NOT NULL,      -- V3 encrypted extension / mime label
      enc_notes TEXT NOT NULL,          -- V3 encrypted optional description
      plain_size_bytes INTEGER NOT NULL,
      chunk_count INTEGER NOT NULL,
      sha256_enc TEXT NOT NULL,         -- V3 encrypted SHA-256 of original plaintext file
      blob_rel_path TEXT NOT NULL,      -- e.g. "files/<uuid>.nkblob"
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
  );
  ```
- **Filesystem (`<data_dir>/files/<uuid>.nkblob`):** stores encrypted binary chunks with restrictive owner ACLs (`restrict_file_to_owner`).

### 2.2 Chunked AEAD Format (`NKFILE1`, Zero Truncation / Reordering Vulnerability)
A naïve file cipher encrypting chunks independently allows an attacker to drop the last chunk or reorder chunks! Our format prevents this cryptographically:
- **Header (16 bytes):** `Magic "NKFILE1\0" (8B)` | `chunk_size_u32_le (65536)` | `reserved_flags (4B)`.
- **Per-File Key (`Zeroizing<[u8; 32]>`):** Derived from `vault_dek` via `derive_vault_file_key(vault_dek, &file_id)` (`hkdf_sha3_256(vault_dek, None, format!("vault_file_chunk:{file_id}").as_bytes())`).
- **Each 64 KiB Plaintext Chunk (`idx = 0, 1, ...`):**
  - Fresh 24-byte random `XNonce` per chunk.
  - Plaintext chunk length `<= 65536` bytes.
  - **`AAD` per chunk:** `format!("file:{uuid}:chunk:{idx}:final:{is_final}")` (`is_final = 1` ONLY on last chunk!).
  - Framed as `[nonce (24B)] || [ct_len_u32_le (4B)] || [ciphertext_with_poly1305_tag]`.
- **Truncation / Tamper Protection:** Decryption verifies `chunk_idx` strictly increases `0, 1, ..., N-1`, requires the final chunk at EOF to authenticate with `final:1`, AND verifies decrypted total SHA-256 against decrypted `sha256_enc`!

---

## 3. Streaming API & Safety Guardrails

### 3.1 Size Caps & Zero-Plaintext-Temp Rule
- **Hard Single-File Limit:** `50 MiB` default (`MAX_VAULT_FILE_BYTES = 50 * 1024 * 1024`) so encryption/decryption takes < 150ms in pure Rust and doesn't exhaust memory/disk.
- **No Unencrypted Temp Files:**
  - Small UTF-8 text/key files (`<= 512 KiB`, e.g., `.pem`, `.pub`, `.txt`, `.json`) can be previewed in-memory in the UI via `Zeroizing<Vec<u8>>`!
  - Binary files (PDF, PNG) are exported ONLY when the user clicks **"Decrypt & Save As…"** directly to a user-chosen path (`dialog:allow-save`), or previewed in memory as `Uint8Array` / `Blob` cleared immediately when closing preview or on `vault-locked`!
- **Optional Source File Shred:** Reuses Doc 20's `shred_file_securely` checkbox when importing sensitive `.pem`/ID files so unencrypted originals aren't left behind.

### 3.2 IPC Commands (`commands/files.rs`)
- `files_list() -> IpcResult<Vec<VaultFileSummary>>`
- `files_import(source_path: String, notes: String, shred_source: bool) -> IpcResult<VaultFileSummary>`
- `files_export_decrypted(file_id: String, dest_path: String) -> IpcResult<bool>` (requires active session, atomic write via `.part` -> verify SHA-256 -> rename)
- `files_preview_text(file_id: String) -> IpcResult<String>` (allowed only for valid UTF-8 files `<= 512 KiB`)
- `files_delete(file_id: String) -> IpcResult<bool>` (deletes SQLite metadata + removes `<uuid>.nkblob`)

---

## 4. Backup & Sync Considerations
- **Critical Note for `gdrive.rs` (`.pqbak`):** Because `<data_dir>/files/*.nkblob` lives outside `passwords.db`, either:
  - Package `<data_dir>/files/` optionally into `.pqbak` OR clearly display *"Local Encrypted File Locker (Backed up via Local Vault Folder / Export)"* so users are never misled into thinking 50 MB blobs are inside small Google Drive DB snapshots unless explicitly included!

---

## 5. Edge Cases & Verification Checklist
- **Delete Cleanup:** Deleting a file removes the `.nkblob` cleanly even if SQLite delete runs first/second (wrap DB delete + best-effort blob unlink).
- **Corrupted/Truncated `.nkblob` Tests:**
  - Truncating final chunk -> fails `final:1` AAD tag check immediately.
  - Swapping chunk 0 and chunk 1 -> fails `chunk:{idx}` AAD check immediately.
  - Flipping 1 byte inside chunk payload or header -> rejected cleanly without writing partial output to `dest_path`.
