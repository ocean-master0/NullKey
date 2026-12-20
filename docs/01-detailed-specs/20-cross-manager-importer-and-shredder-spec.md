# 20 — Cross-Manager Safe Importer & Source File Shredder

> **Status:** Architecture Specification (**Implemented (Audit Verified)**)  
> **Target Crates:** `apm-services`, `apm-core`, `apm-ui`

---

## 1. Purpose & Problem Solved
Migrating from Chrome/Edge, Bitwarden, 1Password, or KeePass manually is error-prone, and plaintext `.csv` / `.json` export files often sit forgotten in `Downloads/` afterward where any app can read them. This feature adds a **safe, preview-first importer** with conflict resolution and an optional **post-import source file shredder**.

---

## 2. Supported Source Formats (Zero-Trust Parsing)

| Format | Parser Strategy | Mapped Fields |
| :--- | :--- | :--- |
| **Chrome / Edge / Brave CSV** | `csv` crate (header-based: `name`, `url`, `username`, `password`, `note`) | `website` (host or `name`), `username`, `password`, `notes`, optional `totp` |
| **Bitwarden JSON** (`.json` unencrypted export) | `serde_json` (`items[]` where `type == 1` Login or `type == 2` Secure Note) | Login -> `passwords` (`name`/`uris[0].uri`, `username`, `password`, `totp`, `notes`); Note -> `secure_notes` |
| **KeePass 2.x XML** (`.xml`) | `quick-xml` (MIT) safe streaming reader (entity expansion disabled -> prevents XXE bombs!) | `<Entry>` Title/URL/UserName/Password/Notes |
| **Generic NullKey / Bitwarden CSV** | Header detection (`website/title/url`, `username/login_username`, `password/login_password`, `totp`) | Normalized into `ImportCandidateItem` |

### 2.1 Dependency & `deny.toml` Check
- `csv = "1.3"` (MIT / Unlicense)
- `quick-xml = "0.37"` (MIT) — pure Rust, zero C dependencies, XML entity expansion disabled safely.
- **Size & DoS Bounds:** Reject input files `> 25 MiB` or `> 25,000` rows before parsing to avoid OOM from malformed files.

---

## 3. Two-Stage Dry-Run -> Commit Pipeline (Zero Mistake Guarantee)

### Stage 1: `import_preview(file_path, format_hint)`
1. Reads file into `Zeroizing<String>`.
2. Parses rows into normalized `ImportBatch`:
   - `passwords: Vec<ImportPasswordCandidate>`
   - `notes: Vec<ImportNoteCandidate>`
   - `skipped_rows: Vec<{ row_num, reason }>` (e.g., empty password, invalid characters sanitized cleanly)
3. **Domain / Title Normalization (`normalize_imported_site`):**
   - Remember [validate_website_name](file:///D:/All%20Project/Advanced%20Password%20Manager%20V2/crates/apm-core/src/passwords.rs#L43-L57) rejects `< > " ' &`!
   - Strip or replace forbidden characters cleanly; if entry is an URL like `https://github.com/login?foo=1&bar=2`, extract clean display label `"github.com"` (or `"github.com — name"`) and preserve full original URL in `notes` so no query string `&` triggers validation errors and zero context is lost!
4. **Conflict Detection Against Existing Vault:**
   - Compute `compute_blind_index(website)` against existing `passwords` (and `notes`) in the unlocked vault -> tag each row as `New` vs `Conflict (Already Exists)`.
5. Return **summary preview only** to frontend (`total`, `new_count`, `conflict_count`, `note_count`, `skipped`, and non-secret sample titles/usernames — never flood IPC with 500 plaintext passwords!).

### Stage 2: `import_commit(file_path, format_hint, conflict_policy, shred_source_after)`
- `ConflictPolicy`:
  1. `Skip` *(Default)* — Keep existing NullKey entries untouched, import only new items.
  2. `Rename` — Append `" (Imported #N)"` when `website_blind_idx` already exists.
  3. `Overwrite` — Update matching existing entry (automatically records old password in Doc 21 Password History if enabled!).
- **Atomic SQLite Transaction:**
  - Execute ALL inserts/updates inside a **single `BEGIN IMMEDIATE ... COMMIT` SQLite transaction** using `vault_dek` (`encrypt_v3_field_b64` + `compute_blind_index`). If any fatal DB error happens midway, `ROLLBACK` leaves the vault clean with zero partial imports!

---

## 4. Source File Secure Shredder (`shred_file_securely`)
Because unencrypted `.csv` / `.json` backups left in `Downloads/` defeat vault encryption:
1. UI shows a clear checkbox (checked or explicitly promoted after preview): **"Securely overwrite and delete source file after import"**.
2. Implementation (`crates/apm-services/src/shredder.rs`):
   - **Guardrails:** Require explicit user confirmation on that exact path; refuse system directories/executables/`.db` files; regular files only (`!is_symlink`).
   - Pass 1: Overwrite file length with `0x00` bytes + `sync_all()`.
   - Pass 2: Overwrite with OS CSPRNG random bytes (`getrandom` / `rand`) + `sync_all()`.
   - Rename file to random short name before `fs::remove_file()` (scrubs filename metadata on NTFS!).
   - *(Honest Caveat in UI)*: Briefly inform user that on SSDs with wear-leveling or cloud-synced `Desktop/OneDrive` folders, OS/SSD blocks may still retain prior copies, so emptying Recycle Bin / avoiding OneDrive folders is good practice.

---

## 5. Edge Cases & Tests
- **Duplicate Entries Inside Same CSV:** Two Gmail accounts (`alice@gmail.com` and `bob@gmail.com`) both named `gmail.com` -> remember `passwords.website` & `website_blind_idx` are `UNIQUE` in `v2` schema (`db.rs` L195–196)! Look how critical reading `db.rs` was: **two CSV rows with the same `url` (`google.com`) and different usernames MUST auto-disambiguate (`google.com (bob@gmail.com)`) during import** instead of crashing on SQLite `UNIQUE constraint failed`!
- **UTF-8 BOM Stripping:** Windows/Excel CSVs often begin with `\u{FEFF}` BOM — strip BOM cleanly before header matching.
- **Zeroizing:** Scrub `Zeroizing<String>` buffers on drop/error.
- **Tests:** Chrome CSV BOM + `&` URL query normalization + duplicate hostname/different-username auto-disambiguation, Bitwarden JSON logins + notes + TOTP extraction, KeePass XML entity rejection, atomic rollback on simulated error, shredder overwrites & deletes file.
