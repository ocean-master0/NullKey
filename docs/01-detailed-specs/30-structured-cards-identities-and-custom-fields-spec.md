# 30 — Structured Cards, Identities, Wi-Fi QR & Custom Hidden Fields (`NullKey`)

> **Document Status:** Implemented (Pending Final Release Build)  
> **Target Crates:** `apm-crypto`, `apm-core`, `apm-services`, `apm-ui` (`src-tauri` + React Frontend)  
> **Integration Rule:** Extends SQLite cleanly via `ensure_v4_columns_on_conn` with full `0x03` field AEAD, `BLAKE3` blind indexing, `.pqvault` export/decrypt parity, Google Drive `.pqbak` backup parity, and Duress Mode isolation.

---

## 1. Objective & Problem Solved

Currently NullKey stores only `passwords`, `secure_notes`, `backup_codes`, and `vault_files`. Users end up stuffing credit cards, bank ATM PINs, Aadhaar/PAN/Passports, Wi-Fi router credentials, and security questions inside unstructured plain text `secure_notes` — losing masking, Luhn validation, quick one-click CVV/PIN copy, Wi-Fi QR sharing, and hidden-field auto-wipe protections.

This specification adds:
1. **Bank & Payment Cards (`vault_cards`):** Cardholder, PAN (Luhn-verified + brand detection + masked `•••• •••• •••• 1234`), Expiry (`MM/YY`), CVV (always masked + one-click Win+V-safe copy), ATM/Card PIN, Billing ZIP/Notes.
2. **Structured Identities & Wi-Fi (`vault_identities`):**
   - **Gov IDs / Passports / Driver Licenses / Tax IDs:** Structured attributes (Full Name, Document Number, Issue/Expiry Dates, Issuing Country, Address, Phone).
   - **Wi-Fi Credentials:** SSID, Security (`WPA2/WPA3`, `WEP`, `nopass`), Hidden SSID flag, Passphrase, and offline scannable **Wi-Fi QR Code** (`WIFI:T:WPA;S:<escaped_ssid>;P:<escaped_pass>;H:true;;`).
3. **Custom Key-Value & Hidden Fields (`entry_custom_fields`):** Unlimited ordered custom fields attachable to **any** Password, Card, Identity, or Secure Note (`text`, `hidden`, `totp`, `date`, `url`).

---

## 2. Database Schema & Cryptographic Domain Separation

### 2.1 Registered Domain Keys (`crates/apm-crypto/src/aead.rs`)
Add distinct HKDF contexts to `pub mod domains`:
- `pub const CTX_VAULT_CARDS: &[u8] = b"vault_cards";`
- `pub const CTX_VAULT_IDENTITY: &[u8] = b"vault_identity";`
- `pub const CTX_CUSTOM_FIELDS: &[u8] = b"custom_fields";`

Per-column/per-row **AAD Binding** prevents ciphertext swapping across columns or rows:
- Cards: `format!("vault_cards:{col}:{row_id}:3")` (with `title_blind_idx` preventing duplicate titles via `compute_blind_index(vault_dek, CTX_VAULT_CARDS, title)`).
- Identities: `format!("vault_identities:{col}:{row_id}:3")` (`compute_blind_index(vault_dek, CTX_VAULT_IDENTITY, title)`).
- Custom fields: `format!("custom_fields:{parent_kind}:{parent_id}:{col}:3")`.

*(Why `title` column vs `row_id` on insert: follow `passwords.rs` pattern — encrypt with unique UUID primary key `id: TEXT PRIMARY KEY` generated BEFORE insert so `row_id` is already known for AAD binding!)*

### 2.2 SQLite V4 DDL (`crates/apm-core/src/db.rs` inside `ensure_v4_columns_on_conn`)

```sql
CREATE TABLE IF NOT EXISTS vault_cards (
    id TEXT PRIMARY KEY,
    enc_title TEXT NOT NULL,
    title_blind_idx TEXT UNIQUE NOT NULL,
    enc_brand TEXT NOT NULL,           -- Visa | Mastercard | Amex | RuPay | Discover | Other
    enc_last4 TEXT NOT NULL,           -- Encrypted 4 trailing digits for fast masked summary
    enc_cardholder TEXT NOT NULL,
    enc_number TEXT NOT NULL,          -- Full PAN encrypted with 0x03 AEAD
    enc_exp_month TEXT NOT NULL,       -- Encrypted "01".."12"
    enc_exp_year TEXT NOT NULL,        -- Encrypted "2028"
    enc_cvv TEXT NOT NULL,             -- Encrypted 3-4 digits (always hidden in summary)
    enc_pin TEXT NOT NULL,             -- Encrypted optional ATM/card PIN
    enc_notes TEXT NOT NULL,
    crypto_version INTEGER NOT NULL DEFAULT 3,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS vault_identities (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,                -- 'gov_id' | 'passport' | 'driver_license' | 'wifi' | 'address'
    enc_title TEXT NOT NULL,
    title_blind_idx TEXT UNIQUE NOT NULL,
    enc_subtitle TEXT NOT NULL,        -- Encrypted short list hint (e.g. SSID name or Country)
    enc_payload_json TEXT NOT NULL,    -- Encrypted JSON object matching `kind` schema
    crypto_version INTEGER NOT NULL DEFAULT 3,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS entry_custom_fields (
    id TEXT PRIMARY KEY,
    parent_kind TEXT NOT NULL,         -- 'password' | 'note' | 'card' | 'identity'
    parent_id TEXT NOT NULL,           -- Stringified ID (`passwords.id` / `secure_notes.id` or UUID)
    seq INTEGER NOT NULL,
    field_type TEXT NOT NULL,          -- 'text' | 'hidden' | 'totp' | 'date' | 'url'
    enc_label TEXT NOT NULL,
    enc_value TEXT NOT NULL,
    crypto_version INTEGER NOT NULL DEFAULT 3,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(parent_kind, parent_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_custom_fields_parent
    ON entry_custom_fields(parent_kind, parent_id, seq ASC);
```

### 2.3 Cascade Delete Invariant
When `delete_password`, `delete_note`, `delete_card`, or `delete_identity` executes, **delete matching `entry_custom_fields` rows inside the exact same SQLite transaction**:
```sql
DELETE FROM entry_custom_fields WHERE parent_kind = ?1 AND parent_id = ?2;
```
Zero orphaned encrypted custom fields can ever accumulate!

---

## 3. Core Rust Domain Modules (`crates/apm-core/src/`)

### 3.1 `cards.rs`
- **Structs (with `Zeroize, ZeroizeOnDrop` on secret fields):**
  - `CardSummary { id, title, brand, last4, exp_month, exp_year, cardholder, updated_at }` *(NO full PAN, NO CVV, NO PIN sent to list feed!)*
  - `DecryptedCard { id, title, brand, cardholder, number: Zeroizing<String>, exp_month, exp_year, cvv: Zeroizing<String>, pin: Zeroizing<String>, notes: Zeroizing<String>, created_at, updated_at }`
  - `CardInput<'a>` with built-in validation:
    - Strip spaces/hyphens from card number -> verify ASCII digits only (`13..=19` digits).
    - Run Luhn check (`validate_luhn(digits)`): warn or reject malformed card numbers (allow opt-in `skip_luhn_check: bool` ONLY if explicitly marked for loyalty/non-standard bank cards, default strict Luhn `ON`).
    - Auto-detect brand from BIN prefix (`4` -> Visa, `51..55`/`2221..2720` -> Mastercard, `34`/`37` -> Amex, `60`/`65`/`81`/`82` -> RuPay, `6011`/`64`/`65` -> Discover, else `"Card"`).
    - Validate `exp_month` (`1..=12`) and `exp_year` (`2000..=2100`), `cvv` (`0` or `3..=4` ASCII digits).
- **Functions:** `save_card`, `list_card_summaries`, `get_decrypted_card`, `delete_card`, `detect_card_brand`, `is_luhn_valid`.

### 3.2 `identities.rs`
- **Typed Discriminated Payload (`IdentityPayload` serialized inside `enc_payload_json`):**
  - `GovId`: `{ full_name, id_type, id_number, issuing_country, issue_date, expiry_date, notes }`
  - `Passport`: `{ full_name, passport_number, nationality, date_of_birth, issue_date, expiry_date, issuing_authority, notes }`
  - `DriverLicense`: `{ full_name, license_number, class_code, state_or_region, issue_date, expiry_date, notes }`
  - `Wifi`: `{ ssid, security: "WPA" | "WEP" | "nopass", password, hidden: bool, router_admin_url, notes }`
  - `Address`: `{ full_name, company, line1, line2, city, state, postal_code, country, phone, email, notes }`
- **Wi-Fi QR Code Helper (`apm-services/src/export.rs` or `qr_utils.rs`):**
  - Escapes `\`, `;`, `,`, `:`, `"` inside `ssid` and `password` cleanly per ZXing Wi-Fi URI standard (`WIFI:T:WPA;S:...;P:...;H:true;;`).
  - Encodes PNG bytes via `qrcode` + `png` into `Zeroizing<Vec<u8>>` -> base64 data URI only when user explicitly clicks **Show Wi-Fi QR** (cleared on close/lock).

### 3.3 `custom_fields.rs`
- **API:**
  - `CustomFieldType`: `Text | Hidden | Totp | Date | Url`
  - `CustomFieldInput { label: String, value: Zeroizing<String>, field_type: CustomFieldType }`
  - `DecryptedCustomField { id: String, seq: usize, label: String, field_type: CustomFieldType, value: Zeroizing<String> }`
  - `replace_custom_fields_on_tx(tx, vault_dek, parent_kind, parent_id, fields: &[CustomFieldInput])` — replaces ordered list atomically inside parent save transaction!
  - `list_custom_fields(db, vault_dek, parent_kind, parent_id)`
  - Notice: if `field_type == Totp`, `apm-services::site_totp::parse_and_normalize_totp_input` normalizes the secret before saving and renders a live 6/8-digit ticking code right inside the Custom Fields section!

---

## 4. Export, Backup & Duress Mode Compatibility

1. **Google Drive `.pqbak` & Local Online Backup (`BUG-020` compliant):**
   - Because `vault_cards`, `vault_identities`, and `entry_custom_fields` live inside `passwords.db`, SQLite `Connection::backup` (`.pqbak` + local `.db` snapshots) automatically includes them atomically!
2. **Encrypted `.pqvault` / TXT / PDF Export (`crates/apm-services/src/export.rs`):**
   - Bump `PqVaultArchive.format` compatibly (`#[serde(default)] cards: Vec<ExportCardRow>`, `identities: Vec<ExportIdentityRow>`, `custom_fields: ...`) so old `.pqvault` imports continue opening seamlessly AND new `.pqvault` / `APMPQ1` exports back up Cards, Identities, and Custom Fields!
3. **Database Statistics (`get_statistics`):**
   - Add `total_cards: usize` and `total_identities: usize` cleanly.
4. **Duress Mode Guard (Doc 18):**
   - In Duress Mode (`session.is_duress == true`), `VaultSession.db` points to `decoy.db` which gets `ensure_v4_columns_on_conn` automatically, keeping decoy Cards/Identities strictly separate from real `passwords.db`.

---

## 5. IPC Commands & Frontend UI (`crates/apm-ui`)

### 5.1 Rust Tauri Commands (`crates/apm-ui/src-tauri/src/commands/`)
- `cards.rs`: `cards_list`, `cards_reveal`, `cards_save`, `cards_copy_field` (`"number" | "cvv" | "pin"` copied directly via `ClipboardManager::copy_secret` using Win+V Shield — secret NEVER touches JS during copy!), `cards_delete`.
- `identities.rs`: `identities_list`, `identities_reveal`, `identities_save`, `identities_copy_field`, `identities_wifi_qr`, `identities_delete`.
- `custom_fields.rs` (or integrated into `passwords` / `notes` / `cards` / `identities`): `custom_fields_list`, `custom_fields_copy` (direct Rust clipboard copy + 30s Win+V-safe wipe; if `Totp`, generates live OTP on the fly!), `custom_fields_get_live_otp`.
- Every reveal command enforces cancellation safety (`let cancelled` on frontend switch) + clears decrypted state immediately on `vault-locked` (`BUG-027`).

### 5.2 Frontend Workspaces (Anti-AI-Slop Obsidian Design)
- **Sidebar Navigation Rail (`WorkspaceLayout.tsx`):**
  Under **VAULT** group:
  - `Passwords`
  - `Cards & Banking` (Phosphor `CreditCard` icon)
  - `Identities & Wi-Fi` (Phosphor `IdentificationCard` icon)
  - `Secure Notes`
  - `Backup Codes`
  - `File Locker`
- **Cards Workspace (`src/features/cards/CardsWorkspace.tsx`):**
  - Visual clean card preview header (`Brand badge •••• 1234`, `Exp 08/28`, `Cardholder`) — dark-neutral elevated tonal card (`#191D26` + hairline border, zero neon blobs!).
  - Separate **Copy Number**, **Copy Expiry**, **Copy CVV**, and **Copy PIN** buttons (all triggering 30s countdown ring via Rust backend!).
- **Identities & Wi-Fi Workspace (`src/features/identities/IdentitiesWorkspace.tsx`):**
  - Filter tabs (`All`, `Gov ID`, `Passport`, `Driver License`, `Wi-Fi`, `Address`).
  - For `Wi-Fi` entries: inline **"Show Wi-Fi QR Code"** toggle rendering scannable QR PNG with `Print / Share` warning.
- **Reusable `<CustomFieldsEditor />` & `<CustomFieldsViewer />` (`src/components/CustomFieldsPanel.tsx`):**
  - Embedded cleanly inside Passwords, Cards, Identities, and Notes editors/inspectors (`+ Add Custom Field`, drag/reorder arrows, type selector `Text | Hidden | TOTP | Date | URL`, Reveal toggle + Win+V-safe Copy button).

---

## 6. Verification Checklist (Spec 30)

1. **`apm-core` Unit Tests (`cards.rs`, `identities.rs`, `custom_fields.rs`):**
   - Luhn validator accepts valid Visa/Amex/Mastercard numbers & rejects single-digit typos; brand detection matches BIN prefixes cleanly.
   - Cross-AAD/tamper test: ciphertext from `vault_cards:number` fails decryption if moved into `vault_cards:cvv` or another row ID.
   - Deleting a Password or Card cascades cleanly and leaves `0` rows in `entry_custom_fields`.
   - Duplicate title blind-index returns `VaultError::DuplicateEntry` (overwrite flag updates safely).
2. **`apm-services` Export & Wi-Fi QR Tests:**
   - Wi-Fi QR string escapes special characters (`S:My\;Home\\WiFi;P:pass\:word\"1;;`).
   - `.pqvault` export & `decrypt_exported_bytes_with_vault` roundtrips Cards + Identities + Custom Fields cleanly.
3. **Frontend Type Check & UI Verification:**
   - `tsc --noEmit` clean (`0` errors).
   - Switching cards/identities mid-reveal drops stale responses and `vault-locked` wipes revealed `number`/`cvv`/`pin`/`payload` state immediately (`BUG-027`).
