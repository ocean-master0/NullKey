# 32 — Secure Share Custom Expiry Timer, Live Auto-Refresh & Admin Management Panel Specification

> **Status:** Architecture Plan Ready (Implementation NOT started yet)  
> **Target Crate(s):** `apm-services` (`sharing.rs`), `apm-ui/src-tauri` (`commands/share.rs`, `state.rs`, `main.rs`), `apm-ui/frontend` (`ShareWorkspace.tsx`, `lib/ipc.ts`, `App.tsx`)  
> **Zero Breaking Changes To:** `crates/wasm-share/src/lib.rs`, `apm-crypto`, SQLite vault schema (in-memory session lifecycle, no plaintext persistence)

---

## 1. Problem Statement & Goals

### Current Limitations Found in Codebase
Existing implementation ([sharing.rs](../../crates/apm-services/src/sharing.rs), [share.rs](../../crates/apm-ui/src-tauri/src/commands/share.rs), [ShareWorkspace.tsx](../../crates/apm-ui/frontend/src/features/share/ShareWorkspace.tsx)) me yeh real gaps hain:

1. **Hardcoded expiry constants:** `LINK_EXPIRY_SECONDS = 1800` (30 min) aur `OTP_EXPIRY_SECONDS = 120` (2 min) fixed hain ([sharing.rs:31-32](../../crates/apm-services/src/sharing.rs#L31-L32)). Admin custom duration (minutes ya hours) choose nahi kar sakta.
2. **OTP / Link expiry mismatch trap:** Agar admin 1 hour ya 6 hour ka link share kare lekin OTP 2 min me expire ho jaye, to recipient ko 2 min baad hi `"OTP has expired (2 min limit)"` error milta hai — jabki link abhi active dikh raha hota hai.
3. **No live countdown or auto-expire refresh on recipient page:** [render_otp_wasm_page()](../../crates/apm-services/src/sharing.rs#L1135) me koi server-synced countdown timer nahi hai, koi live status polling nahi hai, aur time khatam hone (ya admin revoke karne) par page auto-wipe/refresh nahi hota.
4. **No Admin Share Management Panel:** [ShareStore](../../crates/apm-services/src/sharing.rs#L87) sirf active `encrypted_data` + `expires_at` rakhta hai. [ShareWorkspace.tsx](../../crates/apm-ui/frontend/src/features/share/ShareWorkspace.tsx) sirf single latest `shareInfo` dikhata hai — multiple active links track, inspect, extend, ya individually revoke karne ka koi panel nahi hai.
5. **No post-decrypt expiry wipe:** User link decrypt karne ke baad agar tab khula chhod de, to link expire hone par bhi `#secret-pre` DOM me indefinite time tak dikhta rehta hai.

### Design Goals
- Admin har share banate waqt **Minutes ya Hours** me custom TTL choose kar sake (with safe min/max bounds).
- Recipient page par **clock-skew-immune live countdown timer** dikhe jo server ke exact remaining seconds se sync ho.
- Timer `00:00` hote hi (ya Admin **Revoke** karte hi) server link ko **immediately invalidate & purge** kare, aur recipient ka browser tab **secret DOM wipe + `#fragment` strip + auto-refresh** kare.
- Admin ko **Secure & Share** workspace ke andar complete **Share Management Panel** mile: Active + Recent History (metadata-only), live timers, Copy Link / Copy OTP (active only), Extend Timer, Regenerate OTP, Single Revoke, Revoke All, aur View/Lock status badges.
- **Zero-Knowledge guarantee untouched:** Cloudflare Tunnel sirf ciphertext + non-secret countdown status dekhega; `#fragment` AES-256-GCM key kabhi server ya tunnel tak nahi jaayegi.

---

## 2. Security & Trust Model

| Data Element | Where It Lives | Cleared When |
| --- | --- | --- |
| `encrypted_data` (AES-256-GCM blob) | `ShareStore` RAM only | Consumed (`views_used >= max_views`), Expired, Revoked, Server Stop, or Vault Lock |
| `otp` (`Zeroizing<String>`) | `ShareStore` RAM only | Same as above (never logged, never written to SQLite) |
| `#fragment` share link (`Zeroizing<String>`) | Admin RAM session metadata only (`active` state only) | Immediately zeroized & cleared on Expired / Revoked / Consumed / Vault Lock |
| Non-secret audit record (`share_id`, `label`, item count/types, timestamps, `views_used`, `status`) | `ShareStore.history` bounded ring buffer (`MAX_HISTORY = 100`) + Sealed Audit Log event | Cleared on Vault Lock / Server Stop (Audit Log events stay sealed in SQLite) |
| Recipient decrypted plaintext | Recipient browser DOM (`#secret-pre`) | Timer reaches `00:00`, Admin revokes (via heartbeat poll), or user closes tab |

### Invariants (Must Never Break)
1. **Server is the single source of truth:** JS timer sirf UX aur immediate refresh ke liye hai; real enforcement har `/view`, `/verify`, aur `/status` handler par Rust `Instant::now() >= share.expires_at` se hoti hai.
2. **Monotonic timing (`Instant` on server, `performance.now()` on browser):** System clock change hone ya recipient PC ka time galat hone par bhi countdown aur expiry exact rahenge.
3. **Never leak existence or secrets via `/status/{share_id}`:** Status endpoint sirf `{ status, remaining_seconds, otp_remaining_seconds, max_views, views_used }` return karega — kabhi `label`, item names, OTP, ya ciphertext nahi.
4. **Duress Mode isolation:** Existing Duress guard (`session.is_duress`) admin panel aur Cloudflare global tunnel creation dono ko disabled/empty rakhega.
5. **No plaintext persistence:** `profiles.db` me koi share ciphertext, OTP, ya `#fragment` key kabhi save nahi hoga.

---

## 3. High-Level Architecture & Flow

```mermaid
sequenceDiagram
    participant Admin as Admin (NullKey UI)
    participant Core as SharingService (Axum + RAM Store)
    participant CF as Cloudflare Quick Tunnel (HTTPS)
    participant Recip as Recipient Browser (WASM)

    Admin->>Core: share_create(items, ttl_secs, otp_mode, max_views, label)
    Core-->>Admin: ShareLinkInfo (https://*.trycloudflare.com/view/{id}#key, otp, expires_at_unix)
    Note over Admin: Admin Panel lists active link with live timer, Extend, Regen OTP, Revoke

    Recip->>CF: GET /view/{id} (fragment #key stays in browser)
    CF->>Core: GET /view/{id}
    Core-->>Recip: HTML + WASM + server_remaining_ms + otp_remaining_ms
    Note over Recip: Starts monotonic countdown via performance.now()

    loop Every 5s (and immediately on tab visibilitychange)
        Recip->>CF: GET /status/{id}
        CF->>Core: GET /status/{id}
        Core-->>Recip: { active, status, remaining_ms, otp_remaining_ms }
    end

    alt Admin clicks Revoke OR Timer hits 00:00
        Admin->>Core: share_revoke(id) (or server clock >= expires_at)
        Core-->>Core: Purge ciphertext, OTP, attempts, fragment key from RAM
        Note over Recip: Detects active=false or remaining_ms<=0
        Recip->>Recip: Clear DOM secret + wipe #hash + location.replace(pathname)
        Recip->>Core: GET /view/{id}
        Core-->>Recip: HTTP 410 Gone (Expired / Revoked status page)
    else Valid OTP before expiry
        Recip->>Core: POST /verify/{id} { otp }
        Core-->>Recip: 200 { encrypted_data, link_remaining_ms, consumed }
        Note over Recip: Decrypts in WASM locally. Secret stays visible ONLY until link_remaining_ms == 0, then auto-wipes & reloads!
    end
```

---

## 4. Detailed Data Model (`crates/apm-services/src/sharing.rs`)

### 4.1 Constants & Validation Bounds
```rust
pub const MIN_LINK_EXPIRY_SECONDS: u64 = 60;           // 1 minute minimum
pub const DEFAULT_LINK_EXPIRY_SECONDS: u64 = 1800;     // 30 minutes default
pub const MAX_LINK_EXPIRY_SECONDS: u64 = 86_400;       // 24 hours maximum (desktop tunnel session cap)

pub const MIN_OTP_EXPIRY_SECONDS: u64 = 60;            // 1 minute
pub const DEFAULT_OTP_EXPIRY_SECONDS: u64 = 120;       // 2 minutes (or synced with link TTL)
pub const MAX_SHARE_VIEWS: u32 = 10;                   // 1 = strict burn-after-reading (default)
pub const MAX_HISTORY_RECORDS: usize = 100;            // Bounded metadata-only history ring
pub const EXPIRY_SWEEP_INTERVAL_SECS: u64 = 5;         // Background RAM sweeper task
```

### 4.2 OTP Expiry Mode (Solving the 2-min Trap)
```rust
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OtpExpiryMode {
    /// OTP remains valid for the entire link lifetime (recommended for 5m–24h links).
    MatchLinkExpiry,
    /// Stricter short OTP window (clamped to `min(otp_secs, link_ttl_secs)`).
    CustomSeconds(u64),
}
```
- **Why this is better:** Agar admin `2 hours` select karta hai to default `MatchLinkExpiry` rakho (OTP + Link dono 2 hours par sync expire honge — zero confusion). High-security users optional strict `2 min` / `5 min` OTP toggle choose kar sakte hain, aur Admin Panel se **Regenerate OTP** button se expired OTP ko link recreate kiye bina refresh kar sakte hain.

### 4.3 Share Creation Options
```rust
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareCreateOptions {
    /// Optional non-secret display label for the Admin Panel (max 60 chars, e.g. "Client AWS Login").
    pub label: Option<String>,
    /// Link TTL in seconds (`MIN_LINK_EXPIRY_SECONDS..=MAX_LINK_EXPIRY_SECONDS`).
    pub link_expiry_seconds: u64,
    /// OTP window policy (defaults to `MatchLinkExpiry`).
    pub otp_expiry_mode: OtpExpiryMode,
    /// Allowed successful OTP redemptions (`1` = one-time burn-after-reading; max `10`).
    pub max_views: u32,
}
```

### 4.4 Share Lifecycle State Machine
```rust
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ShareLifecycleStatus {
    Active,
    OtpExpired,     // Link still alive, OTP timed out (admin can Regenerate OTP)
    OtpLocked,      // Temporarily locked after MAX_OTP_ATTEMPTS failures
    Consumed,       // Reached max_views (permanently purged)
    Expired,        // Reached expires_at (permanently purged)
    Revoked,        // Killed manually by Admin (permanently purged)
}
```

Transitions:
- `Active` → `Consumed` (on `views_used == max_views`, wipes ciphertext/OTP/link immediately)
- `Active` → `OtpExpired` (on `now >= otp.expires_at` while `now < share.expires_at`)
- `OtpExpired` → `Active` (Admin calls `regenerate_otp`)
- `Active` → `OtpLocked` (on `attempts >= MAX_OTP_ATTEMPTS`, unlocks after `OTP_LOCK_SECONDS` or Admin `reset_lockout`)
- `Active | OtpExpired | OtpLocked` → `Expired` (on `now >= share.expires_at`, wipes all secret material immediately)
- `Active | OtpExpired | OtpLocked` → `Revoked` (Admin calls `revoke_share` or `stop_service`, wipes all secret material immediately)

### 4.5 Admin & History Records (`ShareStore`)
```rust
struct StoredShare {
    encrypted_data: Zeroizing<String>, // Wrapped in Zeroizing so drop wipes RAM
    admin_link_cache: Zeroizing<String>, // Active link incl. #fragment (wiped immediately on end state)
    label: String,                     // Non-secret label (e.g. "2 passwords, 1 note")
    item_summary: String,              // Non-secret count summary ("Passwords: 2, Notes: 1")
    public_available: bool,
    created_at_unix: i64,
    created_at: Instant,
    expires_at: Instant,
    expires_at_unix: i64,
    max_views: u32,
    views_used: u32,
    is_global: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareHistoryEntry {
    pub share_id: String,
    pub label: String,
    pub item_summary: String,
    pub status: ShareLifecycleStatus,
    pub public_available: bool,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub ended_at_unix: Option<i64>,
    pub max_views: u32,
    pub views_used: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareAdminEntryView {
    pub share_id: String,
    pub label: String,
    pub item_summary: String,
    pub status: ShareLifecycleStatus,
    pub public_available: bool,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub remaining_seconds: u64,
    pub otp_remaining_seconds: u64,
    pub lock_remaining_seconds: u64,
    pub max_views: u32,
    pub views_used: u32,
    pub failed_attempts: u32,
    /// Present ONLY while link is redeemable/active; `None` once expired/consumed/revoked.
    pub link: Option<String>,
    pub otp: Option<String>,
}
```
> **Note on `ShareStore` Background Sweeper:**  
> Abhi `cleanup_expired()` sirf naye request par chalta hai. Architecture upgrade me server start hote hi ek lightweight Tokio background task (`tokio::time::interval(5s)`) spawn hoga jo expired shares/OTPs ko **proactively RAM se wipe** karega — chahe koi HTTP request na aaye. `stop_service()` / `Drop` is task ko cleanly abort karega.

---

## 5. HTTP Server Endpoints & Contract (`axum`)

| Route | Method | Status Codes | Response / Purpose |
| --- | --- | --- | --- |
| `/view/{share_id}` | `GET` | `200`, `400`, `410` | Active HTML + WASM page with embedded `SERVER_REMAINING_MS`, `OTP_REMAINING_MS`, `VIEWS_REMAINING`. Returns **`410 Gone`** (with reason: Expired / Revoked / Already Viewed) when inactive (`no-store`). |
| `/status/{share_id}` | `GET` | `200`, `400` | Lightweight non-secret JSON heartbeat (`Cache-Control: no-store`). Returns exact remaining milliseconds & lifecycle state for live sync & revocation kill-switch. |
| `/verify/{share_id}` | `POST` | `200`, `400`, `403`, `410`, `429` | Existing OTP verify; returns `link_remaining_ms` + `views_remaining` + `consumed` alongside `encrypted_data`. Returns `410 Gone` if expired/revoked. |

### `GET /status/{share_id}` Response Payload
```json
{
  "active": true,
  "status": "active",
  "remaining_ms": 294120,
  "otp_remaining_ms": 294120,
  "lock_remaining_ms": 0,
  "views_remaining": 1
}
```
When expired/revoked/consumed/unknown (indistinguishable for unknown IDs so attackers cannot enumerate history):
```json
{
  "active": false,
  "status": "unavailable",
  "remaining_ms": 0,
  "otp_remaining_ms": 0,
  "lock_remaining_ms": 0,
  "views_remaining": 0
}
```
> **Security nuance:** `/status/{unknown_id}` aur `/status/{revoked_id}` dono same `"unavailable"` return karte hain (`Cache-Control: no-store`), taaki UUID probe se revoked vs nonexistent distinction na nikle. *(Optional: jab active browser tab already open tha aur `POST /verify` ke baad consumed hua, tab browser ko already `consumed: true` mil chuka hota hai.)*

### Rate Limiting on `/status/{share_id}`
- Lightweight per-share/global check (max ~1 request / 2s per active share expected, cap ~30 req/min per share ID) taaki Cloudflare tunnel par flooding na ho.

---

## 6. Recipient Web Page UX & Exact Auto-Refresh Design

### 6.1 Visual Timer Bar (Topbar + Subtle Urgency States)
Existing NullKey Obsidian+Emerald topbar ([sharing.rs:1166](../../crates/apm-services/src/sharing.rs#L1166)) ke right side me live monospace countdown badge:
- **Normal (`> 2 min` remaining):** Emerald border/text — `Expires in 29:41` (ya `01:45:12` for hours).
- **Warning (`30s – 2 min` remaining):** Amber border/text — `Expires in 01:18`.
- **Critical (`<= 30s` remaining):** Red border/text + subtle pulse dot — `Expires in 00:19`.
- **Decrypted view (`#secret-wrap`):** Burned banner ke saath live countdown continue karega: *"Link expires & clears in 04:12"*. *(User ko clearly dikhega ki time khatm hone par screen apne aap lock/refresh ho jaayegi!)*

### 6.2 Clock-Skew-Immune Countdown Engine (Vanilla JS, Zero External Deps)
```js
let linkDeadlinePerf = performance.now() + INITIAL_REMAINING_MS;
let otpDeadlinePerf = INITIAL_OTP_REMAINING_MS > 0
  ? performance.now() + INITIAL_OTP_REMAINING_MS
  : null;
let alreadyExpired = false;

function formatRemaining(ms) {
  const totalSec = Math.max(0, Math.ceil(ms / 1000));
  const h = Math.floor(totalSec / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  const s = totalSec % 60;
  const pad = (n) => String(n).padStart(2, '0');
  return h > 0 ? `${pad(h)}:${pad(m)}:${pad(s)}` : `${pad(m)}:${pad(s)}`;
}

function expireAndRefresh(reason) {
  if (alreadyExpired) return;
  alreadyExpired = true;
  clearInterval(tickTimer);
  clearInterval(pollTimer);
  // 1. Wipe decrypted plaintext and OTP inputs from DOM immediately
  const pre = document.getElementById('secret-pre');
  if (pre) pre.textContent = '';
  cells.forEach((c) => { c.value = ''; c.disabled = true; });
  // 2. Strip #fragment decryption key from URL bar and browser history
  try {
    history.replaceState(null, '', window.location.pathname);
  } catch {}
  // 3. Reload cleanly into server-rendered 410 Gone "Link Expired" page
  window.location.replace(window.location.pathname + '?expired=1');
}
```
> **Important edge case — Single-use (`max_views == 1`) decrypted page:**
> Jab user valid OTP daal kar **single-use** share decrypt kar leta hai, server us share ko RAM se *turant* burn kar deta hai (`active` becomes `false` on server!).
> **ISLIYE** `pollTimer` ko successful single-use decrypt ke baad **stop** karna zaroori hai (warna 5s baad poll `active: false` dekh kar user ka just-decrypted secret turant uda dega!).
> Post-decrypt cleanup **sirf** `linkDeadlinePerf` (the admin's configured link timer!) se trigger hoga — aur jab `linkDeadlinePerf` `00:00` hit karega, tabhi `#secret-pre` wipe + `#fragment` strip + `location.replace(...)` refresh chalega!
> *(For **multi-view** shares where `views_remaining > 0`, heartbeat polling active rehti hai so Admin Revoke immediately kills open tabs too!)*

### 6.3 Background Tab & System Sleep Resilience
- Browser background tabs me `setInterval` throttle karta hai.
- `document.addEventListener('visibilitychange', () => { if (!document.hidden) { tick(); pollStatus(); } })` lagane se laptop sleep se jaagne ya tab wapas open karne ke **1 millisecond** ke andar exact expiry check hokar auto-refresh ho jaata hai.

### 6.4 Query Param `?expired=1` Handling
- `handle_view_share` `?expired=1` par bhi server state check karega — agar link genuinely dead hai to crisp `410 Gone` Obsidian+Emerald status card dikhega: *"This link expired or was revoked. For your security, all data has been cleared."*

### 6.5 Multi-View Decryption UX
- Agar `max_views > 1` aur abhi `views_remaining > 0`:
  - Banner text: `Decrypted locally · {views_remaining} view(s) left before permanent burn`.
- Agar `consumed == true` (last allowed view):
  - Banner text: `Decrypted locally · Server share permanently burned`.
  - Auto-wipe timer still enforces `linkDeadlinePerf` so the secret vanishes when the admin's timer expires.

---

## 7. Tauri IPC Contracts (`crates/apm-ui/src-tauri/src/commands/share.rs`)

Existing commands updated + new Admin Panel commands (all registered in `main.rs` and guarded by `st.require_session()?` + `!session.is_duress` + `share_op_lock` + `lock_epoch` checks):

| IPC Command | Parameters | Returns | Behavior |
| --- | --- | --- | --- |
| `share_create` *(extended)* | `kind`, `password_ids`, `note_ids`, `enable_tunnel`, `options: ShareCreateOptions` | `ShareLinkInfo` | Creates link with custom TTL, OTP mode, max views, and optional non-secret label. |
| `share_list` *(new)* | *(none)* | `ShareAdminDashboardView` | Returns `{ running, public_url, active_count, active: ShareAdminEntryView[], history: ShareHistoryEntry[] }`. |
| `share_revoke` *(new)* | `share_id: String` | `bool` | Immediately wipes ciphertext, OTP, link cache, attempts; moves metadata to history as `Revoked`; logs `SHARE_LINK_REVOKED`. |
| `share_revoke_all` *(new)* | *(none)* | `usize` | Revokes & purges all active links (optionally keeps Cloudflare tunnel alive or stops via `stop_server`). |
| `share_extend` *(new)* | `share_id: String`, `add_seconds: u64` | `ShareAdminEntryView` | Extends an active/otp-expired link's expiry (clamped to `max 24h from creation`), and optionally syncs OTP expiry if mode is `MatchLinkExpiry`. Logs `SHARE_LINK_EXTENDED`. |
| `share_regenerate_otp` *(new)* | `share_id: String` | `ShareAdminEntryView` | Generates a fresh CSPRNG 6-digit OTP, clears `OtpExpired` / `OtpLocked` state, resets attempt counter, returns updated view. Logs `SHARE_OTP_REGENERATED`. |
| `share_clear_history` *(new)* | *(none)* | `usize` | Clears non-secret ended-share metadata history list in RAM. |
| `share_stop_server` *(existing)* | *(none)* | `bool` | Marks all active links `Revoked`, purges RAM, stops tunnel. |

---

## 8. Admin Secure & Share Panel UI Design (`ShareWorkspace.tsx`)

### 8.1 Create Share Controls (Above the Share Buttons)
Compact clean control strip matching existing Obsidian+Emerald design tokens:
1. **Link Expiry Picker:**
   - Quick presets: `5m`, `15m`, `30m`, `1h`, `6h`, `24h`
   - Custom input: `[ number ]` + unit toggle `[ Minutes | Hours ]` (validated `1m` – `24h`)
2. **OTP Window:**
   - Toggle: `Match link expiry` *(default, recommended)* vs `Strict 2 min OTP`
3. **Max Views:**
   - Segmented control: `1 view (Burn after read)` *(default)* | `2` | `3` | `5`
4. **Optional Label:**
   - Text input (max 60 chars, e.g. `"Staging DB for Rahul"` — non-secret hint strictly for Admin Panel)

### 8.2 Admin Management Panel (New Section Inside `ShareWorkspace`)
- **Header Bar:** Active count badge (`2 Active`), Tunnel status (`https://...trycloudflare.com` with copy button), `Refresh`, and `Revoke All` button.
- **Tabs:** `Active Links (N)` | `History (N)` (`Clear History` button on History tab).
- **Active Link Card / Row:**
  - Label + non-secret summary (`Passwords: 2, Notes: 1`)
  - Status Badge (`Active` emerald / `OTP Expired` amber / `OTP Locked` red)
  - **Live ticking countdown** (`24:18 left` — updates every 1s client-side, re-syncs via `share_list` every 5s while Share tab is open)
  - Views indicator (`0 / 1 views`)
  - Protected actions:
    - `Copy Link` (uses `security_copy_secret` — Win+V shielded + 30s wipe!)
    - `Copy OTP` (uses `security_copy_secret`)
    - `+15m` / `+1h` quick extend menu (`share_extend`)
    - `New OTP` (`share_regenerate_otp`, highlighted when `OtpExpired` or `OtpLocked`)
    - `Revoke` (`share_revoke`, danger button, instant kill)
- **History Row (Metadata-Only):**
  - Label, summary, created time, ended time, views used (`1/1`), final status badge (`Consumed`, `Expired`, `Revoked`). Zero link/OTP/secret buttons.

### 8.3 Audit Log Events Added (Using Existing `append_sealed_audit_event`)
- `SHARE_LINK_CREATED` (updated detail: includes `ttl_secs`, `max_views`, `public`)
- `SHARE_LINK_EXTENDED` (`warn`)
- `SHARE_OTP_REGENERATED` (`warn`)
- `SHARE_LINK_REVOKED` (`warn`)
- `SHARE_ALL_REVOKED` (`warn`)

---

## 9. Edge Cases & Failure Modes Handled

| Edge Case | Expected Safe Behavior |
| --- | --- |
| User creates 1h link with strict 2m OTP; recipient opens at min 5 | Admin sees `OTP Expired` badge and clicks **New OTP** without sending a new link. |
| Recipient opens link, decrypts a 5m **single-use** share, leaves tab open | Server burned copy immediately (`active=false`), so post-decrypt poll stops; client timer still ticks down to `00:00`, then wipes `#secret-pre`, strips `#key`, and reloads into `410 Gone`. |
| Recipient has laptop clock 3 hours ahead or behind | Monotonic `performance.now() + server_remaining_ms` ignores wall clock completely. |
| Recipient switches tabs or sleeps laptop past expiry | `visibilitychange` fires immediately on return → sees `remaining_ms <= 0` → wipes DOM & refreshes. |
| Admin clicks **Revoke** while recipient is on OTP screen | Next `/status` poll (≤ 5s) receives `{ active: false }` → wipes OTP grid & refreshes to `410 Gone`. |
| Admin clicks **Revoke** while recipient holds an open **multi-view** decrypted tab | Same — poll stays alive while `views_remaining > 0`, catches revocation, wipes DOM & refreshes. |
| Admin locks Vault (`Ctrl+L`) or closes NullKey | Existing `lock_vault_and_wipe` stops server + kills `cloudflared` + wipes all RAM shares/fragments/OTPs immediately. |
| Admin enters `0` min or `500` hours in custom timer | Validated in both UI and Rust (`1m..=24h` clamp/error) — rejected fail-closed. |
| `MAX_ACTIVE_SHARES = 100` reached | `cleanup_expired()` runs first; only truly expired/dead slots reclaimed (active custom-duration shares preserved). |
| Double-click on `Revoke` or `Extend` | Guarded by `busyId` ref/state + idempotent backend handling. |
| Duress Vault unlock | Admin panel returns empty list & global tunnel remains blocked. |

---

## 10. File-by-File Implementation Plan

1. **`crates/apm-services/src/sharing.rs`**
   - Add `OtpExpiryMode`, `ShareCreateOptions`, `ShareLifecycleStatus`, `ShareHistoryEntry`, `ShareAdminEntryView`, `ShareAdminDashboardView`.
   - Wrap `encrypted_data` and `admin_link_cache` in `Zeroizing<String>`.
   - Implement `create_shared_link_with_options`, `list_admin_dashboard`, `revoke_share`, `revoke_all_shares`, `extend_share`, `regenerate_otp`, `clear_history`.
   - Add 5-second background RAM expiry sweeper task (aborted cleanly on `stop_service` / `Drop`).
   - Add `GET /status/{share_id}` route + `?expired=1` / `410 Gone` handling in `handle_view_share` + `link_remaining_ms` / `views_remaining` / `consumed` in `POST /verify/{share_id}`.
   - Upgrade `render_otp_wasm_page` with live topbar timer, post-decrypt expiry bar, `visibilitychange` sync, monotonic deadline, DOM wipe, `history.replaceState` hash strip, and `location.replace` auto-refresh.
2. **`crates/apm-ui/src-tauri/src/commands/share.rs` & `main.rs`**
   - Extend `share_create` with `options`.
   - Add & register `share_list`, `share_revoke`, `share_revoke_all`, `share_extend`, `share_regenerate_otp`, `share_clear_history`.
   - Emit sealed audit events for every admin mutation.
3. **`crates/apm-ui/frontend/src/lib/ipc.ts` & `src/features/share/ShareWorkspace.tsx`**
   - Add TypeScript interfaces matching Rust structs.
   - Add Expiry Picker (presets + custom Minutes/Hours), OTP mode toggle, Max Views selector, optional Label input.
   - Add **Active Links & History Admin Panel** with live ticking countdowns, `Copy Link`/`Copy OTP` (via `security_copy_secret`), `Extend`, `New OTP`, `Revoke`, `Revoke All`, and `Clear History`.
4. **Tests & Verification**
   - `crates/apm-services/tests/services_phase3.rs`: custom TTL expiry enforcement (`410 Gone` after expiry), `GET /status` active/unavailable parity (no enumeration leak), `MatchLinkExpiry` vs strict OTP, `extend_share` clamping, `regenerate_otp`, `revoke_share` & `revoke_all_shares` immediate purge, `max_views > 1` consumption lifecycle.
   - `crates/apm-ui/frontend/src/__tests__/`: unit test for duration formatting & validation helper.
   - Run `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, `npm test`, and `npm run build`.

---

## 11. Implementation Order (When Approved)
1. Backend engine (`sharing.rs`) + unit/integration tests.
2. Tauri IPC commands (`commands/share.rs` + `main.rs`).
3. Frontend types (`ipc.ts`) + Timer Controls + Admin Management Panel (`ShareWorkspace.tsx`) + Vitest test.
4. Full verification (Rust tests + Clippy + Vitest + Vite build) → optional `tauri build`.

---

## 12. Open Design Confirmations (Defaults Chosen)
- **Max Expiry Cap:** Default `24 hours` (since Quick Tunnel lives inside the desktop process RAM and shuts down when PC sleeps/locks/closes).
- **Default OTP Mode:** `MatchLinkExpiry` (prevents accidental 2-min OTP failure on long 1h/6h links; user can still switch to strict `2 min`).
- **Post-Decrypt Behavior:** Decrypted content remains visible **until the link's expiry timer reaches `00:00`**, then immediately wipes DOM + strips `#key` + auto-refreshes page to `410 Gone`.
