# 13 — UI/UX Design System & Anti-AI-Slop Specification

> **Design Read:** Native-grade security desktop application for privacy-focused developers and power users, with a calm, high-craft **Dark-Neutral Obsidian** language inspired by **1Password 8, Linear, Raycast, and Windows 11 Fluent 2** — built for keyboard speed, zero visual clutter, and zero "AI-generated template" clichés.

---

## 1. Anti-AI-Slop Rules (Mandatory)

1. **No AI Purple/Violet Glows or Mesh Blobs:** Zero neon purple gradients, zero floating aurora blobs behind cards, zero glowing drop-shadows.
2. **No Emoji Clutter in Chrome:** Replace V1's UI emojis (`🔑`, `📝`, `⚡`, `🤖`, `🚪`) with one crisp, uniform vector icon family: **`@phosphor-icons/react`** (`weight="regular"` for nav, `weight="duotone"` sparingly for empty states, consistent `strokeWidth`).
3. **Zero Nested Card-Inside-Card-Inside-Card:** Use **tonal surface layering** (`#0D0F14` canvas → `#13161D` sidebar/list → `#191D26` inspector surface) separated by `1px` hairline borders (`rgba(255, 255, 255, 0.06)`).
4. **Pure Neutral Dark (Never `#000000`):** Avoid pure black OLED smearing; use calibrated obsidian/slate neutrals (`#0D0F14` base) + a **CRISP Light Mode** toggle (`#F8F9FB` base, `#FFFFFF` panels, `#111827` text) respecting Windows system preference.
5. **Single Purposeful Accent:** **Emerald Security Green (`#10B981`)** for primary CTAs, active states, and PQ-verified indicators; semantic status colors strictly reserved for alerts (`#F59E0B` Amber warning, `#EF4444` Coral danger, `#38BDF8` Sky info).

---

## 2. Color Tokens (Locked Palette)

### Dark Neutral (Default)
| Token | Hex / Value | Usage |
|---|---|---|
| `--bg-canvas` | `#0D0F14` | App root & recessed wells |
| `--bg-surface` | `#13161D` | Sidebar rail & Master list pane |
| `--bg-elevated` | `#191D26` | Detail inspector, modals, Command Palette |
| `--bg-hover` | `rgba(255, 255, 255, 0.04)` | List row hover |
| `--bg-selected` | `rgba(16, 185, 129, 0.10)` | Active item highlight |
| `--border-hairline` | `rgba(255, 255, 255, 0.07)` | Pane dividers & inputs |
| `--border-focus` | `rgba(16, 185, 129, 0.55)` | Keyboard focus ring |
| `--text-primary` | `#ECEEF2` | Titles, usernames, labels |
| `--text-secondary` | `#98A0B3` | Subtitles, timestamps, metadata (WCAG AA contrast-tuned) |
| `--text-muted` | `#7E879A` | Placeholders, disabled hints (WCAG AA contrast-tuned) |
| `--accent-primary` | `#34D399` | Text/glyph emerald highlight (`#10B981` for `--accent-btn-bg`) |
| `--accent-hover` | `#059669` | Primary CTA hover |
| `--danger` | `#F87171` | Delete, lock, breached, weak (<40%) |
| `--warning` | `#FBBF24` | Moderate strength, needs repair, stale |

---

## 3. Typography & Secret Legibility

- **UI Sans Font:** Native `"Segoe UI Variable Text", "Segoe UI", "Inter", system-ui, -apple-system, sans-serif` (`14.5px` base) — crisp at desktop density.
- **Secret Monospace Font (Self-Hosted):** `JetBrains Mono` with `font-variant-ligatures: none` and `tracking-wide` for **all passwords, TOTP 6-digit codes, backup codes, and PQ key fingerprints** so `0`/`O` and `1`/`l`/`I` are unmistakable.
- **Color-Coded Password Characters (Inspector Reveal):** Subtle syntax tinting when revealed (letters `#ECEEF2`, digits `#38BDF8`, symbols `#34D399`) for effortless manual reading!

---

## 4. Layout Geometry & Corner Radius Lock

- **Radius Scale (Consistent Everywhere):**
  - Windows / Modals / Command Palette: `12px`
  - Panes / Cards / List Rows: `8px`
  - Inputs / Buttons / Pills / Badges: `6px`
- **3-Pane Master-Detail Proportions:**
  - **Pane 1 — Slim Navigation Rail:** `216px` expanded / `60px` collapsed (`Ctrl+B` toggle). Grouped cleanly: *Vault* (Passwords, Notes, Backup Codes), *Security* (Health, Generator, AI Assistant), *Transfer* (Share, Export, Cloud Sync), bottom-pinned *Settings & 2FA* + *Lock (`Ctrl+L`)*.
  - **Pane 2 — Master Feed:** `300px–340px` resizable (`min 260px`), anchored search bar (`/` shortcut) + filter chips + `@tanstack/react-virtual` virtualized list with monochrome monogram/domain glyph + primary title + secondary username/timestamp.
  - **Pane 3 — Detail Inspector:** Fluid remaining width (`max-width: 760px` centered inner column for optimal reading ergonomics). Sticky header bar with title + Edit / Copy / Delete / More actions.
- **Bottom Status Strip (`28px` height):** Displays `ML-KEM-1024 + XChaCha20 Active` · `Sync: Up to date` · `Auto-lock: 09:45` · `Ctrl+K Command Palette`.

---

## 5. Signature Desktop Micro-Interactions

1. **Global Command Palette (`Ctrl+K`):** Instant floating modal (`backdrop-blur-md`, `1px` top highlight edge). Supports fuzzy jump to any login (`> github`), quick copy (`copy github`), workspace switch (`go health`), password generation (`gen 24`), or immediate lock (`lock`).
2. **30-Second Clipboard Countdown Ring:** Copying any secret triggers a non-intrusive bottom-right pill with an SVG circular countdown ring (`30s → 0s`), showing `"Password copied · Clearing in 28s"` + `[Clear Now]` button.
3. **Inline Generator Popover:** Inside the Add/Edit Password form, clicking **Generate** expands an anchored inline popover with length slider, character pills, and live preview—no disruptive modal popup.
4. **Health Dashboard Without Panic:** Clean ring gauge (`Score / 100`), 4 hairline metric tiles, and actionable rows (`Fix ->` jumps directly to the entry in Edit mode).
5. **Respect `prefers-reduced-motion`:** Spring transitions (`150ms–200ms cubic-bezier(0.22, 1, 0.36, 1)`) collapse cleanly when reduced motion is enabled.
