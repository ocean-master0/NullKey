# 03 — Information Architecture

## Screen / Page Inventory

| Screen / Route | Purpose | Who Can Access |
|---|---|---|
| **Onboarding (`CreateVaultView`)** | First-run Master Password setup, strength feedback, PQC key generation notice. | First-time user (no `master_auth` row). |
| **Lock / Login (`AuthView`)** | Master Password unlock, exponential backoff countdown, optional 2FA TOTP step. | Returning user when vault is locked. |
| **Vault Shell (`WorkspaceLayout`)** | Persistent 3-pane desktop shell: Slim Sidebar + Master List + Detail Inspector + Bottom Status Strip (`PQ Protected · Auto-Lock 9:42`). | Authenticated user only. |
| **1. Passwords Workspace** | Master list of logins + search + Detail Inspector (username, masked password, copy + 30s ring, notes, HIBP breach status, edit/repair/delete, inline generator popover). | Authenticated user. |
| **2. Secure Notes Workspace** | Master list of encrypted notes + rich monospace/clean markdown-friendly editor & inspector. | Authenticated user. |
| **3. Generator Workspace** | Dedicated password & passphrase studio (slider 8–64, class pills, entropy bits, strength meter, crack time, AI analysis, "Use in New Login"). | Authenticated user. |
| **4. Health Dashboard** | Offline `/100` score ring, Weak/Fair/Strong/Missing/Reused/Stale tiles, filterable issues table with click-to-fix jump. | Authenticated user. |
| **5. Backup Codes Workspace** | Left platform tree (remaining/used pills) + right recovery code cards with one-click copy & Used/Unused toggle. | Authenticated user. |
| **6. Secure Share Workspace** | Multi-select Passwords/Notes picker, "Share Everything", active shares monitor, link + OTP modal with countdown. | Authenticated user. |
| **7. Export & Decrypt Center** | Split workspace: Left = Export (Format: PQ-TXT / AES-PDF / `.pqvault`, scope, export password, master password gate); Right = Decrypt & Preview V1/V2 files. | Authenticated user. |
| **8. Cloud Sync Workspace** | Google Drive connection card, auto-sync interval, PQ Backup Now / Restore with pre-restore snapshot notice, Cloud Files drawer, live activity log. | Authenticated user. |
| **9. AI Security Assistant** | 4 sub-views: Password Analysis, Smart Suggestions, Security Audit, AI Chat + Gateway/Ollama status pill. | Authenticated user. |
| **10. Settings & 2FA Workspace** | TOTP 2FA enrollment/QR/disable, Master Password rotation (instant KEK re-wrap), Auto-lock timeout, Theme (Obsidian Dark / Crisp Light), PQ Key Fingerprint & V1 Migration Audit. | Authenticated user. |
| **Global Command Palette (`Ctrl+K`)** | Floating modal overlay for fuzzy jump to logins, notes, workspaces, generator, lock, backup. | Authenticated user. |

---

## Navigation Map

```text
[App Launch]
   ├── (No master_auth) ──► [CreateVaultView] ──► (Success) ──┐
   └── (Vault exists)   ──► [AuthView] ──► (2FA?) ──► [TotpModal] ──┤
                                                                    ▼
[WorkspaceLayout (3-Pane Desktop Shell)] ◄──────────────────────────┘
   │
   ├── Left Rail (Collapsible 64px / 220px):
   │     ├── Vault Items:  Passwords | Secure Notes | Backup Codes
   │     ├── Security:     Health Dashboard | Generator | AI Assistant
   │     ├── Transfer:     Secure Share | Export & Decrypt | Cloud Sync
   │     └── Bottom Pin:   Settings & 2FA | Lock Vault (Ctrl+L)
   │
   ├── Global Overlays:
   │     ├── Command Palette (Ctrl+K)
   │     ├── Repair Corrupted Entry Modal
   │     └── Clipboard Countdown Pill (30s bottom-right toast)
   │
   └── Lock Triggers (Auto-lock / Ctrl+L / Sleep WM_POWERBROADCAST) ──► [AuthView]
```

---

## Content / Data Groupings per Screen

- **Passwords (3-Pane):**
  - *Pane 1 (Sidebar):* Nav sections + vault status badge (`ML-KEM-1024 Active`).
  - *Pane 2 (Master List, ~32% width):* Anchored search input (`/`), filter pills (`All`, `Weak`, `Needs Repair`), virtualized rows (favicon/monogram + website + username).
  - *Pane 3 (Detail Inspector, ~68% width):* Header (website + timestamp + Edit/Delete/Repair actions), Credential Card (Username + Copy, Password masked/revealed + Copy + Inline Generate + HIBP Breach pill), Notes section.
- **Health Dashboard:** Top KPI strip (`Score/100` + 4 stat tiles) + clean data table (`Severity | Site | Issue | Quick Fix`).
- **Settings & 2FA:** Grouped preference sections (`Security & Lock`, `Two-Factor Auth`, `Post-Quantum Keys & Rotation`, `Appearance`).
