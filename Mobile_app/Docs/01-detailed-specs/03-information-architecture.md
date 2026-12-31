# 03 — Information Architecture (`NullKey Mobile v2.1`)

**Design System:** Material 3 Expressive (`material3:1.5.0` Stable) — `MaterialExpressiveTheme` + `MotionScheme.expressive()` · `Monet` Dynamic Color + NullKey Signature Emerald (`#10B981` dark/filled, **`#047857` light-mode text/icons for WCAG AA `>= 5.4:1`!**) · Dark (OLED `#000000` option) / Light (Warm Pixel Paper) / Follow System  
**Layout Adaptation:** `targetSdk = 36` forced edge-to-edge, forced Predictive Back (`BackHandler`), **adaptive `WindowSizeClass`** (Compact phone = floating 4-tab pill bottom bar; Medium/Expanded foldable & tablet = Navigation Rail + list-detail two-pane!).

---

## Screen / Page Inventory

| ID | Screen / Surface | Phase | Purpose | Access / Lock State |
| --- | --- | --- | --- | --- |
| **SCR-01** | **Welcome / Onboarding** | `v1.0` | Create New Vault, **Pair with Desktop QR**, or Cold Restore `.pqbak` (+ `pepper.key`). Highlights `allowBackup="false"` & GitHub ↔ F-Droid rule. | Locked (no vault yet) |
| **SCR-02** | **Unlock Screen** | `v1.0` | Master Password (`ByteArray`), Class 3 Biometric button (w/ TEE-fallback badge), Duress-transparent input, Shamir Recovery link, Profile picker. | Locked |
| **SCR-03** | **Login Step-2 Challenge (TOTP / Emergency Code)** | `v1.0` | 6-digit TOTP entry **or** toggle *"Use Emergency Recovery Code"* (`XXXX-XXXX-XXXX`), shows persisted `cooldown_secs` timer. | Pending Step-2 (`TotpRequired`) |
| **SCR-04** | **Vault Home (`Tab 1`)** | `v1.0` | Top pill blind-index search + Sync Status dot + Profile avatar; category chips (`All`, `Logins`, `Cards`, `Notes`, `IDs`, `Backup Codes`); non-blocking backup/Chrome-135+ banners; expressive quick-add FAB. | Unlocked (Real or Duress) |
| **SCR-05** | **Item Detail Sheet / Pane** | `v1.0` | Masked secrets by default, 1-tap Copy (`EXTRA_IS_SENSITIVE`), Reveal (`Vec<u8>`), Password History timeline + 1-tap Restore, Custom Fields (incl. live OTP), Wi-Fi QR view, Phishing badge, Edit/Delete, Repair (if quarantined), *Share Link (`v1.1`)*. | Unlocked |
| **SCR-06** | **Item Create / Edit Form** | `v1.0` | Add/Edit Password (+ attach Site TOTP + live `score_password` + pre-save `check_breach_for_candidate`), Card (Luhn check), Note, Identity/Wi-Fi, Backup Codes (`initial_codes`), Custom Fields. | Unlocked |
| **SCR-07** | **Site Authenticator (`Tab 2`)** | `v1.0` | Grouped TOTP cards with circular countdown ring (`ACCESSIBILITY_LIVE_REGION_NONE`!), search, tap-to-copy, FAB **Scan TOTP QR** or manual Base32. | Unlocked |
| **SCR-08** | **Offline QR Scanner** | `v1.0` | CameraX Y-plane → pure-Rust `rxing`/`rqrr` scanner shared by **Desktop Pair QR**, **TOTP `otpauth://`**, and **Shamir Share QR** (`SuppressAutoLockGuard` active!). | Locked (pair) or Unlocked |
| **SCR-09** | **Security Hub (`Tab 3`)** | `v1.0` | Expressive Health Score gauge, Weak/Reused/Stale/Breached cards, *"Check Leaks"* (HIBP `Add-Padding`), Phishing URL Checker, **Tamper-Evident Audit Log** (+ sealed Ack), **Strict Offline Mode** kill-switch, **Network Transparency Log** (bucketed `bytes_rx`). | Unlocked |
| **SCR-10** | **Settings (`Tab 4`)** | `v1.0` | Grouped tonal cards: **Desktop Sync**, **Security & Recovery**, **Autofill & Browser Setup**, **Quick Access (Tiles/Shortcuts)**, **Appearance**, **Profiles**, **About & Diagnostics**. | Unlocked |
| **SCR-11** | **Desktop Sync, Firewall Help & Paired Devices** | `v1.0` | LAN P2P QR Sync (`Sync Now`, `Cancel`), paired sync (`Accept Paired Sync` port), paired-device list + `Revoke` (`master_password`), **Firewall / AP-isolation / VPN troubleshooting state**, 1-way `.pqbak` Export/Import, link to `SCR-26`. *(`v1.1`: Syncthing SAF folder picker!)* | Unlocked |
| **SCR-12** | **Password Rotation Modal** | `v1.0` | Side-by-side picker: **`QuickRewrap`** (warns old DB/`.pqbak` NOT revoked) vs **`FullKeyRotation`** (warns Shamir/Emergency/Biometrics revoked + `KeyRotationCert` + offline Phone guidance). Confirm-guarded Back! | Unlocked (re-auth) |
| **SCR-13** | **Login 2FA & Emergency Codes Setup** | `v1.0` | Enroll/Verify/Disable TOTP (cancel cleans pending secret!); Generate/Revoke 10 Emergency Codes (**one-time reveal**, `FLAG_SECURE`, Print warning, Predictive Back confirm!). | Unlocked (re-auth) |
| **SCR-14** | **Shamir Recovery Kit Screen** | `v1.0` | Threshold/Total (`2<=M<=N<=16`) generator, share viewer, **Print PDF hard spooler warning**, Revoke kit, Recovery unlock flow (`optional_new_pw`). | Unlocked (re-auth) / Locked (recover) |
| **SCR-15** | **Duress Setup Screen** | `v1.0` | Status/Configure/Disable secondary duress password + honest non-forensic scope note. *(Always shows "Not Configured" inside duress!)* | Unlocked (re-auth) |
| **SCR-16** | **Chrome 135+ Autofill Setup Guide** | `v1.0` | 2-step interactive checklist: (1) Android Preferred Service, (2) Chrome *"Autofill using another service"* + restart Chrome, plus **IME Privacy Toggle** (Inline vs Dropdown) & Trusted Browser Allowlist info. | Unlocked |
| **SCR-17** | **Autofill Unlock / Suggest / Multi-Account Picker** | `v1.0` | Translucent `FLAG_SECURE` modal launched via `PendingIntent` from `AutofillService` / `CredentialProviderService` for unlock, signup password generation (`1 MB` Binder safe), **or chooser when 2+ logins match same domain**. | System Trampoline |
| **SCR-18** | **Stateless Generator Quick Sheet** | `v1.0` | `GeneratorQuickActivity` (`FLAG_SECURE`, `excludeFromRecents="true"`, `noHistory="true"`) launched by `GeneratorTileService` via API 34+ `PendingIntent`. Works **even while locked**! | Locked or Unlocked |
| **SCR-19** | **Profiles Manager** | `v1.0` | List, Create, Switch, Rename, Delete (`master_password` + exact name!). *(Hides sibling profiles when `is_duress == true`!)* | Unlocked |
| **SCR-20** | **OEM Battery & Android 16 Warnings** | `v1.0` | Manufacturer-specific background guidance (Samsung/Xiaomi/Oppo), `AdvancedProtectionManager` alert, API 29–32 clipboard-history notice. | Unlocked |
| **SCR-21** | **Quantum Safe Home & Browser** | `v1.1` | Registry of App-Private & USB-C/SD `.nksafe` vaults, free space, Shadow Mirror status, Safe Eject (`prepare_eject`), tamper events, folder/rename/`no_copy` CRUD. | Unlocked |
| **SCR-22** | **Quantum Safe Preview Viewer** | `v1.1` | `Media3` (`surfaceView.setSecure(true)`), `openProxyFileDescriptor`/PDFium PDF viewer, `Coil 3` (`allowHardware(false)`) image viewer, virtualized text/hex reader. | Unlocked + Safe Unlocked |
| **SCR-23** | **Global Secure Share Admin** | `v1.1` | Create link (`1m–24h`, views, OTP mode), *Active Links* (`Copy Link`/`EXTRA_IS_SENSITIVE`, `Copy OTP`, `+15m/+1h`, `New OTP`, `Revoke`, `Revoke All`), *History* (`Clear`), custom relay URL config. | Unlocked |
| **SCR-24** | **Deferred Utilities (Backup / Offline AI / Crash / Update)** | `v1.1` | `import_existing_profile` (dual SAF DB + `pepper.key`), 1-tap local backup, Note Polisher, DB-scoped Crash Report viewer, Signed Update check *(omitted in `-Pfdroid`!)*. | Unlocked |
| **SCR-14b** | **Locked Shamir Multi-Share Scanner** | `v1.0` | Progressive QR scanner (`"Share 1 of M ✓"`, duplicate/set_id reject, manual paste fallback, `optional_new_pw`). | Locked (from `SCR-02`) |
| **SCR-26** | **`pepper.key` Recovery Export Sheet** | `v1.0` | `master_password` re-auth, `FLAG_SECURE`, separate file export + offline cracking warning + `PEPPER_EXPORTED` audit. | Unlocked (re-auth) |
| **SCR-27** | **Conflict Resolution & Trash (`Recently Deleted`)** | `v1.0` | Diff/promote/dismiss `is_conflict_archive = 1` & `(Conflict <id>)` siblings; restore/purge 30-day `trashed_at_hlc` items. | Unlocked |
| **SCR-28** | **Incoming `FullKeyRotation` Wizard** | `v1.0` | Receive-side modal for `RotationConflict`: export/merge unsynced offline edits before accepting `new_dek_epoch` + `KeyRotationCert`. | Unlocked (sync) |
| **SCR-29** | **`TWOFA_DISABLED_BY_SYNC` Confirm Modal** | `v1.0` | Explicit local confirm/reject before flipping `totp_enabled: 1 -> 0` from peer sync. | Unlocked (sync) |
| **SCR-25** | **File Locker / Passkeys / FIDO2 Unlock** | `v1.2+` | Small/medium encrypted files, `CXF`/`CXP` import/export, Passkey management, USB-C/NFC security key enrollment. | Unlocked |

---

## Navigation Map

```mermaid
flowchart TD
    START["App Launch"] --> HAS{"Vault Exists?"}
    HAS -- No --> SCR01["SCR-01 Onboarding<br/>(Create / QR Pair / Cold Restore)"]
    HAS -- Yes --> SCR02["SCR-02 Unlock<br/>(Password / Class 3 Bio / Shamir)"]
    SCR01 --> SCR08["SCR-08 Offline QR Scanner"]
    SCR02 -- "TOTP / Recovery" --> SCR03["SCR-03 Step-2 Challenge"]
    SCR02 -- "Unlocked" --> MAIN["Main Shell (Floating Pill Bar / Nav Rail)"]
    SCR03 -- "Verified" --> MAIN

    subgraph MAIN["4-Tab Adaptive Shell (WindowSizeClass)"]
        T1["SCR-04 Vault Home"]
        T2["SCR-07 Site Auth (TOTP)"]
        T3["SCR-09 Security Hub"]
        T4["SCR-10 Settings"]
    end

    T1 --> SCR05["SCR-05 Item Detail"] --> SCR06["SCR-06 Create/Edit"]
    T2 --> SCR08
    T4 --> SCR11["SCR-11 Sync & Devices"] --> SCR26["SCR-26 pepper.key Export"]
    SCR11 --> SCR28["SCR-28 RotationConflict"]
    SCR11 --> SCR29["SCR-29 2FA Downgrade"]
    T1 --> SCR27["SCR-27 Conflicts & Trash"]
    SCR02 --> SCR14B["SCR-14b Locked Shamir"]
    T4 --> SCR24["SCR-24 v1.1 Utilities"]
    T4 --> SCR25["SCR-25 v1.2+ Locker/Passkeys"]
    T4 --> SCR12["SCR-12 Password Rotation"]
    T4 --> SCR13["SCR-13 2FA & Recovery Codes"]
    T4 --> SCR14["SCR-14 Shamir Kit"]
    T4 --> SCR15["SCR-15 Duress Setup"]
    T4 --> SCR16["SCR-16 Chrome 135+ Guide"]
    T4 --> SCR19["SCR-19 Profiles"]
    T4 --> SCR20["SCR-20 OEM / AdvProtect"]
    T1 -. "v1.1" .-> SCR21["SCR-21 Quantum Safe"] --> SCR22["SCR-22 Stream Viewer"]
    SCR05 -. "v1.1" .-> SCR23["SCR-23 Share Admin"]

    QS["Quick Settings / Shortcut / Autofill"] --> SCR17["SCR-17 Autofill Trampoline"]
    QS --> SCR18["SCR-18 Stateless Generator"]
    QS --> LOCK["Zero-UI Lock Now Trampoline"]
```

---

## Content & Data Groupings per Primary Screen

- **SCR-04 Vault Home:** (1) Top pill bar: Search input, Sync status dot (green/amber/offline), Profile avatar chip; (2) Conditional inline banner (Backup reminder / Chrome 135+ setup / Rotation prompt / Conflict badge); (3) Category filter chip strip **with live counts** (`Logins (42)`, `TOTP (18)`, `Trash`); (4) Empty-vault 3-step quick-start checklist when 0 items; (5) Grouped rounded cards (`24dp`, `surfaceContainer`): Favorites (`is_favorite`) / Recently Used (`last_used_at` local-only) / All entries showing icon + title + username/last4 only; (6) Expressive FAB menu.
- **SCR-05 Item Detail:** Header → Primary Credentials card (**30s auto-re-mask!**, discrete 1-tap Copy Username / Copy Password / Copy TOTP w/ `"Copied — Clears in 30s [Clear]"` snackbar) → Metadata/Notes/History accordion (shows `"Last 5 kept · conflict archives exempt"` + inline diff + 1-tap Restore) → Custom Fields card → Actions footer (Edit, Favorite, Share `v1.1`, Repair if corrupt, Move to Trash).
- **SCR-07 Site Auth (TOTP):** Live search pill → Grouped issuer/account cards with large tabular `JetBrains Mono` 6-digit code (`30s` rolling arc shifting Emerald → Amber → Coral in last `5s`) → Copy-on-tap + Haptic tick.
- **SCR-09 Security Hub:** Hero Health Arc (`0–100`) → 2×2 metric tiles (`Weak`, `Reused`, `Stale`, `Breached`) → Action rows (`Check Leaks`, `Check URL Phishing`, `Audit Log`, `Strict Offline Mode` switch, `Network Transparency Log`).
- **SCR-10 Settings:** Grouped cards matching Pixel Settings rhythm: *Sync & Backups* · *Security & Biometrics* (Auto-lock, `FLAG_SECURE`, Rotation, 2FA, Emergency Codes, Shamir, Duress, Profiles) · *Autofill & Quick Access* (Chrome 135+ guide, IME inline toggle, Add QS Tiles) · *Appearance* (Monet vs Emerald, Theme, Reduced motion) · *System & About* (OEM battery tips, API 29–32 clipboard warning, Android 16 AdvProtect, Version/Flavor/Signature info).
