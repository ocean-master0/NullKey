# 25 — IDN Homograph & Lookalike Phishing URL Detector

> **Status:** Architecture Specification (**Implemented (Audit Verified)**)  
> **Target Crates:** `apm-services`, `apm-ui`

---

## 1. Purpose & Problem Solved
Attackers frequently spoof trusted login sites via **homograph / lookalike domains** — either Unicode lookalikes (`xn--pypal-4ve.com` using Cyrillic `а`) or ASCII lookalikes (`paypa1.com`, `rnicrosoft.com`, `g00gle-login.com`). If a user saves or checks a phishing domain in NullKey, alerting them immediately prevents credential theft and duplicate weak entries.

---

## 2. Deterministic Detection Engine (`crates/apm-services/src/phishing_guard.rs`)

### 2.1 Zero-Network, Pure-Rust Multi-Layer Checks
Note: `idna` (`1.1.0`) is **already in `Cargo.lock`** (via `url` crate — `url = "2.5.9"` already in `apm-services/Cargo.toml`!).
1. **Domain Extraction & Normalization:**
   - Parse raw input (`website` or pasted URL) -> extract clean hostname (lowercased, port/path stripped).
2. **Check 1 — IDN Punycode & Mixed-Script Homograph Detection:**
   - Detect `xn--` Punycode labels directly (or non-ASCII domain characters converted via `url::Url::parse` / `idna::domain_to_ascii`).
   - Inspect Unicode script blocks across characters of each label:
     - Flag **Mixed-Script Labels** (e.g., Latin + Cyrillic `a`/`а`, `e`/`е`, `o`/`о`, `p`/`р`, `c`/`с`, or Greek lookalikes) -> **HIGH RISK (`Homograph Attack Suspected`)**.
     - Map ~60 curated common Cyrillic/Greek/accented confusable characters -> ASCII skeleton (`canonical_skeleton(host)`).
3. **Check 2 — ASCII Visual Spoof Normalization (Brand Skeleton):**
   - Normalize common visual swaps ONLY for similarity comparison:
     - `0 -> o`, `1 -> l`, `l -> i`, `rn -> m`, `vv -> w`, strip hyphens `-` when comparing core brand label.
4. **Check 3 — Similarity Against Existing Vault Domains + High-Target Allowlist:**
   - Compare incoming host (and its skeleton) against:
     1. **User's own saved vault websites** (e.g., user already saved `paypal.com` or `github.com`, and now tries saving `paypa1.com` or `githuub.com`!).
     2. Curated ~100 top high-target brands (Google, Microsoft, Apple, GitHub, AWS, PayPal, Amazon, Coinbase, Binance, etc.) ONLY flagging when distance `<= 2` **AND not an exact match** to the real canonical domain!
   - Compute Damerau-Levenshtein edit distance:
     - Exact match to legitimate `github.com` -> `Safe (No alert)`
     - Exact Punycode / mixed-script skeleton match (`paypa1.com` skeleton == `paypal.com` OR edit distance `== 1` against saved `paypal.com`) -> **`Lookalike Warning`**!
5. **Check 4 — Suspicious URL Hygiene Signals:**
   - Non-HTTPS `http://` prefix on saved login URL
   - Raw IP address login (`http://192.168...` vs public IP)
   - Credentials embedded in URL (`https://google.com@evil.com/login` `@` trick -> URL authority confusion!).

---

## 3. Optional Local Gemma 3 Advisory Integration
When user asks in **AI Assistant** or clicks **"Analyze URL / Domain Risk"** inside `PasswordsWorkspace` / `AiWorkspace`:
- Pure deterministic `phishing_guard.rs` runs **first** (< 1 ms, guaranteed accurate).
- If Local Gemma 3 (`local_llm.rs`) is installed & ready (optional), send **only the suspect normalized domain + deterministic flag** (NEVER credentials/usernames!) to generate a 2-sentence human explanation of *why* the domain looks suspicious.

---

## 4. Integration Points in NullKey UI
1. **Inline Warning on New / Edit Password Form (`PasswordsWorkspace.tsx`):**
   - Non-blocking warning banner right under the `Website or Service` input as soon as a lookalike/Punycode/mixed-script or `@` authority trick is detected:
     - *"Possible Lookalike Domain: `paypa1.com` closely resembles your saved entry `paypal.com`. Double-check the URL before storing credentials."*
   - Also warns before saving raw `http://` URLs.
2. **Import Preview Warning (Doc 20):** Highlight any imported CSV/JSON URLs that trip mixed-script or `@`-authority phishing checks!
3. **AI Workspace / Health Audit Check:** Optional **"Check a URL Before Login"** mini-box inside `AiWorkspace.tsx` (`Analyze` tab) or `HealthWorkspace.tsx` showing exact script breakdown & similarity matches offline.

---

## 5. Edge Cases & Verification Checklist
- **International Legitimate Sites:** Pure non-Latin domains without mixed scripts (e.g., legitimate purely Japanese/Hindi single-script IDN domains) should raise at most an informational `"IDN Punycode"` note, NOT a false-positive critical block, UNLESS they mix scripts OR skeleton-match a Latin vault/brand domain!
- **Subdomains of Legitimate Domains (`accounts.google.com` vs `google.com`):** Compare registrable domain / suffix cleanly (`accounts.google.com` ends with `.google.com` -> legitimate, whereas `google.com.evil.xyz` or `google-login.xyz` -> flagged!). **Crucial anti-false-positive rule!**
- **Tests:**
  - Cyrillic `'а'` in `pаypal.com` -> detected immediately (`Mixed-script Cyrillic/Latin` + `paypal.com` skeleton match).
  - `https://github.com@attacker.example/login` -> flagged for `@` userinfo authority spoofing.
  - `rnicrosoft.com`, `paypa1.com` -> edit/skeleton distance match flagged.
  - `accounts.google.com` and `mail.google.com` -> zero false positives against `google.com`.
