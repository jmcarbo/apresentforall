# Multi-Country Compliance, Legal & Accessibility Architecture

**Product:** A Present For All  
**Scope:** Multi-jurisdiction privacy compliance, cookie/storage governance, third-party request elimination, data subject rights (with formally verified Surprise Shield & minor protections), 6-locale internationalization (`en`, `es`, `ca`, `fr`, `de`, `ar` RTL), and WCAG 2.1 AA/AAA + EAA / EN 301 549 accessibility architecture for self-hosted and Fly.io deployments.  
**Related Specifications:** [`UX_EVALUATION.md`](UX_EVALUATION.md) · [`UX_DESIGN_PRINCIPLES.md`](UX_DESIGN_PRINCIPLES.md) · [`DEPLOY_FLY.md`](DEPLOY_FLY.md) · [`formal/gift_protocol_proofs.rs`](../formal/gift_protocol_proofs.rs)

> **Engineering Toolkit Disclaimer (Not Legal Advice):** This document specifies technical, architectural, and operational privacy and accessibility controls engineered into **A Present For All** to support multi-country regulatory compliance. It is an engineering compliance blueprint and software toolkit, **not** individualized legal advice. Every operator or self-hoster deploying an instance of **A Present For All** acts as the independent Data Controller (or equivalent regulated entity) for their deployment, must populate their own true legal identity and contact information before production launch, and must consult qualified legal counsel in their target jurisdictions regarding entity-specific obligations (e.g., Data Processing Agreements, local supervisory authority registrations, or statutory commercial thresholds).

---

## 1. Multi-Country Regulatory Matrix

**A Present For All** is designed around **Privacy by Design and by Default** (GDPR Art. 25, Quebec Law 25, LGPD Art. 46): zero advertising trackers, zero behavioral analytics, zero third-party font CDNs, zero data brokerage, strict plain-file local storage (`DATA_DIR=/data` on a single Fly Volume), and opt-in-only non-essential browser storage or cross-origin media.

### 1.1 Jurisdictional Requirement-to-Control Matrix

| Jurisdiction & Frameworks | Statutory Requirements | Concrete Technical Controls in **A Present For All** |
| :--- | :--- | :--- |
| **EU / EEA**<br>GDPR (Reg. 2016/679) Arts. 5, 6, 7, 8, 13–14, 15, 17, 20, 25;<br>ePrivacy Directive (2002/58/EC) Art. 5(3);<br>CNIL & EDPB Cookie Guidelines;<br>*LG München I* (Az. 3 O 17493/20) Google Fonts;<br>German DDG § 5 (ex-TMG § 5) *Impressum*;<br>Spanish LSSI-CE Art. 10;<br>French LCEN Art. 6-III;<br>EAA (Dir. 2019/882) & EN 301 549 | • Prior opt-in consent before any non-essential cookie, `localStorage`, or third-party IP-exposing request.<br>• Equal visual prominence for **Accept All** and **Reject Non-Essential** on the first banner layer; zero dark patterns; withdrawable at any time; demonstrable consent audit record; re-prompt ceiling ≤ 180 days (CNIL 6-month rule).<br>• Zero third-party font CDN requests (Google Fonts IP leakage violates GDPR Art. 6(1) per *LG München I*).<br>• Transparent privacy notice (Arts. 13–14), statutory legal notice (*Impressum* / *Aviso Legal* / *Mentions Légales*) reachable in ≤ 1 click from every page.<br>• Right of Access & Portability (Arts. 15, 20) respecting rights of others (Art. 15(4)).<br>• Right to Erasure (Art. 17) without undue delay.<br>• Protection of minors (Art. 8).<br>• EAA / EN 301 549 WCAG 2.1 AA conformance + public Accessibility Statement. | • Strict gate blocking `localStorage` (`preferences`) and cross-origin product images (`external_media`) before explicit opt-in; strictly necessary cookies limited to `apfa_session`, `apfa_oauth_state`, `apfa_consent`.<br>• 1-layer consent banner with identical button height (`≥44px`), weight, and contrast for **Reject Non-Essential** and **Accept All**, plus **Customize**; server-side consent audit trail in `/data/consents/<id>.json` enforcing the `180d` CNIL TTL (`CONSENT_TTL_DAYS = 180`) with automated pruning in `run_storage_maintenance`; persistent footer `Privacy & Cookies` trigger.<br>• Remove all `fonts.googleapis.com` / `fonts.gstatic.com` tags from `static/index.html`; editorial local system font stack + strict CSP `style-src 'self'; font-src 'self';` + `Permissions-Policy`.<br>• Persistent footer links on both `#auth-view` and authenticated workspace to **Legal Notice / Impressum**, **Privacy Policy**, **Cookie Settings**, and **Accessibility Statement** backed by `GET /api/compliance/info` using `LEGAL_*` env vars.<br>• `GET /api/me/data-export` (Surprise Shield preserved per Art. 15(4)); `DELETE /api/me/account` (full immediate erasure + `GroupLock` claim release returning `200 OK` JSON `AccountErasureSummary`).<br>• `ManagedPerson.is_minor` enforces `email == None && guardian_confirmed == true`.<br>• Full WCAG 2.1 AA/AAA controls, EN 301 549 alignment, and localized Accessibility Statement. |
| **United Kingdom**<br>UK GDPR; Data Protection Act 2018; PECR (Reg. 6) | • Strictly necessary exemption for authentication/security storage; prior informed consent for all non-essential terminal-equipment storage or access.<br>• Right of access, portability, and erasure; ICO Children's Code (Age Appropriate Design) high-privacy defaults; transparent controller identity and ICO complaint right. | • Identical opt-in gate for `preferences` and `external_media`; strictly necessary cookies only prior to consent.<br>• Full data export (`GET /api/me/data-export`) and instant erasure (`DELETE /api/me/account`).<br>• High-privacy default for managed minor profiles (no login, no email, no external tracking, guardian attestation required).<br>• UK-compatible Privacy Notice referencing operator contact/DPO and supervisory authority right to complain. |
| **United States**<br>CCPA / CPRA (Cal. Civ. Code § 1798.100 et seq.);<br>Global Privacy Control (GPC);<br>COPPA (16 CFR Part 312);<br>ADA Title III & Section 508 | • **Notice at Collection** detailing categories of personal information, purposes, and retention.<br>• **Right to Know** and **Right to Delete** with non-discrimination.<br>• Explicit **"We Do Not Sell or Share Personal Information"** affirmation.<br>• Mandatory automatic honoring of **Global Privacy Control** (`Sec-GPC: 1` HTTP header and `navigator.globalPrivacyControl === true`) as a valid opt-out without dark-pattern re-prompting.<br>• **COPPA**: verifiable parental/guardian consent and zero unnecessary PII (no email, no login, no tracking) for children under 13.<br>• **ADA Title III / Section 508**: WCAG 2.1 Level AA keyboard, screen-reader, contrast, and focus operability. | • Notice at Collection integrated into Landing & Privacy Notice modals.<br>• Self-service `GET /api/me/data-export` and `DELETE /api/me/account` with zero service degradation when opting out of non-essential categories.<br>• Explicit "We Never Sell or Share Your Data" disclosure in Privacy Notice and Cookie Center.<br>• Dual server + client GPC detection (`Sec-GPC: 1` exposed via `GET /api/compliance/info` & `GET /api/compliance/consent` + `navigator.globalPrivacyControl`): automatically sets `preferences = false` and `external_media = false`, suppresses upsell banners, and displays a calm `"Global Privacy Control (GPC) honored"` indicator.<br>• Minor profiles (`is_minor = true`) require explicit guardian attestation checkbox (`guardian_confirmed = true`) and server-reject any `email` value (`400 ValidationError`).<br>• Full WCAG 2.1 AA/AAA + Section 508 keyboard, ARIA, and assistive-tech compliance. |
| **Brazil**<br>LGPD (Lei nº 13.709/2018) Arts. 7, 8, 14, 18, 41 | • Specific, highlighted, revocable consent (Art. 8) with proof of consent burden on controller.<br>• Data Subject Rights (Art. 18): confirmation of processing, access, correction, anonymization/blocking/deletion, portability, revocation of consent.<br>• Children & Adolescents (Art. 14): best-interest processing with explicit parental/guardian consent and strict data minimization.<br>• Designation and public disclosure of DPO (*Encarregado*, Art. 41). | • Granular category toggles (`preferences`, `external_media`), server-side timestamped consent audit file (`/data/consents/`), one-click revocation.<br>• Self-service JSON export (`GET /api/me/data-export`), inline profile/email editing, and full erasure (`DELETE /api/me/account`).<br>• `is_minor` guardian attestation + strict zero-email rule.<br>• Public `LEGAL_DPO_EMAIL` rendered in Legal Notice & Privacy Policy. |
| **Canada**<br>PIPEDA; Quebec Law 25 (Bill 64 / *Loi 25*) | • **Quebec Law 25**: mandatory **French (`fr`)** UI & legal notices; **privacy-by-default** (highest privacy settings enabled automatically with all optional cookies/tracking OFF); public designation of the **Privacy Officer** (*Responsable de la protection des renseignements personnels*); automated right to data portability in structured technological format; clear disclosure of cross-border hosting outside Quebec.<br>• **PIPEDA**: meaningful consent, limiting collection, accuracy, safeguards, openness, and individual access. | • Complete, idiomatic **French (`fr`)** localization covering all UI tabs, modals, consent banner, privacy policy, legal notice, and accessibility statement.<br>• Privacy-by-default initial state: `preferences = false`, `external_media = false`, zero third-party network calls.<br>• `LEGAL_DPO_EMAIL` surfaced explicitly as Data Protection / Privacy Officer.<br>• Structured JSON export (`GET /api/me/data-export`).<br>• Explicit infrastructure & OAuth cross-border disclosure showing the active `FLY_REGION` (e.g., `yyz`/`yul` for Canada residency). |
| **Japan**<br>APPI (*Act on the Protection of Personal Information*) Arts. 17, 21, 28, 33–35 | • Clear specification and public notification of **Purpose of Utilization** prior to or upon collection (Arts. 17, 21).<br>• **Cross-border transfer transparency** (Art. 28): identify recipient third parties, host countries/regions, and safeguards (e.g., Google LLC for OAuth2 sign-in; Fly.io VM region).<br>• Disclosure, correction, and cessation/deletion rights (Arts. 33–35). | • Purpose-limitation table inside the Privacy Notice mapping every stored field to its sole functional purpose (no secondary use, no profiling).<br>• Dynamic Sub-Processor & Cross-Border Transfer section disclosing Google LLC (OAuth2 sign-in only) and the active Fly.io region (`FLY_REGION`, e.g., `nrt` Tokyo for domestic residency).<br>• Self-service export, inline correction, and immediate account deletion. |

### 1.2 Lawful Basis & Purpose Limitation Matrix (GDPR Art. 6 / LGPD Art. 7 / APPI Art. 17)

| Processing Activity | Data Categories Processed | Lawful Basis (GDPR) | Retention |
| :--- | :--- | :--- | :--- |
| **User Authentication & Session Maintenance** | Google OAuth `sub`, name, Google account email, optional avatar URL (only loaded if `external_media` consented), `apfa_session` ID | **Art. 6(1)(b)** — Necessary for performance of the user-requested service | Active account lifetime; `apfa_session` expires after **14 days** (auto-pruned every 6h) |
| **Gift Circle Coordination, Wishlists & Private Budgets** | Group memberships, invite codes, wishes, optional prices, claims/purchases, private budgets, subgroups, optional contact emails | **Art. 6(1)(b)** — Necessary to provide requested gift-coordination features | Until deleted by user, group deletion, or immediate `DELETE /api/me/account` |
| **Managed Non-Login Profiles (Adult Relatives & Minors)** | Display name, optional subgroup assignment, optional adult contact email (`None` for minors), `is_minor`, `guardian_confirmed` | **Art. 6(1)(b)** + **Art. 8 / COPPA / LGPD Art. 14** (verifiable guardian attestation for minors) | Until removed by circle member or creator account erasure |
| **CSRF & OAuth2 PKCE State Protection** | `apfa_oauth_state` cookie, in-memory PKCE verifier, HTTP `Origin`/`Referer` check | **Art. 6(1)(f)** — Legitimate interest in security & CSRF prevention (strictly necessary under ePrivacy Art. 5(3)) | **10 minutes** (`apfa_oauth_state`); zero disk persistence |
| **Consent Preference Storage & Audit Trail** | `apfa_consent` cookie (`preferences`, `external_media`, `gpc`, `policy_version`, `updated_at`), server audit record `/data/consents/<id>.json` | **Art. 6(1)(c)** — Compliance with legal obligation (GDPR Art. 7(1) demonstrable consent) | **180 days** (6 months, aligned with CNIL guidelines) or deleted immediately on `DELETE /api/me/account` |
| **UI Preferences Persistence (`preferences` category)** | `localStorage` keys for locale, active group/tab, and accessibility settings | **Art. 6(1)(a)** — Explicit, prior, revocable opt-in consent | Browser-local until revoked or cleared; **blocked completely** before opt-in or under GPC |
| **Cross-Origin Product & Avatar Images (`external_media` category)** | Client browser HTTPS `<img>` requests to third-party merchant/Google avatar hosts (exposes visitor IP & User-Agent to remote host) | **Art. 6(1)(a)** — Explicit, prior, revocable opt-in consent | No server storage of image binaries (URLs only); browser loading **blocked completely** before opt-in or under GPC |

---

## 2. Cookie, Browser Storage & Third-Party Request Inventory

### 2.1 Complete Storage & Network Inventory

| Mechanism | Name / Key | Category | Essential? | Attributes / Scope | Lifetime | Behavior Before Consent / On Reject / On GPC |
| :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| **HTTP Cookie** | `apfa_session` | Strictly Necessary | **Yes** | `HttpOnly; SameSite=Lax; Path=/` + `Secure` (when `COOKIE_SECURE=true` / Fly.io HTTPS) | **14 days** (`Max-Age=1209600`) | Set **only** after user initiates Google sign-in. Exempt under ePrivacy Art. 5(3) & PECR Reg. 6(4). |
| **HTTP Cookie** | `apfa_oauth_state` | Strictly Necessary | **Yes** | `HttpOnly; SameSite=Lax; Path=/` + `Secure` (when HTTPS) | **10 minutes** (`Max-Age=600`), cleared immediately on callback | Set **only** during active `/auth/google` PKCE login handshake. Exempt as strictly necessary security token. |
| **HTTP Cookie** | `apfa_consent` | Strictly Necessary | **Yes** | `SameSite=Lax; Path=/` + `Secure` (when HTTPS); JS-readable base64url JSON payload (`URL_SAFE_NO_PAD`) | **180 days** (`Max-Age=15552000`, CNIL 6-month TTL) | Written **only** after user makes a consent choice (Accept, Reject, or Save Preferences) or when GPC is recorded. Stores no tracking ID; solely prevents re-prompting and enforces user's privacy choice. Records older than 180 days or matching an older `policy_version` are treated as expired (`consent: null`). |
| **Browser `localStorage`** | `apfa_locale`, `apfa_active_group`, `apfa_active_tab`, `apfa_a11y_prefs` | `preferences` (Optional) | **No** | First-party origin only | Persistent until revoked or cleared | **Strictly blocked** (zero `localStorage.setItem` calls) before opt-in, when rejected, or when GPC is active. Revoking `preferences` immediately calls `localStorage.removeItem(...)` on all `apfa_*` keys. Settings still function in-memory for the active page session! |
| **Third-Party `<img>` Fetches** | Product preview images (`present.image_url`) & Google OAuth profile photos (`user.avatar_url`) | `external_media` (Optional) | **No** | Cross-origin `https://` requests from visitor browser (`referrerpolicy="no-referrer"`) | Per-page render | **Strictly blocked** before opt-in, when rejected, or when GPC is active. UI renders a zero-network local deterministic monogram placeholder (`<div class="present-card__monogram">` / `<span class="avatar-monogram">`) with an accessible inline button `"Load external photos"` that opens Cookie Settings. |
| **Third-Party Font CDNs** | `fonts.googleapis.com` / `fonts.gstatic.com` | **PROHIBITED** | **No** | **Removed entirely** | N/A | **Zero requests ever.** Eliminated from `static/index.html` and forbidden by `CSP` to comply with *LG München I* (Az. 3 O 17493/20) and prevent passive IP transfer on first load. |
| **Analytics / Ads / Fingerprinting** | Google Analytics, Meta Pixel, Sentry, etc. | **PROHIBITED** | **No** | None exist in codebase | N/A | **Zero requests ever.** No third-party scripts exist; `script-src 'self'` enforces this at the browser security boundary. |

### 2.2 Zero Third-Party Font CDN Policy & Hardened Security Headers

Under the landmark German ruling *Landgericht München I* (20 January 2022, Az. 3 O 17493/20) and EU supervisory authority guidance, transferring a visitor's IP address to Google's CDN (`fonts.googleapis.com` / `fonts.gstatic.com`) on initial page load without prior Art. 6(1)(a) consent violates GDPR.

**Implemented Engineering Controls:**
1. **Zero Google Fonts `<link>` tags:** All `preconnect` and `stylesheet` references to `fonts.googleapis.com` / `fonts.gstatic.com` are eliminated from `static/index.html`.
2. **Editorial Local Typography Stack (Zero External Font Requests):** `static/css/tokens.css` uses a curated, zero-network editorial system font stack (with `'Noto Sans Arabic'` included for crisp Arabic script legibility across OSes with zero external downloads):
   ```css
   --font-serif: 'Iowan Old Style', 'Palatino Linotype', Palatino, Georgia, 'Times New Roman', serif;
   --font-sans: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Noto Sans', 'Noto Sans Arabic', 'Helvetica Neue', Arial, sans-serif;
   --font-mono: ui-monospace, 'SFMono-Regular', Menlo, Monaco, Consolas, monospace;
   ```
3. **Tightened `CONTENT_SECURITY_POLICY_PROD`** in `src/adapters/inbound/http/mod.rs`:
   ```text
   default-src 'self';
   script-src 'self';
   style-src 'self';
   font-src 'self';
   img-src 'self' https: data:;
   connect-src 'self';
   object-src 'none';
   frame-ancestors 'none';
   base-uri 'self';
   form-action 'self'
   ```
   - `https://fonts.googleapis.com` and `https://fonts.gstatic.com` are completely absent from `style-src` and `font-src`; production forbids insecure `http:` in `img-src` (local dev mode with `ALLOW_PRIVATE_SCRAPE_URLS=true` permits `http:` only for local E2E mock servers), and cross-origin `https:` images remain strictly gated in JS behind `external_media` consent with `referrerpolicy="no-referrer"`.
4. **Additional Privacy & Security Headers (`src/adapters/inbound/http/mod.rs`):**
   - `Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=(), browsing-topics=()` — explicitly disables camera/mic/location APIs and opts out of browser ad-topic / FLoC tracking APIs.
   - `Referrer-Policy: strict-origin-when-cross-origin` (paired with `rel="noopener noreferrer"` on all outbound merchant links and `referrerpolicy="no-referrer"` on opted-in external images).
   - `X-Content-Type-Options: nosniff` and `X-Frame-Options: DENY`.
   - `Strict-Transport-Security: max-age=31536000; includeSubDomains` (active when `cookie_secure == true`).
   - `Cache-Control: no-store` on all `/api/*` and `/auth/*` responses.

### 2.3 Consent Banner, GPC & Audit Trail Flow

```mermaid
flowchart TD
    REQ["Page Load / GET /api/compliance/info & /api/compliance/consent"] --> GPC{"Sec-GPC: 1 header\nOR\nnavigator.globalPrivacyControl?"}
    GPC -- "Yes (GPC Active)" --> ENFORCE_GPC["Auto-Enforce Opt-Out\n• preferences = false\n• external_media = false\n• Clear apfa_* localStorage\n• Block external <img> (monogram fallback)\n• Suppress modal upsell banner\n• Show calm 'GPC Honored' pill in footer"]
    GPC -- "No" --> COOKIE{"Valid consent record\n(policy_version == current\nAND age < 180d CNIL TTL)?"}
    COOKIE -- "Yes" --> APPLY["Apply Saved Choices\n• preferences -> gate localStorage\n• external_media -> gate cross-origin <img>"]
    COOKIE -- "No (First Visit / Expired)" --> DEFAULT_OFF["Privacy-by-Default State\n• preferences = false (in-memory only)\n• external_media = false (monogram fallback)\n• ZERO third-party requests\n• Show Non-Blocking Consent Banner"]
    DEFAULT_OFF --> CHOICE{"User Action\n(Equal Prominence Buttons)"}
    CHOICE -- "Reject Non-Essential" --> SAVE0["POST /api/compliance/consent\n(pref=false, media=false)\nSet apfa_consent (180d)\nWrite /data/consents/<id>.json"]
    CHOICE -- "Accept All" --> SAVE1["POST /api/compliance/consent\n(pref=true, media=true)\nSet apfa_consent (180d)\nWrite /data/consents/<id>.json"]
    CHOICE -- "Customize" --> MODAL["Open Preferences Dialog\n• Strictly Necessary (Locked On)\n• UI Preferences Toggle (Default Off)\n• External Store Photos Toggle (Default Off)\n• Save Preferences"]
    MODAL --> SAVEC["POST /api/compliance/consent\nSet apfa_consent (180d)\nWrite /data/consents/<id>.json"]
```

**CNIL / EDPB Anti-Dark-Pattern Requirements (Non-Negotiable):**
- **Equal Prominence:** On the first layer of the consent banner, **`Reject Non-Essential`** and **`Accept All`** MUST share the exact same button height (`≥44px`), font size, font weight, border contrast, and visual hierarchy (no muted grey "reject" link vs bright terracotta "accept" button).
- **Single-Click Rejection:** Users must be able to refuse all optional categories in **1 click** on the first layer, identically to accepting all.
- **No Pre-Ticked Boxes:** In the Customize dialog, `preferences` and `external_media` toggles MUST default to `false` (`aria-checked="false"`).
- **No Cookie Walls:** Rejecting non-essential categories MUST allow 100% of core application features (Google sign-in, wishlists, claiming, Surprise Shield, budgets, subgroups, non-login children, in-memory locale & accessibility controls) to work without degradation.
- **Anytime Withdrawal:** A persistent footer link (`Privacy & Cookies`) opens the Preferences dialog from any screen (landing page and all 4 workspace tabs). Switching `preferences` OFF immediately purges all `apfa_*` `localStorage` keys; switching `external_media` OFF immediately re-renders all external images as local monograms.
- **Demonstrable Consent Record & 180-Day CNIL Expiry (GDPR Art. 7(1)):** `POST /api/compliance/consent` sets `apfa_consent` (`Max-Age=15552000` / 180 days) and persists a minimal, pseudonymous consent proof file at `/data/consents/<consent_id>.json` containing `policy_version`, `categories` (`preferences`, `external_media`), `gpc_detected`, `locale`, `recorded_at`, and optional `user_id` — **never** storing raw visitor IP addresses or raw User-Agent strings (strict GDPR Art. 5(1)(c) data minimization). On read (`GET /api/compliance/consent`), `is_consent_valid` rejects records older than `CONSENT_TTL_DAYS` (`180` days) or matching an older `policy_version`, returning `consent: null` to trigger fresh re-consent, while `run_storage_maintenance` automatically prunes expired consent files (`expired_consents_pruned`) on startup and every 6 hours.

### 2.4 Outbound Server & Third-Party Processor Boundaries

1. **Google LLC (Google OAuth 2.0 Sign-In):** Invoked **only** when the user explicitly clicks **`Continue with Google`** (`GET /auth/google` → PKCE S256 redirect). Scopes are strictly minimized to `openid email profile`. No Google Analytics, Tag Manager, Fonts, or reCAPTCHA SDKs are loaded.
2. **Server-Side Product URL Metadata Fetch (`POST /api/presents/extract-url`):** Triggered **only** when an authenticated user explicitly pastes a store link and requests metadata. The Rust server performs the outbound HTTP request itself (never exposing the user's browser IP to the merchant during scraping), enforces strict SSRF private-IP blocking (`allow_private_scrape_urls = false` in production), caps redirects/body size, and persists only text/URL metadata (never image binaries).
3. **Fly.io Infrastructure (Self-Hosted Deployment):** Single-machine Rust container (`--ha=false`) with one pinned regional NVMe volume (`apfa_data` → `/data`). Operators select the Fly region (`fra`, `ams`, `mad`, `lhr`, `yyz`, `yul`, `gru`, `nrt`, `iad`, `sjc`) to satisfy regional data residency needs.

---

## 3. Data Retention & Plain-File Lifecycle Schedule

All persistent state in **A Present For All** lives as human-readable JSON files under `DATA_DIR` (`/data` on Fly.io), protected by Unix `0700` directory permissions, `0600` file permissions, non-root execution (`appuser`, UID `1000`), and crash-safe atomic `temp + fsync + rename` writes (`src/adapters/outbound/fs/storage.rs`).

| Directory / Store | Contents & PII Classification | Retention Period / TTL | Automated Cleanup & Erasure Mechanism |
| :--- | :--- | :--- | :--- |
| `/data/sessions/<session_id>.json` | `session_id`, `user_id`, `created_at`, `expires_at` (Auth token) | **14 days** hard TTL | Pruned automatically on **server startup** and every **6 hours** via `STORAGE_MAINTENANCE_INTERVAL` (`run_storage_maintenance` in `src/main.rs`). Deleted immediately on `POST /auth/logout` or `DELETE /api/me/account`. |
| `/data/consents/<consent_id>.json` | Consent choices, `policy_version`, `gpc_detected`, `recorded_at`, `locale`, optional `user_id` (No IP/UA) | **180 days** (`CONSENT_TTL_DAYS = 180`, CNIL 6-month guideline) | Records older than 180 days (or mismatched `policy_version`) are rejected on read (`consent: null`) and pruned automatically on **server startup** and every **6 hours** by `run_storage_maintenance` (`compliance_service.prune_expired_consents()` → `expired_consents_pruned`). Any consent records linked to `user_id` are deleted immediately on `DELETE /api/me/account`. |
| `/data/users/<user_id>.json` | `id`, `google_sub`, `email`, `name`, `avatar_url`, timestamps (Account PII) | Active account lifetime | Deleted immediately and irreversibly on `DELETE /api/me/account`. |
| `/data/groups/<group_id>.json` | Group metadata, `member_ids`, `subgroups`, `managed_persons` (including `is_minor`, `guardian_confirmed`), `member_subgroups`, `member_contact_emails` | Active circle lifetime | On `DELETE /api/me/account`, user is stripped from `member_ids`, `member_subgroups`, and `member_contact_emails` under `GroupLock`. If zero `member_ids` remain in a group, the empty group file and its remaining presents are purged cleanly. |
| `/data/presents/<present_id>.json` | Gift title, description, URL, optional image URL, optional `price_cents`, `recipient_target`, `claimed_by`, `claimed_at`, `purchased` | Active wish / circle lifetime | On `DELETE /api/me/account`, under `GroupLock`: (a) all personal wishes targeting `AccountUser(user_id)` are deleted; (b) all active claims held by `user_id` on others' wishes are released (`claimed_by = None`, `claimed_at = None`, `purchased = false`) so gifts return to `Available`; (c) any `created_by == Some(user_id)` references on surviving subgroup/managed-person wishes are cleared (`None`) so zero user ID references remain. |
| `/data/budgets/<group_id>__<user_id>.json` | Private `total_budget_cents` and per-subgroup `subgroup_budgets` (Financial preference PII) | Active account lifetime | Deleted immediately on `DELETE /api/me/account` (strictly private to `user_id`). |
| In-Memory `OAuthPendingState` | PKCE `state` & `code_verifier` | **10 minutes** | RAM only (`InMemoryOAuthStateRepository`); never written to disk; purged on callback or expiry. |
| Stale `.tmp-*.json` artifacts | Crash-interrupted atomic write temps | Transient | Purged on startup and every **6 hours** by `run_storage_maintenance`. |
| **Fly.io Volume Snapshots** *(External infra)* | Automatic daily block-level backups of `apfa_data` | **5 days** (Fly.io default) | Disclosed transparently in Privacy Notice: deleted account records age out of rolling Fly Volume snapshots automatically within 5 days; operators running manual offsite backups (`docs/DEPLOY_FLY.md`) must document and apply matching retention rotation. |

---

## 4. Data Subject Rights & Formal Verification Guarantees

### 4.1 GDPR Art. 15 / 20 & CCPA Right to Know / Portability (`GET /api/me/data-export`)

Authenticated users can download a complete, structured, machine-readable JSON archive of their personal data at any time via **Privacy & Account → Export My Data** (`GET /api/me/data-export`).

- **HTTP Response Contract:**
  - Status: `200 OK`
  - Headers: `Content-Type: application/json; charset=utf-8`, `Content-Disposition: attachment; filename="apresentforall-my-data.json"`, `Cache-Control: no-store`.
- **Included Sections:**
  1. `export_metadata`: `schema_version`, `exported_at`, `user_id`, `surprise_shield_notice` (explicitly citing GDPR Art. 15(4)).
  2. `profile`: `User` record (`id`, `email`, `name`, `avatar_url`, `created_at`, `updated_at`; excludes internal `google_sub` or includes it transparently as an auth identifier — clearly documented).
  3. `groups`: Every circle the user belongs to (`group_id`, `name`, `currency`, user's own `contact_email` in that group, user's own `subgroup_id`, and any `managed_persons` created by the user).
  4. `my_wishes`: All wishes targeting `AccountUser(user_id)` or the user's own `Subgroup(sg)` — **strictly redacted through the Surprise Shield projection** (`claimed_by` omitted/null, `claimed_at` omitted/null, `purchased` omitted/false).
  5. `my_shopping_claims`: All presents where `claimed_by == Some(user_id)` (present ID, group ID, gift name, target name, `claimed_at`, `purchased`, `price_cents`).
  6. `my_budgets`: All `BudgetPlan` records owned by `user_id` across all groups.
  7. `consent_history`: All consent records in `/data/consents/` linked to `user_id` (plus active request cookie consent state).
  8. `active_sessions`: Metadata of active sessions (`created_at`, `expires_at` — **never** exposing raw opaque session secrets of other devices in export files).

> **Formal Privacy Guarantee — GDPR Art. 15(4) Surprise Shield Preservation:**  
> GDPR Article 15(4) explicitly provides that *"the right to obtain a copy referred to in paragraph 3 shall not adversely affect the rights and freedoms of others."* Revealing who claimed or purchased a gift on a recipient's own personal wishlist or their own household's shared subgroup wishlist would violate both the core product invariant and the private gift-buying activity (`my_buying` / `claimed_by`) of other circle members.  
> Therefore, `export_user_data(s, viewer)` MUST invoke the exact same recipient-blindness projection (`project_present(s, p_id, viewer)`) proven in `formal/gift_protocol_proofs.rs`: for every present `p` where `is_recipient(s, p, viewer)` holds, `claimed_by`, `claimed_at`, and `purchased` MUST be provably invariant (always redacted) across any two states differing only in buyer claims on `p`.

### 4.2 GDPR Art. 17 & CCPA Right to Delete (`DELETE /api/me/account`)

Authenticated users can permanently erase their account and all associated personal data via **Privacy & Account → Delete My Account** (requiring explicit confirmation payload `{ "confirm": "DELETE" }` + CSRF `Origin` validation).

**Atomic, Deadlock-Free Erasure Algorithm:**
1. Authenticate caller (`AuthenticatedUser(user)`), validate `{ "confirm": "DELETE" }`, and verify CSRF `Origin`/`Referer` (`csrf_protect`).
2. Enumerate all `group_id`s where the user is a member or holds any present/claim/budget; **sort `group_id`s lexicographically** before acquiring per-group `GroupLock`s (guarantees total lock ordering and prevents deadlocks under concurrent requests).
3. For each affected group (while holding its `GroupLock`):
   - **Release active claims:** For every present `p` in the group where `p.claimed_by == Some(user_id)`, set `p.claimed_by = None`, `p.claimed_at = None`, `p.purchased = false`, update `p.updated_at`, and atomically persist `p`. (Prevents orphaned phantom claims and returns gifts cleanly to `Available` for other relatives!)
   - **Delete own personal wishes:** For every present `p` in the group where `p.effective_target() == RecipientTarget::AccountUser(user_id)`, delete `/data/presents/<p.id>.json`.
   - **Scrub authorship references:** On any surviving subgroup or managed-person present where `p.created_by == Some(user_id)`, set `p.created_by = None` and persist.
   - **Clean group membership:** Remove `user_id` from `group.member_ids`, `group.member_subgroups`, and `group.member_contact_emails`.
   - **Empty-group garbage collection:** If `group.member_ids.is_empty()`, delete all remaining presents and budgets in that group and delete `/data/groups/<group_id>.json`; otherwise persist the updated group atomically.
4. **Delete all personal plain files:**
   - Delete all `/data/budgets/*__<user_id>.json` files.
   - Delete all `/data/sessions/<sid>.json` files belonging to `user_id` (invalidates all devices simultaneously).
   - Delete all `/data/consents/<cid>.json` files linked to `user_id`.
   - Delete `/data/users/<user_id>.json`.
5. **Clear HTTP Cookies & Respond:**
   - Return **`200 OK`** with JSON body `{ "erased": AccountErasureSummary }` (`AccountErasureSummaryDto` summarizing deleted sessions, budgets, consents, wishes, released claims, and removed/deleted groups) and `Set-Cookie` headers clearing both `apfa_session` (`HttpOnly; SameSite=Lax; Path=/; Max-Age=0`) and `apfa_consent` (`SameSite=Lax; Path=/; Max-Age=0`, plus `Secure` when HTTPS).
   - Frontend clears in-memory state, removes all `apfa_*` `localStorage` entries, and transitions immediately to `#auth-view` with an accessible confirmation announcement.

### 4.3 GDPR Art. 8 / US COPPA / LGPD Art. 14 Minor Data Minimization

Non-login `ManagedPerson` profiles (introduced in [`UX_EVALUATION.md`](UX_EVALUATION.md) for children and relatives without accounts) carry heightened statutory protections when representing minors (under 13 under US COPPA, under 13–16 across EU Member States under GDPR Art. 8, under 18 under Brazil LGPD Art. 14).

**Schema Extension (`src/domain/entities.rs::ManagedPerson`):**
```rust
pub struct ManagedPerson {
    pub id: ManagedPersonId,
    pub name: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub is_minor: bool,
    #[serde(default)]
    pub guardian_confirmed: bool,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub subgroup_id: Option<SubgroupId>,
    pub created_by: UserId,
    pub created_at: DateTime<Utc>,
}
```

**Mandatory Server-Enforced Invariant (`src/domain/rules.rs` & `formal/gift_protocol_proofs.rs`):**
```text
∀ mp ∈ ManagedPerson:
    mp.is_minor ==> (mp.email.is_none() && mp.guardian_confirmed == true)
```

- **UI Enforcement (`#modal-add-person` & `#modal-edit-person`):**
  - Clear checkbox: **"This person is a child / minor"** (`is_minor`).
  - When checked:
    1. The optional **Contact email** input is **cleared, hidden/disabled**, and replaced with a calm privacy notice: *"Emails are never collected for children (GDPR Art. 8 / COPPA data minimization)."*
    2. A required **Guardian Attestation** checkbox appears: **"I confirm I am this child's parent or legal guardian (or have explicit guardian permission) to manage their wishlist in this private circle."** (`guardian_confirmed = true`).
- **Server Validation Enforcement:**
  - `POST /api/groups/{group_id}/managed-persons` and `PUT /api/groups/{group_id}/managed-persons/{person_id}` MUST reject with `400 Bad Request` (`validation_error`) if:
    - `is_minor == true && guardian_confirmed == false`, OR
    - `is_minor == true && email.is_some()` (including whitespace-only strings normalized to `None` vs non-empty strings rejected).
  - Transitioning an existing adult managed person to `is_minor = true` MUST either reject if an email is still supplied or explicitly require clearing `email` to `None` + confirming `guardian_confirmed = true`.

### 4.4 Formal Verification Proof Targets (`formal/gift_protocol_proofs.rs`)

Extend the existing zero-shortcut Verus formal suite with three compliance proof theorems:
1. **`lemma_export_preserves_surprise_shield` (GDPR Art. 15(4)):** For any two well-formed states `s1, s2` differing solely in `claimed_by`/`purchased` on present `p` where `is_recipient(s1, p, viewer)`, `export_user_data(s1, viewer) == export_user_data(s2, viewer)` (observational non-interference of data export).
2. **`lemma_erase_account_preserves_wf_and_releases_claims` (GDPR Art. 17):** For any well-formed state `s` and user `u`, `s' = erase_account(s, u)` satisfies:
   - `wf(s')` (all domain invariants remain intact),
   - `!s'.users.contains_key(u)` and no group contains `u` in `member_ids` or `member_subgroups`,
   - no remaining present has `claimed_by == Some(u)` or `recipient_target == AccountUser(u)`,
   - no budget exists for `u`,
   - every present previously claimed by `u` targeting another recipient now has `claimed_by == None && !purchased`.
3. **`lemma_minor_data_minimization` (GDPR Art. 8 / COPPA):** `wf(s)` includes `∀ mp ∈ s.managed_persons: mp.is_minor ==> mp.email.is_none() && mp.guardian_confirmed`, preserved inductively across `add_managed_person` and `update_managed_person`.

---

## 5. Internationalization (`i18n`) & RTL (`ar`) Architecture

### 5.1 Supported Locales (6 Complete Languages)

| Locale Code | Native Name | Direction (`dir`) | Primary Regulatory Drivers |
| :---: | :--- | :---: | :--- |
| **`en`** | English | `ltr` | Default fallback; US (CCPA/COPPA/ADA), UK (UK GDPR/PECR), Canada (PIPEDA), global |
| **`es`** | Español | `ltr` | Spain (LSSI-CE Art. 10, GDPR, EAA), Latin America & US Spanish-speaking families |
| **`ca`** | Català | `ltr` | Catalonia / Spain regional official language support (warm family inclusivity) |
| **`fr`** | Français | `ltr` | **Mandatory for Quebec Law 25** and France (CNIL, LCEN Art. 6-III, GDPR, EAA) |
| **`de`** | Deutsch | `ltr` | **Mandatory for Germany** (DDG § 5 *Impressum*, *LG München I*, GDPR, BFSG/EAA) |
| **`ar`** | العربية | **`rtl`** | Arabic-speaking families worldwide; validates full bidirectional (`dir="rtl"`) layout & keyboard correctness |

### 5.2 Locale Architecture & Consent-Safe Negotiation

- **Modular Dictionaries:** Static ES modules under `static/js/i18n/` (`en.js`, `es.js`, `ca.js`, `fr.js`, `de.js`, `ar.js`) + engine `static/js/i18n/index.js` with interpolation (`t('budget.over_by', { amount })`) and pluralization via `Intl.PluralRules(locale)`.
- **Zero-Missing-Key Parity:** Automated test verifies that `es`, `ca`, `fr`, `de`, and `ar` define 100% of the exact key set present in `en` (including all legal notices, consent banner text, ARIA labels, validation errors, and accessibility controls) with zero untranslated English placeholders.
- **Consent-Respecting Locale Resolution Order:**
  1. Active in-memory choice from the header Language Switcher (`#locale-switcher`).
  2. Persisted `localStorage.getItem('apfa_locale')` — **read/written ONLY when `consent.preferences === true`**.
  3. Browser preference (`navigator.languages` / `Accept-Language` matched to `en|es|ca|fr|de|ar`).
  4. Fallback: `'en'`.
  - Switching languages when `preferences` consent is OFF MUST still immediately translate the entire UI in-memory without writing to `localStorage` or setting any optional cookie.
- **Document Root Synchronization:** Every locale change immediately updates:
  - `document.documentElement.lang = locale`
  - `document.documentElement.dir = locale === 'ar' ? 'rtl' : 'ltr'`
  - `document.title` (localized)
  - Live announcement in `#a11y-live-polite` (e.g., `"Language changed to Deutsch"` in the newly selected language).

### 5.3 Locale-Aware Formatting (`Intl`)

- **Currency & Prices:** `new Intl.NumberFormat(activeLocale, { style: 'currency', currency: group.currency }).format(cents / 100)` — automatically formats `$48.00` (`en`), `48,00 €` (`es`/`fr`/`de`/`ca`), and Arabic currency positioning (`ar`), always styled with `font-variant-numeric: tabular-nums`.
- **Dates & Timestamps:** `new Intl.DateTimeFormat(activeLocale, { dateStyle: 'medium', timeStyle: 'short' })` for consent timestamps, claim timestamps, and export metadata.
- **Numeric Inputs:** Price & budget inputs accept both `.` and `,` decimal separators seamlessly and normalize cleanly to integer cents (`u64`) before API submission.

### 5.4 Bidirectional (`dir="rtl"`) CSS & Keyboard Engineering

1. **CSS Logical Properties Across All Stylesheets (`base.css`, `layout.css`, `components.css`):**
   - Replace directional physical properties (`margin-left`/`right`, `padding-left`/`right`, `left`/`right`, `border-left`/`right`, `text-align: left`/`right`) with CSS logical equivalents (`margin-inline-start`/`end`, `padding-inline-start`/`end`, `inset-inline-start`/`end`, `border-inline-start`/`end`, `text-align: start`/`end`).
   - Ensures headers, 4-tab workspace bar, currency input prefixes, price pills, budget cards, recipient headers, modals, and consent banners mirror naturally in Arabic (`dir="rtl"`) with **zero horizontal overflow** (`scrollWidth <= innerWidth`) at both `1280px` desktop and `390px` mobile.
2. **Directional Icon Rules:**
   - **Mirror (`transform: scaleX(-1)` in `[dir="rtl"]`)**: directional arrows (`→`, external store link `↗`), chevrons, back/next icons.
   - **Never mirror**: checkmarks (`✓`), Surprise Shield icon, gift box logo, lock icons, warning triangles, clocks, or mathematical progress fills that already follow inline flow (`width` inside an RTL flex/block container naturally fills right-to-left).
3. **RTL Keyboard Tab Navigation (WAI-ARIA Authoring Practices):**
   - In `.workspace-tabs` (`role="tablist"`):
     - When `dir="ltr"`: `ArrowRight` → next tab, `ArrowLeft` → previous tab.
     - When `dir="rtl"`: **`ArrowLeft` → next tab (visual left)**, **`ArrowRight` → previous tab (visual right)**, matching the user's visual reading order in Arabic!
     - `Home` always jumps to first tab (`My Wishlist`); `End` always jumps to last tab (`People & Families`).

---

## 6. Accessibility Architecture (WCAG 2.1 AA/AAA, EAA / EN 301 549, ADA Title III, Section 508)

Building directly on the WCAG AA/AAA color palette and non-color redundancy established in [`UX_EVALUATION.md` § 5.3](UX_EVALUATION.md), the compliance layer adds user-facing assistive controls, strict keyboard/focus management, and formal EAA conformance tooling.

### 6.1 Accessibility Preferences Toolbar / Drawer (`#modal-a11y` / Header Trigger)

Reachable in 1 click from the top header on both `#auth-view` and the authenticated workspace (accessible label: `Accessibility Settings`, `≥44×44px` touch target). Works **in-memory immediately** even when `preferences` consent is denied; persists to `localStorage` (`apfa_a11y_prefs`) only when `preferences` consent is granted.

| Control | HTML Attribute on `<html>` | CSS / Behavioral Specification | Standards Satisfied |
| :--- | :--- | :--- | :--- |
| **High Contrast Mode** | `data-contrast="high"` (also auto-honors `@media (prefers-contrast: more)` & `forced-colors: active`) | Pure `#FFFFFF` surface, `#000000` ink (`21:1`), deepened primary CTA `#7A2408` on `#FFFFFF` (`>9.2:1`), deepened Sage `#14452B`, Amber `#613400`, Shield `#14264A`, Danger `#801313` (all **≥7:1 WCAG AAA**), crisp `2px solid #000000` interactive borders, high-visibility `3px solid` `:focus-visible` outline with `2px` offset. | WCAG 2.1 1.4.3 (AA), 1.4.6 (AAA), 1.4.11 (Non-text Contrast), EN 301 549 § 9.1.4.3/11 |
| **Text Scale (`100%` / `115%` / `130%`)** | `data-font-scale="100" \| "115" \| "130"` | Scales root `html` `font-size` (`100%`, `115%`, `130%`). All typography, padding, and modal heights use `rem`/`em` or fluid layouts with `min-width: 0` and `overflow-wrap: anywhere`, guaranteeing zero clipping and `scrollWidth <= innerWidth` at `130%` on both `1280px` and `390px` viewports, plus clean 200% browser zoom reflow. | WCAG 2.1 1.4.4 (Resize Text), 1.4.10 (Reflow), EN 301 549 § 9.1.4.4/10 |
| **Reduced Motion** | `data-motion="reduced"` (also auto-honors `@media (prefers-reduced-motion: reduce)`) | Sets `--duration-fast: 0ms; --duration-base: 0ms;`, disables CSS transitions, smooth scroll, spinner motion (replaces spinning animation with static calm indicator or subtle opacity pulse), and budget bar animations. | WCAG 2.1 2.3.3 (Animation from Interactions), EN 301 549 § 9.2.3 |
| **Dyslexia / Text Spacing** | `data-reading="enhanced"` | Applies WCAG 1.4.12 override metrics across all body copy, cards, labels, and dialogs: `line-height: 1.65` (`≥1.5×`), paragraph margin-bottom `2em` (`≥2×`), `letter-spacing: 0.12em` (disabled safely for connected Arabic script under `html[dir="rtl"][data-reading="enhanced"]`), `word-spacing: 0.16em`, with flexible card heights so zero text is truncated or overlaps. | WCAG 2.1 1.4.12 (Text Spacing), EN 301 549 § 9.1.4.12 |

### 6.2 Modal Focus Trap, Restoration & Keyboard Architecture

All dialogs (`<dialog>` elements for Add/Edit Person, Add Wish For, Subgroup, Budgets, Privacy/Cookie Settings, Legal Notice, Privacy Policy, Accessibility Settings, Account Delete Confirmation, Deploy to Fly.io):
1. **Focus Entry:** Opening a dialog records `previousFocus = document.activeElement` and moves focus to the dialog's primary heading (`tabindex="-1"`) or first interactive form control.
2. **Strict Keyboard Focus Trap:** A shared `trapFocus(dialog)` utility intercepts `Tab` and `Shift+Tab`, cycling focus strictly among visible, enabled focusable descendants inside the open `<dialog>` — never escaping to background content.
3. **Escape & Backdrop Close:** Pressing `Escape` (native `<dialog>` `cancel` event) or clicking the backdrop closes the dialog cleanly without leaving orphaned event listeners.
4. **Deterministic Focus Restoration:** On close, if `previousFocus` is still connected to the DOM and visible, `previousFocus.focus()` restores keyboard context immediately; otherwise focus falls back cleanly to the nearest landmark heading (`#main-content`).

### 6.3 Live Screen-Reader Announcer, Landmarks & Semantic Structure

- **Dual Live Regions** in `static/index.html` (visually hidden via `.sr-only`):
  - `<div id="a11y-live-polite" class="sr-only" aria-live="polite" aria-atomic="true"></div>` — announces URL fetch results, gift claims/unclaims/purchases, private budget cues, consent saved, locale changed, and accessibility toggles.
  - `<div id="a11y-live-assertive" class="sr-only" aria-live="assertive" aria-atomic="true"></div>` — announces form validation errors, `409 Conflict` claim collisions, session expiry, and destructive action alerts.
- **Landmarks & Skip Link:**
  - Single `<a id="skip-link" href="#main-content" class="skip-link">` as the very first focusable element in `<body>` (visible on `:focus`, targets active view's `<main>`).
  - Exactly one `<header>`, `<nav>` (labeled), `<main id="main-content">` (for active view; inactive view strictly `hidden` + `aria-hidden="true"` so screen readers never encounter duplicate `<main>` landmarks!), and `<footer>` (containing Legal Notice, Privacy Policy, Cookie Settings, and Accessibility Statement).
- **Heading Hierarchy:** Unbroken `<h1> → <h2> → <h3>` tree on every view and tab (no skipped heading levels).
- **Touch Targets & Non-Color Redundancy:** Every interactive element enforces `min-height: 44px; min-width: 44px` (`--touch-target`); every semantic status (`Available`, `Claimed`, `Purchased`, `Under/Near/Over budget`, `Surprise Shield`, `GPC Honored`) pairs color + SVG icon (`aria-hidden="true"`) + explicit localized text.
- **Public Accessibility Statement:** Accessible via footer link (`Accessibility Statement`), conforming to the EU Web Accessibility Directive / EAA model statement: states WCAG 2.1 AA (and AAA where achieved) conformance target, EN 301 549 alignment, last review date, known third-party content limitations (user-submitted external retailer links), and direct operator feedback email (`LEGAL_CONTACT_EMAIL`).

---

## 7. Concrete Verifiable Acceptance Criteria

These IDs serve as the canonical test matrix for Rust backend tests, Verus formal verification, Playwright E2E/axe-core suites, and independent privacy/accessibility audits.

### 7.1 Compliance, Privacy & Legal Acceptance Criteria (`COMP-01..15`)

| ID | Criterion Name | Concrete Measurable Verification Method |
| :--- | :--- | :--- |
| **`COMP-01`** | **Zero Third-Party Network Requests Before Consent** | Fresh browser context (no cookies, no `localStorage`) loads `/` and signs in or browses landing page: Playwright network listener asserts **0 requests** to any non-same-origin host (specifically 0 requests to `fonts.googleapis.com`, `fonts.gstatic.com`, external merchant image hosts, or analytics/CDN domains). |
| **`COMP-02`** | **Zero `localStorage` Writes Before Opt-In** | Fresh browser context loads `/`, switches language, toggles High Contrast, and dismisses banner via `Reject Non-Essential`: `Object.keys(localStorage)` MUST be empty (`length === 0`) and `document.cookie` MUST contain no non-essential cookies (`apfa_consent` only after explicit action). |
| **`COMP-03`** | **Equal-Prominence Banner & 1-Click Reject (CNIL/EDPB)** | On initial visit (without GPC), consent banner renders `Reject Non-Essential`, `Customize`, and `Accept All`. Computed height (`≥44px`), font size, and WCAG contrast ratio of `Reject Non-Essential` MUST equal or exceed `Accept All`; clicking `Reject Non-Essential` dismisses banner in 1 click, writes `apfa_consent` (`Max-Age=15552000`), and persists server audit file under `/data/consents/`. |
| **`COMP-04`** | **Granular Consent Toggle & Immediate Revocation** | Opting into `preferences` enables `localStorage` persistence across reload; opting into `external_media` loads cross-origin `<img>` with `referrerpolicy="no-referrer"`. Re-opening `Privacy & Cookies` from footer and toggling both OFF immediately purges all `apfa_*` `localStorage` keys and reverts external images to local monograms with zero further external image requests. |
| **`COMP-05`** | **Automatic Global Privacy Control (`Sec-GPC: 1`) Enforcement** | Requesting `/`, `/api/compliance/info`, and `/api/compliance/consent` with HTTP header `Sec-GPC: 1` (and/or `navigator.globalPrivacyControl = true`) automatically forces `preferences: false` and `external_media: false`, suppresses the upsell consent prompt, displays a calm `"GPC Honored"` status indicator, writes 0 `localStorage` keys, and fires 0 third-party image requests. |
| **`COMP-06`** | **No Google Fonts, Tightened CSP & `Permissions-Policy`** | `static/index.html` contains zero references to `fonts.googleapis.com` or `fonts.gstatic.com`. HTTP response headers on `/` and `/api/health` return `Content-Security-Policy` with `style-src 'self'`, `font-src 'self'`, `script-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`, plus `Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=(), browsing-topics=()`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY`. |
| **`COMP-07`** | **Consent Audit Trail Without IP/UA PII & 180-Day CNIL TTL** | `POST /api/compliance/consent` writes `/data/consents/<id>.json` (`0600` perms, atomic write) with `policy_version`, `preferences`, `external_media`, `gpc_detected`, `locale`, and `recorded_at` — containing **zero** raw IP addresses or User-Agent strings. `GET /api/compliance/consent` invalidates records older than `CONSENT_TTL_DAYS` (180 days) or mismatched `policy_version` (`consent: null`). |
| **`COMP-08`** | **GDPR Art. 15 / 20 Data Export + Art. 15(4) Surprise Shield** | Authenticated `GET /api/me/data-export` returns `200 OK` JSON attachment (`apresentforall-my-data.json`, `Cache-Control: no-store`) containing user profile, memberships, own wishes, own shopping claims, private budgets, and consent history. When another user has claimed & purchased both (a) one of the requester's personal wishes and (b) a shared wish for the requester's subgroup, the export payload MUST contain **zero** `claimed_by`, `claimed_at`, or `purchased: true` values for those shielded wishes (and zero other users' private budgets). |
| **`COMP-09`** | **GDPR Art. 17 Immediate Account Erasure & Claim Release** | Authenticated `DELETE /api/me/account` with `{ "confirm": "DELETE" }` (and valid CSRF `Origin`) returns `200 OK` with JSON `{ "erased": AccountErasureSummary }`, clears both `apfa_session` and `apfa_consent` cookies, deletes `/data/users/<uid>.json`, all user `/data/sessions/*.json`, `/data/budgets/*__<uid>.json`, and linked `/data/consents/*.json`, deletes user's own personal wishes, removes user from all `groups/*.json`, and releases every active claim held by that user on other members' presents (`claimed_by: null`, `purchased: false`) under `GroupLock` so those presents become immediately claimable again. Subsequent `GET /api/me` returns `401 Unauthorized`. |
| **`COMP-10`** | **GDPR Art. 8 / US COPPA Minor Data Minimization** | `POST` or `PUT` on `managed-persons` with `is_minor: true` and `guardian_confirmed: false` returns `400 Bad Request`. `POST` or `PUT` with `is_minor: true` and a non-empty `email` returns `400 Bad Request`. Creating a minor with `is_minor: true`, `guardian_confirmed: true`, `email: null` succeeds and persists `email: null`. Verus formal suite proves the invariant inductively. |
| **`COMP-11`** | **Statutory Legal Notice (Impressum / LSSI-CE / LCEN) Reachability** | Persistent footer on both `#auth-view` and authenticated workspace provides 1-click links to **Legal Notice**, **Privacy Policy**, **Cookie Settings**, and **Accessibility Statement**. `GET /api/compliance/info` returns operator entity details populated from `LEGAL_OPERATOR_NAME`, `LEGAL_OPERATOR_ADDRESS`, `LEGAL_CONTACT_EMAIL`, `LEGAL_DPO_EMAIL`, `LEGAL_JURISDICTION`, plus active `hosting_region`, `cookies`, `gpc_detected`, and "We Never Sell or Share" affirmation. |
| **`COMP-12`** | **Strict Cookie Security Flags** | `apfa_session` (`Max-Age=1209600`) and `apfa_oauth_state` (`Max-Age=600`) always set `HttpOnly; SameSite=Lax; Path=/` (plus `Secure` when `COOKIE_SECURE=true` / HTTPS). `apfa_consent` sets `SameSite=Lax; Path=/; Max-Age=15552000` (plus `Secure` when HTTPS). |
| **`COMP-13`** | **Automated Retention Pruning (Sessions & 180-Day Consents)** | `run_storage_maintenance` prunes expired `/data/sessions/*.json` (`>14d`), expired `/data/consents/*.json` (`>180d` CNIL TTL via `expired_consents_pruned`), and stale `.tmp-*.json` on startup and every 6 hours, verified by unit/integration tests with controlled clocks. |
| **`COMP-14`** | **Cross-Border & Sub-Processor Transparency** | Privacy Policy UI dynamically displays the instance's hosting region (`FLY_REGION` / `hosting_region` or `"Self-hosted local server"`), names Google LLC solely for user-initiated OAuth 2.0 sign-in, confirms zero third-party ad/font/analytics processors, and discloses Fly Volume 5-day rolling snapshot retention. |
| **`COMP-15`** | **Unconfigured Operator Warning & Toolkit Disclaimer** | When `LEGAL_OPERATOR_NAME` or `LEGAL_CONTACT_EMAIL` is unset (default self-host install), `GET /api/compliance/info` flags `operator_configured: false` and the Legal Notice modal displays a clear operator configuration reminder so production operators cannot inadvertently ship placeholder entity details. |

### 7.2 Internationalization & RTL Acceptance Criteria (`I18N-01..06`)

| ID | Criterion Name | Concrete Measurable Verification Method |
| :--- | :--- | :--- |
| **`I18N-01`** | **6-Locale Complete Key Parity** | Automated script/test asserts `es`, `ca`, `fr`, `de`, and `ar` dictionaries contain 100% of keys in `en` with non-empty localized strings across all 4 tabs, landing page, consent banner, legal notices, accessibility drawer, and error messages. |
| **`I18N-02`** | **Consent-Free In-Memory Locale Switching** | Switching locales via `#locale-switcher` when `preferences` consent is OFF immediately updates visible UI copy, `<html lang="...">`, `<html dir="...">`, and `document.title` while performing **0 `localStorage` writes**. When `preferences` consent is ON, the chosen locale persists across page reload. |
| **`I18N-03`** | **Locale-Aware `Intl` Currency & Date Formatting** | Gift prices, budget limits, committed/purchased totals, and consent/claim timestamps render via `Intl.NumberFormat` and `Intl.DateTimeFormat` matching the active locale (`en`, `es`, `ca`, `fr`, `de`, `ar`) and active circle currency. |
| **`I18N-04`** | **Arabic RTL (`dir="rtl"`) Layout & Zero Overflow** | Selecting `ar` sets `<html lang="ar" dir="rtl">`. Across landing view and all 4 workspace tabs at both `1280×800` desktop and `390×844` mobile, `document.documentElement.scrollWidth <= window.innerWidth` (zero horizontal overflow) and key layout containers mirror cleanly via CSS logical properties. |
| **`I18N-05`** | **RTL Keyboard Tab Arrow Reversal** | In `ar` (`dir="rtl"`), focusing Tab 1 (`My Wishlist`) in `.workspace-tabs` and pressing `ArrowLeft` activates Tab 2 (`Group Wishlists`), while `ArrowRight` moves backward; in `ltr` locales (`en`/`es`/`ca`/`fr`/`de`), `ArrowRight` advances and `ArrowLeft` retreats. `Home`/`End` jump to first/last tab in both directions. |
| **`I18N-06`** | **Quebec Law 25 (`fr`) & German DDG (`de`) Statutory Copy Completeness** | Selecting `fr` renders complete French legal notice (*Mentions légales*), privacy notice (*Politique de confidentialité*), Privacy Officer (*Responsable de la protection des renseignements personnels*), and consent banner; selecting `de` renders complete German *Impressum* (DDG § 5), *Datenschutzerklärung*, and consent banner. |

### 7.3 Accessibility Acceptance Criteria (`A11Y-01..10`)

| ID | Criterion Name | Concrete Measurable Verification Method |
| :--- | :--- | :--- |
| **`A11Y-01`** | **High Contrast Mode (WCAG AAA ≥7:1)** | Activating High Contrast sets `data-contrast="high"` on `<html>`; automated contrast audit verifies primary text, secondary labels, buttons, badges, and focus rings achieve `≥7:1` contrast (and `≥4.5:1` for borders/UI components). |
| **`A11Y-02`** | **Text Scale `100%` / `115%` / `130%` Zero Reflow Breakage** | Switching Text Scale to `115%` and `130%` sets `data-font-scale="115"` / `"130"` on `<html>` and updates computed root `font-size` (`18.4px` / `20.8px` from `16px` base) while preserving `scrollWidth <= innerWidth` and zero clipped text on both `1280px` desktop and `390px` mobile across all 4 tabs and open modals. |
| **`A11Y-03`** | **Reduced Motion Honored (Toggle + OS Preference)** | Enabling Reduced Motion (`data-motion="reduced"`) or emulating `prefers-reduced-motion: reduce` sets computed transition/animation durations to `0s` on tabs, progress bars, modals, and toasts. |
| **`A11Y-04`** | **WCAG 1.4.12 Text Spacing Mode** | Enabling Text Spacing (`data-reading="enhanced"`) enforces computed `line-height >= 1.5 * fontSize`, `letter-spacing >= 0.12em` (for LTR scripts), and `word-spacing >= 0.16em` with zero vertical text clipping or overlapping controls. |
| **`A11Y-05`** | **Strict Modal Focus Trap & Restoration** | Opening any `<dialog>` moves focus inside the modal; repeated `Tab` and `Shift+Tab` presses cycle strictly within the modal's focusable elements; pressing `Escape` closes the modal and returns `document.activeElement` to the exact triggering button. |
| **`A11Y-06`** | **Live Screen-Reader Announcements** | Consent save, locale change, accessibility toggle, gift claim/unclaim, purchase toggle, and validation errors populate `#a11y-live-polite` or `#a11y-live-assertive` with localized human-readable messages. |
| **`A11Y-07`** | **Single Active `<main>`, Skip Link & Unbroken Heading Tree** | At any point (landing or authenticated), exactly one visible `<main id="main-content">` exists, `#skip-link` is the first focusable element and moves focus to `#main-content`, and visible headings follow `h1 → h2 → h3` without skipped levels. |
| **`A11Y-08`** | **100% Keyboard-Only Task Completion** | Full user journey (dismiss consent banner → navigate 4 tabs → create wish → claim gift → configure private budget → open Legal/Privacy modal → export data) completes with keyboard only (`Tab`, `Shift+Tab`, `Enter`, `Space`, `Arrow*`, `Escape`) with visible `:focus-visible` indicator on every focused element. |
| **`A11Y-09`** | **Touch Targets (`≥44px`) & Non-Color Redundancy** | Every interactive control (buttons, tabs, consent CTAs, language/a11y triggers, checkboxes) measures `≥44px` height/hit-area on mobile (`390px`), and every status indicator pairs color with an icon and explicit text label. |
| **`A11Y-10`** | **Zero Critical/Serious Automated Accessibility Violations** | Playwright + `axe-core` scan (tags `wcag2a`, `wcag2aa`, `wcag21aa`) across Landing, all 4 Workspace Tabs, Consent Banner, Cookie Preferences, Legal Notice, Accessibility Drawer, High Contrast mode, and Arabic RTL mode reports **0 critical** and **0 serious** violations. |

---

## 8. Operator Deployment & Production Compliance Checklist

Because **A Present For All** is self-hosted (e.g., on [Fly.io](DEPLOY_FLY.md) or any Docker/Linux host), **each deploying operator is the legal Data Controller** for their instance. Before inviting real users in production, operators MUST configure the legal identity environment variables below.

### 8.1 Required Legal Identity Environment Variables (`AppConfig`)

| Environment Variable | Required for Prod? | Example Value | Statutory Purpose |
| :--- | :---: | :--- | :--- |
| `LEGAL_OPERATOR_NAME` | **Yes** | `Rivera Family Circle (Jane Rivera)` or `Acme Gift Labs GmbH` | Controller name for GDPR Art. 13(1)(a), German DDG § 5 *Impressum*, Spanish LSSI-CE Art. 10, French LCEN Art. 6-III, CCPA, LGPD, APPI. |
| `LEGAL_OPERATOR_ADDRESS` | **Yes** *(mandatory in DE/ES/FR/EU)* | `Musterstraße 12, 10115 Berlin, Germany` | Summonable postal address (*ladungsfähige Anschrift* under DDG § 5 / LSSI-CE / LCEN). |
| `LEGAL_CONTACT_EMAIL` | **Yes** | `privacy@gifts.example.com` | Direct rapid electronic contact (DDG § 5, LSSI-CE, ADA/EAA Accessibility feedback channel, DSAR fallback). |
| `LEGAL_DPO_EMAIL` | **Recommended** *(mandatory where DPO/Privacy Officer required: Quebec Law 25, LGPD Art. 41, GDPR Art. 37)* | `dpo@gifts.example.com` *(defaults to `LEGAL_CONTACT_EMAIL` if unset)* | Data Protection Officer / Quebec Privacy Officer / Brazil *Encarregado* contact. |
| `LEGAL_JURISDICTION` | **Yes** | `European Union (Germany)` or `United States (California)` or `Canada (Quebec)` | Discloses governing jurisdiction and competent supervisory authority context in Legal Notice & Privacy Policy. |

**Staging Legal Metadata on Fly.io (matching [`docs/DEPLOY_FLY.md`](DEPLOY_FLY.md)):**
```bash
fly secrets import --app my-family-presents --stage <<'EOF'
LEGAL_OPERATOR_NAME=Jane Rivera
LEGAL_OPERATOR_ADDRESS=123 Maple Street, Madrid 28001, Spain
LEGAL_CONTACT_EMAIL=privacy@rivera-gifts.example.com
LEGAL_DPO_EMAIL=dpo@rivera-gifts.example.com
LEGAL_JURISDICTION=European Union (Spain)
EOF
```
> Non-secret values may alternatively be set under `[env]` in `fly.toml`, while keeping `GOOGLE_CLIENT_SECRET` strictly in `fly secrets`.

### 8.2 Regional Data Residency on Fly.io

Choose your `--region` at initial volume creation (`apfa_data` is pinned to a single region) to align with your users' primary jurisdiction:

| Target Region / Law | Recommended Fly.io Region Code(s) | Residency Benefit |
| :--- | :--- | :--- |
| **EU / EEA (GDPR, DE, ES, FR)** | `fra` (Frankfurt), `ams` (Amsterdam), `mad` (Madrid), `cdg` (Paris) | Keeps all plain-file JSON state (`/data`) inside the EEA. |
| **United Kingdom (UK GDPR)** | `lhr` (London) | Keeps all plain-file JSON state inside the UK. |
| **Canada / Quebec (PIPEDA / Law 25)** | `yul` (Montréal), `yyz` (Toronto) | Keeps state in Canada/Quebec (minimizes Law 25 cross-border Privacy Impact Assessment friction). |
| **United States (CCPA / COPPA)** | `iad` (Virginia), `sjc` (San Jose), `ord` (Chicago) | Domestic US storage with low latency. |
| **Brazil (LGPD)** | `gru` (São Paulo) | Domestic Brazil residency. |
| **Japan (APPI)** | `nrt` (Tokyo) | Domestic Japan residency. |

### 8.3 Pre-Launch Operator Sign-Off Checklist

- [ ] **Real Legal Entity Configured:** Set `LEGAL_OPERATOR_NAME`, `LEGAL_OPERATOR_ADDRESS`, `LEGAL_CONTACT_EMAIL`, `LEGAL_DPO_EMAIL`, and `LEGAL_JURISDICTION`; verify `GET /api/compliance/info` returns `"operator_configured": true` and displays accurate details in all 6 locales.
- [ ] **HTTPS & Secure Cookies Verified:** Confirm `force_https = true`, `COOKIE_SECURE = "true"`, and `Strict-Transport-Security` header is present on responses.
- [ ] **Zero Third-Party Requests Verified:** Open DevTools Network tab in a fresh private window on `https://<your-app>.fly.dev` and confirm **0 external network requests** (no Google Fonts, no external images) before accepting cookies.
- [ ] **Google OAuth Consent Screen Aligned:** Add your live `https://<your-app>.fly.dev` homepage and privacy notice URL in Google Cloud Console → OAuth consent screen, using only `openid`, `email`, and `profile` scopes.
- [ ] **Backup & Erasure Retention Aligned:** Acknowledge Fly.io's 5-day automatic volume snapshot window in your Privacy Notice; if taking manual `tar.gz` backups (`docs/DEPLOY_FLY.md`), encrypt backups at rest and prune them on a documented schedule (e.g., ≤30 days) so erased accounts do not linger indefinitely in offsite archives.
- [ ] **Jurisdiction-Specific Legal Review:** If operating publicly or commercially (rather than strictly within a purely personal/household circle under GDPR Art. 2(2)(c)), have qualified legal counsel review your Impressum/registration numbers (e.g., German *Handelsregister* / VAT ID if commercial), Data Processing Agreements with Google and Fly.io, and local accessibility reporting obligations.
