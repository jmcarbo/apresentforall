# Multi-Country Privacy, Regulatory Compliance & Accessibility Blueprint

> **Engineering Compliance Toolkit — Legal Disclaimer:**  
> This document defines the technical privacy, data-protection, consumer-notice, internationalization (`i18n` / RTL), formal-verification, and accessibility architecture of **A Present For All**. It is an engineering compliance toolkit and technical specification — **not individualized legal advice**. Because **A Present For All** is self-hosted (e.g., on Fly.io or private infrastructure), **each deploying operator acts as the legal Data Controller** (and service provider under national e-commerce / *Impressum* statutes) and MUST configure their real entity details (`LEGAL_*` environment variables) and obtain qualified legal review before launching publicly or commercially.

---

## 1. Multi-Country Regulatory Matrix & Lawful Bases

### 1.1 Jurisdictional Mapping (Statutory Requirements → Concrete Technical Controls)

| Jurisdiction & Statutes | Concrete Legal Requirements | Concrete Technical Controls in A Present For All |
| :--- | :--- | :--- |
| **European Union / EEA**<br>GDPR (Reg. (EU) 2016/679) Arts. 5, 6, 7, 8, 12–14, 15(4), 17, 20, 25, 28, 32, 37;<br>ePrivacy Directive 2002/58/EC Art. 5(3);<br>CNIL & EDPB Cookie Guidelines;<br>*LG München I* DSGVO (Az. 3 O 17493/20);<br>European Accessibility Act (Directive (EU) 2019/882) / EN 301 549 | • Prior, informed, freely given, granular, revocable opt-in consent before storing/reading non-essential browser storage or triggering non-essential third-party requests.<br>• Equal visual prominence for Refuse vs. Accept on first layer; 1-click refusal; no cookie walls; 6-month (180-day) consent/refusal validity ceiling; demonstrable consent audit trail (Art. 7(1)).<br>• **Zero passive IP transfer to external font CDNs** (*LG München I*: loading Google Fonts without consent breaches GDPR).<br>• Data minimization (Art. 5(1)(c)), privacy by design & default (Art. 25), security of processing (Art. 32), sub-processor transparency (Art. 28).<br>• Right of Access & Data Portability (Arts. 15, 20) **without adversely affecting others' rights and freedoms (Art. 15(4))**.<br>• Right to Erasure (Art. 17) without undue delay.<br>• Children's privacy (Art. 8): guardian authorization & strict data minimization.<br>• EAA / EN 301 549 WCAG 2.2 AA / 2.1 AA conformance & public Accessibility Statement. | • First-layer consent banner with equal-height (`≥44px`), equal-contrast **`Reject Non-Essential`** and **`Accept All`** buttons plus **`Customize`** modal (`preferences` and `external_media` default `false`).<br>• Strict pre-consent gating: **0 `localStorage` writes** and **0 third-party network requests** until opt-in; 180-day CNIL TTL on `HttpOnly` `apfa_consent_id` cookie and `/data/consents/<subject_key>.json` (zero IP/UA PII), auto-pruned every 6h.<br>• **Zero Google Fonts CDN** (`fonts.googleapis.com` / `fonts.gstatic.com` removed from HTML & forbidden by `CSP` `font-src 'self' data:`; zero-network local editorial font stack).<br>• Self-service JSON export (`GET /api/compliance/export`) enforcing **GDPR Art. 15(4) Surprise Shield buyer-blindness** even for reveal-toggled group admins.<br>• Immediate atomic account erasure (`DELETE /api/compliance/account` with `{ "confirm": "DELETE MY ACCOUNT" }`) releasing active claims, executing admin-priority creator transfer, and wiping `users/`, `sessions/`, `budgets/`, `mail_prefs/`, `mail_logs/`, and `consents/`.<br>• Mandatory guardian attestation (`parental_consent_attested: true`) and server-rejected email (`email: null`) for `is_minor: true` managed persons.<br>• Full WCAG 2.2 AA / AAA High Contrast, 115%/130% Text Scale, Reduced Motion, Reading Spacing, `Alt+A` shortcut, and localized EAA Accessibility Statement. |
| **Germany**<br>DDG § 5 (*Digitale-Dienste-Gesetz*, formerly TMG § 5);<br>*LG München I* (Az. 3 O 17493/20);<br>BFSG (*Barrierefreiheitsstärkungsgesetz* / EAA) | • Statutory ***Impressum*** reachable within ≤2 clicks from every page showing operator name, summonable postal address (*ladungsfähige Anschrift*), rapid electronic contact, and commercial register/VAT ID where applicable.<br>• Prohibition on passive visitor IP transfer to Google Fonts CDN on page load.<br>• German-language legal disclosures, consent banner, and EAA/BFSG accessibility compliance. | • Persistent 1-click footer links (`Impressum` / Legal Notice, Privacy Policy, Cookie Settings, Accessibility Statement) on landing and all workspace tabs hydrated dynamically via `GET /api/compliance/legal-notice` from `LEGAL_OPERATOR_NAME`, `LEGAL_OPERATOR_ADDRESS`, `LEGAL_CONTACT_EMAIL`, `LEGAL_DPO_EMAIL`, `LEGAL_REGISTER_INFO`, `LEGAL_VAT_ID`, and `LEGAL_JURISDICTION`.<br>• Complete zero-Google-Fonts policy enforced in HTML, CSS, and CSP.<br>• Idiomatic **German (`de`)** localization with 100% key parity across UI, legal notices, and accessibility controls. |
| **Spain**<br>LSSI-CE (Ley 34/2002) Art. 10 & Art. 22.2;<br>LOPDGDD (Ley Orgánica 3/2018) | • Statutory ***Aviso Legal*** displaying controller identity, address, and direct electronic contact.<br>• Explicit, layered cookie notice & opt-in before non-essential storage/media (AEPD guidelines aligned with EDPB).<br>• Full Spanish (and regional Catalan) language accessibility. | • Persistent Legal Notice & Privacy Notice modals dynamically populated from `GET /api/compliance/legal-notice` (`LEGAL_*` env config).<br>• Layered banner + granular Cookie Preferences modal with zero dark patterns and instant revocation via `PUT /api/compliance/consent`.<br>• Complete **Spanish (`es`)** and **Catalan (`ca`)** localizations with 100% key parity and `Intl` euro/date formatting. |
| **France**<br>LCEN Art. 6-III (*Loi pour la confiance dans l'économie numérique*);<br>CNIL Cookie Guidelines (Délibérations 2020-091 & 2020-092) | • Statutory ***Mentions légales*** identifying the publisher and hosting provider.<br>• CNIL strict cookie standards: **Refuse** as easy and prominent as **Accept** on the first screen, **6-month (180-day)** max retention for both consent and refusal choices, demonstrable consent proof, and easy anytime withdrawal. | • Persistent *Mentions légales* & hosting disclosure (displaying active Fly.io region or self-hosted server).<br>• First-layer equal-prominence `Reject Non-Essential` / `Accept All`, `HttpOnly` `apfa_consent_id` cookie + `/data/consents/<subject_key>.json` enforced at `CONSENT_TTL_DAYS = 180` (`Max-Age=15552000`), expired records default to deny on read and are pruned every 6h.<br>• Complete **French (`fr`)** localization. |
| **United Kingdom**<br>UK GDPR; Data Protection Act 2018; PECR (Reg. 6); ICO Children's Code | • Strictly necessary exemption for authentication/security storage; prior informed consent for all non-essential terminal-equipment storage or access.<br>• Right of access, portability, and erasure; high-privacy defaults for minors; transparent controller identity and ICO complaint right. | • Identical opt-in gate for `preferences` and `external_media`; strictly necessary cookies only prior to consent.<br>• Full data export (`GET /api/compliance/export`) and instant erasure (`DELETE /api/compliance/account`).<br>• High-privacy default for managed minor profiles (no login, no email, no external tracking, `parental_consent_attested: true` required).<br>• UK-compatible Privacy Notice referencing operator contact/DPO and supervisory authority right to complain. |
| **United States**<br>CCPA / CPRA (Cal. Civ. Code § 1798.100 et seq.);<br>**Global Privacy Control (GPC)**;<br>**COPPA** (16 CFR Part 312);<br>**CAN-SPAM Act** (15 U.S.C. § 7701);<br>ADA Title III & Section 508 | • **Notice at Collection**, **Right to Know**, **Right to Delete** with non-discrimination, and explicit **"We Do Not Sell or Share Personal Information"** affirmation.<br>• Mandatory automatic honoring of **Global Privacy Control** (`Sec-GPC: 1` HTTP header & `navigator.globalPrivacyControl === true`) as a valid opt-out without dark-pattern upsell prompts.<br>• **COPPA**: verifiable parental/guardian consent and zero unnecessary PII (no email, no login, no tracking) for children under 13.<br>• **CAN-SPAM**: truthful sender identity, transactional-only notices, non-deceptive subjects, and working per-user opt-out controls.<br>• **ADA Title III / Section 508**: WCAG 2.2 AA / 2.1 AA keyboard, screen-reader, contrast, and focus operability. | • Notice at Collection integrated into Landing & Privacy Notice modals; explicit "We Never Sell or Share Your Data" affirmation in Privacy Notice and Cookie Center.<br>• Dual server + client GPC detection (`Sec-GPC: 1` honored unconditionally on `GET`/`PUT /api/compliance/consent` + `navigator.globalPrivacyControl`): auto-forces `preferences = false`, `external_media = false`, suppresses upsell banners, and displays a calm `"Global Privacy Control (GPC) honored"` indicator.<br>• Under-13 minor profiles (`is_minor = true`) require `parental_consent_attested = true` and server-reject any `email` (`400 ValidationError`).<br>• Optional Resend email is strictly transactional, routes only to Google-OAuth-verified account emails for members, and exposes instant per-user opt-out (`all_emails_enabled` master switch + 4 category switches).<br>• Full WCAG 2.2 AA / AAA + Section 508 keyboard, ARIA, and assistive-tech compliance. |
| **Brazil**<br>LGPD (Lei nº 13.709/2018) Arts. 7, 8, 14, 18, 41 | • Specific, highlighted, revocable consent (Art. 8) with proof-of-consent burden on controller.<br>• Data Subject Rights (Art. 18): confirmation of processing, access, correction, anonymization/deletion, portability, consent revocation.<br>• Children & Adolescents (Art. 14): best-interest processing with explicit guardian consent and strict data minimization.<br>• Public designation of DPO (*Encarregado*, Art. 41). | • Granular category toggles (`preferences`, `external_media`), server-side timestamped consent audit file (`/data/consents/<subject_key>.json`), one-click revocation.<br>• Self-service JSON export (`GET /api/compliance/export`), inline profile/email editing, and full erasure (`DELETE /api/compliance/account`).<br>• `is_minor` `parental_consent_attested` attestation + strict zero-email invariant.<br>• Public `LEGAL_DPO_EMAIL` rendered in Legal Notice & Privacy Policy. |
| **Canada**<br>PIPEDA; Quebec Law 25 (Bill 64 / *Loi 25*) | • **Quebec Law 25**: mandatory **French (`fr`)** UI & legal notices; **privacy-by-default** (highest privacy settings automatically active with optional cookies/tracking OFF); public designation of **Privacy Officer** (*Responsable de la protection des renseignements personnels*); automated structured portability; disclosure of cross-border hosting outside Quebec.<br>• **PIPEDA**: meaningful consent, limiting collection, accuracy, safeguards, openness, and individual access. | • Complete, idiomatic **French (`fr`)** localization covering all UI tabs, modals, consent banner, privacy policy, legal notice, and accessibility statement.<br>• Privacy-by-default initial state: `preferences = false`, `external_media = false`, zero third-party network calls.<br>• `LEGAL_DPO_EMAIL` surfaced explicitly as Data Protection / Privacy Officer.<br>• Structured JSON export (`GET /api/compliance/export`).<br>• Explicit infrastructure, Google OAuth, and optional Resend cross-border disclosures displaying active `FLY_REGION` (e.g., `yul`/`yyz` for Canada residency). |
| **Japan**<br>APPI (*Act on the Protection of Personal Information*) Arts. 17, 21, 28, 33–35 | • Clear specification and public notification of **Purpose of Utilization** prior to or upon collection (Arts. 17, 21).<br>• **Cross-border transfer transparency** (Art. 28): identify recipient third parties, host regions, and safeguards (Google LLC OAuth2, optional Resend email, Fly.io region).<br>• Disclosure, correction, and cessation/deletion rights (Arts. 33–35). | • Purpose-limitation table inside the Privacy Notice mapping every stored field to its sole functional purpose (no secondary use, no profiling).<br>• Dynamic Sub-Processor & Cross-Border Transfer disclosure naming Google LLC (OAuth2 sign-in), optional Resend Inc. (only when `RESEND_API_KEY` is configured), and active `FLY_REGION` (e.g., `nrt` Tokyo for domestic residency).<br>• Self-service export (`GET /api/compliance/export`), inline correction, and immediate account deletion (`DELETE /api/compliance/account`). |

### 1.2 Lawful Basis & Purpose Limitation Matrix (GDPR Art. 6 / LGPD Art. 7 / APPI Art. 17)

| Processing Activity | Data Categories Processed | Lawful Basis (GDPR) | Retention |
| :--- | :--- | :--- | :--- |
| **User Authentication & Session Maintenance** | Google OAuth `sub`, name, verified Google email, optional avatar URL (loaded only if `external_media` consented), `apfa_session` ID | **Art. 6(1)(b)** — Necessary for performance of the user-requested service | Active account lifetime; `apfa_session` expires after **14 days** (auto-pruned every 6h) |
| **Gift Circle Coordination, Wishlists, Admins & Private Budgets** | Group memberships, `admin_ids`, `admin_reveal_own_claims`, `pending_members`, invite codes, wishes, optional prices, claims/purchases, private budgets, subgroups, optional contact emails | **Art. 6(1)(b)** — Necessary to provide requested gift-coordination features | Until deleted by user, organizer safe group deletion (`DELETE /api/groups/{id}`), or immediate `DELETE /api/compliance/account` |
| **Managed Non-Login Profiles (Adult Relatives & Minors)** | Display name, optional subgroup assignment, optional adult contact email (`None` for minors), `is_minor`, `parental_consent_attested` | **Art. 6(1)(b)** + **Art. 8 / COPPA / LGPD Art. 14** (verifiable guardian attestation for minors) | Until removed by circle member, group deletion, or empty-group GC |
| **Optional Transactional Email Notifications (Resend)** | Verified Google account email (members), explicit invitee email (user-initiated circle invites), per-user preferences (`mail_prefs/`), isolated delivery log (`mail_logs/`) | **Art. 6(1)(b)** — User-requested transactional notifications with instant opt-out (`all_emails_enabled` + 4 categories) | Active account lifetime; `mail_logs` strictly capped at **100 entries/user**; both `mail_prefs/` and `mail_logs/` wiped immediately on `DELETE /api/compliance/account` |
| **CSRF & OAuth2 PKCE State Protection** | `apfa_oauth_state` cookie, in-memory PKCE verifier, HTTP `Origin`/`Referer` check, transient `sessionStorage` `apfa_pending_invite_code` | **Art. 6(1)(f)** — Legitimate interest in security & CSRF prevention (strictly necessary under ePrivacy Art. 5(3)) | **10 minutes** (`apfa_oauth_state`, RAM-only verifier); `sessionStorage` cleared after login handoff |
| **Consent Preference Storage & Audit Trail** | `apfa_consent_id` opaque subject cookie (`anon:<id>` for anonymous visitors; `user:<user_id>` when signed in), server audit record `/data/consents/<subject_key>.json` | **Art. 6(1)(c)** — Compliance with legal obligation (GDPR Art. 7(1) demonstrable consent) | **180 days** (6 months, CNIL guideline; auto-pruned every 6h) or deleted immediately on `DELETE /api/compliance/account` |
| **UI Preferences Persistence (`preferences` category)** | `localStorage` keys (`apfa_active_group_id`, `apfa_active_tab`, `apfa_locale`, `apfa_a11y`) | **Art. 6(1)(a)** — Explicit, prior, revocable opt-in consent | Browser-local until revoked or cleared; **blocked completely** before opt-in or under GPC |
| **Cross-Origin Product & Avatar Images (`external_media` category)** | Client browser HTTPS `<img>` requests to third-party merchant/Google avatar hosts (exposes visitor IP & User-Agent to remote host) | **Art. 6(1)(a)** — Explicit, prior, revocable opt-in consent | No server storage of image binaries (URLs only); browser loading **blocked completely** before opt-in or under GPC |

---

## 2. Cookie, Browser Storage & Third-Party Request Inventory

### 2.1 Complete Storage & Network Inventory

| Mechanism | Name / Key | Category | Essential? | Attributes / Scope | Lifetime | Behavior Before Consent / On Reject / On GPC |
| :--- | :--- | :--- | :---: | :--- | :--- | :--- |
| **HTTP Cookie** | `apfa_session` | Strictly Necessary | **Yes** | `HttpOnly; SameSite=Lax; Path=/` + `Secure` (when `COOKIE_SECURE=true` / HTTPS) | **14 days** (`Max-Age=1209600`) | Set **only** after user initiates Google sign-in. Exempt under ePrivacy Art. 5(3) & PECR Reg. 6(4). |
| **HTTP Cookie** | `apfa_oauth_state` | Strictly Necessary | **Yes** | `HttpOnly; SameSite=Lax; Path=/` + `Secure` (when HTTPS) | **10 minutes** (`Max-Age=600`), cleared immediately on callback | Set **only** during active `/auth/google` PKCE login handshake. Exempt as strictly necessary security token. |
| **HTTP Cookie** | `apfa_consent_id` | Strictly Necessary | **Yes** | `HttpOnly; SameSite=Lax; Path=/` + `Secure` (when HTTPS); opaque UUID subject identifier | **180 days** (`Max-Age=15552000`, CNIL 6-month TTL) | Set **only** when an anonymous visitor submits a consent choice via `PUT /api/compliance/consent` (linking `anon:<apfa_consent_id>` to their plain-file `/data/consents/<subject_key>.json` audit record). Authenticated users link directly via `user:<user_id>`. Stores no analytics/tracking profile; cleared (`Max-Age=0`) on `DELETE /api/compliance/account`. |
| **Browser `sessionStorage`** | `apfa_pending_invite_code` | Strictly Necessary | **Yes** | Tab-scoped first-party `sessionStorage` | Current tab / OAuth login redirect only | Used **only** when a user explicitly opens a circle invite link before signing in so the invite code survives the Google OAuth2 redirect; cleared immediately upon join/consumption. |
| **Browser `localStorage`** | `apfa_active_group_id`, `apfa_active_tab`, `apfa_locale`, `apfa_a11y` | `preferences` (Optional) | **No** | First-party origin only | Persistent until revoked or cleared | **Strictly blocked** (zero `localStorage.setItem` calls) before opt-in, when rejected, or when GPC is active. Revoking `preferences` immediately purges all four keys (`localStorage.removeItem`). All UI, locale, and accessibility settings continue to work in-memory for the active session. |
| **Third-Party `<img>` Fetches** | Product preview images (`present.image_url`) & Google OAuth profile photos (`user.avatar_url`) | `external_media` (Optional) | **No** | Cross-origin `https://` requests from visitor browser (`referrerpolicy="no-referrer"`) | Per-page render | **Strictly blocked** before opt-in, when rejected, or when GPC is active. UI renders a zero-network local deterministic monogram placeholder (`<div class="present-card__monogram">` / `<span class="avatar-monogram">`) with an accessible inline button to open Cookie Settings. |
| **Third-Party Font CDNs** | `fonts.googleapis.com` / `fonts.gstatic.com` | **PROHIBITED** | **No** | **Removed entirely** | N/A | **Zero requests ever.** Eliminated from `static/index.html` and forbidden by `CSP` (`font-src 'self' data:`) to comply with *LG München I* (Az. 3 O 17493/20) and prevent passive IP transfer on first load. |
| **Analytics / Ads / Fingerprinting** | Google Analytics, Meta Pixel, Sentry, etc. | **PROHIBITED** | **No** | None exist in codebase | N/A | **Zero requests ever.** No third-party scripts exist; `script-src 'self'` enforces this at the browser security boundary. |

### 2.2 Zero Third-Party Font CDN Policy & Hardened Security Headers

Under the landmark German ruling *Landgericht München I* (20 January 2022, Az. 3 O 17493/20) and EU supervisory authority guidance, transferring a visitor's IP address to Google's CDN (`fonts.googleapis.com` / `fonts.gstatic.com`) on initial page load without prior Art. 6(1)(a) consent violates GDPR.

**Implemented Engineering Controls:**
1. **Zero Google Fonts `<link>` tags:** All `preconnect` and `stylesheet` references to `fonts.googleapis.com` / `fonts.gstatic.com` are completely removed from `static/index.html`.
2. **Editorial Local Typography Stack (Zero External Font Requests):** `static/css/tokens.css` uses a zero-network editorial system font stack including `'Noto Sans Arabic'` for crisp Arabic script legibility across OSes with zero external font downloads:
   ```css
   --font-serif: 'Iowan Old Style', 'Palatino Linotype', Palatino, Georgia, 'Times New Roman', serif;
   --font-sans: system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Noto Sans', 'Noto Sans Arabic', 'Helvetica Neue', Arial, sans-serif;
   --font-mono: ui-monospace, 'SFMono-Regular', Menlo, Monaco, Consolas, monospace;
   ```
3. **Production `Content-Security-Policy`** (`src/adapters/inbound/http/mod.rs`):
   ```text
   default-src 'self';
   script-src 'self';
   style-src 'self' 'unsafe-inline';
   font-src 'self' data:;
   img-src 'self' data: https:;
   connect-src 'self';
   object-src 'none';
   frame-ancestors 'none';
   base-uri 'self';
   form-action 'self'
   ```
   - `https://fonts.googleapis.com` and `https://fonts.gstatic.com` are completely absent from `style-src` and `font-src`.
   - `'unsafe-inline'` in `style-src` is used **only** for dynamic inline percentage widths on private budget progress bars (zero inline `<script>` tags exist; `script-src 'self'` blocks inline JavaScript unconditionally).
   - Insecure `http:` is omitted from `img-src` in production and added **ONLY** in local dev/test mode when `ALLOW_PRIVATE_SCRAPE_URLS=true` (for local E2E mock servers). Cross-origin `https:` images remain strictly gated in JavaScript behind `external_media` consent with `referrerpolicy="no-referrer"`.
4. **Additional Privacy & Security Headers (`src/adapters/inbound/http/mod.rs`):**
   - `Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=(), browsing-topics=()` — explicitly disables sensor APIs and opts out of browser ad-topic / cohort tracking APIs.
   - `Referrer-Policy: strict-origin-when-cross-origin` (paired with `rel="noopener noreferrer"` on outbound merchant links and `referrerpolicy="no-referrer"` on opted-in external images).
   - `X-Content-Type-Options: nosniff` and `X-Frame-Options: DENY`.
   - `Strict-Transport-Security: max-age=31536000; includeSubDomains` (active when `COOKIE_SECURE=true`).
   - `Cache-Control: no-store` on all `/api/*` and `/auth/*` responses, plus `Vary: Sec-GPC` on `/api/compliance/consent` and `Vary: Accept-Language` on `/api/compliance/legal-notice`.

### 2.3 Consent Banner, GPC & Audit Trail Flow

```mermaid
flowchart TD
    REQ["Page Load / GET /api/compliance/legal-notice & GET /api/compliance/consent"] --> GPC{"Sec-GPC: 1 header\nOR\nnavigator.globalPrivacyControl?"}
    GPC -- "Yes (GPC Active)" --> ENFORCE_GPC["Auto-Enforce Opt-Out\n• preferences = false\n• external_media = false\n• Clear apfa_* localStorage\n• Block external img (monogram fallback)\n• Suppress upsell consent banner\n• Show calm 'GPC Honored' pill in footer"]
    GPC -- "No" --> COOKIE{"Valid consent record\n(policy_version == current\nAND age < 180d CNIL TTL)?"}
    COOKIE -- "Yes" --> APPLY["Apply Saved Choices\n• preferences -> gate localStorage\n• external_media -> gate cross-origin img"]
    COOKIE -- "No (First Visit / Expired)" --> DEFAULT_OFF["Privacy-by-Default State\n• preferences = false (in-memory only)\n• external_media = false (monogram fallback)\n• ZERO third-party requests\n• Show Non-Blocking Consent Banner"]
    DEFAULT_OFF --> CHOICE{"User Action\n(Equal Prominence Buttons)"}
    CHOICE -- "Reject Non-Essential" --> SAVE0["PUT /api/compliance/consent\n(preferences=false, external_media=false)\nSet HttpOnly apfa_consent_id (180d, anon)\nWrite /data/consents/<subject_key>.json"]
    CHOICE -- "Accept All" --> SAVE1["PUT /api/compliance/consent\n(preferences=true, external_media=true)\nSet HttpOnly apfa_consent_id (180d, anon)\nWrite /data/consents/<subject_key>.json"]
    CHOICE -- "Customize" --> MODAL["Open Preferences Dialog\n• Strictly Necessary (Locked On)\n• UI Preferences Toggle (Default Off)\n• External Store Photos Toggle (Default Off)\n• Save Preferences"]
    MODAL --> SAVEC["PUT /api/compliance/consent\nSet HttpOnly apfa_consent_id (180d, anon)\nWrite /data/consents/<subject_key>.json"]
```

**CNIL / EDPB Anti-Dark-Pattern Requirements (Non-Negotiable):**
- **Equal Prominence:** On the first layer of the consent banner, **`Reject Non-Essential`** and **`Accept All`** share the exact same button height (`≥44px`), font size, font weight, border contrast, and visual hierarchy.
- **Single-Click Rejection:** Users can refuse all optional categories in **1 click** on the first layer, identically to accepting all.
- **No Pre-Ticked Boxes:** In the Customize dialog, `preferences` and `external_media` toggles default to `false` (`aria-checked="false"`).
- **No Cookie Walls:** Rejecting non-essential categories allows 100% of core application features (Google sign-in, wishlists, claiming, Surprise Shield, budgets, subgroups, non-login children, group admins, email preferences, in-memory locale & accessibility controls) to work without degradation.
- **Anytime Withdrawal:** A persistent footer link (`Privacy & Cookies`) opens Cookie Preferences from any screen. Switching `preferences` OFF immediately purges all four `localStorage` preference keys (`apfa_active_group_id`, `apfa_active_tab`, `apfa_locale`, `apfa_a11y`); switching `external_media` OFF immediately re-renders all external images as local monograms.
- **Demonstrable Consent Record & 180-Day CNIL Expiry (GDPR Art. 7(1)):** `PUT /api/compliance/consent` persists a minimal consent audit file at `/data/consents/<subject_key>.json` (where `subject_key` is `user:<user_id>` when signed in or `anon:<apfa_consent_id>` for anonymous visitors, linked via the `HttpOnly; SameSite=Lax` `apfa_consent_id` cookie with `Max-Age=15552000` / 180 days). Stored records contain `policy_version`, `preferences`, `external_media`, `gpc_applied`, `locale`, `updated_at`, and `expires_at` — **never** storing raw visitor IP addresses or raw User-Agent strings. On read (`GET /api/compliance/consent`), missing records, records past `expires_at` (`CONSENT_TTL_DAYS = 180`), or records matching an older `LEGAL_PRIVACY_POLICY_VERSION` default strictly to deny (`has_choice: false`, `preferences: false`, `external_media: false`), while `run_storage_maintenance` automatically prunes expired consent files on startup and every 6 hours.

### 2.4 Outbound Server & Third-Party Sub-Processor Boundaries

1. **Google LLC (Google OAuth 2.0 Sign-In — Required for Login):** Invoked **only** when the user explicitly clicks **`Continue with Google`** (`GET /auth/google` → PKCE S256 redirect). Scopes are strictly minimized to `openid email profile`. No Google Analytics, Tag Manager, Fonts, or reCAPTCHA SDKs exist.
2. **Resend Inc. (Transactional Email Sub-Processor — 100% Opt-In, PR #6):** Invoked **only** when the operator explicitly configures `RESEND_API_KEY` (see [`EMAIL_RESEND_SETUP.md`](EMAIL_RESEND_SETUP.md) and § 4.2 below). When `RESEND_API_KEY` is unset, `MailProviderKind::Disabled` ensures zero outbound connections to `api.resend.com`.
3. **Product metadata lookup (`POST /api/presents/extract-url`).** A signed-in user pastes or drops a product link or chooses **Fetch Details**. The browser reads shared markup locally in a detached document and sends only the product URL to the lookup endpoint. The Rust server checks the destination and resolved IP addresses, blocks private addresses in production (`ALLOW_PRIVATE_SCRAPE_URLS=false`), and limits redirects and response size. External image requests require preview consent. Saving a wish stores text and URLs, including any supplied photo URL. The app does not upload the clipboard markup or photo bytes. When a store declines a lookup or is unavailable, the server can also match the product against an optional [public catalog](../static/product-catalog.json) loaded at startup. This check makes no additional requests. The server never adds submitted links or saved wishes to the catalog.
4. **Fly.io Infrastructure (Self-Hosted Deployment):** Single-machine Rust container (`--ha=false`) with one pinned regional NVMe volume (`apfa_data` → `/data`). Operators select the Fly region (`fra`, `ams`, `mad`, `cdg`, `lhr`, `yul`, `yyz`, `gru`, `nrt`, `iad`, `sjc`) to align with regional data residency requirements.

---

## 3. Data Retention & Plain-File Lifecycle Schedule

The table describes default plaintext storage under `DATA_DIR` (`/data` on Fly.io). Records use JSON and avatars use binary image files. On Unix, directories use mode 0700 and files use mode 0600. With [encrypted storage](POST_QUANTUM_ENCRYPTION.md), session filenames use `sessions/<digest>.v1.json`. Family photos remain accessible only to circle members and use the instance key, like other avatars.

| Storage Location | Data Stored | Retention / TTL | Deletion & Maintenance Lifecycle |
| :--- | :--- | :--- | :--- |
| `/data/users/<user_id>.json` | `id`, `google_sub`, `email`, `name`, `avatar_url`, timestamps | Active account lifetime | Deleted immediately on `DELETE /api/compliance/account`. |
| `/data/groups/<group_id>.json` | Circle metadata, `invite_code`, `created_by`, `member_ids`, `admin_ids`, `admin_reveal_own_claims`, `pending_members`, `subgroups`, `managed_persons` (incl. `is_minor`, `parental_consent_attested`), `member_subgroups`, `member_contact_emails` | Active circle lifetime | Deleted immediately on organizer safe group deletion (`DELETE /api/groups/{group_id}`) or when the last member erases their account (`DELETE /api/compliance/account` empty-group GC). |
| `/data/avatars/<avatar_id>.<extension>` (family photos) | Private PNG, JPEG or WebP file with camera metadata stripped. The subgroup record holds the optional `avatar_id`. | Circle members can view and edit it while the family exists, even after the uploader leaves. | Replacement, removal, family deletion, circle wipe and circle deletion retire the photo. Storage maintenance collects orphaned files. Circle transfer exports omit images and their IDs. |
| `/data/presents/<present_id>.json` | Wish metadata (`name`, `description`, `url`, `image_url`, `price_cents`), `recipient_target`, `created_by`, `claimed_by`, optional ordered `co_buyers`, `claimed_at`, `purchased` | Active wish/circle lifetime | Deleted individually by authorized user/admin, wiped in full on `DELETE /api/groups/{group_id}`, or (on `DELETE /api/compliance/account`) own personal wishes deleted, surviving `created_by` scrubbed, and the departing user removed from each purchase. |
| `/data/sessions/<session_id>.json` | Opaque session ID, `user_id`, `created_at`, `expires_at` | **14 days** (`SESSION_TTL_DAYS = 14`) | Deleted immediately on `POST /auth/logout` and `DELETE /api/compliance/account` (session-first across all devices); expired sessions auto-pruned on startup and every **6 hours** (`run_storage_maintenance`). |
| `/data/budgets/<group_id>/<user_id>.json` | Strictly private `total_budget_cents` and per-subgroup `subgroup_budgets` | Active account/circle lifetime | Deleted immediately on `DELETE /api/groups/{group_id}` (entire `<group_id>/` budget folder) and on `DELETE /api/compliance/account` across all groups. |
| `/data/mail_prefs/<user_id>.json` | Per-user email opt-out flags (`all_emails_enabled` + 4 granular categories) | Active account lifetime | Deleted immediately on `DELETE /api/compliance/account`. |
| `/data/mail_outbox/<activity_id>.json` | Pending grouped mail identifiers, event counts, deadline and delivery state | Until delivery or cancellation, up to 2,048 windows | Opt-out and circle deletion cancel matching batches. Account erasure removes all events referencing the account, including those in other users’ summaries. |
| `/data/mail_logs/<user_id>.json` | Isolated per-user email activity log (`MailActivityRecord` array) | **Bounded 100-entry ring buffer** (`MAX_MAIL_ACTIVITY_PER_USER = 100`) | Oldest entries truncated automatically beyond 100; file deleted immediately on `DELETE /api/compliance/account`. |
| `/data/consents/<subject_key>.json` | Consent audit proof (`subject_key` = `user:<user_id>` or `anon:<apfa_consent_id>`, `policy_version`, `preferences`, `external_media`, `gpc_applied`, `locale`, `updated_at`, `expires_at`) — **zero raw IP/UA PII** | **180 days** (`CONSENT_TTL_DAYS = 180`, CNIL ceiling) | Expired records default strictly to deny on `GET /api/compliance/consent`, auto-pruned on startup and every **6 hours**, and both `user:<user_id>` and linked `anon:<apfa_consent_id>` records are deleted immediately on `DELETE /api/compliance/account`. |
| In-Memory `OAuthPendingState` | PKCE `state` & `code_verifier` | **10 minutes** | RAM only (`InMemoryOAuthStateRepository`); never written to disk; purged on callback or expiry. |
| Stale `.tmp-*.json` artifacts | Crash-interrupted atomic write temps across all collections, including the mail outbox | Transient | Auto-pruned on startup and every **6 hours** by `run_storage_maintenance`. |
| **Fly.io Volume Snapshots** *(External infra)* | Automatic daily block-level backups of `apfa_data` | **5 days** (Fly.io default) | Disclosed transparently in Privacy Notice: deleted records age out of rolling snapshots within 5 days; operators running manual `tar.gz` backups ([`DEPLOY_FLY.md`](DEPLOY_FLY.md)) must encrypt and rotate them on a documented schedule (e.g., ≤30 days). |

---

## 4. Feature-Integrated Compliance (PR #5, #6, #7) & Data Subject Rights

### 4.1 Safe Group Deletion Compliance (PR #5)

Organizer-initiated circle deletion (`GET /api/groups/{group_id}/delete-preview` and `DELETE /api/groups/{group_id}`) provides clean lifecycle erasure of an entire gift circle across all plain-file collections:

- **Strict Creator Authorization & Zero-Oracle Ordering:** Only the circle creator (`group.created_by == actor`) may preview or delete a circle. Under per-group `GroupLock`, authorization (`ensure_can_delete_group`) is enforced **before** confirmation-name validation (`validate_delete_group_confirmation`), ensuring unauthorized callers always receive `403 Forbidden` and cannot probe circle names.
- **Crash-Safe Cascading Plain-File Wipe:** `GroupService::delete_group` deletes all dependent records **before** removing the group descriptor:
  1. Deletes every `/data/presents/<present_id>.json` belonging to `group_id`.
  2. Deletes every `/data/budgets/<group_id>/<user_id>.json` belonging to `group_id`.
  3. Deletes `/data/groups/<group_id>.json` (atomically removing all embedded `subgroups`, `managed_persons`, `pending_members`, `member_contact_emails`, `admin_ids`, and `admin_reveal_own_claims`).
  This strict ordering guarantees that even an unexpected mid-operation I/O failure cannot leave orphaned, unreachable PII files behind on disk.
- **Surprise Shield Preservation:** Both `GroupDeletePreviewView` and `GroupDeleteResultView` return structural counts (`presents`, `budgets`, `subgroups`, `managed_persons`) with **zero** buyer or claim counts, ensuring deletion previews can never be abused as a claim-discovery oracle (formally proven by Verus Theorems 17–19).

### 4.2 Third-Party Email Sub-Processor — Resend (PR #6)

Transactional email notifications powered by [Resend](https://resend.com) are **100% opt-in** (disabled cleanly when `RESEND_API_KEY` is unset; see [`EMAIL_RESEND_SETUP.md`](EMAIL_RESEND_SETUP.md)):

- **Explicit Sub-Processor Disclosure (GDPR Art. 28, APPI Art. 28, CAN-SPAM):** When `RESEND_API_KEY` is configured, `GET /api/compliance/legal-notice` returns `mail_subprocessor_enabled: true`, `mail_subprocessor_name: "Resend"`, and `mail_retention_max_entries: 100`, dynamically disclosing **Resend Inc.** in the localized Privacy Policy (purpose: delivering circle invites, shopping summaries, wishlist reminders, and Surprise-Shield-safe coordination notices; zero marketing or tracking). When disabled, the UI confirms zero email sub-processor transfers occur.
- **Google-OAuth-Verified Delivery Address Only:** For authenticated circle members, all automatic and self-triggered notifications ALWAYS deliver strictly to `user.email` (verified during Google OAuth2 sign-in) — **never** to `group.member_contact_emails` directory overrides. This prevents any other member or admin from hijacking private buyer alerts (`claimed_wish_edited`, `claimed_wish_removed`) or `shopping_list_summary` emails.
- **Per-User Opt-Out Controls (CAN-SPAM & GDPR Art. 21):** Every authenticated user controls their own preferences (`GET`/`PUT /api/mail/preferences`, stored at `/data/mail_prefs/<user_id>.json`):
  - `all_emails_enabled`: master kill-switch that immediately halts all automatic email delivery.
  - `notify_invites_and_membership`: controls `member_joined` (organizer-only).
  - `notify_wishlist_updates`: controls `wish_added` and `wishlist_reminder`.
  - `notify_gift_coordination`: controls buyer-only `claimed_wish_edited`, `claimed_wish_removed`, and non-recipient `claim_released`.
  - `notify_circle_lifecycle`: controls `group_deleted`.
- **Surprise Shield & Isolated Activity Logs:** Recipients are **never** emailed about buyer claim/purchase activity and those events are **never** written to the recipient's `/data/mail_logs/<user_id>.json` (proven by Verus Theorems 20–24).
- **Bounded Retention & Full GDPR Art. 17 Erasure:** Each user's `/data/mail_logs/<user_id>.json` is strictly bounded to a **100-entry ring buffer** (`MAX_MAIL_ACTIVITY_PER_USER = 100`). Both `mail_preferences` and `mail_activity` are included in the user's own `GET /api/compliance/export` archive and **permanently deleted** (`mail_prefs/<user_id>.json` and `mail_logs/<user_id>.json`) on `DELETE /api/compliance/account` (proven by Verus Theorem 35).

### 4.3 Group Admins & Hide/Unhide Bought Presents (PR #7)

Circle delegation (`admin_ids`, `pending_members`) and the optional per-admin Surprise Shield toggle (`admin_reveal_own_claims`) enforce strict privacy boundaries across both in-app views and statutory DSAR exports/erasure:

- **Surprise Shield Hidden by Default:** Circle creators and newly promoted co-admins always start with `admin_reveal_own_claims` **excluding** their `user_id` (bought/claimed status on their own wishes stays strictly hidden by default). Only an active group admin may opt into revealing claims on their own wishes via `PUT /api/groups/{group_id}/admin/surprise-shield`, which is strictly isolated to that single admin and **atomically revoked** if they are demoted (Verus Theorems 25–29b).
- **GDPR Art. 15(4) Buyer-Blindness Always Preserved in DSAR Portability Exports:** Even if a group admin has temporarily enabled in-app `reveal_own_claims` while coordinating a circle, **`GET /api/compliance/export` UNCONDITIONALLY strips `claimed_by`, `claimed_at`, and `purchased` on every personal (`AccountUser`) and shared household (`Subgroup`) wish where the requester is a recipient**. Portable data archives leave the application boundary and therefore strictly honor GDPR Art. 15(4) (*"the right to obtain a copy ... shall not adversely affect the rights and freedoms of others"*) with zero exceptions (proven by Verus Theorem 33).
- **Admin-Priority Creator Transfer & Atomic Admin Cleanup on GDPR Art. 17 Erasure:** When an account is erased via `DELETE /api/compliance/account`, every surviving circle undergoes atomic cleanup under `GroupLock`:
  - `user_id` is atomically removed from `member_ids`, `admin_ids`, `admin_reveal_own_claims`, `member_subgroups`, and `member_contact_emails`.
  - If the erased user was the circle creator (`group.created_by == user_id`) and at least one other member remains, circle ownership (`created_by`) transfers deterministically with **admin priority**: first to the earliest remaining co-admin in `admin_ids` (preserving circle governance seamlessly), and only if no co-admins exist, to the earliest remaining member in `member_ids` (proven by Verus Theorem 35).
  - If no members remain, the empty group and all its remaining presents and budgets are garbage-collected completely.

### 4.4 GDPR Art. 15 / 20 & CCPA Right to Know / Portability (`GET /api/compliance/export`)

Authenticated users can download a complete, structured, machine-readable JSON archive of their personal data at any time via **Privacy & My Data → Export My Data** (`GET /api/compliance/export`):

- **HTTP Response Contract:** `200 OK`, `Content-Type: application/json; charset=utf-8`, `Content-Disposition: attachment; filename="apresentforall-data-export.json"`, `Cache-Control: no-store`.
- **Exact JSON Payload Fields (`DsarExportDto`):**
  1. `exported_at`: UTC export timestamp.
  2. `policy_version`: Active `LEGAL_PRIVACY_POLICY_VERSION` tag.
  3. `profile`: User's own `DsarProfileDto` (`id`, `email`, `name`, `avatar_url`, `created_at`, `updated_at`).
  4. `consent`: User's persisted `ConsentRecordDto` (if any).
  5. `active_sessions`: Sanitized session metadata (`created_at`, `expires_at` timestamps only — **zero opaque session IDs** ever exposed in export files).
  6. `mail_preferences`: User's own `MailPreferencesDto` (`all_emails_enabled` + 4 granular category toggles).
  7. `mail_activity`: User's own isolated delivery log (`MailActivityDto[]`, max 100 entries; zero recipient-shielded buyer events).
  8. `groups`: User's circle memberships (`DsarGroupMembershipDto[]` including role/admin status, own `contact_email`, and own `subgroup_id`).
  9. `my_wishes`: All wishes targeting `AccountUser(user_id)` or the user's own `Subgroup(sg)` projected as `RecipientPresentDto[]` — **unconditionally buyer-blind under GDPR Art. 15(4)** (`claimed_by`, `claimed_at`, and `purchased` omitted at the type level, even for reveal-toggled group admins).
  10. `my_claims`: Solo and shared purchases the user participates in (`BuyingPresentDto[]`). Shared purchases include only their own share in `price_cents` and omit the buyer list.
  11. `my_budgets`: All private `DsarBudgetPlanDto` records owned by `user_id` across all circles (zero other users' budgets).
  12. `created_managed_persons`: Non-login `ManagedPerson` profiles created by `user_id` (`DsarManagedPersonDto[]`).
  13. `created_subgroups`: Subgroups created by `user_id` (`DsarSubgroupDto[]`).

### 4.5 GDPR Art. 17 & CCPA Right to Delete (`DELETE /api/compliance/account`)

Authenticated users can permanently erase their account and all associated personal data via **Privacy & My Data → Delete My Account** (`DELETE /api/compliance/account`), requiring the exact confirmation payload `{ "confirm": "DELETE MY ACCOUNT" }` + CSRF `Origin`/`Referer` validation.

**Atomic, Deadlock-Free Erasure Algorithm:**
1. Authenticate caller (`AuthenticatedUser(user)`), validate `{ "confirm": "DELETE MY ACCOUNT" }`, and verify CSRF `Origin`/`Referer`.
2. **Session-first invalidation:** Delete all files in `/data/sessions/` belonging to `user_id` immediately so active tokens on other devices cannot race subsequent steps.
3. Enumerate all `group_id`s where the user is a member or holds any present, claim, or budget; **sort `group_id`s lexicographically** before acquiring per-group `GroupLock`s (strict total lock ordering prevents deadlocks under concurrent requests).
4. For each affected group (while holding its `GroupLock`):
   - **Release active claims:** Remove the departing user from every purchase without changing the wish’s `updated_at`. If buyers remain, keep the purchase status, promote the earliest remaining buyer and recalculate shares. Otherwise clear the claim, timestamp and purchase status.
   - **Delete own personal wishes:** For every present `p` where `p.effective_target() == RecipientTarget::AccountUser(user_id)`, delete `/data/presents/<p.id>.json`.
   - **Scrub authorship references:** On any surviving subgroup or managed-person present where `p.created_by == Some(user_id)`, set `p.created_by = None` and persist.
   - **Clean membership & admin state:** Atomically remove `user_id` from `member_ids`, `admin_ids`, `admin_reveal_own_claims`, `member_subgroups`, and `member_contact_emails`.
   - **Admin-priority creator transfer or empty-group GC:** If `group.member_ids.is_empty()`, delete all remaining presents and budgets in that group and delete `/data/groups/<group_id>.json`; otherwise if `group.created_by == user_id`, transfer `created_by` to the first remaining co-admin in `admin_ids` (or first remaining member if none) and persist atomically.
5. **Delete all personal plain files:**
   - Delete all `/data/budgets/<group_id>/<user_id>.json` files.
   - Delete `/data/mail_prefs/<user_id>.json` and `/data/mail_logs/<user_id>.json`.
   - Delete `/data/consents/<subject_key>.json` records for `user:<user_id>` and any linked `anon:<apfa_consent_id>`.
   - Delete `/data/users/<user_id>.json`.
6. **Clear HTTP Cookies & Respond:**
   - Return `200 OK` with JSON `{ "erased": AccountErasureResultDto }` (`erased_user_id`, `sessions_revoked`, `claims_released`, `presents_deleted`, `groups_left`, `groups_deleted`, `budgets_deleted`, `consents_deleted`, `mail_preferences_deleted`, `mail_activity_deleted`), alongside `Set-Cookie` headers expiring both `apfa_session` and `apfa_consent_id` (`HttpOnly; SameSite=Lax; Path=/; Max-Age=0`).
   - Frontend clears in-memory state, removes all `apfa_*` `localStorage` entries, and transitions cleanly to `#auth-view` with a live-region confirmation announcement.

### 4.6 GDPR Art. 8 / US COPPA / LGPD Art. 14 Minor Data Minimization

Non-login `ManagedPerson` profiles (children and relatives without accounts) enforce strict statutory minimization whenever representing minors (under 13 under US COPPA, under 13–16 across EU Member States under GDPR Art. 8, under 18 under Brazil LGPD Art. 14):

```text
∀ mp ∈ ManagedPerson:
    mp.is_minor ==> (mp.email.is_none() && mp.parental_consent_attested == true)
```

- **UI Enforcement (`#modal-add-person` & `#modal-edit-person`):**
  - Checking **"This person is a child / minor"** (`is_minor`):
    1. Immediately clears and disables/hides the optional **Contact email** input, displaying a calm notice: *"Emails are never collected for children (GDPR Art. 8 / COPPA data minimization)."*
    2. Reveals a mandatory **Guardian Attestation** checkbox (`parental_consent_attested = true`): *"I confirm I am this child's parent or legal guardian (or have explicit guardian permission) to manage their wishlist in this private circle."*
- **Server Validation Enforcement:**
  - `POST /api/groups/{group_id}/managed-persons` and `PUT /api/groups/{group_id}/managed-persons/{person_id}` strictly reject with `400 Bad Request` (`validation_error`) if `is_minor == true && !parental_consent_attested` OR `is_minor == true && email.is_some()`.
  - Form-validated and inductively proven across all traces by Verus Theorem 32.

---

## 5. 6-Locale Internationalization (`i18n`) & Native Arabic RTL Architecture

### 5.1 Supported Locales (6 Complete Languages, 100% Key Parity)

| Locale Code | Native Name | Direction (`dir`) | Primary Regulatory & Linguistic Drivers |
| :---: | :--- | :---: | :--- |
| **`en`** | English | `ltr` | Default fallback; US (CCPA/CPRA, COPPA, CAN-SPAM, ADA), UK (UK GDPR/PECR), Canada (PIPEDA), global |
| **`es`** | Español | `ltr` | Spain (LSSI-CE Art. 10, LOPDGDD, GDPR, EAA), Latin America & US Spanish-speaking families |
| **`ca`** | Català | `ltr` | Catalonia / Spain regional official language support |
| **`fr`** | Français | `ltr` | **Mandatory for Quebec Law 25** and France (CNIL, LCEN Art. 6-III, GDPR, EAA) |
| **`de`** | Deutsch | `ltr` | **Mandatory for Germany** (DDG § 5 *Impressum*, *LG München I*, GDPR, BFSG/EAA) |
| **`ar`** | العربية | **`rtl`** | Arabic-speaking families worldwide; full native bidirectional (`dir="rtl"`) layout & keyboard correctness |

### 5.2 Consent-Safe Locale Negotiation & Formatting (`Intl`)

- **Modular Dictionaries:** Static ES modules under `static/js/i18n/locales/` (`en.js`, `es.js`, `ca.js`, `fr.js`, `de.js`, `ar.js`) + engine `static/js/i18n/index.js` with parameter interpolation and `Intl.PluralRules(locale)`. Automated parity tests enforce 100% key coverage across all 6 locales with zero missing keys or untranslated placeholders.
- **Consent-Respecting Resolution Order:**
  1. Active in-memory choice from the header Language Switcher (`#locale-switcher`).
  2. Persisted `localStorage.getItem('apfa_locale')` — **read/written ONLY when `consent.preferences === true`**.
  3. Browser preference (`navigator.languages` / `Accept-Language` matched against `en|es|ca|fr|de|ar`).
  4. Fallback: `'en'`.
  - Switching languages when `preferences` consent is OFF immediately translates the entire UI in-memory with **0 `localStorage` writes**.
- **Document Root Synchronization:** Every locale switch immediately updates `document.documentElement.lang`, `document.documentElement.dir` (`'rtl'` for `ar`, `'ltr'` otherwise), localized `document.title`, and announces the change via `#a11y-live-polite`.
- **Locale-Aware Formatting (`Intl`):**
  - Currency & prices via `Intl.NumberFormat(activeLocale, { style: 'currency', currency: group.currency })` styled with `font-variant-numeric: tabular-nums`.
  - Dates & timestamps via `Intl.DateTimeFormat(activeLocale, { dateStyle: 'medium', timeStyle: 'short' })`.
  - Price/budget inputs accept both `.` and `,` decimal separators cleanly before normalizing to integer cents (`u64`).

### 5.3 Bidirectional (`dir="rtl"`) CSS & Keyboard Engineering

1. **CSS Logical Properties (`base.css`, `layout.css`, `components.css`):** Physical directional rules (`margin-left`/`right`, `padding-left`/`right`, `left`/`right`, `border-left`/`right`, `text-align: left`/`right`) are replaced with CSS logical properties (`margin-inline-start`/`end`, `padding-inline-start`/`end`, `inset-inline-start`/`end`, `border-inline-start`/`end`, `text-align: start`/`end`), ensuring zero horizontal overflow (`scrollWidth <= innerWidth`) in Arabic (`dir="rtl"`) at both `1280px` desktop and `390px` mobile.
2. **Directional Icon Rules:**
   - **Mirror (`transform: scaleX(-1)` under `[dir="rtl"]`)**: directional arrows (`→`, external link `↗`), chevrons, back/next indicators.
   - **Never mirror**: checkmarks (`✓`), Surprise Shield icon, gift box logo, lock icons, warning triangles, clocks, or progress fills whose inline container already flows right-to-left.
3. **RTL Keyboard Tab Navigation (WAI-ARIA Authoring Practices):**
   - In `.workspace-tabs` (`role="tablist"`): under `dir="ltr"`, `ArrowRight` advances and `ArrowLeft` retreats; under `dir="rtl"`, **`ArrowLeft` advances to the next tab (visual left)** and **`ArrowRight` moves to the previous tab (visual right)**. `Home`/`End` jump to the first/last tab in both directions.

---

## 6. Accessibility Conformance Architecture (WCAG 2.2 AA / 2.1 AA-AAA, EAA / EN 301 549, ADA Title III, Section 508)

Building directly on the design foundation in [`UX_EVALUATION.md`](UX_EVALUATION.md), **A Present For All** ships built-in assistive preferences, strict keyboard/focus governance, and EAA conformance disclosures.

### 6.1 Accessibility Settings Toolbar / Dialog (`Alt+A` Shortcut & Header Trigger)

Reachable in 1 click from the top header on both `#auth-view` and the authenticated workspace (`≥44×44px` touch target) or from anywhere via the global keyboard shortcut **`Alt+A`**. Works **in-memory immediately** even when `preferences` consent is denied; persists to `localStorage` (`apfa_a11y`) only when `preferences` consent is granted.

| Control | HTML Attribute on `<html>` | CSS / Behavioral Specification | Standards Satisfied |
| :--- | :--- | :--- | :--- |
| **21:1 AAA High Contrast Mode** | `data-contrast="high"` (also auto-honors `@media (prefers-contrast: more)` unless `data-contrast="standard"` & `forced-colors: active`) | Pure `#FFFFFF` surface, `#000000` ink (**21:1 AAA**), deepened primary CTA `#7A2408` on `#FFFFFF` (`>9.2:1`), deepened semantic accents Sage `#14452B`, Amber `#613400`, Shield `#14264A`, Danger `#801313` (all **≥7:1 WCAG AAA**), crisp `2px solid #000000` interactive borders, high-visibility `3px solid` `:focus-visible` outline with `2px` offset. | WCAG 2.2 / 2.1 1.4.3 (AA), 1.4.6 (AAA), 1.4.11 (Non-text Contrast), 2.4.13 (Focus Appearance), EN 301 549 § 9.1.4.3/11 |
| **Text Scale (`100%` / `115%` / `130%`)** | `data-text-scale="100" \| "115" \| "130"` | Scales root `html` `font-size` (`100%`, `115%`, `130%`). All typography, spacing, and dialog heights use `rem`/`em` and fluid grid rules (`min-width: 0`, `overflow-wrap: anywhere`), guaranteeing zero clipping and `scrollWidth <= innerWidth` at `130%` on `1280px` desktop and `390px` mobile, plus clean 200% browser zoom reflow. | WCAG 2.2 / 2.1 1.4.4 (Resize Text), 1.4.10 (Reflow), EN 301 549 § 9.1.4.4/10 |
| **Reduced Motion** | `data-reduced-motion="true"` (auto-honors `@media (prefers-reduced-motion: reduce)`) | Sets `--duration-fast: 0ms; --duration-base: 0ms;`, disables CSS transitions, smooth scroll, spinner rotation, and budget bar motion. | WCAG 2.2 / 2.1 2.3.3 (Animation from Interactions), EN 301 549 § 9.2.3 |
| **WCAG 1.4.12 Reading Spacing** | `data-reading-spacing="true"` | Enforces WCAG 1.4.12 spacing metrics across body copy, cards, labels, and dialogs: `line-height: 1.65` (`≥1.5×`), paragraph spacing `≥2×`, `letter-spacing: 0.12em` (safely disabled for connected Arabic script under `html[dir="rtl"][data-reading-spacing="true"]` so cursive glyph joining is never broken), `word-spacing: 0.16em`, with flexible container heights so zero text clips or overlaps. | WCAG 2.2 / 2.1 1.4.12 (Text Spacing), EN 301 549 § 9.1.4.12 |

### 6.2 Modal Focus Trap, Chained Restoration, Live Regions & Fitts's Law Targets

- **Strict `<dialog>` Focus Trap & Chained Restoration:** Opening any modal (Add/Edit Person, Add Wish For, Subgroup, Budgets, Admin Controls, Email & Notifications, Safe Group Delete, Privacy/Cookie Settings, Legal Notice, Privacy Policy, Accessibility Settings, Account Delete Confirmation, Deploy to Fly.io) saves `previousFocus` on a stack, moves focus into the dialog, traps `Tab` / `Shift+Tab` strictly among visible focusable controls inside the dialog, closes cleanly on `Escape` or backdrop click, and restores focus deterministically to the exact triggering button (even across nested modal chains).
- **Dual ARIA Live Announcers (`static/index.html`):**
  - `#a11y-live-polite` (`aria-live="polite"`, `aria-atomic="true"`): announces locale switches, accessibility toggles, consent saved, URL fetch completion, claims/unclaims/purchases, email sent, and budget status updates.
  - `#a11y-live-assertive` (`aria-live="assertive"`, `aria-atomic="true"`): announces form validation errors, `409 Conflict` claim collisions, session expiry, and destructive erasure alerts.
- **Landmarks & Skip Link:** Exactly one visible `<main id="main-content">` at any moment, `#skip-link` as the first focusable element jumping straight to `#main-content`, and unbroken `h1 → h2 → h3` heading hierarchy.
- **Fitts's Law Touch Targets (`≥ 44px`) & Non-Color Redundancy:** Every interactive control meets `min-height: 44px; min-width: 44px` (exceeding WCAG 2.2 SC 2.5.8's `24×24px` AA floor and satisfying WCAG 2.2 SC 2.5.5 AAA `44×44px` target size); every status badge pairs color + `aria-hidden="true"` SVG icon + explicit localized text label.
- **Localized Public Accessibility Statement (EAA / EN 301 549):** Reachable in 1 click from the persistent footer in all 6 locales, documenting WCAG 2.2 AA / 2.1 AA-AAA conformance, EN 301 549 alignment, known third-party content scope (user-pasted external retailer links), and direct operator feedback email (`LEGAL_CONTACT_EMAIL`).

---

## 7. Verus Formal Verification Mapping (Theorems 30–37)

All privacy, regulatory, and security-critical state transitions in [`formal/gift_protocol_proofs.rs`](../formal/gift_protocol_proofs.rs) are mechanically verified with **Verus** (zero `admit`, zero `assume`, zero `external_body`, zero `unsafe`).

### 7.1 Regulatory Compliance Theorems (Theorems 30–37)

| Verus Theorem | Statutory / Regulatory Requirement | Formally Verified Invariant / Proof Statement |
| :---: | :--- | :--- |
| **Theorem 30** | **ePrivacy Art. 5(3), GDPR Art. 7, CNIL 180-Day TTL** — Consent Default-Deny & 180-Day TTL Enforcement | Missing or expired (`> 180` days) consent records unconditionally resolve to default-deny (`preferences == false && external_media == false`); saving explicit consent preserves `wf` and enforces the 180-day expiration horizon. |
| **Theorem 31** | **US CCPA / CPRA Global Privacy Control (`Sec-GPC: 1`)** — Unconditional GPC Suppression | Whenever `Sec-GPC: 1` is active, effective consent resolution unconditionally suppresses non-essential categories (`preferences == false && external_media == false && gpc_applied == true`) regardless of previously stored preferences. |
| **Theorem 32** | **US COPPA (16 CFR 312), GDPR Art. 8, Brazil LGPD Art. 14** — Minor Data Minimization | Every well-formed state satisfies `∀ mp: mp.is_minor ==> (mp.parental_consent_attested && !mp.has_email)`. Preserved inductively across every transition and trace, and both `add_managed_person` and `update_managed_person` reject violating minor inputs (`is_minor && (!parental_consent_attested || has_email)`). |
| **Theorem 33** | **GDPR Art. 15(4)** — DSAR Export Surprise-Shield Non-Interference (Even For Unhidden Admins!) | For every wish in `export_user_data(s, actor).my_wishes` (both personal `AccountUser(actor)` wishes and shared `Subgroup(sg)` wishes), `claimed_by.is_none() && !purchased` holds **unconditionally — even if `actor` is a group admin with `admin_reveal_own_claims` enabled in-app**. Two well-formed states differing solely in claim/purchase status on a recipient's wish produce identical DSAR export payloads. |
| **Theorem 34** | **GDPR Art. 15 / 20 & Privacy Isolation** — DSAR Export Strict Owner Isolation | `export_user_data(s, actor)` includes strictly data belonging to `actor` — never exposing another user's private budgets, consent records, email preferences, or isolated email activity logs. |
| **Theorem 35** | **GDPR Art. 17 & CCPA Right to Erasure** — Complete Account Erasure Preserves `wf` & Leaves Zero Residuals | `erase_account(s, u)` removes `u` from `users`, deletes all `u`'s personal `AccountUser(u)` wishes, private budgets, `mail_prefs`, `mail_logs`, and `consents`, releases each solo claim held by `u` in this single-buyer model (`claimed_by == None && !purchased`), removes `u` from `member_ids`/`admin_ids`/`admin_reveal_own_claims`/`member_subgroups`, performs admin-priority creator transfer (co-admin before regular member) or empty-group garbage collection, and preserves global `wf(s')`. |
| **Theorem 36** | **GDPR Art. 17 Multi-Tenant Safety** — Erasure Strictly Isolates Unrelated Groups & Preserves Other Users | Erasing user `u` leaves all unrelated groups, unrelated users' profiles, budgets, consents, email preferences/logs, and other members' claims completely untouched. |
| **Theorem 37** | **GDPR Art. 25 Privacy by Design & Default** — Unified Multi-Country Compliance Trace Induction | For any arbitrary finite trace `actions: Seq<Action>` combining gifting, budgets, safe group deletion (PR #5), Resend email notifications (PR #6), group admin delegation & reveal toggles (PR #7), minor management, consent/GPC updates, and account erasure, `run_trace(init_state(), actions)` unconditionally preserves global `wf` (Surprise Shield, minor minimization, GPC/consent integrity, admin hierarchy, and zero-orphan storage). |

### 7.2 Supporting PR #5, #6, #7 Foundation Theorems (Cross-Reference)

- **PR #5 Safe Group Deletion (Theorems 17–19):** Delete-preview Surprise-Shield non-interference (Theorem 17), strict creator-only delete authorization before confirmation validation (Theorem 18), and zero-orphan cascading wipe preserving `wf` (Theorem 19).
- **PR #6 Resend Email Privacy (Theorems 20–24):** Mail Surprise Shield recipient never notified (Theorem 20), per-user opt-out respected (Theorem 21), isolated activity log non-interference (Theorem 22), self-only shopping list summary (Theorem 23), and zero mail oracle on claimed-wish edit/delete (Theorem 24).
- **PR #7 Group Admins & Surprise Toggle (Theorems 25–29b):** Admin hierarchy, creator protection & atomic reveal revocation on demotion (Theorem 25), non-admin strict blindness (Theorem 26), default-hidden creation/promotion (Theorem 27), unhidden admin isolation & reversibility (Theorem 28), and admin wish management preserving `wf` & recipient blindness (Theorems 29 & 29b).

---

## 8. Concrete Verifiable Acceptance Criteria

These IDs serve as the canonical verification matrix for Rust backend tests, Verus formal proofs, Playwright E2E + `axe-core` suites, and independent privacy/accessibility audits.

### 8.1 Compliance, Privacy & Legal Acceptance Criteria (`COMP-01..15`)

| ID | Criterion Name | Concrete Measurable Verification Method |
| :--- | :--- | :--- |
| **`COMP-01`** | **Zero Third-Party Network Requests Before Consent** | Fresh browser context (no cookies, no `localStorage`) loads `/` and browses landing or signs in: Playwright network listener asserts **0 requests** to any non-same-origin host (0 requests to `fonts.googleapis.com`, `fonts.gstatic.com`, external merchant image hosts, or analytics/CDN domains). |
| **`COMP-02`** | **Zero `localStorage` Writes Before Opt-In** | Fresh browser context loads `/`, switches language, toggles High Contrast, and dismisses banner via `Reject Non-Essential`: `Object.keys(localStorage)` MUST be empty (`length === 0`) and no non-essential cookies are set (`apfa_consent_id` written only after explicit `PUT /api/compliance/consent` by an anonymous visitor). |
| **`COMP-03`** | **Equal-Prominence Banner & 1-Click Reject (CNIL/EDPB)** | On initial visit (without GPC), consent banner renders `Reject Non-Essential`, `Customize`, and `Accept All`. Computed height (`≥44px`), font size, and WCAG contrast ratio of `Reject Non-Essential` MUST equal or exceed `Accept All`; clicking `Reject Non-Essential` dismisses the banner in 1 click via `PUT /api/compliance/consent`, sets `HttpOnly` `apfa_consent_id` (`Max-Age=15552000`, anonymous visitors), and persists `/data/consents/<subject_key>.json`. |
| **`COMP-04`** | **Granular Consent Toggle & Immediate Revocation** | Opting into `preferences` enables `localStorage` persistence (`apfa_active_group_id`, `apfa_active_tab`, `apfa_locale`, `apfa_a11y`) across reload; opting into `external_media` loads cross-origin `<img>` with `referrerpolicy="no-referrer"`. Re-opening `Privacy & Cookies` from the footer and toggling both OFF (`PUT /api/compliance/consent`) immediately purges all four `localStorage` keys and reverts external images to local monograms with zero further external image requests. |
| **`COMP-05`** | **Automatic Global Privacy Control (`Sec-GPC: 1`) Enforcement** | Requesting `/` and `GET`/`PUT /api/compliance/consent` with HTTP header `Sec-GPC: 1` (and/or `navigator.globalPrivacyControl = true`) automatically forces `preferences: false`, `external_media: false`, `gpc_signal_detected: true`, `gpc_applied: true`, suppresses the upsell consent banner, displays a calm `"GPC Honored"` indicator, writes 0 `localStorage` keys, and fires 0 third-party image requests. |
| **`COMP-06`** | **No Google Fonts, Hardened CSP & `Permissions-Policy`** | `static/index.html` contains zero references to `fonts.googleapis.com` or `fonts.gstatic.com`. Production HTTP response headers return `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: https:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'` (adding `http:` to `img-src` ONLY in local dev/test when `ALLOW_PRIVATE_SCRAPE_URLS=true`), plus `Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=(), browsing-topics=()`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY`. |
| **`COMP-07`** | **Consent Audit Trail Without IP/UA PII & 180-Day CNIL TTL** | `PUT /api/compliance/consent` writes `/data/consents/<subject_key>.json` (`0600` perms, atomic write) with `policy_version`, `preferences`, `external_media`, `gpc_applied`, `locale`, `updated_at`, and `expires_at` — containing **zero** raw IP addresses or User-Agent strings. `GET /api/compliance/consent` defaults to deny (`has_choice: false`, `preferences: false`, `external_media: false`) for records older than `CONSENT_TTL_DAYS` (180 days) or mismatched `LEGAL_PRIVACY_POLICY_VERSION`. |
| **`COMP-08`** | **GDPR Art. 15 / 20 Data Export + Unconditional Art. 15(4) Surprise Shield** | Authenticated `GET /api/compliance/export` returns `200 OK` JSON attachment (`apresentforall-data-export.json`, `Cache-Control: no-store`) containing `exported_at`, `policy_version`, `profile`, `consent`, `active_sessions` (sanitized timestamps only, zero opaque session IDs), `mail_preferences`, `mail_activity`, `groups`, `my_wishes`, `my_claims`, `my_budgets`, `created_managed_persons`, and `created_subgroups`. When another user has claimed & purchased both (a) a personal wish and (b) a shared subgroup wish — **even if the requester is a group admin with `reveal_own_claims = true`** — `my_wishes` MUST contain **zero** `claimed_by`, `claimed_at`, or `purchased: true` fields (and zero other users' private budgets). |
| **`COMP-09`** | **GDPR Art. 17 Immediate Account Erasure, Claim Release, Admin-Priority Transfer & Mail Wipe** | Authenticated `DELETE /api/compliance/account` with `{ "confirm": "DELETE MY ACCOUNT" }` (and valid CSRF `Origin`) returns `200 OK` with `{ "erased": AccountErasureResultDto }`, clears `apfa_session` and `apfa_consent_id` cookies (`Max-Age=0`), deletes `/data/users/<uid>.json`, all user `/data/sessions/*.json`, `/data/budgets/*/<uid>.json`, `/data/mail_prefs/<uid>.json`, `/data/mail_logs/<uid>.json`, and linked `/data/consents/*.json`, deletes own personal wishes, removes `uid` from `member_ids`/`admin_ids`/`admin_reveal_own_claims`/`member_subgroups`/`member_contact_emails` (transferring `created_by` to a remaining co-admin before any non-admin, or GC'ing empty groups), and removes `uid` from all purchases under `GroupLock`, preserving other participants and their purchase status. Subsequent `GET /api/me` returns `401 Unauthorized`. |
| **`COMP-10`** | **GDPR Art. 8 / US COPPA Minor Data Minimization** | `POST` or `PUT` on `managed-persons` with `is_minor: true` and `parental_consent_attested: false` returns `400 Bad Request`. `POST` or `PUT` with `is_minor: true` and a non-empty `email` returns `400 Bad Request`. Creating a minor with `is_minor: true`, `parental_consent_attested: true`, `email: null` succeeds and persists `email: null`. Verified inductively by Verus Theorem 32. |
| **`COMP-11`** | **Statutory Legal Notice (Impressum / LSSI-CE / LCEN) Reachability** | Persistent footer on both `#auth-view` and authenticated workspace provides 1-click links to **Legal Notice**, **Privacy Policy**, **Cookie Settings**, and **Accessibility Statement**. `GET /api/compliance/legal-notice` returns operator entity details populated from `LEGAL_OPERATOR_NAME`, `LEGAL_OPERATOR_ADDRESS`, `LEGAL_CONTACT_EMAIL`, `LEGAL_DPO_EMAIL`, `LEGAL_REGISTER_INFO`, `LEGAL_VAT_ID`, `LEGAL_JURISDICTION`, and `LEGAL_PRIVACY_POLICY_VERSION`, plus `hosting_region`, `cookies`, `consent_ttl_days`, `mail_subprocessor_enabled`, `mail_subprocessor_name`, and `mail_retention_max_entries`. |
| **`COMP-12`** | **Strict Cookie Security Flags** | `apfa_session` (`Max-Age=1209600`), `apfa_oauth_state` (`Max-Age=600`), and `apfa_consent_id` (`Max-Age=15552000`) ALL set `HttpOnly; SameSite=Lax; Path=/` (plus `Secure` when `COOKIE_SECURE=true` / HTTPS). |
| **`COMP-13`** | **Automated Retention Pruning (14-Day Sessions & 180-Day Consents)** | `run_storage_maintenance` prunes expired `/data/sessions/*.json` (`>14d`), expired `/data/consents/*.json` (`>180d` CNIL TTL), and stale `.tmp-*.json` across all 8 plain-file collections on startup and every 6 hours, verified by deterministic clock tests. |
| **`COMP-14`** | **Cross-Border & Sub-Processor Transparency (Google, Optional Resend, Fly.io)** | Privacy Policy UI dynamically displays `hosting_region` (`FLY_REGION` or `"Self-hosted local server"`), discloses Google LLC (user-initiated OAuth 2.0 sign-in), dynamically discloses Resend Inc. when `mail_subprocessor_enabled` is `true` (and confirms disabled otherwise), affirms zero ad/font/analytics processors, and discloses Fly Volume 5-day rolling snapshot retention. |
| **`COMP-15`** | **Unconfigured Operator Warning & Toolkit Disclaimer** | When default placeholder `LEGAL_OPERATOR_NAME`, `LEGAL_OPERATOR_ADDRESS`, or `LEGAL_CONTACT_EMAIL` is unchanged (fresh self-host or default `fly.toml`), `GET /api/compliance/legal-notice` returns `operator_configured: false` and the Legal Notice modal displays a clear configuration reminder so operators cannot inadvertently launch publicly with placeholder entity metadata. |

### 8.2 Internationalization & RTL Acceptance Criteria (`I18N-01..06`)

| ID | Criterion Name | Concrete Measurable Verification Method |
| :--- | :--- | :--- |
| **`I18N-01`** | **6-Locale Complete Key Parity** | Automated test asserts `es`, `ca`, `fr`, `de`, and `ar` dictionaries contain 100% of keys in `en` with non-empty localized strings across landing page, all workspace tabs, email/admin/delete modals, consent banner, legal notices, accessibility settings, and error messages. |
| **`I18N-02`** | **Consent-Free In-Memory Locale Switching** | Switching locales via `#locale-switcher` when `preferences` consent is OFF immediately updates visible UI copy, `<html lang="...">`, `<html dir="...">`, and `document.title` while performing **0 `localStorage` writes**. When `preferences` consent is ON, `apfa_locale` persists across reload. |
| **`I18N-03`** | **Locale-Aware `Intl` Currency & Date Formatting** | Gift prices, budget limits, committed/purchased totals, and consent/claim/mail timestamps render via `Intl.NumberFormat` and `Intl.DateTimeFormat` matching the active locale (`en`, `es`, `ca`, `fr`, `de`, `ar`) and active circle currency. |
| **`I18N-04`** | **Arabic RTL (`dir="rtl"`) Layout & Zero Overflow** | Selecting `ar` sets `<html lang="ar" dir="rtl">`. Across landing view and all workspace tabs at both `1280×800` desktop and `390×844` mobile, `document.documentElement.scrollWidth <= window.innerWidth` (zero horizontal overflow) and layout containers mirror cleanly via CSS logical properties. |
| **`I18N-05`** | **RTL Keyboard Tab Arrow Reversal** | In `ar` (`dir="rtl"`), focusing Tab 1 (`My Wishlist`) in `.workspace-tabs` and pressing `ArrowLeft` activates Tab 2 (`Group Wishlists`), while `ArrowRight` moves backward; in `ltr` locales (`en`/`es`/`ca`/`fr`/`de`), `ArrowRight` advances and `ArrowLeft` retreats. `Home`/`End` jump to first/last tab in both directions. |
| **`I18N-06`** | **Quebec Law 25 (`fr`) & German DDG (`de`) Statutory Copy Completeness** | Selecting `fr` renders complete French legal notice (*Mentions légales*), privacy notice (*Politique de confidentialité*), Privacy Officer (*Responsable de la protection des renseignements personnels*), and consent banner; selecting `de` renders complete German *Impressum* (DDG § 5), *Datenschutzerklärung*, and consent banner. |

### 8.3 Accessibility Acceptance Criteria (`A11Y-01..10`)

| ID | Criterion Name | Concrete Measurable Verification Method |
| :--- | :--- | :--- |
| **`A11Y-01`** | **21:1 AAA High Contrast Mode (`prefers-contrast: more`)** | Activating High Contrast sets `data-contrast="high"` on `<html>`; automated contrast audit verifies primary text achieves `21:1` (`#000000` on `#FFFFFF`) and secondary labels, buttons, badges, and focus rings achieve `≥7:1` AAA contrast (and `≥4.5:1` for UI borders). |
| **`A11Y-02`** | **Text Scale `100%` / `115%` / `130%` Zero Reflow Breakage** | Switching Text Scale to `115%` and `130%` sets `data-text-scale="115"` / `"130"` on `<html>` and scales computed root `font-size` (`18.4px` / `20.8px` from `16px` base) while preserving `scrollWidth <= innerWidth` and zero clipped text on both `1280px` desktop and `390px` mobile across all tabs and modals. |
| **`A11Y-03`** | **Reduced Motion Honored (Toggle + OS Preference)** | Enabling Reduced Motion (`data-reduced-motion="true"`) or emulating `prefers-reduced-motion: reduce` sets computed transition/animation durations to `0s` on tabs, progress bars, modals, and toasts. |
| **`A11Y-04`** | **WCAG 1.4.12 Reading Spacing Mode** | Enabling Reading Spacing (`data-reading-spacing="true"`) enforces computed `line-height >= 1.5 * fontSize`, `letter-spacing >= 0.12em` (for LTR scripts, safely preserved for Arabic cursive joining under `[dir="rtl"][data-reading-spacing="true"]`), and `word-spacing >= 0.16em` with zero text clipping or overlapping controls. |
| **`A11Y-05`** | **Strict Modal Focus Trap & Chained Restoration** | Opening any `<dialog>` moves focus inside the modal; repeated `Tab` and `Shift+Tab` cycle strictly within the modal's focusable controls; pressing `Escape` closes the modal and returns `document.activeElement` to the exact triggering button. |
| **`A11Y-06`** | **Dual Live Screen-Reader Announcements** | Consent save, locale change, accessibility toggle, gift claim/unclaim, purchase toggle, and validation errors populate `#a11y-live-polite` or `#a11y-live-assertive` with localized human-readable announcements. |
| **`A11Y-07`** | **Single Active `<main>`, Skip Link & Unbroken Heading Tree** | At any point (landing or authenticated), exactly one visible `<main id="main-content">` exists, `#skip-link` is the first focusable element moving focus to `#main-content`, and visible headings follow `h1 → h2 → h3` without skipped levels. |
| **`A11Y-08`** | **100% Keyboard-Only Task Completion & `Alt+A` Shortcut** | Pressing `Alt+A` opens Accessibility Settings from anywhere; the full user journey (dismiss consent banner → navigate tabs → create wish → claim gift → configure budget → open Legal/Privacy modal → export data) completes via keyboard only (`Tab`, `Shift+Tab`, `Enter`, `Space`, `Arrow*`, `Escape`) with visible `:focus-visible` indicators. |
| **`A11Y-09`** | **Fitts's Law Touch Targets (`≥44px`) & Non-Color Redundancy** | Every interactive control (buttons, tabs, consent CTAs, language/a11y triggers, checkboxes) measures `≥44px` height/hit-area on mobile (`390px`), and every status indicator pairs color with an icon and explicit localized text label. |
| **`A11Y-10`** | **Zero Critical/Serious Automated Accessibility Violations** | Playwright + `axe-core` scan (tags `wcag2a`, `wcag2aa`, `wcag21aa`, `wcag22aa`) across Landing, all Workspace Tabs, Consent Banner, Cookie Preferences, Legal Notice, Accessibility Settings, High Contrast mode, and Arabic RTL mode reports **0 critical** and **0 serious** violations. |

---

## 9. Operator Deployment & Production Compliance Checklist

Because **A Present For All** is self-hosted (e.g., via [`DEPLOY_FLY.md`](DEPLOY_FLY.md) or any Docker/Linux host), **each deploying operator is the legal Data Controller** for their instance. Before inviting real users in production, operators MUST replace the placeholder defaults in [`fly.toml`](../fly.toml) with their real entity details.

### 9.1 Operator Legal Identity Environment Variables (`AppConfig`)

| Environment Variable | Required for Prod? | Example Value | Statutory Purpose |
| :--- | :---: | :--- | :--- |
| `LEGAL_OPERATOR_NAME` | **Yes** | `Rivera Family Circle (Jane Rivera)` or `Acme Gift Labs GmbH` | Controller name for GDPR Art. 13(1)(a), German DDG § 5 *Impressum*, Spanish LSSI-CE Art. 10, French LCEN Art. 6-III, CCPA, LGPD, APPI. |
| `LEGAL_OPERATOR_ADDRESS` | **Yes** *(mandatory in DE/ES/FR/EU)* | `Musterstraße 12, 10115 Berlin, Germany` | Summonable postal address (*ladungsfähige Anschrift* under DDG § 5 / LSSI-CE / LCEN). |
| `LEGAL_CONTACT_EMAIL` | **Yes** | `privacy@gifts.example.com` | Rapid electronic contact (DDG § 5, LSSI-CE, EAA/ADA Accessibility feedback channel, DSAR fallback). |
| `LEGAL_DPO_EMAIL` | **Recommended** *(mandatory where required: Quebec Law 25, LGPD Art. 41, GDPR Art. 37)* | `dpo@gifts.example.com` *(falls back to `LEGAL_CONTACT_EMAIL` when empty)* | Data Protection Officer / Quebec Privacy Officer / Brazil *Encarregado* contact. |
| `LEGAL_JURISDICTION` | **Yes** | `European Union (Germany)` or `United States (California)` or `Canada (Quebec)` | Discloses governing jurisdiction and competent supervisory authority context in Legal Notice & Privacy Policy. |
| `LEGAL_PRIVACY_POLICY_VERSION` | **Yes** *(default `2026-12-10`)* | `2026-12-10` | Active policy version tag; incrementing this value invalidates stale consents and triggers fresh re-consent automatically. |
| `LEGAL_REGISTER_INFO` | **Optional** *(commercial DE/EU)* | `Amtsgericht Charlottenburg HRB 12345` | Commercial register court/number (*Handelsregister* / *Registro Mercantil* under DDG § 5 / LSSI-CE Art. 10). |
| `LEGAL_VAT_ID` | **Optional** *(commercial DE/EU)* | `DE123456789` | Commercial VAT identification number (*USt-IdNr.* / NIF under DDG § 5 / LSSI-CE). |

**Staging Legal Metadata on Fly.io (matching [`DEPLOY_FLY.md`](DEPLOY_FLY.md)):**
- **GitHub Actions (recommended):** Configure the `LEGAL_*` values (with a single-line, comma-separated `LEGAL_OPERATOR_ADDRESS`) as **Repository Variables** (or **Secrets**; Repository Variables take precedence) under **Settings → Secrets and variables → Actions → Variables**. [`.github/workflows/fly-deploy.yml`](../.github/workflows/fly-deploy.yml) forwards them to `./scripts/deploy_fly.sh`, which renders them into `fly.toml [env]`.
- **Manual `flyctl` CLI:** Edit `[env]` in [`fly.toml`](../fly.toml), pass `LEGAL_*` env vars to `./scripts/deploy_fly.sh`, or stage via `fly secrets import` (note that Fly Secrets override `fly.toml [env]`, so run `fly secrets unset LEGAL_OPERATOR_NAME ... --app <your-app-name>` if migrating from `fly secrets import` to GitHub Repository Variables):
```bash
fly secrets import --app my-family-presents --stage <<'EOF'
LEGAL_OPERATOR_NAME=Jane Rivera
LEGAL_OPERATOR_ADDRESS=Calle Mayor 12, 28013 Madrid, Spain
LEGAL_CONTACT_EMAIL=privacy@rivera-gifts.example
LEGAL_DPO_EMAIL=dpo@rivera-gifts.example
LEGAL_JURISDICTION=European Union (Spain — GDPR, LOPDGDD, LSSI-CE, EAA)
LEGAL_PRIVACY_POLICY_VERSION=2026-12-10
EOF
```
> Keep `GOOGLE_CLIENT_SECRET` and optional `RESEND_API_KEY` strictly in GitHub **Actions secrets** / `fly secrets` (never Repository Variables or `fly.toml`).

### 9.2 Regional Data Residency on Fly.io

Pin `--region` at initial volume creation (`apfa_data` is single-region NVMe) to align with your users' primary jurisdiction:

| Target Region / Law | Recommended Fly.io Region Code(s) | Residency Benefit |
| :--- | :--- | :--- |
| **EU / EEA (GDPR, DE, ES, FR)** | `fra` (Frankfurt), `ams` (Amsterdam), `mad` (Madrid), `cdg` (Paris) | Keeps all plain-file JSON state (`/data`) inside the EEA. |
| **United Kingdom (UK GDPR)** | `lhr` (London) | Keeps all plain-file JSON state inside the UK. |
| **Canada / Quebec (PIPEDA / Law 25)** | `yul` (Montréal), `yyz` (Toronto) | Keeps state in Canada/Quebec (minimizes Law 25 cross-border PIA friction). |
| **United States (CCPA / COPPA)** | `iad` (Virginia), `sjc` (San Jose), `ord` (Chicago) | Domestic US storage with low latency. |
| **Brazil (LGPD)** | `gru` (São Paulo) | Domestic Brazil residency. |
| **Japan (APPI)** | `nrt` (Tokyo) | Domestic Japan residency. |

### 9.3 Pre-Launch Operator Sign-Off Checklist

- [ ] **Real Legal Entity Configured:** Replace default placeholders in `LEGAL_OPERATOR_NAME`, `LEGAL_OPERATOR_ADDRESS`, `LEGAL_CONTACT_EMAIL`, `LEGAL_DPO_EMAIL`, `LEGAL_JURISDICTION`, and `LEGAL_PRIVACY_POLICY_VERSION`; verify `GET /api/compliance/legal-notice` returns `"operator_configured": true` and displays accurate details across all 6 locales.
- [ ] **HTTPS & Secure Cookies Verified:** Confirm `force_https = true`, `COOKIE_SECURE = "true"`, and `Strict-Transport-Security` header is present on responses.
- [ ] **Zero Third-Party Requests Verified:** Open DevTools Network tab in a fresh private window on `https://<your-app>.fly.dev` and confirm **0 external network requests** (no Google Fonts, no external images) before accepting cookies.
- [ ] **Google OAuth Consent Screen Aligned:** Configure your live homepage and privacy notice URL in Google Cloud Console ([`GOOGLE_CLOUD_SETUP.md`](GOOGLE_CLOUD_SETUP.md)) using only `openid`, `email`, and `profile` scopes.
- [ ] **Optional Resend Email Sub-Processor Aligned:** If enabling Resend (`RESEND_API_KEY` set per [`EMAIL_RESEND_SETUP.md`](EMAIL_RESEND_SETUP.md)), verify your SPF/DKIM sending domain (`MAIL_FROM`), confirm Resend appears in `GET /api/compliance/legal-notice` (`mail_subprocessor_enabled: true`), and verify `DELETE /api/compliance/account` wipes `mail_prefs/` and `mail_logs/`.
- [ ] **Backup & Erasure Retention Aligned:** Acknowledge Fly.io's 5-day automatic volume snapshot window in your Privacy Notice; if creating manual `tar.gz` backups ([`DEPLOY_FLY.md`](DEPLOY_FLY.md)), encrypt archives at rest (`umask 077`) and rotate them on a documented schedule (e.g., ≤30 days) so erased accounts do not linger indefinitely in offsite backups.
- [ ] **Qualified Legal Counsel Review (Public / Commercial Deployments):** If operating publicly or commercially rather than strictly within a personal/household circle (GDPR Art. 2(2)(c)), have qualified counsel verify local *Impressum* registration numbers (`LEGAL_REGISTER_INFO` / `LEGAL_VAT_ID`), Data Processing Agreements with Fly.io, Google, and optional Resend, and local accessibility reporting requirements.
