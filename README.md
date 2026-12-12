# A Present For All

[![Deploy to Fly.io](static/assets/deploy-to-fly.svg)](https://github.com/jmcarbo/apresentforall/actions/workflows/fly-deploy.yml)

A warm, privacy-preserving gift coordination web app built in **Rust** with **Hexagonal Architecture**, **plain-file disk persistence**, **Google OAuth2 (Authorization Code + PKCE S256)**, **automatic URL metadata extraction**, **Verus formal verification**, and **Playwright E2E + UI/UX visual proofs**.

## Core Promise

- **Add a wish from a link.** Paste a store URL or drag a linked product photo into **Product link**. Review the suggested name, description, price and image before saving.
- **Strict Recipient Blindness ("Surprise Shield")**: A person **never** sees who will buy their presents—or even whether a present has been claimed or purchased. Buyer/claim fields are omitted at the type level (`RecipientPresentView` / `RecipientPresentDto`), and self-claim/unclaim/purchase attempts fail with identical `403` responses before inspecting claim state (zero error-oracle leakage).
- **Group Coordination (No Double-Buying)**: Everyone else in the group sees exactly which presents are available and who has claimed each present, preventing duplicate purchases.
- **Presents I'm Buying**: Each member gets a private shopping checklist of all gifts they have committed to buy for others, with one-click purchase tracking and claim release.

## Buying a wish together

In **Group Wishlists**, choose **Start group buy** on an available wish. Other members can use **Join group buy** to share the cost. **I'll buy this** still reserves a gift for one buyer.

- The first buyer places the order. Everyone who joins sees the gift in **Shopping**, but only the lead buyer can mark it purchased or undo the purchase. Use **Refresh** in either tab to see changes made by others.
- The app splits the listed price evenly. Any extra cents go to the earliest buyers in turn. For example, two people sharing €94.99 budget €47.50 and €47.49. Unpriced wishes can be shared too. Buyers arrange payment outside the app.
- Before purchase, any participant can leave the group buy. The next buyer takes over if the lead leaves. When the last buyer leaves, the wish becomes available. A purchased group buy stays closed until the lead undoes the purchase.
- Moving a wish to another recipient clears the reservation for everyone. Editing its price recalculates shares. Recipients never receive the buyer list. The existing admin reveal setting still shows only the lead and purchase status.

[Start or join on desktop](proofs/shared_purchase_desktop.png) · [A contributor’s share on mobile](proofs/shared_purchase_mobile.png) · [The completed purchase](proofs/shared_purchase_purchased.png)

### API

Under `/api/groups/{group_id}/presents/{present_id}`, use `POST /share` to start or `POST /join` to join. Both accept the same expected recipient parameters as `POST /claim`. Use `DELETE /claim` to leave and `POST /purchase` to update purchase status. Each action applies to the signed-in user.

On group wishlists and shopping lists, `shared_purchase` contains `buyers` in joining order (each with `id`, `name`, and `share_cents`), `is_lead`, and `my_share_cents`. The top-level price remains the full gift price. On group wishlists, `claimed_by_id` identifies the lead and `claimed_by_me` includes contributors. Solo and unclaimed wishes omit `shared_purchase`. Existing files without `co_buyers` require no migration.

## Product links and photos

The app looks for the selected product and variant in JSON-LD, Schema.org microdata, embedded product catalogs, social cards and the product gallery. It preserves variant selectors and image query strings. In this [offline example](proofs/wish_autofill.png), the selected variant supplies both the price and the photo. A price in a different currency stays out of the circle's price field.

When a store declines a lookup, times out or returns a verification page, the app checks for an exact match in a small public catalog. A match can fill missing fields, including the photo, and the form shows when the listing was checked. The price is offered on that UTC date and the next six days. After that, the photo and product details remain available. Existing prices, photos and notes stay intact. To [recover a missing photo on a saved wish](proofs/wish_catalog_recovery.png), open **Edit**, choose **Fetch Details**, review the suggestions and save.

Without a matching listing, a recognizable product path can still supply an editable name and reference. The [warning](proofs/wish_dialog_warning.png) flags those suggestions for review. A link alone cannot supply an undisclosed price or image URL.

- Drag a linked store photo into **Product link** or paste a copied link that includes a single web image. The store's selected photo takes priority when available. See [photo recovery after an HTTP 403](proofs/wish_photo_recovery.png).
- For an existing wish, paste a web photo into **Image URL**. If the browser copies only image pixels, use **Copy image address** on the store page and paste that address instead.
- External photos load only after you enable store previews. Saving keeps the URL. The store can change or expire that URL later.

### Maintaining public listings

The server reads [`static/product-catalog.json`](static/product-catalog.json) once at startup. To cover another store, add a verified HTTPS product URL, name, description, direct photo URL and `checked_on` date, then restart the server. An `offer` in integer cents and a supported currency is optional. Only update the date after checking the listing again. The entire file is public. Keep personal notes, account links, access tokens and tracking parameters out of it.

Matching ignores recognized UTM tracking pairs and preserves product selectors, fragments and other query data. A mobile path can have one explicit `alias` on the same origin with the same query and fragment. Ambiguous matches are ignored. A missing, malformed or oversized file (over 512 KiB) disables the catalog without preventing live extraction. The app never copies wish data into the catalog or requests another page after a denial.

### ASICS apparel links

Paste the [ASICS Core Jacket in size M](https://www.asics.com/es/en-es/asics-core-jacket/p/2012D180-001.html?size=M) into a wish. The selected size appears first in the description and stays in the saved link. This [autofill example](proofs/asics_autofill.png) uses a replay of the product page. The preview and [saved wish](proofs/asics_saved_wish.png) display the store photo once you allow external images.

If the store times out, denies access or serves an empty page, the app offers an [editable draft](proofs/asics_link_only.png) for recognized apparel links. Review the suggested name, size and style code before saving. The app leaves the price and image fields empty.

### Origins EU product links

Paste a mobile product link into a wish. The app keeps the selected SKU when Origins redirects to the same product on its desktop site. Check the [autofill and saved wish](proofs/origins_autofill.png) for an example.

If the store times out, denies access or serves an empty page, the app can suggest a [draft from the link](proofs/origins_mocked_link_only.png) for recognized product paths with a numeric `#/sku/…` selector. The warning asks you to review the suggested name and SKU. The app never infers a price or photo from the link.

## Family photos

In **People & Families**, select the camera on a family card to add, change, or remove its photo. Any member of the circle can edit the family and see the photo. Without a usable photo, the card stacks the avatars or initials of everyone assigned to the family, including people without logins and pending invitees. Empty families keep the house icon.

The browser crops and resizes uploads to 256 × 256 pixels. API clients can send PNG, JPEG, or WebP bytes (up to 512 KiB) with `PUT /api/groups/{group_id}/subgroups/{subgroup_id}/avatar`. Use `DELETE` on the same path to restore the stack. Circle exports omit photos. Merging preserves photos on matching families, and wiping removes them.

[Desktop example](proofs/family_photo_desktop.png) · [Photo editor](proofs/family_photo_editor.png) · [Mobile after removal](proofs/family_photo_restored.png) · [Large family in Arabic](proofs/family_photo_rtl.png)

## Changing a wish recipient

Choose **Edit** on a wish you manage and select a new recipient. Moving the wish releases any claim and clears its purchase status. Editing other details keeps the claim intact.

The web app sends the recipient shown on the card as `expected_target_kind` and `expected_target_id` query parameters when editing, deleting or claiming a wish. If the recipient has changed, an otherwise authorized request returns HTTP 409 without applying the action. Refresh and review the new recipient before retrying. API clients can omit both parameters to act on the current recipient.

## Architecture (Hexagonal / Ports & Adapters, SOLID & CLEAN)

```text
src/
├── domain/                   # Pure business entities, IDs, errors, privacy projections, transition rules
│                             # (ZERO dependencies on Axum, Tokio, Reqwest, Scraper, or std::fs)
├── application/              # Interface-segregated outbound ports & cohesive use-case services
│   ├── ports.rs              # User/Group/Present/Session/OAuthState repos, OAuthGateway, UrlMetadataFetcher, Clock, IdGenerator
│   ├── auth_service.rs       # Google OAuth2 + PKCE S256 + CSRF state + session lifecycle
│   ├── group_service.rs      # Gift circles, invite codes, member hydration
│   ├── present_service.rs    # Blind recipient wishlists, group wishlists, buying list, atomic claim/unclaim/purchase
│   └── metadata_service.rs   # URL metadata extraction orchestration
├── adapters/
│   ├── inbound/http/         # Thin Axum handlers, strict DTOs, CSRF & security headers middleware, static asset serving
│   └── outbound/
│       ├── fs/               # Human-readable plain JSON files with atomic temp+fsync+rename, 0700/0600 Unix perms, RwLock
│       ├── oauth/google.rs   # Standard Google OAuth2 Authorization Code + PKCE (S256) + UserInfo
│       ├── scraper/          # DNS-rebinding-proof SSRF-safe HTML/OG/JSON-LD metadata extractor
│       └── system.rs         # UUID/token/invite-code generator & system clock
├── config.rs                 # Environment configuration
└── main.rs                   # Composition root (Dependency Injection)

static/                       # Vanilla HTML5, modular CSS3 (4pt/8pt grid, WCAG AA/AAA), XSS-safe ES6 JS (zero innerHTML)
formal/                       # Verus specifications, proofs and executable refinement
tests/                        # Rust unit/integration/concurrency/SSRF/API tests + Playwright E2E & visual proof suite
proofs/                       # Recorded HD MP4/WebM walkthrough videos, screenshots, and annotated UI/UX proof plates
```

## Plain-File Disk Storage Layout

Application records are stored as pretty-printed JSON and uploaded images as separate files under `DATA_DIR` (default `./data`):

```text
data/
├── users/<user_id>.json
├── groups/<group_id>.json
├── avatars/<avatar_id>.<extension>   # Sanitized PNG, JPEG or WebP
├── presents/<present_id>.json
├── sessions/<session_id>.json
├── budgets/<group_id>/<user_id>.json
├── mail_outbox/<activity_id>.json    # Pending grouped notification
├── mail_prefs/<user_id>.json
├── mail_logs/<user_id>.json          # Bounded 100-entry ring buffer per user
└── consents/<subject_key>.json       # 180-day CNIL TTL consent audit records (user:<uid> or anon:<apfa_consent_id>)
```

Writes use atomic temporary-file creation (`0600` on Unix) + `fsync` + `rename` + parent-directory `fsync`, serialized with async read-write locks so concurrent requests can never double-claim a present.

## Running the App

### Production (Real Google OAuth2)

```bash
export GOOGLE_CLIENT_ID="your-google-client-id.apps.googleusercontent.com"
export GOOGLE_CLIENT_SECRET="your-google-client-secret"
export GOOGLE_REDIRECT_URI="https://your-domain.example/auth/google/callback"
export COOKIE_SECURE="true"
export DATA_DIR="./data"
export STATIC_DIR="./static"

cargo run --release
```

Default Google OAuth2 endpoints (`GOOGLE_AUTH_URL`, `GOOGLE_TOKEN_URL`, `GOOGLE_USERINFO_URL`) automatically target Google's production OAuth 2.0 endpoints and can be overridden via environment variables for local or E2E testing.

Need to create your Google Cloud project and OAuth 2.0 credentials from scratch? Follow the step-by-step guide in [`docs/GOOGLE_CLOUD_SETUP.md`](docs/GOOGLE_CLOUD_SETUP.md) (covers local dev, Docker, Fly.io, and custom-domain reverse proxies).

## Deploy to Fly.io

[![Deploy to Fly.io](static/assets/deploy-to-fly.svg)](https://github.com/jmcarbo/apresentforall/actions/workflows/fly-deploy.yml)

Deploy **A Present For All** to Fly.io as an HTTPS-enforced, single-machine (`--ha=false`) container backed by a persistent Fly Volume (`apfa_data` mounted at `/data`) for plain-file JSON storage:

- **1-Click GitHub Actions Deploy**: Add `FLY_API_TOKEN`, `GOOGLE_CLIENT_ID`, and `GOOGLE_CLIENT_SECRET` (plus optional `RESEND_API_KEY`) to your repository's **Actions secrets**—and optionally set `MAIL_FROM`, `MAIL_REPLY_TO`, `APP_PUBLIC_URL`, and `LEGAL_*` as **Repository Variables** (or Secrets)—then click the **Deploy to Fly.io** button above (or trigger **Actions → Deploy to Fly.io**) to choose your `app_name`, `region`, and `volume_size_gb` (supports a safe `dry_run` preview).
- **Local CLI Deploy**: Run the idempotent deployment script directly (prefer `IFS= read -rs` or a `chmod 600` env file to keep secrets out of shell history):
  ```bash
  export GOOGLE_CLIENT_ID="your-client-id.apps.googleusercontent.com"
  printf 'FLY_API_TOKEN: ' && IFS= read -rs FLY_API_TOKEN && printf '\n'
  printf 'GOOGLE_CLIENT_SECRET: ' && IFS= read -rs GOOGLE_CLIENT_SECRET && printf '\n'
  export FLY_API_TOKEN GOOGLE_CLIENT_SECRET

  ./scripts/deploy_fly.sh --app your-app-name --region iad --dry-run
  ./scripts/deploy_fly.sh --app your-app-name --region iad
  unset FLY_API_TOKEN GOOGLE_CLIENT_SECRET
  ```
- **Google OAuth2 Callback**: Register `https://<your-app-name>.fly.dev/auth/google/callback` as an **Authorized redirect URI** (and optionally `https://<your-app-name>.fly.dev` as an **Authorized JavaScript origin**) in Google Cloud Console (see [`docs/GOOGLE_CLOUD_SETUP.md`](docs/GOOGLE_CLOUD_SETUP.md)).

### Small Persistent Disk Budget & Footprint

- **Minimal volume + strict cap**: Uses Fly.io's smallest **1 GB** persistent volume (`~$0.15/month`, covered within Fly's `$5/mo` Free allowance with a card on file) with a conservative **2 GB** max auto-extend ceiling (`auto_extend_size_threshold = 90`, `auto_extend_size_limit = "2gb"`), since Fly Volumes cannot be shrunk.
- **Tiny actual disk usage (< 1 MB for typical circles)**: ~500 bytes per plain JSON file, product images are linked by URL (never stored on disk), expired sessions and stale temp files are pruned automatically on startup and every 6 hours, and built-in domain quotas bound growth (`500` presents/group, `100` members/group, `50` groups/user).
- **Lean runtime**: Runs on a `256mb` `shared-cpu-1x` Fly Machine (~15 MB RSS for the stripped `7.7 MB` Rust binary, `153 MB` container image) with `auto_stop_machines = "stop"` so idle compute scales to zero.

See the complete guides in [`docs/GOOGLE_CLOUD_SETUP.md`](docs/GOOGLE_CLOUD_SETUP.md) (step-by-step Google Cloud & OAuth 2.0 setup), [`docs/DEPLOY_FLY.md`](docs/DEPLOY_FLY.md) (Fly.io token setup, persistent volume architecture, `LEGAL_*` operator config, and backup/restore commands), [`docs/POST_QUANTUM_ENCRYPTION.md`](docs/POST_QUANTUM_ENCRYPTION.md) (NIST FIPS 203 ML-KEM-768 + X25519 X-Wing storage encryption, per-group key isolation & crypto-shredding, outbound PQ TLS 1.3, and `apfa_pqc_tool`), [`docs/EMAIL_RESEND_SETUP.md`](docs/EMAIL_RESEND_SETUP.md) (optional Resend email notifications), and [`docs/COMPLIANCE_AND_ACCESSIBILITY.md`](docs/COMPLIANCE_AND_ACCESSIBILITY.md) (multi-country privacy compliance, 6-locale i18n/RTL, WCAG 2.2 AA / EAA accessibility, and Verus Theorems 30–37).

## Optional post-quantum encryption

The server can encrypt all ten collections with X-Wing (ML-KEM-768 and X25519), HKDF-SHA256 and XChaCha20-Poly1305. Each circle has its own key for groups, presents and budgets. Deleting a circle removes its live key. **Backups containing the old keyring can still be decrypted with the matching master key.**

Google OAuth and Resend offer hybrid TLS 1.3 with classical fallback. Users can also download encrypted personal exports and decrypt them offline with `apfa_pqc_tool`.

Read the [setup, migration and recovery guide](docs/POST_QUANTUM_ENCRYPTION.md) before enabling storage encryption. For an existing volume, back up the data and keys, migrate once in `pq-hybrid` on a trusted volume and verify completion before switching to `pq-hybrid-strict`.

## Third-Party Email (Resend — Optional)

Transactional email notifications (circle invites, shopping list summaries, wishlist reminders, and Surprise-Shield-protected wishlist/coordination/lifecycle updates with per-user preferences) are **100% opt-in** via [Resend](https://resend.com). Leave `RESEND_API_KEY` unset to run without email.

By default, the app groups new wishes, member joins and released claims for five minutes per recipient, circle and event type. In **Mail**, you can also group buyer alerts or send every update separately. See [email grouping and delivery limits](docs/EMAIL_RESEND_SETUP.md#email-grouping).

| Optional Environment Variable | Purpose |
| --- | --- |
| `RESEND_API_KEY` | Scoped Resend **Sending access** API key (enables email delivery when set) |
| `MAIL_PROVIDER` | Optional explicit override: `resend` or `disabled` (defaults to auto-detect from `RESEND_API_KEY`) |
| `MAIL_FROM` | Verified sender address, e.g. `A Present For All <gifts@yourdomain.com>` (omitting it defaults to `A Present For All <onboarding@resend.dev>` sandbox mode) |
| `MAIL_REPLY_TO` | Optional `Reply-To` address for recipient replies |
| `APP_PUBLIC_URL` | Optional public base URL for email links (omitted unless set so the app derives it from `GOOGLE_REDIRECT_URI` with fallback to `FLY_APP_NAME`) |
| `RESEND_API_BASE_URL` | Optional HTTPS Resend API endpoint override (e.g., regional Resend endpoint) |

Both `./scripts/deploy_fly.sh` (via stdin `flyctl secrets import --stage` / `fly.toml [env]`) and `.github/workflows/fly-deploy.yml` (`RESEND_API_KEY` via **Actions secrets** only; `MAIL_FROM`, `MAIL_REPLY_TO`, and `APP_PUBLIC_URL` via **Repository Variables** or **Actions secrets**, with Variables taking precedence) forward email configuration automatically when set and omit unset values cleanly. Follow the complete setup walkthrough—including SPF/DKIM domain verification, least-privilege API keys, and all 9 Surprise-Shield email capabilities—in [`docs/EMAIL_RESEND_SETUP.md`](docs/EMAIL_RESEND_SETUP.md).

## Internationalization (6 Locales + Arabic RTL), Multi-Country Compliance & Accessibility

- **6-Locale i18n & Native Arabic RTL**: Full 100% key-parity translations in **English (`en`)**, **Español (`es`)**, **Català (`ca`)**, **Français (`fr`)**, **Deutsch (`de`)**, and **العربية (`ar`, native `dir="rtl"`)** using CSS logical properties, locale-aware `Intl` currency/date formatting, consent-free in-memory locale switching, and RTL-reversed WAI-ARIA tab arrow navigation.
- **Multi-Country Privacy & Cookie Controls**: Engineered for EU/EEA GDPR & ePrivacy, UK GDPR/PECR, German DDG § 5 *Impressum* & *LG München I* (zero external Google Fonts CDN), Spanish LSSI-CE, French LCEN / CNIL (equal-prominence 1-click reject banner & 180-day consent TTL via `HttpOnly` `apfa_consent_id` + `/data/consents/<subject_key>.json`), US CCPA/CPRA + automatic **Global Privacy Control (`Sec-GPC: 1`)**, US COPPA / GDPR Art. 8 minor data minimization (`parental_consent_attested` + zero email), CAN-SPAM, Brazil LGPD, Canada PIPEDA / Quebec Law 25, and Japan APPI. Includes self-service GDPR Art. 15/20 JSON export (`GET /api/compliance/export`, preserving Art. 15(4) Surprise Shield buyer-blindness even for reveal-toggled group admins) and immediate GDPR Art. 17 account erasure (`DELETE /api/compliance/account`, releasing claims, transferring circle ownership with admin priority, removing pending notification references, and wiping `mail_prefs/`, `mail_logs/`, `budgets/`, `sessions/`, and `consents/`).
- **WCAG 2.2 AA / EAA Accessibility**: Built-in Accessibility Settings (`Alt+A` shortcut) with **21:1 AAA High Contrast** (`data-contrast="high"`, auto-honoring `prefers-contrast: more`), **115% / 130% Text Scale** (`data-text-scale`), **Reduced Motion** (`data-reduced-motion="true"`), **WCAG 1.4.12 Reading Spacing** (`data-reading-spacing="true"`), strict `<dialog>` focus traps & restoration, dual ARIA live announcers, and `≥ 44px` Fitts's Law touch targets.
- **Full Blueprint & Operator Checklist**: See [`docs/COMPLIANCE_AND_ACCESSIBILITY.md`](docs/COMPLIANCE_AND_ACCESSIBILITY.md) for the complete regulatory matrix, cookie/storage inventory, PR #5/#6/#7 compliance architecture, Verus formal verification mapping (Theorems 30–37), measurable acceptance criteria (`COMP-01..15`, `I18N-01..06`, `A11Y-01..10`), and `LEGAL_*` operator setup checklist.

## Verification & Proofs

[CI](.github/workflows/ci.yml) runs on pull requests and every push to `main`, including merges. It runs two independent jobs with read-only repository access. One runs Clippy, Rust tests, workflow checks, mocked Fly deployment tests and the wish autofill, Origins, full application, encrypted export, grouped mail and mobile WebKit dialog suites. The other verifies the Verus proofs. Deployment remains manual.

### 1. Verus Formal Verification

CI uses Rust 1.100.1 and [Verus 0.2026.12.06.d8ac11a](https://github.com/verus-lang/verus/releases/tag/release/0.2026.12.06.d8ac11a). Install the matching Rust toolchain with `rustup toolchain install 1.100.1 --profile minimal --component clippy` and set `VERUS_BIN` to the extracted `verus` executable or put it on your PATH.

```bash
./scripts/verify_formal.sh
```

Formally proves in [`formal/gift_protocol_proofs.rs`](formal/gift_protocol_proofs.rs) with zero `admit`/`assume`/`external_body`/`unsafe`:
- Recipient blindness & observational non-interference (including zero error-oracle side channels)
- Group visibility preventing duplicate purchases
- No self-claiming and exclusive solo reservations
- Authorization of unclaim, purchase, edit, and delete operations
- Inductive invariant preservation across arbitrary finite action traces
- Checked executable refinement (`ExecSystemState`)
- CI success in the two-job model (Theorem 57). Both jobs must be nonempty and every step must succeed. [Workflow tests](tests/e2e/test_ci_workflow.py) check the job names, required commands and unconditional execution against the YAML. GitHub scheduling and branch protection are outside the model.
- Family photo permissions, isolation and revocation, with an executable model of the photo, complete member stack and empty family states (Theorems 58–60)

- The encryption model covers key validation, path binding, startup, group isolation, epoch transitions and export admission (Theorems 61–66). See [verification scope](docs/POST_QUANTUM_ENCRYPTION.md#verification-scope).
- Shared purchase model (Theorems 67–70) covering eligible and distinct buyers, lead succession, purchase authority, recipient blindness and exact division of cents. [HTTP tests](tests/shared_purchase_tests.rs) check the corresponding behavior on disk and through the real router.
- Grouped mail (Theorems 71–78) covers window isolation, stable retries, selective erasure and conservation of pending events across finite crash and recovery sequences. Verus also checks the [production Rust policy](src/domain/mail_policy.rs) for grouping, wish visibility and bounded counts. See [proof scope and recovery](docs/EMAIL_RESEND_SETUP.md#verification-scope) and [mail integration tests](tests/mail_resend_tests.rs).
- Theorems 79–81 verify the [image ranking code](src/adapters/outbound/scraper/image_policy.rs). A finite scan returns the first highest-scoring accepted URL with a positive score, or no URL if none qualify. Skipping a source that cannot beat the current score preserves that result. The proofs take eligibility and source tiers as inputs. [Scraper tests](tests/scraper_tests.rs) and [browser tests](tests/e2e/test_wish_autofill.py) cover page parsing, URL checks, photo consent and persistence.
- Theorems 82–83 verify the [catalog policy](src/adapters/outbound/scraper/catalog_policy.rs). The normalized lookup key must equal the canonical key or an explicit alias. The price window includes exactly seven UTC calendar days, beginning on the check date. [Catalog tests](src/adapters/outbound/scraper/catalog.rs) cover normalization, duplicate listings, photos and price expiry. The proofs take the keys and dates as inputs and cannot establish the accuracy of store data.

### 2. Rust Unit, Concurrency, SSRF, CSRF & API Integration Tests

```bash
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

### 3. Playwright End-to-End UI + API Tests, HD Videos & Visual UI/UX Proofs

```bash
# In a Python 3.12 virtual environment
python3 -m pip install PyYAML==6.0.3 Pillow==13.0.0 playwright==1.62.0
python3 -m playwright install --with-deps chromium
cargo build --locked
python3 tests/e2e/test_ci_workflow.py
python3 tests/e2e/test_fly_deploy_script.py
python3 tests/e2e/test_origins_extractor.py --proof  # Replay the Origins mobile redirect and simulate an outage
python3 tests/e2e/test_wish_autofill.py --proofs  # Replay variant selection, a denied store and photo recovery
python3 tests/e2e/test_e2e_full.py       # 12 E2E scenarios incl. OAuth2+PKCE, URL scraping, blindness, CSRF, restart persistence
python3 tests/e2e/test_mail_grouping.py --proofs  # Capture settings and a grouped email with mock Resend
python3 tests/e2e/test_shared_purchase.py --proofs  # Regenerate the group buy screenshots
python3 tests/e2e/test_family_photos.py --proofs  # Regenerate the desktop, editor and mobile screenshots
python3 tests/e2e/record_demo_videos.py  # Records proofs/demo_full_workflow.mp4, proofs/demo_mobile_responsive.mp4 & storyboard
python3 tests/e2e/generate_ux_proofs.py  # Runs live WCAG/8pt/Fitts's Law/typography audit & builds proofs/ux_proof_1..4.png
```

The [mobile dialog test](tests/e2e/test_webkit_dialogs.py) uses a separate environment because WebKit 26.4 reproduces the two-pixel dialog collapse and 26.5 does not. Run it from the repository root after building the server.

```bash
dialogs=$(mktemp -d)
python3 -m venv "$dialogs"
"$dialogs/bin/python" -m pip install playwright==1.59.0
"$dialogs/bin/python" -m playwright install --with-deps webkit
"$dialogs/bin/python" tests/e2e/test_webkit_dialogs.py --proofs
```
