# A Present For All

[![Deploy to Fly.io](static/assets/deploy-to-fly.svg)](https://github.com/jmcarbo/apresentforall/actions/workflows/fly-deploy.yml)

A warm, privacy-preserving gift coordination web app built in **Rust** with **Hexagonal Architecture**, **plain-file disk persistence**, **Google OAuth2 (Authorization Code + PKCE S256)**, **automatic URL metadata extraction**, **Verus formal verification**, and **Playwright E2E + UI/UX visual proofs**.

## Core Promise

- **Enter desired presents effortlessly**: Paste any product URL to automatically extract the present's name, description, and preview image (supporting JSON-LD `Product`, OpenGraph, Twitter Cards, and standard HTML metadata), or edit details before saving.
- **Strict Recipient Blindness ("Surprise Shield")**: A person **never** sees who will buy their presents—or even whether a present has been claimed or purchased. Buyer/claim fields are omitted at the type level (`RecipientPresentView` / `RecipientPresentDto`), and self-claim/unclaim/purchase attempts fail with identical `403` responses before inspecting claim state (zero error-oracle leakage).
- **Group Coordination (No Double-Buying)**: Everyone else in the group sees exactly which presents are available and who has claimed each present, preventing duplicate purchases.
- **Presents I'm Buying**: Each member gets a private shopping checklist of all gifts they have committed to buy for others, with one-click purchase tracking and claim release.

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
formal/                       # Verus formal specifications, proofs (57 verified, 0 errors), and executable refinement
tests/                        # Rust unit/integration/concurrency/SSRF/API tests + Playwright E2E & visual proof suite
proofs/                       # Recorded HD MP4/WebM walkthrough videos, screenshots, and annotated UI/UX proof plates
```

## Plain-File Disk Storage Layout

All application state is stored as pretty-printed, human-readable JSON files under `DATA_DIR` (default `./data`):

```text
data/
├── users/<user_id>.json
├── groups/<group_id>.json
├── presents/<present_id>.json
├── sessions/<session_id>.json
├── budgets/<group_id>/<user_id>.json
├── mail_prefs/<user_id>.json
└── mail_logs/<user_id>.json          # Bounded 100-entry ring buffer per user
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

- **1-Click GitHub Actions Deploy**: Add `FLY_API_TOKEN`, `GOOGLE_CLIENT_ID`, and `GOOGLE_CLIENT_SECRET` to your repository's **Actions secrets**, then click the **Deploy to Fly.io** button above (or trigger **Actions → Deploy to Fly.io**) to choose your `app_name`, `region`, and `volume_size_gb` (supports a safe `dry_run` preview).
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

See the complete guides in [`docs/GOOGLE_CLOUD_SETUP.md`](docs/GOOGLE_CLOUD_SETUP.md) (step-by-step Google Cloud & OAuth 2.0 setup), [`docs/DEPLOY_FLY.md`](docs/DEPLOY_FLY.md) (Fly.io token setup, persistent volume architecture, and backup/restore commands), and [`docs/EMAIL_RESEND_SETUP.md`](docs/EMAIL_RESEND_SETUP.md) (optional Resend email notifications).

## Third-Party Email (Resend — Optional)

Transactional email notifications (circle invites, shopping list summaries, wishlist reminders, and Surprise-Shield-protected wishlist/coordination/lifecycle updates with per-user preferences) are **100% opt-in** via [Resend](https://resend.com). Leave `RESEND_API_KEY` unset to run without email.

| Optional Environment Variable | Purpose |
| --- | --- |
| `RESEND_API_KEY` | Scoped Resend **Sending access** API key (enables email delivery when set) |
| `MAIL_FROM` | Verified sender address, e.g. `A Present For All <gifts@yourdomain.com>` (omitting it defaults to `A Present For All <onboarding@resend.dev>` sandbox mode) |
| `MAIL_REPLY_TO` | Optional `Reply-To` address for recipient replies |
| `APP_PUBLIC_URL` | Optional public base URL for email links (omitted unless set so the app derives it from `GOOGLE_REDIRECT_URI` with fallback to `FLY_APP_NAME`) |

Both `./scripts/deploy_fly.sh` (via stdin `flyctl secrets import --stage`) and `.github/workflows/fly-deploy.yml` (via optional repository **Actions secrets**) forward these variables automatically when set and omit them cleanly when unset. Follow the complete setup walkthrough—including SPF/DKIM domain verification, least-privilege API keys, and all 9 Surprise-Shield email capabilities—in [`docs/EMAIL_RESEND_SETUP.md`](docs/EMAIL_RESEND_SETUP.md).

## Verification & Proofs

### 1. Verus Formal Verification (57 Verified, 0 Errors)

```bash
./scripts/verify_formal.sh
```

Formally proves in [`formal/gift_protocol_proofs.rs`](formal/gift_protocol_proofs.rs) with zero `admit`/`assume`/`external_body`/`unsafe`:
- Recipient blindness & observational non-interference (including zero error-oracle side channels)
- Group visibility preventing duplicate purchases
- No self-claiming & strict exclusivity (no double-buying)
- Authorization of unclaim, purchase, edit, and delete operations
- Inductive invariant preservation across arbitrary finite action traces
- Checked executable refinement (`ExecSystemState`)

### 2. Rust Unit, Concurrency, SSRF, CSRF & API Integration Tests

```bash
cargo clippy --all-targets -- -D warnings
cargo test
```

### 3. Playwright End-to-End UI + API Tests, HD Videos & Visual UI/UX Proofs

```bash
python3 tests/e2e/test_e2e_full.py       # 10/10 E2E scenarios incl. OAuth2+PKCE, URL scraping, blindness, CSRF, restart persistence
python3 tests/e2e/record_demo_videos.py  # Records proofs/demo_full_workflow.mp4, proofs/demo_mobile_responsive.mp4 & storyboard
python3 tests/e2e/generate_ux_proofs.py  # Runs live WCAG/8pt/Fitts's Law/typography audit & builds proofs/ux_proof_1..4.png
```
