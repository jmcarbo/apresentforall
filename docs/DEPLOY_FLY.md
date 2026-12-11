# Deploying "A Present For All" to Fly.io

This guide walks you through deploying **A Present For All** to [Fly.io](https://fly.io) as a production-grade, HTTPS-enforced, single-machine Rust service backed by a persistent Fly Volume (`/data`) for its plain-file JSON storage.

---

## What You Need Before Deploying

Before clicking **Deploy to Fly.io** or running `./scripts/deploy_fly.sh`, gather the following credentials and configuration values:

| Parameter / Secret | Required | Example | Purpose |
| --- | :---: | --- | --- |
| `FLY_API_TOKEN` | Yes | `fm2_lJ...` | Fly.io deploy/API token used by `flyctl` to create the app, volume, secrets, and release. |
| `GOOGLE_CLIENT_ID` | Yes | `123456-abc.apps.googleusercontent.com` | Google OAuth 2.0 Web Client ID for sign-in. |
| `GOOGLE_CLIENT_SECRET` | Yes | `GOCSPX-...` | Google OAuth 2.0 Web Client Secret for server-side PKCE code exchange. |
| `app_name` | Yes | `apresentforall` (or `gifts-smith-family`) | Globally unique Fly.io app name (`3-63` lowercase letters, digits, hyphens). Becomes `https://<app_name>.fly.dev`. |
| `region` | Yes | `iad`, `mad`, `fra`, `lhr`, `sjc` | 3-letter Fly.io region closest to your gift circle. |
| `fly_org` | Yes | `personal` | Your Fly.io organization slug (`fly orgs list`). |
| `volume_size_gb` | No (default `1`) | `1` | Initial persistent volume size in GB (`1` = Fly.io minimum, `~$0.15/month`). Auto-extends by `1gb` only at `90%` utilization up to a strict `2gb` cap (`initial_size + 1gb`). |
| `RESEND_API_KEY`, `MAIL_FROM`, `MAIL_REPLY_TO`, `APP_PUBLIC_URL` | No (opt-in email) | `A Present For All <gifts@yourdomain.com>` | Optional transactional email via Resend. Leave `RESEND_API_KEY` unset to disable email cleanly (see [`docs/EMAIL_RESEND_SETUP.md`](./EMAIL_RESEND_SETUP.md)). |
| `LEGAL_OPERATOR_NAME`, `LEGAL_OPERATOR_ADDRESS`, `LEGAL_CONTACT_EMAIL`, `LEGAL_DPO_EMAIL`, `LEGAL_JURISDICTION`, `LEGAL_PRIVACY_POLICY_VERSION` | Recommended for public prod | `Jane Rivera`, `privacy@yourdomain.example` | Multi-country Impressum, Privacy Policy, DPO, and policy-version metadata (see [Multi-Country Legal Notice, Privacy & DPO Configuration](#multi-country-legal-notice-privacy--dpo-configuration) and [`docs/COMPLIANCE_AND_ACCESSIBILITY.md`](./COMPLIANCE_AND_ACCESSIBILITY.md)). Optional commercial fields: `LEGAL_REGISTER_INFO`, `LEGAL_VAT_ID`. |

> **Fly.io Billing Note:** Fly.io requires a valid payment method on file to deploy apps and attach persistent volumes. Because `fly.toml` uses Fly's smallest `shared-cpu-1x` (`256mb`) machine with `auto_stop_machines = "stop"`, `auto_start_machines = true`, `min_machines_running = 0`, and a `1gb` volume (`~$0.15/month`), idle compute scales to zero automatically and monthly usage stays well inside Fly.io's minimal free/low-cost budget.

---

## Step 1: Create Your Fly.io Account & Deploy Token

1. Create an account at [fly.io](https://fly.io) and add a payment method if prompted.
2. Install `flyctl` (optional if using the 1-click GitHub Actions workflow):
   ```bash
   curl -L https://fly.io/install.sh | sh
   ```
3. Authenticate and find your organization slug (usually `personal`):
   ```bash
   fly auth login
   fly orgs list
   ```
4. Generate a token for `FLY_API_TOKEN`:
   - **Organization / Account token** (recommended if the app does not exist yet so the workflow/script can create the app and volume on first run):
     - Visit **Fly.io Dashboard → Account → Tokens** (or run `fly tokens create org -o personal`), and copy the token.
   - **App-scoped deploy token** (once the app already exists):
     ```bash
     fly tokens create deploy -a <your-app-name>
     ```

---

## Step 2: Configure Google Cloud Console OAuth 2.0 Credentials

**A Present For All** uses standard Google OAuth 2.0 **Authorization Code + PKCE (S256)**.

> **New to Google Cloud Console?** Follow the dedicated step-by-step walkthrough in [`docs/GOOGLE_CLOUD_SETUP.md`](./GOOGLE_CLOUD_SETUP.md) for project creation, **Google Auth Platform** (Branding, Audience, Data Access, Clients), Testing vs. Production mode, secret rotation, and full OAuth troubleshooting.

Quick checklist if you already have a Google Cloud project:

1. Open [Google Cloud Console → Google Auth Platform](https://console.cloud.google.com/auth/overview) (or legacy **APIs & Services → OAuth consent screen / Credentials**) and verify your intended project is selected in the top **Project Picker**.
2. Configure **Google Auth Platform** (**External** or **Internal**) with non-sensitive scopes `openid`, `email`, and `profile`.
   - If the app is in **Testing** mode, add your own Google account and your gift-circle participants under **Audience → Test users** (or click **Publish app** for general Google accounts — no sensitive-scope review is required).
   - When using `*.fly.dev`, leave **App logo** and Branding links blank so you don't trigger Google Search Console Brand Verification.
3. Go to **Clients → Create client → Web application**.
4. Add the exact URLs matching your chosen `<your-app-name>`:
   - **Authorized JavaScript origins** *(optional — not required for server-side redirect flow)*:
     ```text
     https://<your-app-name>.fly.dev
     ```
   - **Authorized redirect URIs** *(required)*:
     ```text
     https://<your-app-name>.fly.dev/auth/google/callback
     ```
5. Click **Create** and immediately copy the **Client ID** (`GOOGLE_CLIENT_ID`) and **Client Secret** (`GOOGLE_CLIENT_SECRET`) — Google displays the full Client Secret only once at creation.

> If you later attach a custom domain (e.g. `https://gifts.example.com`), add `https://gifts.example.com/auth/google/callback` (and optionally `https://gifts.example.com`) in Google Cloud Console and re-deploy with `./scripts/deploy_fly.sh --redirect-uri https://gifts.example.com/auth/google/callback` (see [`docs/GOOGLE_CLOUD_SETUP.md#migrating-from-flydev-to-a-custom-domain`](./GOOGLE_CLOUD_SETUP.md#migrating-from-flydev-to-a-custom-domain)).

---

## Option A: 1-Click Deploy via GitHub Actions

1. Fork this repository to your own GitHub account, then open the **Actions** tab and click **"I understand my workflows, go ahead and enable them"** if workflows are paused on the new fork.
2. Go to **Settings → Secrets and variables → Actions → Secrets → New repository secret** and add your sensitive credentials (strictly `secrets.*` only — never stored in plain variables or printed in logs):
   - **Required**: `FLY_API_TOKEN`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`
   - **Optional (email)**: `RESEND_API_KEY`
3. *(Recommended for repeatable deploys)* Go to **Settings → Secrets and variables → Actions → Variables → New repository variable** to save your non-secret persistent defaults (app name, region, VM/volume sizing, custom domain, Resend sender, and `LEGAL_*` compliance details — see the full table below).
4. Click the **Deploy to Fly.io** button in `README.md` (or open **Actions → Deploy to Fly.io → Run workflow**).
5. Optionally override any of the **14 per-run workflow inputs** (leaving a string blank `""` or a dropdown set to `default` automatically falls back to your saved Repository Variables `vars.*`, and then to safe script defaults — so manual runs never accidentally clobber your saved variables):

| Workflow Input (`workflow_dispatch`) | Repository Variable Fallback (`vars.*`) | Default | Purpose |
| --- | --- | --- | --- |
| `app_name` | `FLY_APP_NAME` | `apresentforall` | Globally unique Fly.io app name (`3–63` lowercase alphanumeric/hyphen). |
| `region` | `FLY_REGION` | `iad` | Primary Fly.io region (22 global/data-residency choices: `iad`, `ewr`, `ord`, `dfw`, `sjc`, `lax`, `sea`, `yul`, `yyz`, `gru`, `mad`, `lhr`, `cdg`, `fra`, `ams`, `arn`, `waw`, `jnb`, `bom`, `sin`, `nrt`, `syd`). |
| `fly_org` | `FLY_ORG` | `personal` | Fly.io organization slug (`fly orgs list`). |
| `volume_size_gb` | `FLY_VOLUME_SIZE_GB` | `1` | Initial persistent volume size in GB (`1–500`). |
| `volume_auto_extend_limit_gb` | `FLY_VOLUME_AUTO_EXTEND_LIMIT_GB` | `min(size+1, 500)` | Maximum auto-extend ceiling in GB (`>= volume_size_gb`, `<= 500`). |
| `vm_memory` | `FLY_VM_MEMORY` | `256mb` | Machine RAM (`256mb`, `512mb`, `1gb`, `2gb`, `4gb`, `8gb`, `16gb` — validated against Fly.io CPU/RAM ratios). |
| `vm_cpu_kind` | `FLY_VM_CPU_KIND` | `shared` | Machine CPU tier (`shared` or `performance`). |
| `vm_cpus` | `FLY_VM_CPUS` | `1` | Machine vCPU count (`1`, `2`, `4`, `8`). |
| `auto_stop_machines` | `FLY_AUTO_STOP_MACHINES` | `stop` | Idle behavior: `stop` (scale-to-zero), `suspend`, or `off` (always on). |
| `min_machines_running` | `FLY_MIN_MACHINES_RUNNING` | `0` | Minimum running machines: `0` (scale-to-zero) or `1` (always warm). Capped at `1` to enforce single-machine volume exclusivity. |
| `redirect_uri` | `GOOGLE_REDIRECT_URI` | `https://<app>.fly.dev/auth/google/callback` | Custom HTTPS Google OAuth2 callback URI (for custom domains). |
| `rust_log` | `RUST_LOG` | `apresentforall=info,tower_http=info` | Tracing filter (`RUST_LOG`) written to `fly.toml [env]`. |
| `skip_health_check` | `SKIP_HEALTH_CHECK` | `false` | Skip post-deploy `GET /api/health` polling. |
| `dry_run` | *(input only)* | `false` | Validate inputs and print planned commands without mutating Fly.io resources. |

### Additional Repository Variables (`vars.*`)

For advanced customization without cluttering the Run Workflow form, configure any of these optional **Repository Variables** under **Settings → Secrets and variables → Actions → Variables**:

| Category | Repository Variables (`vars.*`) | Default | Notes |
| --- | --- | --- | --- |
| **Volume & Storage** | `FLY_VOLUME_NAME`, `FLY_VOLUME_AUTO_EXTEND_THRESHOLD`, `FLY_VOLUME_AUTO_EXTEND_INCREMENT_GB` | `apfa_data`, `90`, `1` | Volume name (`1–30` `[a-z0-9_]`), auto-extend threshold (`0–99%`), and increment (`1–500` GB). |
| **HTTP Scaling & Concurrency** | `FLY_AUTO_START_MACHINES`, `FLY_CONCURRENCY_SOFT_LIMIT`, `FLY_CONCURRENCY_HARD_LIMIT` | `true`, `50`, `100` | `auto_stop=stop\|suspend` with `min_machines_running=0` requires `FLY_AUTO_START_MACHINES=true` (guarded to prevent idle lockout). |
| **Health Checks** | `HEALTH_CHECK_URL`, `HEALTH_CHECK_MAX_ATTEMPTS`, `HEALTH_CHECK_INTERVAL_SECS` | `https://<app>.fly.dev/api/health`, `12`, `5` | Override health check endpoint (HTTPS; useful with custom domains) and retry timing. |
| **Email & Public URL** | `MAIL_FROM`, `MAIL_REPLY_TO`, `APP_PUBLIC_URL`, `MAIL_PROVIDER`, `RESEND_API_BASE_URL`, `DEPLOY_REPO_URL` | *(unset / auto)* | `MAIL_FROM`, `MAIL_REPLY_TO`, and `APP_PUBLIC_URL` also fall back to legacy `secrets.*` for backwards compatibility. `MAIL_PROVIDER` accepts `resend` or `disabled`. `RESEND_API_BASE_URL` must be a public `https://` URL. |
| **Legal / Compliance (`fly.toml [env]`)** | `LEGAL_OPERATOR_NAME`, `LEGAL_OPERATOR_ADDRESS`, `LEGAL_CONTACT_EMAIL`, `LEGAL_DPO_EMAIL`, `LEGAL_REGISTER_INFO`, `LEGAL_VAT_ID`, `LEGAL_JURISDICTION`, `LEGAL_PRIVACY_POLICY_VERSION` | Safe placeholders in `fly.toml` | Rendered declaratively into `fly.toml [env]` using a validated TOML serializer. |

> **Fly.io Precedence (`fly secrets` vs `fly.toml [env]`):** Fly Secrets always take precedence over `[env]` entries in `fly.toml`. If you previously set `LEGAL_*` variables via manual `fly secrets import` and now manage them through GitHub Repository Variables (`vars.LEGAL_*`), run `fly secrets unset LEGAL_OPERATOR_NAME ... --app <your-app-name>` once so the declarative `[env]` values take effect.
>
> **Production Security Invariants:** Container invariants (`HOST=0.0.0.0`, `PORT=8080`, `DATA_DIR=/data`, `STATIC_DIR=/app/static`) and test/debug-only switches (`ALLOW_PRIVATE_SCRAPE_URLS`, `MAIL_ALLOW_LOCAL_ENDPOINT`, `COOKIE_SECURE=false`, `GOOGLE_AUTH_URL`, `GOOGLE_TOKEN_URL`, `GOOGLE_USERINFO_URL`) are intentionally locked or hard-blocked in `scripts/deploy_fly.sh` and excluded from `.github/workflows/fly-deploy.yml`.

6. Click **Run workflow**. When finished, check the **Job Summary** for your live URL, VM & volume sizing, Legal Notice status, health check endpoint, and exact Google OAuth 2.0 callback URI.

---

## Option B: Local CLI Deploy (`./scripts/deploy_fly.sh`)

The deployment script is fully idempotent: it creates the app and persistent volume only if they do not already exist, stages secrets via stdin without printing them, renders a validated temporary `fly.toml`, deploys with `--remote-only --ha=false`, and verifies `/api/health`.

1. Export your secrets without saving them into shell history (never commit them):
   ```bash
   export GOOGLE_CLIENT_ID="your-client-id.apps.googleusercontent.com"
   printf 'FLY_API_TOKEN: ' && IFS= read -rs FLY_API_TOKEN && printf '\n'
   printf 'GOOGLE_CLIENT_SECRET: ' && IFS= read -rs GOOGLE_CLIENT_SECRET && printf '\n'
   export FLY_API_TOKEN GOOGLE_CLIENT_SECRET
   ```
2. Validate your environment and preview the deployment plan:
   ```bash
   ./scripts/deploy_fly.sh --app my-family-presents --region iad --check-env
   ./scripts/deploy_fly.sh --app my-family-presents --region iad --dry-run
   ```
3. Run the live deployment:
   ```bash
   ./scripts/deploy_fly.sh \
     --app my-family-presents \
     --region iad \
     --org personal \
     --volume-size 1 \
     --vm-memory 256mb \
     --auto-stop-machines stop
   ```

Run `./scripts/deploy_fly.sh --help` to see all CLI flags and environment variables (`--volume-name`, `--volume-auto-extend-*`, `--vm-memory`, `--vm-cpu-kind`, `--vm-cpus`, `--auto-stop-machines`, `--auto-start-machines`, `--min-machines-running`, `--concurrency-*-limit`, `--redirect-uri`, `--rust-log`, `--mail-provider`, `--resend-api-base-url`, `--deploy-repo-url`, `--skip-health-check`, `LEGAL_*`, `FLYCTL_BIN`, etc.).

---

## Option C: Manual `flyctl` / `fly launch`

If you prefer running `flyctl` commands directly:

```bash
# 1. Create the app (globally unique name)
fly apps create my-family-presents --org personal

# 2. Create the persistent volume in your chosen primary region
fly volumes create apfa_data --app my-family-presents --region iad --size 1 --yes

# 3. Stage OAuth2 secrets via stdin (avoids exposing secrets in shell history/argv)
fly secrets import --app my-family-presents --stage <<'EOF'
GOOGLE_CLIENT_ID=your-client-id.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=your-client-secret
GOOGLE_REDIRECT_URI=https://my-family-presents.fly.dev/auth/google/callback
EOF

# 4. If deploying to a region other than "iad", update `primary_region` (and optional `initial_size`)
#    in fly.toml first (note: ./scripts/deploy_fly.sh handles this automatically).
#    Then build remotely and deploy a single stateful machine (--ha=false is critical!):
fly deploy --config fly.toml --app my-family-presents --remote-only --ha=false --yes
```

---

## Why Single-Machine (`--ha=false`) + Persistent Volume (`apfa_data` -> `/data`)?

**A Present For All** intentionally stores all state as human-readable plain JSON files under `DATA_DIR=/data`:

```text
/data/
├── users/<user_id>.json
├── groups/<group_id>.json
├── presents/<present_id>.json
├── sessions/<session_id>.json
├── budgets/<group_id>/<user_id>.json
├── mail_prefs/<user_id>.json
├── mail_logs/<user_id>.json          # Bounded 100-entry ring buffer per user
└── consents/<subject_key>.json       # 180-day CNIL TTL consent audit records (user:<uid> or anon:<apfa_consent_id>)
```

- **No split-brain**: Each Fly Volume is a local NVMe block device attached to a single Fly Machine. Deploying with `--ha=false` guarantees exactly **one** machine owns `apfa_data`, so in-process async `RwLock` + atomic `temp+fsync+rename` writes preserve strict exclusivity (no double-buying) across concurrent requests.
- **Privilege separation**: The Docker image keeps `/app/apresentforall` and `/app/static` owned by `root:root` (read-only to `appuser`). On boot, `docker-entrypoint.sh` ensures `/data` is owned by `appuser` (UID `1000`) with strict `0700` permissions (using `chown -RP` without following symlinks) and immediately drops root privileges via `exec gosu appuser /app/apresentforall`. The Rust server runs strictly as non-root `appuser` as PID 1 and handles `SIGTERM` cleanly within `kill_timeout = 10` seconds.
- **Auto-stop & conservative auto-extend**: `fly.toml` stops the `256mb` machine automatically when idle (`auto_stop_machines = "stop"`, `min_machines_running = 0`), cold-starts cleanly on incoming HTTPS traffic (`auto_start_machines = true`), and extends the `1gb` volume by `1gb` only if disk usage ever reaches `90%`, capped at a strict `auto_extend_size_limit = "2gb"` (`initial_size + 1gb` when deployed via `./scripts/deploy_fly.sh`).
- **In-memory OAuth PKCE state + auto-stop note**: Short-lived OAuth2 PKCE challenge/state tokens are kept in `InMemoryOAuthStateRepository`. If the machine happens to auto-stop while a user leaves the Google consent screen open for several minutes before clicking Allow, the callback will safely reject the expired state — simply click **Continue with Google** again to complete login seamlessly (once signed in, user sessions are persisted on `/data/sessions/` and survive restarts).

### Multi-Country Legal Notice, Privacy & DPO Configuration

For public or multi-region deployments (EU/EEA GDPR Art. 13, German DDG § 5 *Impressum*, Spanish LSSI-CE Art. 10, French LCEN Art. 6-III, UK GDPR, US CCPA/CPRA, Brazil LGPD Art. 41, Canada PIPEDA / Quebec Law 25, Japan APPI), **A Present For All** hydrates its localized Legal Notice, Privacy Policy, Accessibility Statement, and `GET /api/compliance/legal-notice` payload from non-secret `LEGAL_*` environment variables.

`fly.toml` ships safe placeholder defaults under `[env]` so fresh deploys boot immediately with `operator_configured: false` (displaying a clear operator reminder in the Legal Notice modal until you supply your real details):

| Variable | Default in `fly.toml` | Purpose |
| --- | --- | --- |
| `LEGAL_OPERATOR_NAME` | `A Present For All (Self-Hosted Instance)` | Legal name of the individual or organization operating the instance (Data Controller). |
| `LEGAL_OPERATOR_ADDRESS` | `Configured by instance operator via LEGAL_OPERATOR_ADDRESS` | Summonable postal address (*ladungsfähige Anschrift* under DDG § 5 / LSSI-CE / LCEN). |
| `LEGAL_CONTACT_EMAIL` | `privacy@example.invalid` | Rapid electronic contact for legal notices, DSAR inquiries, and EAA/ADA accessibility feedback. |
| `LEGAL_DPO_EMAIL` | *(empty — falls back to `LEGAL_CONTACT_EMAIL`)* | Data Protection Officer / Quebec Privacy Officer / Brazil *Encarregado* contact email. |
| `LEGAL_JURISDICTION` | `EU/EEA (GDPR, ePrivacy, EAA), UK (UK GDPR, PECR), US (CCPA/CPRA, COPPA, ADA), Brazil (LGPD), Canada (PIPEDA/Law 25), Japan (APPI)` | Governing jurisdiction & supervisory authority context displayed in legal disclosures. |
| `LEGAL_PRIVACY_POLICY_VERSION` | `2026-12-10` | Active privacy policy version tag; bumping this value automatically prompts returning visitors for fresh re-consent. |
| `LEGAL_REGISTER_INFO` *(optional)* | *(unset)* | Commercial register court/number (e.g., German *Handelsregister* under DDG § 5 for commercial operators). |
| `LEGAL_VAT_ID` *(optional)* | *(unset)* | Commercial VAT identification number (e.g., *USt-IdNr.* under DDG § 5 / EU VAT Directive). |

Before launching publicly, configure these values via **GitHub Actions Repository Variables** (`vars.LEGAL_*` — automatically rendered into `fly.toml [env]` by `.github/workflows/fly-deploy.yml`), pass them as environment variables to `./scripts/deploy_fly.sh`, or edit `[env]` directly in `fly.toml`.

If you prefer overriding them manually at runtime with `fly secrets import`, note that Fly Secrets always take precedence over `fly.toml [env]` (so if you later switch to `vars.LEGAL_*`, run `fly secrets unset LEGAL_* --app <your-app-name>` once):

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

> **Regional Data Residency & Compliance Guide:** Pin your Fly Volume (`--region`) to match your primary jurisdiction (`fra`/`ams`/`mad`/`cdg` for EU/EEA, `lhr` for UK, `yul`/`yyz` for Canada/Quebec, `iad`/`sjc`/`ord` for US, `gru` for Brazil, `nrt` for Japan). For the complete jurisdictional matrix, consent/GPC behavior, Resend sub-processor disclosures, and pre-launch compliance checklist, see [`docs/COMPLIANCE_AND_ACCESSIBILITY.md`](./COMPLIANCE_AND_ACCESSIBILITY.md).

### Small Persistent Disk Budget & Footprint

**A Present For All** is specifically engineered for tiny persistent disk footprints:

- **Minimum Fly Volume + strict ceiling**: Fly.io's smallest supported persistent volume is **1 GB** (`~$0.15/month`, covered inside Fly's `$5/mo` Free plan allowance with a card on file). Because Fly Volumes cannot be shrunk once created or extended, `fly.toml` keeps `initial_size = "1gb"` and caps auto-extend tightly at `auto_extend_size_limit = "2gb"` (`auto_extend_size_threshold = 90`, `auto_extend_size_increment = "1gb"`) so an unexpected burst can never irreversibly inflate storage bills.
- **Tiny actual disk usage (< 1 MB for typical family/team circles)**:
  - Each plain JSON record (`users/`, `groups/`, `presents/`, `sessions/`, `budgets/`, `mail_prefs/`, `consents/`) is ~500 bytes, and `mail_logs/<user_id>.json` is strictly bounded to a 100-entry ring buffer per user.
  - Product preview images are stored as **URLs**, never downloaded or cached onto `/data`.
  - Automatic cleanup prunes expired session files (`>14d`), expired consent records (`>180d` CNIL TTL), and stale `.tmp-*` write artifacts on startup and every 6 hours.
  - Built-in domain quotas prevent runaway disk growth (`500` presents per group, `100` members per group, `50` groups per user).
- **Lean compute & rootfs**: The stripped `7.7 MB` Rust binary uses ~15 MB RSS on a `256mb` `shared-cpu-1x` VM (`~$2.19/mo` always-on, or pennies/month with `auto_stop_machines = "stop"`), and the hardened runtime image is only `153 MB`.

---

## Backup, Restore & Day-2 Operations

### Automatic Fly Volume Snapshots
Fly.io takes daily volume snapshots automatically (retained for 5 days by default). View them with:

```bash
fly volumes list --app my-family-presents
fly volumes snapshots list <volume-id> --app my-family-presents
```

### Plain-File Offsite Backup via `fly ssh sftp` / `fly ssh console`
Because all data is plain JSON, you can archive `/data` cleanly at any time (pass `--pty=false` when streaming binary `tar` archives over `fly ssh console`, or use `fly ssh sftp` directly). Because `/data/sessions/` contains active session tokens and `/data/users/` contains emails, create backups with restrictive permissions (`umask 077`) and keep `./backups` out of Git:

```bash
# Create a local timestamped backup of /data (0600 permissions)
(
  umask 077
  mkdir -p ./backups
  fly ssh console --pty=false --app my-family-presents \
    -C "tar -czf - -C /data ." > "./backups/apfa-data-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
)
```

Or pull individual files interactively with `fly ssh sftp shell --app my-family-presents`:

```text
get /data/users/<user_id>.json
get /data/groups/<group_id>.json
get /data/presents/<present_id>.json
```

### Restoring from a Tarball Backup

```bash
cat ./backups/apfa-data-20261209T120000Z.tar.gz | \
  fly ssh console --pty=false --app my-family-presents \
  -C "tar -xzf - -C /data && chown -RP appuser:appuser /data && chmod 700 /data"

fly apps restart my-family-presents
```

### Logs, Status & Secret Rotation

```bash
fly status --app my-family-presents
fly logs --app my-family-presents
```

To rotate `GOOGLE_CLIENT_SECRET` with zero downtime: add a new secret in **Google Auth Platform → Clients → + Add secret**, import it into Fly.io via stdin (avoiding shell history and `ps` exposure), verify login, and then **Disable → Delete** the old secret (see [`docs/GOOGLE_CLOUD_SETUP.md#zero-downtime-client-secret-rotation`](./GOOGLE_CLOUD_SETUP.md#zero-downtime-client-secret-rotation)):

```bash
printf 'New GOOGLE_CLIENT_SECRET: ' && IFS= read -rs NEW_GOOGLE_CLIENT_SECRET && printf '\n'
test -n "$NEW_GOOGLE_CLIENT_SECRET" && \
  printf 'GOOGLE_CLIENT_SECRET=%s\n' "$NEW_GOOGLE_CLIENT_SECRET" \
    | fly secrets import --app my-family-presents
unset NEW_GOOGLE_CLIENT_SECRET
```

---

## Troubleshooting

- **`Error 400: redirect_uri_mismatch` during Google sign-in**:
  Verify that the **Authorized redirect URI** in Google Cloud Console matches `GOOGLE_REDIRECT_URI` character-for-character (including `https://` and no trailing slash): `https://<your-app-name>.fly.dev/auth/google/callback`. For other OAuth errors (`403 access_denied`, `401 unauthorized`, `502 external_service_error`, secret rotation, etc.), see [`docs/GOOGLE_CLOUD_SETUP.md#troubleshooting`](./GOOGLE_CLOUD_SETUP.md#troubleshooting).
- **Login loop or missing session cookie**:
  Ensure you access the app over `https://` (`force_https = true` and `COOKIE_SECURE = "true"` are enabled in `fly.toml` so session cookies carry the `Secure` attribute).
- **Volume creation / region mismatch**:
  Fly Volumes are pinned to a single region. Always pass the same `--region` on re-deploys as the region where `apfa_data` was created.
- **Health check takes a few seconds on first deploy**:
  The first `fly deploy --remote-only` compiles the Rust release binary on Fly's remote builder (cached on subsequent deploys). Once the machine boots, `GET /api/health` responds in milliseconds.
