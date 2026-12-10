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

1. Open [Google Cloud Console → APIs & Services → Credentials](https://console.cloud.google.com/apis/credentials).
2. Configure the **OAuth consent screen** (External or Internal) with scopes `openid`, `email`, and `profile`.
   - If the consent screen is in **Testing** mode, add your gift-circle participants under **Test users** (or publish the app for general Google accounts).
3. Click **Create Credentials → OAuth client ID → Web application**.
4. Add the exact URLs matching your chosen `<your-app-name>`:
   - **Authorized JavaScript origins**:
     ```text
     https://<your-app-name>.fly.dev
     ```
   - **Authorized redirect URIs**:
     ```text
     https://<your-app-name>.fly.dev/auth/google/callback
     ```
5. Click **Create** and copy the **Client ID** (`GOOGLE_CLIENT_ID`) and **Client Secret** (`GOOGLE_CLIENT_SECRET`).

> If you later attach a custom domain (e.g. `https://gifts.example.com`), add both `https://gifts.example.com` and `https://gifts.example.com/auth/google/callback` in Google Cloud Console and re-deploy with `--redirect-uri https://gifts.example.com/auth/google/callback`.

---

## Option A: 1-Click Deploy via GitHub Actions

1. Fork or open this repository on GitHub.
2. Go to **Settings → Secrets and variables → Actions → New repository secret** and add:
   - `FLY_API_TOKEN`
   - `GOOGLE_CLIENT_ID`
   - `GOOGLE_CLIENT_SECRET`
3. Click the **Deploy to Fly.io** button in `README.md` (or open **Actions → Deploy to Fly.io → Run workflow**).
4. Fill in the workflow inputs:
   - `app_name`: Choose a globally unique name (e.g. `my-family-presents`).
   - `region`: Pick the closest region (`iad`, `ord`, `sjc`, `mad`, `lhr`, `fra`, `ams`, `nrt`, `syd`).
   - `volume_size_gb`: `1` (default).
   - `fly_org`: `personal` (or your org slug).
   - `dry_run`: Check `true` first if you want to preview the exact commands safely without mutating Fly.io resources!
5. Click **Run workflow**. When finished, check the **Job Summary** for your live URL, health check endpoint, and exact Google OAuth 2.0 callback URI.

---

## Option B: Local CLI Deploy (`./scripts/deploy_fly.sh`)

The deployment script is fully idempotent: it creates the app and `apfa_data` volume only if they do not already exist, stages secrets without printing them, deploys with `--remote-only --ha=false`, and verifies `/api/health`.

1. Export your secrets (never commit them):
   ```bash
   export FLY_API_TOKEN="fm2_..."
   export GOOGLE_CLIENT_ID="your-client-id.apps.googleusercontent.com"
   export GOOGLE_CLIENT_SECRET="your-client-secret"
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
     --volume-size 1
   ```

Run `./scripts/deploy_fly.sh --help` to see all options (`--redirect-uri`, `--skip-health-check`, `FLYCTL_BIN`, etc.).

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
├── budgets/<group_id>/<user_id>.json
├── consents/<user_id>.json
└── sessions/<session_id>.json
```

### Optional Legal Notice & Privacy Operator Metadata (`LEGAL_*`)

For public or multi-region deployments (GDPR Art. 13, DDG § 5 Impressum, LSSI-CE, CCPA/CPRA, LGPD, Law 25, APPI), configure your instance operator details via Fly secrets or `[env]` in `fly.toml`:

```bash
# LEGAL_OPERATOR_NAME="Your Name or Organization"
# LEGAL_OPERATOR_ADDRESS="Street Address, City, Country"
# LEGAL_CONTACT_EMAIL="privacy@yourdomain.example"
# LEGAL_DPO_EMAIL="dpo@yourdomain.example"
# LEGAL_JURISDICTION="EU/EEA (GDPR, ePrivacy, EAA), UK (UK GDPR, PECR), US (CCPA/CPRA, COPPA, ADA), Brazil (LGPD), Canada (PIPEDA/Law 25), Japan (APPI)"
```

- **No split-brain**: Each Fly Volume is a local NVMe block device attached to a single Fly Machine. Deploying with `--ha=false` guarantees exactly **one** machine owns `apfa_data`, so in-process async `RwLock` + atomic `temp+fsync+rename` writes preserve strict exclusivity (no double-buying) across concurrent requests.
- **Privilege separation**: The Docker image keeps `/app/apresentforall` and `/app/static` owned by `root:root` (read-only to `appuser`). On boot, `docker-entrypoint.sh` ensures `/data` is owned by `appuser` (UID `1000`) with strict `0700` permissions (using `chown -RP` without following symlinks) and immediately drops root privileges via `exec gosu appuser /app/apresentforall`. The Rust server runs strictly as non-root `appuser` as PID 1 and handles `SIGTERM` cleanly within `kill_timeout = 10` seconds.
- **Auto-stop & conservative auto-extend**: `fly.toml` stops the `256mb` machine automatically when idle (`auto_stop_machines = "stop"`, `min_machines_running = 0`), cold-starts cleanly on incoming HTTPS traffic (`auto_start_machines = true`), and extends the `1gb` volume by `1gb` only if disk usage ever reaches `90%`, capped at a strict `auto_extend_size_limit = "2gb"` (`initial_size + 1gb` when deployed via `./scripts/deploy_fly.sh`).
- **In-memory OAuth PKCE state + auto-stop note**: Short-lived OAuth2 PKCE challenge/state tokens are kept in `InMemoryOAuthStateRepository`. If the machine happens to auto-stop while a user leaves the Google consent screen open for several minutes before clicking Allow, the callback will safely reject the expired state — simply click **Sign in with Google** again to complete login seamlessly (once signed in, user sessions are persisted on `/data/sessions/` and survive restarts).

### Small Persistent Disk Budget & Footprint

**A Present For All** is specifically engineered for tiny persistent disk footprints:

- **Minimum Fly Volume + strict ceiling**: Fly.io's smallest supported persistent volume is **1 GB** (`~$0.15/month`, covered inside Fly's `$5/mo` Free plan allowance with a card on file). Because Fly Volumes cannot be shrunk once created or extended, `fly.toml` keeps `initial_size = "1gb"` and caps auto-extend tightly at `auto_extend_size_limit = "2gb"` (`auto_extend_size_threshold = 90`, `auto_extend_size_increment = "1gb"`) so an unexpected burst can never irreversibly inflate storage bills.
- **Tiny actual disk usage (< 1 MB for typical family/team circles)**:
  - Each plain JSON record (`users/`, `groups/`, `presents/`, `sessions/`) is ~500 bytes.
  - Product preview images are stored as **URLs**, never downloaded or cached onto `/data`.
  - Automatic cleanup prunes expired session files and stale `.tmp-*` write artifacts on startup and every 6 hours.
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
Because all data is plain JSON, you can archive `/data` cleanly at any time (pass `--pty=false` when streaming binary `tar` archives over `fly ssh console`, or use `fly ssh sftp` directly):

```bash
# Create a local timestamped backup of /data
mkdir -p ./backups
fly ssh console --pty=false --app my-family-presents \
  -C "tar -czf - -C /data ." > "./backups/apfa-data-$(date -u +%Y%m%dT%H%M%SZ).tar.gz"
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

# Rotate Google OAuth secret (restarts machine cleanly)
fly secrets set --app my-family-presents GOOGLE_CLIENT_SECRET="new-secret"
```

---

## Troubleshooting

- **`Error 400: redirect_uri_mismatch` during Google sign-in**:
  Verify that the **Authorized redirect URI** in Google Cloud Console matches `GOOGLE_REDIRECT_URI` character-for-character (including `https://` and no trailing slash): `https://<your-app-name>.fly.dev/auth/google/callback`.
- **Login loop or missing session cookie**:
  Ensure you access the app over `https://` (`force_https = true` and `COOKIE_SECURE = "true"` are enabled in `fly.toml` so session cookies carry the `Secure` attribute).
- **Volume creation / region mismatch**:
  Fly Volumes are pinned to a single region. Always pass the same `--region` on re-deploys as the region where `apfa_data` was created.
- **Health check takes a few seconds on first deploy**:
  The first `fly deploy --remote-only` compiles the Rust release binary on Fly's remote builder (cached on subsequent deploys). Once the machine boots, `GET /api/health` responds in milliseconds.
