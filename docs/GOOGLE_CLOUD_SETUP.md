# Setting Up a Google Cloud Project for "A Present For All"

This step-by-step guide walks you through creating a Google Cloud project, configuring **Google Auth Platform** (formerly the OAuth consent screen), creating OAuth 2.0 Web Application credentials, and connecting them to **A Present For All** — whether you are running locally, in Docker, on Fly.io, or behind a custom domain.

- **Prerequisites:** Any Google account (a personal `@gmail.com` account is easiest) and your planned app URL (or globally unique Fly.io app name)
- **Estimated time:** 5–10 minutes
- **Google Cloud cost:** **$0** — no billing account or credit card is required
- **Google APIs to enable:** **None** — standard Google Sign-In (OpenID Connect / OAuth 2.0) works out of the box
- **What you will obtain:** `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and a verified `GOOGLE_REDIRECT_URI`

> **Placeholder convention:** Whenever you see angle-bracket placeholders like `<your-app-name>` or `<your-domain>`, replace the entire placeholder **including the `<` and `>` characters** with your own value (for example, `gifts-smith-2026` or `gifts.example.com`).

---

## Table of Contents

1. [Overview & Plain-English Glossary](#overview--plain-english-glossary)
2. [Before You Start: Choose Your Deployment Target](#before-you-start-choose-your-deployment-target)
3. [Step 1: Create a Google Cloud Project](#step-1-create-a-google-cloud-project)
4. [Step 2: Configure Google Auth Platform (OAuth Consent Screen)](#step-2-configure-google-auth-platform-oauth-consent-screen)
5. [Step 3: Choose Audience & Publishing Status (Testing vs. Production)](#step-3-choose-audience--publishing-status-testing-vs-production)
6. [Step 4: Confirm Scopes in Data Access](#step-4-confirm-scopes-in-data-access)
7. [Step 5: Create the OAuth 2.0 Web Application Client](#step-5-create-the-oauth-20-web-application-client)
8. [Step 6: Connect Credentials to A Present For All](#step-6-connect-credentials-to-a-present-for-all)
9. [Step 7: Verify Your Setup End-to-End](#step-7-verify-your-setup-end-to-end)
10. [Day-2 Operations & Security Maintenance](#day-2-operations--security-maintenance)
11. [Troubleshooting](#troubleshooting)

---

## Overview & Plain-English Glossary

You are registering **A Present For All** with Google so family and friends can click **Continue with Google** without your server ever handling or storing passwords.

```mermaid
flowchart LR
    S1["1. Pick App URL"] --> S2["2. Create Google Project"]
    S2 --> S3["3. Configure Auth Platform"]
    S3 --> S4["4. Create Web Client"]
    S4 --> S5["5. Connect Secrets & Verify"]
```

### Quick Plain-English Glossary

- **OAuth 2.0 / Sign in with Google:** The secure handoff protocol that lets Google confirm who a user is and send them back to your app. Your app never sees anyone's Google password.
- **Client ID (`GOOGLE_CLIENT_ID`):** Your app's public identifier (safe to include in login redirects). Looks like `123456789012-abc...xyz.apps.googleusercontent.com`.
- **Client Secret (`GOOGLE_CLIENT_SECRET`):** Your app's private password used only by your backend server when talking directly to Google. Looks like `GOCSPX-...`. **Keep it secret.**
- **Authorized Redirect URI (`GOOGLE_REDIRECT_URI`):** The exact URL on your app (`/auth/google/callback`) that Google is allowed to send users back to after they sign in. Google blocks sign-in if this does not match character-for-character.
- **Authorized JavaScript Origin:** An optional browser-side setting used by Google JavaScript SDKs. **A Present For All** handles sign-in on the server, so this field is optional (and must be left blank if developing on `127.0.0.1`).
- **Scopes (`openid`, `email`, `profile`):** The minimal identity fields requested from Google (unique account ID, email address, display name, and profile photo) — never Gmail, Drive, Calendar, or Contacts.
- **Testing vs. In production:** **Testing** mode acts as a Google-enforced allowlist (up to 100 invited email addresses); **In production** allows any Google account to sign in.

<details>
<summary><strong>Technical Details &amp; OAuth 2.0 + PKCE Sequence Diagram (Optional for Developers)</strong></summary>

**A Present For All** implements server-side **OAuth 2.0 Authorization Code + PKCE (`S256`)** as a confidential web application. Because it sends `access_type=online`, no Google refresh tokens are requested or stored.

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as A Present For All (Rust Server)
    participant G as Google OAuth 2.0 / OIDC

    B->>A: GET /auth/google
    A->>A: Generate CSRF state + PKCE verifier/challenge (RAM, 10m TTL)
    A-->>B: 302 Redirect + Set-Cookie apfa_oauth_state (HttpOnly, SameSite=Lax)
    B->>G: GET accounts.google.com/o/oauth2/v2/auth (scope=openid email profile, S256)
    G-->>B: 302 Redirect to GOOGLE_REDIRECT_URI?code=...&state=...
    B->>A: GET /auth/google/callback (sends apfa_oauth_state cookie)
    A->>A: Constant-time state check + one-time consume PKCE verifier
    A->>G: POST oauth2.googleapis.com/token (code + client_secret + code_verifier)
    G-->>A: 200 OK { access_token }
    A->>G: GET openidconnect.googleapis.com/v1/userinfo (Bearer access_token)
    G-->>A: 200 OK { sub, email, name, picture }
    A->>A: Upsert user by google_sub & save 14-day session in DATA_DIR
    A-->>B: 302 Redirect / + Clear apfa_oauth_state + Set-Cookie apfa_session
```

| Setting | Value Used by A Present For All |
| --- | --- |
| **OAuth 2.0 Flow** | Authorization Code + PKCE (`code_challenge_method=S256`) |
| **Authorization URL** | `https://accounts.google.com/o/oauth2/v2/auth` |
| **Token URL** | `https://oauth2.googleapis.com/token` |
| **UserInfo URL** | `https://openidconnect.googleapis.com/v1/userinfo` |
| **Scopes** | `openid email profile` (all **non-sensitive** scopes) |
| **Extra Parameters** | `access_type=online`, `prompt=select_account` |
| **Identity Key** | Immutable Google `sub` claim (stored as `google_sub` in `<DATA_DIR>/users/<user_id>.json`, preventing email-reassignment account takeover) |
| **Cookies & Headers** | Host-only `HttpOnly`, `SameSite=Lax` cookies (`apfa_oauth_state` 10m TTL; `apfa_session` 14d TTL persisted in `<DATA_DIR>/sessions/`), `Secure` + HSTS on HTTPS, and `Cache-Control: no-store` on all `/auth/*` and `/api/*` routes |

</details>

---

## Before You Start: Choose Your Deployment Target

Before creating your Google OAuth client, decide which URL you will use to open the app. **The browser URL, `GOOGLE_REDIRECT_URI`, and Google Cloud Console's Authorized Redirect URI must use the exact same scheme, host, and port.**

| Deployment Target | Browser URL You Open | `GOOGLE_REDIRECT_URI` (App Env Var & Google Console Redirect URI) | Authorized JavaScript Origin *(Optional in Console)* | `COOKIE_SECURE` |
| --- | --- | --- | --- | --- |
| **Local dev (`cargo run` default)** | `http://127.0.0.1:3000` | `http://127.0.0.1:3000/auth/google/callback` | *(Leave blank — Google rejects raw IP `127.0.0.1` here)* | `false` *(default)* |
| **Local dev (`localhost`)** | `http://localhost:3000` | `http://localhost:3000/auth/google/callback` | `http://localhost:3000` *(optional)* | `false` *(default)* |
| **Local Docker (`127.0.0.1:8080`)** | `http://localhost:8080` | `http://localhost:8080/auth/google/callback` *(must pass in env file)* | `http://localhost:8080` *(optional)* | `false` *(default)* |
| **Fly.io (`*.fly.dev`)** | `https://<your-app-name>.fly.dev` | `https://<your-app-name>.fly.dev/auth/google/callback` | `https://<your-app-name>.fly.dev` *(optional)* | `true` *(auto)* |
| **Custom domain / Reverse proxy** | `https://<your-domain>` | `https://<your-domain>/auth/google/callback` | `https://<your-domain>` *(optional)* | `true` *(auto)* |

> **Picking a Fly.io App Name (Avoid the Chicken-and-Egg Trap):**
> Fly.io app names must be **globally unique across all Fly.io users** (`3–63` lowercase letters, digits, and hyphens — pick something specific like `gifts-smith-2026` rather than `family-gifts`). If Fly.io later says your chosen name is already taken during deployment, **do not delete or recreate your Google Cloud project or client** — simply open **Google Auth Platform → Clients → [your client]**, update the Authorized Redirect URI to the new `https://<new-app-name>.fly.dev/auth/google/callback`, click **Save**, and wait ~5 minutes.

> **Recommendation for Local + Production:** Create **two separate OAuth 2.0 Web Application clients** (for example, `A Present For All (Local Dev)` and `A Present For All (Production)`) — or two separate Google Cloud projects — so local `http://127.0.0.1` / `http://localhost` redirect URIs never exist on your production credentials.

---

## Step 1: Create a Google Cloud Project

> **No Billing Account & No Extra APIs Required:**
> - **Ignore or dismiss any "Start your free trial" / "Activate" banner** asking for a credit card — Cloud Billing is **not** required for Google Sign-In.
> - You do **not** need to enable any API under **APIs & Services → Library**. Ignore outdated tutorials asking you to enable the Google+ API (shut down) or Google People API (not used by this app).
> - *Google Workspace note:* If your work/school IT administrator restricts creating Cloud projects or External OAuth apps, sign in with a personal `@gmail.com` account instead.

1. Open [Google Cloud Console](https://console.cloud.google.com/) and sign in. If this is your first visit, accept the Google Cloud Terms of Service and dismiss any Free Trial prompt.
2. Click **Create or select a project** on the welcome banner — or click the **Project Picker** dropdown in the top bar (immediately right of the **Google Cloud** logo).
3. Click **New Project** (top-right of the modal).
4. Fill in the project details:
   - **Project name:** Enter a recognizable name such as `A Present For All` (this name is internal to Google Cloud; end users see the **App name** you configure in Step 2).
   - **Project ID:** Leave the auto-generated ID or click **Edit** if you want a custom globally unique ID.
   - **Organization / Location:**
     - *Personal `@gmail.com` account:* Shows **No organization** — leave as is.
     - *Google Workspace account:* Choose your organization if you want an **Internal** (org-only) app, or **No organization** (if permitted) for an **External** app.
5. Click **Create**.
6. **Verify the active project (important):** Creating a project does not always switch your Console context automatically. Wait for the notification bell (top-right) to confirm creation and click **Select Project**, or reopen the **Project Picker** in the top bar and explicitly select `A Present For All`. Confirm the top bar shows `A Present For All` before continuing.

---

## Step 2: Configure Google Auth Platform (OAuth Consent Screen)

> **Console Navigation Note (2024+ UI Update):**
> Google renamed and reorganized the legacy **OAuth consent screen** into **Google Auth Platform**. If you open **APIs & Services → OAuth consent screen**, Google Cloud Console redirects you to **Google Auth Platform**.
>
> | Current Console Menu (**Google Auth Platform**) | Legacy Console Menu (older guides) |
> | --- | --- |
> | **Google Auth Platform → Overview** | **APIs & Services → OAuth consent screen** |
> | **Google Auth Platform → Branding** | **OAuth consent screen → Edit App** (App name, logo, domains) |
> | **Google Auth Platform → Audience** | **OAuth consent screen** (User type, Publishing status, Test users) |
> | **Google Auth Platform → Clients** | **APIs & Services → Credentials → OAuth 2.0 Client IDs** *(synced 1:1)* |
> | **Google Auth Platform → Data Access** | **OAuth consent screen → Scopes** |
> | **Google Auth Platform → Verification Center** | **OAuth consent screen → Verification status** |

1. Open [Google Cloud Console → Google Auth Platform](https://console.cloud.google.com/auth/overview) directly — or click the top-left `☰` **Navigation menu** (click `»` if the sidebar is collapsed) and go to **Google Auth Platform → Overview** (you can also type `Google Auth Platform` in the top search bar). Double-check that your `A Present For All` project is still selected in the top **Project Picker**.
2. On the *"Google Auth Platform not configured yet"* banner, click **Get started**.
3. Complete the 4-step **Project Configuration** wizard:
   - **1. App Information:**
     - **App name:** `A Present For All` *(or your circle name, e.g., `Smith Family Gifts` — this is what users see on Google's sign-in screen: "Choose an account to continue to ...")*.
     - **User support email:** Select your email address from the dropdown.
     - Click **Next**.
   - **2. Audience:**
     - Select **External** if you are using a personal `@gmail.com` account (on personal accounts, **Internal** is greyed out/disabled) or if family/friends with personal Google accounts will sign in.
     - Select **Internal** *only* if this project belongs to a Google Workspace organization and *every* participant uses an account in that same organization.
     - Click **Next**.
   - **3. Contact Information:**
     - **Email addresses:** Enter your email address for Google project/policy notifications.
     - Click **Next**.
   - **4. Finish:**
     - Check **I agree to the Google API Services: User Data Policy**.
     - Click **Continue**, then click **Create**.

After creation, the left sidebar under **Google Auth Platform** displays **Overview**, **Branding**, **Audience**, **Clients**, **Data Access**, **Verification Center**, and **Settings**.

---

## Step 3: Choose Audience & Publishing Status (Testing vs. Production)

Open **Google Auth Platform → Audience** in the left sidebar. Every new **External** project starts in **Testing** publishing status.

### Which Should I Choose?

| Option | Who Can Sign In? | Security & Operational Tradeoff | Best For |
| --- | --- | --- | --- |
| **Internal** *(Workspace only)* | Anyone inside your Google Workspace org | Org-scoped automatically; no Google review ever | Company/team gift exchanges where everyone uses org accounts |
| **External — `Testing` mode** *(Recommended for private circles ≤100 people)* | **Only** Google accounts explicitly listed in **Test users** (up to **100** test users) | **Stronger security posture:** Google itself blocks uninvited accounts before they ever reach your server. Requires adding each participant's Gmail once. | Private family & friend instances (most self-hosters) |
| **External — `In production`** | **Any** Google account on the internet | **Zero pre-registration friction**, and joining *your* gift circles still requires your invite code. However, any Google user who finds your URL can sign in, create their own groups/presents on your 1 GB Fly Volume, and invoke `/api/presents/extract-url`. | Public/larger circles (>100 people) or when you do not want to pre-register Gmail addresses |

### Option A: Staying in `Testing` Mode (Recommended for Private Family/Friend Circles ≤100 People)

1. On **Google Auth Platform → Audience**, scroll to **Test users**.
2. Click **+ Add users**.
3. Enter **your own primary Google Account email address** and the primary Google email addresses of each family member or friend who will use the app.
   - *(Important: Google does **not** automatically exempt the Google Cloud project owner in Testing mode — if you forget to add yourself, Step 7 will fail with `Error 403: access_denied`. Use each person's primary Google Account email, not an email alias.)*
4. Click **Save**.

> **Why Google's 7-day Testing token expiration does NOT affect A Present For All:**
> Google warns that OAuth *refresh tokens* issued by External apps in Testing mode expire after 7 days. **A Present For All** sends `access_type=online` and never requests or stores Google refresh tokens — Google is only used at sign-in to verify identity, after which the app creates its own 14-day server-side session (`apfa_session`). Users in Testing mode are **not** signed out every 7 days.

### Option B: Publishing to `In production` (Allow Any Google Account)

1. On **Google Auth Platform → Audience**, find **Publishing status** (currently `Testing`).
2. Click **Publish app**.
3. Google's *"Push to production?"* dialog displays generic boilerplate mentioning verification — click **Confirm** anyway. Because this app requests only non-sensitive scopes (`openid`, `email`, `profile`), publishing takes effect immediately with **no Google review, no demo video, and no unverified-app warning** — as long as you leave the optional **App logo** and Branding links blank.

> **Important Warning About App Logo & Brand Verification (`*.fly.dev` vs. Custom Domains):**
> - On **Google Auth Platform → Branding**, leave **App logo**, **Application home page**, **Privacy policy link**, and **Terms of service link** blank unless you host the app on a custom domain you own.
> - Uploading an **App logo** or filling in branding URLs triggers **Brand Verification**, which requires proving root-domain ownership in **Google Search Console**.
> - **Do not** trigger Brand Verification with a `*.fly.dev` URL: Fly.io owns `fly.dev`, so you cannot verify it in Search Console. Only configure custom branding if you attach your own domain (e.g., `gifts.example.com`) and verify `example.com` in Search Console.

---

## Step 4: Confirm Scopes in Data Access

These three basic scopes allow **A Present For All** to read only a user's unique Google ID, email address, display name, and profile picture — never Gmail, Drive, Calendar, or Contacts.

1. In the left sidebar, open **Google Auth Platform → Data Access**.
2. Click **Add or remove scopes** (a right-hand drawer opens).
3. Check **only** these three scopes (they appear near the top of the list, or search them in the **Filter** box):
   - `openid`
   - `.../auth/userinfo.email` (`https://www.googleapis.com/auth/userinfo.email`)
   - `.../auth/userinfo.profile` (`https://www.googleapis.com/auth/userinfo.profile`)
4. Click **Update** at the bottom of the drawer.
5. Scroll to the bottom of the main **Data Access** page and click **Save**.
6. Confirm all three appear under **Your non-sensitive scopes**, and that **Your sensitive scopes** and **Your restricted scopes** are both `0`.

---

## Step 5: Create the OAuth 2.0 Web Application Client

1. Open [Google Cloud Console → Google Auth Platform → Clients](https://console.cloud.google.com/auth/clients) (or click **Clients** in the left sidebar; Legacy: **APIs & Services → Credentials**).
2. Click **Create client** (Legacy: **+ Create Credentials → OAuth client ID**).
3. Under **Application type**, select **Web application**.
   - *Why Web application?* Even though the app enforces PKCE (`S256`), the Rust server is a confidential web client that authenticates to `oauth2.googleapis.com/token` using both `client_secret` and `code_verifier`. Do **not** select "Desktop app" or "Native".
4. Under **Name**, enter an internal label (not shown to end users), such as:
   - `A Present For All (Production)` — for Fly.io or your custom domain
   - `A Present For All (Local Dev)` — for local development
5. Under **Authorized redirect URIs** (mandatory) — and optionally **Authorized JavaScript origins** — click **+ Add URI** and paste the exact URL(s) for your deployment target *(make sure you don't leave an empty extra URI box, which causes a form validation error)*:

#### Target 1: Fly.io (`https://<your-app-name>.fly.dev`)

- **Authorized JavaScript origins** *(optional — not required for server-side redirect flow)*:
  ```text
  https://<your-app-name>.fly.dev
  ```
- **Authorized redirect URIs** *(required)*:
  ```text
  https://<your-app-name>.fly.dev/auth/google/callback
  ```

#### Target 2: Custom Domain (`https://<your-domain>`)

- **Authorized JavaScript origins** *(optional — not required for server-side redirect flow)*:
  ```text
  https://<your-domain>
  ```
- **Authorized redirect URIs** *(required)*:
  ```text
  https://<your-domain>/auth/google/callback
  ```

#### Target 3: Local Development (`cargo run` or Docker)

Choose **either** `127.0.0.1` (default for `cargo run`) **or** `localhost` (you can also register both `:3000` and `:8080` URIs on the same Local Dev client):

- If using `127.0.0.1:3000` (default `cargo run`):
  - **Authorized JavaScript origins:** *(Leave empty — Google Cloud Console rejects raw IP addresses like `http://127.0.0.1:3000` in this field, and this app does not require a JavaScript origin.)*
  - **Authorized redirect URIs** *(required)*:
    ```text
    http://127.0.0.1:3000/auth/google/callback
    ```
- If using `localhost:3000` (or `localhost:8080` for local Docker):
  - **Authorized JavaScript origins** *(optional)*:
    ```text
    http://localhost:3000
    ```
  - **Authorized redirect URIs** *(required)*:
    ```text
    http://localhost:3000/auth/google/callback
    ```
    *(Add or substitute `:8080` if publishing local Docker on port `8080`.)*

> **Strict Google URI Validation Rules:**
> - **Exact character-for-character match:** No trailing slash (`/auth/google/callback` ≠ `/auth/google/callback/`), exact scheme (`http` vs `https`), exact host (`127.0.0.1` ≠ `localhost`, `example.com` ≠ `www.example.com`), and exact port.
> - **No wildcards or LAN IPs:** Patterns like `https://*.fly.dev/...` or private IPs like `http://192.168.1.10:3000/...` are rejected by Google.
> - **HTTPS required in production:** Plain `http://` is permitted only for loopback hosts (`127.0.0.1` / `localhost`).
> - **Propagation delay:** Google warns that new or updated client settings can take **5 minutes to a few hours** to take effect globally (usually 1–5 minutes).

6. Click **Create**.
7. **Do NOT click OK yet — copy and save your credentials immediately:**
   The **OAuth client created** popup displays:
   - **Client ID** (`123456789012-abc...xyz.apps.googleusercontent.com`) → `GOOGLE_CLIENT_ID`
   - **Client secret** (`GOCSPX-...`) → `GOOGLE_CLIENT_SECRET`

> **Critical — Google Shows Your Client Secret Only Once:**
> Under current Google Cloud Console security policy, **you cannot view the full Client Secret in plaintext again after closing this popup** (the Client details page only shows a masked suffix like `****abcd`).
> - Copy both values directly into your password manager or deployment secret store before clicking **OK**.
> - If you click **Download JSON**, immediately restrict its permissions (`chmod 600 client_secret_*.json`) and delete it from `~/Downloads` once you have saved the values (never commit it to Git; `client_secret_*.json` is also excluded in `.gitignore` and `.dockerignore`).
> - If you ever lose the secret later, generate a new one via [Zero-Downtime Client Secret Rotation](#zero-downtime-client-secret-rotation).

---

## Step 6: Connect Credentials to A Present For All

> **Watch Out for Stray Whitespace & Shell History:**
> - Unlike `GOOGLE_REDIRECT_URI`, `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` are passed to Google verbatim without trimming (`src/config.rs`). Never include leading/trailing spaces or stray newlines.
> - Typing `export GOOGLE_CLIENT_SECRET="..."` directly in an interactive terminal saves the secret into `~/.bash_history` / `~/.zsh_history`. Prefer loading from a `chmod 600` `.env` file, reading silently with `IFS= read -rs`, or prefixing commands with a leading space when `HISTCONTROL=ignorespace` (Bash) / `setopt HIST_IGNORE_SPACE` (Zsh) is enabled.

### 6A. Local Development (`cargo run`)

**A Present For All** reads environment variables from the process environment (it does **not** automatically load `.env` files).

Create a restricted `.env` file (already in `.gitignore`):

```bash
install -m 600 /dev/null .env
```

Put your credentials in `.env` (no leading/trailing spaces):

```bash
GOOGLE_CLIENT_ID="123456789012-your-client-id.apps.googleusercontent.com"
GOOGLE_CLIENT_SECRET="GOCSPX-your-client-secret"

# Default redirect URI is http://127.0.0.1:3000/auth/google/callback.
# Change to http://localhost:3000/auth/google/callback if you registered localhost instead.
GOOGLE_REDIRECT_URI="http://127.0.0.1:3000/auth/google/callback"
DATA_DIR="./data"
STATIC_DIR="./static"
```

Load `.env` into your shell and run the app:

```bash
set -a && source .env && set +a
cargo run
```

> **Critical Local Dev Trap (`127.0.0.1` vs. `localhost`):**
> The pre-auth `apfa_oauth_state` cookie is **host-only**. Browsers treat `127.0.0.1` and `localhost` as completely different cookie hosts!
> - If `GOOGLE_REDIRECT_URI` is `http://127.0.0.1:3000/auth/google/callback`, open **`http://127.0.0.1:3000`** in your browser — **not** `http://localhost:3000`.
> - If `GOOGLE_REDIRECT_URI` is `http://localhost:3000/auth/google/callback`, open **`http://localhost:3000`** in your browser — **not** `http://127.0.0.1:3000`.
> Mixing the two causes `/auth/google/callback` to fail with `401 Unauthorized` because the browser omits the `apfa_oauth_state` cookie.

*(Offline/automated testing note: To test locally without any Google Cloud project, point `GOOGLE_AUTH_URL`, `GOOGLE_TOKEN_URL`, and `GOOGLE_USERINFO_URL` at the built-in mock server `python3 tests/e2e/mock_google_oauth.py` — see `tests/e2e/harness.py`.)*

### 6B. Docker (`Dockerfile`)

The container image sets `HOST=0.0.0.0` and `PORT=8080`, **not** `GOOGLE_REDIRECT_URI`. When running locally with Docker you **must** pass `GOOGLE_REDIRECT_URI` explicitly to match the host URL and published port.

Store your Docker env file **outside** the repository with `0600` permissions:

```bash
mkdir -p "$HOME/.config/apresentforall"
chmod 700 "$HOME/.config/apresentforall"
install -m 600 /dev/null "$HOME/.config/apresentforall/docker.env"
```

Add the values to `$HOME/.config/apresentforall/docker.env`. **Important: do NOT wrap values in quotes** — `docker run --env-file` passes quote characters literally into the container, which causes `Error 401: invalid_client`!

```text
GOOGLE_CLIENT_ID=123456789012-your-client-id.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=GOCSPX-your-client-secret
GOOGLE_REDIRECT_URI=http://localhost:8080/auth/google/callback
```

Build and run the container bound strictly to loopback (`127.0.0.1:8080`) with a persistent `/data` volume:

```bash
docker build -t apresentforall .
docker run --rm -p 127.0.0.1:8080:8080 \
  --env-file "$HOME/.config/apresentforall/docker.env" \
  -v apfa_data:/data \
  apresentforall
```

Open **`http://localhost:8080`** in your browser (matching `GOOGLE_REDIRECT_URI`).

### 6C. Fly.io — 1-Click GitHub Actions Deploy

1. **Fork this repository** to your own GitHub account (you will not see the **Settings** tab on the upstream repository).
2. On your fork, open the **Actions** tab. If GitHub shows a banner pausing workflows on a new fork, click **"I understand my workflows, go ahead and enable them"**.
3. Go to **Settings → Secrets and variables → Actions → New repository secret** (never put credentials in plaintext **Variables** or workflow inputs; on shared repositories, prefer **Environment secrets**) and add:
   - `FLY_API_TOKEN` *(see [`docs/DEPLOY_FLY.md`](./DEPLOY_FLY.md#step-1-create-your-flyio-account--deploy-token); once your app and volume exist, you can replace an org token with a least-privilege app deploy token via `fly tokens create deploy -a <your-app-name>`)*
   - `GOOGLE_CLIENT_ID`
   - `GOOGLE_CLIENT_SECRET`
4. Open **Actions → Deploy to Fly.io → Run workflow**.
5. Enter your `app_name` (must match `<your-app-name>` in your Google OAuth Client redirect URI), `region`, `volume_size_gb` (`1`), and `fly_org` (`personal`).
6. Click **Run workflow** (optionally with `dry_run: true` first). The workflow stages `GOOGLE_REDIRECT_URI=https://<app_name>.fly.dev/auth/google/callback` automatically and prints the exact Google Cloud Console settings in the **Job Summary**.

> **Custom Domain Warning for GitHub Actions:** `.github/workflows/fly-deploy.yml` always sets `GOOGLE_REDIRECT_URI` to `https://<app_name>.fly.dev/auth/google/callback`. If you later migrate to a custom domain, deploy with `./scripts/deploy_fly.sh --redirect-uri ...` instead (do not re-run the default workflow unless you customize it to accept a `redirect_uri` input or re-import your custom `GOOGLE_REDIRECT_URI` afterward).

### 6D. Fly.io — Local CLI (`./scripts/deploy_fly.sh`)

Read sensitive tokens silently (avoiding shell history and CLI `argv` / `ps` exposure) and run the idempotent deploy script:

```bash
export GOOGLE_CLIENT_ID="123456789012-your-client-id.apps.googleusercontent.com"
printf 'FLY_API_TOKEN: ' && IFS= read -rs FLY_API_TOKEN && printf '\n'
printf 'GOOGLE_CLIENT_SECRET: ' && IFS= read -rs GOOGLE_CLIENT_SECRET && printf '\n'
export FLY_API_TOKEN GOOGLE_CLIENT_SECRET

# Validate inputs and secret presence without printing values
./scripts/deploy_fly.sh --app <your-app-name> --region iad --check-env

# Preview exact planned commands safely
./scripts/deploy_fly.sh --app <your-app-name> --region iad --dry-run

# Deploy single-machine stateful app (stages secrets via stdin)
./scripts/deploy_fly.sh --app <your-app-name> --region iad

unset FLY_API_TOKEN GOOGLE_CLIENT_SECRET
```

If deploying to a custom domain on Fly.io, pass `--redirect-uri`:

```bash
./scripts/deploy_fly.sh \
  --app <your-app-name> \
  --region iad \
  --redirect-uri "https://<your-domain>/auth/google/callback"
```

For manual `flyctl` commands, persistent volume architecture, and backups, see [`docs/DEPLOY_FLY.md`](./DEPLOY_FLY.md).

### 6E. Self-Hosted Behind a Reverse Proxy (Caddy, Nginx, Cloudflare)

1. **Bind the Rust app to loopback (`HOST="127.0.0.1"`)** so external clients cannot connect directly to port `8080` and bypass TLS termination.
2. **Terminate HTTPS at your proxy and redirect HTTP (`:80`) → HTTPS (`:443`).** Note that **A Present For All** ignores `X-Forwarded-Proto` and `X-Forwarded-Host` — it infers HTTPS from `GOOGLE_REDIRECT_URI` / `COOKIE_SECURE` and uses the `Host` header as a fallback check in its CSRF origin middleware (`src/adapters/inbound/http/csrf.rs`). Therefore your proxy **must** enforce strict virtual-host routing and preserve the canonical `Host` header (never forward untrusted client `Host` headers on a wildcard vhost).
3. **Note on HSTS `includeSubDomains`:** When `COOKIE_SECURE=true`, the app sends `Strict-Transport-Security: max-age=31536000; includeSubDomains`. Host the app on a dedicated subdomain (e.g., `gifts.example.com`) rather than an apex domain (`example.com`) if you have non-HTTPS sibling subdomains.
4. **Run a single app instance per `DATA_DIR`:** Both plain-file locking and the in-memory PKCE state store (`InMemoryOAuthStateRepository`) assume a single running process.

Configure the app environment (loaded from a `chmod 600` env file or systemd `EnvironmentFile=`):

```bash
HOST=127.0.0.1
PORT=8080
DATA_DIR=/var/lib/apresentforall/data
STATIC_DIR=/opt/apresentforall/static
GOOGLE_CLIENT_ID=123456789012-your-client-id.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=GOCSPX-your-client-secret
GOOGLE_REDIRECT_URI=https://<your-domain>/auth/google/callback
# COOKIE_SECURE defaults to true because GOOGLE_REDIRECT_URI starts with https://
```

**Minimal Caddy config (`Caddyfile`)** *(auto-provisions HTTPS, redirects HTTP → HTTPS, and preserves `Host` automatically)*:

```caddyfile
<your-domain> {
    reverse_proxy 127.0.0.1:8080
}
```

**Minimal Nginx config** *(Nginx defaults `Host` to `$proxy_host`, so `proxy_set_header Host $host;` is essential)*:

```nginx
server {
    listen 80;
    server_name <your-domain>;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name <your-domain>;

    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

**Cloudflare note:** If proxying through Cloudflare, set SSL/TLS encryption mode to **Full (strict)** (never *Flexible*), and ensure no Page/Cache Rules override the app's `Cache-Control: no-store` header on `/auth/*` or `/api/*`.

### Complete OAuth & Runtime Environment Variable Reference

| Variable | Required | Default (Local) | Default (Fly.io) | Notes & Security Warnings |
| --- | :---: | --- | --- | --- |
| `GOOGLE_CLIENT_ID` | **Yes** | *(empty)* | *(secret)* | Passed verbatim (not trimmed); avoid leading/trailing whitespace or quotes. |
| `GOOGLE_CLIENT_SECRET` | **Yes** | *(empty)* | *(secret)* | Passed verbatim (not trimmed); redacted in debug logs. |
| `GOOGLE_REDIRECT_URI` | Recommended | `http://127.0.0.1:3000/auth/google/callback` | `https://<FLY_APP_NAME>.fly.dev/auth/google/callback` | Trimmed. Must match Console **Authorized redirect URI** exactly. Also sets CSRF `allowed_origin` and infers `COOKIE_SECURE=true` when starting with `https://`. |
| `COOKIE_SECURE` | No | `false` *(or `true` if `https://` redirect)* | `true` | Parses `1`/`true`/`yes` or `0`/`false`/`no`. **Never set `COOKIE_SECURE=false` in production** (it strips cookie `Secure`, disables HSTS, and relaxes the CSRF `Host` check to allow `http://`). Enables `Strict-Transport-Security: max-age=31536000; includeSubDomains`. |
| `HOST` / `PORT` | No | `127.0.0.1` / `3000` | `0.0.0.0` / `8080` | Bind address (`Dockerfile` defaults to `0.0.0.0:8080`). |
| `DATA_DIR` | No | `./data` | `/data` | Stores `users/`, `groups/`, `presents/`, and 14-day `sessions/` JSON files (`0700`/`0600`). |
| `GOOGLE_AUTH_URL` | No | `https://accounts.google.com/o/oauth2/v2/auth` | Same | **Local/E2E mock testing only — never override in production.** |
| `GOOGLE_TOKEN_URL` | No | `https://oauth2.googleapis.com/token` | Same | **Local/E2E mock testing only — never override in production** (the server POSTs `GOOGLE_CLIENT_SECRET` here). |
| `GOOGLE_USERINFO_URL` | No | `https://openidconnect.googleapis.com/v1/userinfo` | Same | **Local/E2E mock testing only — never override in production** (overriding to an untrusted host leaks access tokens and enables forged-`sub` account takeover). |
| `RUST_LOG` | No | `apresentforall=info,tower_http=info` | Same | Upstream OAuth error details are logged at `WARN`. |

---

## Step 7: Verify Your Setup End-to-End

Run these five checks to confirm your Google Cloud project and app configuration work end-to-end. *(Steps 1 and 2 work either with `curl` **or simply by opening those URLs directly in your browser**.)*

1. **Check server health** (`https://<your-app-name>.fly.dev/api/health`, `https://<your-domain>/api/health`, or `http://127.0.0.1:3000/api/health`):
   ```bash
   curl -fsS https://<your-app-name>.fly.dev/api/health
   # Expected: {"status":"ok"}
   ```

2. **Confirm OAuth credentials are loaded (without exposing secrets)** — open `/api/deploy/fly-info` in your browser or run:
   ```bash
   curl -fsS https://<your-app-name>.fly.dev/api/deploy/fly-info
   ```
   Look for `"oauth_configured": true` in the JSON response (excerpt of relevant fields):
   ```json
   {
     "default_app_name": "gifts-smith-2026",
     "running_on_fly": true,
     "fly_app_name": "gifts-smith-2026",
     "oauth_configured": true
   }
   ```
   *(If `"oauth_configured"` is `false`, one or both of `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` are missing — see [Troubleshooting](#troubleshooting). Note that `true` confirms non-emptiness; Step 3 confirms Google accepts them.)*

3. **Test full Google Sign-In in a private/incognito window:**
   - Open your exact canonical app URL in a fresh incognito/private browser window.
   - Click **Continue with Google**.
   - **What success looks like:** Google's account chooser shows *"Choose an account to continue to A Present For All"* (your configured **App name**) and asks only to share your name, email address, and profile picture — with no *"Google hasn't verified this app"* warning.
   - Select an authorized Google account and approve sign-in.
   - Confirm you land back on `/` and see your name/avatar in the top header.

4. **Verify session persistence:**
   - Reload the page (`F5` / `Cmd+R`) and confirm you remain signed in.
   - *(Optional technical check)* Press `F12` (`Cmd+Option+I` on macOS) to open DevTools → **Application → Cookies** (Chrome/Edge) or **Storage → Cookies** (Firefox/Safari). Confirm `apfa_session` is set with `HttpOnly`, `SameSite=Lax` (and `Secure` on HTTPS), and that `apfa_oauth_state` has been cleared.

5. **Test sign-out and sign-in cancellation:**
   - Click **Sign out** and confirm you return to the landing screen.
   - *(Optional)* Click **Continue with Google**, then click **Cancel** on Google's screen — confirm you return to `/` with the toast: *"Google sign-in was cancelled. You can try again whenever you are ready."*

---

## Day-2 Operations & Security Maintenance

### Zero-Downtime Client Secret Rotation

Rotate `GOOGLE_CLIENT_SECRET` periodically — or immediately if it is ever exposed. Google allows multiple active secrets on a single Web Application client simultaneously:

1. Open [Google Auth Platform → Clients](https://console.cloud.google.com/auth/clients) and click your OAuth client name.
2. Under **Client secrets**, click **+ Add secret**.
3. Copy the newly generated `GOCSPX-...` secret immediately (both the old and new secrets are now valid simultaneously).
4. Update `GOOGLE_CLIENT_SECRET` in your deployment:
   - **Fly.io** *(reads silently, checks non-empty, imports via stdin, and unsets from shell)*:
     ```bash
     printf 'New GOOGLE_CLIENT_SECRET: ' && IFS= read -rs NEW_GOOGLE_CLIENT_SECRET && printf '\n'
     test -n "$NEW_GOOGLE_CLIENT_SECRET" && \
       printf 'GOOGLE_CLIENT_SECRET=%s\n' "$NEW_GOOGLE_CLIENT_SECRET" \
         | fly secrets import --app <your-app-name>
     unset NEW_GOOGLE_CLIENT_SECRET
     ```
     *(If you deploy via GitHub Actions, also update `GOOGLE_CLIENT_SECRET` under **Settings → Secrets and variables → Actions**!)*
   - **Local / Docker / Self-hosted:** Update your `chmod 600` env file or secret manager and restart the server.
5. Sign in via an incognito window to verify the new secret works end-to-end.
6. Return to **Client secrets** in Google Cloud Console, click **Disable** on the old secret first (reversible safety check), verify login one more time, and then click **Delete** (trash icon) to permanently revoke the old secret.

> **Emergency: If `GOOGLE_CLIENT_SECRET` Is Compromised (Leaked in Git, Logs, or Chat):**
> 1. **Revoke immediately:** If you cannot rotate and deploy a new secret within seconds, **Disable → Delete** the leaked secret in Google Cloud Console *first* and accept brief sign-in downtime rather than leaving it active.
> 2. **If pushed to Git:** A follow-up `git rm` commit does **not** remove a secret from Git history — treat the secret as permanently compromised, revoke it in Google Cloud Console immediately, and optionally scrub repository history with `git filter-repo` if the repo is private.
> 3. **Blast radius:** Leaking `GOOGLE_CLIENT_SECRET` alone cannot forge opaque `apfa_session` cookies or read Google user data without a live authorization code and PKCE `code_verifier`, but it allows OAuth client impersonation against registered redirect URIs and quota abuse — rotate it immediately.

### Migrating from `*.fly.dev` to a Custom Domain

1. Open [Google Auth Platform → Clients](https://console.cloud.google.com/auth/clients) → your Production Client.
2. Add `https://<your-domain>/auth/google/callback` under **Authorized redirect URIs** (and optionally `https://<your-domain>` under **Authorized JavaScript origins**) while temporarily keeping the old `*.fly.dev` URI.
3. Click **Save** and wait ~5 minutes for Google propagation.
4. Configure your custom domain TLS certificate in Fly.io, then deploy with `--redirect-uri`:
   ```bash
   ./scripts/deploy_fly.sh \
     --app <your-app-name> \
     --region iad \
     --redirect-uri "https://<your-domain>/auth/google/callback"
   ```
   > **Important:** After migrating to a custom domain, always pass `--redirect-uri` when running `./scripts/deploy_fly.sh`, and **do not re-run the default `.github/workflows/fly-deploy.yml` workflow** (it omits `--redirect-uri` and will silently overwrite `GOOGLE_REDIRECT_URI` back to `https://<your-app-name>.fly.dev/auth/google/callback`, breaking sign-in).
5. Test sign-in at `https://<your-domain>` (because `apfa_session` is host-only, users who were previously signed in on `*.fly.dev` will sign in once on the new domain).
6. Once verified, remove the old `*.fly.dev` URI from Google Cloud Console and click **Save** so users always authenticate through a single canonical origin.
7. *(Optional)* Now that you own the domain, you can verify your root domain in Google Search Console, add it to **Branding → Authorized domains**, upload a custom **App logo**, and submit for Brand Verification in **Verification Center**.

### Managing Test Users, Revoking Active Sessions & Inspecting Logs

- **Add/remove Test users (`Testing` mode):** Go to **Google Auth Platform → Audience → Test users** → **+ Add users** (or trash icon) → **Save**. Changes take effect within seconds to ~2 minutes.
- **Switch `Testing` ↔ `In production`:** **Google Auth Platform → Audience → Publish app** (or **Back to testing**) → **Confirm**.
- **Immediately revoke a user's active 14-day session:** Removing a user from Test users blocks *future* Google sign-ins, but does not end an already-active `apfa_session`. Because **A Present For All** reads `<DATA_DIR>/sessions/*.json` directly from disk with no in-memory session cache, deleting a user's session file(s) takes effect **immediately on the next request (no server restart required)**:
  ```bash
  # Local / self-hosted — Step 1: find the user's "id" (usr_...)
  grep -rn '"email": "user@example.com"' ./data/users/

  # Local / self-hosted — Step 2: delete that user's active session file(s) (replace usr_<id>)
  grep -rl '"user_id": "usr_<id>"' ./data/sessions/ | xargs -r rm -f

  # Fly.io — Step 1: find the user's "id" (usr_...)
  fly ssh console --app <your-app-name> -C 'grep -rn "user@example.com" /data/users/'

  # Fly.io — Step 2: delete that user's active session file(s) (replace usr_<id>)
  fly ssh console --app <your-app-name> -C 'sh -c '\''grep -rl "\"user_id\": \"usr_<id>\"" /data/sessions/ | xargs -r rm -f'\'''
  ```
  *(To force-logout **all** users immediately, remove all files inside `<DATA_DIR>/sessions/`.)*
- **Inspecting server logs when debugging OAuth:**
  - Local: terminal running `cargo run` (increase detail with `RUST_LOG=apresentforall=debug,tower_http=debug cargo run`)
  - Docker: `docker logs <container-name>`
  - Fly.io: `fly logs --app <your-app-name>`

### Credential Hygiene Checklist

- Never commit `GOOGLE_CLIENT_SECRET`, `.env` / `.env.*` files, or downloaded `client_secret_*.json` files to Git.
- Never pass secrets directly as CLI flags (`fly secrets set ...` exposes them in shell history and process tables); prefer silent `IFS= read -rs` + stdin (`fly secrets import`) or GitHub Actions encrypted secrets.
- Keep separate OAuth clients (or projects) for local development and production so `http://localhost` / `http://127.0.0.1` redirect URIs never exist on your production Client ID.
- Request only the minimum scopes (`openid`, `email`, `profile`) and do not enable unused Google Cloud APIs.

---

## Troubleshooting

### Google-Hosted Error Screens (Before Returning to Your App)

| Error Message on Google's Page | Cause | How to Fix |
| --- | --- | --- |
| **`Error 400: redirect_uri_mismatch`** | The `redirect_uri` sent by the app does not match any entry under **Clients → Authorized redirect URIs** character-for-character (or Google hasn't finished propagating your edit yet). | Expand **Error details** on Google's page to see the exact `redirect_uri=` sent. Match scheme (`http`/`https`), host (`127.0.0.1` vs `localhost`), port, and path (`/auth/google/callback` with **no** trailing slash) identically in Google Cloud Console. Wait 5–10 minutes after saving. |
| **`Error 403: access_denied`** — *"has not completed the Google verification process"* | App Audience is **External** in **Testing** mode and the signing-in Google account is not in **Test users** (remember: Google does not auto-exempt the project owner). | Add the user's exact primary Google Account email under **Google Auth Platform → Audience → Test users**, or click **Publish app** on the **Audience** page. |
| **`Error 403: disallowed_useragent`** — *"doesn't comply with Google's secure browsers policy"* | The user opened a shared link inside an embedded mobile app browser (WhatsApp, Instagram, Facebook Messenger, or Gmail WebView). Google blocks OAuth inside in-app WebViews. | Tap the menu (`⋯` / Share) and choose **Open in Safari** or **Open in Chrome** (the device's system browser), then click **Continue with Google**. |
| **`Error 400: admin_policy_enforced`** | The user tried signing in with a work or school Google Workspace account whose IT administrator blocks unapproved third-party apps. | Sign in with a personal `@gmail.com` account (or ask the Workspace administrator to allowlist your Client ID). |
| **`Error 403: org_internal`** | App Audience is set to **Internal** (Google Workspace) and a personal `@gmail.com` or external account tried to sign in. | Go to **Google Auth Platform → Audience → Make external**, then add Test users or publish the app. |
| **`Error 401: invalid_client`** — *"The OAuth client was not found"* | `GOOGLE_CLIENT_ID` is misspelled, truncated, contains leading/trailing spaces, or has literal quote characters (common mistake in Docker `--env-file`). | Re-copy the exact Client ID from **Google Auth Platform → Clients**, remove stray whitespace or quotes, and restart/redeploy. |
| **`Error 401: deleted_client`** | The OAuth client or Google Cloud project was deleted. | Create a new Web Application client (or restore the GCP project within 30 days) and update `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET`. |
| **`Error 400: invalid_request`** | Non-HTTPS redirect URI on a public domain, private LAN IP (`192.168.x.x`), or malformed OAuth URL override. | Use `https://` for any non-loopback host, and verify `GOOGLE_AUTH_URL` is unset (or valid). |
| **Unexpected *"Google hasn't verified this app"* / Brand Verification warning** | An **App logo** or Branding domain link was added without completing Search Console verification, or an extra sensitive/restricted scope was checked. | Open **Google Auth Platform → Branding**, remove the uploaded App logo and optional domain links, click **Save**, and verify **Data Access** lists only `openid`, `userinfo.email`, and `userinfo.profile`. |

### App-Side Errors (At `/auth/google` or `/auth/google/callback`)

| HTTP Response / Symptom | Cause | How to Fix |
| --- | --- | --- |
| **`502 Bad Gateway` (`external_service_error`) immediately on clicking Continue with Google (`GET /auth/google`)** | `GOOGLE_CLIENT_ID` is empty/unset (very common locally if you forgot `set -a && source .env && set +a` before `cargo run`), or `GOOGLE_AUTH_URL` is invalid. | Check `GET /api/deploy/fly-info` (`oauth_configured` will be `false`) and server logs for `WARN ... external service error error=GOOGLE_CLIENT_ID is not configured`. Export/set `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` and restart. |
| **`502 Bad Gateway` (`external_service_error`) after Google redirects back to `/auth/google/callback`** | `GOOGLE_CLIENT_SECRET` is unset, or token exchange (`POST oauth2.googleapis.com/token`) / UserInfo (`GET openidconnect.googleapis.com/v1/userinfo`) failed. Common causes: blank/wrong/untrimmed/quoted `GOOGLE_CLIENT_SECRET`, disabled/deleted secret, expired/reused authorization code (refreshing the callback URL), host clock skew (NTP drift), or >10s network timeout. | Inspect server logs (`fly logs --app <your-app-name>` or local terminal) for `WARN ... external service error` with `error=Google OAuth client credentials are not configured`, `error=OAuth token exchange failed (...)`, or `error=OAuth token request failed: ...`. If Google returned `invalid_client`, verify or rotate `GOOGLE_CLIENT_SECRET`. If `invalid_grant`, restart sign-in cleanly from `/` and check host NTP clock sync. |
| **`401 Unauthorized` (`{"error":"unauthorized","message":"Authentication required"}`) on `/auth/google/callback`** | The `apfa_oauth_state` cookie was missing, did not match, expired (>10 minutes), or the server's in-memory PKCE state was cleared. Common causes:<br>1. **Local host mismatch:** You opened `http://localhost:3000` while `GOOGLE_REDIRECT_URI` used `http://127.0.0.1:3000` (or vice versa).<br>2. **Production host mismatch:** You opened `*.fly.dev` while `GOOGLE_REDIRECT_URI` points to your custom domain.<br>3. **`COOKIE_SECURE=true` over HTTP:** Setting an `https://` redirect URI locally forces `COOKIE_SECURE=true`, so browsers drop cookies on plain `http://`.<br>4. **Fly.io `auto_stop_machines`:** The machine auto-stopped or restarted while you lingered on Google's consent screen, wiping `InMemoryOAuthStateRepository`. | 1. Always access the app via the **exact** same scheme, host, and port as `GOOGLE_REDIRECT_URI`.<br>2. For local HTTP dev, ensure `GOOGLE_REDIRECT_URI` starts with `http://` (and `COOKIE_SECURE` is unset or `false`).<br>3. On Fly.io auto-stop or >10-minute idle consent, simply return to `/` and click **Continue with Google** again. |
| **`400 Bad Request` (`validation_error`: missing `code` or `state`)** | `/auth/google/callback` was visited directly without going through `/auth/google`. | Start the login flow from `/` by clicking **Continue with Google**. |
| **`403 Forbidden` (`csrf_rejected`) on sign-out or API actions after login** | The browser `Origin` matched **neither** `GOOGLE_REDIRECT_URI` nor the forwarded `Host` header (for example, Nginx/reverse proxy rewrote `Host` alongside a mismatched `GOOGLE_REDIRECT_URI`, or `COOKIE_SECURE=true` with an `http://` origin). | Configure your reverse proxy to preserve the original `Host` header (`proxy_set_header Host $host;`), and ensure `GOOGLE_REDIRECT_URI` matches your canonical public `https://` URL. |
| **Redirected to `/` with toast *"Google sign-in was cancelled..."*** | You clicked **Cancel** on Google's consent screen (or Google returned `?error=...` to the callback). | Check server logs for `oauth_error=` if unexpected; otherwise click **Continue with Google** to try again. |

---

## Related Guides

- [`docs/DEPLOY_FLY.md`](./DEPLOY_FLY.md) — Deploying **A Present For All** to Fly.io (persistent volume setup, GitHub Actions workflow, backups, and Day-2 ops)
- [`README.md`](../README.md) — Architecture overview, local development, formal verification, and E2E tests
