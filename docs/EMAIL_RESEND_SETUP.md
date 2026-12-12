# Third-Party Email Setup with Resend

**A Present For All** supports optional, privacy-preserving transactional email notifications powered by [Resend](https://resend.com). Email delivery is **100% opt-in**: if `RESEND_API_KEY` is not set, the application runs normally with email delivery gracefully disabled, and existing deployments continue to work with zero configuration changes.

---

## Environment Variables

| Variable | Required for Email? | Example | Description |
| --- | :---: | --- | --- |
| `RESEND_API_KEY` | Yes (to enable mail) | `<your-resend-api-key>` | Scoped Resend API key with **Sending access**. Never commit this value to Git or echo it in logs. |
| `MAIL_FROM` | Recommended | `A Present For All <gifts@yourdomain.com>` | Verified sender address (`Display Name <user@domain>` or `user@domain`). **Default when omitted:** `A Present For All <onboarding@resend.dev>` (subject to Resend's sandbox restriction—can only deliver to your own Resend account email). |
| `MAIL_REPLY_TO` | No | `organizer@yourdomain.com` | Optional `Reply-To` address for recipient replies. |
| `APP_PUBLIC_URL` | No | `https://gifts.yourdomain.com` | Optional public base URL used to build deep links inside emails. When omitted, `./scripts/deploy_fly.sh` does not stage it so the app cleanly derives it from `GOOGLE_REDIRECT_URI` (preserving custom domains passed via `--redirect-uri`) with fallback to `https://<FLY_APP_NAME>.fly.dev`. |

> **Security Note:** `./scripts/deploy_fly.sh` rejects embedded newline (`\n`) or carriage return (`\r`) characters in all email environment variables and stages them exclusively over `flyctl secrets import --stage` stdin—never in CLI arguments or logs.

---

## Step 1: Create a Free Resend Account

1. Sign up at [resend.com](https://resend.com).
2. Resend's free tier includes **3,000 emails/month** (up to **100 emails/day**), which is more than enough for family, friend, and team gift circles.
3. Verify your account email address when prompted.

---

## Step 2: Verify a Sending Domain (or Use Sandbox Mode)

### Option A: Production — Verify Your Own Domain (Recommended)

To send circle invites, reminders, and gift updates to family and friends, verify a domain (or subdomain such as `gifts.yourdomain.com`) in Resend:

1. In the Resend Dashboard, open **Domains → Add Domain**.
2. Enter your domain or dedicated subdomain (e.g. `gifts.yourdomain.com`) and choose the sending region closest to your Fly.io app (e.g. `us-east-1` or `eu-west-1`).
3. Add the DNS records Resend displays at your DNS provider (Cloudflare, Route 53, Namecheap, Porkbun, etc.):
   - **DKIM (`TXT`)**: Cryptographically signs outgoing messages so inbox providers trust your sender identity.
   - **SPF (`TXT` + `MX` on the `send` subdomain)**: Authorizes Resend's mail servers to deliver bounce-handled mail on your domain's behalf.
   - **DMARC (`TXT` on `_dmarc`, optional but recommended)**: e.g. `v=DMARC1; p=none;` to improve inbox placement.
4. Click **Verify DNS Records** in Resend. Verification usually completes within a few minutes (up to 48 hours depending on DNS TTL).
5. Once status shows **Verified**, set:
   ```text
   MAIL_FROM=A Present For All <gifts@yourdomain.com>
   ```

### Option B: Quick Sandbox Testing (`onboarding@resend.dev`)

If you want to test the integration before configuring DNS:

1. Set `MAIL_FROM="A Present For All <onboarding@resend.dev>"`.
2. **Important Resend sandbox limitation:** Emails sent from `onboarding@resend.dev` can **only** be delivered to the single email address registered to your own Resend account. Attempting to email other gift-circle members from `onboarding@resend.dev` will return a `403` validation error from Resend until you verify a domain under **Option A**.

---

## Step 3: Generate a Scoped Sending-Only API Key

Follow the principle of least privilege when creating your API key:

1. Open **Resend Dashboard → API Keys → Create API Key**.
2. Give it a clear name, e.g. `apresentforall-prod`.
3. Under **Permission**, select **Sending access** (do **not** select *Full access*—the app only sends email and never needs to manage domains or keys).
4. Under **Domain**, restrict the key to your verified sending domain (or leave all domains only while testing `onboarding@resend.dev`).
5. Click **Add** and copy the API key immediately—Resend shows the full secret only once.

---

## Step 4: Configure Secrets by Deployment Target

### 1. Local Development (`.env` or Shell)

Never commit `.env` to version control (`.env` is already listed in `.gitignore` and `.dockerignore`).

Create a local file with restrictive permissions (`chmod 600`):

```bash
umask 077
cat > .env.local <<'EOF'
GOOGLE_CLIENT_ID=your-google-client-id.apps.googleusercontent.com
GOOGLE_CLIENT_SECRET=your-google-client-secret
GOOGLE_REDIRECT_URI=http://127.0.0.1:3000/auth/google/callback

# Optional Resend email configuration
RESEND_API_KEY=<your-resend-api-key>
MAIL_FROM=A Present For All <onboarding@resend.dev>
MAIL_REPLY_TO=you@example.com
APP_PUBLIC_URL=http://127.0.0.1:3000
EOF
```

Load it into your shell and start the server:

```bash
set -a && source .env.local && set +a
cargo run
```

### 2. Fly.io CLI Deployment (`./scripts/deploy_fly.sh`)

Prompt for secrets interactively so they stay out of your shell history:

```bash
export GOOGLE_CLIENT_ID="your-google-client-id.apps.googleusercontent.com"
export MAIL_FROM="A Present For All <gifts@yourdomain.com>"
export MAIL_REPLY_TO="organizer@yourdomain.com"
# Optional: omit APP_PUBLIC_URL so the app derives it from GOOGLE_REDIRECT_URI -> FLY_APP_NAME
# export APP_PUBLIC_URL="https://gifts.yourdomain.com"

printf 'FLY_API_TOKEN: ' && IFS= read -rs FLY_API_TOKEN && printf '\n'
printf 'GOOGLE_CLIENT_SECRET: ' && IFS= read -rs GOOGLE_CLIENT_SECRET && printf '\n'
printf 'RESEND_API_KEY: ' && IFS= read -rs RESEND_API_KEY && printf '\n'
export FLY_API_TOKEN GOOGLE_CLIENT_SECRET RESEND_API_KEY

# Validate required + optional email env vars (values are never printed)
./scripts/deploy_fly.sh --app your-app-name --region iad --check-env

# Preview planned Fly.io actions safely
./scripts/deploy_fly.sh --app your-app-name --region iad --dry-run

# Deploy & stage OAuth2 + Resend secrets via stdin
./scripts/deploy_fly.sh --app your-app-name --region iad

unset FLY_API_TOKEN GOOGLE_CLIENT_SECRET RESEND_API_KEY
```

To add or rotate Resend secrets on an **already-running** Fly.io app without a full rebuild, pipe them via stdin (avoid passing secrets in CLI argv):

```bash
printf 'RESEND_API_KEY: ' && IFS= read -rs RESEND_API_KEY && printf '\n'
printf 'RESEND_API_KEY=%s\nMAIL_FROM=%s\nAPP_PUBLIC_URL=%s\n' \
  "$RESEND_API_KEY" \
  "A Present For All <gifts@yourdomain.com>" \
  "https://your-app-name.fly.dev" \
  | fly secrets import --app your-app-name
unset RESEND_API_KEY
```

#### Disabling Email on Fly.io

To disable email notifications and remove all Resend secrets from an existing Fly.io app:

```bash
fly secrets unset RESEND_API_KEY MAIL_FROM MAIL_REPLY_TO APP_PUBLIC_URL --app <your-app-name>
```

### 3. GitHub Actions (1-Click Deploy to Fly.io Workflow)

The [`.github/workflows/fly-deploy.yml`](../.github/workflows/fly-deploy.yml) workflow automatically forwards optional Resend configuration to `./scripts/deploy_fly.sh` when configured, and omits unset values cleanly.

1. In your GitHub repository, open **Settings → Secrets and variables → Actions → Secrets** and keep the required secrets (`FLY_API_TOKEN`, `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`) plus the optional secret:
   - `RESEND_API_KEY` *(strictly **Repository secret** only)*
2. Open **Settings → Secrets and variables → Actions → Variables** *(recommended — or **Secrets**; Repository Variables take precedence if both are set)* and optionally add:
   - `MAIL_FROM` *(optional; omitting it defaults to `A Present For All <onboarding@resend.dev>` sandbox mode)*
   - `MAIL_REPLY_TO` *(optional; bare ASCII email address)*
   - `APP_PUBLIC_URL` *(optional; omitted unless set so the app derives it from `GOOGLE_REDIRECT_URI` or `FLY_APP_NAME`)*
3. Trigger **Actions → Deploy to Fly.io → Run workflow** (try `dry_run: true` first to verify that optional Resend settings are detected as `SET` and redacted).

---

## Step 5: Verify Email Delivery

1. Sign in to your deployed app and click the header **`Mail`** button to open the **`Email & Notifications`** modal.
2. Click **`Send Test Email to Myself`** (`test_email`).
3. Confirm the message arrives in your inbox and appears with status `sent` in **`Personal Email Activity`** (and in **Resend Dashboard → Emails / Logs**).

---

## The 9 Surprise-Shield-Protected Email Capabilities

Every email capability enforces **Recipient Blindness ("Surprise Shield")** at the domain and application layer before any message is constructed or handed to Resend:

| # | Capability (`MailEventKind`) | Trigger | Who Receives It | Surprise Shield Guarantee | Preference Toggle |
| :-: | --- | --- | --- | --- | --- |
| 1 | **Circle Invite** (`circle_invite`) | Manual | Invited friend/family email address | Contains circle name, invite code, and join link only—never claim or wishlist status. | Direct user action |
| 2 | **Shopping List Summary** (`shopping_list_summary`) | Manual | Authenticated buyer's own Google-OAuth-verified account email only | Summarizes the signed-in buyer’s commitments. Group purchases show their role and individual share. | Direct user action |
| 3 | **Wishlist Reminder** (`wishlist_reminder`) | Manual (organizer only) | Targeted member(s), zero-wish members, or managed person with email | Reminds recipients to add gift ideas—contains zero claim or buyer information. | `all_emails_enabled` + `notify_wishlist_updates` |
| 4 | **Member Joined** (`member_joined`) | Automatic | **Circle organizer (`created_by`) only** (excluding the new joiner) | Announces the new circle member to the organizer without exposing any claim state. | `all_emails_enabled` + `notify_invites_and_membership` |
| 5 | **Wish Added** (`wish_added`) | Automatic | **Opted-in circle members (excluding the actor who added the wish)** | Lets fellow gift-givers know a new wish was added without exposing claim state. | `all_emails_enabled` + `notify_wishlist_updates` |
| 6 | **Claimed Wish Edited** (`claimed_wish_edited`) | Automatic | **Each buyer at the time of the edit**, excluding the editor | A recipient change releases the claim and privately alerts each previous buyer. Other edits leave the claim active. | `all_emails_enabled` + `notify_gift_coordination` |
| 7 | **Claimed Wish Removed** (`claimed_wish_removed`) | Automatic | **Each buyer of the removed wish**, excluding the person who removed it | Alerts buyers individually so they can remove the gift from their plans. | `all_emails_enabled` + `notify_gift_coordination` |
| 8 | **Claim Released** (`claim_released`) | Automatic | Other circle members **excluding** the recipient (and subgroup co-recipients) and the former buyer | Sent when the last buyer voluntarily leaves and the gift is available again. | `all_emails_enabled` + `notify_gift_coordination` |
| 9 | **Circle Deleted** (`group_deleted`) | Automatic | Circle members when the creator deletes a circle | Notifies members of circle closure while omitting all claim/buyer metadata from recipient emails. | `all_emails_enabled` + `notify_circle_lifecycle` |

*(In addition, **Test Email** (`test_email`) lets a signed-in user send a self-addressed diagnostic email to verify Resend connectivity.)*

> **Verified-Account-Email Delivery Guarantee:** For authenticated members, all emails are **always** delivered strictly to their Google-OAuth-verified account email—never to circle-directory contact email overrides. This guarantees that no circle member or organizer can ever hijack private buyer alerts (`claimed_wish_edited`, `claimed_wish_removed`) or `shopping_list_summary` emails by editing a contact directory entry.

---

## Per-User Notification Preferences & Activity Privacy

Each user controls their own notification categories. The app saves these preferences per account and encrypts them with the instance key when storage encryption is enabled.

- **`all_emails_enabled`**: Master switch—turning this off pauses all automatic notifications immediately.
- **`notify_invites_and_membership`**: Controls `member_joined` notifications.
- **`notify_wishlist_updates`**: Controls `wish_added` and `wishlist_reminder` notifications.
- **`notify_gift_coordination`**: Controls buyer-only `claimed_wish_edited`, `claimed_wish_removed`, and non-recipient `claim_released` notifications.
- **`notify_circle_lifecycle`**: Controls `group_deleted` notifications.

### Email grouping

In **Mail → Email & Notifications**, choose a delivery option and save preferences. Three new wishes in the same circle within five minutes produce one summary by default. A fourth wish in another circle gets its own email.

| Option | `grouping` | What waits for a summary |
| --- | --- | --- |
| Frequent updates (default) | `smart` | New wishes, member joins and released claims |
| All routine updates | `all` | Frequent updates plus edits and removals of wishes you claimed |
| Send separately | `immediate` | Nothing. Each enabled event uses its individual email. |

Invitations, shopping lists, reminders, test emails and circle closure notices always bypass grouping. Existing permissions and category switches still apply. The first eligible event starts a five-minute window for one account, circle and event type. Later events do not reset it. Each summary shows the circle and event count, even for one event. Open the app for details. The app records one personal activity entry per delivery when logging succeeds.

`GET /api/mail/preferences` returns the selected `grouping`. Existing files without the field use `smart` and retain all opt-outs. A `PUT` that omits the field preserves the saved choice. Changing the option affects future events. Muting a category or pausing automatic mail clears matching queued events.

The app checks eligibility when adding events and again before sending. It uses current circle membership, the verified account address and the latest preferences. Deleted circles and unavailable wishes cannot trigger stale wishlist summaries. A release must still be open for the same recipient. Only previous buyers can receive summaries about edits and removals. A grouped edit is excluded if the buyer has since become a recipient of the gift.

See the [desktop options](../proofs/mail_grouping_en.png), [Arabic mobile options](../proofs/mail_grouping_ar.png) and [rendered email](../proofs/mail_grouping_email.png).

### Delivery recovery

Keep `DATA_DIR/mail_outbox/` on persistent storage with one server per data directory. Each grouped delivery has one file containing identifiers, event counts, the original deadline and a seal flag. Names, addresses and message bodies stay out of these files. The app uses atomic file replacement and applies instance-key encryption when configured.

- **Restart.** Open windows resume with the time remaining. Overdue windows run immediately. Before the first provider call, the app seals the record so new events start another window. Graceful shutdown tries to send early for up to seven seconds. Unfinished records survive a timeout or crash. Disabling mail pauses recovery.
- **Retry.** A failed send, seal or eligibility lookup keeps the batch pending. Once the provider reports success, a logging failure alone does not trigger a resend. The server retries after 30 seconds, doubling the interval to a maximum of 15 minutes. A throttled contributor defers the whole summary. Each attempt rechecks eligibility. Opt-outs, erasure, circle deletion and stale events can cancel delivery. An authorized circle deletion cancels pending mail as its first cleanup step, even if a later deletion step fails. A successful send or cancellation retires the record.
- **Duplicate protection.** Retries use the original activity ID and Resend idempotency key. If the process died before removing the file, the worker skips resending while a matching success remains in the most recent 100 activity entries. A provider acceptance followed by a crash before logging can still produce duplicates outside the provider’s idempotency window. Restoring an old backup can also replay mail.
- **Operations.** Investigate recurring delivery warnings, invalid provider credentials and insufficient disk space. Rejected messages remain pending until resolved or cancelled. Invalid outbox records stop startup so an operator can recover the data. At 2,048 windows or 65,536 occurrences, or if an initial write fails before rename, the server logs the problem and attempts an individual notification without evicting pending work. If the rename succeeds but the directory sync repeatedly fails, the worker keeps that delivery ID, logs the uncertainty and requires a durable seal before sending. A power failure before a successful sync can lose the latest write.

For **new wishes**, the app writes grouped notifications before saving the wish. The circle lock keeps delivery from reading the wish mid-write, even if the request disconnects. After a crash, the worker checks the fresh wish ID against the saved wishes. A wish absent on disk contributes nothing to the summary. Other wishes in the same window still count. Individual messages are dispatched only after successful creation.

For **member joins and claim releases**, the request waits for the outbox after the change. Buyer-only edits and removals enter the queue in a background task to keep claim-dependent I/O off the request path. A crash between these changes and their outbox writes can still miss a notification. The recovery guarantee covers committed outbox entries. Individual delivery remains best effort.

### Verification scope

Run `./scripts/verify_formal.sh` with the Verus version pinned in CI. It verifies the [Rust delivery policy](../src/domain/mail_policy.rs) together with the [protocol model](../formal/gift_protocol_proofs.rs). The grouping rules, wish eligibility check and bounded addition of compressed counts are the functions used by the server.

- Theorems 71–76 cover grouping, fixed windows, exclusive attempts, eligibility filtering, recovery and replay of the same delivery ID.
- Theorem 77 proves an accounting identity by induction over every finite sequence of modeled operations. For each batch, recipient, circle, event kind and event, **initial copies + accepted copies = pending copies + retired copies + cancelled copies**. Retries, failed writes and crashes cannot silently remove a copy. Selective account erasure preserves unrelated copies. Retirement counts the source occurrences in a successfully handled batch. Some may no longer be eligible for the outgoing count.
- Theorem 78 covers staging a fresh wish ID. Recovery preserves a staged occurrence. It can affect a summary only when the wish exists in the circle and passes the current eligibility checks.

The model assumes fresh IDs, atomic file operations, a consistent circle snapshot and a single writer. A write counts as saved when it commits to persistent storage. Provider acceptance, filesystem implementation and task scheduling are outside the proof. Eventual delivery depends on the worker running, continued eligibility, available quota and recovery of storage and the provider. [Rust integration tests](../tests/mail_resend_tests.rs) exercise failed creation and restart. The [browser test](../tests/e2e/test_mail_grouping.py) kills the server with encrypted records pending and checks the recovered messages against a mock provider.

### Isolated Per-User Email Activity Logs

Delivery history (`MailActivityRecord`) is partitioned by `owner_user_id`. Each member can see their own manual sends and automatic delivery attempts addressed to them. Each buyer alert appears only in the receiving buyer’s log.

With immediate buyer alerts (including the default setting), a former buyer whose wish moves to them or their subgroup can still receive the notice about their own released claim. The notice omits the suggestion to claim the gift again. Moving a wish never triggers a group-wide `claim_released` notification.

---

## Troubleshooting

- **Resend returns `403` / "You can only send testing emails to your own email address"**: You are still using `onboarding@resend.dev`. Verify your own domain in Resend (Step 2, Option A) and update `MAIL_FROM`.
- **Resend returns `422` / invalid `from` address**: Ensure `MAIL_FROM` uses a domain with **Verified** status in Resend and contains no line breaks.
- **`./scripts/deploy_fly.sh` exits with code 2 mentioning newline / carriage return**: Re-copy your secret without trailing newlines or pasted multi-line blocks.
- **Emails stay disabled after setting GitHub Secrets**: Re-run the **Deploy to Fly.io** workflow (or `./scripts/deploy_fly.sh`) so the newly added secrets are staged and released onto your Fly Machine.
- **Key rotation**: Create a new Sending-access key in Resend, update `RESEND_API_KEY` via `fly secrets import` (and GitHub Actions secrets), verify with **`Send Test Email to Myself`**, then revoke the old key in Resend.
