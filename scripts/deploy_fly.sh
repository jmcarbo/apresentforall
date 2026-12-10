#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Idempotent Fly.io Deployment Script for "A Present For All"
#
# Provisions (if needed) a single-machine stateful Fly.io app backed by a
# persistent Fly Volume ("apfa_data" -> "/data"), stages Google OAuth2 secrets
# (and optional Resend email secrets when configured) via stdin (never exposed
# in CLI argv or logs), renders a region/app-specific temporary fly.toml,
# deploys with --remote-only --ha=false, and verifies the live /api/health
# endpoint.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

VOLUME_NAME="apfa_data"
APP_NAME="${FLY_APP_NAME:-apresentforall}"
REGION="${FLY_REGION:-iad}"
ORG="${FLY_ORG:-personal}"
VOLUME_SIZE="${FLY_VOLUME_SIZE_GB:-1}"
REDIRECT_URI=""
DRY_RUN=false
CHECK_ENV=false
SKIP_HEALTH_CHECK=false

HEALTH_CHECK_MAX_ATTEMPTS="${HEALTH_CHECK_MAX_ATTEMPTS:-12}"
HEALTH_CHECK_INTERVAL_SECS="${HEALTH_CHECK_INTERVAL_SECS:-5}"

TMP_FLY_TOML=""

cleanup() {
    if [[ -n "${TMP_FLY_TOML:-}" ]]; then
        rm -f "$TMP_FLY_TOML"
    fi
}
trap cleanup EXIT

usage() {
    cat <<'EOF'
Usage: ./scripts/deploy_fly.sh [OPTIONS]

Idempotently provision and deploy "A Present For All" to Fly.io (single machine + persistent volume).

Options:
  --app <name>            Fly.io app name (default: $FLY_APP_NAME or apresentforall)
  --region <code3>        3-letter Fly.io region code (default: $FLY_REGION or iad)
  --org <slug>            Fly.io organization slug (default: $FLY_ORG or personal)
  --volume-size <gb>      Persistent volume size in GB, 1..500 (default: 1)
  --redirect-uri <url>    HTTPS Google OAuth2 callback URL
                          (default: https://<app>.fly.dev/auth/google/callback)
  --dry-run               Validate inputs and print planned commands without invoking flyctl
  --check-env             Validate inputs and report required secret status (SET/MISSING)
  --skip-health-check     Skip post-deploy HTTP /api/health verification
  -h, --help              Show this help message and exit

Required Environment Variables (never printed to stdout/stderr):
  FLY_API_TOKEN           Fly.io API / deploy token
  GOOGLE_CLIENT_ID        Google OAuth 2.0 Web Client ID
  GOOGLE_CLIENT_SECRET    Google OAuth 2.0 Web Client Secret

Optional Email (Resend) Environment Variables (never printed to stdout/stderr):
  RESEND_API_KEY              Resend API key (enables optional transactional email notifications)
  MAIL_FROM                   Sender address, e.g. 'A Present For All <gifts@yourdomain.com>'
  MAIL_REPLY_TO               Optional Reply-To email address
  APP_PUBLIC_URL              Optional public app base URL for email links
                              (omitted when unset so the app derives it from GOOGLE_REDIRECT_URI or FLY_APP_NAME)

Optional Environment Variables:
  FLYCTL_BIN                  Override flyctl binary path (defaults to flyctl, fallback: fly)
  HEALTH_CHECK_URL            Override health check URL (default: https://<app>.fly.dev/api/health)
  HEALTH_CHECK_MAX_ATTEMPTS   Health check retry count, >= 1 (default: 12)
  HEALTH_CHECK_INTERVAL_SECS  Seconds between health check retries, >= 1 (default: 5)
EOF
}

log_info() {
    printf '[INFO] %s\n' "$*"
}

log_error() {
    printf '[ERROR] %s\n' "$*" >&2
}

require_arg_value() {
    local flag="$1"
    local remaining="$2"
    if [[ "$remaining" -lt 2 ]]; then
        log_error "Option ${flag} requires a value."
        exit 2
    fi
}

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --app)
                require_arg_value "$1" "$#"
                APP_NAME="$2"
                shift 2
                ;;
            --region)
                require_arg_value "$1" "$#"
                REGION="$2"
                shift 2
                ;;
            --org)
                require_arg_value "$1" "$#"
                ORG="$2"
                shift 2
                ;;
            --volume-size)
                require_arg_value "$1" "$#"
                VOLUME_SIZE="$2"
                shift 2
                ;;
            --redirect-uri)
                require_arg_value "$1" "$#"
                REDIRECT_URI="$2"
                shift 2
                ;;
            --dry-run)
                DRY_RUN=true
                shift
                ;;
            --check-env)
                CHECK_ENV=true
                shift
                ;;
            --skip-health-check)
                SKIP_HEALTH_CHECK=true
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                log_error "Unknown option: $1"
                usage >&2
                exit 2
                ;;
        esac
    done

    if [[ -z "$REDIRECT_URI" ]]; then
        REDIRECT_URI="https://${APP_NAME}.fly.dev/auth/google/callback"
    fi
}

validate_inputs() {
    local app_re='^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$'
    if [[ ! "$APP_NAME" =~ $app_re ]]; then
        log_error "Invalid --app name '${APP_NAME}'. Must match ${app_re} (3-63 lowercase DNS characters)."
        exit 2
    fi

    local region_re='^[a-z]{3}$'
    if [[ ! "$REGION" =~ $region_re ]]; then
        log_error "Invalid --region '${REGION}'. Must be a 3-letter lowercase Fly.io region code (e.g. iad, mad, fra)."
        exit 2
    fi

    local org_re='^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
    if [[ ! "$ORG" =~ $org_re ]]; then
        log_error "Invalid --org '${ORG}'. Must match ${org_re} (no leading or trailing hyphen)."
        exit 2
    fi

    local pos_int_re='^[1-9][0-9]*$'
    if [[ ! "$VOLUME_SIZE" =~ $pos_int_re ]] || (( VOLUME_SIZE < 1 || VOLUME_SIZE > 500 )); then
        log_error "Invalid --volume-size '${VOLUME_SIZE}'. Must be an integer between 1 and 500 (GB)."
        exit 2
    fi

    if [[ "$REDIRECT_URI" == *$'\n'* || "$REDIRECT_URI" == *$'\r'* ]]; then
        log_error "Invalid --redirect-uri: must not contain newline or carriage return characters."
        exit 2
    fi

    local redirect_re='^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~:/?#@!%+=,-]*)?$'
    if [[ ! "$REDIRECT_URI" =~ $redirect_re ]]; then
        log_error "Invalid --redirect-uri '${REDIRECT_URI}'. Must be a valid https:// URL without spaces or shell metacharacters."
        exit 2
    fi

    if [[ ! "$HEALTH_CHECK_MAX_ATTEMPTS" =~ $pos_int_re ]]; then
        log_error "Invalid HEALTH_CHECK_MAX_ATTEMPTS '${HEALTH_CHECK_MAX_ATTEMPTS}'. Must match ${pos_int_re}."
        exit 2
    fi

    if [[ ! "$HEALTH_CHECK_INTERVAL_SECS" =~ $pos_int_re ]]; then
        log_error "Invalid HEALTH_CHECK_INTERVAL_SECS '${HEALTH_CHECK_INTERVAL_SECS}'. Must match ${pos_int_re}."
        exit 2
    fi
}

check_secrets_status() {
    local missing=0
    local var_name
    for var_name in FLY_API_TOKEN GOOGLE_CLIENT_ID GOOGLE_CLIENT_SECRET; do
        if [[ -n "${!var_name:-}" ]]; then
            printf '  %-22s SET\n' "${var_name}:"
        else
            printf '  %-22s MISSING\n' "${var_name}:"
            missing=1
        fi
    done
    return "$missing"
}

check_optional_mail_status() {
    local var_name
    for var_name in RESEND_API_KEY MAIL_FROM MAIL_REPLY_TO APP_PUBLIC_URL; do
        if [[ -n "${!var_name:-}" ]]; then
            printf '  %-22s SET\n' "${var_name}:"
        else
            printf '  %-22s NOT SET (optional)\n' "${var_name}:"
        fi
    done
}

validate_secret_values() {
    local var_name val
    for var_name in \
        FLY_API_TOKEN \
        GOOGLE_CLIENT_ID \
        GOOGLE_CLIENT_SECRET \
        RESEND_API_KEY \
        MAIL_FROM \
        MAIL_REPLY_TO \
        APP_PUBLIC_URL; do
        val="${!var_name:-}"
        if [[ "$val" == *$'\n'* || "$val" == *$'\r'* ]]; then
            log_error "Environment variable ${var_name} must not contain newline or carriage return characters."
            exit 2
        fi
    done
}

emit_secrets_payload() {
    printf 'GOOGLE_CLIENT_ID=%s\n' "$GOOGLE_CLIENT_ID"
    printf 'GOOGLE_CLIENT_SECRET=%s\n' "$GOOGLE_CLIENT_SECRET"
    printf 'GOOGLE_REDIRECT_URI=%s\n' "$REDIRECT_URI"
    if [[ -n "${RESEND_API_KEY:-}" ]]; then
        printf 'RESEND_API_KEY=%s\n' "$RESEND_API_KEY"
    fi
    if [[ -n "${MAIL_FROM:-}" ]]; then
        printf 'MAIL_FROM=%s\n' "$MAIL_FROM"
    fi
    if [[ -n "${MAIL_REPLY_TO:-}" ]]; then
        printf 'MAIL_REPLY_TO=%s\n' "$MAIL_REPLY_TO"
    fi
    if [[ -n "${APP_PUBLIC_URL:-}" ]]; then
        printf 'APP_PUBLIC_URL=%s\n' "$APP_PUBLIC_URL"
    fi
}

resolve_flyctl() {
    if [[ -n "${FLYCTL_BIN:-}" ]]; then
        if [[ -x "$FLYCTL_BIN" ]] || command -v "$FLYCTL_BIN" >/dev/null 2>&1; then
            printf '%s\n' "$FLYCTL_BIN"
            return 0
        fi
        log_error "FLYCTL_BIN='${FLYCTL_BIN}' is not executable or not found on PATH."
        exit 1
    fi

    if command -v flyctl >/dev/null 2>&1; then
        command -v flyctl
        return 0
    fi

    if command -v fly >/dev/null 2>&1; then
        command -v fly
        return 0
    fi

    log_error "flyctl (or fly) CLI not found on PATH. Install it from https://fly.io/docs/flyctl/install/"
    exit 1
}

# Prints unique sorted region codes (one per line) for all non-destroyed volumes
# matching `vol_name`. Exits non-zero if `volumes_json` is not valid JSON array.
list_active_volume_regions() {
    local volumes_json="$1"
    local vol_name="$2"

    if [[ -z "$volumes_json" ]]; then
        log_error "flyctl volumes list returned empty output."
        return 1
    fi

    if command -v jq >/dev/null 2>&1; then
        printf '%s' "$volumes_json" | jq -er \
            --arg name "$vol_name" \
            'if type != "array" then error("expected JSON array") else [.[] | select(.name == $name and ((.state // "") | ascii_downcase) != "destroyed") | .region] | unique | sort | .[] end'
        local rc=$?
        # jq -e returns exit code 0 when output is non-empty, or 4 when empty sequence with no values.
        # Validate explicitly that jq succeeded on valid array JSON without failing on empty match.
        if [[ "$rc" -eq 0 || "$rc" -eq 4 ]]; then
            return 0
        fi
        return 1
    fi

    if command -v python3 >/dev/null 2>&1; then
        printf '%s' "$volumes_json" | python3 -c '
import json, sys
vol_name = sys.argv[1]
try:
    data = json.load(sys.stdin)
except Exception as exc:
    sys.stderr.write(f"Failed to parse volumes JSON: {exc}\n")
    sys.exit(1)
if not isinstance(data, list):
    sys.stderr.write("Expected JSON array from flyctl volumes list\n")
    sys.exit(1)
regions = sorted({
    str(v.get("region", ""))
    for v in data
    if isinstance(v, dict)
    and v.get("name") == vol_name
    and str(v.get("state", "")).lower() != "destroyed"
    and v.get("region")
})
for r in regions:
    print(r)
' "$vol_name"
        return $?
    fi

    log_error "Neither jq nor python3 is available to parse Fly.io volumes JSON."
    return 1
}

generate_deploy_fly_toml() {
    local template_path="${REPO_ROOT}/fly.toml"
    if [[ ! -f "$template_path" ]]; then
        log_error "Missing fly.toml template at ${template_path}."
        exit 1
    fi

    local auto_extend_limit=$(( VOLUME_SIZE + 1 ))
    if (( auto_extend_limit > 500 )); then
        auto_extend_limit=500
    fi
    TMP_FLY_TOML="$(mktemp "${REPO_ROOT}/.tmp-fly-XXXXXX.toml")"
    sed -E \
        -e "s|^app = \".*\"|app = \"${APP_NAME}\"|" \
        -e "s|^primary_region = \".*\"|primary_region = \"${REGION}\"|" \
        -e "s|^([[:space:]]*)initial_size = \".*\"|\\1initial_size = \"${VOLUME_SIZE}gb\"|" \
        -e "s|^([[:space:]]*)auto_extend_size_limit = \".*\"|\\1auto_extend_size_limit = \"${auto_extend_limit}gb\"|" \
        "$template_path" > "$TMP_FLY_TOML"
}

print_dry_run_plan() {
    local health_url="${HEALTH_CHECK_URL:-https://${APP_NAME}.fly.dev/api/health}"
    local auto_extend_limit=$(( VOLUME_SIZE + 1 ))
    if (( auto_extend_limit > 500 )); then
        auto_extend_limit=500
    fi
    log_info "Dry-run mode enabled: no flyctl or network commands will be executed."
    log_info "Target configuration:"
    printf '  App name:      %s\n' "$APP_NAME"
    printf '  Region:        %s\n' "$REGION"
    printf '  Organization:  %s\n' "$ORG"
    printf '  Volume:        %s (%s GB -> /data, max auto-extend %s GB)\n' "$VOLUME_NAME" "$VOLUME_SIZE" "$auto_extend_limit"
    printf '  Redirect URI:  %s\n' "$REDIRECT_URI"
    log_info "Required environment secrets (values are never printed):"
    check_secrets_status || true
    log_info "Optional email (Resend) secrets (values are never printed):"
    check_optional_mail_status

    local secret_preview="GOOGLE_CLIENT_ID=<REDACTED>\\nGOOGLE_CLIENT_SECRET=<REDACTED>\\nGOOGLE_REDIRECT_URI=${REDIRECT_URI}\\n"
    local mail_staged=false
    if [[ -n "${RESEND_API_KEY:-}" ]]; then
        secret_preview+="RESEND_API_KEY=<REDACTED>\\n"
        mail_staged=true
    fi
    if [[ -n "${MAIL_FROM:-}" ]]; then
        secret_preview+="MAIL_FROM=<REDACTED>\\n"
        mail_staged=true
    fi
    if [[ -n "${MAIL_REPLY_TO:-}" ]]; then
        secret_preview+="MAIL_REPLY_TO=<REDACTED>\\n"
        mail_staged=true
    fi
    if [[ -n "${APP_PUBLIC_URL:-}" ]]; then
        secret_preview+="APP_PUBLIC_URL=<REDACTED>\\n"
        mail_staged=true
    fi

    printf '\nPlanned commands:\n'
    printf '  1. flyctl status --app %s --json\n' "$APP_NAME"
    printf '     # If app does not exist:\n'
    printf '     flyctl apps create %s --org %s\n' "$APP_NAME" "$ORG"
    printf '  2. flyctl volumes list --app %s --json\n' "$APP_NAME"
    printf '     # Abort if an active "%s" volume exists in another region (prevents split-brain)\n' "$VOLUME_NAME"
    printf '     # If no active "%s" volume exists:\n' "$VOLUME_NAME"
    printf '     flyctl volumes create %s --app %s --region %s --size %s --yes\n' "$VOLUME_NAME" "$APP_NAME" "$REGION" "$VOLUME_SIZE"
    if [[ "$mail_staged" == "true" ]]; then
        printf '     # Optional Resend email secrets will be staged via stdin (values redacted)\n'
    else
        printf '     # Optional Resend email secrets not configured (email notifications disabled)\n'
    fi
    printf '  3. printf '\''%s'\'' | flyctl secrets import --app %s --stage\n' "$secret_preview" "$APP_NAME"
    printf '  4. Generate temporary fly.toml with app="%s", primary_region="%s", initial_size="%sgb", auto_extend_size_limit="%sgb"\n' "$APP_NAME" "$REGION" "$VOLUME_SIZE" "$auto_extend_limit"
    printf '     flyctl deploy --config <generated-fly.toml> --dockerfile Dockerfile --app %s --remote-only --ha=false --yes\n' "$APP_NAME"
    if [[ "$SKIP_HEALTH_CHECK" == "true" ]]; then
        printf '  5. Health check skipped (--skip-health-check)\n'
    else
        printf '  5. curl -fsS %s (with retries)\n' "$health_url"
    fi
}

verify_health() {
    local health_url="${HEALTH_CHECK_URL:-https://${APP_NAME}.fly.dev/api/health}"
    log_info "Verifying live health endpoint: ${health_url}"

    local attempt=1
    while (( attempt <= HEALTH_CHECK_MAX_ATTEMPTS )); do
        if curl -fsS --max-time 5 "$health_url" >/dev/null 2>&1; then
            log_info "Health check passed on attempt ${attempt}/${HEALTH_CHECK_MAX_ATTEMPTS}."
            return 0
        fi
        if (( attempt < HEALTH_CHECK_MAX_ATTEMPTS )); then
            log_info "Health check attempt ${attempt}/${HEALTH_CHECK_MAX_ATTEMPTS} not ready yet; retrying in ${HEALTH_CHECK_INTERVAL_SECS}s..."
            sleep "$HEALTH_CHECK_INTERVAL_SECS"
        fi
        attempt=$((attempt + 1))
    done

    log_error "Health check failed after ${HEALTH_CHECK_MAX_ATTEMPTS} attempts: ${health_url}"
    return 1
}

main() {
    parse_args "$@"
    validate_inputs

    if [[ "$CHECK_ENV" == "true" ]]; then
        log_info "Configuration inputs validated successfully."
        printf '  App name:      %s\n' "$APP_NAME"
        printf '  Region:        %s\n' "$REGION"
        printf '  Organization:  %s\n' "$ORG"
        printf '  Volume:        %s (%s GB)\n' "$VOLUME_NAME" "$VOLUME_SIZE"
        printf '  Redirect URI:  %s\n' "$REDIRECT_URI"
        log_info "Required environment secrets:"
        local required_ok=true
        if ! check_secrets_status; then
            required_ok=false
        fi
        log_info "Optional email (Resend) secrets:"
        check_optional_mail_status
        if [[ "$required_ok" == "true" ]]; then
            validate_secret_values
            log_info "All required environment secrets are SET."
            exit 0
        else
            log_error "One or more required environment secrets are MISSING."
            exit 1
        fi
    fi

    if [[ "$DRY_RUN" == "true" ]]; then
        validate_secret_values
        print_dry_run_plan
        exit 0
    fi

    log_info "Checking required environment secrets..."
    local deploy_required_ok=true
    if ! check_secrets_status; then
        deploy_required_ok=false
    fi
    log_info "Optional email (Resend) secrets:"
    check_optional_mail_status
    if [[ "$deploy_required_ok" != "true" ]]; then
        log_error "Missing one or more required secrets (FLY_API_TOKEN, GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET)."
        exit 1
    fi
    validate_secret_values

    local flyctl
    flyctl="$(resolve_flyctl)"

    cd "$REPO_ROOT"

    # 1. Ensure Fly app exists (idempotent)
    log_info "Checking whether Fly.io app '${APP_NAME}' exists..."
    if "$flyctl" status --app "$APP_NAME" --json >/dev/null 2>&1; then
        log_info "App '${APP_NAME}' already exists; skipping creation."
    else
        log_info "Creating Fly.io app '${APP_NAME}' in organization '${ORG}'..."
        "$flyctl" apps create "$APP_NAME" --org "$ORG"
    fi

    # 2. Ensure persistent volume exists without creating cross-region split-brain
    log_info "Inspecting persistent volumes named '${VOLUME_NAME}' for app '${APP_NAME}'..."
    local volumes_json=""
    volumes_json="$("$flyctl" volumes list --app "$APP_NAME" --json)"

    local active_regions=""
    if ! active_regions="$(list_active_volume_regions "$volumes_json" "$VOLUME_NAME")"; then
        log_error "Failed to parse volumes list JSON from flyctl; aborting to avoid duplicate volume creation."
        exit 1
    fi

    if [[ -n "$active_regions" ]] && printf '%s\n' "$active_regions" | grep -Fxq "$REGION"; then
        log_info "Volume '${VOLUME_NAME}' already exists in region '${REGION}'; skipping creation."
    elif [[ -n "$active_regions" ]]; then
        local existing_csv
        existing_csv="$(printf '%s\n' "$active_regions" | paste -sd ',' -)"
        log_error "Active volume '${VOLUME_NAME}' already exists in region(s) '${existing_csv}', not '${REGION}'. Aborting to prevent cross-region plain-file split-brain! Re-run with --region matching an existing region."
        exit 1
    else
        log_info "Creating volume '${VOLUME_NAME}' (${VOLUME_SIZE} GB) in region '${REGION}'..."
        "$flyctl" volumes create "$VOLUME_NAME" \
            --app "$APP_NAME" \
            --region "$REGION" \
            --size "$VOLUME_SIZE" \
            --yes
    fi

    # 3. Stage runtime secrets via stdin (never exposed in process argv or logs)
    local staged_mail_keys=()
    if [[ -n "${RESEND_API_KEY:-}" ]]; then
        staged_mail_keys+=("RESEND_API_KEY")
    fi
    if [[ -n "${MAIL_FROM:-}" ]]; then
        staged_mail_keys+=("MAIL_FROM")
    fi
    if [[ -n "${MAIL_REPLY_TO:-}" ]]; then
        staged_mail_keys+=("MAIL_REPLY_TO")
    fi
    if [[ -n "${APP_PUBLIC_URL:-}" ]]; then
        staged_mail_keys+=("APP_PUBLIC_URL")
    fi

    if (( ${#staged_mail_keys[@]} > 0 )); then
        log_info "Staging OAuth2 + optional Resend email secrets (${staged_mail_keys[*]}) via stdin for '${APP_NAME}' (redirect URI: ${REDIRECT_URI})..."
    else
        log_info "Staging OAuth2 secrets via stdin for '${APP_NAME}' (redirect URI: ${REDIRECT_URI})..."
    fi
    emit_secrets_payload | "$flyctl" secrets import --app "$APP_NAME" --stage

    # 4. Generate temporary fly.toml with target app, primary_region, and initial_size,
    #    then deploy single-machine stateful app (--ha=false prevents volume split-brain)
    generate_deploy_fly_toml
    log_info "Deploying '${APP_NAME}' to region '${REGION}' (--remote-only --ha=false)..."
    "$flyctl" deploy \
        --config "$TMP_FLY_TOML" \
        --dockerfile "${REPO_ROOT}/Dockerfile" \
        --app "$APP_NAME" \
        --remote-only \
        --ha=false \
        --yes

    # 5. Verify live health endpoint
    if [[ "$SKIP_HEALTH_CHECK" == "true" ]]; then
        log_info "Skipping health check (--skip-health-check)."
    else
        verify_health
    fi

    # 6. Post-deploy summary
    local app_url="https://${APP_NAME}.fly.dev"
    printf '\n'
    printf '==============================================================================\n'
    printf 'Deployment complete: A Present For All\n'
    printf '==============================================================================\n'
    printf 'Live App URL:                       %s\n' "$app_url"
    printf 'Health Check Endpoint:              %s/api/health\n' "$app_url"
    printf 'Primary Region:                     %s\n' "$REGION"
    printf 'Persistent Volume:                  %s -> /data (%s GB)\n' "$VOLUME_NAME" "$VOLUME_SIZE"
    if [[ -n "${RESEND_API_KEY:-}" ]]; then
        printf 'Email Notifications (Resend):       ENABLED\n'
    else
        printf 'Email Notifications (Resend):       Disabled (optional; set RESEND_API_KEY to enable)\n'
    fi
    printf '\n'
    printf 'Google Cloud Console OAuth 2.0 Settings (must match exactly):\n'
    printf '  Authorized JavaScript Origin:     %s\n' "$app_url"
    printf '  Authorized Redirect URI:          %s\n' "$REDIRECT_URI"
    printf '==============================================================================\n'
}

main "$@"
