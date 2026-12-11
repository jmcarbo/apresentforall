#!/usr/bin/env bash
# Keep keys out of shell traces and the environment of child processes.
set +x
set -euo pipefail
export -n PQ_MASTER_KEY PQ_PREVIOUS_MASTER_KEY

# ==============================================================================
# Idempotent Fly.io Deployment Script for "A Present For All"
#
# Provisions (if needed) a single-machine stateful Fly.io app backed by a
# persistent Fly Volume ("apfa_data" -> "/data"), stages Google OAuth2 secrets
# (and optional Resend email secrets when configured) via stdin (never exposed
# in CLI argv or logs), safely renders a customized temporary fly.toml using a
# section-aware TOML serializer (validated with tomllib), deploys with
# --remote-only --ha=false, and verifies the live /api/health endpoint.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

VOLUME_NAME="${FLY_VOLUME_NAME:-apfa_data}"
APP_NAME="${FLY_APP_NAME:-apresentforall}"
REGION="${FLY_REGION:-iad}"
ORG="${FLY_ORG:-personal}"
VOLUME_SIZE="${FLY_VOLUME_SIZE_GB:-1}"
VOLUME_AUTO_EXTEND_THRESHOLD="${FLY_VOLUME_AUTO_EXTEND_THRESHOLD:-90}"
VOLUME_AUTO_EXTEND_INCREMENT="${FLY_VOLUME_AUTO_EXTEND_INCREMENT_GB:-1}"
VOLUME_AUTO_EXTEND_LIMIT="${FLY_VOLUME_AUTO_EXTEND_LIMIT_GB:-}"

VM_MEMORY="${FLY_VM_MEMORY:-256mb}"
VM_CPU_KIND="${FLY_VM_CPU_KIND:-shared}"
VM_CPUS="${FLY_VM_CPUS:-1}"

AUTO_STOP_MACHINES="${FLY_AUTO_STOP_MACHINES:-stop}"
AUTO_START_MACHINES="${FLY_AUTO_START_MACHINES:-true}"
MIN_MACHINES_RUNNING="${FLY_MIN_MACHINES_RUNNING:-0}"
CONCURRENCY_SOFT_LIMIT="${FLY_CONCURRENCY_SOFT_LIMIT:-50}"
CONCURRENCY_HARD_LIMIT="${FLY_CONCURRENCY_HARD_LIMIT:-100}"

RUST_LOG_VALUE="${RUST_LOG:-apresentforall=info,tower_http=info}"
DEPLOY_REPO_URL_VALUE="${DEPLOY_REPO_URL:-}"
MAIL_PROVIDER_VALUE="${MAIL_PROVIDER:-}"
RESEND_API_BASE_URL_VALUE="${RESEND_API_BASE_URL:-}"
PQ_ENCRYPTION_MODE_VALUE="${PQ_ENCRYPTION_MODE:-}"

REDIRECT_URI="${GOOGLE_REDIRECT_URI:-}"
DRY_RUN=false
CHECK_ENV=false
SKIP_HEALTH_CHECK="${SKIP_HEALTH_CHECK:-false}"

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
  --app <name>                           Fly.io app name (default: $FLY_APP_NAME or apresentforall)
  --region <code3>                       3-letter Fly.io region code (default: $FLY_REGION or iad)
  --org <slug>                           Fly.io organization slug (default: $FLY_ORG or personal)
  --volume-name <name>                   Persistent volume name, 1-30 [a-z0-9_] (default: $FLY_VOLUME_NAME or apfa_data)
  --volume-size <gb>                     Initial persistent volume size in GB, 1..500 (default: $FLY_VOLUME_SIZE_GB or 1)
  --volume-auto-extend-threshold <pct>   Auto-extend threshold %, 0..99 (default: $FLY_VOLUME_AUTO_EXTEND_THRESHOLD or 90)
  --volume-auto-extend-increment <gb>    Auto-extend increment in GB, 1..500 (default: $FLY_VOLUME_AUTO_EXTEND_INCREMENT_GB or 1)
  --volume-auto-extend-limit <gb>        Max auto-extend ceiling in GB, >= volume-size, <= 500
                                         (default: $FLY_VOLUME_AUTO_EXTEND_LIMIT_GB or min(volume-size + 1, 500))
  --vm-memory <size>                     VM RAM: 256mb|512mb|1gb|2gb|4gb|8gb|16gb (default: $FLY_VM_MEMORY or 256mb)
  --vm-cpu-kind <kind>                   VM CPU kind: shared|performance (default: $FLY_VM_CPU_KIND or shared)
  --vm-cpus <n>                          VM vCPUs: 1|2|4|8 (default: $FLY_VM_CPUS or 1)
  --auto-stop-machines <mode>            Idle stop behavior: stop|suspend|off (default: $FLY_AUTO_STOP_MACHINES or stop)
  --auto-start-machines <bool>           Auto-start on HTTP traffic: true|false (default: $FLY_AUTO_START_MACHINES or true)
  --min-machines-running <n>             Minimum running machines: 0|1 (default: $FLY_MIN_MACHINES_RUNNING or 0)
  --concurrency-soft-limit <n>           HTTP request soft concurrency limit, 1..10000 (default: 50)
  --concurrency-hard-limit <n>           HTTP request hard concurrency limit, >= soft limit (default: 100)
  --redirect-uri <url>                   HTTPS Google OAuth2 callback URL
                                         (default: $GOOGLE_REDIRECT_URI or https://<app>.fly.dev/auth/google/callback)
  --rust-log <filter>                    tracing RUST_LOG filter (default: $RUST_LOG or apresentforall=info,tower_http=info)
  --deploy-repo-url <url>                Optional HTTPS GitHub repo URL for DEPLOY_REPO_URL
  --mail-provider <mode>                 Optional mail provider override: resend|disabled (default: auto)
  --resend-api-base-url <url>            Optional HTTPS Resend API base URL (e.g. regional endpoint)
  --pq-encryption-mode <mode>            Optional Post-Quantum storage mode: disabled|pq-hybrid|pq-hybrid-strict (default: auto)
  --dry-run                              Validate inputs and print planned commands without invoking flyctl
  --check-env                            Validate inputs and report required secret status (SET/MISSING)
  --skip-health-check                    Skip post-deploy HTTP /api/health verification
  -h, --help                             Show this help message and exit

Required Environment Variables (never printed to stdout/stderr):
  FLY_API_TOKEN                          Fly.io API / deploy token
  GOOGLE_CLIENT_ID                       Google OAuth 2.0 Web Client ID
  GOOGLE_CLIENT_SECRET                   Google OAuth 2.0 Web Client Secret

Optional Post-Quantum Encryption Environment Variables (never printed to stdout/stderr):
  PQ_MASTER_KEY                          32-byte master key (64 hex, 44 std base64, or 43 base64url) for X-Wing ML-KEM-768+X25519
  PQ_PREVIOUS_MASTER_KEY                 Optional previous 32-byte master key during zero-downtime keyring re-wrap

Optional Post-Quantum Configuration (rendered into fly.toml [env]):
  PQ_ENCRYPTION_MODE                     Optional mode override: disabled|pq-hybrid|pq-hybrid-strict
  PQ_KEY_EPOCH                           Idempotent instance key rotation target (1..64)
  PQ_MIGRATE_ON_STARTUP                  Migrate existing data on startup (true|false, defaults to true only in pq-hybrid)
  PQ_REENCRYPT_RETIRED_ON_STARTUP         Re-encrypt retired records during migration (true|false, default false)

Optional Email (Resend) Environment Variables (never printed to stdout/stderr):
  RESEND_API_KEY                         Resend API key (enables optional transactional email notifications)
  MAIL_PROVIDER                          Optional explicit override: resend or disabled
  MAIL_FROM                              Sender address, e.g. 'A Present For All <gifts@yourdomain.com>'
  MAIL_REPLY_TO                          Optional Reply-To email address
  APP_PUBLIC_URL                         Optional public HTTPS origin for email links
  RESEND_API_BASE_URL                    Optional HTTPS Resend API endpoint override

Optional Legal / Compliance Environment Variables (rendered into fly.toml [env]):
  LEGAL_OPERATOR_NAME                    Legal name of individual/organization operating the instance
  LEGAL_OPERATOR_ADDRESS                 Summonable postal address (DDG §5 / LSSI-CE / LCEN)
  LEGAL_CONTACT_EMAIL                    Contact email for legal notices, DSAR, and accessibility feedback
  LEGAL_DPO_EMAIL                        Optional Data Protection Officer email
  LEGAL_REGISTER_INFO                    Optional commercial register details
  LEGAL_VAT_ID                           Optional VAT / tax ID
  LEGAL_JURISDICTION                     Governing legal jurisdiction notice
  LEGAL_PRIVACY_POLICY_VERSION           Active privacy policy version tag (bumping prompts re-consent)

Optional Operational Environment Variables:
  FLYCTL_BIN                             Override flyctl binary path (defaults to flyctl, fallback: fly)
  SKIP_HEALTH_CHECK                      true|false (default: false)
  HEALTH_CHECK_URL                       Override health check URL (default: https://<app>.fly.dev/api/health)
  HEALTH_CHECK_MAX_ATTEMPTS              Health check retry count, >= 1 (default: 12)
  HEALTH_CHECK_INTERVAL_SECS             Seconds between health check retries, >= 1 (default: 5)
EOF
}

log_info() {
    printf '[INFO] %s\n' "$*"
}

log_warn() {
    printf '[WARN] %s\n' "$*" >&2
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

has_control_chars() {
    local val="$1"
    # Check CR/LF directly and use a trailing sentinel because $(...) strips trailing newlines.
    if [[ "$val" == *$'\n'* || "$val" == *$'\r'* ]]; then
        return 0
    fi
    # Reject Unicode C1 control chars (U+0080..=U+009F -> UTF-8 0xC2 0x80..0x9F), matching Rust char::is_control.
    if (LC_ALL=C; [[ "$val" == *$'\xc2'[$'\x80'-$'\x9f']* ]]); then
        return 0
    fi
    local ctrl
    ctrl="$(printf '%s' "$val" | LC_ALL=C tr -dc '\000-\037\177'; printf 'x')"
    [[ "$ctrl" != "x" ]]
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
            --volume-name)
                require_arg_value "$1" "$#"
                VOLUME_NAME="$2"
                shift 2
                ;;
            --volume-size)
                require_arg_value "$1" "$#"
                VOLUME_SIZE="$2"
                shift 2
                ;;
            --volume-auto-extend-threshold)
                require_arg_value "$1" "$#"
                VOLUME_AUTO_EXTEND_THRESHOLD="$2"
                shift 2
                ;;
            --volume-auto-extend-increment)
                require_arg_value "$1" "$#"
                VOLUME_AUTO_EXTEND_INCREMENT="$2"
                shift 2
                ;;
            --volume-auto-extend-limit)
                require_arg_value "$1" "$#"
                VOLUME_AUTO_EXTEND_LIMIT="$2"
                shift 2
                ;;
            --vm-memory)
                require_arg_value "$1" "$#"
                VM_MEMORY="$2"
                shift 2
                ;;
            --vm-cpu-kind)
                require_arg_value "$1" "$#"
                VM_CPU_KIND="$2"
                shift 2
                ;;
            --vm-cpus)
                require_arg_value "$1" "$#"
                VM_CPUS="$2"
                shift 2
                ;;
            --auto-stop-machines)
                require_arg_value "$1" "$#"
                AUTO_STOP_MACHINES="$2"
                shift 2
                ;;
            --auto-start-machines)
                require_arg_value "$1" "$#"
                AUTO_START_MACHINES="$2"
                shift 2
                ;;
            --min-machines-running)
                require_arg_value "$1" "$#"
                MIN_MACHINES_RUNNING="$2"
                shift 2
                ;;
            --concurrency-soft-limit)
                require_arg_value "$1" "$#"
                CONCURRENCY_SOFT_LIMIT="$2"
                shift 2
                ;;
            --concurrency-hard-limit)
                require_arg_value "$1" "$#"
                CONCURRENCY_HARD_LIMIT="$2"
                shift 2
                ;;
            --redirect-uri)
                require_arg_value "$1" "$#"
                REDIRECT_URI="$2"
                shift 2
                ;;
            --rust-log)
                require_arg_value "$1" "$#"
                RUST_LOG_VALUE="$2"
                shift 2
                ;;
            --deploy-repo-url)
                require_arg_value "$1" "$#"
                DEPLOY_REPO_URL_VALUE="$2"
                shift 2
                ;;
            --mail-provider)
                require_arg_value "$1" "$#"
                MAIL_PROVIDER_VALUE="$2"
                shift 2
                ;;
            --resend-api-base-url)
                require_arg_value "$1" "$#"
                RESEND_API_BASE_URL_VALUE="$2"
                shift 2
                ;;
            --pq-encryption-mode)
                require_arg_value "$1" "$#"
                PQ_ENCRYPTION_MODE_VALUE="$2"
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

vm_memory_to_mb() {
    case "$1" in
        256mb) printf '256' ;;
        512mb) printf '512' ;;
        1gb)   printf '1024' ;;
        2gb)   printf '2048' ;;
        4gb)   printf '4096' ;;
        8gb)   printf '8192' ;;
        16gb)  printf '16384' ;;
        *)     return 1 ;;
    esac
}

extract_https_origin() {
    local url="$1"
    if [[ "$url" =~ ^(https://[A-Za-z0-9.-]+(:[0-9]{1,5})?)(/.*)?$ ]]; then
        printf '%s' "${BASH_REMATCH[1]}"
        return 0
    fi
    return 1
}

validate_strict_https_url() {
    local url="$1"
    local allow_query="$2"
    local re
    if [[ "$allow_query" == "true" ]]; then
        # RFC 6749 §3.1.2: forbid '#' fragments; enforce non-empty DNS labels + valid port 1..65535
        re='^https://([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*\.?)(:([0-9]{1,5}))?(/[A-Za-z0-9._~:/?@!%+=,-]*)?$'
    else
        re='^https://([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*\.?)(:([0-9]{1,5}))?(/[A-Za-z0-9._~/-]*)?$'
    fi
    if [[ ! "$url" =~ $re ]]; then
        return 1
    fi
    local host="${BASH_REMATCH[1]}"
    local port="${BASH_REMATCH[6]:-}"
    # Reject empty/dot-only hostnames
    local clean_host="${host%.}"
    if [[ -z "$clean_host" || "$clean_host" == *..* ]]; then
        return 1
    fi
    if [[ -n "$port" ]]; then
        if [[ "$port" =~ ^0 ]] || (( 10#$port < 1 || 10#$port > 65535 )); then
            return 1
        fi
    fi
    return 0
}

is_public_resend_host() {
    local host="$1"
    # Must contain at least one dot (rejects localhost, metadata, 2130706433, 0x7f000001, single-label intranet)
    if [[ -z "$host" || "$host" != *.* ]]; then
        return 1
    fi
    # Block loopback, mDNS, and Fly.io private 6PN / Flycast suffixes
    case "$host" in
        localhost|*.localhost|*.local|*.internal|*.flycast)
            return 1
            ;;
    esac
    # Reject non-canonical / octal / hex / short numeric IPv4 literals (e.g. 0177.0.0.1, 0x7f.0.0.1, 127.1)
    if [[ "$host" =~ ^([0-9]+|0x[0-9a-f]+)(\.([0-9]+|0x[0-9a-f]+))*$ ]]; then
        local ipv4_re='^([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])$'
        if [[ ! "$host" =~ $ipv4_re ]]; then
            return 1
        fi
        local o1="${BASH_REMATCH[1]}"
        local o2="${BASH_REMATCH[2]}"
        local o3="${BASH_REMATCH[3]}"
        # Block unspecified (0/8), RFC1918 (10/8, 172.16/12, 192.168/16), CGNAT (100.64/10),
        # loopback (127/8), link-local (169.254/16), IETF/TEST-NET/benchmark/multicast/reserved
        if (( o1 == 0 || o1 == 10 || o1 == 127 || o1 >= 224 )); then
            return 1
        fi
        if (( o1 == 100 && o2 >= 64 && o2 <= 127 )); then
            return 1
        fi
        if (( o1 == 169 && o2 == 254 )); then
            return 1
        fi
        if (( o1 == 172 && o2 >= 16 && o2 <= 31 )); then
            return 1
        fi
        if (( o1 == 192 && (o2 == 168 || (o2 == 0 && (o3 == 0 || o3 == 2))) )); then
            return 1
        fi
        if (( o1 == 198 && (o2 == 18 || o2 == 19 || (o2 == 51 && o3 == 100)) )); then
            return 1
        fi
        if (( o1 == 203 && o2 == 0 && o3 == 113 )); then
            return 1
        fi
        if command -v python3 >/dev/null 2>&1; then
            if ! python3 -c 'import ipaddress, sys; ip = ipaddress.ip_address(sys.argv[1]); sys.exit(0 if ip.is_global else 1)' "$host"; then
                return 1
            fi
        fi
    fi
    return 0
}

trim_ascii_ws() {
    local s="$1"
    s="${s#"${s%%[![:space:]]*}"}"
    s="${s%"${s##*[![:space:]]}"}"
    printf '%s' "$s"
}

validate_production_security_invariants() {
    # Hard-block insecure debug/test-only variables in production Fly.io deployments.
    # Trims whitespace (matching src/config.rs) and enforces strict allowlists.
    local val_norm
    if [[ -n "${ALLOW_PRIVATE_SCRAPE_URLS:-}" ]]; then
        if has_control_chars "$ALLOW_PRIVATE_SCRAPE_URLS"; then
            log_error "ALLOW_PRIVATE_SCRAPE_URLS contains invalid control characters."
            exit 2
        fi
        val_norm="$(trim_ascii_ws "$ALLOW_PRIVATE_SCRAPE_URLS" | tr '[:upper:]' '[:lower:]')"
        case "$val_norm" in
            ""|0|false|no|off) ;;
            *)
                log_error "ALLOW_PRIVATE_SCRAPE_URLS cannot be enabled for production Fly.io deployments (SSRF & CSP invariant)."
                exit 2
                ;;
        esac
    fi

    if [[ -n "${MAIL_ALLOW_LOCAL_ENDPOINT:-}" ]]; then
        if has_control_chars "$MAIL_ALLOW_LOCAL_ENDPOINT"; then
            log_error "MAIL_ALLOW_LOCAL_ENDPOINT contains invalid control characters."
            exit 2
        fi
        val_norm="$(trim_ascii_ws "$MAIL_ALLOW_LOCAL_ENDPOINT" | tr '[:upper:]' '[:lower:]')"
        case "$val_norm" in
            ""|0|false|no|off) ;;
            *)
                log_error "MAIL_ALLOW_LOCAL_ENDPOINT cannot be enabled for production Fly.io deployments."
                exit 2
                ;;
        esac
    fi

    if [[ -n "${COOKIE_SECURE:-}" ]]; then
        if has_control_chars "$COOKIE_SECURE"; then
            log_error "COOKIE_SECURE contains invalid control characters."
            exit 2
        fi
        val_norm="$(trim_ascii_ws "$COOKIE_SECURE" | tr '[:upper:]' '[:lower:]')"
        case "$val_norm" in
            ""|1|true|yes|on) ;;
            *)
                log_error "COOKIE_SECURE cannot be disabled for production Fly.io deployments (HTTPS cookies & HSTS invariant)."
                exit 2
                ;;
        esac
    fi

    local oauth_var
    for oauth_var in GOOGLE_AUTH_URL GOOGLE_TOKEN_URL GOOGLE_USERINFO_URL; do
        if [[ -n "${!oauth_var:-}" ]]; then
            log_error "${oauth_var} cannot be overridden in production Fly.io deployments (OAuth endpoint integrity invariant)."
            exit 2
        fi
    done

    local pq_rotate_var
    for pq_rotate_var in PQ_ROTATE_KEY_ON_STARTUP PQ_ROTATE_ON_STARTUP; do
        if [[ -n "${!pq_rotate_var:-}" ]]; then
            log_error "${pq_rotate_var} is forbidden in production deployments (use idempotent PQ_KEY_EPOCH instead)."
            exit 2
        fi
    done
}

validate_inputs() {
    validate_production_security_invariants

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

    local vol_name_re='^[a-z0-9_]{1,30}$'
    if [[ ! "$VOLUME_NAME" =~ $vol_name_re ]]; then
        log_error "Invalid --volume-name '${VOLUME_NAME}'. Must match ${vol_name_re} (1-30 lowercase letters, digits, underscores)."
        exit 2
    fi

    local pos_int_re='^[1-9][0-9]*$'
    local nonneg_int_re='^(0|[1-9][0-9]*)$'
    if [[ ! "$VOLUME_SIZE" =~ $pos_int_re ]] || (( VOLUME_SIZE < 1 || VOLUME_SIZE > 500 )); then
        log_error "Invalid --volume-size '${VOLUME_SIZE}'. Must be an integer between 1 and 500 (GB)."
        exit 2
    fi

    if [[ ! "$VOLUME_AUTO_EXTEND_THRESHOLD" =~ $nonneg_int_re ]] || (( VOLUME_AUTO_EXTEND_THRESHOLD < 0 || VOLUME_AUTO_EXTEND_THRESHOLD > 99 )); then
        log_error "Invalid --volume-auto-extend-threshold '${VOLUME_AUTO_EXTEND_THRESHOLD}'. Must be an integer between 0 and 99."
        exit 2
    fi

    if [[ ! "$VOLUME_AUTO_EXTEND_INCREMENT" =~ $pos_int_re ]] || (( VOLUME_AUTO_EXTEND_INCREMENT < 1 || VOLUME_AUTO_EXTEND_INCREMENT > 500 )); then
        log_error "Invalid --volume-auto-extend-increment '${VOLUME_AUTO_EXTEND_INCREMENT}'. Must be an integer between 1 and 500 (GB)."
        exit 2
    fi

    if [[ -z "$VOLUME_AUTO_EXTEND_LIMIT" ]]; then
        VOLUME_AUTO_EXTEND_LIMIT=$(( VOLUME_SIZE + 1 ))
        if (( VOLUME_AUTO_EXTEND_LIMIT > 500 )); then
            VOLUME_AUTO_EXTEND_LIMIT=500
        fi
    else
        if [[ ! "$VOLUME_AUTO_EXTEND_LIMIT" =~ $pos_int_re ]] || (( VOLUME_AUTO_EXTEND_LIMIT < 1 || VOLUME_AUTO_EXTEND_LIMIT > 500 )); then
            log_error "Invalid --volume-auto-extend-limit '${VOLUME_AUTO_EXTEND_LIMIT}'. Must be an integer between 1 and 500 (GB)."
            exit 2
        fi
        if (( VOLUME_AUTO_EXTEND_LIMIT < VOLUME_SIZE )); then
            log_error "Invalid --volume-auto-extend-limit (${VOLUME_AUTO_EXTEND_LIMIT} GB): must be >= --volume-size (${VOLUME_SIZE} GB)."
            exit 2
        fi
    fi

    local mem_mb
    if ! mem_mb="$(vm_memory_to_mb "$VM_MEMORY")"; then
        log_error "Invalid --vm-memory '${VM_MEMORY}'. Allowed values: 256mb, 512mb, 1gb, 2gb, 4gb, 8gb, 16gb."
        exit 2
    fi

    case "$VM_CPU_KIND" in
        shared|performance) ;;
        *)
            log_error "Invalid --vm-cpu-kind '${VM_CPU_KIND}'. Allowed values: shared, performance."
            exit 2
            ;;
    esac

    case "$VM_CPUS" in
        1|2|4|8) ;;
        *)
            log_error "Invalid --vm-cpus '${VM_CPUS}'. Allowed values: 1, 2, 4, 8."
            exit 2
            ;;
    esac

    if [[ "$VM_CPU_KIND" == "shared" ]]; then
        local min_mb=$(( VM_CPUS * 256 ))
        local max_mb=$(( VM_CPUS * 2048 ))
        if (( mem_mb < min_mb || mem_mb > max_mb )); then
            log_error "Invalid Fly.io VM ratio: shared ${VM_CPUS} vCPU requires memory between ${min_mb}MB and ${max_mb}MB (got ${VM_MEMORY})."
            exit 2
        fi
    else
        local min_mb=$(( VM_CPUS * 2048 ))
        local max_mb=$(( VM_CPUS * 8192 ))
        if (( mem_mb < min_mb || mem_mb > max_mb )); then
            log_error "Invalid Fly.io VM ratio: performance ${VM_CPUS} vCPU requires memory between ${min_mb}MB and ${max_mb}MB (got ${VM_MEMORY})."
            exit 2
        fi
    fi

    case "$AUTO_STOP_MACHINES" in
        stop|suspend|off) ;;
        *)
            log_error "Invalid --auto-stop-machines '${AUTO_STOP_MACHINES}'. Allowed values: stop, suspend, off."
            exit 2
            ;;
    esac

    case "$AUTO_START_MACHINES" in
        true|false) ;;
        *)
            log_error "Invalid --auto-start-machines '${AUTO_START_MACHINES}'. Allowed values: true, false."
            exit 2
            ;;
    esac

    case "$MIN_MACHINES_RUNNING" in
        0|1) ;;
        *)
            log_error "Invalid --min-machines-running '${MIN_MACHINES_RUNNING}'. Stateful single-volume mode (--ha=false) allows only 0 or 1."
            exit 2
            ;;
    esac

    if [[ "$AUTO_STOP_MACHINES" != "off" && "$AUTO_START_MACHINES" == "false" && "$MIN_MACHINES_RUNNING" == "0" ]]; then
        log_error "Invalid machine lifecycle combination: auto_stop_machines='${AUTO_STOP_MACHINES}' with auto_start_machines=false and min_machines_running=0 would lock out incoming traffic after idle stop."
        exit 2
    fi

    if [[ ! "$CONCURRENCY_SOFT_LIMIT" =~ $pos_int_re ]] || (( CONCURRENCY_SOFT_LIMIT < 1 || CONCURRENCY_SOFT_LIMIT > 10000 )); then
        log_error "Invalid --concurrency-soft-limit '${CONCURRENCY_SOFT_LIMIT}'. Must be an integer between 1 and 10000."
        exit 2
    fi

    if [[ ! "$CONCURRENCY_HARD_LIMIT" =~ $pos_int_re ]] || (( CONCURRENCY_HARD_LIMIT < 1 || CONCURRENCY_HARD_LIMIT > 10000 )); then
        log_error "Invalid --concurrency-hard-limit '${CONCURRENCY_HARD_LIMIT}'. Must be an integer between 1 and 10000."
        exit 2
    fi

    if (( CONCURRENCY_HARD_LIMIT < CONCURRENCY_SOFT_LIMIT )); then
        log_error "Invalid --concurrency-hard-limit (${CONCURRENCY_HARD_LIMIT}): must be >= --concurrency-soft-limit (${CONCURRENCY_SOFT_LIMIT})."
        exit 2
    fi

    case "$SKIP_HEALTH_CHECK" in
        true|false) ;;
        *)
            log_error "Invalid SKIP_HEALTH_CHECK '${SKIP_HEALTH_CHECK}'. Allowed values: true, false."
            exit 2
            ;;
    esac

    if has_control_chars "$REDIRECT_URI"; then
        log_error "Invalid --redirect-uri: must not contain control characters or newlines."
        exit 2
    fi

    if ! validate_strict_https_url "$REDIRECT_URI" "true"; then
        log_error "Invalid --redirect-uri '${REDIRECT_URI}'. Must be a valid https:// URL with valid hostname/port and no fragment (#), spaces, or shell metacharacters."
        exit 2
    fi

    if [[ -n "${HEALTH_CHECK_URL:-}" ]]; then
        if has_control_chars "$HEALTH_CHECK_URL"; then
            log_error "Invalid HEALTH_CHECK_URL: must not contain control characters or newlines."
            exit 2
        fi
        local hc_valid=false
        if validate_strict_https_url "$HEALTH_CHECK_URL" "true"; then
            hc_valid=true
        elif [[ "${GITHUB_ACTIONS:-}" != "true" ]]; then
            local hc_local_re='^http://(127\.0\.0\.1|localhost)(:([0-9]{1,5}))?(/[A-Za-z0-9._~:/?@!%+=,-]*)?$'
            if [[ "$HEALTH_CHECK_URL" =~ $hc_local_re ]]; then
                local hc_port="${BASH_REMATCH[3]:-}"
                if [[ -z "$hc_port" ]] || ( [[ ! "$hc_port" =~ ^0 ]] && (( 10#$hc_port >= 1 && 10#$hc_port <= 65535 )) ); then
                    hc_valid=true
                fi
            fi
        fi
        if [[ "$hc_valid" != "true" ]]; then
            log_error "Invalid HEALTH_CHECK_URL '${HEALTH_CHECK_URL}'. Must be a valid https:// URL (local http://127.0.0.1 or http://localhost is only permitted outside CI)."
            exit 2
        fi
    fi

    if [[ ! "$HEALTH_CHECK_MAX_ATTEMPTS" =~ $pos_int_re ]]; then
        log_error "Invalid HEALTH_CHECK_MAX_ATTEMPTS '${HEALTH_CHECK_MAX_ATTEMPTS}'. Must match ${pos_int_re}."
        exit 2
    fi

    if [[ ! "$HEALTH_CHECK_INTERVAL_SECS" =~ $pos_int_re ]]; then
        log_error "Invalid HEALTH_CHECK_INTERVAL_SECS '${HEALTH_CHECK_INTERVAL_SECS}'. Must match ${pos_int_re}."
        exit 2
    fi

    local rust_log_re='^[A-Za-z0-9_=,.:/-]+$'
    if [[ -z "$RUST_LOG_VALUE" ]] || (( ${#RUST_LOG_VALUE} > 512 )) || has_control_chars "$RUST_LOG_VALUE" || [[ ! "$RUST_LOG_VALUE" =~ $rust_log_re ]]; then
        log_error "Invalid --rust-log / RUST_LOG value. Must be 1-512 chars matching ${rust_log_re}."
        exit 2
    fi

    if [[ -n "$DEPLOY_REPO_URL_VALUE" ]]; then
        if has_control_chars "$DEPLOY_REPO_URL_VALUE" || ! validate_strict_https_url "$DEPLOY_REPO_URL_VALUE" "false"; then
            log_error "Invalid --deploy-repo-url / DEPLOY_REPO_URL '${DEPLOY_REPO_URL_VALUE}'. Must be a clean https:// URL with no credentials, query, or fragment."
            exit 2
        fi
    fi

    if [[ -n "$MAIL_PROVIDER_VALUE" ]]; then
        local mp_lower
        mp_lower="$(printf '%s' "$MAIL_PROVIDER_VALUE" | tr '[:upper:]' '[:lower:]')"
        case "$mp_lower" in
            resend|disabled)
                MAIL_PROVIDER_VALUE="$mp_lower"
                ;;
            *)
                log_error "Invalid --mail-provider / MAIL_PROVIDER '${MAIL_PROVIDER_VALUE}'. Allowed values: resend, disabled."
                exit 2
                ;;
        esac
    fi

    if [[ -n "$RESEND_API_BASE_URL_VALUE" ]]; then
        if has_control_chars "$RESEND_API_BASE_URL_VALUE" || ! validate_strict_https_url "$RESEND_API_BASE_URL_VALUE" "false"; then
            log_error "Invalid --resend-api-base-url / RESEND_API_BASE_URL. Must be a clean https:// URL with valid hostname/port and no credentials, query, or fragment."
            exit 2
        fi
        local resend_host
        resend_host="$(printf '%s' "$RESEND_API_BASE_URL_VALUE" | sed -E 's|^https://([^/:]+).*|\1|' | tr '[:upper:]' '[:lower:]')"
        # Strip trailing DNS root dot(s) before host validation
        while [[ "$resend_host" == *. ]]; do
            resend_host="${resend_host%.}"
        done
        if ! is_public_resend_host "$resend_host"; then
            log_error "Invalid RESEND_API_BASE_URL host '${resend_host}': loopback, private, internal, and non-global hosts are forbidden in production."
            exit 2
        fi
        if [[ "$resend_host" != "api.resend.com" && "$resend_host" != *.resend.com ]]; then
            log_warn "RESEND_API_BASE_URL targets non-Resend host '${resend_host}'; verify this endpoint is trusted before sending RESEND_API_KEY."
        fi
    fi

    if [[ -n "$PQ_ENCRYPTION_MODE_VALUE" ]]; then
        if has_control_chars "$PQ_ENCRYPTION_MODE_VALUE"; then
            log_error "Invalid --pq-encryption-mode / PQ_ENCRYPTION_MODE: must not contain control characters."
            exit 2
        fi
        local pqm_norm
        pqm_norm="$(trim_ascii_ws "$PQ_ENCRYPTION_MODE_VALUE" | tr '[:upper:]' '[:lower:]')"
        case "$pqm_norm" in
            "")
                PQ_ENCRYPTION_MODE_VALUE=""
                ;;
            disabled|pq-hybrid|pq-hybrid-strict)
                PQ_ENCRYPTION_MODE_VALUE="$pqm_norm"
                ;;
            *)
                log_error "Invalid --pq-encryption-mode / PQ_ENCRYPTION_MODE. Allowed values: disabled, pq-hybrid, pq-hybrid-strict."
                exit 2
                ;;
        esac
    fi

    if [[ -n "${PQ_KEY_EPOCH:-}" && ! "$PQ_KEY_EPOCH" =~ ^([1-9]|[1-5][0-9]|6[0-4])$ ]]; then
        log_error "PQ_KEY_EPOCH must be an integer from 1 to 64."
        exit 2
    fi
    local flag
    for flag in PQ_MIGRATE_ON_STARTUP PQ_REENCRYPT_RETIRED_ON_STARTUP; do
        case "${!flag:-}" in
            ""|true|false) ;;
            *) log_error "$flag must be true or false."; exit 2 ;;
        esac
    done
    local default_migration=true
    if [[ "$PQ_ENCRYPTION_MODE_VALUE" == pq-hybrid-strict ]]; then
        default_migration=false
    fi
    if [[ "${PQ_REENCRYPT_RETIRED_ON_STARTUP:-}" == true && "${PQ_MIGRATE_ON_STARTUP:-$default_migration}" == false ]]; then
        log_error "PQ_REENCRYPT_RETIRED_ON_STARTUP requires PQ_MIGRATE_ON_STARTUP."
        exit 2
    fi
    if [[ "${PQ_KEY_EPOCH:-1}" != 1 || "${PQ_MIGRATE_ON_STARTUP:-}" == true || "${PQ_REENCRYPT_RETIRED_ON_STARTUP:-}" == true ]]; then
        if [[ "$PQ_ENCRYPTION_MODE_VALUE" == disabled || -z "${PQ_MASTER_KEY:-}" ]]; then
            log_error "Key rotation and migration require enabled PQ encryption with PQ_MASTER_KEY."
            exit 2
        fi
    fi

    normalize_optional_config_vars
    validate_legal_values
}

is_valid_ascii_email() {
    local email="$1"
    local LC_ALL=C
    # Mirrors src/domain/rules.rs::validate_optional_email:
    # ASCII-only, <=254 bytes, local 1..=64 (no leading/trailing/consecutive dots),
    # domain labels 1..=63 (no leading/trailing hyphens), alphabetic TLD >=2 chars.
    if [[ -z "$email" ]] || has_control_chars "$email"; then
        return 1
    fi
    # Reject any non-ASCII or whitespace byte
    if [[ -n "$(printf '%s' "$email" | LC_ALL=C tr -d '\041-\176')" ]]; then
        return 1
    fi
    # Every byte is now printable ASCII, so character length equals byte length
    if (( ${#email} > 254 )); then
        return 1
    fi
    # Must contain exactly one '@'
    local local_part="${email%%@*}"
    local domain_part="${email#*@}"
    if [[ "$local_part" == "$email" || "$domain_part" == *@* ]]; then
        return 1
    fi
    if (( ${#local_part} < 1 || ${#local_part} > 64 )); then
        return 1
    fi
    if [[ "$local_part" == .* || "$local_part" == *. || "$local_part" == *..* ]]; then
        return 1
    fi
    local local_re=$'^[A-Za-z0-9.!#$%&\'*+/=?^_`{|}~-]+$'
    if [[ ! "$local_part" =~ $local_re ]]; then
        return 1
    fi
    if [[ -z "$domain_part" || "$domain_part" != *.* || "$domain_part" == .* || "$domain_part" == *. || "$domain_part" == *..* ]]; then
        return 1
    fi
    local -a labels=()
    IFS='.' read -r -a labels <<< "$domain_part"
    if (( ${#labels[@]} < 2 )); then
        return 1
    fi
    local label_re='^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$'
    local lbl
    for lbl in "${labels[@]}"; do
        if (( ${#lbl} < 1 || ${#lbl} > 63 )); then
            return 1
        fi
        if [[ ! "$lbl" =~ $label_re ]]; then
            return 1
        fi
    done
    local tld="${labels[${#labels[@]}-1]}"
    local tld_re='^[A-Za-z]{2,}$'
    if [[ ! "$tld" =~ $tld_re ]]; then
        return 1
    fi
    return 0
}

is_valid_mail_from() {
    local val="$1"
    # Mirrors src/config.rs::sanitize_mail_from: <=320 bytes, no control chars,
    # either bare ASCII email, "<email>", or "Display Name <email>" without stray '<'/'>'.
    if [[ -z "$val" ]] || has_control_chars "$val"; then
        return 1
    fi
    local byte_len
    byte_len="$(LC_ALL=C; printf '%s' "${#val}")"
    if (( byte_len > 320 )); then
        return 1
    fi
    if [[ "$val" == *\<* || "$val" == *\>* ]]; then
        local from_re='^([^<>]*)<([^<>]+)>$'
        if [[ "$val" =~ $from_re ]]; then
            local addr="${BASH_REMATCH[2]}"
            addr="${addr#"${addr%%[! ]*}"}"
            addr="${addr%"${addr##*[! ]}"}"
            is_valid_ascii_email "$addr"
            return $?
        fi
        return 1
    fi
    is_valid_ascii_email "$val"
}

is_valid_pqc_master_key() {
    local key="$1"
    # Mirrors src/config.rs::parse_pqc_master_key:
    # strictly 32-byte key encoded as 64 hex chars, 44 padded std base64, or 43 unpadded base64url,
    # with zero whitespace/control chars and non-degenerate byte entropy (not all identical bytes).
    if [[ -z "$key" ]] || has_control_chars "$key"; then
        return 1
    fi
    if [[ -n "$(printf '%s' "$key" | LC_ALL=C tr -d '\041-\176')" ]]; then
        return 1
    fi
    local LC_ALL=C
    local hex_re='^[0-9A-Fa-f]{64}$'
    local b64_re='^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$'
    local b64u_re='^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$'
    if [[ "$key" =~ $hex_re ]]; then
        local lower
        lower="$(printf '%s' "$key" | tr '[:upper:]' '[:lower:]')"
        [[ -n "${lower//"${lower:0:2}"/}" ]]
        return
    fi
    if [[ ! "$key" =~ $b64_re && ! "$key" =~ $b64u_re ]]; then
        return 1
    fi

    # Compare decoded bytes in Bash, including when Python is unavailable.
    # A repeated byte typically encodes to several different base64 characters.
    local alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
    [[ ${#key} == 44 ]] || alphabet="${alphabet:0:62}-_"
    local i prefix bits=0 buffer=0 byte first=-1
    for ((i = 0; i < 43; i++)); do
        prefix="${alphabet%%"${key:i:1}"*}"
        buffer=$(( (buffer << 6) | ${#prefix} ))
        bits=$(( bits + 6 ))
        if (( bits >= 8 )); then
            bits=$(( bits - 8 ))
            byte=$(( buffer >> bits ))
            buffer=$(( buffer & ((1 << bits) - 1) ))
            if (( first == -1 )); then
                first=$byte
            elif (( byte != first )); then
                return 0
            fi
        fi
    done
    return 1
}

normalize_optional_config_vars() {
    # Normalize ONLY the 11 non-credential config vars (NEVER credentials like API keys/OAuth/PQ secrets).
    # Rejects control characters FIRST (so embedded CR/LF/TAB still fail), then trims ASCII spaces so
    # whitespace-only values from GitHub's Variables UI are treated cleanly as unset (matching src/config.rs).
    local var_name val trimmed
    for var_name in MAIL_FROM MAIL_REPLY_TO APP_PUBLIC_URL "${LEGAL_ENV_VARS[@]}"; do
        val="${!var_name:-}"
        if [[ -z "$val" ]]; then
            continue
        fi
        if has_control_chars "$val"; then
            log_error "Environment variable ${var_name} must not contain control characters, newline, or carriage return."
            exit 2
        fi
        trimmed="${val#"${val%%[! ]*}"}"
        trimmed="${trimmed%"${trimmed##*[! ]}"}"
        printf -v "$var_name" '%s' "$trimmed"
    done
}

validate_legal_values() {
    local pairs=(
        "LEGAL_OPERATOR_NAME:200"
        "LEGAL_OPERATOR_ADDRESS:400"
        "LEGAL_CONTACT_EMAIL:254"
        "LEGAL_DPO_EMAIL:254"
        "LEGAL_REGISTER_INFO:300"
        "LEGAL_VAT_ID:100"
        "LEGAL_JURISDICTION:400"
        "LEGAL_PRIVACY_POLICY_VERSION:64"
    )
    local pair var_name max_len val
    for pair in "${pairs[@]}"; do
        var_name="${pair%%:*}"
        max_len="${pair##*:}"
        val="${!var_name:-}"
        if [[ -z "$val" ]]; then
            continue
        fi
        if has_control_chars "$val"; then
            log_error "Environment variable ${var_name} must not contain control characters or newlines."
            exit 2
        fi
        if (( ${#val} > max_len )); then
            log_error "Environment variable ${var_name} exceeds maximum length of ${max_len} characters."
            exit 2
        fi
    done

    local email_var
    for email_var in LEGAL_CONTACT_EMAIL LEGAL_DPO_EMAIL; do
        val="${!email_var:-}"
        if [[ -n "$val" ]] && ! is_valid_ascii_email "$val"; then
            log_error "Environment variable ${email_var} must be a valid ASCII email address."
            exit 2
        fi
    done
}

# Authoritative list of all env vars that may be read/staged as Fly secrets.
SECRET_ENV_VARS=(
    FLY_API_TOKEN
    GOOGLE_CLIENT_ID
    GOOGLE_CLIENT_SECRET
    RESEND_API_KEY
    MAIL_FROM
    MAIL_REPLY_TO
    APP_PUBLIC_URL
    PQ_MASTER_KEY
    PQ_PREVIOUS_MASTER_KEY
)

LEGAL_ENV_VARS=(
    LEGAL_OPERATOR_NAME
    LEGAL_OPERATOR_ADDRESS
    LEGAL_CONTACT_EMAIL
    LEGAL_DPO_EMAIL
    LEGAL_REGISTER_INFO
    LEGAL_VAT_ID
    LEGAL_JURISDICTION
    LEGAL_PRIVACY_POLICY_VERSION
)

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

check_optional_pqc_status() {
    local var_name
    for var_name in PQ_MASTER_KEY PQ_PREVIOUS_MASTER_KEY; do
        if [[ -n "${!var_name:-}" ]]; then
            printf '  %-24s SET\n' "${var_name}:"
        else
            printf '  %-24s NOT SET (optional)\n' "${var_name}:"
        fi
    done
}

check_optional_legal_status() {
    local var_name
    for var_name in "${LEGAL_ENV_VARS[@]}"; do
        if [[ -n "${!var_name:-}" ]]; then
            printf '  %-30s SET (custom)\n' "${var_name}:"
        else
            printf '  %-30s DEFAULT (fly.toml / optional)\n' "${var_name}:"
        fi
    done
}

validate_secret_values() {
    local var_name val
    for var_name in "${SECRET_ENV_VARS[@]}"; do
        val="${!var_name:-}"
        if [[ -z "$val" ]]; then
            continue
        fi
        if has_control_chars "$val"; then
            log_error "Environment variable ${var_name} must not contain control characters, newline, or carriage return."
            exit 2
        fi
    done

    if [[ -n "${RESEND_API_KEY:-}" ]]; then
        # Mirrors src/config.rs: printable ASCII only (0x21..=0x7E)
        if [[ -n "$(printf '%s' "$RESEND_API_KEY" | LC_ALL=C tr -d '\041-\176')" ]]; then
            log_error "Environment variable RESEND_API_KEY must contain printable non-whitespace ASCII characters only."
            exit 2
        fi
    fi

    if [[ -n "${MAIL_FROM:-}" ]]; then
        if ! is_valid_mail_from "$MAIL_FROM"; then
            log_error "Environment variable MAIL_FROM must be a valid ASCII email or 'Display Name <email>' (<=320 bytes)."
            exit 2
        fi
    fi

    if [[ -n "${MAIL_REPLY_TO:-}" ]]; then
        if ! is_valid_ascii_email "$MAIL_REPLY_TO"; then
            log_error "Environment variable MAIL_REPLY_TO must be a valid bare ASCII email address (no display name, <=254 bytes)."
            exit 2
        fi
    fi

    if [[ -n "${APP_PUBLIC_URL:-}" ]]; then
        if ! validate_strict_https_url "$APP_PUBLIC_URL" "false"; then
            log_error "Environment variable APP_PUBLIC_URL must be a clean https:// URL without credentials, query, or fragment."
            exit 2
        fi
        local pub_origin="" redir_origin=""
        pub_origin="$(extract_https_origin "$APP_PUBLIC_URL" || true)"
        redir_origin="$(extract_https_origin "$REDIRECT_URI" || true)"
        if [[ -n "$pub_origin" && -n "$redir_origin" && "$pub_origin" != "$redir_origin" ]]; then
            log_warn "APP_PUBLIC_URL origin differs from GOOGLE_REDIRECT_URI origin; ensure GOOGLE_REDIRECT_URI matches your custom domain once DNS/TLS is active so OAuth callbacks and CSRF origin checks align."
        fi
    fi

    if [[ -n "${PQ_MASTER_KEY:-}" ]]; then
        if ! is_valid_pqc_master_key "$PQ_MASTER_KEY"; then
            log_error "Environment variable PQ_MASTER_KEY must be a valid non-degenerate 32-byte key (64 hex chars, 44 padded standard base64, or 43 unpadded base64url; no whitespace)."
            exit 2
        fi
    fi

    if [[ -n "${PQ_PREVIOUS_MASTER_KEY:-}" ]]; then
        if [[ -z "${PQ_MASTER_KEY:-}" ]]; then
            log_error "PQ_PREVIOUS_MASTER_KEY cannot be set without PQ_MASTER_KEY."
            exit 2
        fi
        if ! is_valid_pqc_master_key "$PQ_PREVIOUS_MASTER_KEY"; then
            log_error "Environment variable PQ_PREVIOUS_MASTER_KEY must be a valid non-degenerate 32-byte key (64 hex chars, 44 padded standard base64, or 43 unpadded base64url; no whitespace)."
            exit 2
        fi
        if [[ "$PQ_ENCRYPTION_MODE_VALUE" == "disabled" ]]; then
            log_error "PQ_PREVIOUS_MASTER_KEY cannot be combined with PQ_ENCRYPTION_MODE=disabled."
            exit 2
        fi
    fi

    if [[ ( "$PQ_ENCRYPTION_MODE_VALUE" == "pq-hybrid" || "$PQ_ENCRYPTION_MODE_VALUE" == "pq-hybrid-strict" ) && -z "${PQ_MASTER_KEY:-}" ]]; then
        log_error "PQ_ENCRYPTION_MODE='${PQ_ENCRYPTION_MODE_VALUE}' requires PQ_MASTER_KEY to be set (fail-closed invariant)."
        exit 2
    fi

    if [[ "$PQ_ENCRYPTION_MODE_VALUE" == "disabled" && -n "${PQ_MASTER_KEY:-}" ]]; then
        log_warn "PQ_MASTER_KEY is set while PQ_ENCRYPTION_MODE=disabled; post-quantum encryption at rest will remain disabled."
    fi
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
    if [[ -n "${PQ_MASTER_KEY:-}" ]]; then
        printf 'PQ_MASTER_KEY=%s\n' "$PQ_MASTER_KEY"
    fi
    if [[ -n "${PQ_PREVIOUS_MASTER_KEY:-}" ]]; then
        printf 'PQ_PREVIOUS_MASTER_KEY=%s\n' "$PQ_PREVIOUS_MASTER_KEY"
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

toml_escape_string() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    printf '"%s"' "$s"
}

generate_deploy_fly_toml() {
    local template_path="${REPO_ROOT}/fly.toml"
    if [[ ! -f "$template_path" ]]; then
        log_error "Missing fly.toml template at ${template_path}."
        exit 1
    fi

    TMP_FLY_TOML="$(umask 077 && mktemp "${REPO_ROOT}/.tmp-fly-XXXXXX.toml")"

    if command -v python3 >/dev/null 2>&1; then
        TEMPLATE_PATH="$template_path" \
        OUTPUT_PATH="$TMP_FLY_TOML" \
        RENDER_APP_NAME="$APP_NAME" \
        RENDER_REGION="$REGION" \
        RENDER_VOLUME_NAME="$VOLUME_NAME" \
        RENDER_VOLUME_SIZE="$VOLUME_SIZE" \
        RENDER_VOLUME_THRESHOLD="$VOLUME_AUTO_EXTEND_THRESHOLD" \
        RENDER_VOLUME_INCREMENT="$VOLUME_AUTO_EXTEND_INCREMENT" \
        RENDER_VOLUME_LIMIT="$VOLUME_AUTO_EXTEND_LIMIT" \
        RENDER_VM_MEMORY="$VM_MEMORY" \
        RENDER_VM_CPU_KIND="$VM_CPU_KIND" \
        RENDER_VM_CPUS="$VM_CPUS" \
        RENDER_AUTO_STOP="$AUTO_STOP_MACHINES" \
        RENDER_AUTO_START="$AUTO_START_MACHINES" \
        RENDER_MIN_MACHINES="$MIN_MACHINES_RUNNING" \
        RENDER_SOFT_LIMIT="$CONCURRENCY_SOFT_LIMIT" \
        RENDER_HARD_LIMIT="$CONCURRENCY_HARD_LIMIT" \
        RENDER_RUST_LOG="$RUST_LOG_VALUE" \
        RENDER_DEPLOY_REPO_URL="$DEPLOY_REPO_URL_VALUE" \
        RENDER_MAIL_PROVIDER="$MAIL_PROVIDER_VALUE" \
        RENDER_RESEND_API_BASE_URL="$RESEND_API_BASE_URL_VALUE" \
        RENDER_PQ_ENCRYPTION_MODE="$PQ_ENCRYPTION_MODE_VALUE" \
        RENDER_PQ_REENCRYPT_RETIRED_ON_STARTUP="${PQ_REENCRYPT_RETIRED_ON_STARTUP:-}" \
        RENDER_PQ_MIGRATE_ON_STARTUP="${PQ_MIGRATE_ON_STARTUP:-}" \
        RENDER_PQ_KEY_EPOCH="${PQ_KEY_EPOCH:-}" \
        RENDER_LEGAL_OPERATOR_NAME="${LEGAL_OPERATOR_NAME:-}" \
        RENDER_LEGAL_OPERATOR_ADDRESS="${LEGAL_OPERATOR_ADDRESS:-}" \
        RENDER_LEGAL_CONTACT_EMAIL="${LEGAL_CONTACT_EMAIL:-}" \
        RENDER_LEGAL_DPO_EMAIL="${LEGAL_DPO_EMAIL:-}" \
        RENDER_LEGAL_REGISTER_INFO="${LEGAL_REGISTER_INFO:-}" \
        RENDER_LEGAL_VAT_ID="${LEGAL_VAT_ID:-}" \
        RENDER_LEGAL_JURISDICTION="${LEGAL_JURISDICTION:-}" \
        RENDER_LEGAL_PRIVACY_POLICY_VERSION="${LEGAL_PRIVACY_POLICY_VERSION:-}" \
        python3 - <<'PY'
import json
import os
import re
import sys

def toml_str(val: str) -> str:
    # JSON string escaping matches TOML v1.0 basic strings for control-char-free UTF-8.
    return json.dumps(val, ensure_ascii=False)

template_path = os.environ["TEMPLATE_PATH"]
output_path = os.environ["OUTPUT_PATH"]

top_updates = {
    "app": toml_str(os.environ["RENDER_APP_NAME"]),
    "primary_region": toml_str(os.environ["RENDER_REGION"]),
}

env_updates = {
    "RUST_LOG": toml_str(os.environ["RENDER_RUST_LOG"]),
}
optional_env_map = [
    ("DEPLOY_REPO_URL", "RENDER_DEPLOY_REPO_URL"),
    ("MAIL_PROVIDER", "RENDER_MAIL_PROVIDER"),
    ("RESEND_API_BASE_URL", "RENDER_RESEND_API_BASE_URL"),
    ("PQ_ENCRYPTION_MODE", "RENDER_PQ_ENCRYPTION_MODE"),
    ("PQ_REENCRYPT_RETIRED_ON_STARTUP", "RENDER_PQ_REENCRYPT_RETIRED_ON_STARTUP"),
    ("PQ_MIGRATE_ON_STARTUP", "RENDER_PQ_MIGRATE_ON_STARTUP"),
    ("PQ_KEY_EPOCH", "RENDER_PQ_KEY_EPOCH"),
    ("LEGAL_OPERATOR_NAME", "RENDER_LEGAL_OPERATOR_NAME"),
    ("LEGAL_OPERATOR_ADDRESS", "RENDER_LEGAL_OPERATOR_ADDRESS"),
    ("LEGAL_CONTACT_EMAIL", "RENDER_LEGAL_CONTACT_EMAIL"),
    ("LEGAL_DPO_EMAIL", "RENDER_LEGAL_DPO_EMAIL"),
    ("LEGAL_REGISTER_INFO", "RENDER_LEGAL_REGISTER_INFO"),
    ("LEGAL_VAT_ID", "RENDER_LEGAL_VAT_ID"),
    ("LEGAL_JURISDICTION", "RENDER_LEGAL_JURISDICTION"),
    ("LEGAL_PRIVACY_POLICY_VERSION", "RENDER_LEGAL_PRIVACY_POLICY_VERSION"),
]
for toml_key, env_key in optional_env_map:
    val = os.environ.get(env_key, "")
    if val != "":
        env_updates[toml_key] = toml_str(val)

section_updates = {
    "": top_updates,
    "env": env_updates,
    "mounts": {
        "source": toml_str(os.environ["RENDER_VOLUME_NAME"]),
        "initial_size": toml_str(f"{os.environ['RENDER_VOLUME_SIZE']}gb"),
        "auto_extend_size_threshold": os.environ["RENDER_VOLUME_THRESHOLD"],
        "auto_extend_size_increment": toml_str(f"{os.environ['RENDER_VOLUME_INCREMENT']}gb"),
        "auto_extend_size_limit": toml_str(f"{os.environ['RENDER_VOLUME_LIMIT']}gb"),
    },
    "http_service": {
        "auto_stop_machines": toml_str(os.environ["RENDER_AUTO_STOP"]),
        "auto_start_machines": os.environ["RENDER_AUTO_START"],
        "min_machines_running": os.environ["RENDER_MIN_MACHINES"],
    },
    "http_service.concurrency": {
        "soft_limit": os.environ["RENDER_SOFT_LIMIT"],
        "hard_limit": os.environ["RENDER_HARD_LIMIT"],
    },
    "vm": {
        "memory": toml_str(os.environ["RENDER_VM_MEMORY"]),
        "cpu_kind": toml_str(os.environ["RENDER_VM_CPU_KIND"]),
        "cpus": os.environ["RENDER_VM_CPUS"],
    },
}

seen_env_keys = set()
section_header_re = re.compile(r"^\s*\[{1,2}\s*([A-Za-z0-9_.-]+)\s*\]{1,2}\s*(?:#.*)?$")
kv_re = re.compile(r"^([ \t]*)([A-Za-z0-9_-]+)([ \t]*=[ \t]*).*$")

with open(template_path, "r", encoding="utf-8") as fh:
    lines = fh.readlines()

out_lines = []
current_section = ""

def flush_missing_env_keys() -> None:
    missing = [(k, v) for k, v in env_updates.items() if k not in seen_env_keys]
    if not missing:
        return
    # Insert missing keys right before any trailing blank lines at the end of [env]
    trailing_blanks = []
    while out_lines and out_lines[-1].strip() == "":
        trailing_blanks.append(out_lines.pop())
    for k, v in missing:
        out_lines.append(f"  {k} = {v}\n")
        seen_env_keys.add(k)
    while trailing_blanks:
        out_lines.append(trailing_blanks.pop())

for line in lines:
    m_sec = section_header_re.match(line)
    if m_sec:
        if current_section == "env":
            flush_missing_env_keys()
        current_section = m_sec.group(1)
        out_lines.append(line)
        continue

    updates = section_updates.get(current_section)
    if updates:
        m_kv = kv_re.match(line)
        if m_kv:
            indent, key, eq = m_kv.group(1), m_kv.group(2), m_kv.group(3)
            if key in updates:
                out_lines.append(f"{indent}{key}{eq}{updates[key]}\n")
                if current_section == "env":
                    seen_env_keys.add(key)
                continue

    out_lines.append(line)

if current_section == "env":
    flush_missing_env_keys()

rendered = "".join(out_lines)

try:
    import tomllib
    parsed = tomllib.loads(rendered)
    assert parsed.get("app") == os.environ["RENDER_APP_NAME"]
    assert parsed.get("primary_region") == os.environ["RENDER_REGION"]
    env_tbl = parsed.get("env", {})
    assert env_tbl.get("HOST") == "0.0.0.0", "Locked invariant violated: HOST"
    assert env_tbl.get("PORT") == "8080", "Locked invariant violated: PORT"
    assert env_tbl.get("DATA_DIR") == "/data", "Locked invariant violated: DATA_DIR"
    assert env_tbl.get("STATIC_DIR") == "/app/static", "Locked invariant violated: STATIC_DIR"
    assert env_tbl.get("COOKIE_SECURE") == "true", "Locked invariant violated: COOKIE_SECURE"
    assert env_tbl.get("ALLOW_PRIVATE_SCRAPE_URLS") == "false", "Locked invariant violated: ALLOW_PRIVATE_SCRAPE_URLS"
except ImportError:
    pass
except Exception as exc:
    sys.stderr.write(f"[ERROR] Rendered fly.toml failed TOML validation: {exc}\n")
    sys.exit(1)

with open(output_path, "w", encoding="utf-8") as fh:
    fh.write(rendered)
PY
        return 0
    fi

    # Pure-Bash fallback (no sed — immune to & / | / \ metacharacters)
    local current_section="" line trimmed key next_section
    local env_keys_emitted="|"

    bash_env_value_for_key() {
        case "$1" in
            RUST_LOG) printf '%s' "$RUST_LOG_VALUE" ;;
            DEPLOY_REPO_URL) printf '%s' "$DEPLOY_REPO_URL_VALUE" ;;
            MAIL_PROVIDER) printf '%s' "$MAIL_PROVIDER_VALUE" ;;
            RESEND_API_BASE_URL) printf '%s' "$RESEND_API_BASE_URL_VALUE" ;;
            PQ_ENCRYPTION_MODE) printf '%s' "$PQ_ENCRYPTION_MODE_VALUE" ;;
            PQ_REENCRYPT_RETIRED_ON_STARTUP) printf '%s' "${PQ_REENCRYPT_RETIRED_ON_STARTUP:-}" ;;
            PQ_MIGRATE_ON_STARTUP) printf '%s' "${PQ_MIGRATE_ON_STARTUP:-}" ;;
            PQ_KEY_EPOCH) printf '%s' "${PQ_KEY_EPOCH:-}" ;;
            LEGAL_OPERATOR_NAME) printf '%s' "${LEGAL_OPERATOR_NAME:-}" ;;
            LEGAL_OPERATOR_ADDRESS) printf '%s' "${LEGAL_OPERATOR_ADDRESS:-}" ;;
            LEGAL_CONTACT_EMAIL) printf '%s' "${LEGAL_CONTACT_EMAIL:-}" ;;
            LEGAL_DPO_EMAIL) printf '%s' "${LEGAL_DPO_EMAIL:-}" ;;
            LEGAL_REGISTER_INFO) printf '%s' "${LEGAL_REGISTER_INFO:-}" ;;
            LEGAL_VAT_ID) printf '%s' "${LEGAL_VAT_ID:-}" ;;
            LEGAL_JURISDICTION) printf '%s' "${LEGAL_JURISDICTION:-}" ;;
            LEGAL_PRIVACY_POLICY_VERSION) printf '%s' "${LEGAL_PRIVACY_POLICY_VERSION:-}" ;;
        esac
    }

    flush_missing_bash_env_keys() {
        local ek ev
        for ek in \
            RUST_LOG \
            DEPLOY_REPO_URL \
            MAIL_PROVIDER \
            RESEND_API_BASE_URL \
            PQ_ENCRYPTION_MODE \
            PQ_REENCRYPT_RETIRED_ON_STARTUP \
            PQ_MIGRATE_ON_STARTUP \
            PQ_KEY_EPOCH \
            LEGAL_OPERATOR_NAME \
            LEGAL_OPERATOR_ADDRESS \
            LEGAL_CONTACT_EMAIL \
            LEGAL_DPO_EMAIL \
            LEGAL_REGISTER_INFO \
            LEGAL_VAT_ID \
            LEGAL_JURISDICTION \
            LEGAL_PRIVACY_POLICY_VERSION
        do
            ev="$(bash_env_value_for_key "$ek")"
            if [[ -n "$ev" && "$env_keys_emitted" != *"|${ek}|"* ]]; then
                printf '  %s = %s\n' "$ek" "$(toml_escape_string "$ev")"
                env_keys_emitted+="${ek}|"
            fi
        done
    }

    {
        while IFS= read -r line || [[ -n "$line" ]]; do
            trimmed="${line#"${line%%[![:space:]]*}"}"
            if [[ "$trimmed" =~ ^\[{1,2}[[:space:]]*([A-Za-z0-9_.-]+)[[:space:]]*\]{1,2} ]]; then
                next_section="${BASH_REMATCH[1]}"
                if [[ "$current_section" == "env" ]]; then
                    flush_missing_bash_env_keys
                fi
                current_section="$next_section"
                printf '%s\n' "$line"
                continue
            fi

            if [[ "$trimmed" =~ ^([A-Za-z0-9_]+)[[:space:]]*= ]]; then
                key="${BASH_REMATCH[1]}"
                if [[ "$current_section" == "" ]]; then
                    case "$key" in
                        app) printf 'app = %s\n' "$(toml_escape_string "$APP_NAME")"; continue ;;
                        primary_region) printf 'primary_region = %s\n' "$(toml_escape_string "$REGION")"; continue ;;
                    esac
                elif [[ "$current_section" == "env" ]]; then
                    local replacement
                    replacement="$(bash_env_value_for_key "$key")"
                    if [[ -n "$replacement" ]]; then
                        printf '  %s = %s\n' "$key" "$(toml_escape_string "$replacement")"
                        env_keys_emitted+="${key}|"
                        continue
                    fi
                elif [[ "$current_section" == "mounts" ]]; then
                    case "$key" in
                        source) printf '  source = %s\n' "$(toml_escape_string "$VOLUME_NAME")"; continue ;;
                        initial_size) printf '  initial_size = "%sgb"\n' "$VOLUME_SIZE"; continue ;;
                        auto_extend_size_threshold) printf '  auto_extend_size_threshold = %s\n' "$VOLUME_AUTO_EXTEND_THRESHOLD"; continue ;;
                        auto_extend_size_increment) printf '  auto_extend_size_increment = "%sgb"\n' "$VOLUME_AUTO_EXTEND_INCREMENT"; continue ;;
                        auto_extend_size_limit) printf '  auto_extend_size_limit = "%sgb"\n' "$VOLUME_AUTO_EXTEND_LIMIT"; continue ;;
                    esac
                elif [[ "$current_section" == "http_service" ]]; then
                    case "$key" in
                        auto_stop_machines) printf '  auto_stop_machines = %s\n' "$(toml_escape_string "$AUTO_STOP_MACHINES")"; continue ;;
                        auto_start_machines) printf '  auto_start_machines = %s\n' "$AUTO_START_MACHINES"; continue ;;
                        min_machines_running) printf '  min_machines_running = %s\n' "$MIN_MACHINES_RUNNING"; continue ;;
                    esac
                elif [[ "$current_section" == "http_service.concurrency" ]]; then
                    case "$key" in
                        soft_limit) printf '    soft_limit = %s\n' "$CONCURRENCY_SOFT_LIMIT"; continue ;;
                        hard_limit) printf '    hard_limit = %s\n' "$CONCURRENCY_HARD_LIMIT"; continue ;;
                    esac
                elif [[ "$current_section" == "vm" ]]; then
                    case "$key" in
                        memory) printf '  memory = %s\n' "$(toml_escape_string "$VM_MEMORY")"; continue ;;
                        cpu_kind) printf '  cpu_kind = %s\n' "$(toml_escape_string "$VM_CPU_KIND")"; continue ;;
                        cpus) printf '  cpus = %s\n' "$VM_CPUS"; continue ;;
                    esac
                fi
            fi

            printf '%s\n' "$line"
        done < "$template_path"

        if [[ "$current_section" == "env" ]]; then
            flush_missing_bash_env_keys
        fi
    } > "$TMP_FLY_TOML"
}

print_target_config() {
    printf '  App name:      %s\n' "$APP_NAME"
    printf '  Region:        %s\n' "$REGION"
    printf '  Organization:  %s\n' "$ORG"
    printf '  Volume:        %s (%s GB -> /data, threshold %s%%, increment %s GB, max auto-extend %s GB)\n' \
        "$VOLUME_NAME" "$VOLUME_SIZE" "$VOLUME_AUTO_EXTEND_THRESHOLD" "$VOLUME_AUTO_EXTEND_INCREMENT" "$VOLUME_AUTO_EXTEND_LIMIT"
    printf '  VM sizing:     %s, %s CPU x%s\n' "$VM_MEMORY" "$VM_CPU_KIND" "$VM_CPUS"
    printf '  Lifecycle:     auto_stop=%s, auto_start=%s, min_machines_running=%s\n' \
        "$AUTO_STOP_MACHINES" "$AUTO_START_MACHINES" "$MIN_MACHINES_RUNNING"
    printf '  Concurrency:   soft_limit=%s, hard_limit=%s\n' "$CONCURRENCY_SOFT_LIMIT" "$CONCURRENCY_HARD_LIMIT"
    printf '  Redirect URI:  %s\n' "$REDIRECT_URI"
    printf '  RUST_LOG:      %s\n' "$RUST_LOG_VALUE"
    printf '  Mail provider: %s\n' "${MAIL_PROVIDER_VALUE:-auto}"
    printf '  PQ storage:    %s\n' "${PQ_ENCRYPTION_MODE_VALUE:-auto}"
    local setting
    for setting in PQ_KEY_EPOCH PQ_MIGRATE_ON_STARTUP PQ_REENCRYPT_RETIRED_ON_STARTUP; do
        if [[ -n "${!setting:-}" ]]; then
            printf '  %s=%s\n' "$setting" "${!setting}"
        fi
    done
    if [[ -n "$RESEND_API_BASE_URL_VALUE" ]]; then
        printf '  Resend URL:    %s\n' "$RESEND_API_BASE_URL_VALUE"
    fi
    if [[ -n "$DEPLOY_REPO_URL_VALUE" ]]; then
        printf '  Repo URL:      %s\n' "$DEPLOY_REPO_URL_VALUE"
    fi
}

print_dry_run_plan() {
    local health_url="${HEALTH_CHECK_URL:-https://${APP_NAME}.fly.dev/api/health}"
    log_info "Dry-run mode enabled: no flyctl or network commands will be executed."
    log_info "Target configuration:"
    print_target_config
    log_info "Required environment secrets (values are never printed):"
    check_secrets_status || true
    log_info "Optional post-quantum encryption secrets (values are never printed):"
    check_optional_pqc_status
    log_info "Optional email (Resend) secrets (values are never printed):"
    check_optional_mail_status
    log_info "Optional legal / compliance [env] overrides (values are never printed):"
    check_optional_legal_status

    local secret_preview="GOOGLE_CLIENT_ID=<REDACTED>\\nGOOGLE_CLIENT_SECRET=<REDACTED>\\nGOOGLE_REDIRECT_URI=${REDIRECT_URI}\\n"
    local mail_staged=false
    local pqc_staged=false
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
    if [[ -n "${PQ_MASTER_KEY:-}" ]]; then
        secret_preview+="PQ_MASTER_KEY=<REDACTED>\\n"
        pqc_staged=true
    fi
    if [[ -n "${PQ_PREVIOUS_MASTER_KEY:-}" ]]; then
        secret_preview+="PQ_PREVIOUS_MASTER_KEY=<REDACTED>\\n"
        pqc_staged=true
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
    if [[ "$pqc_staged" == "true" ]]; then
        printf '     # Optional Post-Quantum Encryption secrets will be staged via stdin (values redacted)\n'
    fi
    printf '  3. printf '\''%s'\'' | flyctl secrets import --app %s --stage\n' "$secret_preview" "$APP_NAME"
    printf '  4. Generate temporary fly.toml with app="%s", primary_region="%s", source="%s", initial_size="%sgb", auto_extend_size_limit="%sgb", memory="%s", cpu_kind="%s", cpus=%s, auto_stop_machines="%s", min_machines_running=%s\n' \
        "$APP_NAME" "$REGION" "$VOLUME_NAME" "$VOLUME_SIZE" "$VOLUME_AUTO_EXTEND_LIMIT" \
        "$VM_MEMORY" "$VM_CPU_KIND" "$VM_CPUS" "$AUTO_STOP_MACHINES" "$MIN_MACHINES_RUNNING"
    printf '     flyctl deploy --config <generated-fly.toml> --dockerfile Dockerfile --app %s --remote-only --ha=false --yes\n' "$APP_NAME"
    if [[ "$SKIP_HEALTH_CHECK" == "true" ]]; then
        printf '  5. Health check skipped (--skip-health-check)\n'
    else
        printf '  5. curl -fsS %s (with retries: max=%s, interval=%ss)\n' "$health_url" "$HEALTH_CHECK_MAX_ATTEMPTS" "$HEALTH_CHECK_INTERVAL_SECS"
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
        print_target_config
        log_info "Required environment secrets:"
        local required_ok=true
        if ! check_secrets_status; then
            required_ok=false
        fi
        log_info "Optional post-quantum encryption secrets:"
        check_optional_pqc_status
        log_info "Optional email (Resend) secrets:"
        check_optional_mail_status
        log_info "Optional legal / compliance [env] overrides:"
        check_optional_legal_status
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
    log_info "Optional post-quantum encryption secrets:"
    check_optional_pqc_status
    log_info "Optional email (Resend) secrets:"
    check_optional_mail_status
    log_info "Optional legal / compliance [env] overrides:"
    check_optional_legal_status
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
    local staged_optional_keys=()
    if [[ -n "${RESEND_API_KEY:-}" ]]; then
        staged_optional_keys+=("RESEND_API_KEY")
    fi
    if [[ -n "${MAIL_FROM:-}" ]]; then
        staged_optional_keys+=("MAIL_FROM")
    fi
    if [[ -n "${MAIL_REPLY_TO:-}" ]]; then
        staged_optional_keys+=("MAIL_REPLY_TO")
    fi
    if [[ -n "${APP_PUBLIC_URL:-}" ]]; then
        staged_optional_keys+=("APP_PUBLIC_URL")
    fi
    if [[ -n "${PQ_MASTER_KEY:-}" ]]; then
        staged_optional_keys+=("PQ_MASTER_KEY")
    fi
    if [[ -n "${PQ_PREVIOUS_MASTER_KEY:-}" ]]; then
        staged_optional_keys+=("PQ_PREVIOUS_MASTER_KEY")
    fi

    if (( ${#staged_optional_keys[@]} > 0 )); then
        log_info "Staging OAuth2 + optional secrets (${staged_optional_keys[*]}) via stdin for '${APP_NAME}' (redirect URI: ${REDIRECT_URI})..."
    else
        log_info "Staging OAuth2 secrets via stdin for '${APP_NAME}' (redirect URI: ${REDIRECT_URI})..."
    fi
    emit_secrets_payload | "$flyctl" secrets import --app "$APP_NAME" --stage

    # 4. Generate temporary fly.toml with customized [env], [mounts], [http_service], and [[vm]],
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
    local oauth_origin
    oauth_origin="$(extract_https_origin "$REDIRECT_URI" || printf '%s' "$app_url")"
    printf '\n'
    printf '==============================================================================\n'
    printf 'Deployment complete: A Present For All\n'
    printf '==============================================================================\n'
    printf 'Live App URL:                       %s\n' "$app_url"
    printf 'Health Check Endpoint:              %s\n' "${HEALTH_CHECK_URL:-${app_url}/api/health}"
    printf 'Primary Region:                     %s\n' "$REGION"
    printf 'Persistent Volume:                  %s -> /data (%s GB, auto-extend max %s GB)\n' "$VOLUME_NAME" "$VOLUME_SIZE" "$VOLUME_AUTO_EXTEND_LIMIT"
    printf 'VM Sizing & Lifecycle:              %s, %s CPU x%s (auto_stop=%s, min_running=%s)\n' "$VM_MEMORY" "$VM_CPU_KIND" "$VM_CPUS" "$AUTO_STOP_MACHINES" "$MIN_MACHINES_RUNNING"
    if [[ "$MAIL_PROVIDER_VALUE" == "disabled" ]]; then
        printf 'Email Notifications (Resend):       Disabled (MAIL_PROVIDER=disabled)\n'
    elif [[ -n "${RESEND_API_KEY:-}" ]]; then
        printf 'Email Notifications (Resend):       ENABLED\n'
    else
        printf 'Email Notifications (Resend):       Disabled (optional; set RESEND_API_KEY to enable)\n'
    fi
    if [[ "$PQ_ENCRYPTION_MODE_VALUE" == "disabled" ]]; then
        printf 'Post-Quantum Storage (X-Wing):      Disabled (PQ_ENCRYPTION_MODE=disabled)\n'
    elif [[ -n "${PQ_MASTER_KEY:-}" ]]; then
        printf 'Post-Quantum Storage (X-Wing):      ENABLED (%s)\n' "${PQ_ENCRYPTION_MODE_VALUE:-pq-hybrid}"
    else
        printf 'Post-Quantum Storage (X-Wing):      Auto (existing Fly secrets unchanged, verify at %s/api/security/pqc)\n' "$app_url"
    fi
    if [[ -n "${PQ_PREVIOUS_MASTER_KEY:-}" ]]; then
        printf 'After verifying rotation, remove PQ_PREVIOUS_MASTER_KEY from Fly secrets and deployment settings.\n'
    fi
    printf '\n'
    printf 'Google Cloud Console OAuth 2.0 Settings (must match exactly):\n'
    printf '  Authorized JavaScript Origin:     %s\n' "$oauth_origin"
    printf '  Authorized Redirect URI:          %s\n' "$REDIRECT_URI"
    printf '==============================================================================\n'
}

main "$@"
