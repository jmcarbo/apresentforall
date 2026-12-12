#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
PROOF_FILE="${REPO_ROOT}/formal/gift_protocol_proofs.rs"
MAIL_POLICY="${REPO_ROOT}/src/domain/mail_policy.rs"
IMAGE_POLICY="${REPO_ROOT}/src/adapters/outbound/scraper/image_policy.rs"
CATALOG_POLICY="${REPO_ROOT}/src/adapters/outbound/scraper/catalog_policy.rs"

if [[ -n "${VERUS_BIN:-}" && -x "${VERUS_BIN}" ]]; then
    VERUS="${VERUS_BIN}"
elif command -v verus >/dev/null 2>&1; then
    VERUS="$(command -v verus)"
elif [[ -x "/home/antigravity/.local/verus/verus-x86-linux/verus" ]]; then
    VERUS="/home/antigravity/.local/verus/verus-x86-linux/verus"
elif [[ -x "${HOME}/.local/verus/verus-x86-linux/verus" ]]; then
    VERUS="${HOME}/.local/verus/verus-x86-linux/verus"
else
    echo "ERROR: verus binary not found. Set VERUS_BIN or install Verus into ~/.local/verus/verus-x86-linux/verus." >&2
    exit 1
fi

for source in "${PROOF_FILE}" "${MAIL_POLICY}" "${IMAGE_POLICY}" "${CATALOG_POLICY}"; do
    if [[ ! -f "${source}" ]]; then
        echo "ERROR: formal proof file not found: ${source}" >&2
        exit 1
    fi

    # Guard against proof shortcuts and verification bypasses in non-comment lines.
    # Drain the pipeline. With pipefail, grep -q can turn an early match into SIGPIPE.
    if grep -Ev '^\s*//' "${source}" | grep -E '(\b(admit|assume)\s*\(|\bexternal_body\b|#\s*\[\s*verifier::external|\bunsafe\b)' >/dev/null; then
        echo "ERROR: proof file contains forbidden shortcut or bypass (admit/assume/external_body/verifier::external/unsafe)!" >&2
        exit 1
    fi
done

echo "==> Verus version:"
"${VERUS}" --version
echo ""
echo "==> Verifying ${PROOF_FILE} ..."
"${VERUS}" --no-cheating --triggers-mode silent "${PROOF_FILE}"
