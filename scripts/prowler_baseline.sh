#!/usr/bin/env bash
#
# prowler_baseline.sh — run Prowler once against the lab account to capture the
# Chat 03 "before" posture baseline.
#
# Output (CSV + JSON-OCSF + HTML) is written under evidence/, which is
# gitignored: the reports embed account IDs, ARNs, and resource names and must
# never be committed. After the run, record the pass/fail COUNTS only (no
# identifiers) in docs/POSTURE-BASELINE.md.
#
# This needs live AWS credentials, so it is run by hand after `terraform apply`
# in infra/posture/ — never from CI or a pull request.
#
# Usage:
#   bash scripts/prowler_baseline.sh
#   AWS_PROFILE=other PROWLER_VERSION=5.42.0 bash scripts/prowler_baseline.sh
#
set -euo pipefail

# --- Pinned Prowler version -------------------------------------------------
# Pin it so the baseline is reproducible. Bump DELIBERATELY (and re-record
# docs/POSTURE-BASELINE.md with the new version) — confirm the tag first at
# https://github.com/prowler-cloud/prowler/releases
PROWLER_VERSION="${PROWLER_VERSION:-5.42.0}"

# --- Scan target ------------------------------------------------------------
PROFILE="${AWS_PROFILE:-cs6727-lab}"
REGION="${AWS_REGION:-us-east-1}"

# --- Paths ------------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${REPO_ROOT}/evidence/prowler-${STAMP}"
REPORT_NAME="prowler-baseline-${STAMP}"

mkdir -p "${OUT_DIR}"

echo "Prowler baseline"
echo "  version : ${PROWLER_VERSION}"
echo "  profile : ${PROFILE}"
echo "  region  : ${REGION}"
echo "  output  : ${OUT_DIR}"
echo

# --- Resolve a pinned prowler binary ----------------------------------------
# Prefer an already-installed prowler whose version matches the pin; otherwise
# install the pinned version in an isolated, throwaway virtualenv so we never
# touch the project's environment. (pipx is an alternative but is not assumed
# to be present.)
prowler_cmd=""
if command -v prowler >/dev/null 2>&1 && prowler --version 2>/dev/null | grep -q "${PROWLER_VERSION}"; then
  prowler_cmd="prowler"
else
  VENV_DIR="${OUT_DIR}/.prowler-venv"
  echo "Installing prowler==${PROWLER_VERSION} into an isolated venv..."
  python3 -m venv "${VENV_DIR}"
  # shellcheck disable=SC1091
  "${VENV_DIR}/bin/python" -m pip install --quiet --upgrade pip
  "${VENV_DIR}/bin/python" -m pip install --quiet "prowler==${PROWLER_VERSION}"
  prowler_cmd="${VENV_DIR}/bin/prowler"
fi

echo "Using: $(${prowler_cmd} --version 2>/dev/null || echo "${prowler_cmd}")"
echo

# --- Run all default AWS checks ---------------------------------------------
# Flags (Prowler v5): --output-formats csv json-ocsf html, -o output dir,
# -F filename, --profile, -f/--filter-region. Base `prowler aws` runs every
# default check. Prowler exits non-zero when findings FAIL, which is expected
# for a baseline, so don't let `set -e` abort on it.
set +e
"${prowler_cmd}" aws \
  --profile "${PROFILE}" \
  --filter-region "${REGION}" \
  --output-formats csv json-ocsf html \
  --output-directory "${OUT_DIR}" \
  --output-filename "${REPORT_NAME}"
prowler_exit=$?
set -e

echo
echo "Prowler exit code: ${prowler_exit} (non-zero is normal when checks FAIL)."
echo "Reports written to: ${OUT_DIR}"
echo
echo "Next: summarise the pass/fail COUNTS (no ARNs or account IDs) in"
echo "      docs/POSTURE-BASELINE.md, with today's date and the Prowler version."
