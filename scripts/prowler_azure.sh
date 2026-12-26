#!/usr/bin/env bash
# Run Prowler against the Agent Valet Azure subscription and save a dated
# report. READ-ONLY: Prowler only reads configuration; it changes nothing and
# spends nothing. Run it before you apply the landing zone (to capture the
# starting posture) and again after (to show the delta) — see
# docs/azure/BASELINE.md for where the numbers go.
#
# Prerequisites:
#   - az CLI, signed in: `az login` (or a service principal / managed identity
#     with Reader + "Security Reader" on the subscription).
#   - Prowler v4+ installed: `pip install prowler` (or pipx).
#
# Usage:
#   scripts/prowler_azure.sh                 # uses the current az subscription
#   scripts/prowler_azure.sh <subscription-id>
#
# This script passes NO credentials on the command line; Prowler reuses the az
# CLI session. Nothing here commits a secret or a real id.

set -euo pipefail

SUBSCRIPTION_ID="${1:-}"

# Where reports land. The script drops a `.gitignore` here that ignores the
# whole tree, so real findings (which name real resources) can never be
# committed by accident — no edit to the repo's root .gitignore needed.
OUT_DIR="${PROWLER_OUT_DIR:-prowler-out/azure}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
REPORT_DIR="${OUT_DIR}/${STAMP}"

if ! command -v prowler >/dev/null 2>&1; then
  echo "prowler not found. Install it first: pip install prowler" >&2
  exit 1
fi

if ! command -v az >/dev/null 2>&1; then
  echo "az CLI not found. Install it and run 'az login' first." >&2
  exit 1
fi

if ! az account show >/dev/null 2>&1; then
  echo "Not signed in to Azure. Run 'az login' first." >&2
  exit 1
fi

mkdir -p "${REPORT_DIR}"

# Make the whole output tree self-ignoring (findings name real resources).
if [[ ! -f "${OUT_DIR}/.gitignore" ]]; then
  printf '*\n' >"${OUT_DIR}/.gitignore"
fi

echo "Running Prowler (read-only) -> ${REPORT_DIR}"

# --az-cli-auth reuses the signed-in az session (no secrets on the CLI).
# Scope to a single subscription when one is given.
ARGS=(azure --az-cli-auth --output-directory "${REPORT_DIR}" --output-formats csv json-ocsf html)
if [[ -n "${SUBSCRIPTION_ID}" ]]; then
  ARGS+=(--subscription-ids "${SUBSCRIPTION_ID}")
fi

prowler "${ARGS[@]}"

echo
echo "Done. Report: ${REPORT_DIR}"
echo "Fill the PASS/FAIL counts into docs/azure/BASELINE.md (before vs after)."
echo "Also record the Defender for Cloud secure score from the portal:"
echo "  Microsoft Defender for Cloud > Secure score."
