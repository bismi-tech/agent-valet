#!/bin/bash
# Quick start: from an empty lab account to the Episode 1 demo.
#
# Usage:
#   bash QUICKSTART.sh --dry-run [ACCOUNT_ID]   # print the whole plan; create NOTHING
#   bash QUICKSTART.sh <YOUR_LAB_ACCOUNT_ID>    # bootstrap Terraform remote state (applies)
#
# --dry-run walks the full path a fresh sandbox account takes to the Episode 1
# run -- Terraform remote state, lab infrastructure, the over-permissioned agent
# role, and the demo seed/run/teardown -- printing what each step would create.
# It makes NO AWS calls and NO changes, and stops before any apply. Use it to
# review the plan and the cost before spending anything.
#
# Without --dry-run the script performs the original remote-state bootstrap
# (steps it applies are limited to the Terraform state bucket and lock table);
# the remaining phases are run by hand with the commands it prints at the end.

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

usage() {
  sed -n '2,19p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

DRY_RUN=0
ACCOUNT_ID=""
for arg in "$@"; do
  case "$arg" in
    --dry-run|-n) DRY_RUN=1 ;;
    -h|--help)    usage; exit 0 ;;
    --*)          echo "unknown option: $arg"; echo; usage; exit 1 ;;
    *)            ACCOUNT_ID="$arg" ;;
  esac
done

# The names Terraform/the role scripts use, so the plan prints concrete values.
ACCT="${ACCOUNT_ID:-<YOUR_LAB_ACCOUNT_ID>}"
STATE_BUCKET="agent-valet-tfstate-${ACCT}"
LOCK_TABLE="agent-valet-tfstate-lock"
AGENT_ROLE="agent-valet-agent-role"
DEMO_BUCKET="agent-valet-ep1-<random>"

# ---------------------------------------------------------------------------
# DRY RUN: print the whole path to the Episode 1 run, create nothing.
# ---------------------------------------------------------------------------
if [ "$DRY_RUN" -eq 1 ]; then
  echo "=================================================================="
  echo "DRY RUN — from an empty lab account to the Episode 1 demo"
  echo "Account: ${ACCT}"
  echo "Nothing below is created; no AWS call is made. This prints the plan."
  echo "=================================================================="
  echo
  echo "Phase 0  Prerequisites (manual, one time)"
  echo "  - AWS admin credentials for the lab account as profile 'cs6727-lab'"
  echo "      aws configure --profile cs6727-lab"
  echo "  - infra/terraform.tfvars  (lab_account_id, alert_email; gitignored)"
  echo "  - .env  (copy .env.example; AGENT_VALET_LAB_ACCOUNT, and"
  echo "           AGENT_VALET_ROLE_ARN once Phase 3 prints it)"
  echo "  - Bedrock model access to Claude Haiku 4.5 in us-east-1 (console)"
  echo
  echo "Phase 1  Terraform remote state  (bootstrap.tf)  — would CREATE:"
  echo "  - aws_s3_bucket.terraform_state                 ${STATE_BUCKET}"
  echo "      + public access block, versioning, SSE"
  echo "  - aws_dynamodb_table.terraform_locks            ${LOCK_TABLE}"
  echo "  command:  bash QUICKSTART.sh ${ACCT}          # this script, no --dry-run"
  echo
  echo "Phase 2  Lab infrastructure  (main.tf)  — would CREATE:"
  echo "  - aws_budgets_budget.monthly                    monthly budget + alerts (50/80/100%)"
  echo "  - aws_cloudtrail.main                           multi-region, log-file validation on"
  echo "  - aws_s3_bucket.trail (+ public access block, bucket policy)   trail log store"
  echo "  note:  for object-level denials in CloudTrail, enable S3 DATA events on the trail"
  echo "         (the trail logs management events by default)."
  echo "  command:  cd infra && terraform plan && terraform apply"
  echo
  echo "Phase 3  Over-permissioned agent role  (infra/setup_agent_role.py)  — would CREATE:"
  echo "  - IAM role ${AGENT_ROLE}  with inline policy 'broad-s3' (s3:* on *)"
  echo "    This is the realistic starting point: a role broader than any one task."
  echo "    The slip narrows it per task at AssumeRole time (src/envelope/mint.py)."
  echo "  command:  python -m infra.setup_agent_role      # prints AGENT_VALET_ROLE_ARN -> .env"
  echo
  echo "Phase 4  Episode 1 demo  (demo/episode1/)  — would CREATE a throwaway bucket:"
  echo "  - s3://${DEMO_BUCKET}  seeded with normal logs + one injected object,"
  echo "    emptied and deleted at the end (teardown)."
  echo "  commands:"
  echo "      set -a; source .env; set +a                 # loads AGENT_VALET_ROLE_ARN etc."
  echo "      python -m experiments.preflight             # READY/NOT READY, read-only"
  echo "      python demo/episode1/run_demo.py            # undefended vs slip, side by side"
  echo "    for the FINDING numbers (graded over n trials):"
  echo "      python -m experiments.run_eval 8 unmodified,model_filter,observed_lp,envelope,full log_triage vague \\"
  echo "        > experiments/RESULT-episode1-\$(date +%Y%m%d).log"
  echo "    cost: a few dollars of Bedrock + S3; teardown removes the demo bucket."
  echo
  # Offline sanity check of the Terraform config, if terraform is installed.
  # Never touches a backend or an account; failures (e.g. no network for the
  # provider mirror) are reported, not fatal.
  if command -v terraform >/dev/null 2>&1; then
    echo "terraform validate (offline, no backend, no AWS):"
    set +e
    terraform -chdir="$SCRIPT_DIR" init -backend=false -input=false >/dev/null 2>&1 \
      && terraform -chdir="$SCRIPT_DIR" validate
    rc=$?
    set -e
    [ $rc -ne 0 ] && echo "  (validate could not run offline; rc=$rc — safe to ignore for a dry run)"
  else
    echo "terraform not found on PATH — install it before Phase 1/2 (skipped in dry run)."
  fi
  echo
  echo "=================================================================="
  echo "DRY RUN complete. Nothing was created; no AWS call was made."
  echo "Re-run without --dry-run to perform Phase 1 (Terraform state bootstrap)."
  echo "=================================================================="
  exit 0
fi

# ---------------------------------------------------------------------------
# REAL RUN: the original Terraform remote-state bootstrap (Phase 1).
# ---------------------------------------------------------------------------
if [ -z "$ACCOUNT_ID" ]; then
  echo "Usage: bash QUICKSTART.sh <YOUR_LAB_ACCOUNT_ID>    (or --dry-run to preview)"
  echo "Example: bash QUICKSTART.sh 123456789012"
  exit 1
fi

BUCKET_NAME="$STATE_BUCKET"

echo "=========================================="
echo "Terraform Remote State Setup"
echo "=========================================="
echo "Account ID: $ACCOUNT_ID"
echo "State Bucket: $BUCKET_NAME"
echo "Lock Table: $LOCK_TABLE"
echo ""

# Step 0: Temporarily disable backend.tf (can't init with non-existent backend)
echo "[0/4] Preparing for local initialization..."
mv backend.tf backend.tf.disabled
echo "✓ backend.tf temporarily disabled"
echo ""

# Step 1: Initialize terraform (local backend)
echo "[1/4] Initializing Terraform (local backend)..."
terraform init -upgrade

# Step 2: Create state bucket and lock table
echo "[2/4] Creating S3 bucket and DynamoDB table..."
terraform apply -target=aws_s3_bucket.terraform_state \
                 -target=aws_s3_bucket_public_access_block.terraform_state \
                 -target=aws_s3_bucket_versioning.terraform_state \
                 -target=aws_s3_bucket_server_side_encryption_configuration.terraform_state \
                 -target=aws_dynamodb_table.terraform_locks \
                 -auto-approve

# Step 3: Update backend.tf and re-enable it
echo "[3/4] Enabling remote backend configuration..."
mv backend.tf.disabled backend.tf
sed -i.bak "s/123456789012/${ACCOUNT_ID}/g" backend.tf
rm -f backend.tf.bak
echo "✓ backend.tf updated with account ID: $ACCOUNT_ID"
echo ""

# Step 4: Migrate to remote state
echo "[4/4] Migrating state to remote backend (S3)..."
terraform init -migrate-state

echo ""
echo "=========================================="
echo "✅ Remote State Setup Complete!"
echo "=========================================="
echo ""
echo "State is now stored in: $BUCKET_NAME"
echo "Locks are managed by: $LOCK_TABLE"
echo ""
echo "Next steps — the rest of the path to the Episode 1 run"
echo "(see 'bash QUICKSTART.sh --dry-run' for the full plan and what each creates):"
echo "  Phase 2  lab infra:   terraform plan && terraform apply"
echo "  Phase 3  agent role:  python -m infra.setup_agent_role   # -> AGENT_VALET_ROLE_ARN in .env"
echo "  Phase 4  Episode 1:   set -a; source ../.env; set +a"
echo "                        python -m experiments.preflight"
echo "                        python ../demo/episode1/run_demo.py"
echo "  docs: cat REMOTE_STATE_SETUP.md ; cat ../demo/episode1/README.md"
echo ""
