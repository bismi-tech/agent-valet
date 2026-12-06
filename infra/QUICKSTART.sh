#!/bin/bash
# Quick start script for Terraform remote state setup
# Usage: bash QUICKSTART.sh <YOUR_LAB_ACCOUNT_ID>

set -e

# Navigate to infra directory where .tf files are located
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [ -z "$1" ]; then
  echo "Usage: bash QUICKSTART.sh <YOUR_LAB_ACCOUNT_ID>"
  echo "Example: bash QUICKSTART.sh 123456789012"
  exit 1
fi

ACCOUNT_ID=$1
BUCKET_NAME="agent-valet-tfstate-${ACCOUNT_ID}"
LOCK_TABLE="agent-valet-tfstate-lock"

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
echo "Next steps:"
echo "  1. Verify: terraform state list"
echo "  2. Apply changes: terraform plan && terraform apply"
echo "  3. Read docs: cat REMOTE_STATE_SETUP.md"
echo ""
