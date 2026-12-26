# Remote state in S3, configured with PARTIAL config so no account ID is ever
# committed. Supply the bucket/table at init time:
#
#   terraform init \
#     -backend-config="bucket=mockpay-tfstate-<ACCOUNT_ID>" \
#     -backend-config="key=mockpay/terraform.tfstate" \
#     -backend-config="region=us-east-1" \
#     -backend-config="dynamodb_table=mockpay-tfstate-lock" \
#     -backend-config="encrypt=true"
#
# For offline validation this file is skipped entirely:
#   terraform init -backend=false && terraform validate

terraform {
  backend "s3" {}
}
