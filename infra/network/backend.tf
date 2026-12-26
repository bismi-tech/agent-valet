# Remote state in S3, partial config: the bucket and lock table are supplied at
# init time with -backend-config so no account ID is committed. For offline
# work (fmt / validate) init with -backend=false and skip this block entirely.
#
#   terraform init \
#     -backend-config="bucket=agent-valet-tfstate-<ACCOUNT_ID>" \
#     -backend-config="dynamodb_table=agent-valet-tfstate-lock"
#
# See infra/REMOTE_STATE_SETUP.md for how the bucket and table are created.

terraform {
  backend "s3" {
    key     = "network/terraform.tfstate"
    region  = "us-east-1"
    encrypt = true
  }
}
