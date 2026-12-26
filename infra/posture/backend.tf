# Remote state for the posture stack — its OWN state key, separate from the
# infra/ bootstrap root (which uses key "prod/terraform.tfstate").
#
# Partial configuration: the state bucket and lock table are NOT committed here
# (the bucket name embeds the lab account ID). Supply them at init time:
#
#   terraform init \
#     -backend-config="bucket=agent-valet-tfstate-<ACCOUNT_ID>" \
#     -backend-config="dynamodb_table=agent-valet-tfstate-lock"
#
# For an offline syntax check with no AWS calls, skip the backend entirely:
#   terraform init -backend=false && terraform validate

terraform {
  backend "s3" {
    key     = "posture/terraform.tfstate"
    region  = "us-east-1"
    encrypt = true
  }
}
