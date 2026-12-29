# Remote state for the PAM stack. Partial config: the state bucket and lock
# table are supplied at init time with -backend-config, so no account-specific
# value is committed. The committed key/region/encrypt carry no account data.
#
#   terraform init \
#     -backend-config="bucket=<state-bucket>" \
#     -backend-config="dynamodb_table=<lock-table>"
#
# (Offline validation uses `terraform init -backend=false`, which ignores this.)
terraform {
  backend "s3" {
    key     = "pam/terraform.tfstate"
    region  = "us-east-1"
    encrypt = true
  }
}
