# Terraform Backend Configuration: Remote state in S3 + DynamoDB locking
#
# IMPORTANT: This is configured to use REMOTE state by default.
# If this is your first setup, run: bash QUICKSTART.sh <ACCOUNT_ID>
#
# The QUICKSTART.sh script will:
#   1. Initialize with local backend
#   2. Create S3 bucket and DynamoDB table
#   3. Migrate state to remote
#   4. Enable this remote backend configuration

terraform {
  backend "s3" {
    # Update these with your actual lab account ID (or use QUICKSTART.sh)
    bucket         = "agent-valet-tfstate-123456789012"
    key            = "prod/terraform.tfstate"
    region         = "us-east-1"
    encrypt        = true
    dynamodb_table = "agent-valet-tfstate-lock"
  }
}
