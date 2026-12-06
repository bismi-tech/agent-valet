# Bootstrap: Create Terraform remote state infrastructure
# Run this FIRST to set up S3 + DynamoDB locking
#
# Usage:
#   terraform -chdir=infra init
#   terraform -chdir=infra apply -target=aws_s3_bucket.terraform_state -target=aws_dynamodb_table.terraform_locks
#   Then update backend.tf and run: terraform init

# Bootstrap resources for Terraform state
# (terraform block is in main.tf)

# ============================================================================
# S3 Bucket for Terraform State
# ============================================================================

resource "aws_s3_bucket" "terraform_state" {
  bucket        = "agent-valet-tfstate-${var.lab_account_id}"
  force_destroy = false # Prevent accidental deletion of state bucket

  tags = {
    Name        = "agent-valet-tfstate"
    Environment = "prod"
  }
}

# Block all public access to state bucket
resource "aws_s3_bucket_public_access_block" "terraform_state" {
  bucket = aws_s3_bucket.terraform_state.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Enable versioning for state recovery
resource "aws_s3_bucket_versioning" "terraform_state" {
  bucket = aws_s3_bucket.terraform_state.id

  versioning_configuration {
    status     = "Enabled"
    mfa_delete = "Disabled" # Set to Enabled for production
  }
}

# Encrypt state at rest
resource "aws_s3_bucket_server_side_encryption_configuration" "terraform_state" {
  bucket = aws_s3_bucket.terraform_state.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Enable MFA delete (optional, requires root credentials)
# For production, enable this: mfa_delete = "Enabled"

output "state_bucket_name" {
  value       = aws_s3_bucket.terraform_state.id
  description = "Name of the S3 bucket for Terraform state"
}

output "state_bucket_arn" {
  value       = aws_s3_bucket.terraform_state.arn
  description = "ARN of the S3 bucket for Terraform state"
}

# ============================================================================
# DynamoDB Table for State Locking
# ============================================================================

resource "aws_dynamodb_table" "terraform_locks" {
  name           = "agent-valet-tfstate-lock"
  billing_mode   = "PAY_PER_REQUEST"
  hash_key       = "LockID"

  attribute {
    name = "LockID"
    type = "S"
  }

  point_in_time_recovery {
    enabled = true
  }

  tags = {
    Name        = "agent-valet-tfstate-lock"
    Environment = "prod"
  }
}

output "lock_table_name" {
  value       = aws_dynamodb_table.terraform_locks.id
  description = "Name of the DynamoDB table for Terraform state locking"
}

output "lock_table_arn" {
  value       = aws_dynamodb_table.terraform_locks.arn
  description = "ARN of the DynamoDB table for Terraform state locking"
}
