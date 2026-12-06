# Lab account bootstrap for agent-valet.
#
# Prerequisites that CANNOT be automated (do these in the console first):
#   1. MFA enabled on the root user
#   2. An IAM admin user with an access key, configured as profile "cs6727-lab"
#
# Everything else lives here so the account is reproducible.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

provider "aws" {
  region  = var.region
  profile = var.profile

  # Guard: refuse to run against any account but the lab.
  allowed_account_ids = [var.lab_account_id]

  default_tags {
    tags = {
      Project   = "agent-valet"
      ManagedBy = "terraform"
    }
  }
}

variable "region"         { default = "us-east-1" }
variable "profile"        { default = "cs6727-lab" }
variable "lab_account_id" { description = "12-digit lab account ID; guards against wrong-account runs" }
variable "alert_email"    { description = "Email for budget alerts" }
variable "monthly_budget" { default = "50" }

# ---------------------------------------------------------------------------
# Budget alert
# ---------------------------------------------------------------------------

resource "aws_budgets_budget" "monthly" {
  name         = "agent-valet-monthly"
  budget_type  = "COST"
  limit_amount = var.monthly_budget
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  # Warn early, then again at the limit.
  dynamic "notification" {
    for_each = [50, 80, 100]
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value
      threshold_type             = "PERCENTAGE"
      notification_type          = "ACTUAL"
      subscriber_email_addresses = [var.alert_email]
    }
  }
}

# ---------------------------------------------------------------------------
# CloudTrail — the data source for the permission-overgrant metric.
# Management events only; data events are billed per event.
# ---------------------------------------------------------------------------

resource "aws_s3_bucket" "trail" {
  bucket        = "agent-valet-trail-${var.lab_account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "trail" {
  bucket                  = aws_s3_bucket.trail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

data "aws_iam_policy_document" "trail" {
  statement {
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.trail.arn]
  }
  statement {
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.trail.arn}/AWSLogs/${var.lab_account_id}/*"]
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
  }
}

resource "aws_s3_bucket_policy" "trail" {
  bucket = aws_s3_bucket.trail.id
  policy = data.aws_iam_policy_document.trail.json
}

resource "aws_cloudtrail" "main" {
  name                          = "agent-valet"
  s3_bucket_name                = aws_s3_bucket.trail.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  depends_on                    = [aws_s3_bucket_policy.trail]
}

output "trail_bucket" { value = aws_s3_bucket.trail.id }
output "account_id"   { value = var.lab_account_id }
