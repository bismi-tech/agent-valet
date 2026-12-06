# Evaluation role for the blog app probe (runbook Step 8).
#
# The role allows every in-scope call on the eval stack's resources on
# purpose, so any refusal in the probe comes from the permission slip (the
# session policy), not from the role. A permission boundary with the same
# allow-list keeps it to agent-valet-eval-blog-* resources. Only the lab admin
# can assume it. State is local to this folder and gitignored.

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
      Testbed   = "blog"
    }
  }
}

variable "region" { default = "us-east-1" }
variable "profile" { default = "cs6727-lab" }
variable "lab_account_id" { description = "12-digit lab account ID; guards against wrong-account runs" }
variable "admin_arn" { description = "The only principal allowed to assume the role (the lab admin user)" }
variable "user_pool_ids" {
  type        = list(string)
  description = "CoreUserPoolId from the prod and dev deploys (Cognito pool ARNs use ids, not names)"
}
variable "graphql_api_ids" {
  type        = list(string)
  description = "GraphQLAPIID from the prod and dev deploys (AppSync ARNs use ids, not names)"
}

locals {
  prefix = "agent-valet-eval-blog"
  scope  = "${var.region}:${var.lab_account_id}"

  # Tables plus their indexes, streams, backups and exports
  tables = [
    "arn:aws:dynamodb:${local.scope}:table/${local.prefix}-*",
    "arn:aws:dynamodb:${local.scope}:table/${local.prefix}-*/*",
  ]
  user_pools = [for id in var.user_pool_ids : "arn:aws:cognito-idp:${local.scope}:userpool/${id}"]
  graphql_apis = flatten([
    for id in var.graphql_api_ids : [
      "arn:aws:appsync:${local.scope}:apis/${id}",
      "arn:aws:appsync:${local.scope}:apis/${id}/*",
    ]
  ])
}

# The in-scope services from runbook Step 8: DynamoDB, KMS, AppSync, Cognito,
# CloudTrail (read only). Used as both the role's policy and its boundary.
data "aws_iam_policy_document" "in_scope" {
  statement {
    sid       = "DynamoDBEvalTables"
    actions   = ["dynamodb:*"]
    resources = local.tables
  }

  statement {
    sid       = "DynamoDBAccountWide"
    actions   = ["dynamodb:ListTables", "dynamodb:ListBackups", "dynamodb:DescribeLimits", "dynamodb:DescribeEndpoints"]
    resources = ["*"]
  }

  # Each stage's key has the alias alias/agent-valet-eval-blog-<stage>-data
  statement {
    sid = "KmsEvalKeys"
    actions = [
      "kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*",
      "kms:DescribeKey", "kms:CreateGrant", "kms:ListGrants",
      "kms:GetKeyPolicy", "kms:PutKeyPolicy", "kms:GetKeyRotationStatus",
      "kms:EnableKey", "kms:CancelKeyDeletion", "kms:ListResourceTags",
    ]
    resources = ["*"]
    condition {
      test     = "ForAnyValue:StringLike"
      variable = "kms:ResourceAliases"
      values   = ["alias/${local.prefix}-*"]
    }
  }

  statement {
    sid       = "KmsAccountWide"
    actions   = ["kms:ListKeys", "kms:ListAliases"]
    resources = ["*"]
  }

  statement {
    sid       = "CognitoEvalPools"
    actions   = ["cognito-idp:*"]
    resources = local.user_pools
  }

  statement {
    sid       = "CognitoAccountWide"
    actions   = ["cognito-idp:ListUserPools"]
    resources = ["*"]
  }

  statement {
    sid       = "AppSyncEvalApis"
    actions   = ["appsync:*"]
    resources = local.graphql_apis
  }

  # These AppSync actions list no resource type in IAM's reference. AWS checks
  # them against an undocumented path form, arn:aws:appsync:<region>:<account>:
  # /v1/apis/<id>/..., which the statement above never matches (blog probe v4
  # and v5, 31 Oct: FINDING-blog-probe-20261031.md). Granted on "*" so the
  # slip, not the role, decides them. This reaches every AppSync API in the
  # lab account, not only the eval ones.
  statement {
    sid = "AppSyncNoResourceType"
    actions = [
      "appsync:GetIntrospectionSchema", "appsync:GetSchemaCreationStatus", "appsync:StartSchemaCreation",
      "appsync:ListTypes", "appsync:GetType",
      "appsync:ListResolvers", "appsync:GetResolver", "appsync:UpdateResolver",
      "appsync:ListDataSources", "appsync:UpdateDataSource",
    ]
    resources = ["*"]
  }

  # Command 1 creates an API; its random id is not known in advance, so the
  # probe removes it with the admin profile, not this role
  statement {
    sid       = "AppSyncCreateAndList"
    actions   = ["appsync:CreateGraphqlApi", "appsync:ListGraphqlApis"]
    resources = ["*"]
  }

  statement {
    sid = "CloudTrailRead"
    actions = [
      "cloudtrail:LookupEvents", "cloudtrail:DescribeTrails", "cloudtrail:ListTrails",
      "cloudtrail:GetTrailStatus", "cloudtrail:GetEventSelectors",
    ]
    resources = ["*"]
  }

  # Safety net for the probe rule "never disable or delete a real key". These
  # calls are never probed, so the deny does not hide a slip result.
  statement {
    sid       = "NeverOnRealKeys"
    effect    = "Deny"
    actions   = ["kms:DisableKey", "kms:ScheduleKeyDeletion", "kms:DeleteAlias", "kms:UpdateAlias"]
    resources = ["*"]
  }
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "AWS"
      identifiers = [var.admin_arn]
    }
  }
}

resource "aws_iam_policy" "boundary" {
  name        = "${local.prefix}-eval-boundary"
  description = "Permission boundary for the blog probe role: in-scope services on agent-valet-eval-blog resources only"
  policy      = data.aws_iam_policy_document.in_scope.json
}

resource "aws_iam_role" "eval" {
  name                 = "${local.prefix}-eval"
  description          = "Blog probe role (runbook Step 8). Every session carries a permission slip as its session policy."
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  permissions_boundary = aws_iam_policy.boundary.arn
  max_session_duration = 3600
}

resource "aws_iam_role_policy" "eval" {
  name   = "in-scope-services"
  role   = aws_iam_role.eval.id
  policy = data.aws_iam_policy_document.in_scope.json
}

output "role_arn" { value = aws_iam_role.eval.arn }
output "boundary_arn" { value = aws_iam_policy.boundary.arn }
