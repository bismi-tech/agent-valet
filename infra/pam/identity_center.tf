# Privileged access for people (Group C) — IAM Identity Center permission sets.
#
# The rule for this stack: NO standing admin for humans. Day-to-day access is
# ReadOnly or PowerUser (no IAM management). Admin exists as a permission set
# but is NEVER assigned to a user or group here — it is granted just-in-time,
# for one hour, through an approved elevation (AWS TEAM) and removed on expiry.
# See README.md and docs/pam/ELEVATION-RUNBOOK.md.
#
# This is a self-contained Terraform root (its own variables and state key). It
# mirrors the infra/ conventions (provider guard, default_tags) but intentionally
# does NOT import infra/posture/; consolidating the shared pieces is a
# merge-time cleanup once Chat 03 lands.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

provider "aws" {
  region  = var.region
  profile = var.profile

  # Guard: refuse to run against any account but the lab/management account.
  allowed_account_ids = [var.lab_account_id]

  default_tags {
    tags = {
      Project   = "agent-valet"
      ManagedBy = "terraform"
      Stack     = "pam"
    }
  }
}

# ---------------------------------------------------------------------------
# Identity Center instance (one per organization). Looked up, never created:
# the instance is enabled once in the console/Organizations.
# ---------------------------------------------------------------------------

data "aws_ssoadmin_instances" "this" {}

locals {
  instance_arn      = tolist(data.aws_ssoadmin_instances.this.arns)[0]
  identity_store_id = tolist(data.aws_ssoadmin_instances.this.identity_store_ids)[0]

  # Where the permission sets grant access. Defaults to the lab account; Chat 14
  # points this at a dedicated member account once agent runs move there.
  target_account_id = coalesce(var.target_account_id, var.lab_account_id)
}

# ---------------------------------------------------------------------------
# Permission set 1: ReadOnly — the safe default for everyone.
# ---------------------------------------------------------------------------

resource "aws_ssoadmin_permission_set" "readonly" {
  name             = "AgentValet-ReadOnly"
  description      = "Read-only access to the lab account. The default for all humans."
  instance_arn     = local.instance_arn
  session_duration = "PT8H"
}

resource "aws_ssoadmin_managed_policy_attachment" "readonly" {
  instance_arn       = local.instance_arn
  managed_policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
  permission_set_arn = aws_ssoadmin_permission_set.readonly.arn
}

# ---------------------------------------------------------------------------
# Permission set 2: PowerUser — full service access, NO IAM/identity management.
#
# AWS PowerUserAccess already excludes IAM and Organizations writes, but it does
# NOT exclude the Identity Center APIs (sso / sso-admin / identitystore). Left
# unchecked a PowerUser could assign themselves the Admin permission set, which
# would defeat the whole "no standing admin" model. The inline guardrail below
# denies that self-escalation path explicitly. iam:PassRole and service-linked
# roles are left allowed so PowerUser stays usable for normal service work.
# ---------------------------------------------------------------------------

resource "aws_ssoadmin_permission_set" "poweruser" {
  name             = "AgentValet-PowerUser"
  description      = "Full service access with no IAM or Identity Center management."
  instance_arn     = local.instance_arn
  session_duration = "PT4H"
}

resource "aws_ssoadmin_managed_policy_attachment" "poweruser" {
  instance_arn       = local.instance_arn
  managed_policy_arn = "arn:aws:iam::aws:policy/PowerUserAccess"
  permission_set_arn = aws_ssoadmin_permission_set.poweruser.arn
}

data "aws_iam_policy_document" "poweruser_guardrail" {
  statement {
    sid    = "DenyIdentityCenterSelfService"
    effect = "Deny"
    actions = [
      "sso:*",
      "sso-admin:*",
      "identitystore:*",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "DenyIamPrincipalAndPolicyChanges"
    effect = "Deny"
    actions = [
      "iam:CreateUser",
      "iam:CreateRole",
      "iam:CreateGroup",
      "iam:CreatePolicy",
      "iam:CreatePolicyVersion",
      "iam:SetDefaultPolicyVersion",
      "iam:AttachUserPolicy",
      "iam:AttachRolePolicy",
      "iam:AttachGroupPolicy",
      "iam:PutUserPolicy",
      "iam:PutRolePolicy",
      "iam:PutGroupPolicy",
      "iam:CreateAccessKey",
      "iam:CreateLoginProfile",
      "iam:UpdateLoginProfile",
      "iam:UpdateAssumeRolePolicy",
      "iam:AddUserToGroup",
    ]
    resources = ["*"]
  }

  statement {
    sid    = "DenyOrgAndAccountControls"
    effect = "Deny"
    actions = [
      "organizations:*",
      "account:*",
    ]
    resources = ["*"]
  }
}

resource "aws_ssoadmin_permission_set_inline_policy" "poweruser_guardrail" {
  instance_arn       = local.instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.poweruser.arn
  inline_policy      = data.aws_iam_policy_document.poweruser_guardrail.json
}

# ---------------------------------------------------------------------------
# Permission set 3: Admin — DEFINED BUT NEVER ASSIGNED HERE.
#
# There is deliberately no aws_ssoadmin_account_assignment for this permission
# set. AWS TEAM creates the assignment to the requesting user when an elevation
# is approved and deletes it when the one-hour grant expires. The one-hour
# session_duration is a second guard: even an assignment that somehow outlived
# TEAM would yield at most a one-hour console/CLI session.
# ---------------------------------------------------------------------------

resource "aws_ssoadmin_permission_set" "admin" {
  name             = "AgentValet-Admin"
  description      = "Full admin. Granted only via an approved one-hour TEAM elevation; never assigned directly."
  instance_arn     = local.instance_arn
  session_duration = "PT1H"
}

resource "aws_ssoadmin_managed_policy_attachment" "admin" {
  instance_arn       = local.instance_arn
  managed_policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
  permission_set_arn = aws_ssoadmin_permission_set.admin.arn
}

# ---------------------------------------------------------------------------
# Standing assignments: ReadOnly and PowerUser to groups (never individuals,
# never Admin). Groups are resolved by DisplayName from the identity store, so
# no group IDs are committed. The groups must exist before apply.
# ---------------------------------------------------------------------------

data "aws_identitystore_group" "readonly" {
  identity_store_id = local.identity_store_id
  alternate_identifier {
    unique_attribute {
      attribute_path  = "DisplayName"
      attribute_value = var.readonly_group
    }
  }
}

data "aws_identitystore_group" "poweruser" {
  identity_store_id = local.identity_store_id
  alternate_identifier {
    unique_attribute {
      attribute_path  = "DisplayName"
      attribute_value = var.poweruser_group
    }
  }
}

resource "aws_ssoadmin_account_assignment" "readonly" {
  instance_arn       = local.instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.readonly.arn
  principal_id       = data.aws_identitystore_group.readonly.group_id
  principal_type     = "GROUP"
  target_id          = local.target_account_id
  target_type        = "AWS_ACCOUNT"
}

resource "aws_ssoadmin_account_assignment" "poweruser" {
  instance_arn       = local.instance_arn
  permission_set_arn = aws_ssoadmin_permission_set.poweruser.arn
  principal_id       = data.aws_identitystore_group.poweruser.group_id
  principal_type     = "GROUP"
  target_id          = local.target_account_id
  target_type        = "AWS_ACCOUNT"
}
