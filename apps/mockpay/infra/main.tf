# Mock payments app (Episode 7) — AWS infrastructure.
#
# This is a SELF-CONTAINED Terraform root: it owns its own variables and does
# not depend on a shared module. Chat 03 (infra/posture) introduces a reusable
# budget / account-baseline pattern; this stack deliberately copies the budget
# block locally (see budgets.tf) because Chat 03 is not yet merged to main. At
# merge time, fold the duplicated budget + provider-guard into a shared module.
#
# SAFETY: everything here is written to be reviewed and applied by a human into
# a *separate, dedicated* lab account with test card numbers only. No plan or
# apply is run from CI or from the scaffolding session — the workflow stops at
# `terraform validate`.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 5.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.4" }
  }
}

provider "aws" {
  region  = var.region
  profile = var.profile

  # Guard: refuse to run against any account but the dedicated mock-bank lab.
  allowed_account_ids = [var.lab_account_id]

  default_tags {
    tags = {
      Project   = "agent-valet"
      App       = "mockpay"
      Episode   = "07"
      ManagedBy = "terraform"
      DataClass = "test-cards-only"
    }
  }
}

locals {
  prefix = var.name_prefix
}
