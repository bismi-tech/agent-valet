# Azure landing zone for agent-valet (Chat 30, Project 4).
#
# Terraform azurerm. A small, self-contained foundation the later Azure chats
# build on: Chat 31 adds Entra, Chat 32 deploys the agent on AKS, Chat 35 scans
# this subscription.
#
# Prerequisites that CANNOT be automated (do these once, in the portal / CLI):
#   1. An Azure subscription (the $200 free trial is enough if you start fresh).
#   2. `az login` with an account that can create resources and assign roles in
#      that subscription.
#   3. Set the budget first — the budget alert is the first resource applied
#      (see budget.tf); nothing else depends on an un-alerted subscription.
#
# Nothing here is applied for you. The CI workflow runs `plan` only
# (.github/workflows/azure-plan.yml). Apply is a deliberate, local step.

terraform {
  required_version = ">= 1.5"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

provider "azurerm" {
  features {}

  # azurerm 4.x requires an explicit subscription. In CI this comes from the
  # federated OIDC token (ARM_SUBSCRIPTION_ID / ARM_USE_OIDC); locally it comes
  # from terraform.tfvars. There is no client secret anywhere.
  subscription_id = var.subscription_id
}

# ---------------------------------------------------------------------------
# Inputs. Real values live in terraform.tfvars, which is gitignored (it holds
# the subscription id and alert emails). See terraform.tfvars.example.
# ---------------------------------------------------------------------------

variable "subscription_id" {
  type        = string
  description = "Target subscription GUID. Guards against applying to the wrong subscription."
}

variable "location" {
  type        = string
  default     = "eastus"
  description = "Primary region. Must be in var.allowed_locations (the policy denies others)."
}

variable "project" {
  type        = string
  default     = "agent-valet"
  description = "Name prefix and the value of the required Project tag."
}

variable "environment" {
  type        = string
  default     = "lab"
  description = "Environment suffix (lab, dev, ...)."
}

variable "unique_suffix" {
  type        = string
  default     = ""
  description = "Short suffix appended to globally-unique names (Key Vault, Storage). Set it if the default names are already taken."
}

variable "allowed_locations" {
  type        = list(string)
  default     = ["eastus", "eastus2"]
  description = "Regions the Allowed-locations policy permits."
}

locals {
  name_prefix = "${var.project}-${var.environment}"

  common_tags = {
    Project     = var.project
    Environment = var.environment
    ManagedBy   = "terraform"
  }

  # Globally-unique names. Key Vault: <=24 chars, letters/digits/hyphens.
  # Storage: <=24 chars, lowercase letters and digits only.
  kv_name         = "kv-${var.project}-${var.environment}${var.unique_suffix}"
  sa_name_compact = lower(replace("${var.project}${var.environment}", "-", ""))
}

# Read-only lookups. These are resolved at plan time, not during `validate`,
# so they need no credentials for the offline checks.
data "azurerm_subscription" "current" {}
data "azurerm_client_config" "current" {}

# ---------------------------------------------------------------------------
# Resource group. It depends_on the budget so that, on a clean apply, the
# budget alert is genuinely the first thing created (see budget.tf). Every
# other resource lives in this group, so the whole landing zone comes down
# with `terraform destroy`.
# ---------------------------------------------------------------------------

resource "azurerm_resource_group" "main" {
  name     = "rg-${local.name_prefix}"
  location = var.location
  tags     = local.common_tags

  depends_on = [azurerm_consumption_budget_subscription.monthly]
}

output "resource_group_name" { value = azurerm_resource_group.main.name }
output "location" { value = azurerm_resource_group.main.location }
