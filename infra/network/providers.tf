# Two-tier VPC for Agent Valet (Chat 22, Project 8).
#
# Self-contained Terraform root: its own state key (network/terraform.tfstate),
# its own variables, no dependency on infra/ or infra/posture/. It mirrors the
# repo's Terraform conventions (provider account guard, default_tags, partial
# backend config) so it can be consolidated with the other stacks at merge time.
#
# Everything the agent workload needs lives inside this VPC: private subnets for
# the workload, VPC endpoints for AWS APIs, an egress allowlist for the model
# provider API, flow logs, NACLs, security groups and a private DNS zone.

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
      Stack     = "network"
    }
  }
}
