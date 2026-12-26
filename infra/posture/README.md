# Posture stack — AWS Config + Security Hub + budget

A **separate Terraform root** from `infra/` (its own state key,
`posture/terraform.tfstate`) that turns on the always-on detective controls the
later episodes score against:

- **AWS Config** — records all supported resource types (plus global resources)
  and delivers to an S3 bucket that is encrypted (SSE-S3) and has all public
  access blocked.
- **Security Hub** — subscribed to **AWS Foundational Security Best Practices
  (FSBP)** and the **CIS AWS Foundations Benchmark** (`var.cis_version`,
  default `1.4.0`).
- **AWS Budgets** — a monthly cost alert (`budgets.tf`); amount and recipient
  email are variables.

This stack is the Chat 03 "before" baseline. Chat 45 compares its compliance
scores against the first Prowler run captured in
[`docs/POSTURE-BASELINE.md`](../../docs/POSTURE-BASELINE.md).

## Prerequisites

Same as the `infra/` root (do these once, in the console/CLI):

1. MFA on the root user.
2. An IAM admin user with an access key, configured as the `cs6727-lab`
   profile (`aws configure --profile cs6727-lab`).

## Configure

```bash
cp terraform.tfvars.example terraform.tfvars   # then fill in real values
```

`terraform.tfvars` is gitignored (it holds your account ID and alert email).
Nothing in this directory commits an account ID, ARN, or email.

## Offline syntax check (no AWS, no cost)

```bash
terraform fmt -check
terraform init -backend=false
terraform validate
```

## Apply

The posture stack reuses the remote-state bucket and lock table created by the
`infra/` bootstrap (see `infra/REMOTE_STATE_SETUP.md`). Init with a partial
backend config so no account ID is committed:

```bash
terraform init \
  -backend-config="bucket=agent-valet-tfstate-<ACCOUNT_ID>" \
  -backend-config="dynamodb_table=agent-valet-tfstate-lock"

terraform plan     # review the plan and the resources it will create
terraform apply    # Fiham runs this — it creates billable resources
```

> **Stop at `plan` in CI / scaffolding.** `plan` and `apply` need live AWS
> credentials and create billable resources. They are run by hand, not from a
> pull request.

After apply, run the baseline scan and fill in the report:

```bash
bash ../../scripts/prowler_baseline.sh
# then record counts/date/version in docs/POSTURE-BASELINE.md
```

## Cost

Small but **not zero** — this is a paid stack:

- **AWS Config** bills per configuration item recorded and per rule
  evaluation. Recording all supported resource types in a near-empty lab
  account is typically a few dollars/month; it scales with how many resources
  the later episodes create.
- **Security Hub** bills per security check and per finding ingested, with a
  free tier for the first 30 days. FSBP + CIS across a small account is
  typically single-digit dollars/month.
- **AWS Budgets** — the first two budgets are free; this stack defines one.
- The S3 delivery bucket stores Config snapshots/history (pennies at lab
  scale).

The `aws_budgets_budget` here is the guardrail: it emails at 50% / 80% / 100%
of `var.monthly_budget` (default $20).

## Destroy

To stop the recurring charges, tear the stack down. Order matters — the Config
recorder must stop before its delivery channel and bucket can go:

```bash
terraform destroy
```

`terraform destroy` handles the ordering (the recorder status, delivery
channel, and bucket are linked by `depends_on`). If a destroy ever fails
because the recorder is mid-delivery, stop it first and retry:

```bash
aws configservice stop-configuration-recorder \
  --configuration-recorder-name agent-valet-recorder \
  --profile cs6727-lab
terraform destroy
```

Notes:

- Disabling **Security Hub** (destroying `aws_securityhub_account`) also
  removes its standard subscriptions and findings.
- The Config delivery bucket has `force_destroy = true`, so `terraform
  destroy` empties and removes it. If you want to keep the recorded history,
  copy the bucket's objects out before destroying.
- Destroying this stack does **not** touch the `infra/` bootstrap root
  (CloudTrail, remote state) — they have separate state.
