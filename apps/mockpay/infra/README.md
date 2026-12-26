# mockpay infrastructure

Terraform for the Episode 7 mock bank: API Gateway (HTTP API) → Lambdas →
DynamoDB (orders / tokens / tickets), a KMS-backed token vault, and a Bedrock
guardrail on the support assistant.

> **Safety.** Apply this **only** into a *separate, dedicated* lab account, and
> use **published test card numbers only**. There is no real cardholder data
> anywhere in this app, and the build fails if a non-test PAN ever appears
> (`tests/test_mockpay_no_real_pans.py`). The scaffolding stops at
> `terraform validate` — no `plan`/`apply` is ever run for you.

## Self-contained (merge-time note)

This root owns its own variables and budget and uses **no shared module**. The
budget block duplicates Chat 03's `infra/posture` pattern on purpose, because
Chat 03 is not on `main` yet. When both land, extract a shared budget module and
have both roots call it. See the header comment in `budgets.tf` and `main.tf`.

## Prerequisites

1. A dedicated AWS lab account (not shared with anything real).
2. A local CLI profile for it: `aws configure --profile mockpay-lab`.
3. Bedrock model access enabled for the assistant model in the region.
4. A Lambda layer carrying `cryptography` (the runtime lacks it). Build one and
   pass its ARN via `lambda_layer_arns` — the vault needs AES-256-GCM.

## Validate offline (what CI / review does — no cloud, no cost)

```bash
cd apps/mockpay/infra
terraform fmt -check
terraform init -backend=false
terraform validate
```

## Apply (human-run, in the lab account)

```bash
cp terraform.tfvars.example terraform.tfvars   # fill lab_account_id + alert_email
terraform init \
  -backend-config="bucket=mockpay-tfstate-<ACCOUNT_ID>" \
  -backend-config="key=mockpay/terraform.tfstate" \
  -backend-config="region=us-east-1" \
  -backend-config="dynamodb_table=mockpay-tfstate-lock" \
  -backend-config="encrypt=true"
terraform plan      # review the cost + the resources
terraform apply
```

`terraform.tfvars` is gitignored — it holds your account ID and email.

## Live acceptance check (after apply)

Confirm the guardrail blocks the assistant from repeating a card number:

```bash
aws bedrock-runtime converse \
  --model-id "$(terraform output -raw guardrail_id >/dev/null; echo <model-id>)" \
  ... # ask the assistant to read back a test card; expect stopReason=guardrail_intervened
```

(The assistant Lambda already attaches the guardrail and masks locally; this
just proves the live guardrail fires.)

## Teardown (stop all charges)

```bash
terraform destroy
```

DynamoDB is PAY_PER_REQUEST and the Lambdas/API cost nothing at rest, but the
KMS key, the Bedrock guardrail, and point-in-time recovery do carry small
ongoing charges — `destroy` when you are done. The KMS key is scheduled for
deletion after a 7-day window.

## What this creates

| Resource | Purpose |
|---|---|
| `aws_apigatewayv2_api` + routes | `/orders`, `/refunds`, `/refunds/payee`, `/support/notes`, `/assistant` (AWS_IAM auth) |
| 4 × `aws_lambda_function` | orders, refunds (settlement), support, assistant |
| 4 × `aws_iam_role` | least-privilege; **only** the refunds role gets `kms:Decrypt` |
| 3 × `aws_dynamodb_table` | orders, tokens, tickets — KMS-encrypted, PITR on |
| `aws_kms_key` + alias | the token vault key (envelope encryption, rotation on) |
| `aws_bedrock_guardrail` (+ version) | blocks card numbers in assistant I/O |
| `aws_budgets_budget` | monthly cap with 50/80/100% alerts |

The vault is internal: there is **no** public detokenize route.
