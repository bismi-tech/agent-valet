# Agent Valet — Azure landing zone

Terraform (azurerm) for a small, self-contained Azure foundation: a budget
alert, Azure Policy guardrails, a VNet with NSGs, Key Vault, a Function, Log
Analytics with Microsoft Sentinel onboarded, and the per-task managed-identity
pattern that is the point of Agent Valet. CI signs in with workload-identity
federation (OIDC) and runs **plan only**. One resource is written in Bicep
(`bicep/storage.bicep`) to exercise the `az deployment` path.

This is **Chat 30 (Project 4)**. It depends only on Chat 02. Chat 31 adds
Entra, Chat 32 deploys the agent on AKS, Chat 35 scans this subscription.

> **Nothing here is applied for you.** These files were scaffolded offline, with
> no Azure account and no spend. The live steps — set the budget, plan, apply,
> deploy the Bicep, run Prowler, read the secure score — are listed under
> [Live steps](#live-steps-run-these-yourself) and are yours to run.

## What it creates

| File | Resource(s) |
|------|-------------|
| `budget.tf` | **Subscription budget + alerts** — the first resource applied |
| `main.tf` | Resource group (depends on the budget), common tags, provider |
| `policy.tf` | Azure Policy: deny public IPs on NICs, require a Project tag, allowed locations |
| `network.tf` | VNet, two subnets (one delegated to Functions), NSG (deny inbound Internet) |
| `keyvault.tf` | Key Vault (RBAC auth, public access off, default-deny network ACLs) |
| `identity.tf` | One user-assigned managed identity per task, with **one role at one resource scope** |
| `function.tf` | Linux Function (Consumption Y1) running as the task identity, plus its storage |
| `loganalytics.tf` | Log Analytics workspace + Key Vault audit diagnostic setting |
| `sentinel.tf` | Microsoft Sentinel onboarded onto the same workspace |
| `bicep/storage.bicep` | One secured storage account, deployed with `az deployment` |

### Design notes

- **Budget first.** The budget is scoped to the whole subscription, and the
  resource group `depends_on` it, so a clean apply cannot create a billable
  resource before the alert exists.
- **One identity per task, one grant.** `identity.tf` is a template: a task's
  identity gets exactly one role (`Key Vault Secrets User`) at exactly one
  scope (one vault's resource id) — never resource-group- or
  subscription-wide. Copy the file per task.
- **No client secret.** CI authenticates with OIDC federation (see the
  workflow below); the federated credential is limited to this repo and branch.

## Prerequisites (one-time, by you)

1. An Azure subscription. The **$200 free-trial credit** covers this lab
   comfortably if you start fresh.
2. `az login` as an account that can create resources and assign roles.
3. `cp terraform.tfvars.example terraform.tfvars` and fill in real values.
   `terraform.tfvars` is gitignored — it holds your subscription id and alert
   emails, which are never committed.

## Offline checks (no account, no spend)

```bash
cd infra/azure
terraform fmt -check -recursive
terraform init -backend=false
terraform validate
```

CI runs exactly these in the `validate` job of
`.github/workflows/azure-plan.yml` on every PR that touches `infra/azure/`.

## Live steps (run these yourself)

These cost money and/or need the subscription. Do them in order:

```bash
cd infra/azure

# 1. Set the budget FIRST (plan shows the budget as the leading change).
terraform init
terraform plan -target=azurerm_consumption_budget_subscription.monthly
terraform apply -target=azurerm_consumption_budget_subscription.monthly

# 2. Plan the full landing zone and READ THE COST. Stop here and review.
terraform plan

# 3. Apply once you are happy with the plan.
terraform apply

# 4. Deploy the one Bicep resource into the created resource group.
az deployment group create \
  --resource-group "$(terraform output -raw resource_group_name)" \
  --template-file bicep/storage.bicep \
  --parameters storageAccountName=<globally-unique-name>

# 5. Posture: run Prowler (read-only) before and after, and read the
#    Defender for Cloud secure score. Record both in docs/azure/BASELINE.md.
#    With no argument it uses the current az subscription; pass a subscription
#    id to scope it explicitly.
../../scripts/prowler_azure.sh
```

> `budget_start_date` must be the first of the month you apply and cannot be in
> the past — update it in `terraform.tfvars` if the default month has passed.

### Enabling the CI `plan` job

The `plan` job stays **skipped** (so the draft PR is green) until you:

1. Create an Entra app (or user-assigned identity) with a **federated
   credential** whose subject is limited to this repo and branch, e.g.
   `repo:bismi-tech/agent-valet:ref:refs/heads/main`. No client secret.
2. Grant that identity the least role it needs to *plan* (Reader is usually
   enough for a no-backend plan).
3. Add repo secrets `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`,
   `AZURE_SUBSCRIPTION_ID` and repo variable `AZURE_PLAN_ENABLED=true`.

## Costs

These are **list-price order-of-magnitude estimates**, not a measured bill. Your
real numbers come from `terraform plan` and the Cost Management blade. At idle
(the Function not executing, Sentinel not ingesting much) this landing zone is
a few dollars a month and fits inside the $200 free-trial credit.

| Resource | Rough driver | Idle cost |
|----------|--------------|-----------|
| Budget alert | — | free |
| VNet / NSG / subnets | — | free |
| Resource group / policy / role assignments | — | free |
| User-assigned managed identity | — | free |
| Function (Consumption Y1) | per execution; large free grant | ~free at idle |
| Storage (Function + Bicep, LRS) | GB stored + transactions | cents |
| Key Vault (standard) | per 10k operations | cents |
| Log Analytics (PerGB2018) | GB ingested/day, 30-day retention | low; grows with ingest |
| **Microsoft Sentinel** | GB ingested | **31-day free-data trial, then per-GB** |

> **Watch Sentinel.** Onboarding starts a free-data-ingestion trial (31 days at
> time of writing). After it, Sentinel bills per GB on top of Log Analytics.
> Record the trial start/end next to the baseline numbers so the window is not
> missed.

## Destroy (stop all spend)

```bash
cd infra/azure
terraform destroy
```

This removes everything in the resource group (VNet, Key Vault, Function,
storage, workspace, Sentinel onboarding) and the subscription budget.

Gotchas:

- **Key Vault soft-delete.** The vault is soft-deleted for
  `soft_delete_retention_days` (7). Purge protection is **off** in the lab
  (`key_vault_purge_protection = false`), so you can purge it to reuse the name:
  `az keyvault purge --name <vault-name>`. Turn purge protection **on** for
  production.
- **Log Analytics soft-delete.** A destroyed workspace is recoverable for 14
  days, which blocks immediate reuse of the same name.
- **Bicep storage.** The storage account from `storage.bicep` is **not** in
  Terraform state; delete it with the resource group or
  `az storage account delete`.
- Always confirm `terraform destroy` shows the budget being destroyed, then
  check the Cost Management blade a day later for any stragglers.
