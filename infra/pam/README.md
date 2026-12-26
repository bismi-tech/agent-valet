# PAM — privileged access for people (Group C)

No standing admin for humans. Day-to-day access is **ReadOnly** or **PowerUser**
(no IAM/Identity Center management). **Admin** is a permission set that is
*defined but never assigned* here — it is granted just-in-time, for one hour,
through an approved elevation (AWS **TEAM**), then removed automatically. A
sealed **break-glass** identity is the escape hatch, and every use of it alerts.

This is a **self-contained Terraform root**: its own variables and its own state
key (`pam/terraform.tfstate`). It mirrors the `infra/` conventions (provider
account guard, `default_tags`) but does **not** import `infra/posture/`.
Consolidating the shared pieces with Chat 03 is a merge-time cleanup.

```
infra/pam/
  identity_center.tf   # ReadOnly, PowerUser (no IAM), Admin (defined, unassigned); group assignments
  breakglass.tf        # break-glass user + role, EventBridge rule on sign-in/AssumeRole -> SNS alert
  variables.tf
  outputs.tf
  backend.tf           # partial S3 backend (no account ID committed)
  terraform.tfvars.example
```

---

## What Terraform manages here

| Resource | Purpose |
|---|---|
| `AgentValet-ReadOnly` permission set | `ReadOnlyAccess`, 8h session. The default for everyone. |
| `AgentValet-PowerUser` permission set | `PowerUserAccess` + inline guardrail (deny `sso*`/`identitystore*`/IAM principal & policy writes/`organizations*`/`account*`), 4h session. |
| `AgentValet-Admin` permission set | `AdministratorAccess`, **1h** session. **No account assignment** — TEAM grants it JIT. |
| ReadOnly / PowerUser account assignments | To **groups** (resolved by DisplayName), never to individuals, never Admin. |
| Break-glass IAM user + role | Full admin; MFA-required role trust; no keys/password in Terraform. |
| SNS topic + email subscription | Break-glass alert channel. |
| EventBridge rule + target | Console sign-in by the user / AssumeRole of the role -> SNS, one-line alert. |

### Why the PowerUser guardrail
`PowerUserAccess` already excludes IAM and Organizations **writes**, but it does
**not** exclude the Identity Center APIs. Without the inline deny, a PowerUser
could call `sso-admin:CreateAccountAssignment` and grant themselves the Admin
permission set — defeating "no standing admin". The guardrail denies that path
and the IAM principal/credential-creation escalation paths. `iam:PassRole` and
service-linked roles are left allowed so PowerUser stays usable.

---

## Set in the console (NOT in Terraform)

Terraform does not manage these; set them once by hand and record that you did.

1. **MFA enforcement in Identity Center.** Settings → Authentication →
   *Multi-factor authentication*:
   - Prompt: **Every time they sign in** (context-aware is acceptable for a
     low-risk org; for privileged access, prefer every sign-in).
   - Require users to register an MFA device: **on**.
   - "If a user does not yet have a registered MFA device": **Require them to
     register an MFA device at sign-in**.
   - Allowed MFA types: security keys / authenticator apps (TOTP). Prefer
     disallowing email-OTP for privileged users.
2. **Break-glass user credentials.** Create a **console password** and register
   a **hardware MFA** device for `agent-valet-breakglass`. Do **not** create
   long-lived access keys. Seal the password + MFA recovery material (e.g. a
   sealed envelope / offline vault). These never go into Terraform or state.
3. **Confirm the SNS email subscription** after apply (AWS emails a confirmation
   link to `alert_email`).
4. **Identity Center groups** — create `AgentValet-ReadOnly`,
   `AgentValet-PowerUser`, and `AgentValet-AdminEligible` (and add members)
   before apply, or the group lookups fail.

---

## AWS TEAM (Temporary Elevated Access Management) — document only, deploy live

TEAM (`aws-samples/iam-identity-center-team`) is the approval engine for the
Admin permission set. It is a **CloudFormation / Amplify application** (Cognito,
Lambda, DynamoDB, Step Functions / EventBridge Scheduler) — **not** Terraform,
so it is **not** deployed from this stack. Deploy and configure it live:

**Deploy** (see the official docs — links below):

1. Deploy TEAM into the account nominated as the **Identity Center delegated
   administrator**.
2. Clone `aws-samples/iam-identity-center-team` and run its deployment script;
   it builds and deploys the Amplify app (~20 min). Optionally register a custom
   domain in the Amplify console.
3. During deployment you specify the **TEAM admin Identity Center group** — its
   members get the admin persona and configure the app. Set this to a small,
   trusted group (e.g. `AgentValet-TEAM-Admins`).

**Policy configuration** (done in the TEAM app by an admin-persona user):

- **Eligibility policy** — who may *request* Admin:
  - Principal: group `AgentValet-AdminEligible`.
  - Target: the lab account (and later the Chat 14 member account).
  - Permission set: `AgentValet-Admin`.
  - **Approval required: yes.**
  - **Maximum duration: 1 hour** (the one-hour cap lives in the eligibility
    policy; the permission set's `PT1H` session is the second guard).
- **Approval policy** — who may *approve* (TEAM requires a matching approval
  policy for any account referenced by an approval-required eligibility policy):
  - Principal: approver group `AgentValet-Approvers` (must **not** overlap with
    the requesters — no self-approval).
  - Target: same account(s) and permission set.

TEAM grants Admin by creating the account assignment on approval and **revokes
it on expiry**, so no standing Admin assignment ever exists in Terraform.

Docs: [overview/policies](https://aws-samples.github.io/iam-identity-center-team/docs/overview/policies.html) ·
[deployment process](https://aws-samples.github.io/iam-identity-center-team/docs/deployment/deployment_process.html) ·
[policy configuration](https://aws-samples.github.io/iam-identity-center-team/docs/deployment/configuration/policies.html) ·
[AWS Security Blog](https://aws.amazon.com/blogs/security/temporary-elevated-access-management-with-iam-identity-center/)

---

## Apply (live — Fiham runs this; not done from the PR)

```bash
cd infra/pam
cp terraform.tfvars.example terraform.tfvars   # fill lab_account_id + alert_email
terraform init \
  -backend-config="bucket=<state-bucket>" \
  -backend-config="dynamodb_table=<lock-table>"
terraform plan     # review resources and cost, then stop for review
terraform apply
```

Offline validation (safe, no cloud calls — what the PR ran):

```bash
terraform fmt -check
terraform init -backend=false
terraform validate
```

## Destroy

```bash
terraform destroy
```

Before destroy, make sure **no elevation is live** (TEAM revokes its own JIT
assignment; this stack only owns the permission sets and the break-glass path).
Deleting the break-glass identity removes the escape hatch — keep it unless the
whole lab is being torn down.

---

## Cost

The Terraform in this stack is effectively free: Identity Center permission
sets, IAM principals, one EventBridge rule, and an SNS topic have no standing
charge; SNS email notifications are negligible at break-glass frequency.

The **TEAM app** is the paid part and is deployed separately: Amplify hosting,
Lambda, DynamoDB, and Step Functions / EventBridge Scheduler — small for a lab,
but non-zero. Account-level budget alerting is owned by the baseline stack
(`infra/`), not duplicated here.

---

## Runbooks

- [docs/pam/ELEVATION-RUNBOOK.md](../../docs/pam/ELEVATION-RUNBOOK.md) — request → approve → use → auto-expiry → audit.
- [docs/pam/BREAKGLASS-RUNBOOK.md](../../docs/pam/BREAKGLASS-RUNBOOK.md) — when and how to break glass, and the alert it fires.
