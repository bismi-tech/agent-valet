# Runbook: temporary admin elevation (AWS TEAM)

**Scope:** getting Admin for a bounded task without any standing admin
assignment. Admin is the `AgentValet-Admin` permission set (`infra/pam/`),
granted just-in-time for **one hour** through TEAM and revoked automatically.

**Who is who**
- **Requester** — a member of `AgentValet-AdminEligible`. May request; may not
  approve.
- **Approver** — a member of `AgentValet-Approvers`. May approve others'
  requests; must not be the requester (no self-approval).
- **TEAM admin** — a member of the TEAM admin group set at deploy; configures
  eligibility/approval policies, not part of the day-to-day request flow.

---

## 1. Request

1. Sign in to the AWS access portal with MFA, open the **TEAM** app.
2. **Create request** →
   - Account: the target account.
   - Permission set: `AgentValet-Admin`.
   - Duration: **≤ 1 hour** (the eligibility policy caps it at 1h).
   - Justification: ticket/task ID and one line on *why* admin is needed and
     what will be done. This is the audit record — be specific.
3. Submit. The request is `pending` until an approver acts.

If you only need to *read* or do normal service work, you do **not** need this —
use your standing ReadOnly or PowerUser access instead.

## 2. Approve

1. An **approver** (not the requester) opens TEAM → **Requests** →the pending
   request.
2. Check: is the justification real, is one hour enough and not more than
   needed, is the requester the right person? Approve or reject with a comment.
3. On approval, TEAM creates the account assignment of `AgentValet-Admin` to the
   requester for the approved window. On rejection nothing is granted.

## 3. Use

1. Requester refreshes the AWS access portal; `AgentValet-Admin` now appears for
   the target account. Open a console session or pull CLI credentials.
2. The session is capped at **1 hour** (`PT1H` on the permission set) regardless
   of what else happens. Do the task; don't park the session.

## 4. Auto-expiry

- At the end of the approved window TEAM **revokes** the account assignment —
  no manual cleanup, and no assignment is left behind in Terraform or the
  console. An in-flight console session ends when its 1h session duration
  lapses; re-opening the portal shows Admin is gone.
- If the task needs longer, submit a **new** request with fresh justification;
  do not treat elevation as a standing grant.

## 5. Audit

Every elevation leaves a trail in three places; pull all three when reviewing:

1. **TEAM** — the request record: requester, approver, account, permission set,
   duration, justification, timestamps, approve/reject decision.
2. **CloudTrail** (account trail, `infra/main.tf`) — the
   `sso-admin:CreateAccountAssignment` / `DeleteAccountAssignment` TEAM made,
   and the requester's actions during the window.
3. **Identity Center** — the assignment history for `AgentValet-Admin`.

**What good looks like:** for any window where `AgentValet-Admin` was assigned,
there is a matching approved TEAM request with a real justification and a
distinct approver, and a matching revoke at expiry. An assignment with **no**
TEAM request behind it is an incident — investigate as a possible
self-escalation (the PowerUser guardrail is meant to make this impossible; a hit
here means the guardrail was bypassed or changed).

---

## Live test plan (Fiham runs; cloud/paid)

> Not runnable from the PR. Deploy TEAM first (see `infra/pam/README.md`).

1. As a requester, submit a 1h `AgentValet-Admin` request with a test
   justification.
2. As a *different* user (approver), approve it. Confirm self-approval is
   refused.
3. As the requester, open the console with Admin; do one harmless admin action.
4. Wait out the hour (or shorten the test window); confirm the assignment is
   revoked and Admin disappears from the portal.
5. Pull the TEAM record + the CloudTrail `CreateAccountAssignment` /
   `DeleteAccountAssignment` pair and confirm they bracket the window.
6. Capture evidence (request record + CloudTrail pair). **Blur account IDs,
   ARNs, emails and usernames** before adding any screenshot to the repo/episode.
