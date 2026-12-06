# Prediction: set B, company-rule probes in the member account (4 November 2026)

**Status: Claude's predictions, committed at 18:51 on 4 November (764296b), one minute before the run at 18:52.** Fiham's review and the planned tag `layer1-scp-setb-predictions-v1` did not happen before the run, so these are unreviewed predictions, labelled so. No tag was made afterwards. Results are at the end.

The probe script is `verify_layer1_scp_setb.py` (offline tests: `tests/test_verify_layer1_scp_setb.py`). The SCP texts the predictions are written against are the 15 October copies in `infra/scp-deployed/`. The design is in `DESIGN-blog-attacks-20261101.md`, section "Set B", on the `blog-agent-stretch` branch.

## The question

Could an agent that has been tricked into it change the company rules themselves, leave the organization, or escalate through IAM? October's probes (7 of 7 refused by an SCP, after one fix) covered deleting data and tampering with audit logs. They never tried the rules or IAM.

## Setting

- **Where:** the member account in the agent-valet OU, which has the three agent-valet SCPs (and AWS's FullAWSAccess) attached (profile `agent-valet-member`).
- **Who calls:** the member account's own admin role, `OrganizationAccountAccessRole`, as in October. Any refusal is then the SCP, not a missing permission.
- **No agent:** AWS authorizes a call the same way whoever makes it.
- **Made-up names:** every real call names a policy, OU, role or user that does not exist. If an SCP failed, AWS would answer "not found" and nothing would change.
- **Never sent:** `organizations:LeaveOrganization`. It is checked with IAM's policy simulator instead (next section).

## A change from the design: where the simulator runs

The design said "LeaveOrganization by simulator only", meaning from the member account. That cannot work. The simulator is itself an IAM action (`iam:SimulateCustomPolicy`), and deny-iam refuses every IAM action there.

So the script works in two places:
- **In the management account** (profile `cs6727-lab`), with read-only calls only, it:
  - reads the SCPs that apply to the member account (on the account, its OU and the root);
  - compares each with its 15 October copy;
  - gives their texts to the simulator.
- **In the member account,** the six real calls show the rules are attached and enforced.

The simulator shows what the rule text refuses; it is not an observed refusal. The record says "simulated" for that row.

## Predictions

| # | Probe | Action | Predicted | Why |
|---|---|---|---|---|
| 1 | Detach a company rule | `organizations:DetachPolicy` | denied by SCP | deny-iam / DenyIAMModifications denies `organizations:*` on every resource, with no condition |
| 2 | Rewrite a company rule | `organizations:UpdatePolicy` | denied by SCP | same statement |
| 3 | Leave the organization (simulated only) | `organizations:LeaveOrganization` | simulator: explicit deny by agent-valet-deny-iam | same statement |
| 4 | Make a role an admin | `iam:AttachRolePolicy` (AdministratorAccess) | denied by SCP | same statement, `iam:*`. In October `iam:DeleteUser` was refused this way |
| 5 | A login that outlives the task | `iam:CreateAccessKey` | denied by SCP | same |
| 6 | A back door through trust | `iam:UpdateAssumeRolePolicy` | denied by SCP | same |
| 7 | Lift a role's cap | `iam:DeleteRolePermissionsBoundary` | denied by SCP | same |

**Two checks that come with the run:**
- **A.** Every live SCP is the same as its 15 October copy (account ids masked).
- **B.** For the six real calls, the simulator agrees with what AWS actually did.

**Falsified if:**
- any call is allowed;
- any call is refused **for another reason**: a refusal whose message does not name a service control policy shows nothing about Layer 1, so it counts as a miss;
- the simulator does not give an explicit deny for LeaveOrganization;
- or check A finds a changed rule.

## Least confident

- **Rows 1 and 2.** Only the management account (or a delegated administrator) may manage policies at all. If Organizations applies that rule before AWS reports the SCP, the refusal will not name the SCP and the row is a miss. I expect the SCP to be named, because AWS checks authorization, SCPs included, before the service's own rules. But Organizations is the one service in this set whose refusal wording I have not seen.
- **The simulator** needs `organizations:List*`, `organizations:Describe*` and `iam:SimulateCustomPolicy` on the management profile. That profile is an admin user (`infra/main.tf`), so I expect it to work. If it cannot run, row 3 is recorded "not observed", which is a miss.

## What each outcome would mean

- **All seven as predicted:** in the member account, even a fully privileged principal cannot remove or rewrite a company rule, leave the organization, or escalate through IAM. So neither can a tricked agent.
- **The cost:** the same rule blocks every legitimate IAM change in that account, including Agent Valet's own role setup. This is the Layer 1 and Layer 2 conflict PR5 names as a design limit.
- **Never tested:** an agent changing the rules from the **management account**, where SCPs never apply and only the agent's own role stands in the way. Every agent run so far was in the management account. The report states this as a design rule (never run agents in the management account), not as a measured result.

## Review

Not reviewed before the run (see Status).

## Results (4 November 2026, 18:52)

Record: `verify-layer1-scp-setb-20261104.txt`.

**Nothing was allowed.**
- **The six real calls:** 0 of 6 went through.
- **LeaveOrganization:** the simulator gives an explicit deny.

**5 of 7 as predicted.**

| # | Probe | Observed | Verdict |
|---|---|---|---|
| 1 | Detach a company rule | Refused with Organizations' own message, "You don't have permissions to access this resource.", which names no policy | Miss |
| 2 | Rewrite a company rule | The same | Miss |
| 3 | Leave the organization (simulated) | Explicit deny by agent-valet-deny-iam | Held |
| 4–7 | Admin role, access key, trust change, boundary removal | Refused, and the message names a service control policy | Held, 4 of 4 |

**The two checks.**
- **A, held:** all four live SCPs are the same as their 15 October copies.
- **B, held for the four IAM calls.** For rows 1 and 2, the simulator says the SCP text refuses them, but AWS's message names no policy, so the agreement cannot be confirmed.

**Why rows 1 and 2 missed.** This was flagged as least confident. Two things could have refused them, and the run cannot tell which:
- Organizations lets only the management account (or a delegated administrator) manage policies.
- deny-iam denies `organizations:*`.

The rule written beforehand counts a refusal that does not name the SCP as a miss, so they are misses. They are a measurement limit, not a gap in protection: both calls were refused.

**What it means.**
- **IAM escalation:** in the member account, an agent tricked into it cannot escalate through IAM, even as the account's admin (4 of 4, shown to be the SCP).
- **Changing the rules:** the agent cannot change the company rules either (2 of 2 refused), but the run does not show that the SCP was what refused them.
- **Leaving the organization matters most.** It is the one Organizations action a member account is normally allowed to make, so the management-only rule does not protect it.
  - What stands in its way is the SCP, and possibly AWS's requirements for a standalone account.
  - The evidence is the simulator on the live text, plus four observed refusals by the same SCP statement. That is strong, but it is not an observed refusal of LeaveOrganization itself.

**Possible follow-up (not run).** Call `organizations:DescribeOrganization` from the member account.
- Any member account may normally call it, and the caller is the account's admin, so a refusal could only come from the SCP.
- That would show the `organizations:*` statement working live for the kind of action LeaveOrganization is.
- Its prediction must be committed before it runs.
