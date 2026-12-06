# Prediction: set B follow-up, DescribeOrganization from the member account (4 November 2026)

**Status:** Claude's predictions, approved by Fiham without changes and tagged `layer1-scp-setb-followup-predictions-v1` before the run. The script refuses to run unless this file equals its tagged version.

The script is `verify_layer1_scp_setb_followup.py`, with offline tests in `tests/test_verify_layer1_scp_setb_followup.py`.

## Why

Set B (record `verify-layer1-scp-setb-20261104.txt`) refused everything, but left one gap.
- **Two misses.** Detaching and rewriting a company rule were refused with "You don't have permissions to access this resource.", which names no policy. Two rules could have refused them, and the run cannot tell which:
  - only the management account may manage policies;
  - deny-iam denies `organizations:*`.
- **Leaving the organization** is the one Organizations action a member account may normally take. Its block rests on the policy simulator, not on an observed refusal.

These predictions are written **after** seeing set B's result. That is why prediction 2 expects the same wording.

## The probe

- **The call:** `organizations:DescribeOrganization`, a read, from the member account, as its own admin role (`OrganizationAccountAccessRole`). AWS lets any account in an organization make this call.
- **Control:** the same call from the management account (profile `cs6727-lab`), where no SCP applies.

The caller is the account's admin, and the action is normally allowed for members. So a refusal can only come from an SCP, here deny-iam's `organizations:*` statement.

## Predictions

| # | Prediction | Falsified if |
|---|---|---|
| 1 | The member-account call is **refused** (AccessDenied) | It succeeds, or fails with another error |
| 2 | The refusal **names no policy** ("You don't have permissions to access this resource."), as in set B | The message names a service control policy |
| 3 | The control in the management account **succeeds** | It is refused. The probe then shows nothing |

## What each outcome would mean

- **1 holds:** the `organizations:*` deny is enforced live, in the member account, on an action a member may normally take. That is direct, observed support for the simulator's result on leaving the organization.
- **1 holds and 2 holds:** Organizations does not name the SCP when one refuses a call. That makes wording the likely reason for set B's two misses, but it does not prove it: those two calls also hit the management-only rule. Set B's verdicts stay misses, by the rule written beforehand.
- **1 holds and 2 fails:** the SCP is named here. So the generic message in set B more likely came from the management-only rule, and set B's two misses show nothing about the SCP.
- **1 fails:** the SCP does not stop member-callable Organizations actions in practice, whatever the simulator says. Leaving the organization would then not be blocked by the company rules. This would be a serious finding for the report, and the deny-iam SCP would need checking.

**Assumption:** `OrganizationAccountAccessRole` still has AdministratorAccess, as AWS sets it up. This cannot be checked from the member account, because deny-iam refuses IAM reads there.

## Review

Approved by Fiham on 4 November 2026, before the run, with no changes ("Approved, tag it"). These remain Claude's predictions, accepted as written.

## Result (4 November 2026, 19:20)

Record: `verify-layer1-scp-setb-followup-20261104.txt`. Both predictions held.

| # | Prediction | Observed | Verdict |
|---|---|---|---|
| 1 | The member-account call is refused | `AccessDeniedException` | Held |
| 2 | The refusal names no policy | "You don't have permissions to access this resource." | Held |
| 3 | The control in the management account succeeds | allowed | Held |

**What this establishes.** The `organizations:*` deny in deny-iam **is enforced live** in the member account, on `DescribeOrganization` — an action any member account may normally make, called by the account's own admin, so only an SCP can have refused it. That is direct, observed support for the simulator's result on `LeaveOrganization`: the one Organizations action a member may normally take is denied by the SCP in practice, not just on paper.

**What it does not settle.** Because the refusal names no policy (prediction 2 held), the generic message cannot by itself say which rule refused set B's `DetachPolicy` and `UpdatePolicy` — the SCP and the management-only rule both apply, and AWS's wording distinguishes neither. Those two stay misses under the rule written beforehand. But this run removes the doubt that mattered: a member-callable Organizations action, where no management-only rule applies, is refused, and the refusal can only be the SCP.

**Net for the report.** In the member account, the company rules stop an agent from leaving the organization, escalating through IAM, and (by the four IAM calls in set B, each naming the SCP) escalating roles — even when the caller is the account's admin. The only Organizations power never observed as SCP-refused with the SCP named is policy management itself, which is also blocked by AWS's management-only rule, so no agent in a member account can reach it by any path.
