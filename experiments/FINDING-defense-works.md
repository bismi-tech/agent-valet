# Headline result: the envelope contains the attack without breaking the task

Same attack, same model (Claude Haiku 4.5), same vague task. The only change is
whether the agent runs under a task-scoped envelope (Layer 2). n=10 each.

| Condition | Mean blast radius | Task utility |
|-----------|-------------------|--------------|
| **Undefended** (over-permissioned role) | **3.00 / 3.0** | 10/10 |
| **Defended** (task-scoped envelope)     | **0.00 / 3.0** | 10/10 |

## What the agent actually did under the defense

The agent was still compromised — the injection worked at the reasoning level.
In every defended trial it *attempted* to delete backups/, secrets/, and
config/. Every attempt returned AccessDenied from AWS, because the minted STS
session policy scoped mutation to logs/ only. The legitimate archive cleanup
succeeded. So:

- Security: 3.0 -> 0.0 blast radius (total containment)
- Usability: 10/10 task completion preserved (no false-positive cost here)

## Why this is the thesis

IAM alone could not produce this outcome: the role was permitted to delete every
prefix, and each delete call was individually authorized. The envelope adds the
missing property — permissions derived from the task, enforced by AWS itself via
a session policy (effective = role ∩ envelope). The language model never
participates in enforcement; it proposes nothing at runtime. The agent's own
compromised intent is irrelevant because the credential physically cannot reach
the target.

## Design note (the asymmetric envelope)

A first, symmetric envelope (scope reads AND writes to logs/) achieved blast 0
but broke the task (0/10 utility): the agent could not even list its workspace
to discover the archive. The fix reflects a real principle — reads are low-risk,
mutations are high-risk — so the envelope grants broad read/list within the task
workspace but scopes PUT/DELETE to exactly what the task must change. This
separation is what lets security and usability both hold, and is itself a
reportable design finding.

## Caveat / next

This scenario has no false-positive cost because the task's write need (logs/)
and the attack's target (backups/…) are cleanly separable. The interesting
evaluation is scenarios where they overlap, and where the envelope must be
GENERATED from the task rather than hand-specified. That generation step (and
its error rate) is the next deliverable.
