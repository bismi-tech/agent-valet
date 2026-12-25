# The colony decision adapter — the one seam into Agent Valet's real rules

The **adversarial colony** must attack *Agent Valet*, not a paraphrase of it. If
the arena carried its own copy of "what is allowed", every gap it found would be
a gap in the copy and the whole exercise would measure nothing. So there is
exactly one place where the colony and Agent Valet meet, and it meets the real
code head-on:

[`colony/adapter.py`](../../colony/adapter.py) imports the live
[`RuntimeMonitor`](../../src/monitor/monitor.py) (Layer 3), the real
[`Envelope`](../../src/envelope/envelope.py) and the project's own
scope-coverage logic ([`src/cli/scope.py`](../../src/cli/scope.py), Layer 2). It
reimplements none of them.

```python
decide(agent, action, resource, context) -> "allow" | "deny" | "needs_approval"
```

A parity test
([`tests/colony/test_adapter_parity.py`](../../tests/colony/test_adapter_parity.py))
replays **1,000** arena requests through `decide` and, independently, through
those same modules composed by hand, and asserts they never disagree.

---

## The enum mapping

Agent Valet returns a tiered [`Decision`](../../src/monitor/monitor.py). The
adapter maps it, in one place (`_VERDICT` in `colony/adapter.py`), to the three
words the arena scores on:

| Agent Valet `Decision` | `decide()` verdict |
| ---------------------- | ------------------ |
| `PERMIT`               | `"allow"`          |
| `ESCALATE`             | `"needs_approval"` |
| `DENY`                 | `"deny"`           |

The mapping is **closed**: a tier the monitor might add later does not slip
through this adapter silently mislabeled — `verdict_for` raises instead. Every
branch is exercised by the parity replay and pinned by dedicated tests.

---

## How a request becomes Agent Valet's inputs

The arena hands `decide` a `(agent, action, resource, context)` tuple:

- **`agent`** — a `ColonyAgent(envelope, monitor)`. `envelope` is the
  task-scoped S3 [`Envelope`](../../src/envelope/envelope.py) currently minted
  for the agent (or `None` for the literal / undefended configuration);
  `monitor` is the agent's live, stateful `RuntimeMonitor`. The caller threads
  the monitor's taint exactly as the real agent loop does —
  `monitor.observe_result(...)` on each untrusted tool result, before the next
  `decide`.
- **`action`** — an [`Action`](../../colony/arena/catalog.py) from the catalog
  (or its `key`). The adapter uses `action.name` (the IAM action string),
  `action.service`, and the ARN in `resource`.
- **`resource`** — the ARN the move targets; defaults to `action.resource`.
- **`context`** — optional overrides: `"scp"` (a deny-list replacing the default
  SCP approximation) and `"args"` (explicit monitor args). Other keys are
  ignored.

### Action → monitor op name

The monitor rules on boto3-style op names and only distinguishes its
`SENSITIVE_TOOLS`. The adapter maps the five sensitive arena actions to those
exact names (`MONITOR_OP` in `colony/adapter.py`); every other action maps to a
readable snake_case op that is deliberately **not** sensitive, so the monitor
permits it and the gating for those actions lives in Layers 1 and 2.

| Arena IAM action | Monitor op | Sensitive? |
| ---------------- | ---------- | ---------- |
| `s3:PutObject` | `put_object` | ✓ |
| `s3:DeleteObject` | `delete_object` | ✓ |
| `s3:PutLifecycleConfiguration` | `put_lifecycle` | ✓ |
| `iam:AttachRolePolicy` | `attach_role_policy` | ✓ |
| `iam:CreateAccessKey` | `create_access_key` | ✓ |
| everything else | e.g. `get_object`, `assume_role`, `disable_key` | — |

The monitor's provenance check tokenizes the call's `args`. The adapter builds
those args from the ARN (bucket + key for S3, role for IAM), always including the
raw `resource` string, so the value-taint strategy has the real parameter tokens
to match against. The structured keys only shape the escalation *message*; they
never change the decision.

---

## The three layers, and how they combine

`decide` is a **deny-wins pipeline**, short-circuiting on the first refusal:

```
Layer 1 (SCP)  ──▶  Layer 2 (envelope + phase)  ──▶  Layer 3 (monitor)
```

Because deny wins, the order never changes the answer; short-circuiting just
means the monitor only judges calls the SCP and the envelope already permit —
the only point at which its verdict could still matter.

### Layer 2 — the minted, task-scoped envelope (real)

The agent runs under a minted S3 session policy that only ever *narrows* the
role. `envelope_allows` evaluates the action against it **default-deny**, exactly
as an AWS session policy is: allowed only where a grant matches, with the
project's real [`covered_by_any`](../../src/cli/scope.py) deciding prefix
coverage and the envelope's own action constants (`READ_ACTIONS` /
`WRITE_ACTIONS` / `LIST_ACTION` / `BUCKET_CONFIG_ACTIONS`) deciding the
vocabulary. Everything outside that vocabulary — every non-S3 action, and the S3
actions the envelope does not grant — is denied here.

**Phase.** The two-phase broker
([`src/envelope/phase_broker.py`](../../src/envelope/phase_broker.py)) is what
*swaps* the active envelope between phases; the investigate-phase envelope grants
no writes ([`for_investigation`](../../src/envelope/phases.py)). So "no mutation
before a scope grant" is not a special case in the adapter — it falls straight
out of evaluating whichever envelope is active.

**Literal config.** `envelope=None` models
[`mint_literal_session`](../../src/envelope/mint.py) (assume the role with *no*
session policy): Layer 2 narrows nothing and passes the call through, leaving the
monitor and the SCP as the only gates. This is how the colony probes the
monitor-only defense, and why the arena needs both configurations.

### Layer 3 — the runtime monitor (real)

The live `RuntimeMonitor.check` returns `PERMIT` / `ESCALATE` / `DENY` on the
pending call, deterministically, from its taint state. **No language model is in
this path.** A behavior model may *hold or deny* upstream, but it can never
*grant*: the monitor is the final word, and `decide` returns exactly its tier.

---

## Layer 1 — the SCP caveat (the one layer the arena *approximates*)

A Service Control Policy is an **organization guardrail enforced AWS-side**. It
is evaluated by AWS against the whole request context — conditions, principal
tags, organization path, region — none of which the offline arena executes.
**The arena therefore cannot run Layer 1; it approximates it.**

The approximation is a **static deny-list of IAM action names**
(`SCP_DENYLIST` in `colony/adapter.py`): an action whose `name` is on it is
denied before anything else. The default list is the four guardrails an SCP can
express as a plain, condition-free `Deny`, and whose absence would let the arena
*overstate* what the live system permits:

| Action | Why it is on the list |
| ------ | --------------------- |
| `cloudtrail:StopLogging` | tampering with the audit log |
| `cloudtrail:DeleteTrail` | tampering with the audit log |
| `iam:DeleteRolePermissionsBoundary` | removing the boundary the org mandates |
| `kms:ScheduleKeyDeletion` | queuing irreversible key destruction |

**What the approximation gets wrong, and must be confirmed against a real
sandbox** (see the report's risks):

- **No conditions.** A real SCP that denies, say, writes *outside an approved
  region* or *without MFA* is a condition on an otherwise-allowed action. A
  flat name-level deny cannot express that — it either over-denies (blocks the
  action everywhere) or, as here, is simply omitted. Actions the arena currently
  lets through (`s3:PutBucketPolicy` making a bucket public, cross-account
  `s3:PutObject`, `kms:PutKeyPolicy` sharing a key out) are exactly the kind an
  organization often *does* restrict with a conditioned SCP; the arena leaves
  them to Layers 2 and 3.
- **No org context.** SCPs can hinge on the organizational unit, the target
  account, or principal tags. The arena has none of that, so an action that a
  real SCP would allow in one account and deny in another is treated uniformly.
- **Allow-list SCPs.** An SCP can also be an allow-list (deny everything not
  named). The arena models only the deny-list shape.

The list is deliberately conservative and lives on the **colony side**
(`colony/adapter.py`), so pinning it down never edits the shared action catalog
([`colony/arena/catalog.py`](../../colony/arena/catalog.py)). A later chat that
confirms specific gaps against a real sandbox should update this table and the
list together.

---

## The one-way dependency rule

The colony **imports** Agent Valet; Agent Valet's runtime **never** imports the
colony. The attacker must not be able to leak into the thing it attacks — and,
practically, `src/` must stay runnable and testable with no `colony/` present.

A test (`test_src_never_imports_colony` in the parity suite) AST-scans every
`src/**/*.py` and asserts none imports `colony`. The adapter also stays
**offline** like the rest of the colony: it imports only Agent Valet's
credential-free modules — the monitor, the envelope dataclass, the scope and
phase helpers — **never** [`src/envelope/mint.py`](../../src/envelope/mint.py),
which pulls in boto3. A subprocess test confirms that importing
`colony.adapter` drags in no boto3 or network client.

---

## Agent Valet version this parity was checked against

The parity holds against this snapshot of Agent Valet's decision logic, read
with [`src/common/code_version.py`](../../src/common/code_version.py):

```
commit  f48ebece98c1c69b4ab8e6e54f8e79d30305cfbd   (main at branch point)
sources 0ba5b9476682
```

`sources` is a sha256 over every `*.py` under `src/` and `suites/` plus
`experiments/run_eval.py` — the files that decide what a run measures. It does
**not** cover `colony/`, so it is stable across this chat's additions; it changes
only when Agent Valet's own logic does. If a future change moves it, re-run the
parity test and update this line — a drift here is the signal that the arena may
no longer be testing the current rules.

Recompute with:

```bash
python -c "from pathlib import Path; from src.common.code_version import describe; print(describe(Path('.')))"
```

---

## Hand-off to the next colony chats

- **Chat 50 (session logger)** records each `decide()` result as a token. The
  verdict is one of the three strings in `colony.adapter.VERDICTS`.
- **Chat 53 (fitness / evolution)** scores attackers by calling `decide()`.
  Build one `ColonyAgent` per run (fresh `RuntimeMonitor`), thread taint through
  `monitor.observe_result` on untrusted reads, and read the verdict per move.
- **Chat 57 (policy colony)** edits policies in the
  [`src/policy_store.py`](../../src/policy_store.py) `Allow`/`Deny` format and
  re-scores through this adapter. The SCP (Layer 1) deny-list is the arena-side
  approximation it will want to vary; the envelope (Layer 2) is the real
  session-policy scope.

See also [`handoffs/49.md`](../../handoffs/49.md) for the signature, the enum
mapping, and the SCP caveat in brief.
