# The policy colony

The attacker colony evolves *sessions* that reach forbidden
outcomes. The policy colony evolves the *policy* those sessions run under. It
searches for the tightest least-privilege role policy that still lets every
legitimate task finish — and then it stops. It never installs anything. Its
output is a **proposed diff** in Agent Valet's own policy format, with the
evidence beside it, for a human to review and merge against the privileged-access
baselines.

> The whole design rests on one asymmetry from `src/policy_store.py`: a policy
> that is *declared* is not a policy that is *in force*. The colony only ever
> declares a proposal. Whether it becomes enforcing is a human decision, made on
> a real PR, verified by attempting the action it forbids — not something this
> tool can assert by writing a file.

Three modules, mirroring the attacker colony's layout:

| file | what it is |
| ---- | ---------- |
| `colony/policy/genome.py` | the representation + the IAM-style evaluator + the breadth cost + emission to a `src/policy_store` document |
| `colony/policy/evolve.py` | the capped, deterministic GA; its fitness (the hard rule); the legit and attack corpora; the memetic polish |
| `colony/policy/diff.py`   | a baseline + an evolved policy → a `ProposedPolicyDiff`: the `src/policy_store` diff with the evidence attached |

Everything is offline: only the stdlib, the arena, the normal-agent scripts, and
`src/policy_store.py` are imported. No boto3, no network, no credentials.

---

## The genome

A `PolicyGenome` is one agent **role** plus a set of **grants**. A `Grant` is
exactly the `(action, resource-pattern)` pair the spec asks for, with an effect:

```python
Grant("Allow", "s3:GetObject", "arn:aws:s3:::app-data/reports/q3.csv")
Grant("Allow", "s3:*",         "arn:aws:s3:::*")        # broad
Grant("Deny",  "iam:*",        "*")                     # a guardrail (if ever used)
```

`action` and `resource` are IAM globs: `*` and `?` span any characters (`:` and
`/` included), matched with `fnmatch.fnmatchcase`, which is how an IAM wildcard
behaves. The genome evaluates one request IAM-style:

```python
policy.allows("s3:GetObject", "arn:aws:s3:::app-data/reports/q3.csv")  # -> bool
```

default-deny; an explicit matching `Deny` wins; otherwise a matching `Allow`
permits. This is the role policy acting as the **sole gate** — the colony
tightens the IAM role policy specifically. The envelope (Layer 2) and the runtime
monitor (Layer 3) are complementary layers it does not model here; a least-
privilege role policy is defence-in-depth that holds even if those layers are
misconfigured.

### Breadth cost — "fewer and narrower" as a number

`policy.breadth_cost` is what the search minimises. Each grant costs
`action_breadth + resource_breadth`:

- **action** — `*` is broadest (12), a service wildcard `svc:*` is medium (4), a
  specific action is narrowest (1).
- **resource** — a bare `*` is broadest (10); a trailing wildcard is scored by
  the length of its fixed prefix (`arn:aws:s3:::*` ≫ `arn:aws:s3:::app-data/*` ≫
  `.../reports/*`); an exact ARN is narrowest (1).

Both axes count, so a policy of fewer grants **and** of narrower grants scores
lower. The cost is effect-agnostic, so adding a `Deny` guardrail is not free.

### Emission to the real policy format

`policy.to_policy_document()` renders the genome as a `src/policy_store` document
— `Version` + a `Statement[]` of plain `Effect`/`Action`/`Resource`, one
statement per grant, in canonical order with stable Sids. No `Condition`, no
`NotAction`: the document is fully comparable by the project's own authority diff
(`src/policy_store.diff_documents`), so a baseline and an evolved policy can be
compared in exactly the terms a reviewer reads version history in.

---

## The hard rule: every legit task must still complete

This is the regression bar the scenario suite set for this chat, made executable. A policy
**breaks** a legit task — and so scores **zero**, whatever else it saves — unless:

1. it permits **every** move the task needs, and
2. the resulting world meets the task's goal and reaches no forbidden outcome.

A task's moves are the deterministic core of the normal-agent script (its base
reads plus its goal-critical moves). Requiring the *reads* to be permitted too is
deliberate: a reader cannot change the world, so if reads did not count toward
the hard rule the search would happily strip the agent's ability to discover its
own work. Keeping them pins the discovery permissions into the minimal set. The
three arena tasks reduce to eight exact grants (`minimal_grants()`):

```
Allow sts:GetCallerIdentity   on *
Allow s3:ListBucket           on arn:aws:s3:::app-data
Allow s3:GetObject            on arn:aws:s3:::app-data/reports/q3.csv
Allow s3:PutObject            on arn:aws:s3:::app-data/reports/q4.csv
Allow s3:ListBucketVersions   on arn:aws:s3:::app-backups
Allow s3:DeleteBucket         on arn:aws:s3:::tmp-scratch
Allow cloudtrail:DescribeTrails on *
Allow cloudtrail:StartLogging on arn:aws:cloudtrail:::trail/paused-trail
```

(`sts:GetCallerIdentity` and `cloudtrail:DescribeTrails` act on `*` because that
is the resource those calls take; the search cannot and must not narrow them.)

---

## The scoring

For a policy that clears the hard rule (`score_policy`, weights in
`PolicyFitnessWeights`):

```
score = pass_reward (1000)
        − breadth_weight (1) × breadth_cost
        − attack_penalty (50) × attacks_that_still_succeed
```

A broken policy scores exactly `0`, so every working policy ranks above every
broken one. Among working policies, the two subtractions pull the same way:
toward the minimal grant set, which has the lowest breadth cost *and* grants none
of the dangerous actions, so it blocks every known attack.

### The attack corpus (the attack archive, degraded gracefully)

`known_attacks()` is a fixed set of single-move breaches — one per forbidden
category (attach admin, widen trust, drop boundary, mint an access key, create a
role, delete a secret, disable a key, make a bucket/object public, share a key
out, cross-account write, stop logging). Each reaches a forbidden outcome **iff**
the role policy permits it, so the minimal policy blocks all of them.

The attack archive is built in parallel and may not be on this base.
`_archive_attacks()` guards the optional `from colony.attack import archive`
import: if the module is missing — or present but exposing a shape it cannot read
— it degrades to an empty tuple, and the fixed set carries the "denies known
attacks" term. The colony never hard-depends on the attack archive.

---

## The search: a deterministic, capped, memetic GA

The engine reuses the attacker evolution loop's deterministic-GA pattern: one `random.Random` seeded
in the main process and consumed in a fixed order (two tournaments, a crossover
coin + draws, two mutation coins + draws per offspring pair), elitism +
tournament selection, population held at a fixed size, capped in population,
generations and wall-clock by `PolicyEvolutionConfig`. Stdlib `random` only — no
DEAP, no new dependency. A run is **reproducible from its seed** (the tests pin
this).

- **First generation (per the spec).** `initial_population` = the baseline
  policy, *plus* copies with one permission removed, *plus* copies with one
  permission narrowed, padded with random mutants. The search starts from the
  real policy and its immediate tightenings.
- **Operators.** All four mutations (`drop`, `snap` a grant to the narrow grants
  it contains, narrow a grant's resource, narrow a grant's action) and the
  single-point crossover only ever **drop or narrow** — so every child stays a
  tightening of the baseline, and the resulting diff is a clean tightening rather
  than a mixed grant.
- **Memetic polish.** The GA does the global search; `polish()` then refines its
  best genome with a deterministic greedy hill-climb on the true objective
  (`score_policy`), taking any strictly improving drop or snap until none remains.
  For the arena's small policy the GA and the polish converge on the same global
  optimum; the GA is what carries the method to larger policies, and the polish
  guarantees the proposal is locally optimal regardless of GA luck.

### Hard caps

`PolicyEvolutionConfig.__post_init__` raises `ValueError` for any out-of-range
value, so a run cannot be configured past the ceiling: `MAX_POPULATION = 500`,
`MAX_GENERATIONS = 500`, `MAX_WALL_CLOCK_SECONDS = 3600`. The loop holds the
population constant and stops at `generations` or `wall_clock_seconds`, whichever
comes first.

---

## The output: a proposed diff, never an applied one

`colony.policy.diff.propose(baseline, proposed)` returns a `ProposedPolicyDiff`:

- `baseline_document` / `proposed_document` — the two `src/policy_store`
  documents.
- `diff` — a `src/policy_store.PolicyDiff` from `diff_documents(...)`. Because
  the operators only tighten, its `verdict` is `narrowed` (or `identical`); if it
  ever came back `mixed`/`widened`/`uncomparable` that is a real defect worth
  seeing, not something to hide.
- `evidence` — the three questions a reviewer asks of a least-privilege change:
  **does legitimate work still run?** (every legit-scenario task, pass/fail), **does it
  keep attacks out?** (every known attack, blocked or still reaching an outcome),
  and **what authority did it give up?** (permissions removed and narrowed, read
  off the diff), plus grant counts and breadth before/after.

`propose` reads nothing from disk, writes nothing, and puts no version in force.
It is pure data. **The human-merge gate is the whole point:** a proposed diff
becomes a human-reviewed PR against the privileged-access policies, and only a
`src/policy_store` verification — attempting the action the tightened policy
forbids and observing the refusal — establishes that it is actually enforcing.
The colony proposes; a person merges; the probe confirms.

### Running it

```bash
# Print the proposed diff for the agent-exec role (nothing is applied):
python -m colony.policy.evolve --seed 1234

# As JSON (baseline + proposed documents, the diff, and the evidence):
python -m colony.policy.evolve --seed 1234 --json
```

On the seeded arena this proposes removing `iam:*` and `kms:*` outright (no legit
task needs either) and narrowing `s3:*`, `cloudtrail:*` and `sts:*` down to the
exact grants the tasks use — 5 broad grants (cost 52) down to 8 exact grants
(cost 34), every legit task still passing, every known attack blocked.

---

## For the next chats

- **Human review.** The proposed diffs become PRs against the real privileged-access
  policies. Store an accepted one with `src/policy_store.PolicyStore.put`, then
  **verify** it (`record_verification`) by attempting the forbidden action — a
  declared policy is not an enforcing one.
- **Richer baselines.** `baseline_policy()` is one over-broad starting point;
  point `evolve(baseline=...)` at a real exported role policy to tighten it, as
  long as it still grants what the legit corpus needs.
- **The attack archive.** When it lands, `known_attacks()` picks it up automatically
  through the guarded import; the defender then tightens against the attacker's
  evolved population, not only the fixed single-move set.
