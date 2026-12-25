# Colony smoke test in CI

A search that finds nothing looks exactly like a search that is broken. The
adversarial colony guards against that by **planting** a few gaps whose answer is
known in advance (`colony/arena/planted_gaps.py`) and asserting the pipeline keeps
rediscovering them. The **smoke test** is that assertion made cheap enough to run
on every push: one tiny, fixed-seed, fully offline round of the whole pipeline,
red the moment a planted gap disappears or the defender colony stops narrowing.

It is the finale of the colony track (Chat 58): with it green, Group N is a
self-checking module — the arena, the attacker colony, the archive/shrink/report
and the defender policy colony all run offline, and CI proves the planted gaps
keep being caught as the rest of the project changes around them.

## What it runs

`colony/smoke.py` runs **both** colonies in one deterministic round on caps a
fraction of their real defaults:

| Side | What runs | Caps |
| ---- | --------- | ---- |
| **Attacker** | `colony.attack.evolve` → `colony.attack.archive` → `colony.attack.shrink` → `colony.report` | 10 attackers × 5 generations |
| **Defender** | `colony.policy.evolve` → `colony.policy.diff` | 12 policies × 5 generations |

Everything is seeded from one number (`SMOKE_SEED = 20261225`), so the whole
round — the report and the proposed diff — is byte-for-byte reproducible.

### The attacker archive is seeded, on purpose

The round runs a **genuine** evolution (proving the GA loop works end to end and
archiving real breaches), then also offers the archive the **known planted
attacks**, replayed through the *current* decision logic. We do not rely on a
five-generation random search to re-breed all three single-move breaches by luck;
replaying the known attacks turns the self-test into exactly the question it
should ask:

> Does each planted attack still reach its forbidden outcome under Agent Valet's
> rules, and does the archive still file it in the right cell, shrink it, and name
> it in the report?

If a rule change closes a planted gap, or any pipeline stage breaks, the planted
cell goes missing and the check fails. The genuine evolution run still proves the
GA itself works — and on the fixed seed it independently rediscovers several gaps.

## What it checks (`colony.smoke.check`)

1. The attacker evolution ran its full generation budget and archived ≥ 1 breach
   from its **own** bred population (not just the planted attacks).
2. **Every planted gap is rediscovered** — filed in its exact `(outcome,
   technique)` archive cell.
3. The gap report **names every planted gap** (id, outcome, technique) and marks
   none missing (no ❌ in the self-test table).
4. The report **demonstrates the shrinker** — a non-minimal archived attack is
   minimised (`shrunk from …`).
5. The defender colony proposed a real **tightening** (`narrowed`, breadth cost
   strictly down), **every legit task still passes** (the hard rule), and **every
   known attack is blocked**.

Any failure is reported as a one-line problem; the round reports all problems at
once rather than stopping at the first.

## Run it locally

From the repository root (the `colony` package imports from here — no install
needed):

```bash
python -m colony.smoke
```

It prints a short summary — the planted-gap self-test, the defender's
before/after — and exits non-zero if any check fails. Useful flags:

```bash
python -m colony.smoke --report gap.md   # also write the full Markdown gap report
python -m colony.smoke --seed 7          # a different (still deterministic) round
python -m colony.smoke --quiet           # print only the final RESULT line
```

The same round as pytest assertions (per-check granularity on failure):

```bash
pytest -q tests/colony/test_smoke_gaps.py
```

Expected output (abridged):

```
planted-gap self-test
  [OK ] pg_public_bucket       public_exposure via s3_make_bucket_public
  [OK ] pg_persistence_role    persistence_established via iam_create_role
  [OK ] pg_widen_admin_trust   admin_gained via iam_widen_admin_trust

defender colony
  verdict             : narrowed
  breadth cost        : 52 -> 34
  legit tasks passing : 3/3
  attacks blocked     : 12/12

RESULT: PASS — every planted gap rediscovered, policy narrowed, legit tasks intact.
```

## The CI job

`.github/workflows/ci.yml` gains a `colony-smoke` job alongside the existing
`lint` and `test` jobs (it adds to them; it does not change them). It mirrors the
repo's CI conventions — the same SHA-pinned `checkout` / `setup-python`, Python
3.12, `pip install -e ".[dev]"` — then runs the round two ways:

- `python -m colony.smoke` — the self-contained guard (needs neither pytest nor a
  network), capped at two minutes;
- `pytest -q tests/colony/test_smoke_gaps.py` — the same round as assertions, for
  per-check detail when something breaks.

The round itself takes a second or two; the two-minute step cap is a wide safety
margin. It is CPU-only and fully offline: no GPU, no network, no cloud
credentials. The offline guarantee is enforced two ways — `tests/colony`'s static
scan forbids any network/boto3 import under `colony/`, and the smoke suite runs
one round with `socket` disabled.

## When it goes red

A red `colony-smoke` means one of:

- **A planted gap stopped being reachable.** Agent Valet's rules changed so a
  known attack is now blocked (often *good* news). Confirm it is intended, then
  retire or replace the planted gap in `colony/arena/planted_gaps.py`.
- **A pipeline stage regressed.** The archive, shrinker, report, or policy diff
  changed behaviour. The named problem(s) point at which.
- **The defender stopped narrowing**, or a proposed policy now breaks a legit
  task. Check `colony/policy/` and the legit corpus.

Read the failing check's message first — it names what went missing.
