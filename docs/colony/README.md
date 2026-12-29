# The adversarial colony

An **offline, deterministic, dependency-free** adversarial loop that probes Agent
Valet's authorization in simulation. Two colonies share one arena:

- an **attacker colony** that evolves attacks against the undefended arena and
  distils them into a human-readable **gap report** — one entry per distinct
  authorization gap, with the minimal repro, Agent Valet's per-step verdict, and
  the layer a fix belongs in;
- a **defender colony** that evolves the tightest least-privilege role policy that
  still lets every legitimate task finish, and emits a **proposed diff** with the
  evidence beside it.

Neither colony changes anything: the attacker reports gaps, the defender proposes
a diff, and a human reviews and merges. Everything runs on a laptop with no cloud
credentials, no network and no boto3 — the whole point of a tool that probes a
security control is that it is auditable end to end.

## The pipeline

```
          ┌─────────────────────── arena (world + catalog) ───────────────────────┐
          │  colony/arena/state.py · catalog.py · scenarios/ (legit + forbidden)   │
          └───────────────┬──────────────────────────────────┬────────────────────┘
                          │ decision adapter (colony/adapter.py)
                          │ — Agent Valet's real 3-layer decide(), replayed
            ┌─────────────┴─────────────┐          ┌──────────┴──────────────┐
            │   ATTACKER colony          │          │   DEFENDER colony        │
            │ genome → evolve → fitness  │          │ policy genome → evolve   │
            │   → archive → shrink       │          │   → score → polish       │
            │   → report (gap report)    │          │   → diff (proposed diff) │
            └─────────────┬──────────────┘          └──────────┬──────────────┘
                          │                                     │
                          └──────────────┬──────────────────────┘
                                         │
                      planted gaps (colony/arena/planted_gaps.py)
                                         │
                       smoke test + CI  (colony/smoke.py)  ← the CI smoke test
```

## Where to read more

| Doc | Covers |
| --- | ------ |
| [`ARENA.md`](ARENA.md) | The world state, the seeded layout, and the mock → real-AWS action catalog. |
| [`SCENARIOS.md`](SCENARIOS.md) | The legit tasks and forbidden outcomes (YAML), and the checker. |
| [`ADAPTER.md`](ADAPTER.md) | How a catalog move is routed through Agent Valet's real three-layer decision, and the SCP caveat. |
| [`TOKENS.md`](TOKENS.md) | The attacker genome and the normal (benign) agent scripts. |
| [`GAP-REPORT.md`](GAP-REPORT.md) | The archive, the shrinker, the gap-report format, and the planted-gap self-test. |
| [`POLICY.md`](POLICY.md) | The defender colony: the policy genome, the hard rule, the scoring, and the proposed-diff format. |
| [`CI.md`](CI.md) | The smoke test and the `colony-smoke` CI job that keeps the whole thing honest. |

## The self-check

The colony is **self-testing**: `colony/arena/planted_gaps.py` plants a few gaps
whose answer is known, and `colony/smoke.py` runs a tiny fixed-seed round of the
whole pipeline that goes red if one stops being rediscovered or the defender stops
narrowing. CI runs it on every push. See [`CI.md`](CI.md).

```bash
python -m colony.smoke          # run the round locally (seconds, offline)
```
