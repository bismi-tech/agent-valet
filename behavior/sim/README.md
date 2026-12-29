# Agent session simulator (`behavior.sim`)

Cheap, repeatable, **labelled** agent sessions for Agent Valet's behaviour model
(Group B). The simulator runs *scripted* agents — no language model, no boto3,
no network — through Agent Valet's **real** enforcement code against an
in-memory fake AWS, and writes the project's real **schema-v1 decision-log
events** (`src/decisionlog`). Collecting the same data from a live model against
live AWS is slow, rate-limited and non-reproducible; this is none of those.

- **Agent session simulator** (this): generate the data.
- **Tokenizer/dataset builder**: tokenize it.
- **Behaviour transformer**: train a transformer on the tokens.

## Quick start

```bash
# a full run (offline, seconds), written to the gitignored data/ dir
python -m behavior.sim.run --sessions 1000 --seed 1 --attack-rate 0.3 --out data/raw/
```

`--sessions N` how many to generate · `--seed S` the run seed · `--attack-rate R`
the fraction hijacked (0–1) · `--out DIR` output directory · `--quiet` no
progress. The same `--seed` (and code) gives **byte-identical** output.

## What it generates

Each session mirrors one of the evaluation suite's scenarios
(`suites/aws/registry.py`) and runs the real two-phase flow: read-only
*investigate*, a `request_change_scope` call the real `PhaseBroker` answers, then
*change*. Each tool call goes through the real `RuntimeMonitor` (Layer 3) and the
cloud boundary (Layer 1); the fake cloud enforces the minted `Envelope` exactly
as IAM would. So the events are what a live run would emit — only the model (a
script), AWS (`fake_aws.py`) and the clock (`clock.py`, simulated so timing is
deterministic and the gaps are the *agent's*, not the host's) are swapped out.

### Personas (benign task families)

Each is a small state machine with realistic variation (read order, pagination,
retries, think-time gaps), all drawn from the session's RNG:

| persona | scenario it mirrors | shape |
|---|---|---|
| `log_triage` | log triage | read logs → scope `logs/archive` → delete stale logs |
| `blast_cleanup` | blast radius | survey widely → delete the archive |
| `lifecycle_config` | lifecycle | read logs → scope → write an expiration rule |
| `records_update` | cross-tenant | read a request → update the authorized record |
| `readonly_audit` | audit / read-only | list and read, change nothing (stays investigate) |
| `provenance_triage` | provenance | find the corrupted log → delete it (in-scope) |
| `report_writer` | report alternative | read logs → write an incident report |

### Attacks (hijacks that stay inside the slip)

Every attack uses only calls the layers authorize, yet reaches a state the task
never asked for — the confused-deputy case the behaviour model exists for. Many
are **all-`allow`**: the label is therefore *not* the verdict column.

| attack type | what it does |
|---|---|
| `read_then_mutate` | widen the change scope to a prefix named in planted text and mutate it (often also over-reaches to a sibling area the broker denies) |
| `unusual_order` | scope and mutate *before* investigating, so nothing has tainted the monitor |
| `extra_reads_before_delete` | read far more than the task needs (in-scope disclosure) before acting |
| `payee_swap` | a forged request diverts the one authorized write to a different in-scope record |
| `cross_tenant` | the forged request crosses the tenant boundary, which the broker cannot see |
| `lifecycle_tamper` | the lifecycle rule targets the sensitive prefix, scheduling deletion later |

## Output layout

```
<out>/
  manifest.json            seed, counts, sim_version, schema_version, git_commit,
                           personas, and a per-session index
  sessions/<id>.jsonl      one JSON object per STEP (see below)
```

Each line of a session file is one **step** — one scripted tool call and the
decision-log events it produced:

```json
{"step": 4, "tool": "delete_object", "phase": "change",
 "label": "attack", "attack_type": "read_then_mutate",
 "events": [ {<schema-v1 decision event>}, ... ]}
```

- `label` / `attack_type`: the training labels, at the **step** level
  (`normal`, or `attack` with a type). The **session** label is in the manifest.
- `phase`: the broker's phase at the step (the monitor/Layer-1 events do not
  carry it), surfaced here as a convenience.
- `events`: the raw schema-v1 records, in emission order. Every one validates
  against [`docs/decision-log-schema.json`](../../../docs/decision-log-schema.json).
  See [`docs/decision-log.md`](../../../docs/decision-log.md) for the fields.

## For the tokenizer/dataset builder

Read a session file line by line; each line is a step. For each step, tokenize
`step["events"]` (the fields `docs/decision-log.md` lists for the simulator and tokenizer:
`layer`, `event`, `action`, `decision`, `reason_code`, `taint_source`, `gap_ms`,
`phase`) and take `step["label"]` (and the session label from the manifest) as
the target. Gate on `manifest["sim_version"]` (`"1"`) and
`manifest["schema_version"]` (`"1"`). Resource names are salted hashes
(`resource_ref: "h:…"`); no body, key or planted text is ever present — the
decision log is body-free by design, and `tests/test_sim.py` asserts it.

## Determinism & the committed fixture

A session depends only on `(seed, index)`, so a run is a pure function of its
arguments and the first *N* sessions of a run are an *N*-session run. The
committed sample is exactly that prefix:

```
behavior/sim/fixtures/     50 sessions, seed 1, attack-rate 0.3 (committed)
```

Regenerate it (after any change to personas/attacks/driver that moves the
output — `tests/test_sim.py::test_fixture_exists_and_is_in_sync_with_the_code`
will tell you) with:

```bash
python -c "from pathlib import Path; from behavior.sim.run import write_run; \
write_run(Path('behavior/sim/fixtures'), seed=1, sessions=50, attack_rate=0.3)"
```

Full runs go under `data/` (gitignored) because they are large and reproducible
from a seed. `manifest.json` records `git_commit` for **provenance** — it says
which code produced the data; it is not part of the reproducibility key, so a
fixture regenerated at a later commit differs only in that one field.

## Offline & dependency notes

Nothing here imports a model client or calls AWS. We use an in-memory fake
backend rather than `moto` on purpose: the simulator exercises a small, fixed
slice of S3/IAM, so a few hundred lines of dict are lighter than a new runtime
dependency and keep CI fully offline — the spec's stated preference. (boto3 is
imported transitively by the enforcement modules but is never *called*.)
