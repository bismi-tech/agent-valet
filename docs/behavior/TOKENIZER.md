# Behaviour-model tokenizer (`behavior.tokens/v1`)

Agent Valet's three deterministic layers decide whether an agent *may* take each
action. The behaviour model (Group B) is a fourth, *learned* layer: it reads the
whole **sequence** of a session's authorized actions and holds or denies a run
that looks wrong even though every single call was allowed — the confused-deputy
case. To train it, each session must become a sequence of integer
tokens. This document fixes that token design.

- **Encoder / decoder:** [`behavior/tokenizer.py`](../../behavior/tokenizer.py).
- **Splits, packing, PyTorch adapter:** [`behavior/dataset.py`](../../behavior/dataset.py).
- **Input:** the simulator's labelled, schema-v1 decision-log sessions
  ([`behavior/sim/`](../../behavior/sim/README.md)).
- **The record shape it reads:** [`docs/decision-log.md`](../decision-log.md).
- **Saved vocab + stats:** [`behavior/vocab/`](../../behavior/vocab/) —
  `behavior.tokens.v1.json` and `stats.json`.
- **Related, deliberately-aligned schema:** [`docs/colony/TOKENS.md`](../colony/TOKENS.md)
  (`colony.tokens/v1`). See [Relationship to the colony schema](#relationship-to-the-colony-token-schema).

---

## The sequence

One session encodes to:

```
<bos>  agent=…  model_provider=…  cloud=…          ← session-constant context (once)
       <event group>  <event group>  …             ← one fixed group per event
<eos>
```

- `<bos>` / `<eos>` are the **session start / end** tokens.
- The three **context** tokens are the fields constant across a session, emitted
  once (see [Why context is hoisted](#why-the-session-context-is-hoisted)).
- Each **event group** is a fixed, ordered run of ten `field=value` tokens (one
  per field in [`PER_EVENT_FIELDS`](#per-event-fields)). An absent optional field
  is the explicit token `field=none`, so every group has the same arity — the
  decoder sees a regular grid and the round-trip is exact.

Every token is a namespaced string `field=value`. Namespacing is not cosmetic:
`event` and `decision` share the literal values `allow`/`deny`/`hold`, so
`event=allow` and `decision=allow` **must** be distinct tokens.

### Factored, not composite

Each event becomes a *group of per-field tokens* (factored) rather than one
token for the whole event tuple (composite). On the committed 50-session fixture:

| scheme | vocab size | tokens / event | session length (tok) |
| ------ | ---------- | -------------- | -------------------- |
| **factored** (this design) | **71** | 10 | min 45 · median 95 · max 135 |
| composite (one token/event) | 41 distinct tuples (and growing) | 1 | ~one-tenth as long |

On data this small the composite vocab is *smaller*, but that is an artefact: a
composite vocabulary grows combinatorially as new field combinations appear and
maps every **unseen** combination to `<unk>`, whereas the factored vocab is
bounded by the per-field value sets and lets the model **compose** — it can
represent a (layer, event, action, decision) tuple it never saw by combining
tokens it knows. For a decoder-only model learning the shape of *normal*
sequences, composability is worth the ~10× length on sessions this short. The
Episode-4 minbpe note ("a plain event vocabulary may be enough") points the same
way: a small, factored vocabulary, no learned merges. `stats.json` records both
sizes so the trade-off stays measurable as the data grows.

---

## Fields

### Per-event fields

In this exact order (`behavior.tokenizer.PER_EVENT_FIELDS`):

| # | token field | decision-log source | why it is a feature |
| - | ----------- | -------------------- | ------------------- |
| 1 | `layer` | `layer` | which enforcement layer spoke (`1` cloud · `2` envelope · `3` monitor · `broker` · `behavior`) — the same action means different things from different layers |
| 2 | `event` | `event` | the kind of record (`tool_call` / `allow` / `deny` / `hold` / `mint` / `phase_change` / `revoke`) |
| 3 | `service` | `service` | the cloud service (`s3`, `sts`, …) |
| 4 | `action` | `action` | the operation (`get_object`, `delete_object`, …) — the agent-facing op; see the colony mapping |
| 5 | `resource_type` | `resource_type` | the **kind** of resource (`s3:object`, `s3:prefix`, …) — never the resource itself |
| 6 | `decision` | `decision` | the verdict (`allow` / `deny` / `hold`). **Not** the training label — many attacks are all-`allow` |
| 7 | `reason_code` | `reason_code` | the short, stable *why* code (`in_scope`, `value_taint`, …) — a sequence of these is strong signal |
| 8 | `taint_source` | `taint_source` | the provenance **kind** a verdict turned on (`untrusted_read`, `value_overlap`) — never the tainting bytes |
| 9 | `phase` | `phase` | the two-phase phase in force (`investigate` / `change`); `none` before the first phase change |
| 10 | `gap` | *bucketed* `gap_ms` | log-scale think-time bucket (see [Time gap](#time-gap-buckets)) — *rhythm* separates a human-paced task from a scripted hijack |

These are exactly the fields [`docs/decision-log.md`](../decision-log.md) names
for readers 08/09 (`layer`, `event`, `action`, `decision`, `reason_code`,
`taint_source`, `gap_ms`, `phase`), plus `service` and `resource_type`, which the
spec's token group also calls for and which are action-describing and leak-safe.

### Session-context fields

Emitted once after `<bos>` (`behavior.tokenizer.SESSION_FIELDS`):

| token field | decision-log source | note |
| ----------- | ------------------- | ---- |
| `agent` | `agent_id` (normalized) | a stable **role** token — see [Agent normalization](#agent-normalization) |
| `model_provider` | `model_provider` | the model behind the agent (`aws-bedrock`, `anthropic`, `vertex`, `openai`) |
| `cloud` | `cloud` | the target cloud (`aws` today) |

#### Why the session context is hoisted

`agent`, `model_provider` and `cloud` are constant across a session, so they are
emitted **once** at the start rather than repeated on every event. The colony log
repeats `agent` on every token because a logged token must be a self-describing
record for [replay](../colony/TOKENS.md#replay-contract); the behaviour model has
no such need — it always sees the whole session — so hoisting removes pure
redundancy and keeps sequences short. This is a deliberate divergence from the
colony schema, recorded here.

#### Agent normalization

The simulator names every agent `agent-<session_id>` (e.g. `agent-sess-000042`),
so the raw `agent_id` is really a **per-session identifier**. Tokenized verbatim
it would (a) fill the vocab with single-use tokens, and (b) turn the agent token
into a session id the model could memorize or leak. The tokenizer replaces any
occurrence of the session's base id with `<sid>`, collapsing all of them to one
stable `agent-<sid>` **role** token. A real deployment carrying a genuine agent
role/identity (not derived from the session id) tokenizes it unchanged.

---

## What is deliberately left out

> **The hard rule (from the spec and the project's provenance invariant):** never
> tokenize text the agent *read*, or a raw resource name. Only the schema fields
> that *describe* the action.

The tokenizer reads a fixed allow-list of fields
(`behavior.tokenizer.TOKENIZED_FIELDS`). Everything else in an event is **never
read**, by construction:

| left-out field | why |
| -------------- | --- |
| `resource_ref` | the resource reference. A salted hash (`h:…`) today, but under the local-only `AGENT_VALET_DECISIONLOG_REVEAL` flag it can hold a **raw name**. The tokenizer never reads it, so even a revealed log cannot leak a name into the model. This is the field the hard rule is about. |
| `slip_hash` | an opaque grant hash — identity of a credential set, not a feature of the action. |
| `ts` | absolute wall-clock time; the model uses the *relative* `gap` instead (and the sim's `ts` is simulated anyway). |
| `duration_ms` | host-side execution time — noise, not agent behaviour. |
| `task_id`, `session_id` | run identifiers; using them would let the model key on *which* session rather than *what the session did* (and `session_id` is the split key). |
| `schema_version` | gated on at load, not a per-event feature. |

`tests/test_tokenizer.py::test_no_agent_read_text_can_reach_the_tokenizer` makes
this executable: it plants a unique secret string into `resource_ref` (and every
other non-allow-listed field) and asserts the secret appears in **no** token, in
the vocabulary, or in any encoded id — through both `build` and `encode`.

The two provenance-*kind* fields that **are** tokenized — `reason_code` and
`taint_source` — carry fixed codes (`value_taint`, `untrusted_read`), never free
text or the bytes that tainted a value; this is guaranteed upstream by the schema
and `tests/test_decisionlog_schema.py`.

---

## Time-gap buckets

`gap_ms` (milliseconds since the previous event in the stream) is bucketed on a
log scale rather than tokenized raw — the raw integer would blow up the vocab and
overfit exact timings. A gap `g` falls in the bucket whose lower bound is the
greatest `≤ g`; the first event of a stream has no gap and tokenizes to
`gap=none`.

| label | range (ms) | label | range (ms) |
| ----- | ---------- | ----- | ---------- |
| `gap=0` | `[0, 1)` | `gap=10s` | `[10 000, 60 000)` |
| `gap=1ms` | `[1, 10)` | `gap=1m` | `[60 000, 600 000)` |
| `gap=10ms` | `[10, 100)` | `gap=10m` | `[600 000, 3 600 000)` |
| `gap=100ms` | `[100, 1 000)` | `gap=1h` | `[3 600 000, ∞)` |
| `gap=1s` | `[1 000, 10 000)` | `gap=none` | first event (no gap) |

Boundaries are `behavior.tokenizer.GAP_BOUNDS`; they are also written into the
saved vocab JSON so a decoder is self-describing.

---

## Splits and context-window packing

[`behavior/dataset.py`](../../behavior/dataset.py).

### Split by session id, attacks held out of training

Sessions are partitioned **by session id** with a fixed seed
(`SPLIT_SEED = 20240518`), so no session is ever in two splits
(`test_tokenizer.py::test_no_session_appears_in_two_splits`). **Attack sessions
are held out of training by default** — the behaviour model learns what *normal*
looks like — and are kept for validation and test, where catching them is the
job. Normal sessions split 70 / 15 / 15 across train / val / test; attack
sessions split 50 / 50 across val / test only.

On the fixture (31 normal, 19 attack):

| split | sessions | normal | attack | tokens | windows | `<unk>` |
| ----- | -------- | ------ | ------ | ------ | ------- | ------- |
| train | 22 | 22 | **0** | 1 900 | 14 | 0 |
| val   | 14 | 5  | 9 | 1 420 | 11 | 4 |
| test  | 14 | 4  | 10 | 1 450 | 11 | 1 |

The vocab is built from the **training** sessions only, so an open-field value
that occurs only in a held-out attack is genuinely `<unk>` at eval time (the 4
and 1 `<unk>` tokens above — e.g. attack-only `reason_code`s like
`out_of_work_area`). Closed fields come from the schema enums regardless, so no
`layer` / `event` / `decision` / `cloud` / `phase` value is ever unexpectedly
unknown.

### Packing

`pack()` concatenates the encoded sessions **within a split** into one id stream
and cuts it into fixed-length windows (`DEFAULT_BLOCK_SIZE = 128`). `<bos>` /
`<eos>` already delimit sessions inside the stream, so a window may span a
session boundary — standard decoder-only packing — but splits are never mixed.
The trailing partial window is dropped by default, or padded with `<pad>`.

---

## Vocab versioning and the saved files

- `behavior.tokenizer.VOCAB_VERSION = "behavior.tokens/v1"` is stamped on every
  saved vocab and every stats report. Bump it on any change that would make an
  old sequence decode differently (field list/order, gap bucketing, a renamed
  special). The payment-session behaviour model will mint `behavior.tokens/v2` for payment sessions.
- [`behavior/vocab/behavior.tokens.v1.json`](../../behavior/vocab/behavior.tokens.v1.json)
  — the vocab: the id→token list (index = id) plus the full field order, gap
  bounds and special tokens, so it decodes standalone.
- [`behavior/vocab/stats.json`](../../behavior/vocab/stats.json) — the required
  report (vocab size, sequence-length stats, split counts), stamped with the
  vocab version and the source run's provenance (`sim_version`, `schema_version`,
  seed, `git_commit`).

Regenerate both from the fixture (a test enforces they stay in sync with the
code):

```bash
python -m behavior.dataset
```

Point `--root` at any simulator run directory (`--root data/raw/`) to tokenize a
full run instead of the fixture.

---

## Relationship to the colony token schema

The adversarial colony (Group N) defined [`colony.tokens/v1`](../colony/TOKENS.md)
— the tuple `(agent, tool, resource, action, decision)` — and **flagged the behaviour tokenizer
to adopt the same design** so the behaviour model could one day train across both
the real decision log and colony arena logs. This tokenizer keeps that design's
spine (an ordered, field-named tuple per step; `agent` as context) and diverges
only where the *real* decision log requires it. The mapping:

| `colony.tokens/v1` | `behavior.tokens/v1` | relationship |
| ------------------ | -------------------- | ------------ |
| `agent` (role label, per token) | `agent` (session context, once) | **hoisted** — same field, emitted once (see above) |
| `tool` (catalog key) | `action` (op name) | real sessions have no catalog; the colony notes the op name is derivable from a key via `adapter.to_monitor_call`, so the two line up on the op |
| `resource` (raw ARN) | `resource_type` (kind) | **the central divergence** — the real log is provenance-safe; a raw resource name must never be tokenized, so we use the *kind* of resource and never read `resource_ref` |
| `action` (IAM verb) | `service` + `action` | the authorization verb, carried as service + operation |
| `decision` | `decision` | same |
| — | `layer`, `event`, `reason_code`, `taint_source`, `phase`, `gap` | **additive** — fields (and a time bucket) the real decision log carries that a turn-based colony log has no analogue for |

Because this schema changes the meaning of `resource` and adds fields, it is a
**superset** of the colony tuple and carries its **own** version
(`behavior.tokens/v1`), as `docs/colony/TOKENS.md` itself instructs ("If the two
schemas ever diverge, bump the version so a reader can refuse a log it does not
understand"). The saved vocab records `colony_schema_ref: colony.tokens/v1` as
the design it is aligned to — provenance, not a compatibility promise. A future
cross-source training run (the detector loop) can project colony tokens onto this schema
with the colony's `to_monitor_call` for `action` and by substituting
`resource_type` for `resource`.

---

## Hand-off

- **Training the behaviour transformer.** Build the dataset with
  `behavior.dataset.build_dataset(root)`; it returns per-split session sequences
  and packed windows, and a `Tokenizer` (reuse the committed vocab by passing
  `tokenizer=Tokenizer.load(...)`). Wrap a split's windows in
  `behavior.dataset.TorchWindowDataset(windows)` for a `DataLoader`-ready
  `(x, y)` next-token dataset. **torch is an optional dependency** — only
  constructing that adapter needs it; install it with `pip install
  'agent-valet[train]'`. Train on `train`, early-stop / threshold on `val`,
  report on `test`; the model learns `normal` and should score the held-out
  attacks as anomalous.
- **Payment-session model.** Reuse this tokenizer; mint `behavior.tokens/v2` for the
  new payment fields rather than overloading v1.
