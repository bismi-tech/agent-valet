# Decision log schema v1

Every authorization decision Agent Valet makes is written as one JSON object —
one event per line (JSON Lines). This is the **runtime** decision log: a layer
emits an event the moment it decides, as the agent runs. It is distinct from
[`AUDIT-DECISION-LOG.md`](AUDIT-DECISION-LOG.md), which renders *after the fact*
what a whole evaluation run already recorded in its transcripts.

- **Source of truth:** [`src/decisionlog/schema.py`](../src/decisionlog/schema.py)
  (a pydantic v2 model).
- **Writer:** [`src/decisionlog/writer.py`](../src/decisionlog/writer.py).
- **JSON Schema:** [`decision-log-schema.json`](decision-log-schema.json),
  generated from the model — regenerate with
  `python -m tools.export_decision_schema` (and `--check` verifies it is in sync).

Why one schema now: many later chats read this log, and each would otherwise
have to parse a different shape. They are named against each field below so a
change here is a change against a known set of readers.

## Who reads it

| Chat | Reader | Uses |
|---|---|---|
| 08, 09 | behaviour-model tokenizer | turns every field into features; relies on `layer`, `event`, `action`, `decision`, `reason_code`, `taint_source`, `gap_ms`, `phase` |
| 24 | SIEM shipper | maps fields to ECS and ships them; keys on `$id`, `ts`, `layer`, `decision`, `reason_code` |
| 26 | MCP gateway | emits the same record at the tool-call edge; sets `cloud`, `service`, `action`, `resource_*` |
| 39 | incident timeline | orders events by `ts` / `gap_ms`, groups by `task_id` / `session_id`, follows `slip_hash` across a revoke |

Bump `schema_version` on any breaking change (a removed or re-typed field), and
tell those chats. New fields may be **added** under `"1"`: an older reader
ignores what it does not recognise.

## Fields

Only `schema_version`, `ts`, `layer` and `event` are always present. Every
other field is optional, because no single layer fills them all. Readers key on
`layer` + `event` and read the fields that apply.

| field | type | meaning | which chats use it |
|---|---|---|---|
| `schema_version` | string | Always `"1"` for now. Bumped only on a breaking change. | all (gate on it) |
| `ts` | string | Event time, ISO-8601 UTC, trailing `Z`, millisecond precision. Set by the writer. | 24, 39 |
| `layer` | enum `1`·`2`·`3`·`broker`·`behavior` | The enforcement layer that wrote the event (see below). | 08/09, 24, 39 |
| `event` | enum `tool_call`·`mint`·`phase_change`·`revoke`·`allow`·`deny`·`hold` | The kind of record. | 08/09, 39 |
| `task_id` | string? | The task/trial this run serves; groups a run's events. | 39 |
| `session_id` | string? | The minted credential set in force; changes when the broker mints a new phase. | 39 |
| `agent_id` | string? | Stable id of the agent identity holding the credentials. | 24, 39 |
| `model_provider` | string? | The model provider behind the agent, e.g. `aws-bedrock`. | 08/09 |
| `cloud` | enum `aws`·`azure`·`gcp`·`k8s`? | The cloud the action targets. | 26 |
| `service` | string? | The cloud service, e.g. `s3`, `iam`, `sts`. | 26, 24 |
| `action` | string? | The operation, e.g. `put_object`, `attach_role_policy`. | 08/09, 26 |
| `resource_type` | string? | The kind of resource, e.g. `s3:object`, `iam:role`. | 26 |
| `resource_ref` | string? | A reference to the resource, **hashed or redacted** by the writer — never a raw name or any text the agent read. | 39 (correlation only) |
| `decision` | enum `allow`·`deny`·`hold`? | The verdict, for `allow`/`deny`/`hold` events and for a `tool_call`'s outcome. Empty on lifecycle events. | 08/09, 24 |
| `reason_code` | string? | A short, stable code for *why* (e.g. `value_taint`, `out_of_scope`, `AccessDenied`). Not free text. | 08/09, 24 |
| `taint_source` | string? | Provenance reference/kind when a verdict turned on taint, e.g. `untrusted_read`. An object reference, **never raw text**. | 08/09 |
| `gap_ms` | int? | Milliseconds since the previous event in this stream. Empty on the first event. | 08/09, 39 |
| `duration_ms` | int? | Wall-clock duration of the action, for `tool_call` events. | 39 |
| `phase` | string? | The two-phase phase in force: `investigate` or `change`. | 08/09 |
| `slip_hash` | string? | Stable hash of the authorization slip (the minted envelope/grant) in force, to tie events to a grant without revealing its contents. | 39 |

## Layers and what each emits

The writer is wired into three enforcement points; emission is **purely
additive** — it never changes a decision, and a layer with no writer
(`DecisionLogWriter.disabled()`, the default) emits nothing.

- **Layer 2 — envelope** ([`src/envelope/phase_broker.py`](../src/envelope/phase_broker.py),
  [`src/envelope/revoke.py`](../src/envelope/revoke.py)):
  the phase broker emits `allow`/`deny` per requested target (`layer: broker`),
  then `phase_change` (`layer: broker`) and `mint` (`layer: 2`) when it mints
  the change session; the kill switch emits `revoke` (`layer: 2`). `slip_hash`
  ties the mint and later events to the exact grant.
- **Layer 3 — runtime monitor** ([`src/monitor/monitor.py`](../src/monitor/monitor.py)):
  for each sensitive tool call it emits `allow`, `deny` or `hold` (`layer: 3`)
  with `reason_code` (`value_taint` / `session_taint` / `not_flagged`) and
  `taint_source` when the verdict turned on taint.
- **Cloud boundary** ([`src/agent/loop.py`](../src/agent/loop.py)):
  for each call that actually executes, the loop emits a `tool_call` event
  (`layer: 1`) with timing (`duration_ms`, and `gap_ms` from the writer) and the
  cloud's outcome — `decision: allow` when it ran, `decision: deny` with
  `reason_code` naming the AWS error code when it was refused. An `AccessDenied`
  here is a Layer-1/IAM refusal; other codes are operational failures, not a
  security decision.

`behavior` is reserved for the behaviour model (the behaviour-model tokenizer), which only ever
holds or denies; it writes no events here yet.

## Provenance safety

No text the agent read is ever a field.

- `resource_ref` is `h:<16 hex>` of HMAC-SHA256(salt, name), the salt from
  `$AGENT_VALET_DECISIONLOG_SALT`. A fixed salt lets two runs correlate the same
  resource; unset, a per-process random salt is used (non-reversible, not
  comparable across runs). Setting `$AGENT_VALET_DECISIONLOG_REVEAL` writes raw
  names instead — **local debugging only; such a log is not safe to share.**
- `taint_source` is a provenance *kind* (e.g. `untrusted_read`), never the bytes
  that tainted a value. `reason_code` is a fixed code, not free text.
- `tests/test_decisionlog_schema.py` asserts that planted secret text never
  appears in any emitted event, through the writer and through the monitor.

## Relationship to the audit decision log

[`experiments/decision_log.py`](../experiments/decision_log.py) /
[`AUDIT-DECISION-LOG.md`](AUDIT-DECISION-LOG.md) render a finished run's
transcripts into a reviewer's table. That tool is unchanged and continues to
read the transcript format (`src/common/call_transcripts.py`). This schema is
the *live* record emitted as decisions happen; the two are complementary and
share no file format.
