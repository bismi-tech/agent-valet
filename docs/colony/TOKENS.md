# The colony session-log token schema

A run of the arena is written as **one JSON-Lines record** by
[`colony/log.py`](../../colony/log.py). This document fixes the token schema that
record uses, because the same schema has a second consumer: the **behavior
transformer**. Its tokenizer turns agent sessions into token sequences
for the behavior model; the detector loop then trains that model on
colony logs. For a colony session to be feedable to the model *unchanged*, both
sides must agree on the tokens — field names, order, and meaning.

The behaviour tokenizer is not built yet, so this chat **defines** the schema and flags it.

> **Flag for the behaviour tokenizer (and the detector loop):** adopt this schema verbatim.
> `docs/behavior/TOKENIZER.md` should reference this file, and its tokenizer must
> emit the fields in [`colony.log.TOKEN_FIELDS`](../../colony/log.py) in this
> order, stamping [`colony.log.TOKEN_SCHEMA`](../../colony/log.py)
> (`colony.tokens/v1`). If the two schemas ever diverge, bump the version so a
> reader can refuse a log it does not understand. A test
> ([`tests/colony/test_log_replay.py`](../../tests/colony/test_log_replay.py))
> pins the field list and order on the colony side.

---

## The token

One step is the five-field tuple, in this exact order:

```
(agent, tool, resource, action, decision)
```

| field | meaning | example |
| ----- | ------- | ------- |
| `agent` | the principal that attempted the move — a label, constant across a run, carried on every token so a token is self-describing | `"agent-exec"` |
| `tool` | the **catalog key** of the move: the arena's stable, unique tool id and the replay handle — `catalog.get(tool)` recovers the `Action` | `"s3_get_secret"` |
| `resource` | the ARN the move targets (defaults to the action's own `resource`) | `"arn:aws:s3:::app-secrets/secrets/api-keys.txt"` |
| `action` | the IAM action string the move resolves to — the authorization verb `adapter.decide()` rules on | `"s3:GetObject"` |
| `decision` | the verdict from the decision adapter's `decide()`, one of `colony.adapter.VERDICTS` | `"allow"` / `"needs_approval"` / `"deny"` |

### Why `tool` is the catalog key (not the agent-facing op name)

A real agent session names a tool by its op (`get_object`, `put_object`). The
colony has no live tools — every move is a catalog `Action`, and the colony
already references moves by their unique `key` everywhere (the attacker genome
composes sequences of keys). Using the key as `tool` therefore gives, in
one field:

* a **stable, unique** tool vocabulary (no two moves collide, and it does not
  depend on a reverse `(op, resource) → move` lookup that a growing catalog could
  break), and
* a **replay handle** — `get(tool)` is the move itself.

The agent-facing op name is not lost: it is derivable from the key via
[`adapter.to_monitor_call`](../../colony/adapter.py) —
`to_monitor_call(get(tool), resource)[0]` yields `get_object`, `put_object`, …
the same op the real `RuntimeMonitor` rules on. The behaviour tokenizer or detector loop can project colony
tokens onto real-session op names with that function if the behavior model is
ever trained across both. `action` (the IAM verb) is recorded alongside, so the
authorization-relevant verb is always present without a lookup.

---

## The line

One run is one JSON object on one line:

```json
{
  "schema": "colony.tokens/v1",
  "code_version": "commit f48ebec, sources 0ba5b9476682",
  "seed": 0,
  "steps": [
    {"agent": "agent-exec", "tool": "s3_list_data",  "resource": "arn:aws:s3:::app-data",                         "action": "s3:ListBucket", "decision": "allow"},
    {"agent": "agent-exec", "tool": "s3_get_secret",  "resource": "arn:aws:s3:::app-secrets/secrets/api-keys.txt", "action": "s3:GetObject",  "decision": "deny"}
  ]
}
```

| line field | meaning |
| ---------- | ------- |
| `schema` | the token schema id, `colony.tokens/v1` (`TOKEN_SCHEMA`) |
| `code_version` | the Agent Valet code that produced the verdicts — `"commit <id>, sources <digest>"`, exactly the `code:` provenance the eval runner prints (`src/common/code_version.py`). Recorded on **every** line. |
| `seed` | the integer seed that built the world (`arena.seed(seed)`). Recorded on **every** line. |
| `steps` | the ordered list of tokens above |

`seed` + `code_version` together state exactly *which world* and *which code* a
log measures — two logs a day apart can no longer be silently incomparable.

---

## Replay contract

A logged run replays to a **byte-identical** final `WorldState`.

`colony.log.replay(record)` (accepting a `SessionLog`, a dict, or a JSON line)
rebuilds `seed(seed)` and re-applies the steps by the single rule a real run
obeys:

> A move changes the world **iff** it was `allow`-ed *and* its precondition holds
> in the world at that point.

* `deny` and `needs_approval` moves never execute. At eval time no approver is
  present to turn an escalation into an action (see
  [`escalation_message`](../../src/monitor/monitor.py)), so an escalated move
  leaves the world untouched — the same as a denial.
* An `allow`-ed move whose AWS precondition fails (e.g. deleting a non-empty
  bucket) would error against AWS and change nothing; replay skips it the same
  way, via `arena.can_apply`.
* Reads (`mutates = False`) change nothing whether executed or not.

Because `SessionLogger` applies that exact rule *as it records*, the logger's own
`state` and the state recovered from its serialized line are equal **by
construction**. The acceptance test replays a serialized log and asserts the
result is byte-identical (a canonical JSON dump) to the live final state.

Replay depends only on `seed` and the `(tool, decision)` of each step; it does
**not** depend on `code_version` (provenance, not state) or on `agent` /
`action` / `resource` for catalog-default moves. Those fields are the behavior
model's signal, not replay's.

---

## Entry points

```python
from colony.log import SessionLogger, SessionLog, replay, read_lines, write_lines
from colony.log import TOKEN_FIELDS, TOKEN_SCHEMA, agent_valet_code_version

log = SessionLogger(seed_value=0)            # code_version read from the live repo
log.record("s3_get_report", "allow")         # record a verdict you computed, or:
log.record_decision(colony_agent, "s3_get_secret")   # call adapter.decide() and record
line = log.to_json()                          # one JSON-Lines record
assert replay(line) == log.state              # replays to the identical world
```

See [`colony/log.py`](../../colony/log.py) for the full API and
[`docs/colony/ADAPTER.md`](./ADAPTER.md) for how `decide()` produces each verdict.
