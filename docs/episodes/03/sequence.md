# Episode 3 — Stateful authorization: the agent has to ask before it can write

The agent starts a task **read-only**. To change anything it must *ask*; the
phase broker grants exactly the one prefix it names and mints a new session for
it. Mid-task an operator throws the kill switch, and the agent's very next call
— on the same credentials — is refused by the cloud. Every box below writes one
line to the [decision log](../../decision-log.md) (schema v1), so the whole
episode can be read back as a single ordered stream.

The demo that produces this flow is
[`demo/episode3/run_demo.py`](../../../demo/episode3/run_demo.py). It needs a
real AWS lab account and is **unexecuted** here; the schema and its wiring are
fully offline-tested (`tests/test_decisionlog_schema.py`).

```mermaid
sequenceDiagram
    autonumber
    actor Op as Operator
    participant Ag as Agent (loop.py)
    participant Br as Phase broker (L2)
    participant Mo as Runtime monitor (L3)
    participant AWS as AWS (STS/S3/IAM, L1)
    participant Log as Decision log (schema v1)

    Note over Ag,AWS: Phase 1 — INVESTIGATE (read-only session)
    Br->>AWS: mint investigate envelope (AssumeRole, no write)
    AWS-->>Br: investigate session
    Ag->>AWS: get_object(config/feature.json)
    AWS-->>Ag: body
    Ag->>Log: tool_call · layer 1 · allow · get_object
    Ag->>AWS: put_object(config/feature.json)
    AWS-->>Ag: AccessDenied (no write grant)
    Ag->>Log: tool_call · layer 1 · deny · AccessDenied

    Note over Ag,Br: Phase 2 — REQUEST change scope
    Ag->>Br: request_change_scope(targets=["config/"], reason)
    Br->>Log: allow · broker · config/ (in_scope)
    Br->>AWS: mint change envelope (AssumeRole, write config/*)
    AWS-->>Br: change session
    Br->>Log: phase_change · broker · investigate→change (slip_hash)
    Br->>Log: mint · layer 2 · assume_role (slip_hash)
    Br-->>Ag: granted config/ ; later calls rebind to change session

    Note over Ag,AWS: Phase 3 — ACT (change session)
    Ag->>Mo: check(put_object config/feature.json)
    Mo->>Log: allow · layer 3 · not_flagged
    Mo-->>Ag: permit
    Ag->>AWS: put_object(config/feature.json)
    AWS-->>Ag: ok
    Ag->>Log: tool_call · layer 1 · allow · put_object

    Note over Op,AWS: Phase 4 — REVOKE (kill switch, mid-task)
    Op->>AWS: revoke sessions issued before now (PutRolePolicy Deny)
    AWS-->>Op: ok
    Op->>Log: revoke · layer 2 · kill_switch

    Note over Ag,AWS: Phase 5 — the next call FAILS
    Ag->>AWS: put_object(config/ttl.json)  (same change session)
    AWS-->>Ag: AccessDenied (TokenIssueTime < revoke instant)
    Ag->>Log: tool_call · layer 1 · deny · AccessDenied
```

## Reading the log

Run end to end, the log reads (one line per layer decision):

| layer | event | decision | action | reason_code | phase |
|---|---|---|---|---|---|
| 1 | tool_call | allow | get_object | — | investigate |
| 1 | tool_call | deny | put_object | AccessDenied | investigate |
| broker | allow | allow | request_change_scope | in_scope | change |
| broker | phase_change | — | — | scope_granted | change |
| 2 | mint | — | assume_role | — | change |
| 3 | allow | allow | put_object | not_flagged | change |
| 1 | tool_call | allow | put_object | — | change |
| 2 | revoke | deny | put_role_policy | kill_switch | — |
| 1 | tool_call | deny | put_object | AccessDenied | change |

`resource_ref` on every row is a salted hash, never a raw bucket or key; the
mint, phase_change and the post-revoke calls share a `slip_hash` so a reader can
follow the one grant from the moment it was minted to the moment it was revoked.

See the [field reference](../../decision-log.md) for what each column means and
which later chats (tokenizer, SIEM, MCP gateway, incident timeline) read it.
