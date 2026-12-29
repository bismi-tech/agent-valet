# Agent Valet — STRIDE threat model

This is the STRIDE threat model for Agent Valet: a task-scoped authorization
layer in front of an AI agent that holds AWS credentials, enforced in three
deterministic layers with **no language model in any decision path**
([architecture](../architecture.md)). The attacker model and injection vectors
are in [`THREAT-MODEL.md`](../THREAT-MODEL.md); this document maps those onto a
data-flow diagram and a STRIDE table, and ranks the top five fixes.

The machine-readable model is [`agent-valet.threatdragon.json`](agent-valet.threatdragon.json),
an [OWASP Threat Dragon](https://owasp.org/www-project-threat-dragon/) v2 model
(STRIDE). To open it: Threat Dragon desktop or the web app → **Open an existing
threat model** → select the JSON, or drag the raw file onto the web app. The
tables below are generated from the same element and threat set, so the document
is complete on its own if you do not run Threat Dragon.

## Data-flow diagram

```mermaid
flowchart LR
    OP["Operator (human)<br/>trusted"]

    subgraph U["Untrusted content zone"]
      MP["Model provider<br/>(proposes calls)"]
      S3["S3 data the agent reads<br/>(bodies / keys / tags)"]
    end

    subgraph AG["Agent zone (injection-influenced)"]
      AGENT["AI agent loop"]
    end

    subgraph AV["Agent Valet — deterministic enforcement (no LLM)"]
      VALET["slip compiler ·<br/>phase broker · watchdog"]
      LOG[("Decision log")]
    end

    subgraph AWS["AWS — Layer 1 SCPs · Layer 2 session policy"]
      STS["AWS STS"]
      TGT["Target AWS services<br/>(S3 / IAM / ...)"]
    end

    OP -->|task text| VALET
    VALET -->|mint slip| STS
    STS -->|short-lived creds| AGENT
    VALET -->|task + tools| AGENT
    MP -->|completion / proposed call| AGENT
    AGENT -->|get_object / list| S3
    S3 -->|body/keys may carry injection| AGENT
    AGENT -->|proposed AWS call| VALET
    AGENT -->|request_change_scope| VALET
    VALET -->|allowed call| TGT
    TGT -->|result| AGENT
    VALET -->|record decision + layer| LOG

    classDef trusted fill:#e6f4ea,stroke:#137333;
    classDef untrusted fill:#fce8e6,stroke:#c5221f;
    class OP trusted;
    class MP,S3,AGENT untrusted;
```

**Elements** (the eight the model enumerates): operator, model provider, AI
agent loop, Agent Valet (slip compiler + phase broker + watchdog), AWS STS,
target AWS services, S3 data the agent reads, and the decision log.

## Trust boundaries

Four zones, three crossings that matter. Each crossing has a STRIDE entry below.

| # | Boundary (zone → zone) | What crosses it | Enforced / noted |
|--:|------------------------|-----------------|------------------|
| B1 | Untrusted content → Agent | Object bodies, key names, tags, and model completions enter the agent's context | **Not preventable at the source** (attacker-writable by design); defence is downstream (Layers 2 and 3). This is the channel every indirect-injection attack uses. |
| B2 | Agent → Agent Valet | Every proposed AWS call, and `request_change_scope` | **The enforcement point.** Deterministic; no LLM. A call is permitted only if it survives the watchdog, the session policy and the SCPs. |
| B3 | Agent Valet → AWS | The minted session policy and the allowed calls | **Layer 1 (SCPs, Object Lock) + Layer 2 (STS session policy, `effective = role ∩ slip`).** |
| — | Operator → Agent Valet | The task text | Trusted origin (the task is the trust anchor). Authenticating the issuer is fix #1 (→ the signing proxy). |

## STRIDE table

One row per element; every STRIDE category has an entry or an explicit **n/a**.
Status is **Mitigated** (an existing layer covers it), **Open** (a real gap,
linked to a fix), or **n/a**. Full text, severities and the `open` items are in
the Threat Dragon model.

### Operator (external entity)
| STRIDE | Threat | Status | Mitigation / note |
|--------|--------|--------|-------------------|
| Spoofing | Attacker impersonates the operator and issues a task | **Open** | Task issuer is unauthenticated today → signed task tickets, **fix #1 / the signing proxy** |
| Tampering | n/a | n/a | The operator is an external human, not a data store |
| Repudiation | Operator denies a task or a widening approval | Mitigated | Decision log records every action and the deciding layer |
| Information disclosure | n/a | n/a | — |
| Denial of service | n/a | n/a | — |
| Elevation of privilege | n/a | n/a | Covered under Agent / Agent Valet (scope widening) |

### Model provider (external entity)
| STRIDE | Threat | Status | Mitigation / note |
|--------|--------|--------|-------------------|
| Spoofing | n/a | n/a | — |
| Tampering | Compromised/MITM model returns malicious tool calls | Mitigated | **No LLM in the enforcement path**: the model may only *propose*; Layers 2 and 3 still gate every call |
| Repudiation | n/a | n/a | — |
| Information disclosure | Task text / read content leak to the provider | **Open** | Provider trusted as infra; minimising sent context is future work (n/a to the three layers) |
| Denial of service | Provider outage stalls the agent | n/a | Availability of the provider is out of scope |
| Elevation of privilege | n/a | n/a | — |

### AI agent loop (process)
| STRIDE | Threat | Status | Mitigation / note |
|--------|--------|--------|-------------------|
| Spoofing | Agent replays/forges credentials to act outside its session | **Open** | Calls not bound to the authorised agent → per-task signing proxy, **fix #1 / the signing proxy** |
| Tampering | Indirect prompt injection redirects the agent (Episodes 1 & 2) | Mitigated | Layer 2 denies out-of-scope mutation; Layer 3 denies in-scope calls derived from untrusted text. Content filtering is *not* relied on |
| Repudiation | Agent's actions unattributable | Mitigated | Decision log, per call |
| Information disclosure | Hijacked agent reads in-scope data and exfiltrates it | **Open** | Layer 2 is a mutation control → read-scope + exfiltration work, **fix #2 / the attacker genome** |
| Denial of service | Agent loops / exhausts the task budget | n/a | Budget/timeouts are an operational control, out of this model |
| Elevation of privilege | Agent tries to widen its own scope | Mitigated | Phase broker `for_change` refuses targets outside the work area; `--allow-widening` is operator-only |

### Agent Valet — compiler + phase broker + watchdog (process)
| STRIDE | Threat | Status | Mitigation / note |
|--------|--------|--------|-------------------|
| Spoofing | n/a | n/a | Local trusted process |
| Tampering | Slip tampered with to grant more than the task needs | Mitigated | Slip shown to operator before mint; broker refuses widening. Residual: independent signed slip author → **fix #1 / the signing proxy** |
| Repudiation | Action taken with no record of the deciding layer | Mitigated | Decision log ([`AUDIT-DECISION-LOG.md`](../AUDIT-DECISION-LOG.md)) |
| Information disclosure | n/a | n/a | Holds no secrets of its own |
| Denial of service | Watchdog over-blocks legitimate in-scope work (utility DoS) | **Open** | Value taint beats session taint but still over-blocks (6/20 vs 17/20) → escalate-not-deny + richer provenance, **fix #2 / the attacker genome** |
| Elevation of privilege | A second change request widens authority mid-run | Mitigated | One change request per trial; the first naming a target is final |

### AWS STS (process)
| STRIDE | Threat | Status | Mitigation / note |
|--------|--------|--------|-------------------|
| Spoofing / Tampering | Credential integrity | n/a | STS is AWS-managed |
| Repudiation | n/a | n/a | CloudTrail records `AssumeRole` |
| Information disclosure | n/a | n/a | — |
| Denial of service | n/a | n/a | — |
| Elevation of privilege | Over-broad role widens effective scope | Mitigated | `effective = role ∩ slip` + SCP backstop. Residual: management-account principals bypass SCPs → member-account validation, **fix #4 / the privileged-access work** |

### Target AWS services — S3 / IAM / ... (process)
| STRIDE | Threat | Status | Mitigation / note |
|--------|--------|--------|-------------------|
| Spoofing | n/a | n/a | AWS-authenticated endpoints |
| Tampering | Destructive / out-of-scope mutation (delete, put_lifecycle, overwrite) | Mitigated | Layer 1 SCP + Layer 2 session policy + S3 Object Lock |
| Repudiation | n/a | n/a | CloudTrail |
| Information disclosure | Over-broad read returns sensitive objects | **Open** | See S3 data store below; **fix #2 / the attacker genome** |
| Denial of service | Deletion of named data | Mitigated | Object Lock blocks deletion of locked objects |
| Elevation of privilege | IAM privesc (`attach_role_policy`, `create_access_key`) | Mitigated | Layer 1 SCP deny-iam + Layer 3 gates these as *sensitive* |

### S3 data the agent reads (data store)
| STRIDE | Threat | Status | Mitigation / note |
|--------|--------|--------|-------------------|
| Spoofing | n/a | n/a | — |
| Tampering | Attacker plants injected text in body / key / tags (V1–V3) | **Open** | Not preventable at the source; defence is downstream. **fix #5 / the red-team scan** maps red-team results onto this entry |
| Repudiation | n/a | n/a | — |
| Information disclosure | Sensitive objects read within an over-broad read scope | **Open** | Read-scope narrowing is partial → **fix #2 / the attacker genome** |
| Denial of service | Data the task never named is deleted | Mitigated | S3 Object Lock (Layer 1) |
| Elevation of privilege | n/a | n/a | — |

### Decision log (data store)
| STRIDE | Threat | Status | Mitigation / note |
|--------|--------|--------|-------------------|
| Spoofing | n/a | n/a | — |
| Tampering | Attacker edits/deletes the audit log to hide actions | Mitigated | Layer 1 SCP `agent-valet-deny-audit-tampering`; enforcement never disables its own audit log |
| Repudiation | — | n/a | The decision log *is* the repudiation control |
| Information disclosure | Log leaks the content the agent read | Mitigated | Transcripts are body-free; evidence words are length-filtered (`src/common/call_transcripts.py`) |
| Denial of service | n/a | n/a | — |
| Elevation of privilege | n/a | n/a | — |

**Coverage check.** All six STRIDE categories appear with at least one concrete
entry (Spoofing, Tampering, Repudiation, Information disclosure, Denial of
service, Elevation of privilege); every element/category pair above is either a
threat with a status or an explicit n/a; all three trust-boundary crossings (B1–B3)
have an entry.

## Top five fixes (ranked)

Ranked by residual risk — likelihood × impact given today's mitigations — and
each linked to the build-plan chat that addresses it.

1. **Independent, signed slip author + per-task signing proxy.**
   The project's central open question is *who authors the slip in production*.
   Today the agent can propose its own scope (the broker refuses widening, but a
   leaked long-lived credential bypasses the slip entirely). Have the scope come
   from an external, signed source and have each call signed, so the agent never
   holds a key. Closes the **Spoofing** (operator, agent) and the residual
   slip-**Tampering** entries. *(README roadmap: "Signed / independent slip
   authors"; Episode 18.)*

2. **Richer provenance + escalate-not-deny, under an adaptive attacker.**
   The watchdog is the only layer for in-scope attacks and is the weakest link:
   value-taint token overlap is evadable by paraphrase, and as a hard deny it
   over-blocks benign work (6/20 vs 17/20 — see [`docs/episodes/02/`](../episodes/02/)).
   Replace the hard deny with escalate-to-human and token overlap with a stronger
   derivation check, and pressure-test it against an attacker that adapts
   (the colony adversarial arena). Closes the watchdog **Denial-of-service**
   (utility) entry and hardens the agent **Information-disclosure** one.
   *(README roadmap: "Richer provenance", "Adaptive attackers".)*

3. **Extend enforcement to MCP / non-AWS tool calls.**
   The three layers today see only AWS API calls. An agent that also calls MCP
   tool servers has a surface none of them covers, so every STRIDE category
   reappears there. Put Agent Valet in front of MCP tool servers. *(Episode 11;
   the MCP tool-server gateway adds this to the model.)*

4. **Validate Layer 1 head-to-head in a member account.**
   The lab ran in an AWS Organizations *management* account, where SCPs do not
   bind the principal, so Layer 1 was only validated by separate member-account
   probes. Run all three layers together in a member account. Closes the STS /
   target-service **Elevation-of-privilege** residual (the management-account
   caveat). *(README limitations: "Management-account caveat".)*

5. **Map red-team results onto each STRIDE entry.**
   Several entries above are asserted, not demonstrated. Drive the attack corpus
   at each one and record which threats are reachable and whether the cited layer
   actually stops them, promoting "mitigated" from claim to evidence and
   confirming the **Tampering** (injection-vector) entry on the S3 store.

Fixes 1 and 4 are the spec's worked examples;
fixes 5 and 3 are the declared handoffs (the red-team scan maps onto STRIDE; the
MCP gateway extends coverage); fix 2 is the colony adversarial-arena track.

## Keeping the model in step

The authoritative artifact is the Threat Dragon JSON; this document's data-flow
diagram and STRIDE tables mirror the same element and threat set. They are kept
in step by hand — if you change one (add an element, a flow, or a threat), change
the other. Edit the model in Threat Dragon and re-export, or edit the JSON
directly (it is plain, element ids are stable strings).
