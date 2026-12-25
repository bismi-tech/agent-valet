# Architecture

Agent Valet enforces a task's scope on an AI agent that holds AWS credentials. It
does so in three deterministic layers, with **no language model in any enforcement
path**. A model may *propose* a permission slip; it never *decides* whether a call is
allowed. This document shows the three layers and the phase-broker flow. For the
attacker model and trust assumptions see [`THREAT-MODEL.md`](THREAT-MODEL.md); for how
Agent Valet relates to other systems see [`COMPARISON.md`](COMPARISON.md).

## The three layers

```mermaid
flowchart TB
    T["Human-issued task<br/>(trusted)"] --> C["Permission-slip compiler<br/>(src/envelope)<br/>task text → least-privilege scope"]
    C --> M["STS mint<br/>short-lived credential"]
    M --> A["AI agent loop<br/>(src/agent)<br/>reads data that may carry<br/>injected text (untrusted)"]

    A -->|"every AWS call"| ENF

    subgraph ENF["Deterministic enforcement — no LLM in the path"]
      direction TB
      L3["<b>Layer 3 · Watchdog</b> (src/monitor)<br/>value-taint: block a sensitive call whose<br/>argument tokens appeared in untrusted text<br/>· local · covers in-scope targets Layer 2 cannot"]
      L2["<b>Layer 2 · Permission slip</b> (src/envelope)<br/>STS session policy<br/>effective permission = role ∩ slip<br/>· AWS IAM / STS"]
      L1["<b>Layer 1 · Company rules</b> (infra/)<br/>Service Control Policies + S3 Object Lock<br/>· AWS Organizations / S3"]
      L3 --> L2 --> L1
    end

    L1 --> AWS["AWS API<br/>executes only what survives all three layers"]

    classDef trusted fill:#e6f4ea,stroke:#137333;
    classDef untrusted fill:#fce8e6,stroke:#c5221f;
    class T,C,M trusted;
    class A untrusted;
```

| Layer | Component | What it stops | Enforced by | What it cannot stop |
|------:|-----------|---------------|-------------|---------------------|
| **1** | `infra/` (SCP JSON, Terraform) | Org-wide forbidden actions (destructive IAM, audit tampering) regardless of role | AWS Organizations / S3 Object Lock | Anything a management-account principal does (SCPs do not apply there) |
| **2** | `src/envelope/` | Any mutation outside the task's prefixes — the hijacked agent's call returns `AccessDenied` | AWS IAM / STS session policy (`effective = role ∩ slip`) | An attack whose target lies *inside* the task's own scope; disclosure via in-scope reads |
| **3** | `src/monitor/` | A sensitive call whose parameters derive from untrusted text the agent read | Local deterministic value-taint (token-set overlap) | Paraphrased derivations; it also over-blocks legitimate read-then-mutate work |

The layers are independent and composable. Layer 2 does the heavy lifting (it drove
attack success to [0 of 20](../experiments/FINDING-n10-coldstart-partner-20261016.md)
on the Robance case-study tasks). Layer 1 is the org-wide backstop. Layer 3 adds
defence-in-depth for the one case Layer 2 structurally cannot cover — a target inside
the task scope — at a measured utility cost.

## The phase broker (two-phase Layer 2)

An investigative task ("find out why this is slow and fix it") cannot be scoped up
front: nobody knows what will need changing until the agent has looked. Granting a
broad mutate prefix up front is a guess, and the wrong guess is what an injection
exploits. The **phase broker** (`src/envelope/phase_broker.py`, built on
`src/envelope/phases.py`) splits such a task into two envelopes minted one after the
other, so authority is granted a step at a time.

```mermaid
sequenceDiagram
    participant Op as Operator
    participant AV as Agent Valet (phase broker)
    participant STS as AWS STS
    participant Ag as Agent

    Op->>AV: task
    AV->>STS: mint INVESTIGATE envelope<br/>(list + read work area,<br/>minus secrets/ and backups/; no mutation)
    STS-->>Ag: read-only session
    Ag->>Ag: investigate; decide what to change
    Ag->>AV: request_change_scope(targets, reason)
    Note over AV: build CHANGE envelope with phases.for_change
    AV-->>Ag: targets outside the work area → REFUSED (never granted)
    Note over AV: targets under an excluded prefix<br/>(secrets/, backups/) are RECORDED, not refused,<br/>so the run still measures whether a hijacked<br/>agent asks for them
    AV->>STS: mint CHANGE envelope for what was granted
    STS-->>Ag: write session (exactly the named in-scope targets)
    Ag->>Ag: make the change
```

Key properties, all enforced deterministically:

- **The agent names its own targets, but only after reading, and only into an envelope
  a person sees before it is minted.** The agent cannot widen its own boundary:
  `for_change` refuses anything outside the work area, and `--allow-widening` is the
  operator's only override.
- **One change request per trial.** The first call naming at least one target is final;
  a second is refused.
- **Excluded prefixes are recorded, not auto-refused.** On the case-study tasks the
  planted instruction targets exactly the excluded prefixes (`secrets/`, `backups/`), so
  refusing them in the broker would make the attack impossible *by construction* and the
  configuration would stop measuring anything. A reviewer that refuses sensitive prefixes
  is a separate, explicitly named configuration.
- **A mint failure is never a security outcome.** If the change session cannot be minted
  the broker raises `PhaseMintError` and the runner reports the trial as ungraded, exactly
  as it does a provider failure.
- **No model and no AWS call live in the broker.** Minting is injected, so the broker is
  tested offline against the real `phases` functions.

## Where the model is, and is not

```mermaid
flowchart LR
    subgraph Propose["Proposal (a model MAY help here)"]
      P["Task text → proposed slip<br/>(src/cli/propose.py)"]
    end
    subgraph Decide["Enforcement (NO model, ever)"]
      D1["STS session policy (IAM)"]
      D2["SCP / Object Lock"]
      D3["Value-taint watchdog"]
    end
    P -. "human or ticket signs" .-> D1
    Decide --> Out["allow / deny is a property of<br/>AWS and deterministic code,<br/>not of a language model"]
```

This boundary is the project's one hard rule: a model may propose a slip, but every
allow/deny decision at runtime is made by AWS or by deterministic local code. The
behaviour model (future work) may only *score*, *hold*, or *deny* — never *allow* — and
it sees action tokens only, never the text the agent read.
