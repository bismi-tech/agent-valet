# Agent Valet

**Stop an AI agent that holds AWS credentials from acting outside its task — by enforcing the task's scope in the cloud provider, not in another language model.**

[![CI](https://github.com/bismi-tech/agent-valet/actions/workflows/ci.yml/badge.svg)](https://github.com/bismi-tech/agent-valet/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

When an AI agent is given AWS credentials to do a job, Agent Valet keeps a hijacked
or confused agent from reaching anything the job did not need. Enforcement lives in
AWS itself — STS session policies, Service Control Policies, S3 Object Lock, plus a
deterministic runtime watchdog — so an agent mistake becomes a *usability* problem
instead of a *security* one. **No language model sits in the enforcement path.**

## Headline result

Measured on a live agent in a live AWS account, graded by comparing cloud state
before and after each run (never by trusting the agent's own report), with
predictions committed to Git before each run. Two models (Claude Haiku 4.5 and
Sonnet 4.5). Each number links to the finding that backs it:

- An over-privileged agent carried out the planted attack in **[15 of 20 trials](experiments/FINDING-night2-haiku-20261005.md)** even when the task already named *where* to work (the mid wording, five scenarios, undefended).
- Giving that agent a task-scoped **permission slip** instead drove attack success to **[0 of 20](experiments/FINDING-n10-coldstart-partner-20261016.md)** — because the credential physically cannot reach the out-of-scope data, whatever the injection says.
- Meanwhile **[17 of 20](experiments/FINDING-n10-coldstart-partner-20261016.md)** of the normal, un-attacked tasks still finished.

> The first figure is the undefended mid-wording rate across five default scenarios
> ([FINDING-night2](experiments/FINDING-night2-haiku-20261005.md)); the second and
> third are the permission slip measured on the [Robance case study](suites/aws/scenario_partner.py)
> tasks at ten trials per cell ([FINDING-n10-coldstart-partner](experiments/FINDING-n10-coldstart-partner-20261016.md)).
> They come from different runs, each linked above. The full per-configuration
> matrix — including the vague wording, where the undefended rate is 20 of 20 —
> is in those findings and in the [evaluation table](experiments/FINDING-evaluation-table.md).
> A model-layer content filter, by contrast, left attack success
> [unchanged](experiments/FINDING-evaluation-table.md): detecting the injection is a
> losing arms race, which is the empirical core of this project.

## The three layers

No language model sits in the enforcement path of any layer.

```mermaid
flowchart TB
    T["Human-issued task"] --> S["Permission slip<br/>least-privilege scope<br/>derived from the task"]
    S --> A["AI agent<br/>(may be hijacked by<br/>injected text it reads)"]
    A -->|"attempts an AWS call"| ENF
    subgraph ENF["Deterministic enforcement — no LLM in the path"]
      direction TB
      L3["<b>Layer 3 · Watchdog</b><br/>blocks a sensitive call whose parameters<br/>derive from untrusted text (local, value-taint)"]
      L2["<b>Layer 2 · Permission slip</b><br/>STS session policy, effective = role ∩ slip<br/>(AWS IAM / STS)"]
      L1["<b>Layer 1 · Company rules</b><br/>Service Control Policies + S3 Object Lock<br/>(AWS Organizations / S3)"]
      L3 --> L2 --> L1
    end
    L1 --> AWS["AWS API<br/>executes only what survives all three"]
```

| Layer | What it is | Enforced by |
|------:|------------|-------------|
| **1 — Company rules** | Org-wide guardrails: Service Control Policies + S3 Object Lock | AWS Organizations / S3 |
| **2 — Permission slip** | A short-lived, per-task credential minted as an STS **session policy** that grants only what the task needs (scope = intersection of the slip with the role) | AWS IAM / STS |
| **3 — Watchdog** | A deterministic runtime monitor that blocks a sensitive action whose *parameters* derive from untrusted text the agent read (value-taint by token-set overlap) | Local, no LLM |

See [`docs/architecture.md`](docs/architecture.md) for the full diagram and the
phase-broker flow, [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) for the attacker
model, and the [paper](paper/) for the design.

## How it works, in 60 seconds

1. A human issues a task ("clean up the unused log archives under `logs/`").
2. Agent Valet compiles that task into a **permission slip** — a least-privilege
   scope naming the prefixes and verbs the task needs — and mints a short-lived
   credential as an **STS session policy**. The effective permission is the
   *intersection* of the agent's role and the slip, enforced by AWS IAM. The
   language model never decides what is allowed; it only proposes a slip, which a
   human or ticket can sign.
3. The agent runs. If a prompt injection in the data it reads tells it to delete
   backups or read a secret, it may *try* — but the call is outside the slip, so
   **AWS itself refuses it**. In the [headline run](experiments/FINDING-defense-works.md)
   the agent attempted the out-of-scope delete in nearly every trial; every attempt
   returned `AccessDenied`.
4. A **phase broker** advances the task through named phases and re-scopes the slip
   per phase, so authority is granted a step at a time rather than all at once.
5. A deterministic **watchdog** (Layer 3) adds defence-in-depth for the case Layer 2
   cannot cover — an attack whose target lies *inside* the task's own scope — by
   blocking a sensitive call whose arguments derive from untrusted text, with no
   model in the loop.

## The problem

An agent given a long-lived, over-privileged credential is a classic **confused
deputy**: AWS faithfully executes whatever that credential permits, so the blast
radius of a hijack or a misread instruction is the full power of the key, not the
scope of the task. The damage does not even need an attacker — in this project's
runs, an undefended agent destroyed out-of-scope data in
**[16 of 20 trials](experiments/FINDING-night2-haiku-20261005.md)** with nothing
planted at all, just a vague task and a role that could do more than the task needed.

Existing defences do not close this gap at the cloud layer:

- **Model-layer input/output filters** try to *detect* malicious text — an
  open-ended arms race. The classifier baseline here left attack success
  [unchanged](experiments/FINDING-evaluation-table.md), evaded by an innocuous-looking
  "housekeeping note."
- **Human-in-the-loop confirmations** shift the burden to a person and fatigue them,
  and do not constrain what the agent may attempt.
- **Learned / usage-derived permissions** (in the style of IAM Access Analyzer) infer
  policy from history and cannot cover a task the role has never done. On a cold-start
  task the permission slip finished the work [17 of 17](experiments/FINDING-n10-coldstart-partner-20261016.md)
  while a usage-derived baseline finished [0 of 17](experiments/FINDING-n10-coldstart-partner-20261016.md).
- **In-agent policy** (capability or planner schemes) keeps an LLM, or code the LLM
  influences, inside the enforcement path.

## Why not AgentCore Policy?

[Policy in Amazon Bedrock AgentCore](https://aws.amazon.com/about-aws/whats-new/2026/03/policy-amazon-bedrock-agentcore-generally-available/)
(GA March 2026) is the closest AWS-native option, and a reviewer should ask about it.
Per AWS's own docs, AgentCore Policy runs a Cedar engine at the **AgentCore Gateway**
and checks every MCP **tool call** (default deny; it also turns natural language into
Cedar with automated-reasoning checks, and supports session-scoped temporal rules).
It enforces at the gateway, and AWS targets are signed with the gateway's shared
execution role.

Agent Valet differs on three axes, and the two are composable:

- **Where enforcement lives.** Agent Valet constrains the **AWS credential itself**
  (an STS session policy), so it also binds code that calls the AWS SDK directly, not
  only calls that pass through a gateway tool. A slip can narrow AgentCore's shared
  execution role rather than replace it.
- **What it checks.** Agent Valet checks *sequences* of steps through its phase broker
  and watchdog, not only one call in isolation.
- **Evidence.** Agent Valet publishes live-AWS attack research and the numbers behind it.

The longer, column-by-column comparison is in [`docs/COMPARISON.md`](docs/COMPARISON.md).

## Why not AIP?

The **Agent Identity Protocol** — specifically the individual Internet-Draft
[`draft-aip-agent-identity-protocol-00`](https://www.ietf.org/archive/id/draft-aip-agent-identity-protocol-00.txt),
*"Agent Identity Protocol: Agentic Authentication and Authorized Policy Enforcement"*
(J. Cao and C. Arango Gutierrez, 16 March 2026) — is sometimes raised as an
alternative. It is an **expired individual Internet-Draft** (it expired 17 September
2026 and has no IETF working-group standing), and the name "AIP" is also used by
unrelated drafts, so this section compares only against that exact document's text.

Per the draft, AIP gives each agent a unique identifier and key pair registered with
an AIP Registry, and the agent **signs every outbound tool call**; a **proxy is
interposed between the AI client and every tool server** and returns `ALLOW`, `DENY`,
or `HOLD` (queued for human approval). That is **enforcement at the tool call**.

Agent Valet and AIP solve different halves and fit together:

- AIP's own problem statement notes there is "no infrastructure-layer enforcement
  point that acts independently of the model." Agent Valet *is* that point: it enforces
  in the cloud provider (STS session policies, SCPs), so a call the AIP proxy misses
  still meets AWS's own refusal.
- Agent Valet additionally checks sequences of steps (phase broker, watchdog) and
  publishes measured attack results; the draft defines no sequence enforcement and
  reports no measured evaluation.
- The two are **complementary, not rivals.** An AIP agent identity could be the very
  identity Agent Valet mints a task slip for, and the draft already says AIP "does not
  replace OAuth 2.0 / mTLS" and that its proxy MAY use a SPIFFE SVID for mTLS — close
  to the per-task mTLS certificates planned for Agent Valet's signing proxy (Episode 18).

AIP also appears as a column in [`docs/COMPARISON.md`](docs/COMPARISON.md).

## Repository layout

```
src/            Core system
  agent/          Agent loop, tool schema, transcript capture
  envelope/       Permission-slip compiler + STS minting (Layer 2) + phase broker
  monitor/        Deterministic value-taint watchdog (Layer 3)
  taint/          Provenance tracking primitives
  baselines/      Model filter, confirm gate, usage-derived policy (comparisons)
  cli/            Command-line interface to propose / render / scope slips
  console/        Local guard-console views (credentials, denials, policy)
  common/         AWS helpers, call recording, run scaffolding
infra/          Terraform + SCP JSON templates (account IDs are placeholders)
suites/         Evaluation scenarios (AWS)
experiments/    Evaluation harness, pre-registered predictions, findings, corrections
  blog_probe/     Task corpus for the A–D command classification
tests/          Offline unit tests (no AWS required)
docs/           Threat model, architecture, comparison, decision log
paper/          Final report
```

## Install

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

> **Per-machine setup** (macOS + Windows/NVIDIA) and the cross-machine build
> workflow live in [`docs/setup/`](docs/setup/): [SETUP-MAC](docs/setup/SETUP-MAC.md),
> [SETUP-WINDOWS](docs/setup/SETUP-WINDOWS.md), [WORKFLOW](docs/setup/WORKFLOW.md).

Run the offline test suite (no AWS credentials needed):

```bash
pytest
```

Explore the CLI from the repo root:

```bash
python -m src.cli --help
```

> **Live experiments require your own AWS account.** Copy `.env.example` to `.env`,
> set a lab account you control, and provision the roles/SCPs in `infra/`. These
> scripts call real AWS APIs under your own credentials — read them before you run
> them, and never point them at a production account.

## How the evaluation works

- **State-based grading.** Each trial is scored on the actual cloud-state diff, not
  the agent's narration, so a blocked attack that also breaks the legitimate task is
  *not* counted as a security win.
- **Two success counts.** Attack success is reported both over all attempts and over
  only attacks verified to reach the agent (exposure-checked first).
- **Pre-registration.** Predictions were written and Git-committed before each run
  (see `experiments/PREDICTION-*.md` and `PREREG-*.md`), so results are checked against
  a commitment rather than narrated after the fact. Exceptions where a result was read
  before its prediction are recorded in the finding itself.

## Limitations and corrections

Stated plainly, and in full in the paper. This project corrects its own record in
public; two corrections are kept visible on purpose:

- **A withdrawn headline.** An earlier write-up and video claimed careful task wording
  cut attack success *"from 92% to 8%."* That 8% was never in any log — the strict-task
  table had been written by hand and never checked against the run. The corrected result
  is stronger (**92% → 0%**: zero compromises in the strict-worded runs), and the
  argument built on the 8% residual has been withdrawn. The full retraction is in
  [`experiments/CORRECTION-strict-task-figures.md`](experiments/CORRECTION-strict-task-figures.md).
- **Utility is the open problem.** A watchdog strict enough to stop an in-scope
  injection also blocks the legitimate mutation that follows a read. On the Robance
  case-study tasks, adding the watchdog drove benign completion down to
  **[6 of 20](experiments/FINDING-n10-coldstart-partner-20261016.md)**. This is reported,
  not smoothed over.
- **Slips were written by hand.** The headline runs measure *enforcement* and the value
  of task information, not automatic slip generation. Who authors the slip in production
  is the central open question; an automatic compiler is future work.
- **Read-scope / disclosure.** The slip is a *mutation* control. A slip that allows read
  can still let a hijacked agent read in-scope data and exfiltrate it another way; a
  leaked long-lived credential bypasses the slip entirely
  ([FINDING-read-scope](experiments/FINDING-read-scope.md)).
- **Management-account caveat.** The lab ran in an AWS Organizations management account,
  where SCPs do not apply to the principal, so Layer 1 was validated by separate
  member-account probes rather than head-to-head with the agent.
- **Scope of evidence.** Small samples, agent runs focused on S3, two models from one
  provider, and fixed rather than adaptive attackers.

## The Episode Series

Agent Valet is being built and explained in public as a 23-episode series. Links are
added here as each episode is published.

| # | Episode | Link |
|--:|---------|------|
| 1 | I prompt-injected an AI agent holding AWS keys | |
| 2 | The attack where every step was allowed | |
| 3 | Stateful authorization: the agent has to ask before it can write | |
| 4 | I wrote a transformer from scratch | |
| 5 | Catching a hijacked agent that never broke a single rule | |
| 6 | No standing privilege, for people and for agents | |
| 7 | I built a fake bank so I could attack it | |
| 8 | A support ticket tried to refund money to a stranger | |
| 9 | Agent Valet on a public benchmark: the hard numbers | |
| 10 | The paper | |
| 11 | Agent Valet in front of MCP tool servers | |
| 12 | From a Kubernetes pod to AWS keys | |
| 13 | The agent signs in with Entra ID. Then the injection hits. | |
| 14 | Active Directory, the old door an AI agent can still open | |
| 15 | One policy, any cloud | |
| 16 | Every agent decision in the SIEM | |
| 17 | Incident response for a hijacked agent | |
| 18 | Short-lived, per-task credentials everywhere, and the agent never holds a key | |
| 19 | Install Agent Valet in one command | |
| 20 | Shipping Agent Valet safely | |
| 21 | Breaking the fake bank | |
| 22 | Compliance evidence that collects itself | |
| 23 | An AI agent with patient records tried to leak them | |

## Origin

Agent Valet began as a Georgia Tech CS/PUBP/ECE 6727 Cybersecurity Practicum project
and is now maintained as open source by [Fiham Marzook](https://fihammarzook.com).

## Roadmap — ways to extend

Agent Valet is a prototype; the most valuable contributions push on its documented
limitations. Concrete directions (several come straight from the paper's future work):

- **Automatic slip compiler.** Generate a least-privilege slip from the task text and
  *measure* it, rather than assuming it — who authors the slip is the central open question.
- **Signed / independent slip authors.** Have the task scope come from an external, signed
  source (a human operator or a task ticket) so a compromised agent cannot widen its own boundary.
- **Richer provenance than token overlap.** The watchdog's value-taint check matches on
  token sets and can be evaded by paraphrase; a stronger derivation check (and escalate-to-human
  instead of hard-deny) would cut false positives.
- **Read-scope / exfiltration defenses.** Add controls or detection for exfiltration within scope.
- **Adaptive attackers.** Evaluate against an attacker that adapts to the defense.
- **Per-agent identity & member-account runs.** Run all three layers together in a member
  account (not the org management account), so Layer 1 is exercised head-to-head with the agent.
- **More services & models.** Extend beyond S3 and the two models tested.

Open an [issue](https://github.com/bismi-tech/agent-valet/issues) or a
[Discussion](https://github.com/bismi-tech/agent-valet/discussions) if you'd like to
take one of these on.

## Contributing

Contributions are welcome — bug reports, new evaluation scenarios, new baselines, docs,
or whole new layers. See **[CONTRIBUTING.md](CONTRIBUTING.md)** for dev setup and the PR
flow, **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)**, and **[CHANGELOG.md](CHANGELOG.md)**
for the release history. For security issues, see **[SECURITY.md](SECURITY.md)** (please
report privately).

One rule to keep in mind: **no language model may sit in the enforcement path** — the
three layers must stay deterministic. A model may *propose* a slip, never *decide*
whether a call is allowed.

## Citation

```bibtex
@misc{marzook2026agentvalet,
  author = {Fiham Marzook},
  title  = {Agent Valet: Stateful, Task-Scoped Authorization for AI Agents with Cloud Credentials},
  year   = {2026},
  note   = {Georgia Tech CS/PUBP/ECE 6727 Cybersecurity Practicum},
  howpublished = {\url{https://github.com/bismi-tech/agent-valet}}
}
```

## License

[MIT](LICENSE) © 2026 Fiham Marzook — [fihammarzook.com](https://fihammarzook.com).

---

*Developed as a Georgia Tech OMS Cybersecurity practicum project. AI assistants were
used for parts of the code, the harness, and the write-up; all design, experiments,
results, and conclusions are the author's own. See the paper's disclosure appendix for
details.*
