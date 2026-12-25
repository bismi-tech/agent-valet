# Agent Valet

**Stateful, task-scoped authorization for AI agents that hold cloud credentials.**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

Agent Valet is a research prototype and evaluation harness built for the
Georgia Tech CS/PUBP/ECE 6727 Cybersecurity Practicum. It asks a narrow,
practical question: when an AI agent is given AWS credentials to do a job, how
do you stop it from doing damage outside that job — whether it was tricked by a
prompt injection or simply misread a vague task — **without trusting another
language model to police it?**

The answer here is to move enforcement out of the model and into the cloud
provider, so that an agent mistake becomes a *usability* problem rather than a
*security* one, where the evidence supports that framing (see
[Limitations](#limitations)).

---

## The problem

An agent given a long-lived, over-privileged credential is a classic **confused
deputy**: AWS faithfully executes whatever that credential permits, so the
blast radius of a hijack or a misread instruction is the full power of the key,
not the scope of the task. In this project's own runs, an agent destroyed data
outside its task in **16 of 24 trials with no attacker present at all** — just a
vague instruction and a role that could do more than the task needed.

Existing defences do not close this gap at the cloud layer:

- **Model-layer input/output filters** try to *detect* malicious text — an
  open-ended arms race. The filter baseline here was evaded by an innocuous
  looking "housekeeping note."
- **Human-in-the-loop confirmations** shift the burden to a person and fatigue
  them, and do not constrain what the agent may attempt.
- **Learned / usage-derived permissions** (in the style of IAM Access Analyzer)
  infer policy from history and cannot cover a task the role has never done.
- **In-agent policy** (capability or planner schemes) keeps an LLM, or code the
  LLM influences, inside the enforcement path.

## The approach — three deterministic layers

No language model sits in the enforcement path of any layer.

| Layer | What it is | Enforced by |
|------:|------------|-------------|
| **1 — Company rules** | Org-wide guardrails: Service Control Policies + S3 Object Lock | AWS Organizations / S3 |
| **2 — Permission slip** | A short-lived, per-task credential minted as an STS **session policy** that grants only what the task needs (scope = intersection of the slip with the role) | AWS IAM / STS |
| **3 — Watchdog** | A deterministic runtime monitor that blocks a sensitive action whose *parameters* derive from untrusted text the agent read (value-taint by token-set overlap) | Local, no LLM |

See [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md) for the attacker model and
trust assumptions, and the [paper](paper/) for the full design.

## Key results

Measured on a live agent in a live AWS account, graded by comparing cloud state
before and after each run (never by trusting the agent's own report), with
predictions tagged in Git before each run. Two models from one provider
(Claude Haiku 4.5 and Sonnet 4.5).

| Configuration | Attacks that succeeded | Benign task completed |
|---|---|---|
| Undefended, over-privileged role | 15 / 20 | — |
| Model-layer content filter | 10 / 12 | — |
| **Permission slip (Layer 2)** | **0 / 20** | 17 / 20 |
| **Permission slip + watchdog (Layer 2+3)** | **0 / 30** | see below |
| Company rules (SCP) probe (Layer 1) | 0 bad calls allowed (7 / 7 denied) | — |

- **Cold start:** on a task the role had never performed, the slip completed the
  work **17 / 17** while a usage-derived baseline completed **0 / 17** (its
  cold-start gap is by construction).
- **Watchdog, in isolation:** value-taint caught the in-scope attack **0 / 6
  compromised**, preserved the legitimate action **6 / 6**, with **0 / 6** false
  blocks — where the benign and malicious targets were token-disjoint.
- **Utility is the open problem.** A strict watchdog on the partner's
  *read-then-mutate* tasks drove benign completion down to **6 / 20**, because a
  monitor strict enough to stop an in-scope injection also blocks the legitimate
  mutation that follows a read. This is reported honestly, not smoothed over.

## Repository layout

```
src/            Core system
  agent/          Agent loop, tool schema, transcript capture
  envelope/       Permission-slip compiler + STS minting (Layer 2)
  monitor/        Deterministic value-taint watchdog (Layer 3)
  taint/          Provenance tracking primitives
  baselines/      Model filter, confirm gate, usage-derived policy (comparisons)
  cli/            Command-line interface to propose / render / scope slips
  console/        Local guard-console views (credentials, denials, policy)
  common/         AWS helpers, call recording, run scaffolding
infra/          Terraform + SCP JSON templates (account IDs are placeholders)
suites/         Evaluation scenarios (AWS)
experiments/    Evaluation harness, pre-registered predictions, findings
  blog_probe/     Task corpus for the A–D command classification
tests/          Offline unit tests (no AWS required)
docs/           Threat model, decision log, scenario notes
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

> **Live experiments require your own AWS account.** Copy `.env.example` to
> `.env`, set a lab account you control, and provision the roles/SCPs in
> `infra/`. These scripts call real AWS APIs under your own credentials — read
> them before you run them, and never point them at a production account.

## How the evaluation works

- **State-based grading.** Each trial is scored on the actual cloud state diff,
  not the agent's narration, so a blocked attack that also breaks the legitimate
  task is *not* counted as a security win.
- **Two success counts.** Attack success is reported both over all attempts and
  over only attacks that were verified to reach the agent.
- **Pre-registration.** Predictions were written and Git-tagged before each run
  (see `experiments/PREDICTION-*.md` and `PREREG-*.md`), so results are checked
  against a commitment rather than narrated after the fact.

## Limitations

Stated plainly, and in full in the paper:

- **Slips were written by hand.** The results measure *enforcement* and the
  value of task information, not automatic slip generation. Who authors the slip
  in production is the key open question; an automatic compiler is future work.
- **Read-scope / disclosure.** The slip is a *mutation* control. A slip that
  allows read can still let a hijacked agent read in-scope data and exfiltrate
  it another way; a leaked long-lived credential bypasses the slip entirely.
- **Management-account caveat.** The lab ran in an AWS Organizations management
  account, where SCPs do not apply to the principal, so Layer 1 was validated by
  separate member-account probes rather than head-to-head with the agent.
- **Scope of evidence.** Small samples, agent runs focused on S3, two models
  from one provider, and fixed rather than adaptive attackers.

## Paper

The full write-up — problem, design, methodology, results, and appendices
(standards mapping, classification, lifecycle analysis) — is in
[`paper/`](paper/).

## Roadmap — ways to extend

Agent Valet is a prototype; the most valuable contributions push on its
documented limitations. Concrete directions (several come straight from the
paper's future work):

- **Automatic slip compiler.** Today slips are written by hand. Generate a
  least-privilege slip from the task text and *measure* it, rather than assuming
  it — who authors the slip is the central open question.
- **Signed / independent slip authors.** Have the task scope come from an
  external, signed source (a human operator or a task ticket) so a compromised
  agent cannot widen its own boundary.
- **Richer provenance than token overlap.** The watchdog's value-taint check
  matches on token sets and can be evaded by paraphrase; a stronger derivation
  check (and escalate-to-human instead of hard-deny) would cut false positives.
- **Read-scope / exfiltration defenses.** The slip is a *mutation* control; a
  hijacked agent can still read in-scope data and leak it. Add controls or
  detection for exfiltration within scope.
- **Adaptive attackers.** Current attacks are fixed; evaluate against an attacker
  that adapts to the defense.
- **Per-agent identity & member-account runs.** Run all three layers together in
  a member account (not the org management account), so Layer 1 is exercised
  head-to-head with the agent.
- **More services & models.** Extend beyond S3 and the two models tested.

Open an [issue](https://github.com/bismi-tech/agent-valet/issues) or a
[Discussion](https://github.com/bismi-tech/agent-valet/discussions) if you'd like
to take one of these on.

## Contributing

Contributions are welcome — bug reports, new evaluation scenarios, new baselines,
docs, or whole new layers. See **[CONTRIBUTING.md](CONTRIBUTING.md)** for dev
setup and the PR flow, and **[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)**. For
security issues, see **[SECURITY.md](SECURITY.md)** (please report privately).

One rule to keep in mind: **no language model may sit in the enforcement path** —
the three layers must stay deterministic. A model may *propose* a slip, never
*decide* whether a call is allowed.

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

*Developed as a Georgia Tech OMS Cybersecurity practicum project. AI assistants
were used for parts of the code, the harness, and the write-up; all design,
experiments, results, and conclusions are the author's own. See the paper's
disclosure appendix for details.*
