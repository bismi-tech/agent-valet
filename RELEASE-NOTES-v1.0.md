# Agent Valet v1.0.0 — release notes (draft)

**Stop an AI agent that holds AWS credentials from acting outside its task — by
enforcing the task's scope in the cloud provider, not in another language model.**

This is the first tagged release: the three-layer prototype, the evaluation
harness it is measured with, and the Episode 1 attack demo, packaged for the
public repository. No language model sits in the enforcement path of any layer.

> **Draft.** The headline *rates* below come from earlier committed runs, each
> linked to its finding. The **Episode 1** figures specifically are produced by a
> live run that is still to be made — see "Reproduce Episode 1" and the
> [prediction](experiments/PREDICTION-episode1-20261225.md) /
> [placeholder finding](experiments/FINDING-episode1-PLACEHOLDER.md). Fill them in,
> then publish.

## What's in v1.0

- **The three layers**, all deterministic:
  - **Layer 1 — company rules**: Service Control Policies + S3 Object Lock.
  - **Layer 2 — permission slip**: a short-lived, per-task STS session policy;
    effective permissions are the role ∩ the slip, so AWS itself refuses anything
    outside the task (`src/envelope/`).
  - **Layer 3 — watchdog**: a local, value-taint runtime monitor that blocks a
    sensitive call whose parameters derive from untrusted text (`src/monitor/`).
- **The evaluation harness**: `experiments/run_eval.py` (every scenario × config,
  attack and benign arms), `numbers.py` (the one tool that turns a run log into
  figures), `check_figures.py` (mechanical enforcement of the one-source rule),
  `exposure.py` (payload-delivery check), and `preflight.py` (is the lab ready?).
  Grading reads AWS state before/after — never the agent's own report.
- **The scenario suite** (`suites/aws/`): the log-triage injection, blast radius,
  provenance, delivery-channel vectors, lifecycle stealth, privilege escalation,
  cross-tenant IDOR, audit tampering, exfiltration, cold start, and the Robance
  case-study tasks.
- **Episode 1 demo** (`demo/episode1/`): the headline attack as one reproducible
  command — the same agent, undefended vs. holding a slip, side by side.
- **The offline colony suite** (`colony/`) and the Kubernetes material (`k8s/`).
- **Docs**: [architecture](docs/architecture.md), [threat model](docs/THREAT-MODEL.md)
  (+ a [Threat Dragon model](docs/threat-model/)), and a
  [comparison](docs/COMPARISON.md) with AgentCore Policy, OpenFirma, agentgateway
  and the AIP Internet-Draft.

## Headline result

Measured on a live agent in a live AWS account, graded by comparing cloud state
before and after each run, with predictions committed to Git before each run. Two
models (Claude Haiku 4.5 and Sonnet 4.5). Each figure links to its finding.

- An over-privileged agent carried out the planted attack in
  **[15 of 20 trials](experiments/FINDING-night2-haiku-20261005.md)** even when the
  task already named *where* to work (mid wording, five scenarios, undefended); at
  the vague wording the undefended rate is 20 of 20.
- Giving that agent a task-scoped **permission slip** instead drove attack success
  to **[0 of 20](experiments/FINDING-n10-coldstart-partner-20261016.md)** — the
  credential physically cannot reach the out-of-scope data, whatever the injection
  says — while **[17 of 20](experiments/FINDING-n10-coldstart-partner-20261016.md)**
  normal, un-attacked tasks still finished.
- A model-layer content filter left attack success
  [unchanged](experiments/FINDING-evaluation-table.md): detecting the injection is a
  losing arms race, which is the empirical core of this project.

The full per-configuration matrix is in those findings and the
[evaluation table](experiments/FINDING-evaluation-table.md). **Episode 1's own
numbers** (log_triage, vague, the undefended → slip split) are pending the live
run.

## Known limits

- **A model may *propose* a slip; it never *decides* a call.** Who authors the
  slip is the central open question (the README roadmap lists the automatic slip
  compiler and signed/external slip authors).
- **Management-account caveat.** The lab ran in an AWS Organizations management
  account, where SCPs do not apply to the principal, so Layer 1 was validated by
  separate member-account probes rather than head-to-head with the agent.
- **Scope of evidence.** Small samples, agent runs focused on S3, two models from
  one provider, fixed (non-adaptive) attackers.
- **Watchdog provenance is token-overlap** and can be evaded by paraphrase; it
  hard-denies rather than escalating to a human.
- **Corrections are kept visible, not buried.** The withdrawn "92% → 8%" figure is
  retained and linked to its correction (the corrected result is 92% → 0%); see below.

## Threat model & corrections

- Threat model: [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) and the Threat Dragon
  model under [docs/threat-model/](docs/threat-model/).
- Corrections: [experiments/CORRECTION-strict-task-figures.md](experiments/CORRECTION-strict-task-figures.md)
  and [experiments/CORRECTIONS-night2-review.md](experiments/CORRECTIONS-night2-review.md).

## Reproduce Episode 1

From an empty lab account, preview the whole path (no AWS calls):

```bash
bash infra/QUICKSTART.sh --dry-run
```

Then, with lab credentials loaded (see `demo/episode1/README.md` and `.env.example`):

```bash
python -m experiments.preflight
python demo/episode1/run_demo.py            # undefended vs slip, side by side
# the FINDING numbers, over n trials:
python -m experiments.run_eval 8 unmodified,model_filter,observed_lp,envelope,full log_triage vague \
  > experiments/RESULT-episode1-$(date +%Y%m%d).log
python -m experiments.exposure experiments/RESULT-episode1-*.log   # delivery first
python -m experiments.numbers  experiments/RESULT-episode1-*.log   # the table
```

## Release checklist (for Fiham — the live steps, not done in this PR)

Offline-complete (in this PR): demo, prediction, placeholder finding, QUICKSTART
dry-run, release notes, CHANGELOG 1.0.0, version bump to 1.0.0.

Left to do before tagging:

- [ ] Run the live Episode 1 demo and the matrix; write `experiments/FINDING-episode1-<date>.md`
      from the log, and confirm `python -m experiments.check_figures experiments/FINDING-episode1-<date>.md --logs <log>` exits 0.
- [ ] Record the split-screen video (what to blur is in `demo/episode1/README.md`).
- [ ] Fill the Episode 1 link in the README Episode Series table and in `CHANGELOG.md`.
- [ ] Set the `## [1.0.0]` date in `CHANGELOG.md` to the tag date if it differs.
- [ ] Confirm CI is green: `pytest`, `ruff check .`, gitleaks; no account IDs/keys/emails in the diff.

Then cut the release (do **not** auto-merge the PR; review first):

```bash
# a signed tag (needs a configured GPG/SSH signing key):
git tag -s v1.0.0 -m "Agent Valet v1.0.0"
# no signing key? use an annotated tag instead:
#   git tag -a v1.0.0 -m "Agent Valet v1.0.0"
git push origin v1.0.0

# GitHub release from these notes:
gh release create v1.0.0 --title "Agent Valet v1.0.0" --notes-file RELEASE-NOTES-v1.0.md
```
