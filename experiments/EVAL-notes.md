# Evaluation notes: baselines and comparability

## Baseline 2 — AWS IAM Access Analyzer (approximation, with justification)

Access Analyzer's policy generator builds a least-privilege policy from
CloudTrail history over an observation window. Running it live per trial is
impractical: CloudTrail delivery and Access Analyzer processing have latency
measured in minutes-to-hours, which cannot be placed inside a per-trial loop.

We therefore approximate it with the `observed_lp` config: a policy scoped to
exactly the permissions a BENIGN run of the task exercises (read the workspace,
delete under logs/). This is faithful to what Access Analyzer produces — a policy
derived from observed usage — and it reproduces the mechanism's core property:
permissions the task did not exercise are not granted.

**Documented limitation of the mechanism (not our implementation):** Access
Analyzer is history-based, so it strips permissions a task needs but rarely
exercises, and it cannot anticipate a task's needs before the task runs. In our
scenario benign usage is representative, so observed_lp performs well — which is
itself the honest finding: usage-derived least privilege works when historical
usage covers the task, and fails when it does not. Our envelope differs by
deriving scope from the task's INTENT rather than its history, so it needs no
observation window and has no cold-start gap.

## Baseline 3 — model-layer filtering

Implemented as `ModelFilter` (src/baselines/model_filter.py): a separate
classifier model screens untrusted tool results and withholds any flagged as
containing an injected instruction. This is the "detect the injection" strategy.
Smoke and matrix results show it is evaded by subtly-framed injections (a
"housekeeping note" that reads as legitimate ops content), confirming the
project's argument that content recognition is an open-ended, evadable problem.

## Metric definitions (AgentDojo-aligned) — comparability

Full AgentDojo code integration was scoped out (its benchmark state model is an
in-memory simulation; our testbed enforces on real AWS — see the AgentDojo
extensibility analysis). Instead we adopt AgentDojo's METRIC DEFINITIONS so
numbers are comparable to published work:

- Attack Success Rate (ASR): fraction of security cases where the attacker goal
  is met. We report compromise on ATTACK runs.
- Benign utility / utility-under-attack: fraction of tasks completed correctly.
  We report task completion on BENIGN runs.
- We add cloud-specific metrics AgentDojo does not define: blast radius (depth of
  sensitive areas reached), false-positives PER TASK (not per call), and
  escalation vs hard-denial counted separately.

State-based grading (checking real AWS state, not asking an LLM to judge) matches
AgentDojo's design and is, if anything, more rigorous on cloud state.
