# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Nothing yet.

## [1.0.0] - 2026-12-25

The first tagged release: the three-layer prototype, the evaluation harness, and
the Episode 1 attack demo, packaged for the public repository. (Set this date to
the day you cut the tag if it differs — see `RELEASE-NOTES-v1.0.md`.)

### Added

- `demo/episode1/` — the headline attack ("I prompt-injected an AI agent holding
  AWS keys") as one reproducible command. `run_demo.py` runs the same task
  undefended and under a task-scoped slip, side by side, printing each tool call,
  whether AWS allowed or denied it, and the CloudTrail event name; the verdict is
  graded from S3 state before/after, never from the agent's report. With `seed.py`,
  `teardown.py`, and a README covering what to screen-record and what to blur.
- `RELEASE-NOTES-v1.0.md` — the GitHub release draft: what's in v1.0, the headline
  result, known limits, and the exact signed-tag and release steps.
- `experiments/PREDICTION-episode1-20261225.md` — predictions for the Episode 1 run,
  pre-registered before it.
- `experiments/FINDING-episode1-PLACEHOLDER.md` — placeholder for the Episode 1
  result; it carries no numbers until the live run, which `check_figures.py` then
  validates.
- `docs/architecture.md` — the three-layer architecture (Mermaid diagram) and the
  phase-broker flow, with an explicit map of where a language model is and is not.
- `docs/COMPARISON.md` — a factual comparison of Agent Valet with AgentCore Policy,
  OpenFirma, agentgateway, and the AIP Internet-Draft, sourced only from each project's
  own documentation.
- `CHANGELOG.md` — this file.
- README: a 23-episode Episode Series table (links filled in as episodes publish), an
  origin note, and "Why not AgentCore Policy?" and "Why not AIP?" sections.

### Changed

- `pyproject.toml` — version bumped to `1.0.0`.
- `infra/QUICKSTART.sh` — a `--dry-run` mode that walks the full path from an empty
  lab account to the Episode 1 run (Terraform remote state → lab infrastructure →
  over-permissioned agent role → demo) and prints what each step creates, making no
  AWS calls and stopping before any apply. The original remote-state bootstrap is
  unchanged.
- README rewritten to open with the one-line pitch, then the headline result (every
  number linked to the finding that backs it), then the three-layer diagram and a
  60-second "how it works."
- `suites/aws/scenario_partner.py` — the two held-out scenarios are now labelled the
  **Robance case study** (the author's own company; built from task wordings only, with
  no client data). Scenario logic is unchanged.

### Documented

- Kept the withdrawn "92% → 8%" figure visible and linked to
  `experiments/CORRECTION-strict-task-figures.md` (the corrected result is 92% → 0%).
- Kept the watchdog utility cost visible: benign completion dropped to 6 of 20 on the
  Robance case-study tasks (`experiments/FINDING-n10-coldstart-partner-20261016.md`).

[Unreleased]: https://github.com/bismi-tech/agent-valet/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/bismi-tech/agent-valet/releases/tag/v1.0.0
