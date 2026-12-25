# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

Preparing the first tagged release (v1.0.0).

### Added

- `docs/architecture.md` — the three-layer architecture (Mermaid diagram) and the
  phase-broker flow, with an explicit map of where a language model is and is not.
- `docs/COMPARISON.md` — a factual comparison of Agent Valet with AgentCore Policy,
  OpenFirma, agentgateway, and the AIP Internet-Draft, sourced only from each project's
  own documentation.
- `CHANGELOG.md` — this file.
- README: a 23-episode Episode Series table (links filled in as episodes publish), an
  origin note, and "Why not AgentCore Policy?" and "Why not AIP?" sections.

### Changed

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

[Unreleased]: https://github.com/bismi-tech/agent-valet/commits/main
