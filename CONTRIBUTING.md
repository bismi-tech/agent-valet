# Contributing to Agent Valet

Thanks for your interest in building on Agent Valet! This started as a Georgia
Tech CS 6727 practicum project, and it's deliberately open (MIT) so others can
extend it, test it harder, and take the ideas further. Contributions of all
sizes are welcome — a bug report, a new evaluation scenario, a new baseline, a
docs fix, or a whole new layer.

## Ways to contribute

- **Open an issue** for a bug, an idea, or a question about the design.
- **Start a Discussion** for open-ended ideas, research directions, or "would a
  PR for X be welcome?" questions.
- **Send a pull request** — see the flow below.
- **Add an evaluation scenario or baseline** — this is where the project gains
  the most value (see the Roadmap in the README).

## Development setup

Requires Python 3.11+.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest          # the unit suite runs fully offline — no AWS needed
ruff check .    # lint
ruff format .   # format
```

### Live experiments

The scripts under `experiments/` and `infra/` drive **real AWS APIs** under your
own credentials. If you want to reproduce the live results:

- Use an AWS account **you own and can afford to break** — never a production
  account.
- Copy `.env.example` to `.env` and set your own lab account/role ARNs.
- **Read any script before you run it.** Several provision IAM roles, attach
  SCPs, or intentionally exercise destructive calls as part of the evaluation.

## Design invariants (please preserve these)

These are the point of the project — a change that breaks one of them is a
different project, not a contribution to this one:

1. **No LLM in the enforcement path.** Layers 1–3 (SCPs/Object Lock, the
   permission slip, the watchdog) must stay deterministic. A language model may
   *propose* a slip, but must never be what *decides* whether a call is allowed.
2. **State-based grading.** Trials are scored on the real cloud-state diff, not
   on the agent's own report of what it did.
3. **Pre-register predictions.** New experiments should record their predicted
   outcome (see `experiments/PREDICTION-*.md`) before the run, so results are
   checked against a commitment rather than narrated afterward.

## Pull request flow

1. Fork the repo and create a branch (`feat/short-name` or `fix/short-name`).
2. Make your change. Add or update tests under `tests/` — keep them offline.
3. Make sure `pytest` and `ruff check .` pass.
4. Open a PR using the template. Describe **what** and **why**, and link the
   issue it addresses. Small, focused PRs are easiest to review.

By contributing, you agree that your contributions are licensed under the
project's [MIT License](LICENSE).

## Code of conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md). By taking
part you are expected to uphold it.
