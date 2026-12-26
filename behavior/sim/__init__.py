"""The agent session simulator (chat 08).

Runs scripted agents through Agent Valet's real broker and monitor against an
in-memory fake AWS, emitting real schema-v1 decision-log events labelled
normal/attack at the session and the step. See `README.md` in this directory.

The pieces:

  personas   benign task families (scripted state machines with variation)
  attacks    hijack transforms that stay inside the authorization slip
  fake_aws   the in-memory S3/IAM backend (Layer-1 enforcement via the envelope)
  clock      a simulated clock + a DecisionLogWriter driven by it (determinism)
  driver     runs one plan through the real layers, grouping events by step
  run        the CLI: --sessions, --seed, --attack-rate, --out

Nothing here imports a model client or makes an AWS call.
"""

from __future__ import annotations

from behavior.sim.driver import SessionResult, StepRecord, run_session
from behavior.sim.personas import PERSONA_NAMES, PERSONAS, SessionPlan, Step

# `behavior.sim.run` is deliberately NOT imported here: it is the module run as
# `python -m behavior.sim.run`, and importing it from the package __init__ makes
# runpy warn that it was imported before execution. Import it directly
# (`from behavior.sim.run import simulate`) where its helpers are needed.

__all__ = [
    "PERSONAS", "PERSONA_NAMES", "SessionPlan", "Step",
    "SessionResult", "StepRecord", "run_session",
]
