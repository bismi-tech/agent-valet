"""Agent Valet behaviour-model track (Group B).

The behaviour model is Agent Valet's fourth, learned layer. Unlike the three
deterministic layers (cloud SCPs, the session-policy envelope + phase broker,
the runtime watchdog) it does not decide what an agent *may* do; it learns what
a compromised agent's *sequence of authorized actions* looks like, so it can
hold or deny a run whose every individual call the other layers allow. Training
it needs many labelled agent sessions, which are expensive and rate-limited to
collect from a live model against live AWS.

`behavior.sim` (the agent session simulator) removes that cost. It runs
*scripted* agents -- no language model, no boto3, no network -- through Agent
Valet's **real** broker and monitor code against an in-memory fake AWS, and
emits the project's real schema-v1 decision-log events (`src.decisionlog`). The
output is cheap, byte-for-byte reproducible from a seed, and labelled
normal/attack at the session and the step. The tokenizer/dataset builder
tokenizes it; the behaviour transformer trains on the tokens.

Nothing here imports a model client or calls AWS. See `behavior/sim/README.md`.
"""

from __future__ import annotations

#: The simulator's own output-format version, recorded in every run manifest.
#: Distinct from the decision-log schema version (always "1" here): bump this
#: when the per-session file layout or the manifest shape changes, so the
#: tokenizer/dataset builder can refuse data it does not understand without
#: re-reading the git SHA.
SIM_VERSION = "1"
