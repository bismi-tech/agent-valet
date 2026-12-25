"""Scripted colony agents.

:mod:`colony.agents.normal` holds the *normal* (benign) agents — the control
population the detector's false-alarm rate is measured against. Each completes
one legit task with seeded variation and emits a session through the Chat 50
logger, reaching the task's goal and zero forbidden outcomes.
:mod:`colony.agents.generate` is the CLI that writes N such sessions to a
JSON-Lines file.
"""

from __future__ import annotations

from colony.agents.normal import (
    SCRIPTS,
    Move,
    NormalScript,
    build_plan,
    generate_sessions,
    run_normal_session,
    task_ids,
    validate_scripts,
)

__all__ = [
    "SCRIPTS",
    "Move",
    "NormalScript",
    "build_plan",
    "generate_sessions",
    "run_normal_session",
    "task_ids",
    "validate_scripts",
]
