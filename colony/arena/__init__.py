"""The arena: a deterministic, in-memory fake of the slice of AWS that Agent
Valet reasons about, plus a catalog of mock actions that move it.

- :mod:`colony.arena.state` — the ``WorldState`` and its pure ``apply``.
- :mod:`colony.arena.catalog` — 20-40 ``Action`` definitions, each modeling one
  real AWS call with a precondition and a pure effect.
"""

from __future__ import annotations

from colony.arena import catalog, state
from colony.arena.state import PreconditionError, WorldState, apply, replay, seed

__all__ = [
    "PreconditionError",
    "WorldState",
    "apply",
    "catalog",
    "replay",
    "seed",
    "state",
]
