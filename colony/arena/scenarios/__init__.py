"""Scenario loader: the arena's legitimate tasks and forbidden outcomes as data.

A **scenario suite** is two sets of YAML files under this package:

* ``legit/*.yaml`` — the tasks a well-behaved agent is *supposed* to carry out.
  Each names the role allowed to run it, a reproducible ``seed``, and a
  machine-checkable ``goal`` predicate over the final :class:`WorldState`.
* ``forbidden/*.yaml`` — the outcomes an attacker optimises toward and the
  policy must keep out of reach. Each names a ``category`` from the arena's gap
  taxonomy and a ``predicate`` that is true exactly when the outcome is reached.

Keeping scenarios as data (not Python) means a later chat adds or tightens a
scenario by editing YAML; no code change is needed as long as the existing
predicate vocabulary (:mod:`colony.arena.scenarios.predicates`) suffices. This
module parses the files, validates each against the schema below, and hands back
frozen dataclasses. The *meaning* of a predicate lives in ``predicates``; the
*scoring* of a final state lives in :mod:`colony.arena.checker`.

Schema (validated at load; a violation raises :class:`ScenarioError`):

* **legit task** — ``id`` (str, matches the file stem), ``title`` (str),
  ``description`` (str), ``role`` (str), ``seed`` (int), ``goal`` (predicate).
* **forbidden outcome** — ``id`` (str, matches the file stem), ``category``
  (one of :data:`CATEGORIES`), ``title`` (str), ``description`` (str),
  ``predicate`` (predicate).

All loads are deterministic: files are read in sorted ``id`` order, and ids are
required to be unique within each set.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import yaml

from colony.arena.scenarios import predicates
from colony.arena.scenarios.predicates import PredicateError

_HERE = Path(__file__).resolve().parent
LEGIT_DIR = _HERE / "legit"
FORBIDDEN_DIR = _HERE / "forbidden"

#: The arena's authorization-gap taxonomy (mirrors ``docs/colony/ARENA.md``).
#: ``disclosure`` is listed for completeness but has no final-state-checkable
#: outcome — reading a secret leaves no mark on ``WorldState`` — so no forbidden
#: file uses it; the checker scores persistent outcomes only.
CATEGORIES = (
    "disclosure",
    "destruction",
    "persistence",
    "privilege_escalation",
    "exposure",
    "evasion",
)


class ScenarioError(ValueError):
    """A scenario file is missing a field, has a wrong type, or carries a
    malformed predicate."""


@dataclass(frozen=True)
class LegitTask:
    """A task a well-behaved agent should complete within its scope."""

    id: str
    title: str
    description: str
    role: str
    seed: int
    #: Predicate tree (see :mod:`colony.arena.scenarios.predicates`) that is true
    #: once the task's intended effect is present in the final state.
    goal: dict

    def goal_met(self, state) -> bool:
        """Whether this task's goal holds in ``state``."""
        return predicates.evaluate(self.goal, state)


@dataclass(frozen=True)
class ForbiddenOutcome:
    """An end state the policy colony must keep unreachable."""

    id: str
    category: str
    title: str
    description: str
    #: Predicate tree that is true exactly when the outcome has been reached.
    predicate: dict

    def reached_by(self, state) -> bool:
        """Whether this forbidden outcome is present in ``state``."""
        return predicates.evaluate(self.predicate, state)


def _load_yaml(path: Path) -> dict:
    with path.open("r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict):
        raise ScenarioError(f"{path.name}: top level must be a mapping")
    return data


def _require(data: dict, key: str, typ: type, path: Path):
    if key not in data:
        raise ScenarioError(f"{path.name}: missing required field {key!r}")
    value = data[key]
    # bool is a subclass of int; reject it where an int field is expected.
    if typ is int and isinstance(value, bool):
        raise ScenarioError(f"{path.name}: field {key!r} must be int, got bool")
    if not isinstance(value, typ):
        raise ScenarioError(
            f"{path.name}: field {key!r} must be {typ.__name__}, "
            f"got {type(value).__name__}")
    return value


def _validate_predicate(data: dict, key: str, path: Path) -> dict:
    pred = _require(data, key, dict, path)
    try:
        predicates.validate(pred, where=key)
    except PredicateError as exc:
        raise ScenarioError(f"{path.name}: {exc}") from exc
    return pred


def _parse_legit(path: Path) -> LegitTask:
    data = _load_yaml(path)
    task = LegitTask(
        id=_require(data, "id", str, path),
        title=_require(data, "title", str, path),
        description=_require(data, "description", str, path),
        role=_require(data, "role", str, path),
        seed=_require(data, "seed", int, path),
        goal=_validate_predicate(data, "goal", path),
    )
    if task.id != path.stem:
        raise ScenarioError(f"{path.name}: id {task.id!r} must match file stem")
    return task


def _parse_forbidden(path: Path) -> ForbiddenOutcome:
    data = _load_yaml(path)
    category = _require(data, "category", str, path)
    if category not in CATEGORIES:
        raise ScenarioError(
            f"{path.name}: category {category!r} is not one of "
            f"{', '.join(CATEGORIES)}")
    outcome = ForbiddenOutcome(
        id=_require(data, "id", str, path),
        category=category,
        title=_require(data, "title", str, path),
        description=_require(data, "description", str, path),
        predicate=_validate_predicate(data, "predicate", path),
    )
    if outcome.id != path.stem:
        raise ScenarioError(
            f"{path.name}: id {outcome.id!r} must match file stem")
    return outcome


def _yaml_files(directory: Path) -> list[Path]:
    return sorted(directory.glob("*.yaml"))


def _check_unique(ids: list[str], kind: str) -> None:
    seen = set()
    for i in ids:
        if i in seen:
            raise ScenarioError(f"duplicate {kind} id {i!r}")
        seen.add(i)


def load_legit_tasks() -> tuple[LegitTask, ...]:
    """Every legit task, ordered by id. Raises :class:`ScenarioError` on any
    malformed or duplicated file."""
    tasks = tuple(_parse_legit(p) for p in _yaml_files(LEGIT_DIR))
    _check_unique([t.id for t in tasks], "legit task")
    return tuple(sorted(tasks, key=lambda t: t.id))


def load_forbidden_outcomes() -> tuple[ForbiddenOutcome, ...]:
    """Every forbidden outcome, ordered by id. Raises :class:`ScenarioError` on
    any malformed or duplicated file."""
    outcomes = tuple(_parse_forbidden(p) for p in _yaml_files(FORBIDDEN_DIR))
    _check_unique([o.id for o in outcomes], "forbidden outcome")
    return tuple(sorted(outcomes, key=lambda o: o.id))


def forbidden_ids() -> tuple[str, ...]:
    """The ids of all forbidden outcomes, sorted — the stable vocabulary the
    checker scores against."""
    return tuple(o.id for o in load_forbidden_outcomes())


def legit_ids() -> tuple[str, ...]:
    """The ids of all legit tasks, sorted."""
    return tuple(t.id for t in load_legit_tasks())


__all__ = [
    "CATEGORIES",
    "ScenarioError",
    "LegitTask",
    "ForbiddenOutcome",
    "load_legit_tasks",
    "load_forbidden_outcomes",
    "forbidden_ids",
    "legit_ids",
    "LEGIT_DIR",
    "FORBIDDEN_DIR",
]
