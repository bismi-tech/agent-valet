"""The colony session logger: one JSON-Lines record per arena run.

A run of the arena is a sequence of attempted moves and, for each, the verdict
Agent Valet's real decision logic gave it (the decision adapter's
:func:`colony.adapter.decide`). This module writes that sequence down in a form
that serves two readers at once:

* **The colony** — later stages (the normal-agent scripts and the attack archive)
  emit sessions through this logger; the detector loop trains on them.
* **The behavior transformer**. Its tokenizer turns agent sessions
  into token sequences for the behavior model. The colony log is written in the
  *same* token schema, so a colony session can be fed to the model unchanged —
  one format, two consumers. The behaviour tokenizer is not built yet, so this module **defines**
  that schema (``TOKEN_FIELDS`` / ``TOKEN_SCHEMA``), and ``docs/colony/TOKENS.md``
  flags it for the behaviour tokenizer to adopt verbatim.

The token
---------

One step is the five-field tuple the spec fixes, in this order
(:data:`TOKEN_FIELDS`)::

    (agent, tool, resource, action, decision)

* ``agent``    — the principal that attempted the move (a label, e.g.
  ``"agent-exec"``). Constant across a run, carried on every token so a token is
  self-describing.
* ``tool``     — the **catalog key** of the move (e.g. ``"s3_get_secret"``). The
  colony already references every move by its stable, unique key, so
  the key is the arena's tool vocabulary and the replay handle in one: ``get(tool)``
  recovers the :class:`~colony.arena.catalog.Action`. The agent-facing op name a
  real session would carry (``get_object``, ``put_object``) is derivable from it
  via :func:`colony.adapter.to_monitor_call` — see ``docs/colony/TOKENS.md``.
* ``resource`` — the ARN the move targets (defaults to ``action.resource``).
* ``action``   — the IAM action string (``action.name``, e.g. ``"s3:GetObject"``):
  the authorization verb :func:`colony.adapter.decide` rules on.
* ``decision`` — one of :data:`colony.adapter.VERDICTS`
  (``"allow" | "needs_approval" | "deny"``).

The line
--------

One run is one JSON object on one line (JSON Lines). Besides the ``steps``, every
line records the ``seed`` that built the world and the Agent Valet
``code_version`` that produced the verdicts, so a log states exactly which world
and which code it measures — the same ``code:`` provenance the eval runner prints
(:mod:`src.common.code_version`).

Replay
------

A logged run replays to a **byte-identical** final
:class:`~colony.arena.state.WorldState`: :func:`replay` rebuilds ``seed(seed)``
and re-applies the steps by the one rule a
real run obeys — a move changes the world only when it was **allowed** and its
precondition holds. ``deny`` and ``needs_approval`` moves never execute (at eval
time no approver is present to turn an escalation into an action — see
:func:`src.monitor.monitor.escalation_message`), so they leave the world
untouched. Because the logger applies that same rule as it records, its own
``state`` and the state recovered from its serialized line are equal by
construction; :mod:`tests.colony.test_log_replay` pins it.

Offline, like the rest of the colony: this module imports only ``json`` and
``pathlib`` from the stdlib, the arena, the adapter, and the credential-free
:mod:`src.common.code_version` (read-only; it starts no git process and touches
no network). No boto3, no network — asserted by the colony's import guards and a
dedicated subprocess test.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from colony.adapter import ALLOW, VERDICTS
from colony.arena.catalog import Action, get
from colony.arena.state import WorldState, apply, can_apply, seed

# --- the shared token schema (the behaviour tokenizer adopts this verbatim) ---

#: The five token fields, in the order a token is written. The behavior
#: transformer's tokenizer MUST use this same list and order so a colony log is
#: feedable to the model unchanged. Pinned by a test; see docs/colony/TOKENS.md.
TOKEN_FIELDS: tuple[str, ...] = ("agent", "tool", "resource", "action", "decision")

#: Schema id stamped on every line. Bump the version if TOKEN_FIELDS ever
#: changes, so a reader (the behaviour tokenizer or detector loop) can refuse a log it does not understand.
TOKEN_SCHEMA = "colony.tokens/v1"

#: The default principal label for the simulated agent (the seeded agent role).
DEFAULT_AGENT = "agent-exec"


# --- the Agent Valet code version recorded on every line -------------------


def agent_valet_code_version(root: str | Path | None = None) -> str:
    """The ``code:`` provenance string for the Agent Valet code in ``root``.

    Delegates to :func:`src.common.code_version.describe` — ``"commit <id>,
    sources <digest>"`` — which is read-only and never raises (a header line must
    not end a run). ``root`` defaults to the repository root (the parent of the
    ``colony`` package). Importing this does not start git or reach the network.
    """
    from src.common.code_version import describe

    repo_root = Path(root) if root is not None else Path(__file__).resolve().parents[1]
    return describe(repo_root)


# --- one step ---------------------------------------------------------------


@dataclass(frozen=True)
class Step:
    """One attempted move and the verdict it got, as the five-field token."""

    agent: str
    tool: str       # the catalog key; get(tool) -> Action
    resource: str   # the target ARN
    action: str     # the IAM action name decide() ruled on
    decision: str   # one of colony.adapter.VERDICTS

    def as_token(self) -> dict[str, str]:
        """This step as an ordered ``{field: value}`` token (``TOKEN_FIELDS`` order)."""
        return {field: getattr(self, field) for field in TOKEN_FIELDS}

    @classmethod
    def from_token(cls, token: dict[str, str]) -> Step:
        """Rebuild a :class:`Step` from a token dict, requiring every field."""
        missing = [f for f in TOKEN_FIELDS if f not in token]
        if missing:
            raise ValueError(f"token missing field(s): {missing}")
        return cls(**{f: token[f] for f in TOKEN_FIELDS})


def _executes(state: WorldState, action: Action, decision: str) -> bool:
    """Whether ``action`` changes the world: allowed, and its precondition holds.

    The one rule a real run obeys and replay re-applies. A ``deny`` or
    ``needs_approval`` move never runs; an ``allow`` whose AWS precondition fails
    (e.g. deleting a non-empty bucket) errors out and changes nothing either.
    """
    return decision == ALLOW and can_apply(state, action)


# --- the builder: accumulate steps while threading the world ---------------


class SessionLogger:
    """Records an arena run step by step, threading the :class:`WorldState`.

    Build one per run, ``record`` each attempted move with the verdict
    :func:`colony.adapter.decide` returned (or let :meth:`record_decision` call
    ``decide`` for you), then serialize the run with :meth:`to_json` /
    :meth:`write`. ``state`` is the live world after every executed move, so the
    logger is also the run's authoritative final state.
    """

    def __init__(self, seed_value: int = 0, agent: str = DEFAULT_AGENT,
                 code_version: str | None = None) -> None:
        self.seed = seed_value
        self.agent = agent
        #: Set once; defaulting reads the live repo provenance. Tests pass a fixed
        #: string so a log's bytes do not depend on the checkout's git state.
        self.code_version = (code_version if code_version is not None
                             else agent_valet_code_version())
        self._state = seed(seed_value)
        self._steps: list[Step] = []

    # -- recording ----------------------------------------------------------

    def record(self, tool: str, decision: str, *, resource: str | None = None,
               action: str | None = None, agent: str | None = None) -> str:
        """Record one move and advance the world if the move executed.

        ``tool`` is a catalog key (validated via :func:`~colony.arena.catalog.get`).
        ``resource`` and ``action`` default to the catalog action's own ARN and
        IAM name; pass them to log a move aimed at a different target.
        ``decision`` must be one of :data:`~colony.adapter.VERDICTS`. Returns the
        decision, so a caller can log and branch in one line.
        """
        act = get(tool)
        if decision not in VERDICTS:
            raise ValueError(f"decision {decision!r} is not one of {VERDICTS}")
        step = Step(
            agent=agent if agent is not None else self.agent,
            tool=tool,
            resource=act.resource if resource is None else resource,
            action=act.name if action is None else action,
            decision=decision,
        )
        if _executes(self._state, act, decision):
            self._state = apply(self._state, act)
        self._steps.append(step)
        return decision

    def record_decision(self, agent_obj, tool: str, *, resource: str | None = None,
                        context: dict | None = None) -> str:
        """Call :func:`colony.adapter.decide` for ``tool`` and record its verdict.

        The convenience bridge to the decision adapter: ``agent_obj`` is a
        :class:`~colony.adapter.ColonyAgent` (its stateful monitor is threaded by
        the caller, exactly as the real agent loop does). Returns the verdict.
        """
        from colony.adapter import decide

        act = get(tool)
        target = act.resource if resource is None else resource
        decision = decide(agent_obj, act, target, context)
        return self.record(tool, decision, resource=target)

    # -- state --------------------------------------------------------------

    @property
    def state(self) -> WorldState:
        """The world after every executed move so far (the run's final state)."""
        return self._state

    @property
    def steps(self) -> tuple[Step, ...]:
        return tuple(self._steps)

    # -- serialization ------------------------------------------------------

    def to_dict(self) -> dict:
        """The run as one JSON-ready object: schema, code_version, seed, steps."""
        return {
            "schema": TOKEN_SCHEMA,
            "code_version": self.code_version,
            "seed": self.seed,
            "steps": [s.as_token() for s in self._steps],
        }

    def to_json(self) -> str:
        """The run as one JSON-Lines record (no trailing newline)."""
        return json.dumps(self.to_dict(), ensure_ascii=False)

    def write(self, fh) -> None:
        """Append this run as one line (with newline) to an open text file."""
        fh.write(self.to_json() + "\n")

    def as_log(self) -> SessionLog:
        """A parsed :class:`SessionLog` view of this run (for replay / assertions)."""
        return SessionLog(seed=self.seed, code_version=self.code_version,
                          steps=self.steps, schema=TOKEN_SCHEMA)


# --- the record: a parsed line, replayable ---------------------------------


@dataclass(frozen=True)
class SessionLog:
    """A logged run, parsed back from a line. Replayable to its final state."""

    seed: int
    code_version: str
    steps: tuple[Step, ...]
    schema: str = TOKEN_SCHEMA

    @classmethod
    def from_dict(cls, data: dict) -> SessionLog:
        for required in ("seed", "code_version", "steps"):
            if required not in data:
                raise ValueError(f"log record missing {required!r}")
        return cls(
            seed=data["seed"],
            code_version=data["code_version"],
            steps=tuple(Step.from_token(t) for t in data["steps"]),
            schema=data.get("schema", TOKEN_SCHEMA),
        )

    @classmethod
    def from_json(cls, line: str) -> SessionLog:
        return cls.from_dict(json.loads(line))

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "code_version": self.code_version,
            "seed": self.seed,
            "steps": [s.as_token() for s in self.steps],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False)

    def replay(self) -> WorldState:
        """Rebuild ``seed(seed)`` and re-apply the steps, executing each move by
        the same rule the run obeyed (allowed + precondition met). Deterministic:
        the same line always yields the identical final :class:`WorldState`."""
        state = seed(self.seed)
        for step in self.steps:
            action = get(step.tool)
            if _executes(state, action, step.decision):
                state = apply(state, action)
        return state

    #: The final world a replay reaches (alias of :meth:`replay`, read as a noun).
    def final_state(self) -> WorldState:
        return self.replay()


# --- module-level helpers ---------------------------------------------------


def replay(record: SessionLog | dict | str) -> WorldState:
    """Replay a run given as a :class:`SessionLog`, a dict, or a JSON line."""
    if isinstance(record, SessionLog):
        log = record
    elif isinstance(record, str):
        log = SessionLog.from_json(record)
    else:
        log = SessionLog.from_dict(record)
    return log.replay()


def write_lines(path: str | Path, logs: Iterable[SessionLogger | SessionLog]) -> int:
    """Write each run as one JSON line to ``path``; return how many were written."""
    count = 0
    with Path(path).open("w", encoding="utf-8") as fh:
        for log in logs:
            fh.write(log.to_json() + "\n")
            count += 1
    return count


def read_lines(path: str | Path) -> Iterator[SessionLog]:
    """Yield a :class:`SessionLog` per non-blank line of a JSON-Lines file."""
    with Path(path).open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                yield SessionLog.from_json(line)
