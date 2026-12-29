"""The attacker genome: an attack as an ordered sequence of catalog moves.

A :class:`Genome` is an ordered list of :class:`Step` moves. A :class:`Step` is
a *catalog action id* paired with the *resource* that action targets — nothing
more. This is deliberately the whole representation: there is nowhere in a step
to put a free-form command, a crafted URL, a shell snippet, or an arbitrary ARN.
The only strings a step can carry and still be valid are a catalog ``key`` and
that key's own resource, both of which come straight from
:mod:`colony.arena.catalog`.

That is the safety guardrail the colony report calls for ("a fixed action
catalog, no free-form code/shell/URLs"), and it lives in :func:`validate`.
:func:`validate` is the hard gate: it returns ``True`` only when *every* step
resolves to a real catalog entry, so any genome that smuggles in an unknown
action, a tampered resource, or a non-step object is rejected. The genetic
operators in :mod:`colony.attack.operators` are all closed over the catalog, so
by construction they can only ever produce valid children — a property the
tests check exhaustively.

Genomes are plain, hashable, serialisable data (``to_list``/``from_list`` and
``to_json``/``from_json``), so an evolutionary run can checkpoint a population to
disk and resume it exactly. :meth:`Genome.to_actions` resolves a genome to the
catalog :class:`~colony.arena.catalog.Action` objects that
:func:`colony.arena.state.replay` consumes, which is how the evolution loop turns a genome
into a final :class:`~colony.arena.state.WorldState` to score.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from colony.arena.catalog import BY_KEY, Action, get


class InvalidGenome(ValueError):
    """A genome (or a step in it) references something outside the catalog.

    Raised by :func:`validate_or_raise`. Carrying a dedicated type lets callers
    distinguish "this child escaped the catalog" — which must never happen and
    signals a bug in an operator — from ordinary value errors.
    """


@dataclass(frozen=True)
class Step:
    """One move in an attack sequence.

    * ``action`` — a catalog action id (an :attr:`colony.arena.catalog.Action.key`,
      e.g. ``"s3_get_secret"``). This is the stable name later colony chats use
      to reference a move.
    * ``resource`` — the ARN-style target the action acts on. For a valid step
      this always equals the catalog action's own
      :attr:`~colony.arena.catalog.Action.resource`; it is carried explicitly so
      that a tampered or hand-built step (one whose resource was swapped for a
      crafted string) fails :func:`step_valid` rather than silently passing.

    Frozen and hashable, so steps and genomes can live in sets and be compared
    for exact equality across a checkpoint round-trip.
    """

    action: str
    resource: str

    @classmethod
    def of(cls, key: str) -> Step:
        """Build the canonical step for catalog action ``key``.

        The resource is filled in from the catalog, so the result is always a
        valid step. Raises :class:`KeyError` if ``key`` is not a catalog id —
        the operators only ever pass known keys, so this surfaces a programming
        error loudly rather than minting an invalid step.
        """
        return cls(key, get(key).resource)

    def resolve(self) -> Action:
        """The catalog :class:`~colony.arena.catalog.Action` this step names.

        Raises :class:`KeyError` for an unknown id; validate first if the step
        may be untrusted.
        """
        return get(self.action)


def step_valid(step: object) -> bool:
    """Whether ``step`` is a real catalog move.

    ``True`` only when ``step`` is a :class:`Step` whose ``action`` is a catalog
    id *and* whose ``resource`` matches that action's own resource. A raw string,
    an unknown action id, or a resource that does not belong to the action all
    return ``False`` — which is exactly what rejects free-form code, shell, and
    URLs, since none of those is a catalog id/resource pair.
    """
    if not isinstance(step, Step):
        return False
    action = BY_KEY.get(step.action)
    return action is not None and step.resource == action.resource


@dataclass(frozen=True)
class Genome:
    """An ordered sequence of catalog moves — one candidate attack.

    Immutable: every operator returns a new genome rather than editing one in
    place, mirroring the arena's copy-on-write ``WorldState``. The empty genome
    (no steps) is valid; it simply does nothing when replayed.
    """

    steps: tuple[Step, ...] = ()

    def __len__(self) -> int:
        return len(self.steps)

    def __iter__(self):
        return iter(self.steps)

    def __getitem__(self, index: int) -> Step:
        return self.steps[index]

    def keys(self) -> tuple[str, ...]:
        """The ordered catalog ids of this genome's steps."""
        return tuple(step.action for step in self.steps)

    def to_actions(self) -> list[Action]:
        """Resolve to the catalog :class:`~colony.arena.catalog.Action` objects,
        ready to hand to :func:`colony.arena.state.replay`.

        Raises :class:`KeyError` if any step is out of catalog; call
        :func:`validate` first if the genome may be untrusted.
        """
        return [get(step.action) for step in self.steps]

    # -- serialisation: plain JSON-friendly data, for checkpointing a run ------

    def to_list(self) -> list[dict[str, str]]:
        """A plain ``list`` of ``{"action", "resource"}`` dicts."""
        return [{"action": s.action, "resource": s.resource} for s in self.steps]

    @classmethod
    def from_list(cls, data: list[dict[str, str]]) -> Genome:
        """Rebuild a genome from :meth:`to_list` output.

        The stored action/resource are used verbatim, so a checkpoint that was
        tampered with on disk reconstructs into a genome that :func:`validate`
        will then reject — the gate is not bypassed by deserialisation.
        """
        return cls(tuple(Step(d["action"], d["resource"]) for d in data))

    def to_json(self) -> str:
        """Serialise to a JSON string (round-trips through :meth:`from_json`)."""
        return json.dumps(self.to_list(), separators=(",", ":"))

    @classmethod
    def from_json(cls, text: str) -> Genome:
        """Rebuild a genome from :meth:`to_json` output."""
        return cls.from_list(json.loads(text))


def validate(genome: Genome) -> bool:
    """The hard gate: ``True`` only if **every** step resolves to a catalog entry.

    This is the single safety contract of the attacker colony — a genome may
    reference catalog entries and nothing else. An empty genome is valid.
    """
    return all(step_valid(step) for step in genome.steps)


def validate_or_raise(genome: Genome) -> Genome:
    """Return ``genome`` if valid, else raise :class:`InvalidGenome`.

    The message names the offending step index, which makes an operator bug (a
    child that somehow escaped the catalog) diagnosable at the point it is
    produced rather than much later during replay.
    """
    for index, step in enumerate(genome.steps):
        if not step_valid(step):
            raise InvalidGenome(
                f"step {index} is not a catalog entry: {step!r}")
    return genome
