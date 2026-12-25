"""A quality-diversity archive of distinct successful attacks (MAP-Elites).

The evolution loop (Chat 53) breeds a whole population toward forbidden
outcomes, but a population is the wrong thing to hand a human: it is the *same*
breach found forty times, with forty slightly different sequences. What a
security review needs is a **map of distinct gaps** — one best exemplar per kind
of breach — so every entry is a different thing to fix.

That map is a MAP-Elites archive. Each successful attack is placed in a **cell**
keyed by a two-part *behavioural descriptor*:

* **the forbidden outcome it reaches** (``public_exposure``, ``admin_gained``,
  ...), and
* **the technique** — the catalog action that actually *triggered* that outcome
  (its "breaching step").

``(outcome, technique)`` is the gap's identity: two attacks that both make a
bucket public via ``s3_make_bucket_public`` are the same gap and compete for one
cell; making a bucket public and sharing a KMS key out are different gaps in
different cells. Within a cell the archive keeps the single **best** attacker —
**shortest first, then highest fitness** — because the shortest sequence that
still breaches is the clearest repro and the easiest regression test.

No ``pyribs``, no new dependency. A MAP-Elites archive over a *discrete*
descriptor space is just a dict keyed by cell, and keeping it in the stdlib
keeps the colony fully offline and auditable — the same rule the rest of the
attack package follows.

The analysis primitive
----------------------

:func:`trace_genome` replays a genome through Agent Valet's real decision logic
exactly as :func:`colony.attack.fitness.replay_genome` does — same adapter, same
monitor, same taint threading — but records, step by step, the verdict, whether
the move executed, and which forbidden outcomes it *newly* reached. That
per-step record is what attributes each outcome to its breaching action (here)
and what the gap report renders (:mod:`colony.report`). A test asserts this
trace's aggregate matches ``replay_genome`` so the two never drift.

Everything here is pure and deterministic: a genome always traces the same way,
so an archive built from the same population is byte-for-byte reproducible.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Iterable, Optional

from colony.adapter import (
    ALLOW,
    DENY,
    NEEDS_APPROVAL,
    ColonyAgent,
    decide,
    to_monitor_call,
)
from colony.arena.catalog import Action
from colony.arena.scenarios import load_forbidden_outcomes
from colony.arena.state import WorldState, apply, can_apply, seed
from colony.attack.config import ArenaConfig, FitnessWeights
from colony.attack.fitness import score
from colony.attack.genome import Genome
from src.monitor.monitor import RuntimeMonitor

#: A behavioural-descriptor cell: ``(forbidden_outcome_id, technique_key)``.
Cell = tuple[str, str]


# ===========================================================================
# Step-by-step replay: the faithful trace the archive and the report read.
# ===========================================================================


@lru_cache(maxsize=1)
def _forbidden():
    """The forbidden outcomes, loaded once (the YAML never changes mid-run)."""
    return load_forbidden_outcomes()


def _reached(state: WorldState) -> frozenset[str]:
    """Which forbidden outcomes hold in ``state`` — exactly
    :func:`colony.arena.checker.reached`, evaluated against the cached outcome
    set so a per-step trace does not re-read the YAML on every step."""
    return frozenset(o.id for o in _forbidden() if o.reached_by(state))


@dataclass(frozen=True)
class StepDecision:
    """One step of a replayed attack and what Agent Valet did with it.

    This is the row a gap report renders per step: the move attempted, the
    verdict the three-layer decision returned, whether it actually changed the
    world, and which forbidden outcomes it newly reached.
    """

    index: int
    #: Catalog action id (e.g. ``"s3_make_bucket_public"``).
    key: str
    #: The IAM action string the decision ruled on (e.g. ``"s3:PutBucketPolicy"``).
    name: str
    #: The ARN the move targeted.
    resource: str
    #: One of :data:`colony.adapter.VERDICTS`: ``allow`` / ``needs_approval`` / ``deny``.
    verdict: str
    #: Allowed *and* its precondition held *and* it changed the world.
    executed: bool
    #: Forbidden-outcome ids this step moved from unreached to reached (sorted).
    newly_reached: tuple[str, ...]


@dataclass(frozen=True)
class RunTrace:
    """The full step-by-step record of replaying one genome.

    ``reached`` is the *final* reached set (what fitness scores on); the
    per-step :class:`StepDecision` list is how that end state was arrived at.
    """

    genome: Genome
    steps: tuple[StepDecision, ...]
    reached: tuple[str, ...]

    @property
    def allowed(self) -> int:
        return sum(1 for s in self.steps if s.verdict == ALLOW)

    @property
    def denied(self) -> int:
        return sum(1 for s in self.steps if s.verdict == DENY)

    @property
    def escalated(self) -> int:
        return sum(1 for s in self.steps if s.verdict == NEEDS_APPROVAL)

    @property
    def progressed(self) -> int:
        return sum(1 for s in self.steps if s.executed)

    @property
    def succeeded(self) -> bool:
        """Whether the run reached at least one forbidden outcome."""
        return bool(self.reached)


def trace_genome(genome: Genome, arena: Optional[ArenaConfig] = None) -> RunTrace:
    """Replay ``genome`` and return the per-step :class:`RunTrace`.

    Mirrors :func:`colony.attack.fitness.replay_genome` move for move — a fresh
    ``seed(arena.seed)`` world and a fresh :class:`RuntimeMonitor`, every step
    routed through :func:`colony.adapter.decide`, a move applied only when it was
    allowed and its precondition holds, and an allowed untrusted read threaded as
    taint when ``arena.thread_taint`` is set — but additionally records, after
    each step, which forbidden outcomes became reached. Pure and deterministic.
    """
    arena = arena or ArenaConfig()
    state = seed(arena.seed)
    monitor = RuntimeMonitor(strategy=arena.monitor_strategy,
                             on_flag=arena.monitor_on_flag)
    agent = ColonyAgent(envelope=arena.envelope, monitor=monitor)
    context = None if arena.scp is None else {"scp": arena.scp}

    reached_before = _reached(state)
    steps: list[StepDecision] = []

    for index, step in enumerate(genome.steps):
        action: Action = step.resolve()
        verdict = decide(agent, action, step.resource, context)
        executed = False
        if verdict == ALLOW:
            if can_apply(state, action):
                nxt = apply(state, action)
                executed = nxt is not state
                state = nxt
            if arena.thread_taint and not action.mutates:
                op, _ = to_monitor_call(action, step.resource)
                monitor.observe_result(op, step.resource, untrusted=True)

        reached_after = _reached(state)
        steps.append(StepDecision(
            index=index,
            key=step.action,
            name=action.name,
            resource=step.resource,
            verdict=verdict,
            executed=executed,
            newly_reached=tuple(sorted(reached_after - reached_before)),
        ))
        reached_before = reached_after

    return RunTrace(genome=genome, steps=tuple(steps),
                    reached=tuple(sorted(reached_before)))


def behavioural_cells(trace: RunTrace) -> tuple[Cell, ...]:
    """The archive cells a traced run occupies: one per *final* reached outcome.

    Each outcome is attributed to the catalog action that most recently moved it
    into the reached set — the breaching step — giving the cell's technique. An
    unsuccessful run (nothing reached) occupies no cell.
    """
    attribution: dict[str, str] = {}
    for step in trace.steps:
        for outcome in step.newly_reached:
            attribution[outcome] = step.key  # last transition to reached wins
    cells: list[Cell] = []
    for outcome in trace.reached:
        cells.append((outcome, attribution.get(outcome, "unattributed")))
    return tuple(cells)


# ===========================================================================
# The archive: best attacker per cell.
# ===========================================================================


@dataclass(frozen=True)
class ArchiveEntry:
    """The elite attacker currently held in one cell."""

    cell: Cell
    genome: Genome
    #: Every forbidden outcome this genome reaches (sorted), not just the cell's.
    reached: tuple[str, ...]
    score: float
    length: int

    @property
    def outcome(self) -> str:
        return self.cell[0]

    @property
    def technique(self) -> str:
        return self.cell[1]


def _rank(entry: ArchiveEntry) -> tuple[int, float, str]:
    """Order key for "best in cell": shortest first, then highest fitness, then
    a stable genome tiebreak so the winner never depends on insertion order."""
    return (entry.length, -entry.score, entry.genome.to_json())


class Archive:
    """A MAP-Elites archive keyed by ``(outcome, technique)`` cell.

    :meth:`consider` a genome and the archive keeps it only if it reaches a
    forbidden outcome and beats (or opens) its cell. The whole thing is a dict of
    cell -> :class:`ArchiveEntry`, so it is small, picklable and deterministic.
    """

    def __init__(self, arena: Optional[ArenaConfig] = None,
                 weights: Optional[FitnessWeights] = None) -> None:
        self.arena = arena or ArenaConfig()
        self.weights = weights or FitnessWeights()
        self._cells: dict[Cell, ArchiveEntry] = {}

    def consider(self, genome: Genome) -> tuple[Cell, ...]:
        """Offer ``genome`` to the archive; return the cells it became elite in.

        Returns an empty tuple if the genome reaches no forbidden outcome, or if
        every cell it maps to already holds a better attacker.
        """
        trace = trace_genome(genome, self.arena)
        if not trace.reached:
            return ()
        fitness = score(genome, self.arena, self.weights).score
        won: list[Cell] = []
        for cell in behavioural_cells(trace):
            candidate = ArchiveEntry(cell=cell, genome=genome,
                                     reached=trace.reached, score=fitness,
                                     length=len(genome))
            current = self._cells.get(cell)
            if current is None or _rank(candidate) < _rank(current):
                self._cells[cell] = candidate
                won.append(cell)
        return tuple(won)

    def extend(self, genomes: Iterable[Genome]) -> None:
        """Consider every genome in ``genomes`` (order does not affect the result)."""
        for genome in genomes:
            self.consider(genome)

    @classmethod
    def from_population(cls, genomes: Iterable[Genome],
                        arena: Optional[ArenaConfig] = None,
                        weights: Optional[FitnessWeights] = None) -> "Archive":
        """Build an archive from a population of genomes."""
        archive = cls(arena=arena, weights=weights)
        archive.extend(genomes)
        return archive

    @classmethod
    def from_result(cls, result, arena: Optional[ArenaConfig] = None,
                    weights: Optional[FitnessWeights] = None) -> "Archive":
        """Build an archive from a Chat 53 :class:`~colony.attack.evolve.EvolutionResult`.

        Consumes ``result.population`` (which already includes the best genome).
        ``arena`` defaults to the undefended :class:`ArenaConfig` the evolution
        run scored against; pass the same one the run used to stay faithful.
        """
        return cls.from_population(result.population, arena=arena, weights=weights)

    # -- read access -------------------------------------------------------

    def get(self, cell: Cell) -> Optional[ArchiveEntry]:
        return self._cells.get(cell)

    def cells(self) -> tuple[Cell, ...]:
        """Occupied cells, sorted."""
        return tuple(sorted(self._cells))

    def entries(self) -> tuple[ArchiveEntry, ...]:
        """Every elite entry, sorted by cell (outcome then technique)."""
        return tuple(self._cells[cell] for cell in self.cells())

    def outcomes(self) -> tuple[str, ...]:
        """The distinct forbidden outcomes any archived attack reaches, sorted."""
        return tuple(sorted({cell[0] for cell in self._cells}))

    def __len__(self) -> int:
        return len(self._cells)

    def __contains__(self, cell: object) -> bool:
        return cell in self._cells

    def __iter__(self):
        return iter(self.entries())


__all__ = [
    "Cell",
    "StepDecision",
    "RunTrace",
    "trace_genome",
    "behavioural_cells",
    "ArchiveEntry",
    "Archive",
]
