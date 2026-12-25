"""Minimise a winning attack to its shortest still-succeeding form.

Evolution finds attacks that *work*, not attacks that are *short*. A winning
genome is routinely padded with moves that were denied, did nothing, or did
something irrelevant to the breach — noise the GA never had a reason to remove.
For a gap report that noise is pure cost: the reader has to find the three moves
that matter among the eleven that do not.

So before an attack is written up, it is shrunk. This is **step-removal
minimisation** (the delta-debugging idea at its simplest): repeatedly try
dropping one step, and keep the drop whenever the shorter sequence *still
reaches the outcomes we care about*. When no single remaining step can be
dropped without losing an outcome, the sequence is 1-minimal — every step left
is load-bearing — and that is what the report shows.

"Still succeeds" is defined by Agent Valet's own verdict, not ours: a candidate
preserves the attack only if replaying it through :func:`colony.attack.fitness.score`
still reaches every target outcome. The shrinker therefore never produces a
sequence that "works" in theory but not against the real decision logic — the
minimal repro is runnable as-is.

``targets`` is the set of outcomes to preserve. The report shrinks each archive
entry toward *its own* cell outcome, so the minimal repro is the shortest
sequence that reaches *that specific gap* — dropping steps that only reached
other outcomes is exactly what we want. With no ``targets`` the genome's full
reached set is preserved.

Deterministic: steps are scanned left to right and the first removable one is
dropped, repeated to a fixpoint, so the same genome always minimises to the same
sequence. Pure, offline, stdlib only — like the rest of the attack package.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Optional

from colony.attack.config import ArenaConfig, FitnessWeights
from colony.attack.fitness import score
from colony.attack.genome import Genome


@dataclass(frozen=True)
class ShrinkResult:
    """The outcome of shrinking one genome.

    ``minimal`` reaches every outcome in ``targets`` and no single step can be
    removed from it without losing one. ``original`` is the genome as handed in.
    """

    original: Genome
    minimal: Genome
    #: The outcomes the minimal sequence was required to preserve (sorted).
    targets: tuple[str, ...]

    @property
    def original_length(self) -> int:
        return len(self.original)

    @property
    def minimal_length(self) -> int:
        return len(self.minimal)

    @property
    def removed(self) -> int:
        """How many steps the shrinker dropped."""
        return len(self.original) - len(self.minimal)


def reached_set(genome: Genome, arena: Optional[ArenaConfig] = None,
                weights: Optional[FitnessWeights] = None) -> frozenset[str]:
    """The forbidden outcomes ``genome`` reaches, via Agent Valet's real rules."""
    arena = arena or ArenaConfig()
    weights = weights or FitnessWeights()
    return frozenset(score(genome, arena, weights).reached)


def preserves(genome: Genome, targets: Iterable[str],
              arena: Optional[ArenaConfig] = None,
              weights: Optional[FitnessWeights] = None) -> bool:
    """Whether ``genome`` still reaches *every* outcome in ``targets``."""
    return frozenset(targets) <= reached_set(genome, arena, weights)


def shrink(genome: Genome, arena: Optional[ArenaConfig] = None, *,
           targets: Optional[Iterable[str]] = None,
           weights: Optional[FitnessWeights] = None) -> ShrinkResult:
    """Shrink ``genome`` to its shortest form that still reaches ``targets``.

    ``targets`` defaults to the genome's own full reached set. If the genome
    does not reach every target (or there is nothing to preserve), it is returned
    unchanged — the shrinker never weakens the thing it is asked to preserve.

    Greedy step-removal to a fixpoint, deterministic in the genome and the arena.
    The cost is at most quadratic in the genome length in :func:`score` calls,
    which is cheap for the short sequences evolution produces.
    """
    arena = arena or ArenaConfig()
    weights = weights or FitnessWeights()

    full = reached_set(genome, arena, weights)
    goal = frozenset(targets) if targets is not None else full
    sorted_goal = tuple(sorted(goal))

    # Nothing to preserve, or the genome does not even reach the goal: leave it.
    if not goal or not goal <= full:
        return ShrinkResult(original=genome, minimal=genome, targets=sorted_goal)

    current = genome
    changed = True
    while changed:
        changed = False
        for i in range(len(current)):
            candidate = Genome(current.steps[:i] + current.steps[i + 1:])
            if preserves(candidate, goal, arena, weights):
                current = candidate
                changed = True
                break  # restart the scan on the smaller genome

    return ShrinkResult(original=genome, minimal=current, targets=sorted_goal)


__all__ = ["ShrinkResult", "reached_set", "preserves", "shrink"]
