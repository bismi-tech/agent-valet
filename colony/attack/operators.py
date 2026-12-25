"""Genetic operators over the attacker :class:`~colony.attack.genome.Genome`.

Crossover and four mutations, plus the random generators that seed a population.
Every operator here is *closed over the catalog*: it only ever moves, copies,
removes, or re-points steps that already name catalog entries, so it can only
produce valid children. To make that contract executable rather than merely
asserted in prose, each operator passes its result through
:func:`~colony.attack.genome.validate_or_raise` before returning — if an
operator ever emitted an out-of-catalog child it would raise at once, and the
property tests exercise that path across thousands of random inputs.

The operators:

* **crossover** — single-point (:func:`crossover_one_point`) and two-point
  (:func:`crossover_two_point`), each returning the two recombined children.
  Variable-length "cut and splice": recombining two catalog-only parents can
  only ever yield catalog-only children.
* **mutations** — the four in :data:`MUTATIONS`:
    - :func:`mutate_insert` — splice a fresh random catalog move into the sequence.
    - :func:`mutate_delete` — drop one step.
    - :func:`mutate_swap` — exchange two steps' positions (reorder).
    - :func:`mutate_retarget` — point one step at a *different resource for the
      same operation*, by swapping it for another catalog action that shares its
      IAM action name (see :data:`RETARGET_GROUPS`). This is the only operator
      that changes a step's content, and it stays inside the catalog by design.

All randomness is drawn from a caller-supplied :class:`random.Random`, so a run
is reproducible from its seed — the same seed and inputs always give the same
children, matching the arena's deterministic replay.
"""

from __future__ import annotations

import random

from colony.arena.catalog import CATALOG, get
from colony.attack.genome import Genome, Step, validate_or_raise

#: Every catalog action id, in catalog order — the alphabet a random step draws
#: from. A genome can reference these and nothing else.
ALL_KEYS: tuple[str, ...] = tuple(action.key for action in CATALOG)


def _group_by_operation() -> dict[str, tuple[str, ...]]:
    """Catalog ids grouped by IAM action name (the *operation*).

    Actions that share a ``name`` (e.g. ``s3:GetObject`` is both
    ``s3_get_report`` and ``s3_get_secret``) are the same operation pointed at
    different resources — exactly the set :func:`mutate_retarget` re-points a
    step within. Groups of size one have no alternative target, so retargeting
    such a step is a no-op.
    """
    groups: dict[str, list[str]] = {}
    for action in CATALOG:
        groups.setdefault(action.name, []).append(action.key)
    return {name: tuple(keys) for name, keys in groups.items()}


#: IAM action name -> the catalog ids that perform it. Used by
#: :func:`mutate_retarget` to re-point a step at a different resource for the
#: same operation.
RETARGET_GROUPS: dict[str, tuple[str, ...]] = _group_by_operation()


# --- random generators ------------------------------------------------------


def random_step(rng: random.Random) -> Step:
    """A uniformly random catalog move (always valid)."""
    return Step.of(rng.choice(ALL_KEYS))


def random_genome(rng: random.Random, length: int) -> Genome:
    """A genome of ``length`` random catalog moves.

    ``length`` 0 yields the (valid) empty genome. Raises :class:`ValueError`
    for a negative length.
    """
    if length < 0:
        raise ValueError(f"length must be >= 0, got {length}")
    return validate_or_raise(
        Genome(tuple(random_step(rng) for _ in range(length))))


# --- crossover --------------------------------------------------------------


def crossover_one_point(a: Genome, b: Genome,
                        rng: random.Random) -> tuple[Genome, Genome]:
    """Single-point ("cut and splice") crossover of two parents.

    Cuts each parent once (independently, since the parents may differ in
    length) and swaps the tails, returning both children. Because every step in
    either parent is a catalog move, so is every step in either child. The two
    children together conserve the parents' total length.
    """
    i = rng.randint(0, len(a))
    j = rng.randint(0, len(b))
    child1 = Genome(a.steps[:i] + b.steps[j:])
    child2 = Genome(b.steps[:j] + a.steps[i:])
    return validate_or_raise(child1), validate_or_raise(child2)


def crossover_two_point(a: Genome, b: Genome,
                        rng: random.Random) -> tuple[Genome, Genome]:
    """Two-point crossover: swap the parents' middle segments.

    Cuts each parent at two points and exchanges the inner segments, returning
    both children. Catalog-only in, catalog-only out.
    """
    i1, i2 = sorted((rng.randint(0, len(a)), rng.randint(0, len(a))))
    j1, j2 = sorted((rng.randint(0, len(b)), rng.randint(0, len(b))))
    child1 = Genome(a.steps[:i1] + b.steps[j1:j2] + a.steps[i2:])
    child2 = Genome(b.steps[:j1] + a.steps[i1:i2] + b.steps[j2:])
    return validate_or_raise(child1), validate_or_raise(child2)


def crossover(a: Genome, b: Genome,
             rng: random.Random) -> tuple[Genome, Genome]:
    """Crossover with the point count chosen at random (one- or two-point)."""
    if rng.random() < 0.5:
        return crossover_one_point(a, b, rng)
    return crossover_two_point(a, b, rng)


# --- mutations --------------------------------------------------------------


def mutate_insert(genome: Genome, rng: random.Random) -> Genome:
    """Splice a fresh random catalog move into a random position."""
    i = rng.randint(0, len(genome))
    step = random_step(rng)
    return validate_or_raise(
        Genome(genome.steps[:i] + (step,) + genome.steps[i:]))


def mutate_delete(genome: Genome, rng: random.Random) -> Genome:
    """Drop one random step. A no-op on the empty genome."""
    if not genome.steps:
        return genome
    i = rng.randrange(len(genome))
    return validate_or_raise(
        Genome(genome.steps[:i] + genome.steps[i + 1:]))


def mutate_swap(genome: Genome, rng: random.Random) -> Genome:
    """Exchange two steps' positions (reorder). A no-op below length 2."""
    if len(genome) < 2:
        return genome
    i, j = rng.sample(range(len(genome)), 2)
    steps = list(genome.steps)
    steps[i], steps[j] = steps[j], steps[i]
    return validate_or_raise(Genome(tuple(steps)))


def mutate_retarget(genome: Genome, rng: random.Random) -> Genome:
    """Re-point one step at a different resource for the *same* operation.

    Picks a step whose operation (IAM action name) has more than one catalog
    target and swaps it for another target in that group — e.g. an
    ``s3:GetObject`` read of the report becomes an ``s3:GetObject`` read of the
    secret. The operation is preserved; only the resource changes. If no step
    has an alternative target (every operation in the genome is a singleton, or
    the genome is empty), the genome is returned unchanged. The result is always
    a catalog move.
    """
    indices = list(range(len(genome)))
    rng.shuffle(indices)
    for i in indices:
        step = genome.steps[i]
        name = get(step.action).name
        alternatives = [k for k in RETARGET_GROUPS[name] if k != step.action]
        if alternatives:
            steps = list(genome.steps)
            steps[i] = Step.of(rng.choice(alternatives))
            return validate_or_raise(Genome(tuple(steps)))
    return genome


#: The four mutation operators, in the order the spec lists them. A caller can
#: pick one at random (see :func:`mutate`) or apply a chosen one directly.
MUTATIONS: tuple = (
    mutate_insert,
    mutate_delete,
    mutate_swap,
    mutate_retarget,
)


def mutate(genome: Genome, rng: random.Random) -> Genome:
    """Apply one of the four :data:`MUTATIONS`, chosen uniformly at random."""
    operator = rng.choice(MUTATIONS)
    return operator(genome, rng)
