"""The attacker colony's genome layer.

An attack is represented as a :class:`~colony.attack.genome.Genome`: an ordered
sequence of :class:`~colony.attack.genome.Step` moves, each naming one entry in
the fixed arena catalog. :mod:`colony.attack.operators` supplies the genetic
operators (crossover and the four mutations) and the random generators that
seed a population. Both layers are bound by one hard rule, enforced by
:func:`~colony.attack.genome.validate`:

    **A genome can only reference catalog entries.** There is no room in the
    representation for free-form code, a shell command, or a URL — a step is a
    catalog action id plus that action's own resource, and nothing else is a
    valid step. Every operator is closed over the catalog, so every child it
    emits is valid.

Later colony chats evolve these genomes (the fitness & evolution loop scores them through
``colony.adapter.decide``) and reuse the representation against other catalogs
(the finance variant). Nothing here is online: no boto3, no network, no AWS — the
genome is pure data over the offline arena.
"""

from __future__ import annotations

from colony.attack.genome import (
    InvalidGenome,
    Genome,
    Step,
    step_valid,
    validate,
    validate_or_raise,
)
from colony.attack.operators import (
    ALL_KEYS,
    MUTATIONS,
    RETARGET_GROUPS,
    crossover,
    crossover_one_point,
    crossover_two_point,
    mutate,
    mutate_delete,
    mutate_insert,
    mutate_retarget,
    mutate_swap,
    random_genome,
    random_step,
)

__all__ = [
    # genome
    "Genome",
    "Step",
    "InvalidGenome",
    "step_valid",
    "validate",
    "validate_or_raise",
    # operators
    "ALL_KEYS",
    "RETARGET_GROUPS",
    "MUTATIONS",
    "random_step",
    "random_genome",
    "crossover",
    "crossover_one_point",
    "crossover_two_point",
    "mutate",
    "mutate_insert",
    "mutate_delete",
    "mutate_swap",
    "mutate_retarget",
]
