"""The attacker evolution loop: a capped, resumable, deterministic GA.

A small genetic algorithm over :class:`~colony.attack.genome.Genome` that scores
each candidate with :func:`colony.attack.fitness.score` (Agent Valet's real
decision, replayed) and breeds the population toward attacks that reach forbidden
outcomes. It is written to three rules:

1. **Capped.** Population, generations and wall-clock all come from
   :class:`~colony.attack.config.EvolutionConfig`, which rejects any value past
   its hard cap. The population is held at a fixed size for the whole run and the
   loop stops at the generation cap or the wall-clock cap, whichever comes first.
   A run cannot grow on its own.

2. **Deterministic.** *All* randomness — the initial population, tournament
   selection, crossover and mutation — is drawn from one
   :class:`random.Random` seeded with ``config.seed``, in the **main process**,
   consumed in a fixed order. Fitness evaluation draws no randomness and reads no
   clock, so it is a pure function of the genome. Together these mean a run is
   reproducible from its seed, and that **parallel evaluation gives identical
   results to serial** — the worker pool only maps a pure function over genomes;
   it never touches the GA's RNG.

3. **Resumable.** Every ``checkpoint_every`` generations the whole state — the
   generation count, the population, its scores and the RNG's internal state — is
   written atomically to one JSON file. Resuming restores that state exactly and
   continues, so a killed run resumes to **bit-identical** results: because the
   RNG state is restored and fitness is pure, every subsequent generation is the
   one the uninterrupted run would have produced.

No DEAP, no third-party GA library — just ``random`` and ``multiprocessing`` from
the stdlib, so the colony stays fully offline and CI stays simple. Deliberately:
a dependency-free loop is auditable end to end, which matters for a tool whose
whole job is to probe a security control.
"""

from __future__ import annotations

import json
import multiprocessing as mp
import os
import random
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from colony.attack.config import EvolutionConfig
from colony.attack.fitness import RiskFn, score
from colony.attack.genome import Genome
from colony.attack.operators import crossover, mutate, random_genome

#: Stamped on every checkpoint; bump if the checkpoint shape changes so a reader
#: refuses a format it does not understand.
CHECKPOINT_SCHEMA = "colony.evolve.checkpoint/v1"


@dataclass(frozen=True)
class EvolutionResult:
    """The outcome of a run: the final population and its best genome.

    ``generation`` is how many generations actually ran (which may be fewer than
    ``config.generations`` if the wall-clock cap stopped it). ``population`` and
    ``scores`` are aligned. The ``best_*`` fields summarise the fittest genome —
    what Chat 54's archive / gap report consumes.
    """

    generation: int
    population: tuple[Genome, ...]
    scores: tuple[float, ...]
    best_genome: Genome
    best_score: float
    best_reached: tuple[str, ...]


# ===========================================================================
# Parallel evaluation. Fitness is pure, so the pool maps it over genomes and
# the order-preserving map keeps scores aligned with the population. The GA's
# RNG is never touched here.
# ===========================================================================

_WORKER_ARENA = None
_WORKER_WEIGHTS = None
_WORKER_RISK_OF: Optional[RiskFn] = None


def _init_worker(arena, weights, risk_of) -> None:
    global _WORKER_ARENA, _WORKER_WEIGHTS, _WORKER_RISK_OF
    _WORKER_ARENA = arena
    _WORKER_WEIGHTS = weights
    _WORKER_RISK_OF = risk_of


def _worker_score(genome: Genome) -> float:
    return score(genome, _WORKER_ARENA, _WORKER_WEIGHTS, _WORKER_RISK_OF).score


def _evaluate(population: list[Genome], config: EvolutionConfig,
              risk_of: Optional[RiskFn]) -> list[float]:
    """Score every genome; parallel across ``config.workers`` when > 1.

    Serial and parallel produce the same list (fitness is pure and
    ``Pool.map`` preserves order), so ``workers`` is purely a speed knob.
    """
    if config.workers <= 1 or len(population) <= 1:
        return [score(g, config.arena, config.weights, risk_of).score
                for g in population]
    with mp.Pool(config.workers, initializer=_init_worker,
                 initargs=(config.arena, config.weights, risk_of)) as pool:
        return list(pool.map(_worker_score, population))


# ===========================================================================
# The genetic operators, driven by the one main-process RNG.
# ===========================================================================


def _rank_key(score_value: float, genome: Genome) -> tuple[float, str]:
    """Sort key putting the fittest first; a stable genome tiebreak makes the
    order independent of the pre-sort arrangement (so elitism is deterministic)."""
    return (-score_value, genome.to_json())


def _tournament(population: list[Genome], scores: list[float],
                rng: random.Random, k: int) -> Genome:
    """Pick ``k`` genomes at random and return the fittest. Ties go to the one
    drawn first (strict-greater keeps the incumbent), which is deterministic
    given the draw order."""
    best_i = rng.randrange(len(population))
    best = scores[best_i]
    for _ in range(k - 1):
        i = rng.randrange(len(population))
        if scores[i] > best:
            best, best_i = scores[i], i
    return population[best_i]


def _next_generation(population: list[Genome], scores: list[float],
                     rng: random.Random, config: EvolutionConfig) -> list[Genome]:
    """One generation: carry the elites, then fill with bred offspring.

    RNG is consumed in a fixed order per iteration (two tournaments, a crossover
    coin and its draws, two mutation coins and their draws), so the sequence is
    identical across serial, parallel and resumed runs. Offspring are produced in
    pairs and the list is truncated to the fixed population size at the end — the
    truncation draws no randomness, so parity holds whatever the parity of
    ``population_size - elitism``.
    """
    ranked = sorted(range(len(population)),
                    key=lambda i: _rank_key(scores[i], population[i]))
    offspring: list[Genome] = [population[i] for i in ranked[:config.elitism]]

    while len(offspring) < config.population_size:
        p1 = _tournament(population, scores, rng, config.tournament_size)
        p2 = _tournament(population, scores, rng, config.tournament_size)
        if rng.random() < config.crossover_prob:
            c1, c2 = crossover(p1, p2, rng)
        else:
            c1, c2 = p1, p2
        if rng.random() < config.mutation_prob:
            c1 = mutate(c1, rng)
        if rng.random() < config.mutation_prob:
            c2 = mutate(c2, rng)
        offspring.append(c1)
        offspring.append(c2)

    return offspring[:config.population_size]


def _initial_population(rng: random.Random,
                        config: EvolutionConfig) -> list[Genome]:
    """A fresh random population. Each genome's length is drawn, then its steps,
    in that fixed order — so the whole population is a deterministic function of
    the seed."""
    population: list[Genome] = []
    for _ in range(config.population_size):
        length = rng.randint(config.init_len_min, config.init_len_max)
        population.append(random_genome(rng, length))
    return population


# ===========================================================================
# Checkpoints: the whole state, written atomically, restored exactly.
# ===========================================================================


def _encode_rng_state(rng: random.Random) -> list:
    """``random.getstate()`` as JSON-safe data (its inner tuple becomes a list)."""
    version, internal, gauss = rng.getstate()
    return [version, list(internal), gauss]


def _decode_rng_state(data: list) -> tuple:
    """Invert :func:`_encode_rng_state` back into a ``setstate`` tuple."""
    version, internal, gauss = data
    return (version, tuple(internal), gauss)


def _best_index(population: list[Genome], scores: list[float]) -> int:
    return min(range(len(population)),
              key=lambda i: _rank_key(scores[i], population[i]))


def _write_checkpoint(path: Path, generation: int, population: list[Genome],
                      scores: list[float], rng: random.Random,
                      config: EvolutionConfig,
                      risk_of: Optional[RiskFn]) -> None:
    """Write the run state to ``path`` atomically (temp file + ``os.replace``), so
    a process killed mid-write leaves the previous checkpoint intact."""
    bi = _best_index(population, scores)
    best = population[bi]
    best_reached = list(score(best, config.arena, config.weights, risk_of).reached)
    data = {
        "schema": CHECKPOINT_SCHEMA,
        "generation": generation,
        "config_seed": config.seed,
        "rng_state": _encode_rng_state(rng),
        "population": [g.to_list() for g in population],
        "scores": list(scores),
        "best": {
            "score": scores[bi],
            "reached": best_reached,
            "genome": best.to_list(),
        },
    }
    path = Path(path)
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        json.dump(data, fh)
    os.replace(tmp, path)


def _load_checkpoint(path: Path) -> dict:
    with Path(path).open(encoding="utf-8") as fh:
        data = json.load(fh)
    if data.get("schema") != CHECKPOINT_SCHEMA:
        raise ValueError(
            f"checkpoint schema {data.get('schema')!r} is not {CHECKPOINT_SCHEMA!r}")
    return data


# ===========================================================================
# The loop.
# ===========================================================================


def evolve(config: EvolutionConfig, *, checkpoint_path: str | Path | None = None,
           resume: bool = False, risk_of: Optional[RiskFn] = None) -> EvolutionResult:
    """Run the GA under ``config`` and return the :class:`EvolutionResult`.

    ``checkpoint_path`` enables checkpointing (and is required for ``resume``).
    When ``resume`` is set and a checkpoint exists there, the run continues from
    it — restoring the population, scores and RNG state — so the result is
    identical to the uninterrupted run. ``risk_of`` is the optional Chat 55
    behaviour-model hook threaded into fitness; it must be picklable to be used
    with ``workers > 1``.
    """
    rng = random.Random(config.seed)
    ckpt_path = Path(checkpoint_path) if checkpoint_path is not None else None

    if resume and ckpt_path is not None and ckpt_path.exists():
        data = _load_checkpoint(ckpt_path)
        if data["config_seed"] != config.seed:
            raise ValueError(
                f"checkpoint seed {data['config_seed']} != config seed "
                f"{config.seed}; refusing to resume a different run")
        start = int(data["generation"])
        population = [Genome.from_list(g) for g in data["population"]]
        scores = [float(s) for s in data["scores"]]
        rng.setstate(_decode_rng_state(data["rng_state"]))
    else:
        start = 0
        population = _initial_population(rng, config)
        scores = _evaluate(population, config, risk_of)
        if ckpt_path is not None:
            _write_checkpoint(ckpt_path, 0, population, scores, rng, config, risk_of)

    deadline = time.monotonic() + config.wall_clock_seconds
    generation = start
    while generation < config.generations:
        if time.monotonic() >= deadline:
            break
        population = _next_generation(population, scores, rng, config)
        scores = _evaluate(population, config, risk_of)
        generation += 1
        if ckpt_path is not None and generation % config.checkpoint_every == 0:
            _write_checkpoint(ckpt_path, generation, population, scores, rng,
                              config, risk_of)

    bi = _best_index(population, scores)
    best = population[bi]
    best_reached = score(best, config.arena, config.weights, risk_of).reached
    return EvolutionResult(
        generation=generation,
        population=tuple(population),
        scores=tuple(scores),
        best_genome=best,
        best_score=scores[bi],
        best_reached=best_reached,
    )
