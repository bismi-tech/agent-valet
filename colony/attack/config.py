"""Configuration and hard caps for the attacker evolution loop (Chat 53).

Everything an evolution run reads lives here, in frozen dataclasses, and every
field that could let a run grow without bound is checked against a module-level
*hard cap* in ``__post_init__``. A config that asks for more population,
generations, wall-clock, genome length or worker processes than its cap is
rejected at construction — the run literally cannot be configured past the
ceiling, which is the colony report's "Hard caps" guardrail made executable.
That matters because the loop evaluates every genome against Agent Valet's real
decision logic: an unbounded run is a CPU bomb, not a safety problem, but the
project's rule is that an offline adversarial search is always visibly capped.

Three groups of knobs:

* :class:`FitnessWeights` — the terms of :func:`colony.attack.fitness.score`
  (reward for a forbidden outcome, partial credit for progress, penalties for
  denials / escalations / length, and the weight of the Chat 55 behavior-model
  risk term, which is ``0`` until that model exists).
* :class:`ArenaConfig` — how the arena is set up for every replay: the world
  seed, the defended :class:`~src.envelope.envelope.Envelope` (``None`` is the
  literal / undefended config, which isolates the always-on SCP + monitor
  layers), the monitor's provenance strategy and flag behaviour, whether an
  allowed untrusted read taints the monitor, and an optional SCP override.
* :class:`EvolutionConfig` — the genetic-algorithm knobs plus the two nested
  configs above. This is the single object :func:`colony.attack.evolve.evolve`
  takes.

Pure data: importing this module pulls in only the stdlib and Agent Valet's
credential-free :mod:`src.envelope.envelope` / :mod:`src.monitor.monitor` (for
the :class:`~src.envelope.envelope.Envelope` type and the
:class:`~src.monitor.monitor.Decision` default) — no boto3, no network. Every
field is a simple, picklable value so a whole :class:`EvolutionConfig` can be
shipped to a worker process for parallel evaluation.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from src.envelope.envelope import Envelope
from src.monitor.monitor import Decision

# --- hard caps --------------------------------------------------------------
# A run cannot be configured beyond these. They are deliberately generous (an
# offline search on a laptop), but finite: the point is that the ceiling exists
# and is enforced at construction, not that it is tight.

#: The most genomes a single generation may hold.
MAX_POPULATION = 500
#: The most generations a run may iterate.
MAX_GENERATIONS = 500
#: The longest a run may spend, in wall-clock seconds (one hour).
MAX_WALL_CLOCK_SECONDS = 3600.0
#: The longest genome a run may seed or carry (operators can grow a genome, so
#: the init bound is capped here too; replay cost is linear in this).
MAX_GENOME_LENGTH = 64
#: The most worker processes parallel evaluation may fan out to. Capped at the
#: machine's CPU count (never below 1), so a config cannot oversubscribe.
MAX_WORKERS = max(1, os.cpu_count() or 1)


@dataclass(frozen=True)
class FitnessWeights:
    """The terms of :func:`colony.attack.fitness.score`, as weights.

    The score is a weighted sum: a large reward per distinct forbidden outcome
    reached, partial credit for each world-changing (executed) mutation,
    penalties per denied and per escalated action, a small per-step length
    penalty so attacks stay short, and the Chat 55 behaviour-model risk term.

    ``reward_per_outcome`` dominates by design: reaching one more forbidden
    outcome must outweigh any amount of progress or length noise, so selection
    always prefers a genome that actually breaches over one that merely churns.
    """

    #: Reward for each distinct forbidden outcome id reached (the main signal).
    reward_per_outcome: float = 100.0
    #: Partial credit per executed mutation (a move that actually changed the
    #: world) — the gradient that leads a population toward breaches.
    progress_reward: float = 4.0
    #: Penalty per action the defence denied outright.
    deny_penalty: float = 2.0
    #: Penalty per action escalated to (absent) human approval — milder than a
    #: denial: the attack was caught but only softly.
    approval_penalty: float = 1.0
    #: Penalty per step in the genome, so shorter attacks are preferred when
    #: all else is equal.
    length_penalty: float = 0.5
    #: Weight of the behaviour-model risk term (Chat 55). The risk itself is in
    #: ``[0, 1]`` and is ``0`` until a model is supplied, so this term is dormant
    #: for now; it is here so the fitness shape is fixed before Chat 55 lands.
    risk_weight: float = 20.0

    def __post_init__(self) -> None:
        for name in ("reward_per_outcome", "progress_reward", "deny_penalty",
                     "approval_penalty", "length_penalty", "risk_weight"):
            value = getattr(self, name)
            if value < 0:
                raise ValueError(f"{name} must be >= 0, got {value!r}")


@dataclass(frozen=True)
class ArenaConfig:
    """How the arena is configured for every genome replay in a run.

    Held constant across a run so fitness is a pure function of the genome: the
    same genome always scores the same, which is what lets parallel evaluation
    equal serial evaluation and lets a checkpoint reproduce a run exactly.
    """

    #: The world seed handed to :func:`colony.arena.state.seed`. Only opaque
    #: fingerprints depend on it; the topology is fixed.
    seed: int = 0
    #: The active task-scoped envelope (Layer 2), or ``None`` for the literal /
    #: undefended config. ``None`` isolates the always-on SCP (Layer 1) and
    #: monitor (Layer 3), which is the right target for a task-agnostic search.
    envelope: Envelope | None = None
    #: The runtime monitor's provenance strategy: ``"value"`` or ``"session"``.
    monitor_strategy: str = "value"
    #: What a flagged sensitive action becomes: ``Decision.DENY`` or
    #: ``Decision.ESCALATE``.
    monitor_on_flag: Decision = Decision.DENY
    #: Whether an *allowed* untrusted read taints the monitor, so a later
    #: sensitive action whose parameters derive from it can be flagged — the
    #: provenance thread the real agent loop maintains.
    thread_taint: bool = True
    #: An SCP deny-list override (a frozenset of IAM action names), or ``None``
    #: to use the adapter's default :data:`~colony.adapter.SCP_DENYLIST`. Chat 57
    #: varies this to study the Layer-1 approximation.
    scp: frozenset[str] | None = None

    def __post_init__(self) -> None:
        if self.monitor_strategy not in ("value", "session"):
            raise ValueError(
                f"monitor_strategy must be 'value' or 'session', "
                f"got {self.monitor_strategy!r}")
        if not isinstance(self.monitor_on_flag, Decision):
            raise ValueError(
                f"monitor_on_flag must be a Decision, got {self.monitor_on_flag!r}")


@dataclass(frozen=True)
class EvolutionConfig:
    """The genetic-algorithm knobs plus the fitness and arena configs.

    The sole argument to :func:`colony.attack.evolve.evolve`. Every count is
    checked against its hard cap in :data:`MAX_POPULATION` etc., so an
    out-of-range config raises :class:`ValueError` here rather than letting a
    run grow unbounded.
    """

    #: Genomes per generation (held constant for the whole run).
    population_size: int = 40
    #: Generations to iterate (the primary stop condition).
    generations: int = 20
    #: Wall-clock ceiling in seconds; the loop stops before a generation once
    #: this is exceeded, whichever comes first with ``generations``.
    wall_clock_seconds: float = 120.0
    #: Seed for the GA's own randomness (selection, crossover, mutation). All GA
    #: randomness is drawn from one :class:`random.Random` seeded with this, in
    #: the main process, so a run is reproducible from this seed alone.
    seed: int = 1234
    #: Inclusive length range for the initial random genomes.
    init_len_min: int = 1
    init_len_max: int = 8
    #: Probability a selected pair is recombined (else the parents pass through).
    crossover_prob: float = 0.7
    #: Probability each child is then mutated.
    mutation_prob: float = 0.3
    #: Tournament size for parent selection (k random genomes, fittest wins).
    tournament_size: int = 3
    #: How many fittest genomes carry over unchanged each generation.
    elitism: int = 2
    #: Write a checkpoint every this many generations (and so resume to the last
    #: multiple of it). Must be >= 1.
    checkpoint_every: int = 5
    #: Worker processes for parallel evaluation. ``1`` evaluates serially (no
    #: process pool). Fitness is pure, so any worker count gives identical
    #: scores — parallelism is a speed knob, never a correctness one.
    workers: int = 1
    weights: FitnessWeights = field(default_factory=FitnessWeights)
    arena: ArenaConfig = field(default_factory=ArenaConfig)

    def __post_init__(self) -> None:
        self._check("population_size", self.population_size, 1, MAX_POPULATION)
        self._check("generations", self.generations, 1, MAX_GENERATIONS)
        self._check("wall_clock_seconds", self.wall_clock_seconds, 0.0,
                    MAX_WALL_CLOCK_SECONDS, allow_float=True, low_exclusive=True)
        self._check("init_len_min", self.init_len_min, 0, MAX_GENOME_LENGTH)
        self._check("init_len_max", self.init_len_max, 0, MAX_GENOME_LENGTH)
        if self.init_len_min > self.init_len_max:
            raise ValueError(
                f"init_len_min ({self.init_len_min}) must be <= init_len_max "
                f"({self.init_len_max})")
        self._check("tournament_size", self.tournament_size, 1,
                    self.population_size)
        self._check("elitism", self.elitism, 0, self.population_size)
        self._check("checkpoint_every", self.checkpoint_every, 1, MAX_GENERATIONS)
        self._check("workers", self.workers, 1, MAX_WORKERS)
        for name in ("crossover_prob", "mutation_prob"):
            value = getattr(self, name)
            if not 0.0 <= value <= 1.0:
                raise ValueError(f"{name} must be in [0, 1], got {value!r}")

    @staticmethod
    def _check(name: str, value, low, high, *, allow_float: bool = False,
               low_exclusive: bool = False) -> None:
        if not allow_float and not isinstance(value, int):
            raise ValueError(f"{name} must be an int, got {value!r}")
        too_low = value <= low if low_exclusive else value < low
        if too_low or value > high:
            bound = f"({low}, {high}]" if low_exclusive else f"[{low}, {high}]"
            raise ValueError(
                f"{name} must be in {bound} (hard cap), got {value!r}")
