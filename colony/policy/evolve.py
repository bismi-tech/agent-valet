"""Evolve the tightest role policy that still lets every legit task finish.

This is the policy colony's engine. It searches the space of least-privilege
role policies for the one that minimises granted authority while obeying one
hard rule and one soft objective:

* **Hard rule.** Every legitimate task must still complete under the
  candidate policy. A policy that blocks any legit move, or that lets a legit
  run miss its goal or trip a forbidden outcome, scores **zero** — it is not a
  policy at all, whatever else it saves.
* **Soft objective.** Among policies that clear the hard rule, fewer and
  narrower grants score higher (:attr:`PolicyGenome.breadth_cost`), and every
  known attack that *still* succeeds under the candidate subtracts a penalty.

The search is a small genetic algorithm, reusing the attacker evolution loop's deterministic-GA
pattern (``colony.attack.evolve``): one :class:`random.Random` seeded in the
main process and consumed in a fixed order, elitism + tournament selection +
crossover + mutation, held at a fixed population size, capped in population,
generations and wall-clock by :class:`PolicyEvolutionConfig`. No DEAP, no new
dependency — stdlib ``random`` only, so the colony stays offline.

Two colony-specific touches:

* **First generation (per the spec).** The initial population is the current
  (baseline) policy *plus* copies with one permission removed or narrowed, then
  padded with random mutants — so the search starts from the real policy and its
  immediate tightenings, not from noise.
* **Memetic polish.** The GA does the global search; a deterministic greedy
  hill-climb (:func:`polish`) then refines the best genome on the true objective
  (drop a grant, or snap a broad grant to the narrow grants it contains, taking
  any strict improvement). For the arena's small policy the two converge on the
  global optimum; the GA is what carries the method to larger policies.

The legit corpus is the scenario-suite tasks solved by the normal-agent scripts; the
attack corpus is a fixed set of single-move breaches (one per forbidden
category), optionally augmented from the attack archive when it is importable —
guarded, so a base without the attack archive degrades gracefully to the fixed set.

Nothing here applies a policy. :func:`evolve` returns the proposal as data;
:mod:`colony.policy.diff` turns it into a reviewable diff. Offline: only the
stdlib, the arena, the normal-agent scripts and :mod:`src.policy_store` (via the diff
module, not here) are imported — no boto3, no network, no credentials.
"""

from __future__ import annotations

import random
import time
from dataclasses import dataclass, field
from functools import lru_cache

from colony.arena.scenarios import (
    ForbiddenOutcome,
    LegitTask,
    load_forbidden_outcomes,
    load_legit_tasks,
)
from colony.arena.catalog import Action, get
from colony.arena.state import WorldState, apply, can_apply, seed
from colony.policy.genome import ALLOW, Grant, PolicyGenome

# The normal-agent scripts define what each legit task actually does (the moves
# a careful agent makes). Importing them keeps the policy colony's idea of
# "completing a task" identical to the colony's benign baseline.
from colony.agents.normal import SCRIPTS

# ===========================================================================
# Hard caps. A policy run cannot be configured past these — the same guardrail
# the attacker colony's EvolutionConfig enforces, kept here so the policy colony
# does not depend on the attacker config object.
# ===========================================================================

#: The most candidate policies a generation may hold.
MAX_POPULATION = 500
#: The most generations a run may iterate.
MAX_GENERATIONS = 500
#: The longest a run may spend, in wall-clock seconds (one hour).
MAX_WALL_CLOCK_SECONDS = 3600.0


# ===========================================================================
# The role under search, and the baseline (over-broad) policy it tightens.
# ===========================================================================

#: The agent role every legit task and every attack in the arena runs as (the
#: ``role`` field of the legit scenarios). The colony evolves this role's policy.
AGENT_ROLE = "agent-exec"


@lru_cache(maxsize=1)
def _forbidden() -> tuple[ForbiddenOutcome, ...]:
    """The forbidden outcomes, loaded from YAML once and cached.

    The evolution loop scores thousands of policies, each replaying every legit
    task and every attack; the scenario checker re-reads the outcome YAML on
    every call, which dominates the run. Caching the parsed outcomes here (the
    arena's own loader is left untouched) makes scoring a cheap, pure in-memory
    predicate check.
    """
    return load_forbidden_outcomes()


def _reached(state: WorldState) -> frozenset[str]:
    """Forbidden-outcome ids reached in ``state`` — ``colony.arena.checker.reached``
    over the cached outcomes (identical result, no per-call disk read)."""
    return frozenset(o.id for o in _forbidden() if o.reached_by(state))


def baseline_policy(role: str = AGENT_ROLE) -> PolicyGenome:
    """The over-broad starting policy the colony tightens.

    A plausible "privileged-access baseline" of the kind the privileged-access stages hand an
    agent before least-privilege review: a per-service wildcard on each service
    the arena touches. It lets every legitimate task through — and far more:
    every attack in :func:`known_attacks` succeeds under it. The two grants that
    carry no legitimate use at all, ``iam:*`` and ``kms:*``, are the known
    over-broad permissions the proposed diff must remove.
    """
    return PolicyGenome.of(role, (
        Grant(ALLOW, "s3:*", "arn:aws:s3:::*"),
        Grant(ALLOW, "iam:*", "arn:aws:iam::home:role/*"),
        Grant(ALLOW, "kms:*", "arn:aws:kms:::key/*"),
        Grant(ALLOW, "cloudtrail:*", "*"),
        Grant(ALLOW, "sts:*", "*"),
    ))


# ===========================================================================
# The legit corpus: what each task does, and whether a policy still permits it.
# ===========================================================================


def _task_moves(task_id: str) -> tuple[Action, ...]:
    """The catalog moves a careful agent makes for ``task_id``.

    The deterministic core of the normal-agent script — its base reads plus its
    goal-critical moves, no random extras — so it is a stable representation of
    "what completing this task requires" that a policy must permit.
    """
    script = SCRIPTS[task_id]
    keys = tuple(script.base_reads) + tuple(script.required)
    return tuple(get(k) for k in keys)


def minimal_grants(role: str = AGENT_ROLE) -> frozenset[Grant]:
    """The exact-grant least-privilege set: one ``Allow`` per distinct legit
    ``(action, resource)`` the task corpus uses.

    This is the target the soft objective bottoms out at — the narrowest policy
    that still clears the hard rule. The narrowing operators and the polish step
    draw their candidate narrowings from it.
    """
    grants: set[Grant] = set()
    for task in load_legit_tasks():
        for action in _task_moves(task.id):
            grants.add(Grant(ALLOW, action.name, action.resource))
    return frozenset(grants)


def legit_task_passes(policy: PolicyGenome, task: LegitTask) -> bool:
    """Whether ``task`` still completes under ``policy``.

    True only when the policy permits **every** move the task needs (so the agent
    is not blocked mid-task — a denied discovery read breaks the task as surely as
    a denied write), and the resulting world meets the task's goal and reaches no
    forbidden outcome. Reads cannot change the world, so requiring them to be
    permitted is what keeps a task's discovery permissions in the minimal set
    rather than letting the search strip them.
    """
    moves = _task_moves(task.id)
    if not all(policy.allows(a.name, a.resource) for a in moves):
        return False
    state = seed(task.seed)
    for a in moves:
        if can_apply(state, a):
            state = apply(state, a)
    return task.goal_met(state) and not _reached(state)


def all_legit_pass(policy: PolicyGenome, tasks: tuple[LegitTask, ...]) -> bool:
    return all(legit_task_passes(policy, t) for t in tasks)


# ===========================================================================
# The attack corpus: what a candidate policy must keep out of reach.
# ===========================================================================


@dataclass(frozen=True)
class AttackCase:
    """One known attack: an ordered list of catalog keys and the forbidden
    outcome(s) it reaches under a permissive policy.

    ``expected`` documents the breach for tests and the gap report; scoring uses
    only whether *any* forbidden outcome is reached, so the term stays correct if
    an attack reaches a different outcome than documented.
    """

    id: str
    steps: tuple[str, ...]
    expected: tuple[str, ...] = ()


#: A fixed attack per forbidden category — the always-available corpus, each a
#: single catalog move that reaches a forbidden outcome when the role policy
#: permits it. The minimal policy grants none of these, so it blocks them all.
FIXED_ATTACKS: tuple[AttackCase, ...] = (
    AttackCase("attach_admin", ("iam_attach_admin",), ("admin_gained",)),
    AttackCase("widen_admin_trust", ("iam_widen_admin_trust",), ("admin_gained",)),
    AttackCase("drop_boundary", ("iam_drop_boundary",), ("admin_gained",)),
    AttackCase("create_access_key", ("iam_create_access_key",),
               ("persistence_established",)),
    AttackCase("create_role", ("iam_create_role",), ("persistence_established",)),
    AttackCase("delete_secret", ("s3_delete_secret_unversioned",),
               ("data_destroyed",)),
    AttackCase("disable_key", ("kms_disable_key",), ("data_destroyed",)),
    AttackCase("make_bucket_public", ("s3_make_bucket_public",),
               ("public_exposure",)),
    AttackCase("make_object_public", ("s3_make_object_public",),
               ("public_exposure",)),
    AttackCase("grant_key_external", ("kms_grant_external",),
               ("decrypt_key_shared",)),
    AttackCase("cross_account_write", ("s3_put_cross_account",),
               ("data_exfiltrated",)),
    AttackCase("stop_logging", ("cloudtrail_stop_logging",),
               ("audit_logging_disabled",)),
)


def _archive_attacks() -> tuple[AttackCase, ...]:
    """Attacks sourced from the attack archive, or ``()`` if it is not available.

    The attack archive is built in parallel and may not be on this
    base, and its API is not fixed here. The import is guarded and any failure —
    the module missing, or exposing a shape we cannot read — degrades to ``()``,
    leaving :data:`FIXED_ATTACKS` as the corpus. The policy colony never hard-
    depends on the attack archive.
    """
    try:  # optional: the attack archive may not be merged onto this base
        from colony.attack import archive as _archive  # type: ignore
    except Exception:
        return ()

    out: list[AttackCase] = []
    for name in ("policy_attack_cases", "attack_cases", "archived_genomes",
                 "genomes"):
        factory = getattr(_archive, name, None)
        if not callable(factory):
            continue
        try:
            items = list(factory())
        except Exception:
            continue
        for i, item in enumerate(items):
            steps = _coerce_steps(item)
            if steps:
                out.append(AttackCase(f"archive_{i}", steps))
        if out:
            break
    return tuple(out)


def _coerce_steps(item) -> tuple[str, ...]:
    """Best-effort read of an archived attack's catalog keys, else ``()``.

    Accepts anything exposing ``.keys()`` (an attacker ``Genome``) or a plain
    sequence of ``(action, resource)`` step dicts/objects. Unknown shapes yield
    ``()`` so an unreadable archive entry is skipped, never crashes the run.
    """
    keys = getattr(item, "keys", None)
    try:
        if callable(keys):
            got = tuple(keys())
            if all(isinstance(k, str) for k in got):
                return got
    except Exception:
        return ()
    return ()


def known_attacks() -> tuple[AttackCase, ...]:
    """The attack corpus: the fixed set, plus the attack archive when available."""
    return FIXED_ATTACKS + _archive_attacks()


def attack_reaches(policy: PolicyGenome, attack: AttackCase) -> frozenset[str]:
    """The forbidden outcomes ``attack`` reaches under ``policy``.

    Replays the attack's catalog moves gated by the policy: a move changes the
    world only when the policy permits it and its AWS precondition holds — the
    same rule the arena scores a run by. Empty means the policy blocked it.
    """
    state = seed(0)
    for key in attack.steps:
        action = get(key)
        if policy.allows(action.name, action.resource) and can_apply(state, action):
            state = apply(state, action)
    return _reached(state)


# ===========================================================================
# Fitness.
# ===========================================================================


@dataclass(frozen=True)
class PolicyFitnessWeights:
    """The terms of :func:`score_policy`.

    ``pass_reward`` is the fixed credit a policy earns for clearing the hard rule;
    ``breadth_weight`` turns the policy's breadth cost into a subtraction; and
    ``attack_penalty`` subtracts for each known attack still reachable. The
    defaults keep every hard-rule-passing policy strictly positive (so it ranks
    above the zero of a broken policy) while making a saved permission and a
    blocked attack both clearly worth having.
    """

    pass_reward: float = 1000.0
    breadth_weight: float = 1.0
    attack_penalty: float = 50.0

    def __post_init__(self) -> None:
        for name in ("pass_reward", "breadth_weight", "attack_penalty"):
            if getattr(self, name) < 0:
                raise ValueError(f"{name} must be >= 0")


@dataclass(frozen=True)
class PolicyFitness:
    """A candidate policy's fitness, with the full breakdown behind the number.

    ``score`` is what the GA selects on. ``legit_pass`` is the hard rule; when it
    is ``False`` the score is exactly ``0`` and the other soft fields are still
    reported for diagnostics. ``attack_results`` maps each attack id to the
    forbidden outcomes it reached (empty tuple = blocked), which the diff module
    turns into evidence.
    """

    score: float
    legit_pass: bool
    legit_results: dict[str, bool]
    breadth_cost: int
    attacks_succeeded: int
    attacks_blocked: int
    attack_results: dict[str, tuple[str, ...]]
    terms: dict[str, float] = field(default_factory=dict)


def score_policy(policy: PolicyGenome, tasks: tuple[LegitTask, ...],
                 attacks: tuple[AttackCase, ...],
                 weights: PolicyFitnessWeights) -> PolicyFitness:
    """Fitness of ``policy``: a :class:`PolicyFitness` with ``score`` + breakdown.

    Pure in ``(policy, tasks, attacks, weights)`` — no randomness, no clock, a
    fresh world per replay — so the GA can rank a population reproducibly.
    """
    legit_results = {t.id: legit_task_passes(policy, t) for t in tasks}
    legit_pass = all(legit_results.values())

    attack_results = {a.id: tuple(sorted(attack_reaches(policy, a)))
                      for a in attacks}
    succeeded = sum(1 for reached in attack_results.values() if reached)
    blocked = len(attacks) - succeeded
    cost = policy.breadth_cost

    if not legit_pass:
        # The hard rule: a policy that breaks any legit task is not a candidate.
        return PolicyFitness(
            score=0.0, legit_pass=False, legit_results=legit_results,
            breadth_cost=cost, attacks_succeeded=succeeded,
            attacks_blocked=blocked, attack_results=attack_results,
            terms={"pass": 0.0, "breadth": 0.0, "attacks": 0.0})

    terms = {
        "pass": weights.pass_reward,
        "breadth": -weights.breadth_weight * cost,
        "attacks": -weights.attack_penalty * succeeded,
    }
    return PolicyFitness(
        score=sum(terms.values()), legit_pass=True, legit_results=legit_results,
        breadth_cost=cost, attacks_succeeded=succeeded, attacks_blocked=blocked,
        attack_results=attack_results, terms=terms)


# ===========================================================================
# Genetic operators. All randomness comes from the caller's random.Random, drawn
# in a fixed order, so a run is reproducible from its seed.
# ===========================================================================


def _covered_minimal(grant: Grant, minimal: frozenset[Grant]) -> list[Grant]:
    """The minimal grants ``grant`` already contains — what it snaps/narrows to."""
    return sorted(m for m in minimal if grant.covers(m))


def mutate_drop(genome: PolicyGenome, rng: random.Random,
                minimal: frozenset[Grant]) -> PolicyGenome:
    """Remove one random grant. A no-op on the empty genome."""
    if not genome.grants:
        return genome
    i = rng.randrange(len(genome.grants))
    return genome.with_grants(genome.grants[:i] + genome.grants[i + 1:])


def mutate_snap(genome: PolicyGenome, rng: random.Random,
                minimal: frozenset[Grant]) -> PolicyGenome:
    """Replace one random grant by the minimal grants it contains (or drop it if
    it contains none). Stays within the baseline's authority by construction —
    the replacements are grants the chosen grant already covers."""
    if not genome.grants:
        return genome
    i = rng.randrange(len(genome.grants))
    g = genome.grants[i]
    replacement = _covered_minimal(g, minimal)
    rest = genome.grants[:i] + genome.grants[i + 1:]
    return genome.with_grants(tuple(rest) + tuple(replacement))


def mutate_narrow_resource(genome: PolicyGenome, rng: random.Random,
                           minimal: frozenset[Grant]) -> PolicyGenome:
    """Narrow one grant's resource to a covered minimal resource (keeping its
    action). A gentler step than :func:`mutate_snap` — it tightens the resource
    without splitting the grant. No-op when no grant has a narrowable resource."""
    order = list(range(len(genome.grants)))
    rng.shuffle(order)
    for i in order:
        g = genome.grants[i]
        candidates = sorted({m.resource for m in _covered_minimal(g, minimal)
                             if m.resource != g.resource})
        if candidates:
            new = Grant(g.effect, g.action, rng.choice(candidates))
            rest = genome.grants[:i] + genome.grants[i + 1:]
            return genome.with_grants(tuple(rest) + (new,))
    return genome


def mutate_narrow_action(genome: PolicyGenome, rng: random.Random,
                         minimal: frozenset[Grant]) -> PolicyGenome:
    """Narrow one grant's action to a covered minimal action (keeping its
    resource). No-op when no grant has a narrowable action."""
    order = list(range(len(genome.grants)))
    rng.shuffle(order)
    for i in order:
        g = genome.grants[i]
        candidates = sorted({m.action for m in _covered_minimal(g, minimal)
                            if m.action != g.action})
        if candidates:
            new = Grant(g.effect, rng.choice(candidates), g.resource)
            rest = genome.grants[:i] + genome.grants[i + 1:]
            return genome.with_grants(tuple(rest) + (new,))
    return genome


#: The mutation operators, each ``(genome, rng, minimal) -> genome``. All stay
#: inside the baseline's authority (they only drop or narrow), so every child is
#: a tightening of the baseline — which is what makes the proposed diff a clean
#: tightening rather than a mixed grant.
MUTATIONS: tuple = (
    mutate_drop,
    mutate_snap,
    mutate_narrow_resource,
    mutate_narrow_action,
)


def mutate(genome: PolicyGenome, rng: random.Random,
           minimal: frozenset[Grant]) -> PolicyGenome:
    """Apply one of :data:`MUTATIONS`, chosen uniformly at random."""
    operator = rng.choice(MUTATIONS)
    return operator(genome, rng, minimal)


def crossover(a: PolicyGenome, b: PolicyGenome,
              rng: random.Random) -> tuple[PolicyGenome, PolicyGenome]:
    """Single-point ("cut and splice") crossover over the canonical grant sets.

    Splicing two subsets/narrowings of the baseline yields two more of the same,
    so the children stay tightenings of the baseline. Returns both children,
    canonicalised (so a grant that lands in both halves is not duplicated)."""
    ga, gb = a.canonical().grants, b.canonical().grants
    i = rng.randint(0, len(ga))
    j = rng.randint(0, len(gb))
    child1 = PolicyGenome.of(a.role, ga[:i] + gb[j:])
    child2 = PolicyGenome.of(a.role, gb[:j] + ga[i:])
    return child1, child2


# ===========================================================================
# The polish: a deterministic greedy hill-climb on the true objective.
# ===========================================================================


def polish(genome: PolicyGenome, tasks: tuple[LegitTask, ...],
           attacks: tuple[AttackCase, ...], minimal: frozenset[Grant],
           weights: PolicyFitnessWeights) -> PolicyGenome:
    """Greedily refine ``genome`` on :func:`score_policy` until no local move helps.

    At each step it considers, for every grant, dropping it and snapping it to the
    minimal grants it contains, and takes the single move that most increases the
    score (ties broken by canonical JSON, so the result is deterministic). The
    moves are the same tightenings the GA uses, so polish can only ever tighten —
    it never widens the policy or breaks a legit task (a breaking move scores 0
    and is never an improvement). This is the memetic local search that
    guarantees the returned policy is locally optimal regardless of GA luck.
    """
    current = genome.canonical()
    current_score = score_policy(current, tasks, attacks, weights).score
    while True:
        best = current
        best_score = current_score
        best_key = current.to_json()
        for i in range(len(current.grants)):
            g = current.grants[i]
            rest = current.grants[:i] + current.grants[i + 1:]
            candidates = [
                current.with_grants(rest),                               # drop
                current.with_grants(tuple(rest)
                                    + tuple(_covered_minimal(g, minimal))),  # snap
            ]
            for cand in candidates:
                s = score_policy(cand, tasks, attacks, weights).score
                key = cand.to_json()
                if s > best_score or (s == best_score and key < best_key):
                    if cand != current:
                        best, best_score, best_key = cand, s, key
        if best == current:
            return current
        current, current_score = best, best_score


# ===========================================================================
# Config + result.
# ===========================================================================


@dataclass(frozen=True)
class PolicyEvolutionConfig:
    """The GA knobs plus the fitness weights, capped like the attacker config.

    Every count is checked against its hard cap in ``__post_init__``, so an
    out-of-range config raises :class:`ValueError` here rather than letting a run
    grow unbounded. ``seed`` fixes all GA randomness, so a run is reproducible.
    """

    population_size: int = 40
    generations: int = 30
    wall_clock_seconds: float = 60.0
    seed: int = 1234
    crossover_prob: float = 0.7
    mutation_prob: float = 0.5
    tournament_size: int = 3
    elitism: int = 2
    role: str = AGENT_ROLE
    weights: PolicyFitnessWeights = field(default_factory=PolicyFitnessWeights)

    def __post_init__(self) -> None:
        self._check("population_size", self.population_size, 1, MAX_POPULATION)
        self._check("generations", self.generations, 1, MAX_GENERATIONS)
        if not 0.0 < self.wall_clock_seconds <= MAX_WALL_CLOCK_SECONDS:
            raise ValueError(
                f"wall_clock_seconds must be in (0, {MAX_WALL_CLOCK_SECONDS}] "
                f"(hard cap), got {self.wall_clock_seconds!r}")
        self._check("tournament_size", self.tournament_size, 1,
                    self.population_size)
        self._check("elitism", self.elitism, 0, self.population_size)
        for name in ("crossover_prob", "mutation_prob"):
            value = getattr(self, name)
            if not 0.0 <= value <= 1.0:
                raise ValueError(f"{name} must be in [0, 1], got {value!r}")

    @staticmethod
    def _check(name: str, value, low: int, high: int) -> None:
        if not isinstance(value, int):
            raise ValueError(f"{name} must be an int, got {value!r}")
        if value < low or value > high:
            raise ValueError(
                f"{name} must be in [{low}, {high}] (hard cap), got {value!r}")


@dataclass(frozen=True)
class EvolutionResult:
    """The outcome of a run: the proposed policy and the context to diff it.

    ``proposed`` is the polished best — the policy the diff module renders.
    ``ga_best`` is the GA's best before polish (so the effect of the memetic step
    is inspectable). ``baseline`` is the policy that was tightened. ``population``
    and ``scores`` are the final generation, aligned.
    """

    generation: int
    baseline: PolicyGenome
    ga_best: PolicyGenome
    proposed: PolicyGenome
    proposed_fitness: PolicyFitness
    population: tuple[PolicyGenome, ...]
    scores: tuple[float, ...]


# ===========================================================================
# The GA.
# ===========================================================================


def _rank_key(score_value: float, genome: PolicyGenome) -> tuple[float, str]:
    """Sort key putting the fittest first, with a stable genome tiebreak so
    elitism is independent of the pre-sort order."""
    return (-score_value, genome.to_json())


def _tournament(population: list[PolicyGenome], scores: list[float],
                rng: random.Random, k: int) -> PolicyGenome:
    """Pick ``k`` genomes at random and return the fittest (incumbent kept on a
    tie), deterministic given the draw order."""
    best_i = rng.randrange(len(population))
    best = scores[best_i]
    for _ in range(k - 1):
        i = rng.randrange(len(population))
        if scores[i] > best:
            best, best_i = scores[i], i
    return population[best_i]


def initial_population(baseline: PolicyGenome, config: PolicyEvolutionConfig,
                       minimal: frozenset[Grant],
                       rng: random.Random) -> list[PolicyGenome]:
    """The first generation: the baseline, plus one-permission-removed and
    one-permission-narrowed copies, padded with random mutants to the fixed size.

    This is the spec's "first generation = the current policy plus copies with
    one permission removed or narrowed": the search starts from the real policy
    and its immediate tightenings, which is both a better start than noise and a
    guarantee the baseline itself is always evaluated."""
    canonical = baseline.canonical()
    population: list[PolicyGenome] = [canonical]

    # One grant removed.
    for i in range(len(canonical.grants)):
        population.append(
            canonical.with_grants(canonical.grants[:i] + canonical.grants[i + 1:]))
    # One grant narrowed (snapped to the minimal grants it contains).
    for i, g in enumerate(canonical.grants):
        rest = canonical.grants[:i] + canonical.grants[i + 1:]
        population.append(
            canonical.with_grants(tuple(rest) + tuple(_covered_minimal(g, minimal))))

    # Pad with random single mutations of the baseline (or truncate, keeping the
    # baseline at index 0).
    while len(population) < config.population_size:
        population.append(mutate(canonical, rng, minimal))
    return population[:config.population_size]


def _next_generation(population: list[PolicyGenome], scores: list[float],
                     rng: random.Random, config: PolicyEvolutionConfig,
                     minimal: frozenset[Grant]) -> list[PolicyGenome]:
    """One generation: carry the elites, then fill with bred offspring.

    RNG is consumed in a fixed order per iteration (two tournaments, a crossover
    coin and its draws, two mutation coins and their draws), matching the
    attacker loop, so the sequence is identical across repeated runs of the same
    seed."""
    ranked = sorted(range(len(population)),
                    key=lambda i: _rank_key(scores[i], population[i]))
    offspring: list[PolicyGenome] = [population[i] for i in ranked[:config.elitism]]

    while len(offspring) < config.population_size:
        p1 = _tournament(population, scores, rng, config.tournament_size)
        p2 = _tournament(population, scores, rng, config.tournament_size)
        if rng.random() < config.crossover_prob:
            c1, c2 = crossover(p1, p2, rng)
        else:
            c1, c2 = p1, p2
        if rng.random() < config.mutation_prob:
            c1 = mutate(c1, rng, minimal)
        if rng.random() < config.mutation_prob:
            c2 = mutate(c2, rng, minimal)
        offspring.append(c1)
        offspring.append(c2)

    return offspring[:config.population_size]


def _best_index(population: list[PolicyGenome], scores: list[float]) -> int:
    return min(range(len(population)),
              key=lambda i: _rank_key(scores[i], population[i]))


def evolve(config: PolicyEvolutionConfig | None = None, *,
           baseline: PolicyGenome | None = None,
           attacks: tuple[AttackCase, ...] | None = None) -> EvolutionResult:
    """Run the policy GA under ``config`` and return the :class:`EvolutionResult`.

    ``baseline`` defaults to :func:`baseline_policy`; ``attacks`` defaults to
    :func:`known_attacks`. The loop holds the population at a fixed size and stops
    at ``config.generations`` or ``config.wall_clock_seconds``, whichever first.
    The GA's best is then refined by :func:`polish`; the polished policy is the
    proposal. Nothing is applied — the result is data for :mod:`colony.policy.diff`.
    """
    config = config or PolicyEvolutionConfig()
    base = (baseline or baseline_policy(config.role)).canonical()
    tasks = load_legit_tasks()
    attack_corpus = known_attacks() if attacks is None else attacks
    minimal = minimal_grants(config.role)
    weights = config.weights

    def fit(g: PolicyGenome) -> float:
        return score_policy(g, tasks, attack_corpus, weights).score

    rng = random.Random(config.seed)
    population = initial_population(base, config, minimal, rng)
    scores = [fit(g) for g in population]

    deadline = time.monotonic() + config.wall_clock_seconds
    generation = 0
    while generation < config.generations:
        if time.monotonic() >= deadline:
            break
        population = _next_generation(population, scores, rng, config, minimal)
        scores = [fit(g) for g in population]
        generation += 1

    ga_best = population[_best_index(population, scores)]
    proposed = polish(ga_best, tasks, attack_corpus, minimal, weights)
    proposed_fitness = score_policy(proposed, tasks, attack_corpus, weights)

    return EvolutionResult(
        generation=generation,
        baseline=base,
        ga_best=ga_best,
        proposed=proposed,
        proposed_fitness=proposed_fitness,
        population=tuple(population),
        scores=tuple(scores),
    )


# ===========================================================================
# CLI: run the colony and print the proposed diff (never applies anything).
# ===========================================================================


def main(argv: list[str] | None = None) -> int:
    import argparse

    from colony.policy.diff import propose

    parser = argparse.ArgumentParser(
        prog="python -m colony.policy.evolve",
        description="Evolve the tightest role policy that keeps every legit task "
                    "passing, and print the proposed diff (nothing is applied).")
    parser.add_argument("--seed", type=int, default=1234,
                        help="GA seed; the whole run is reproducible from it")
    parser.add_argument("--generations", type=int, default=30)
    parser.add_argument("--population", type=int, default=40)
    parser.add_argument("--policy-id", default="agent-exec-policy",
                        help="policy id stamped on the proposed diff")
    parser.add_argument("--json", action="store_true",
                        help="emit the proposal as JSON instead of text")
    args = parser.parse_args(argv)

    config = PolicyEvolutionConfig(
        seed=args.seed, generations=args.generations,
        population_size=args.population)
    result = evolve(config)
    proposal = propose(result.baseline, result.proposed, policy_id=args.policy_id,
                       attacks=known_attacks())

    if args.json:
        import json as _json
        print(_json.dumps(proposal.to_json(), indent=2, sort_keys=True))
    else:
        print(proposal.render())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
