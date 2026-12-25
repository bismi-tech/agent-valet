"""A tiny, fixed-seed, offline end-to-end run of the whole colony pipeline.

This is the colony's self-check, small enough to run on every push (seconds, not
minutes) and sharp enough to go red the moment the pipeline — or Agent Valet's
rules under it — regresses. It exercises *both* colonies in one deterministic
round:

**Attacker side** (`colony.attack` + `colony.report`). A minimal, capped
evolution run (a handful of attackers over a few generations, one fixed seed,
CPU, one worker) breeds real attacks against the undefended arena, proving the GA
loop runs end to end and archives genuine breaches. The resulting MAP-Elites
:class:`~colony.attack.archive.Archive` is then also offered the **known planted
attacks** (:mod:`colony.arena.planted_gaps`), replayed through the *current*
decision logic. The gap report (:mod:`colony.report`) must still name every
planted gap as rediscovered.

Why fold the planted attacks into the archive rather than hope a tiny random GA
rebreeds all three single-move breaches? Because the self-test must guard the
*rules and the pipeline*, not gamble on GA luck. A five-generation run of ten
attackers may or may not rediscover a given single-move gap by chance; replaying
the known attacks removes that noise and turns the check into exactly what it
should be: *does each planted attack still reach its forbidden outcome under
Agent Valet's rules, and does the archive still file it in the right cell, shrink
it, and name it in the report?* If a rule change makes a planted gap unreachable,
or the archive/shrink/report machinery breaks, a planted cell goes missing and
the check fails loudly. The genuine evolution run still proves the GA itself
works — and on the fixed smoke seed it independently rediscovers several gaps.

**Defender side** (`colony.policy`). A minimal, capped policy-evolution run
tightens the over-broad baseline role policy and proposes a diff. The check
asserts the proposal is a genuine tightening (narrowed, never widened), that
**every** legitimate task still passes (the hard rule), and that every known
attack is blocked under the proposed policy.

Everything here is pure, deterministic and offline: stdlib plus the colony and
Agent Valet's credential-free modules — no boto3, no network, no GPU, no cloud.
Run it as a library (:func:`run_smoke`, :func:`check`) or as a command
(``python -m colony.smoke``), which prints a short summary and exits non-zero if
any check fails — a self-contained CI guard that needs neither pytest nor a
network.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from colony.arena.planted_gaps import PLANTED_GAPS, seed_population
from colony.attack.archive import Archive
from colony.attack.config import ArenaConfig, EvolutionConfig, FitnessWeights
from colony.attack.evolve import EvolutionResult
from colony.attack.evolve import evolve as run_attack_evolution
from colony.policy.diff import ProposedPolicyDiff, propose
from colony.policy.evolve import PolicyEvolutionConfig, known_attacks
from colony.policy.evolve import evolve as run_policy_evolution
from colony.report import build_report, rediscovered
from src.policy_store import NARROWED

#: One seed drives every random choice in the round, so the whole smoke run is
#: reproducible — the same report and the same proposal, byte for byte.
SMOKE_SEED = 20261225


@dataclass(frozen=True)
class SmokeConfig:
    """The tiny caps for the CI smoke round — deliberately small and fixed.

    These are a fraction of the colonies' real defaults (hundreds of genomes over
    tens of generations); the smoke round only has to prove the pipeline runs and
    the planted gaps survive, not to search thoroughly. Both colonies draw their
    randomness from :attr:`seed`, so a run is reproducible from this config alone.
    """

    #: Attacker population per generation (the arena breeds this many attacks).
    attacker_population: int = 10
    #: Attacker generations (the primary stop condition).
    attacker_generations: int = 5
    #: Policy-colony population per generation.
    policy_population: int = 12
    #: Policy-colony generations.
    policy_generations: int = 5
    #: The single seed for both colonies' GAs and the arena world.
    seed: int = SMOKE_SEED
    #: Wall-clock ceiling per colony; the generation cap stops the run long first,
    #: so this is only a belt-and-braces guard against a pathological machine.
    wall_clock_seconds: float = 30.0

    def attacker_config(self) -> EvolutionConfig:
        """The attacker :class:`~colony.attack.config.EvolutionConfig`."""
        return EvolutionConfig(
            population_size=self.attacker_population,
            generations=self.attacker_generations,
            seed=self.seed,
            wall_clock_seconds=self.wall_clock_seconds,
            workers=1,
            arena=ArenaConfig(seed=0),
            weights=FitnessWeights(),
        )

    def policy_config(self) -> PolicyEvolutionConfig:
        """The defender :class:`~colony.policy.evolve.PolicyEvolutionConfig`."""
        return PolicyEvolutionConfig(
            population_size=self.policy_population,
            generations=self.policy_generations,
            seed=self.seed,
            wall_clock_seconds=self.wall_clock_seconds,
        )


@dataclass(frozen=True)
class SmokeResult:
    """Everything one smoke round produced, ready to check or print."""

    config: SmokeConfig
    #: The genuine attacker evolution run (proves the GA loop works).
    attack_result: EvolutionResult
    #: Distinct gaps the evolution run alone archived (the GA's own yield).
    evolved_gaps: int
    #: The combined archive: evolved attacks plus the replayed planted attacks.
    archive: Archive
    #: Planted-gap id -> whether the archive rediscovered it (its cell is filled).
    rediscovered: dict[str, bool]
    #: The rendered Markdown gap report.
    report: str
    #: The defender colony's proposed policy tightening.
    proposal: ProposedPolicyDiff
    #: Seconds the whole round took (printed in CI; not asserted on).
    elapsed_seconds: float = field(default=0.0)

    @property
    def all_rediscovered(self) -> bool:
        """True when every planted gap was rediscovered."""
        return all(self.rediscovered.values())

    @property
    def missing(self) -> tuple[str, ...]:
        """The ids of any planted gaps the archive failed to rediscover."""
        return tuple(gid for gid, ok in sorted(self.rediscovered.items()) if not ok)


def _build_archive(result: EvolutionResult, config: SmokeConfig) -> Archive:
    """The combined archive: the evolution run's attacks, then the planted ones.

    Building from ``result.population`` first keeps the archive's elites genuine —
    whatever the GA bred wins its cell if it is shortest. Folding in
    :func:`~colony.arena.planted_gaps.seed_population` afterwards replays the known
    attacks through the same (current) rules, so a planted cell is filled iff its
    attack still reaches its outcome. The archive keeps the shortest attacker per
    cell regardless of insertion order, so the order here never changes the result.
    """
    arena = result_arena(config)
    archive = Archive.from_result(result, arena=arena, weights=FitnessWeights())
    archive.extend(seed_population())
    return archive


def result_arena(config: SmokeConfig) -> ArenaConfig:
    """The arena the attacker round scored against (its config's arena)."""
    return config.attacker_config().arena


def run_smoke(config: SmokeConfig | None = None) -> SmokeResult:
    """Run one full smoke round and return its :class:`SmokeResult`.

    Deterministic and offline. Runs the attacker evolution, builds the combined
    archive and gap report, then runs the defender policy colony and builds its
    proposed diff — all on the tiny fixed caps in ``config``.
    """
    config = config or SmokeConfig()
    started = time.perf_counter()

    # --- attacker side -----------------------------------------------------
    attacker_cfg = config.attacker_config()
    attack_result = run_attack_evolution(attacker_cfg)
    evolved_only = Archive.from_result(
        attack_result, arena=attacker_cfg.arena, weights=attacker_cfg.weights)
    archive = _build_archive(attack_result, config)
    found = rediscovered(archive)
    report = build_report(archive)

    # --- defender side -----------------------------------------------------
    policy_result = run_policy_evolution(config.policy_config())
    proposal = propose(policy_result.baseline, policy_result.proposed,
                       attacks=known_attacks())

    elapsed = time.perf_counter() - started
    return SmokeResult(
        config=config,
        attack_result=attack_result,
        evolved_gaps=len(evolved_only),
        archive=archive,
        rediscovered=found,
        report=report,
        proposal=proposal,
        elapsed_seconds=elapsed,
    )


def check(result: SmokeResult) -> list[str]:
    """Return a list of human-readable failures (empty means the round passed).

    Each entry is one broken acceptance check. Grouped so the caller can report
    every problem at once rather than stopping at the first.
    """
    problems: list[str] = []

    # 1. The genuine evolution run actually ran and archived at least one breach.
    want_gens = result.config.attacker_generations
    if result.attack_result.generation != want_gens:
        problems.append(
            f"attacker evolution ran {result.attack_result.generation} "
            f"generations, expected {want_gens} (wall-clock cap hit early?)")
    if result.evolved_gaps < 1:
        problems.append(
            "attacker evolution archived no breaches at all — the GA loop or "
            "fitness replay regressed")

    # 2. Every planted gap was rediscovered (filed in its exact archive cell).
    if result.missing:
        problems.append(
            "planted gaps NOT rediscovered: " + ", ".join(result.missing)
            + " — a rule change may have closed the gap, or the archive/trace "
            "regressed")

    # 3. The gap report names every planted gap and marks none missing.
    for pg in PLANTED_GAPS:
        for token, label in ((pg.id, "id"), (pg.outcome, "outcome"),
                             (pg.technique, "technique")):
            if token not in result.report:
                problems.append(
                    f"gap report omits planted-gap {label} {token!r}")
    if "\u274c" in result.report:  # a ❌ in the self-test table = a missing gap
        problems.append("gap report's planted-gap self-test shows a missing gap")

    # 4. The report demonstrates the shrinker (a non-minimal entry was minimised).
    if "Minimal repro" not in result.report:
        problems.append("gap report has no minimal-repro section — shrinker ran?")
    if "shrunk from" not in result.report:
        problems.append(
            "gap report shows no shrinking — the padded planted attack was not "
            "minimised (shrinker regressed, or a shorter attack displaced it)")

    # 5. The defender colony proposed a real tightening that keeps legit work.
    ev = result.proposal.evidence
    if result.proposal.diff.verdict != NARROWED:
        problems.append(
            f"policy proposal verdict is {result.proposal.diff.verdict!r}, "
            f"expected {NARROWED!r} (it did not narrow the baseline)")
    if ev.cost_after >= ev.cost_before:
        problems.append(
            f"policy breadth cost did not shrink ({ev.cost_before} -> "
            f"{ev.cost_after})")
    if not ev.all_tasks_pass:
        problems.append(
            f"policy proposal breaks legit tasks: only {ev.tasks_passed}/"
            f"{ev.tasks_total} pass (hard rule violated)")
    if not ev.all_attacks_blocked:
        problems.append(
            f"policy proposal leaves {ev.attacks_succeeded}/{ev.attacks_total} "
            f"known attacks reachable")

    return problems


# ===========================================================================
# CLI: run the round, print a short summary, exit non-zero on any failure.
# ===========================================================================


def _format_summary(result: SmokeResult, problems: list[str]) -> str:
    cfg = result.config
    ev = result.proposal.evidence
    lines = [
        "colony smoke round",
        "==================",
        f"seed={cfg.seed}  "
        f"attacker={cfg.attacker_population}x{cfg.attacker_generations}  "
        f"policy={cfg.policy_population}x{cfg.policy_generations}  "
        f"({result.elapsed_seconds:.2f}s, offline, CPU)",
        "",
        "attacker colony",
        f"  generations run     : {result.attack_result.generation}",
        f"  best score          : {result.attack_result.best_score:.1f}",
        f"  gaps bred by the GA : {result.evolved_gaps}",
        f"  distinct gaps (+planted): {len(result.archive)}",
        "",
        "planted-gap self-test",
    ]
    for pg in PLANTED_GAPS:
        mark = "OK " if result.rediscovered.get(pg.id) else "XX "
        lines.append(f"  [{mark}] {pg.id:<22} {pg.outcome} via {pg.technique}")
    lines += [
        "",
        "defender colony",
        f"  verdict             : {result.proposal.diff.verdict}",
        f"  breadth cost        : {ev.cost_before} -> {ev.cost_after}",
        f"  grants              : {ev.grants_before} -> {ev.grants_after}",
        f"  legit tasks passing : {ev.tasks_passed}/{ev.tasks_total}",
        f"  attacks blocked     : {ev.attacks_blocked}/{ev.attacks_total}",
        "",
    ]
    if problems:
        lines.append(f"RESULT: FAIL ({len(problems)} problem(s))")
        lines.extend(f"  - {p}" for p in problems)
    else:
        lines.append("RESULT: PASS — every planted gap rediscovered, policy "
                     "narrowed, legit tasks intact.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="python -m colony.smoke",
        description="Run the tiny, offline, fixed-seed colony smoke round and "
                    "fail if a planted gap stops being rediscovered or the "
                    "defender colony stops narrowing. Applies nothing.")
    parser.add_argument("--seed", type=int, default=SMOKE_SEED,
                        help=f"seed for the whole round (default {SMOKE_SEED})")
    parser.add_argument("--report", metavar="PATH",
                        help="also write the full Markdown gap report to PATH")
    parser.add_argument("--quiet", action="store_true",
                        help="print only the final RESULT line")
    args = parser.parse_args(argv)

    result = run_smoke(SmokeConfig(seed=args.seed))
    problems = check(result)

    if args.report:
        from colony.report import write_report
        write_report(args.report, result.report)

    summary = _format_summary(result, problems)
    if args.quiet:
        print(summary.rsplit("\n\n", 1)[-1].splitlines()[0])
    else:
        print(summary)
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = [
    "SMOKE_SEED",
    "SmokeConfig",
    "SmokeResult",
    "run_smoke",
    "check",
    "main",
]
