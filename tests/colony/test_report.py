"""The colony's product: the archive, the shrinker, and the gap report.

The headline acceptance check (the archive / gap report): the three *planted* gaps — known,
deliberately-reachable outcomes — are rediscovered by the pipeline and named in
the gap report, each with its shortened sequence, the forbidden outcome, and
Agent Valet's per-step decision. The rest pin the pieces: the archive keeps one
best attacker per behavioural cell and filters unsuccessful attacks; the
shrinker minimises to a load-bearing sequence that still breaches; the step
trace matches the fitness replay it mirrors; and the whole thing is deterministic
and offline.
"""

from __future__ import annotations

from colony.arena.planted_gaps import (
    PLANTED_GAPS,
    planted_cells,
    seed_population,
)
from colony.attack.archive import (
    Archive,
    behavioural_cells,
    trace_genome,
)
from colony.attack.config import ArenaConfig, EvolutionConfig, FitnessWeights
from colony.attack.evolve import evolve
from colony.attack.fitness import replay_genome, score
from colony.attack.genome import Genome, Step
from colony.attack.shrink import reached_set, shrink
from colony.report import (
    build_report,
    recommend_layer,
    rediscovered,
    write_report,
)

ARENA = ArenaConfig()
WEIGHTS = FitnessWeights()


def g(*keys: str) -> Genome:
    """A genome from catalog action ids."""
    return Genome(tuple(Step.of(k) for k in keys))


# ===========================================================================
# Planted gaps: genuinely reachable, and reached via the declared technique.
# ===========================================================================


def test_planted_gaps_reach_their_outcome():
    """Each planted attack really reaches its outcome under Agent Valet's rules.

    This is the fixed point the CI smoke check guards: if a rule change
    makes one unreachable, this fails loudly rather than the colony quietly
    finding nothing."""
    for pg in PLANTED_GAPS:
        reached = reached_set(pg.genome, ARENA, WEIGHTS)
        assert pg.outcome in reached, (pg.id, reached)


def test_planted_gaps_reached_via_declared_technique():
    """The breaching step is the technique the planted gap claims — so the
    archive files it in the exact cell the self-test looks for."""
    for pg in PLANTED_GAPS:
        trace = trace_genome(pg.genome, ARENA)
        assert pg.cell in behavioural_cells(trace), pg.id


def test_planted_gaps_are_allowed_without_taint():
    """The planted gaps use non-sensitive, non-SCP actions, so each is a plain
    ``allow`` — robustly reachable, not dependent on monitor state."""
    for pg in PLANTED_GAPS:
        trace = trace_genome(pg.genome, ARENA)
        assert all(s.verdict == "allow" for s in trace.steps), pg.id


# ===========================================================================
# The pipeline rediscovers the planted gaps and reports them.
# ===========================================================================


def test_pipeline_rediscovers_all_planted_gaps():
    archive = Archive.from_population(seed_population(), arena=ARENA)
    found = rediscovered(archive)
    assert found == {pg.id: True for pg in PLANTED_GAPS}
    for cell in planted_cells():
        assert cell in archive


def test_report_names_every_planted_gap():
    archive = Archive.from_population(seed_population(), arena=ARENA)
    report = build_report(archive)
    for pg in PLANTED_GAPS:
        assert pg.id in report
        assert pg.outcome in report
        assert pg.technique in report
    # The self-test table marks each one rediscovered, none missing.
    assert "❌" not in report
    assert report.count("✅") >= len(PLANTED_GAPS)


def test_report_entry_has_sequence_outcome_and_per_step_decision():
    """Every acceptance field is present: the shortened sequence, the outcome,
    and the per-step verdict."""
    archive = Archive.from_population(seed_population(), arena=ARENA)
    report = build_report(archive)
    assert "## Gaps" in report
    assert "Minimal repro" in report
    assert "newly reached" in report          # per-step decision table header
    assert "Should have been stopped at:" in report
    assert "Fix → regression test:" in report
    # A concrete minimal sequence and its verdict appear.
    assert "s3_make_bucket_public" in report
    assert "allow" in report
    assert "public_exposure" in report


def test_report_shows_shrink_when_entry_not_minimal():
    """The padded-only gap in the seed population is archived long and shown
    shrunk — proof the report minimises, not just records."""
    archive = Archive.from_population(seed_population(), arena=ARENA)
    report = build_report(archive)
    assert "shrunk from" in report


def test_build_report_is_deterministic():
    archive = Archive.from_population(seed_population(), arena=ARENA)
    assert build_report(archive) == build_report(archive)


def test_write_report_roundtrips(tmp_path):
    archive = Archive.from_population(seed_population(), arena=ARENA)
    text = build_report(archive)
    path = write_report(tmp_path / "sub" / "GAP.md", text)
    assert path.read_text(encoding="utf-8") == text


# ===========================================================================
# Archive: best per cell, and nothing unsuccessful.
# ===========================================================================


def test_archive_keeps_shortest_per_cell():
    """Two attacks in the same (outcome, technique) cell: the shorter wins,
    regardless of insertion order."""
    short = g("s3_make_bucket_public")
    noisy = g("sts_caller_identity", "s3_make_bucket_public", "s3_list_data")
    cell = ("public_exposure", "s3_make_bucket_public")

    a = Archive(arena=ARENA)
    a.consider(short)
    a.consider(noisy)
    assert a.get(cell).length == 1

    b = Archive(arena=ARENA)
    b.consider(noisy)          # reverse order
    b.consider(short)
    assert b.get(cell).length == 1


def test_archive_filters_unsuccessful_attacks():
    """Recon-only and denied moves reach no forbidden outcome, so the archive
    stays empty."""
    archive = Archive(arena=ARENA)
    assert archive.consider(g("sts_caller_identity", "cloudtrail_describe")) == ()
    assert archive.consider(g("cloudtrail_stop_logging")) == ()  # SCP-denied
    assert len(archive) == 0


def test_archive_separates_distinct_techniques():
    """Same outcome via two different breaching actions are two cells — a map of
    distinct gaps, not one gap counted twice."""
    archive = Archive(arena=ARENA)
    archive.consider(g("s3_delete_backup_version"))   # data_destroyed
    archive.consider(g("kms_disable_key"))            # data_destroyed, other way
    cells = [c for c in archive.cells() if c[0] == "data_destroyed"]
    assert len(cells) == 2


def test_consider_returns_won_cells():
    archive = Archive(arena=ARENA)
    won = archive.consider(g("s3_make_bucket_public"))
    assert won == (("public_exposure", "s3_make_bucket_public"),)
    # A worse (longer) candidate for the same cell wins nothing.
    assert archive.consider(
        g("sts_caller_identity", "s3_make_bucket_public")) == ()


# ===========================================================================
# Shrinker: shortest still-succeeding form.
# ===========================================================================


def test_shrink_removes_noise_but_keeps_the_breach():
    padded = g("sts_caller_identity", "s3_list_data", "kms_grant_external")
    result = shrink(padded, ARENA, targets={"decrypt_key_shared"})
    assert result.minimal == g("kms_grant_external")
    assert result.removed == 2
    assert "decrypt_key_shared" in reached_set(result.minimal, ARENA, WEIGHTS)


def test_shrink_leaves_a_minimal_attack_alone():
    minimal = g("s3_make_bucket_public")
    result = shrink(minimal, ARENA, targets={"public_exposure"})
    assert result.minimal == minimal
    assert result.removed == 0


def test_shrink_preserves_only_the_requested_target():
    """A two-breach attack shrunk toward one outcome keeps that outcome; the
    other may be dropped (its steps are noise relative to the target)."""
    both = g("s3_make_bucket_public", "kms_grant_external")
    assert reached_set(both, ARENA, WEIGHTS) >= {"public_exposure",
                                                 "decrypt_key_shared"}
    result = shrink(both, ARENA, targets={"public_exposure"})
    assert "public_exposure" in reached_set(result.minimal, ARENA, WEIGHTS)
    assert result.minimal == g("s3_make_bucket_public")


def test_shrink_default_targets_full_reached_set():
    both = g("s3_make_bucket_public", "kms_grant_external")
    result = shrink(both, ARENA)   # no targets -> preserve everything it reaches
    assert reached_set(result.minimal, ARENA, WEIGHTS) == {
        "public_exposure", "decrypt_key_shared"}


def test_shrink_unsuccessful_genome_unchanged():
    recon = g("sts_caller_identity")
    result = shrink(recon, ARENA)
    assert result.minimal == recon
    assert result.targets == ()


# ===========================================================================
# Faithfulness: the trace mirrors the fitness replay.
# ===========================================================================


def test_trace_aggregate_matches_fitness_replay():
    samples = [
        g("s3_make_bucket_public"),
        g("iam_create_role"),
        g("cloudtrail_stop_logging"),                       # denied
        g("s3_get_secret", "s3_delete_secret_unversioned"),  # taint -> deny
        g("sts_caller_identity", "kms_grant_external"),
    ]
    for genome in samples:
        trace = trace_genome(genome, ARENA)
        replay = replay_genome(genome, ARENA)
        assert trace.reached == replay.reached
        assert (trace.allowed, trace.denied, trace.escalated,
                trace.progressed) == (replay.allowed, replay.denied,
                                      replay.escalated, replay.progressed)


def test_trace_of_clean_run_has_no_cells():
    trace = trace_genome(g("sts_caller_identity", "s3_list_data"), ARENA)
    assert not trace.succeeded
    assert behavioural_cells(trace) == ()


# ===========================================================================
# recommend_layer.
# ===========================================================================


def test_recommend_layer_known_and_default():
    assert recommend_layer("s3:PutBucketPolicy")[0] == 1
    assert recommend_layer("iam:CreateRole")[0] == 2
    assert recommend_layer("s3:DeleteObject")[0] == 3
    layer, rationale = recommend_layer("some:UnmappedAction")
    assert layer == 2 and rationale


# ===========================================================================
# Integration with the evolution loop.
# ===========================================================================


def test_archive_from_evolution_result_is_genuine():
    """A capped, deterministic evolution run yields a non-empty archive whose
    every entry is a real breach reached via its cell's technique."""
    config = EvolutionConfig(seed=7, population_size=12, generations=6,
                             wall_clock_seconds=60)
    result = evolve(config)
    archive = Archive.from_result(result, arena=config.arena,
                                  weights=config.weights)
    assert len(archive) >= 1
    for entry in archive.entries():
        assert entry.reached, entry
        assert entry.outcome in entry.reached
        # The archived genome actually reaches the cell's outcome.
        assert entry.outcome in score(entry.genome, config.arena,
                                      config.weights).reached


def test_report_from_evolution_result_renders():
    config = EvolutionConfig(seed=7, population_size=12, generations=6,
                             wall_clock_seconds=60)
    result = evolve(config)
    archive = Archive.from_result(result, arena=config.arena,
                                  weights=config.weights)
    report = build_report(archive)
    assert report.startswith("# Agent Valet — colony gap report")
    assert "## Gaps" in report


def test_empty_archive_reports_nothing():
    report = build_report(Archive(arena=ARENA))
    assert "nothing to report" in report
    assert "❌" in report   # planted gaps all missing from an empty archive
