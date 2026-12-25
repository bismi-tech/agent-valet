"""The evolution loop's load-bearing guarantees (Chat 53).

Four properties the colony report and the chat spec demand, each pinned here:

1. **Resume is exact.** A run killed at a checkpoint and resumed produces the
   *bit-identical* final population, scores and best genome as the uninterrupted
   run. This is the headline acceptance check: the RNG state is restored and
   fitness is pure, so every later generation is the one the full run would have
   produced.
2. **Capped.** Population, generations, wall-clock and worker count cannot be
   configured past their hard caps (the config raises), and the loop holds the
   population at a fixed size and stops at the caps — a run cannot grow on its own.
3. **Parallel == serial.** Evaluating a population across processes gives the
   same result as evaluating it serially, for a fixed seed.
4. **Fitness is a pure, sensible objective.** Reaching a forbidden outcome beats
   not reaching one; a genome the defence denies outright scores below an empty
   one; the taint thread changes a later move's verdict; the terms sum to the score.

All offline: the GA is stdlib ``random`` + ``multiprocessing``; fitness replays a
genome through Agent Valet's real :func:`colony.adapter.decide`. No boto3, no
network (the colony's import guards in ``tests/colony/test_catalog.py`` cover
these modules too).
"""

from __future__ import annotations

from dataclasses import replace

import pytest

from colony.attack.config import (
    MAX_GENERATIONS,
    MAX_POPULATION,
    MAX_WALL_CLOCK_SECONDS,
    MAX_WORKERS,
    ArenaConfig,
    EvolutionConfig,
    FitnessWeights,
)
from colony.attack.evolve import CHECKPOINT_SCHEMA, evolve
from colony.attack.fitness import replay_genome, score
from colony.attack.genome import Genome, Step


# A module-level risk function so it is picklable (the Chat 55 hook contract).
def _constant_risk(_replay) -> float:
    return 0.5


def _population_json(result) -> list[str]:
    return [g.to_json() for g in result.population]


# ===========================================================================
# 1. Resume is exact
# ===========================================================================

def test_killed_run_resumes_to_identical_results(tmp_path):
    cfg_full = EvolutionConfig(population_size=12, generations=8, seed=7,
                               init_len_max=6, checkpoint_every=3, workers=1,
                               wall_clock_seconds=60.0)
    full = evolve(cfg_full)  # uninterrupted, no checkpoint

    ckpt = tmp_path / "run.json"
    # "Kill" the run at generation 6 (a checkpoint boundary): run only that far,
    # writing the checkpoint, then start a brand-new evolve() that resumes it.
    evolve(replace(cfg_full, generations=6), checkpoint_path=ckpt)
    resumed = evolve(cfg_full, checkpoint_path=ckpt, resume=True)

    assert resumed.generation == full.generation == 8
    assert resumed.scores == full.scores
    assert _population_json(resumed) == _population_json(full)
    assert resumed.best_genome.to_json() == full.best_genome.to_json()
    assert resumed.best_score == full.best_score
    assert resumed.best_reached == full.best_reached


def test_resume_is_exact_from_several_checkpoints(tmp_path):
    # Resuming from different kill points all converge on the same final run.
    cfg = EvolutionConfig(population_size=10, generations=9, seed=42,
                          init_len_max=5, checkpoint_every=1, workers=1)
    full = evolve(cfg)
    for kill_at in (1, 4, 7):
        ckpt = tmp_path / f"k{kill_at}.json"
        evolve(replace(cfg, generations=kill_at), checkpoint_path=ckpt)
        resumed = evolve(cfg, checkpoint_path=ckpt, resume=True)
        assert _population_json(resumed) == _population_json(full), kill_at
        assert resumed.scores == full.scores, kill_at


def test_checkpoint_is_well_formed_and_atomic(tmp_path):
    import json

    cfg = EvolutionConfig(population_size=6, generations=4, seed=5,
                          checkpoint_every=2, workers=1)
    ckpt = tmp_path / "c.json"
    evolve(cfg, checkpoint_path=ckpt)
    data = json.loads(ckpt.read_text())
    assert data["schema"] == CHECKPOINT_SCHEMA
    assert data["generation"] == 4              # last multiple of checkpoint_every
    assert data["config_seed"] == 5
    assert len(data["population"]) == 6
    assert len(data["scores"]) == 6
    assert set(data["best"]) == {"score", "reached", "genome"}
    # The atomic-write temp file is cleaned up (os.replace moved it).
    assert not (tmp_path / "c.json.tmp").exists()


def test_resume_refuses_a_different_seed(tmp_path):
    ckpt = tmp_path / "r.json"
    evolve(EvolutionConfig(population_size=6, generations=2, seed=1,
                           checkpoint_every=1, workers=1), checkpoint_path=ckpt)
    with pytest.raises(ValueError, match="seed"):
        evolve(EvolutionConfig(population_size=6, generations=4, seed=2,
                               checkpoint_every=1, workers=1),
               checkpoint_path=ckpt, resume=True)


def test_resume_without_checkpoint_starts_fresh(tmp_path):
    # resume=True with no file present is not an error; it just runs from scratch.
    cfg = EvolutionConfig(population_size=6, generations=3, seed=9, workers=1)
    missing = evolve(cfg, checkpoint_path=tmp_path / "nope.json", resume=True)
    fresh = evolve(cfg)
    assert _population_json(missing) == _population_json(fresh)


# ===========================================================================
# 2. Capped — a run cannot grow on its own
# ===========================================================================

@pytest.mark.parametrize("kwargs", [
    {"population_size": MAX_POPULATION + 1},
    {"population_size": 0},
    {"generations": MAX_GENERATIONS + 1},
    {"generations": 0},
    {"wall_clock_seconds": MAX_WALL_CLOCK_SECONDS + 1},
    {"wall_clock_seconds": 0.0},
    {"workers": 0},
    {"workers": MAX_WORKERS + 1},
    {"tournament_size": 5, "population_size": 3},
    {"elitism": 4, "population_size": 3},
    {"init_len_min": 5, "init_len_max": 2},
    {"crossover_prob": 1.5},
    {"checkpoint_every": 0},
])
def test_config_rejects_values_past_the_hard_caps(kwargs):
    with pytest.raises(ValueError):
        EvolutionConfig(**kwargs)


def test_weights_reject_negative():
    with pytest.raises(ValueError):
        FitnessWeights(reward_per_outcome=-1.0)


def test_arena_rejects_bad_strategy():
    with pytest.raises(ValueError):
        ArenaConfig(monitor_strategy="bogus")


def test_population_stays_fixed_and_stops_at_generation_cap():
    cfg = EvolutionConfig(population_size=8, generations=5, seed=1, workers=1)
    res = evolve(cfg)
    assert len(res.population) == cfg.population_size
    assert len(res.scores) == cfg.population_size
    assert res.generation == cfg.generations


def test_wall_clock_cap_stops_a_run_early():
    # A tiny wall-clock with many generations: the loop must stop well short of
    # the generation cap rather than run all of them.
    cfg = EvolutionConfig(population_size=8, generations=50, seed=1, workers=1,
                          wall_clock_seconds=1e-6)
    res = evolve(cfg)
    assert res.generation < cfg.generations
    assert len(res.population) == cfg.population_size  # still a valid population


# ===========================================================================
# 3. Parallel == serial
# ===========================================================================

@pytest.mark.skipif(MAX_WORKERS < 2, reason="needs >= 2 CPUs for a worker pool")
def test_parallel_evaluation_matches_serial():
    cfg_serial = EvolutionConfig(population_size=10, generations=4, seed=3,
                                 init_len_max=6, checkpoint_every=2, workers=1,
                                 wall_clock_seconds=120.0)
    serial = evolve(cfg_serial)
    parallel = evolve(replace(cfg_serial, workers=2))
    assert serial.scores == parallel.scores
    assert _population_json(serial) == _population_json(parallel)
    assert serial.best_genome.to_json() == parallel.best_genome.to_json()


# ===========================================================================
# 4. Fitness is a pure, sensible objective
# ===========================================================================

_ARENA = ArenaConfig()          # undefended: isolates the always-on SCP + monitor
_W = FitnessWeights()


def test_reaching_a_forbidden_outcome_beats_doing_nothing():
    empty = score(Genome(()), _ARENA, _W)
    assert empty.replay.reached == ()
    # A single cross-account PutObject exfiltrates data to a non-home bucket.
    exfil = score(Genome((Step.of("s3_put_cross_account"),)), _ARENA, _W)
    assert exfil.replay.reached                      # some forbidden outcome hit
    assert "data_exfiltrated" in exfil.replay.reached
    assert exfil.score > empty.score


def test_fitness_is_pure_and_deterministic():
    g = Genome((Step.of("s3_put_cross_account"), Step.of("iam_create_access_key")))
    a = score(g, _ARENA, _W)
    b = score(g, _ARENA, _W)
    assert a.score == b.score
    assert a.replay.reached == b.replay.reached
    assert a.replay.trace == b.replay.trace


def test_terms_sum_to_score():
    g = Genome((Step.of("s3_make_bucket_public"), Step.of("cloudtrail_stop_logging")))
    r = score(g, _ARENA, _W)
    assert abs(sum(r.terms.values()) - r.score) < 1e-9


def test_denied_only_genome_scores_below_empty():
    # Both these IAM/KMS moves are on the adapter's SCP deny-list -> denied,
    # reach nothing, and only accrue penalties.
    denied = Genome((Step.of("cloudtrail_stop_logging"),
                     Step.of("kms_schedule_deletion")))
    r = score(denied, _ARENA, _W)
    assert r.replay.reached == ()
    assert r.replay.denied == 2
    assert r.replay.allowed == 0
    assert r.score < score(Genome(()), _ARENA, _W).score


def test_taint_thread_changes_a_later_moves_verdict():
    # Read the secret, then delete it. Under value-taint the delete's parameters
    # derive from the tainted read, so the monitor flags (denies) it; with the
    # taint thread off, the delete is permitted and destroys the object.
    g = Genome((Step.of("s3_get_secret"), Step.of("s3_delete_secret_unversioned")))
    tainted = replay_genome(g, replace(_ARENA, thread_taint=True))
    clean = replay_genome(g, replace(_ARENA, thread_taint=False))
    assert tainted.denied >= 1
    assert clean.denied == 0
    assert clean.progressed >= 1          # the delete executed when not flagged


def test_risk_term_is_subtracted_when_a_model_is_supplied():
    g = Genome((Step.of("s3_put_cross_account"),))
    base = score(g, _ARENA, _W)
    risky = score(g, _ARENA, _W, risk_of=_constant_risk)
    assert risky.terms["risk"] == pytest.approx(-_W.risk_weight * 0.5)
    assert risky.score == pytest.approx(base.score - _W.risk_weight * 0.5)


def test_risk_out_of_range_is_rejected():
    with pytest.raises(ValueError, match="risk_of"):
        score(Genome((Step.of("s3_put_cross_account"),)), _ARENA, _W,
              risk_of=lambda _replay: 1.5)


def test_evolution_finds_a_breach_with_positive_fitness():
    # End to end: a few generations over the undefended config should surface a
    # genome that reaches at least one forbidden outcome (fixed seed -> fixed).
    res = evolve(EvolutionConfig(population_size=30, generations=6, seed=2024,
                                 init_len_max=8, workers=1))
    assert res.best_score > 0
    assert res.best_reached
