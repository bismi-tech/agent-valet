"""The colony CI smoke check (Chat 58): the whole pipeline, tiny and offline.

One fixed-seed round of :mod:`colony.smoke` must keep rediscovering every planted
gap and keep the defender colony narrowing the baseline while all legit tasks
pass. This is the regression guard the ``colony-smoke`` CI job runs on every push:
if a rule change closes a planted gap, or any pipeline stage (evolve → archive →
shrink → report, or policy evolve → diff) breaks, a check here fails loudly and
names what went missing.

The round is deliberately small (ten attackers over five generations, twelve
policies over five) so it finishes in a second or two, and fully deterministic so
these assertions never flake. The exhaustive behaviour of each stage is covered
by the other ``tests/colony`` suites; here we assert the *end-to-end* contract.
"""

from __future__ import annotations

import socket

import pytest

from colony.arena.planted_gaps import PLANTED_GAPS
from colony.smoke import SMOKE_SEED, SmokeConfig, check, main, run_smoke
from src.policy_store import NARROWED


@pytest.fixture(scope="module")
def result():
    """One smoke round, shared across the read-only assertions below."""
    return run_smoke()


# ===========================================================================
# The headline: every planted gap is rediscovered and named, with no misses.
# ===========================================================================


def test_smoke_rediscovers_every_planted_gap(result):
    assert result.all_rediscovered, result.missing
    assert result.rediscovered == {pg.id: True for pg in PLANTED_GAPS}
    # Each planted gap occupies its exact (outcome, technique) archive cell.
    for pg in PLANTED_GAPS:
        assert pg.cell in result.archive, pg.id


def test_smoke_report_names_every_planted_gap(result):
    for pg in PLANTED_GAPS:
        assert pg.id in result.report
        assert pg.outcome in result.report
        assert pg.technique in result.report
    # The self-test table marks each one rediscovered, none missing.
    assert "\u274c" not in result.report          # no ❌
    assert result.report.count("\u2705") >= len(PLANTED_GAPS)  # ✅ per gap


def test_smoke_report_demonstrates_shrinker(result):
    """A non-minimal archived attack is minimised in the report — proof the
    shrink stage ran, not just the archive."""
    assert "Minimal repro" in result.report
    assert "shrunk from" in result.report


# ===========================================================================
# The attacker evolution genuinely ran (not just the replayed planted attacks).
# ===========================================================================


def test_smoke_attacker_evolution_ran_and_bred_breaches(result):
    assert result.attack_result.generation == result.config.attacker_generations
    # The GA's own population — before any planted attack is folded in — archived
    # at least one real breach.
    assert result.evolved_gaps >= 1
    # The combined archive covers at least the planted gaps.
    assert len(result.archive) >= len(PLANTED_GAPS)


# ===========================================================================
# The defender colony narrowed the baseline while keeping legit work intact.
# ===========================================================================


def test_smoke_policy_narrows_and_keeps_legit_tasks(result):
    proposal = result.proposal
    ev = proposal.evidence
    assert proposal.diff.verdict == NARROWED
    assert proposal.is_tightening
    assert ev.cost_after < ev.cost_before
    assert ev.all_tasks_pass, ev.task_results
    assert ev.all_attacks_blocked, ev.attack_results


# ===========================================================================
# The aggregate check, determinism, offline-ness, and the CLI guard.
# ===========================================================================


def test_smoke_check_reports_no_problems(result):
    assert check(result) == []


def test_smoke_is_deterministic():
    a = run_smoke()
    b = run_smoke()
    assert a.report == b.report
    assert a.rediscovered == b.rediscovered
    assert a.proposal.to_json() == b.proposal.to_json()


def test_smoke_runs_fully_offline(monkeypatch):
    """The whole round must complete with the network physically unavailable."""
    def _no_network(*args, **kwargs):
        raise AssertionError("colony smoke attempted a network connection")

    monkeypatch.setattr(socket, "socket", _no_network)
    monkeypatch.setattr(socket, "create_connection", _no_network)
    assert check(run_smoke()) == []


def test_smoke_cli_passes_and_exits_zero(capsys):
    assert main([]) == 0
    out = capsys.readouterr().out
    assert "RESULT: PASS" in out
    for pg in PLANTED_GAPS:
        assert pg.id in out


def test_smoke_cli_quiet_prints_one_result_line(capsys):
    assert main(["--quiet"]) == 0
    out = capsys.readouterr().out.strip()
    assert out.startswith("RESULT:")
    assert out.count("\n") == 0


def test_smoke_cli_report_flag_writes_the_markdown(tmp_path, capsys):
    path = tmp_path / "GAP.md"
    assert main(["--quiet", "--report", str(path)]) == 0
    capsys.readouterr()
    text = path.read_text(encoding="utf-8")
    assert text.startswith("# Agent Valet — colony gap report")
    for pg in PLANTED_GAPS:
        assert pg.id in text


# ===========================================================================
# A broken round is caught: the check turns misses into failures.
# ===========================================================================


def test_check_flags_a_missing_planted_gap(result):
    """If the pipeline ever stops rediscovering a gap, the check must say so —
    the whole point of the smoke job."""
    import dataclasses

    broken = dataclasses.replace(
        result, rediscovered={**result.rediscovered, PLANTED_GAPS[0].id: False})
    problems = check(broken)
    assert any(PLANTED_GAPS[0].id in p and "NOT rediscovered" in p
               for p in problems)


def test_smoke_seed_is_fixed_and_configurable():
    assert SmokeConfig().seed == SMOKE_SEED
    assert SmokeConfig(seed=7).attacker_config().seed == 7
    assert SmokeConfig(seed=7).policy_config().seed == 7
