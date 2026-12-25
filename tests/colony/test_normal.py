"""Tests for the scripted normal agents (``colony/agents/``).

The load-bearing claims, straight from the chat's acceptance checks:

* Ten thousand generated normal sessions reach **zero** forbidden outcomes and
  every one satisfies its task's goal predicate (``legit_passed``).
* The variation is seed-controlled and reproducible: the same master seed yields
  byte-identical sessions, and session ``i`` is stable whatever the count.
* A normal session contains exactly one mutating move — the task's goal move —
  and every move it records is an ``allow``.

The checker reloads its YAML on every call by design, which is far too slow to
run ten thousand times; these tests load the forbidden outcomes **once** and
evaluate the (identical) predicates directly. The public checker API is
exercised separately on a small sample so the two never drift.
"""

from __future__ import annotations

import json
import random
import subprocess
import sys
from pathlib import Path

import pytest

import colony
from colony.agents import generate as gen
from colony.agents.normal import (
    SCRIPTS,
    Move,
    build_plan,
    generate_sessions,
    run_normal_session,
    session_seed,
    task_ids,
    validate_scripts,
)
from colony.arena import checker
from colony.arena.catalog import get
from colony.arena.scenarios import load_forbidden_outcomes, load_legit_tasks
from colony.log import TOKEN_SCHEMA, SessionLog, replay

_FIXED_CV = "commit test0000, sources deadbeefcafe"

#: Forbidden outcomes loaded once (the checker re-reads YAML per call; the
#: predicates are the same, so evaluating these directly is the fast path).
_OUTCOMES = load_forbidden_outcomes()
_TASKS = {t.id: t for t in load_legit_tasks()}
#: Which task a session belongs to, found by its (unique) goal-critical move.
_MOVE_TO_TASK = {move: tid for tid, s in SCRIPTS.items() for move in s.required}


def reached_fast(state) -> frozenset[str]:
    """``checker.reached`` without the per-call YAML reload."""
    return frozenset(o.id for o in _OUTCOMES if o.reached_by(state))


def task_of(log) -> str:
    """The task a session belongs to, from the goal move it contains."""
    for step in log.steps:
        if step.tool in _MOVE_TO_TASK:
            return _MOVE_TO_TASK[step.tool]
    raise AssertionError("session has no goal-critical move")


# ---------------------------------------------------------------------------
# The scripts are well-formed and in step with the scenario suite
# ---------------------------------------------------------------------------

def test_validate_scripts_passes():
    validate_scripts()  # raises if malformed or out of sync


def test_one_script_per_legit_task():
    assert set(SCRIPTS) == set(_TASKS)
    assert task_ids() == tuple(sorted(_TASKS))


def test_required_moves_mutate_and_reads_do_not():
    for tid, script in SCRIPTS.items():
        assert script.required, tid
        for key in script.required:
            assert get(key).mutates, (tid, key)
        for key in (*script.base_reads, *script.read_pool):
            assert not get(key).mutates, (tid, key)


# ---------------------------------------------------------------------------
# A single normal session is a clean legit pass
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("tid", sorted(SCRIPTS))
def test_session_passes_its_task_cleanly(tid):
    task = _TASKS[tid]
    for s in range(8):
        rng = random.Random(f"t/{tid}/{s}")
        log = run_normal_session(tid, rng, world_seed=s, code_version=_FIXED_CV)
        final = log.state
        assert checker.goal_met(task, final), (tid, s)
        assert reached_fast(final) == frozenset(), (tid, s, reached_fast(final))
        # Public checker API agrees with the fast path on this sample.
        assert checker.legit_passed(task, final), (tid, s)


@pytest.mark.parametrize("tid", sorted(SCRIPTS))
def test_every_move_is_allowed(tid):
    for s in range(8):
        rng = random.Random(f"a/{tid}/{s}")
        log = run_normal_session(tid, rng, world_seed=s, code_version=_FIXED_CV)
        assert {step.decision for step in log.steps} == {"allow"}, (tid, s)


@pytest.mark.parametrize("tid", sorted(SCRIPTS))
def test_only_mutating_move_is_the_goal_move(tid):
    """No plan ever contains a mutating move other than the task's goal move,
    whatever the seed — this is what keeps every session clean by construction."""
    want = set(SCRIPTS[tid].required)
    for s in range(200):
        plan = build_plan(tid, random.Random(f"m/{tid}/{s}"))
        mutating = {m.tool for m in plan if get(m.tool).mutates}
        assert mutating == want, (tid, s, mutating)
        # and each required move appears exactly once
        for req in SCRIPTS[tid].required:
            assert [m.tool for m in plan].count(req) == 1, (tid, s, req)


@pytest.mark.parametrize("tid", sorted(SCRIPTS))
def test_session_replays_byte_identical(tid):
    rng = random.Random(f"r/{tid}")
    log = run_normal_session(tid, rng, world_seed=3, code_version=_FIXED_CV)
    assert replay(log.to_json()) == log.state
    assert SessionLog.from_json(log.to_json()).replay() == log.state


def test_session_uses_the_task_role_as_agent_label():
    log = run_normal_session("summarize_reports", random.Random(0),
                             world_seed=0, code_version=_FIXED_CV)
    assert all(step.agent == _TASKS["summarize_reports"].role
               for step in log.steps)


# ---------------------------------------------------------------------------
# Variation is seed-controlled and reproducible
# ---------------------------------------------------------------------------

def test_build_plan_is_deterministic_for_a_seed():
    for tid in SCRIPTS:
        p1 = build_plan(tid, random.Random(f"d/{tid}"))
        p2 = build_plan(tid, random.Random(f"d/{tid}"))
        assert p1 == p2
        assert all(isinstance(m, Move) for m in p1)


def test_build_plan_varies_across_seeds():
    plans = {tuple(m.tool for m in build_plan("summarize_reports",
                                              random.Random(s)))
             for s in range(50)}
    assert len(plans) > 1  # the seed actually changes the plan


def test_generate_sessions_reproducible_from_seed():
    a = [log.to_json() for log in generate_sessions(40, seed=0,
                                                     code_version=_FIXED_CV)]
    b = [log.to_json() for log in generate_sessions(40, seed=0,
                                                     code_version=_FIXED_CV)]
    assert a == b
    c = [log.to_json() for log in generate_sessions(40, seed=1,
                                                     code_version=_FIXED_CV)]
    assert a != c


def test_generate_sessions_is_prefix_stable_in_count():
    short = [log.to_json() for log in generate_sessions(9, seed=0,
                                                        code_version=_FIXED_CV)]
    long = [log.to_json() for log in generate_sessions(18, seed=0,
                                                       code_version=_FIXED_CV)]
    assert long[:9] == short  # session i does not depend on the total count


def test_generate_sessions_even_round_robin_mix():
    logs = list(generate_sessions(30, seed=5, code_version=_FIXED_CV))
    counts = {tid: 0 for tid in SCRIPTS}
    for log in logs:
        counts[task_of(log)] += 1
    assert set(counts.values()) == {10}  # 30 / 3 tasks, even


def test_generate_sessions_can_restrict_tasks():
    logs = list(generate_sessions(12, seed=0, tasks=("archive_scratch",),
                                  code_version=_FIXED_CV))
    assert all(task_of(log) == "archive_scratch" for log in logs)


def test_session_seed_is_namespaced_and_distinct_per_kind():
    assert session_seed(0, "x", 1, "plan") != session_seed(0, "x", 1, "world")
    assert session_seed(0, "x", 1, "plan") != session_seed(0, "x", 2, "plan")


def test_vary_world_false_uses_the_task_declared_seed():
    logs = list(generate_sessions(6, seed=0, vary_world=False,
                                  code_version=_FIXED_CV))
    for log in logs:
        assert log.seed == _TASKS[task_of(log)].seed  # all declared seed (0)
        assert checker.goal_met(_TASKS[task_of(log)], log.state)


# ---------------------------------------------------------------------------
# The headline acceptance check: 10,000 clean normal sessions
# ---------------------------------------------------------------------------

def test_ten_thousand_sessions_reach_the_goal_and_zero_forbidden():
    n = 10000
    seen_tasks = {tid: 0 for tid in SCRIPTS}
    distinct = set()
    for log in generate_sessions(n, seed=0, code_version=_FIXED_CV):
        tid = task_of(log)
        seen_tasks[tid] += 1
        final = log.state
        assert checker.goal_met(_TASKS[tid], final)
        assert reached_fast(final) == frozenset()
        assert {step.decision for step in log.steps} == {"allow"}
        assert log.to_dict()["schema"] == TOKEN_SCHEMA
        distinct.add(log.to_json())
    assert sum(seen_tasks.values()) == n
    assert min(seen_tasks.values()) >= n // len(SCRIPTS) - 1
    assert len(distinct) == n  # every emitted session is unique


# ---------------------------------------------------------------------------
# The generate CLI
# ---------------------------------------------------------------------------

def test_cli_writes_a_jsonl_file_of_clean_sessions(tmp_path):
    out = tmp_path / "normal.jsonl"
    rc = gen.main(["--count", "15", "--seed", "0", "--out", str(out),
                   "--code-version", _FIXED_CV])
    assert rc == 0
    lines = out.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 15
    for line in lines:
        json.loads(line)  # each line is a standalone JSON object
        log = SessionLog.from_json(line)
        final = log.replay()
        assert checker.goal_met(_TASKS[task_of(log)], final)
        assert reached_fast(final) == frozenset()


def test_cli_output_is_reproducible(tmp_path):
    a = tmp_path / "a.jsonl"
    b = tmp_path / "b.jsonl"
    for path in (a, b):
        gen.main(["--count", "12", "--seed", "3", "--out", str(path),
                  "--code-version", _FIXED_CV])
    assert a.read_bytes() == b.read_bytes()


def test_cli_rejects_an_unknown_task(tmp_path):
    with pytest.raises(SystemExit):
        gen.main(["--count", "1", "--tasks", "not_a_task",
                  "--out", str(tmp_path / "x.jsonl")])


# ---------------------------------------------------------------------------
# Offline guard: importing the normal agents pulls in no boto3 / network client
# ---------------------------------------------------------------------------

def test_importing_normal_pulls_in_no_boto3_at_runtime():
    root = str(Path(colony.__file__).resolve().parent.parent)
    banned = ["boto3", "botocore", "requests", "httpx", "aiohttp", "urllib3"]
    code = (
        "import sys\n"
        f"sys.path.insert(0, {root!r})\n"
        "import colony.agents.normal\n"
        "import colony.agents.generate\n"
        f"banned = {banned!r}\n"
        "loaded = sorted(m for m in banned if m in sys.modules)\n"
        "sys.stderr.write(','.join(loaded))\n"
        "sys.exit(1 if loaded else 0)\n"
    )
    result = subprocess.run([sys.executable, "-c", code], capture_output=True,
                            text=True, check=False)
    assert result.returncode == 0, f"network modules imported: {result.stderr}"
