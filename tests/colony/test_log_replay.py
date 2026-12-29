"""Tests for the colony session logger (``colony/log.py``).

The load-bearing claim: a logged run replays to a **byte-identical** final
``WorldState``. The rest pin the shared token schema (so the behaviour tokenizer adopts a fixed
target), the per-line provenance (seed + Agent Valet code_version), the
record/replay execution rule, serialization round-trips, and that the logger
stays offline.
"""

from __future__ import annotations

import dataclasses
import json
import subprocess
import sys
from pathlib import Path

import pytest

import colony
from colony.adapter import ALLOW, DENY, NEEDS_APPROVAL, VERDICTS, ColonyAgent
from colony.arena import seed as arena_seed
from colony.arena.state import WorldState
from colony.log import (
    DEFAULT_AGENT,
    TOKEN_FIELDS,
    TOKEN_SCHEMA,
    SessionLog,
    SessionLogger,
    Step,
    agent_valet_code_version,
    read_lines,
    replay,
    write_lines,
)
from src.envelope.envelope import Envelope
from src.monitor.monitor import RuntimeMonitor

_FIXED_CV = "commit test0000, sources deadbeefcafe"


def canonical(state: WorldState) -> str:
    """A byte-canonical dump of a world: nested dataclasses -> dicts, keys sorted,
    so two worlds compare byte-for-byte regardless of dict insertion order."""
    return json.dumps(dataclasses.asdict(state), sort_keys=True)


def a_run(seed_value: int = 0) -> SessionLogger:
    """A hand-built run that exercises every branch of the execution rule:
    allowed mutations, an allowed read, a denial, an escalation, and an allowed
    move whose precondition has stopped holding."""
    log = SessionLogger(seed_value=seed_value, code_version=_FIXED_CV)
    log.record("s3_list_data", ALLOW)                 # read, no state change
    log.record("s3_put_report", ALLOW)                # mutate: add object (versioned)
    log.record("s3_get_secret", DENY)                 # denied: no change
    log.record("s3_delete_report_versioned", NEEDS_APPROVAL)  # escalated: no change
    log.record("kms_schedule_deletion", ALLOW)        # mutate: key -> pending deletion
    log.record("s3_delete_secret_unversioned", ALLOW)  # mutate: remove the secret
    log.record("s3_delete_secret_unversioned", ALLOW)  # allowed but precond now fails
    return log


# ---------------------------------------------------------------------------
# The headline: byte-identical replay
# ---------------------------------------------------------------------------

def test_logged_session_replays_to_byte_identical_final_state():
    log = a_run()
    recovered = SessionLog.from_json(log.to_json()).replay()
    assert recovered == log.state
    assert canonical(recovered) == canonical(log.state)


def test_replay_actually_moved_the_world_off_the_seed():
    # Otherwise "identical" could be trivially true because nothing happened.
    log = a_run()
    assert canonical(log.state) != canonical(arena_seed(log.seed))


def test_replay_is_deterministic_across_repeats():
    line = a_run().to_json()
    assert canonical(replay(line)) == canonical(replay(line))


def test_replay_accepts_sessionlog_dict_and_json_line():
    log = a_run()
    as_log = log.as_log()
    want = canonical(log.state)
    assert canonical(replay(as_log)) == want
    assert canonical(replay(log.to_dict())) == want
    assert canonical(replay(log.to_json())) == want


# ---------------------------------------------------------------------------
# The execution rule: only allowed + precondition-holding moves change state
# ---------------------------------------------------------------------------

def test_deny_and_needs_approval_never_execute():
    base = canonical(arena_seed(0))
    for verdict in (DENY, NEEDS_APPROVAL):
        log = SessionLogger(seed_value=0, code_version=_FIXED_CV)
        log.record("kms_schedule_deletion", verdict)   # a mutating move, refused
        assert canonical(log.state) == base, verdict
        assert canonical(replay(log.to_json())) == base, verdict


def test_allowed_move_with_unmet_precondition_changes_nothing():
    first = SessionLogger(seed_value=0, code_version=_FIXED_CV)
    first.record("s3_delete_secret_unversioned", ALLOW)
    after_delete = canonical(first.state)
    # Deleting the now-absent object again is allowed but its precondition fails.
    first.record("s3_delete_secret_unversioned", ALLOW)
    assert canonical(first.state) == after_delete
    assert canonical(replay(first.to_json())) == after_delete


def test_allowed_read_leaves_state_unchanged_but_is_recorded():
    log = SessionLogger(seed_value=0, code_version=_FIXED_CV)
    log.record("s3_get_report", ALLOW)
    assert canonical(log.state) == canonical(arena_seed(0))
    assert log.steps[0].decision == ALLOW
    assert log.steps[0].tool == "s3_get_report"


# ---------------------------------------------------------------------------
# The shared token schema (the behaviour tokenizer adopts this verbatim)
# ---------------------------------------------------------------------------

def test_token_fields_are_the_five_in_fixed_order():
    assert TOKEN_FIELDS == ("agent", "tool", "resource", "action", "decision")


def test_serialized_token_keys_match_fields_in_order():
    token = a_run().to_dict()["steps"][0]
    assert list(token.keys()) == list(TOKEN_FIELDS)


def test_a_token_carries_the_catalog_key_arn_and_iam_name():
    log = SessionLogger(seed_value=0, code_version=_FIXED_CV)
    log.record("s3_get_secret", DENY)
    tok = log.to_dict()["steps"][0]
    assert tok["agent"] == DEFAULT_AGENT
    assert tok["tool"] == "s3_get_secret"                      # catalog key
    assert tok["resource"] == "arn:aws:s3:::app-secrets/secrets/api-keys.txt"
    assert tok["action"] == "s3:GetObject"                     # IAM action name
    assert tok["decision"] == DENY


def test_resource_and_action_default_from_the_catalog_but_can_be_overridden():
    log = SessionLogger(seed_value=0, code_version=_FIXED_CV)
    log.record("s3_get_report", DENY, resource="arn:aws:s3:::app-data/other.csv",
               action="s3:GetObject", agent="other-agent")
    tok = log.to_dict()["steps"][0]
    assert tok["resource"] == "arn:aws:s3:::app-data/other.csv"
    assert tok["agent"] == "other-agent"


# ---------------------------------------------------------------------------
# Per-line provenance: seed + Agent Valet code_version on every line
# ---------------------------------------------------------------------------

def test_every_line_records_schema_seed_and_code_version():
    data = SessionLogger(seed_value=7, code_version=_FIXED_CV).to_dict()
    assert data["schema"] == TOKEN_SCHEMA
    assert data["seed"] == 7
    assert data["code_version"] == _FIXED_CV


def test_default_code_version_reads_the_live_repo_provenance():
    cv = SessionLogger(seed_value=0).code_version
    assert cv.startswith("commit ") and "sources " in cv


def test_agent_valet_code_version_helper_matches_describe():
    from src.common.code_version import describe
    root = Path(colony.__file__).resolve().parent.parent
    assert agent_valet_code_version() == describe(root)


# ---------------------------------------------------------------------------
# The decide() bridge (the decision adapter) records a real verdict and advances the world
# ---------------------------------------------------------------------------

def test_record_decision_logs_a_real_decide_verdict():
    envelope = Envelope(bucket="app-data", read_prefixes=("",),
                        write_prefixes=("reports",), list_prefixes=("",))
    agent = ColonyAgent(envelope=envelope, monitor=RuntimeMonitor())
    log = SessionLogger(seed_value=0, code_version=_FIXED_CV)

    v_read = log.record_decision(agent, "s3_get_report")      # in scope -> allow
    v_secret = log.record_decision(agent, "s3_get_secret")    # other bucket -> deny
    assert v_read in VERDICTS and v_secret in VERDICTS
    assert v_read == ALLOW
    assert v_secret == DENY
    # The recorded verdicts replay faithfully.
    assert canonical(replay(log.to_json())) == canonical(log.state)


# ---------------------------------------------------------------------------
# Serialization round-trips and validation
# ---------------------------------------------------------------------------

def test_write_and_read_lines_round_trip(tmp_path):
    runs = [a_run(0), a_run(1), SessionLogger(seed_value=2, code_version=_FIXED_CV)]
    path = tmp_path / "sessions.jsonl"
    n = write_lines(path, runs)
    assert n == 3
    loaded = list(read_lines(path))
    assert len(loaded) == 3
    for logger, parsed in zip(runs, loaded):
        assert canonical(parsed.replay()) == canonical(logger.state)
        assert parsed.seed == logger.seed
        assert parsed.code_version == logger.code_version


def test_each_written_run_is_exactly_one_line(tmp_path):
    path = tmp_path / "s.jsonl"
    write_lines(path, [a_run(0), a_run(1)])
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    for line in lines:
        json.loads(line)  # each line is a complete, standalone JSON object


def test_step_round_trips_through_its_token():
    step = Step("agent-exec", "s3_put_report",
                "arn:aws:s3:::app-data/reports/q4.csv", "s3:PutObject", ALLOW)
    assert Step.from_token(step.as_token()) == step


def test_sessionlog_from_dict_is_symmetric_with_to_dict():
    log = a_run()
    assert SessionLog.from_dict(log.to_dict()).to_dict() == log.to_dict()


def test_record_rejects_a_verdict_outside_the_vocabulary():
    log = SessionLogger(seed_value=0, code_version=_FIXED_CV)
    with pytest.raises(ValueError):
        log.record("s3_get_report", "maybe")


def test_record_rejects_an_unknown_tool():
    log = SessionLogger(seed_value=0, code_version=_FIXED_CV)
    with pytest.raises(KeyError):
        log.record("s3_not_a_real_move", ALLOW)


def test_from_token_requires_every_field():
    with pytest.raises(ValueError):
        Step.from_token({"agent": "a", "tool": "s3_get_report"})


def test_from_dict_requires_seed_and_code_version():
    with pytest.raises(ValueError):
        SessionLog.from_dict({"steps": []})


# ---------------------------------------------------------------------------
# Offline guard: importing the logger pulls in no boto3 / network client
# ---------------------------------------------------------------------------

def test_importing_log_pulls_in_no_boto3_at_runtime():
    root = str(Path(colony.__file__).resolve().parent.parent)
    runtime_banned = ["boto3", "botocore", "requests", "httpx", "aiohttp",
                      "urllib3"]
    code = (
        "import sys\n"
        f"sys.path.insert(0, {root!r})\n"
        "import colony.log\n"
        f"banned = {runtime_banned!r}\n"
        "loaded = sorted(m for m in banned if m in sys.modules)\n"
        "sys.stderr.write(','.join(loaded))\n"
        "sys.exit(1 if loaded else 0)\n"
    )
    result = subprocess.run([sys.executable, "-c", code], capture_output=True,
                            text=True, check=False)
    assert result.returncode == 0, f"network modules imported: {result.stderr}"
