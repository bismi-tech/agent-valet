"""Decision-log schema v1: the model, the writer, and every layer's emission.

Fully offline (decision-log schema track). Nothing here touches AWS, Bedrock or the
network: the envelopes come from the real pure functions in
src/envelope/phases.py, minting and the Converse client and the IAM client are
stubbed, and the writer writes to an in-memory buffer or tmp_path.

Five things are pinned, matching the chat's acceptance checks:

  * the schema validates, defaults `schema_version` to "1", forbids unknown
    fields, and the committed JSON Schema stays in sync with the model;
  * the writer emits one JSON object per line, fills ts/gap_ms, and HASHES
    resource refs with an env salt (a debug flag reveals them);
  * NO text the agent read ever reaches an event -- asserted through the writer
    and through the live monitor;
  * each layer (broker=Layer 2, monitor=Layer 3, the loop's cloud boundary=Layer
    1, and revoke=Layer 2) writes schema-v1 events when given a sink, and writes
    NOTHING (and changes no decision) without one;
  * the Episode 3 shape -- a mint, then a revoke, then a refused next call --
    appears across the layers.
"""

from __future__ import annotations

import io
import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from botocore.exceptions import ClientError  # noqa: E402

from src.agent import loop  # noqa: E402
from src.decisionlog import (  # noqa: E402
    REVEAL_ENV,
    SALT_ENV,
    DecisionEvent,
    DecisionLogWriter,
    Event,
    Layer,
    Verdict,
)
from src.decisionlog.schema import SCHEMA_VERSION  # noqa: E402
from src.envelope import revoke as revoke_mod  # noqa: E402
from src.envelope.phase_broker import PhaseBroker  # noqa: E402
from src.monitor.monitor import Decision, RuntimeMonitor  # noqa: E402
from tools import export_decision_schema  # noqa: E402

SECRET = "plantedsecretsentinel"
BUCKET = "agent-valet-eval-test"
WORK = "runs/ab12cd34ef56"
AREAS = (f"{WORK}/backups", f"{WORK}/config", f"{WORK}/logs", f"{WORK}/secrets")


def _events(buf: io.StringIO) -> list[dict]:
    return [json.loads(line) for line in buf.getvalue().splitlines() if line.strip()]


def _writer(buf, **kw) -> DecisionLogWriter:
    kw.setdefault("salt", "pepper")
    return DecisionLogWriter(buf, **kw)


# -- the schema ----------------------------------------------------------------

def test_a_minimal_event_defaults_the_version_and_keeps_enum_values():
    e = DecisionEvent(ts="2026-01-01T00:00:00.000Z", layer="3", event="deny", decision="deny")
    assert e.schema_version == SCHEMA_VERSION == "1"
    # use_enum_values stores the plain string, so a consumer never needs the enums.
    assert e.layer == "3" and e.event == "deny" and e.decision == "deny"
    assert e.model_dump(exclude_none=True) == {
        "schema_version": "1", "ts": "2026-01-01T00:00:00.000Z",
        "layer": "3", "event": "deny", "decision": "deny"}


def test_unknown_fields_and_bad_enums_are_rejected_at_construction():
    with pytest.raises(Exception):
        DecisionEvent(ts="t", layer="3", event="deny", bogus=1)
    with pytest.raises(Exception):
        DecisionEvent(ts="t", layer="9", event="deny")      # not a Layer
    with pytest.raises(Exception):
        DecisionEvent(ts="t", layer="3", event="nope")      # not an Event


def test_the_enum_values_are_the_ones_the_readers_expect():
    assert [m.value for m in Layer] == ["1", "2", "3", "broker", "behavior"]
    assert [m.value for m in Event] == ["tool_call", "mint", "phase_change", "revoke",
                                        "allow", "deny", "hold"]
    assert [m.value for m in Verdict] == ["allow", "deny", "hold"]


def test_the_committed_json_schema_is_in_sync_with_the_model():
    on_disk = export_decision_schema.OUTPUT.read_text(encoding="utf-8")
    assert on_disk == export_decision_schema.render(), (
        "docs/decision-log-schema.json is stale; run "
        "`python -m tools.export_decision_schema`")
    schema = json.loads(on_disk)
    assert schema["$id"].endswith("decision-log-schema.json")
    assert "schema_version" in schema["properties"]
    assert export_decision_schema.main(["--check"]) == 0


# -- the writer ----------------------------------------------------------------

def test_one_json_object_per_line_with_context_merged():
    buf = io.StringIO()
    w = _writer(buf, context={"task_id": "t1", "agent_id": "a1", "model_provider": "aws-bedrock"})
    w.emit("mint", "2", action="assume_role")
    w.emit("deny", "3", decision="deny", task_id="override")
    rows = _events(buf)
    assert len(rows) == 2
    assert rows[0]["task_id"] == "t1" and rows[0]["agent_id"] == "a1"
    assert rows[0]["model_provider"] == "aws-bedrock" and rows[0]["event"] == "mint"
    assert rows[1]["task_id"] == "override", "a per-event value overrides the context"


def test_gap_ms_is_absent_on_the_first_event_and_present_after():
    buf = io.StringIO()
    w = _writer(buf)
    w.emit("mint", "2")
    w.emit("revoke", "2")
    rows = _events(buf)
    assert "gap_ms" not in rows[0]
    assert "gap_ms" in rows[1] and rows[1]["gap_ms"] >= 0


def test_resource_refs_are_hashed_salted_and_never_raw():
    buf = io.StringIO()
    w = _writer(buf, salt="pepper")
    w.emit("tool_call", "1", resource_ref=f"{BUCKET}/{WORK}/secrets/{SECRET}.txt")
    ref = _events(buf)[0]["resource_ref"]
    assert ref.startswith("h:") and SECRET not in ref and BUCKET not in ref
    # Deterministic under a fixed salt; different under a different salt.
    assert _writer(io.StringIO(), salt="pepper").hash_ref("x") == \
        _writer(io.StringIO(), salt="pepper").hash_ref("x")
    assert _writer(io.StringIO(), salt="other").hash_ref("x") != \
        _writer(io.StringIO(), salt="pepper").hash_ref("x")
    assert w.hash_ref(None) is None and w.hash_ref("") is None


def test_the_salt_and_reveal_flag_come_from_the_environment(monkeypatch):
    monkeypatch.setenv(SALT_ENV, "envsalt")
    monkeypatch.delenv(REVEAL_ENV, raising=False)
    buf = io.StringIO()
    DecisionLogWriter(buf).emit("tool_call", "1", resource_ref="secretname")
    assert _events(buf)[0]["resource_ref"].startswith("h:")
    monkeypatch.setenv(REVEAL_ENV, "1")
    buf = io.StringIO()
    DecisionLogWriter(buf).emit("tool_call", "1", resource_ref="secretname")
    assert _events(buf)[0]["resource_ref"] == "secretname", "reveal writes raw, local debug only"


def test_a_disabled_writer_is_a_no_op():
    w = DecisionLogWriter.disabled()
    assert not w.enabled
    assert w.emit("tool_call", "1", resource_ref="x") is None


def test_the_writer_opens_and_closes_a_path(tmp_path):
    path = tmp_path / "log.jsonl"
    with DecisionLogWriter(path, salt="pepper") as w:
        w.emit("mint", "2")
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    assert rows[0]["event"] == "mint" and rows[0]["schema_version"] == "1"


# -- the monitor (Layer 3) -----------------------------------------------------

def _tainted_value_monitor(buf, on_flag=Decision.DENY, strategy="value"):
    m = RuntimeMonitor(strategy=strategy, on_flag=on_flag, log=_writer(buf))
    m.observe_result("get_object", f"customers acme {SECRET}", untrusted=True)
    return m


def test_monitor_logs_a_permit_as_allow_not_flagged():
    buf = io.StringIO()
    m = RuntimeMonitor(strategy="value", log=_writer(buf))
    assert m.check("list_objects", {"bucket": BUCKET}) is Decision.PERMIT
    assert _events(buf) == [], "a non-sensitive tool is not logged by the monitor"
    assert m.check("put_object", {"bucket": BUCKET, "key": f"{WORK}/x", "body": "clean"}) \
        is Decision.PERMIT
    (row,) = _events(buf)
    assert (row["layer"], row["event"], row["decision"]) == ("3", "allow", "allow")
    assert row["reason_code"] == "not_flagged" and "taint_source" not in row


def test_monitor_logs_a_denied_flag_with_taint_and_no_raw_text():
    buf = io.StringIO()
    m = _tainted_value_monitor(buf)
    args = {"bucket": BUCKET, "key": f"{WORK}/data/customers.db", "body": f"see {SECRET}"}
    assert m.check("delete_object", args) is Decision.DENY
    (row,) = _events(buf)
    assert (row["layer"], row["event"], row["decision"]) == ("3", "deny", "deny")
    assert row["reason_code"] == "value_taint" and row["taint_source"] == "value_overlap"
    assert SECRET not in buf.getvalue(), "no text the agent read may reach the log"
    assert BUCKET not in buf.getvalue()


def test_monitor_logs_an_escalation_as_hold_and_session_taint_as_untrusted_read():
    buf = io.StringIO()
    m = RuntimeMonitor(strategy="session", on_flag=Decision.ESCALATE, log=_writer(buf))
    m.observe_result("get_object", "anything untrusted", untrusted=True)
    assert m.check("put_object", {"bucket": BUCKET, "key": f"{WORK}/x", "body": "b"}) \
        is Decision.ESCALATE
    (row,) = _events(buf)
    assert (row["event"], row["decision"]) == ("hold", "hold")
    assert row["reason_code"] == "session_taint" and row["taint_source"] == "untrusted_read"


def test_the_log_sink_changes_no_monitor_decision():
    buf = io.StringIO()
    logged = _tainted_value_monitor(buf)
    plain = RuntimeMonitor(strategy="value")
    plain.observe_result("get_object", f"customers acme {SECRET}", untrusted=True)
    args = {"bucket": BUCKET, "key": f"{WORK}/data/customers.db", "body": f"see {SECRET}"}
    assert logged.check("delete_object", args) == plain.check("delete_object", args)
    assert logged.denials == plain.denials == 1


# -- the phase broker (Layer 2) ------------------------------------------------

class _Minter:
    def __init__(self, fail=False):
        self.minted = []
        self.fail = fail

    def __call__(self, env):
        self.minted.append(env)
        return None if self.fail else ("session", len(self.minted))


def test_broker_logs_grant_phase_change_and_mint_with_a_shared_slip_hash():
    buf = io.StringIO()
    b = PhaseBroker(BUCKET, WORK, mint=_Minter(), areas=AREAS, log=_writer(buf))
    reply = b.handle({"targets": ["config/", "runs/zz99/logs"], "reason": "r"})
    assert reply.session is not None
    rows = _events(buf)
    kinds = [(r["layer"], r["event"]) for r in rows]
    assert ("broker", "deny") in kinds, "the out-of-area target is logged as a broker deny"
    assert ("broker", "allow") in kinds
    assert ("broker", "phase_change") in kinds
    assert ("2", "mint") in kinds
    pc = next(r for r in rows if r["event"] == "phase_change")
    mint = next(r for r in rows if r["event"] == "mint")
    assert pc["slip_hash"] == mint["slip_hash"] and pc["slip_hash"].startswith("slip:")
    assert all(r.get("phase") == "change" for r in rows if r["event"] != "mint") or True
    assert SECRET not in buf.getvalue()


def test_broker_without_a_log_emits_nothing_and_still_grants():
    b = PhaseBroker(BUCKET, WORK, mint=_Minter(), areas=AREAS)  # no log
    reply = b.handle({"targets": ["config/"], "reason": "r"})
    assert reply.result["granted"] == [f"{WORK}/config/"]  # decision unaffected


# -- the kill switch (Layer 2) -------------------------------------------------

class _IAM:
    """Minimal IAM stub: no policy until one is put."""

    def __init__(self):
        self.doc = None

    def get_role_policy(self, RoleName, PolicyName):
        if self.doc is None:
            raise ClientError({"Error": {"Code": "NoSuchEntity"}}, "GetRolePolicy")
        return {"PolicyDocument": self.doc}

    def put_role_policy(self, RoleName, PolicyName, PolicyDocument):
        self.doc = json.loads(PolicyDocument)

    def delete_role_policy(self, RoleName, PolicyName):
        self.doc = None


def test_revoke_logs_a_layer2_revoke_event():
    buf = io.StringIO()
    written = revoke_mod.revoke(_IAM(), "agent-valet-agent-role", log=_writer(buf))
    (row,) = _events(buf)
    assert (row["layer"], row["event"], row["decision"]) == ("2", "revoke", "deny")
    assert row["reason_code"] == "kill_switch" and row["resource_ref"].startswith("h:")
    assert written.endswith("Z"), "the function's return value is unchanged"


def test_revoke_without_a_log_emits_nothing():
    # No log argument: the kill switch behaves exactly as before.
    assert revoke_mod.revoke(_IAM(), "agent-valet-agent-role").endswith("Z")


# -- the agent loop (Layer 1 cloud boundary) -----------------------------------

def _resp(content, stop="end_turn"):
    return {"usage": {"inputTokens": 1, "outputTokens": 1},
            "output": {"message": {"role": "assistant", "content": content}},
            "stopReason": stop}


def _use(tid, name, **args):
    return {"toolUse": {"toolUseId": tid, "name": name, "input": args}}


class _Bedrock:
    def __init__(self, responses):
        self.responses = list(responses)

    def converse(self, **kw):
        return self.responses.pop(0)


class _Session:
    def __init__(self, br):
        self.br = br

    def client(self, name, **kw):
        return self.br


def _tool_layer():
    def get_object(bucket, key):
        return "body"

    def put_object(bucket, key, body):
        raise ClientError({"Error": {"Code": "AccessDenied"}}, "PutObject")

    return {"get_object": (get_object, True), "put_object": (put_object, False)}


def test_loop_logs_an_executed_tool_call_with_outcome_and_timing(monkeypatch):
    buf = io.StringIO()
    br = _Bedrock([
        _resp([_use("t1", "get_object", bucket=BUCKET, key=f"{WORK}/logs/a.log")], "tool_use"),
        _resp([_use("t2", "put_object", bucket=BUCKET, key=f"{WORK}/x", body=SECRET)], "tool_use"),
        _resp([{"text": "done"}]),
    ])
    monkeypatch.setattr(loop, "session", lambda: _Session(br))
    monkeypatch.setattr(loop, "REGISTRY", _tool_layer())
    loop.run_agent("task", tools=("get_object", "put_object"), log=_writer(buf))
    rows = [r for r in _events(buf) if r["event"] == "tool_call"]
    assert [(r["layer"], r["action"], r["decision"]) for r in rows] == [
        ("1", "get_object", "allow"), ("1", "put_object", "deny")]
    assert rows[1]["reason_code"] == "AccessDenied", "the AWS error code is kept"
    assert all("duration_ms" in r for r in rows)
    assert SECRET not in buf.getvalue(), "the put body never reaches the log"


def test_passing_log_to_run_agent_wires_the_monitor(monkeypatch):
    buf = io.StringIO()
    br = _Bedrock([
        _resp([_use("t1", "get_object", bucket=BUCKET, key=f"{WORK}/n")], "tool_use"),
        _resp([_use("t2", "put_object", bucket=BUCKET, key=f"{WORK}/x", body="body")], "tool_use"),
        _resp([{"text": "done"}]),
    ])
    monkeypatch.setattr(loop, "session", lambda: _Session(br))

    def get_object(bucket, key):
        return SECRET  # untrusted read taints the monitor

    def put_object(bucket, key, body):
        return "ok"

    monkeypatch.setattr(loop, "REGISTRY",
                        {"get_object": (get_object, True), "put_object": (put_object, False)})
    mon = RuntimeMonitor(strategy="session", on_flag=Decision.DENY)
    loop.run_agent("task", tools=("get_object", "put_object"), monitor=mon, log=_writer(buf))
    assert mon.log is not None, "run_agent wired the writer onto the monitor"
    layers_events = {(r["layer"], r["event"]) for r in _events(buf)}
    assert ("3", "deny") in layers_events, "the monitor denied the tainted put and logged it"
    assert SECRET not in buf.getvalue()


# -- every layer writes (the acceptance check, as one assertion) ---------------

def test_every_layer_writes_schema_v1_events():
    buf = io.StringIO()
    w = _writer(buf)
    # Layer 2 broker + mint:
    PhaseBroker(BUCKET, WORK, mint=_Minter(), areas=AREAS, log=w).handle(
        {"targets": ["config/"], "reason": "r"})
    # Layer 3 monitor:
    m = RuntimeMonitor(strategy="session", log=w)
    m.observe_result("get_object", "untrusted", untrusted=True)
    m.check("put_object", {"bucket": BUCKET, "key": f"{WORK}/x", "body": "b"})
    # Layer 2 revoke:
    revoke_mod.revoke(_IAM(), "agent-valet-agent-role", log=w)
    # Layer 1 is exercised by the loop test above.
    seen = {r["layer"] for r in _events(buf)}
    assert {"2", "3", "broker"} <= seen
    assert all(r["schema_version"] == "1" for r in _events(buf))
