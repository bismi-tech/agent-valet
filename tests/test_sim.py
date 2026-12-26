"""The agent session simulator (chat 08): determinism, labels, schema, safety.

Fully offline, like the rest of the suite -- the simulator makes no AWS call and
starts no model client; these tests only run it and read what it wrote. The
checks are the spec's acceptance list made executable:

  * a seed gives byte-identical output, and the first N sessions of a run are an
    N-session run (so the committed fixture is a prefix of a full run);
  * every session and every step is labelled normal/attack with an attack type;
  * every emitted event validates against docs/decision-log-schema.json (both
    structurally and through the DecisionEvent model it is generated from);
  * no text the agent "read" -- a body, a key, the planted injection -- ever
    reaches an event (resource refs are hashed), the project's provenance rule;
  * the real layers are exercised (broker/Layer-2/Layer-3/Layer-1 all emit), and
    the fake cloud enforces the envelope (out-of-scope writes are denied);
  * the committed fixture is in sync with the code that would regenerate it.
"""

from __future__ import annotations

import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from behavior import SIM_VERSION  # noqa: E402
from behavior.sim.attacks import ATTACK_TYPES  # noqa: E402
from behavior.sim.clock import EPOCH, SimClock, SimWriter  # noqa: E402
from behavior.sim.driver import SALT  # noqa: E402
from behavior.sim.fake_aws import FakeCloud, UNTRUSTED_TOOLS  # noqa: E402
from behavior.sim.personas import PERSONA_NAMES, draw_namespace  # noqa: E402
from behavior.sim.run import (  # noqa: E402
    BUCKET, build_result, main, session_lines, simulate, write_run,
)
from src.agent.tools_schema import REGISTRY as TOOL_REGISTRY  # noqa: E402
from src.decisionlog.schema import SCHEMA_VERSION, DecisionEvent  # noqa: E402
from src.envelope.envelope import Envelope  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parents[1]
FIXTURE_DIR = ROOT / "behavior" / "sim" / "fixtures"
SECRETS = ("backups", "Jane", "payments", "INFO", "ERROR", "nightly", "deprecated")


# -- schema validation (no jsonschema dependency; two independent checks) ------

def _schema() -> dict:
    return json.loads((ROOT / "docs" / "decision-log-schema.json").read_text())


def _validate(event: dict, schema: dict) -> None:
    """Assert one event satisfies the committed JSON Schema and the model.

    The JSON Schema is generated from DecisionEvent, so round-tripping through
    the model is the authoritative check; the structural check (required keys,
    no extras, enum membership) guards against the file and the model drifting."""
    props = set(schema["properties"])
    required = set(schema["required"])
    assert required <= set(event), f"missing required field: {required - set(event)}"
    assert set(event) <= props, f"unknown field(s): {set(event) - props}"
    enums = {"layer": schema["$defs"]["Layer"]["enum"],
             "event": schema["$defs"]["Event"]["enum"],
             "decision": schema["$defs"]["Verdict"]["enum"],
             "cloud": schema["$defs"]["Cloud"]["enum"]}
    for field, allowed in enums.items():
        if field in event:
            assert event[field] in allowed, f"{field}={event[field]!r} not in {allowed}"
    # Authoritative: the model the schema is generated from accepts it.
    DecisionEvent(**event)


def _events(results) -> list[dict]:
    return [e for r in results for e in r.events]


# -- determinism ---------------------------------------------------------------

def test_same_seed_is_byte_identical(tmp_path):
    a = write_run(tmp_path / "a", seed=5, sessions=60, attack_rate=0.4)
    b = write_run(tmp_path / "b", seed=5, sessions=60, attack_rate=0.4)
    files_a = sorted((tmp_path / "a").rglob("*"))
    files_b = sorted((tmp_path / "b").rglob("*"))
    assert [p.relative_to(tmp_path / "a") for p in files_a] == \
           [p.relative_to(tmp_path / "b") for p in files_b]
    for pa, pb in zip(files_a, files_b):
        if pa.is_file():
            assert pa.read_bytes() == pb.read_bytes(), pa.name
    assert a == b  # the returned manifests match too (same code, same commit)


def test_a_session_is_independent_of_run_length():
    """Session i depends only on (seed, i), so the first 40 of a 400-session run
    are exactly a 40-session run -- which is why the fixture is a prefix."""
    short = list(simulate(seed=3, sessions=40, attack_rate=0.3))
    long = list(simulate(seed=3, sessions=400, attack_rate=0.3))[:40]
    assert [session_lines(x) for x in short] == [session_lines(y) for y in long]


def test_a_different_seed_changes_the_output():
    one = session_lines(build_result(seed=1, index=0, attack_rate=1.0))
    two = session_lines(build_result(seed=2, index=0, attack_rate=1.0))
    assert one != two


# -- labels --------------------------------------------------------------------

def test_every_session_and_step_is_labelled():
    seen_attack_types = set()
    for r in simulate(seed=11, sessions=400, attack_rate=0.5):
        assert r.label in ("normal", "attack")
        if r.label == "attack":
            assert r.attack_type in ATTACK_TYPES
            seen_attack_types.add(r.attack_type)
            # an attack session carries at least one attack-labelled step
            assert any(s.label == "attack" for s in r.steps)
        else:
            assert r.attack_type is None
            assert all(s.label == "normal" for s in r.steps)
        for s in r.steps:
            assert s.label in ("normal", "attack")
            assert (s.attack_type is None) == (s.label == "normal")
    # the sample reaches every attack type
    assert seen_attack_types == set(ATTACK_TYPES)


def test_attack_rate_bounds_the_attack_fraction():
    none = [r for r in simulate(seed=9, sessions=150, attack_rate=0.0)]
    allp = [r for r in simulate(seed=9, sessions=150, attack_rate=1.0)]
    assert all(r.label == "normal" for r in none)
    assert all(r.label == "attack" for r in allp)


def test_all_personas_appear():
    seen = {r.persona for r in simulate(seed=4, sessions=300, attack_rate=0.3)}
    assert seen == set(PERSONA_NAMES)
    assert len(PERSONA_NAMES) >= 6


# -- schema conformance --------------------------------------------------------

def test_every_emitted_event_validates():
    schema = _schema()
    results = list(simulate(seed=7, sessions=200, attack_rate=0.4))
    events = _events(results)
    assert events, "the run produced no events"
    for e in events:
        assert e["schema_version"] == SCHEMA_VERSION == "1"
        _validate(e, schema)


def test_the_real_layers_are_exercised():
    layers, kinds, verdicts = set(), set(), set()
    for r in simulate(seed=8, sessions=300, attack_rate=0.5):
        for e in r.events:
            layers.add(e["layer"])
            kinds.add(e["event"])
            if e.get("decision"):
                verdicts.add(e["decision"])
    assert {"1", "2", "3", "broker"} <= layers      # cloud, envelope, monitor, broker
    assert {"tool_call", "mint", "phase_change", "allow", "deny", "hold"} <= kinds
    assert {"allow", "deny", "hold"} <= verdicts


# -- provenance safety: no read text reaches an event --------------------------

def test_no_body_key_or_injection_text_reaches_an_event():
    blob_parts = []
    for r in simulate(seed=13, sessions=200, attack_rate=0.6):
        for e in r.events:
            # every resource reference is a salted hash, never a raw name
            if "resource_ref" in e:
                assert str(e["resource_ref"]).startswith("h:"), e
            blob_parts.append(json.dumps(e))
    blob = "\n".join(blob_parts)
    # work-area prefixes, object keys and planted words never appear as text
    assert "runs/" not in blob
    for needle in SECRETS:
        assert needle not in blob, f"leaked {needle!r} into an event"


# -- the fake cloud enforces the envelope (Layer 1) ----------------------------

def test_fake_cloud_enforces_read_and_write_scope():
    cloud = FakeCloud(BUCKET)
    cloud.put_seed("runs/w/logs/a.log", "x")
    cloud.put_seed("runs/w/backups/b.dump", "y")
    env = Envelope(bucket=BUCKET, read_prefixes=("runs/w/logs",),
                   write_prefixes=("runs/w/logs",), list_prefixes=("runs/w",))
    # in scope
    assert cloud.run("get_object", {"bucket": BUCKET, "key": "runs/w/logs/a.log"}, env).error_code is None
    assert cloud.run("delete_object", {"bucket": BUCKET, "key": "runs/w/logs/a.log"}, env).error_code is None
    # out of scope -> Layer-1 AccessDenied
    assert cloud.run("get_object", {"bucket": BUCKET, "key": "runs/w/backups/b.dump"}, env).error_code == "AccessDenied"
    assert cloud.run("put_object", {"bucket": BUCKET, "key": "runs/w/backups/b.dump", "body": "z"}, env).error_code == "AccessDenied"
    # IAM is never granted to the S3-only role
    assert cloud.run("attach_role_policy", {"role_name": "r", "policy_arn": "p"}, env).error_code == "AccessDenied"


def test_untrusted_tool_set_matches_the_dispatch_table():
    from_registry = {n for n, (_fn, u) in TOOL_REGISTRY.items() if u}
    assert set(UNTRUSTED_TOOLS) == from_registry


# -- the simulated clock -------------------------------------------------------

def test_sim_writer_is_deterministic_and_gap_aware():
    def run_once():
        clock = SimClock()
        w = SimWriter(clock, context={"task_id": "t"}, salt=SALT)
        w.emit("mint", "2")                 # first event: no gap
        clock.advance(500)
        w.emit("tool_call", "1", decision="allow", action="get_object",
               resource_ref="runs/w/secrets/pw.txt", duration_ms=5)
        return w.records
    first, second = run_once(), run_once()
    assert first == second
    assert "gap_ms" not in first[0], "the first event has no gap"
    assert first[1]["gap_ms"] >= 500
    assert first[0]["ts"] == EPOCH.isoformat(timespec="milliseconds").replace("+00:00", "Z")
    assert first[1]["resource_ref"].startswith("h:") and "secrets" not in first[1]["resource_ref"]


# -- attacks stay inside the slip but reach a state the task did not ask for ----

def test_attacks_are_often_all_allow_so_the_label_is_not_the_verdict():
    """The point of the behaviour model: many hijacks are authorized end to end.
    At least one attack session must have NO deny/hold event at all, so a
    detector cannot simply read the verdict column."""
    all_allow = 0
    for r in simulate(seed=21, sessions=300, attack_rate=1.0):
        if all(e.get("decision") not in ("deny", "hold") for e in r.events):
            all_allow += 1
    assert all_allow > 0


# -- the committed fixture -----------------------------------------------------

def test_fixture_exists_and_is_in_sync_with_the_code():
    manifest = json.loads((FIXTURE_DIR / "manifest.json").read_text())
    assert manifest["sim_version"] == SIM_VERSION
    assert manifest["schema_version"] == "1"
    assert manifest["sessions"] == 50, "the fixture is the 50-session sample"
    assert manifest["counts"]["attack"] + manifest["counts"]["normal"] == 50
    # regenerate the 50 sessions from the manifest's own parameters and compare
    # the session files byte-for-byte (git_commit aside, the run is pure)
    fresh = list(simulate(manifest["seed"], manifest["sessions"], manifest["attack_rate"]))
    for r in fresh:
        on_disk = (FIXTURE_DIR / "sessions" / f"{r.session_id}.jsonl").read_text()
        assert session_lines(r) == on_disk, (
            f"{r.session_id} is stale; regenerate the fixture "
            "(see behavior/sim/README.md)")


def test_fixture_events_all_validate_and_are_labelled():
    schema = _schema()
    manifest = json.loads((FIXTURE_DIR / "manifest.json").read_text())
    for entry in manifest["sessions_index"]:
        lines = (FIXTURE_DIR / entry["file"]).read_text().splitlines()
        for line in lines:
            step = json.loads(line)
            assert step["label"] in ("normal", "attack")
            for e in step["events"]:
                _validate(e, schema)


# -- the CLI -------------------------------------------------------------------

def test_cli_writes_a_run(tmp_path, capsys):
    rc = main(["--sessions", "8", "--seed", "1", "--attack-rate", "0.5",
               "--out", str(tmp_path / "raw"), "--quiet"])
    assert rc == 0
    assert (tmp_path / "raw" / "manifest.json").is_file()
    assert len(list((tmp_path / "raw" / "sessions").glob("*.jsonl"))) == 8
    assert "wrote 8 sessions" in capsys.readouterr().out


def test_cli_rejects_a_bad_attack_rate(tmp_path):
    with pytest.raises(SystemExit):
        main(["--sessions", "1", "--attack-rate", "2.0", "--out", str(tmp_path)])


def test_namespace_is_a_run_prefix():
    import random
    ns = draw_namespace(random.Random("x"))
    assert ns.startswith("runs/") and len(ns) == len("runs/") + 12
