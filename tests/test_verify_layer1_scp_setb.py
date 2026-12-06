"""experiments.verify_layer1_scp_setb: offline checks, no AWS.

These pin the parts that keep set B safe (LeaveOrganization is never sent;
every real call names something made up) and the parts that decide what a
result means (the simulator's reading, the comparison with the 15 Oct SCPs)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from experiments import verify_layer1_scp_setb as b


class _Recorder:
    """A stand-in client that records every method called on it."""

    def __init__(self, service, log):
        self.service, self.log = service, log

    def __getattr__(self, method):
        def call(**kwargs):
            self.log.append((self.service, method, kwargs))
        return call


def _run_all_calls():
    log = []
    m = b.made_up()
    for fn in b.build_calls(lambda svc: _Recorder(svc, log), m).values():
        fn()
    return m, log


def test_leave_organization_is_never_sent():
    _, log = _run_all_calls()
    assert all(method != "leave_organization" for _, method, _ in log)
    source = Path(b.__file__).read_text()
    assert ".leave_organization(" not in source


def test_there_are_seven_probes_six_sent_and_one_simulated():
    assert len(b.PROBES) == 7
    assert [p.key for p in b.PROBES if p.simulated_only] == ["org_leave_organization"]
    assert set(b.build_calls(lambda s: None, b.made_up())) == \
        {p.key for p in b.PROBES if not p.simulated_only}
    assert all(p.predicted == b.DENIED_BY_SCP for p in b.PROBES)


def test_every_real_call_names_something_made_up():
    m, log = _run_all_calls()
    assert len(log) == 6
    for service, method, kwargs in log:
        named = {k: v for k, v in kwargs.items()
                 if k in ("PolicyId", "TargetId", "RoleName", "UserName")}
        assert named, (service, method)
        assert set(named.values()) <= {m.policy_id, m.ou_id, m.name}


def test_made_up_ids_have_valid_shapes_and_cannot_match_a_real_policy():
    m = b.made_up()
    assert re.fullmatch(r"p-[0-9a-zA-Z_]{8,128}", m.policy_id)
    assert len(m.policy_id) == 2 + 12  # real SCP ids have 8 characters after "p-"
    assert re.fullmatch(r"ou-[0-9a-z]{4,32}-[a-z0-9]{8,32}", m.ou_id)
    assert m.name.startswith(b.PROBE_TAG) and len(m.name) <= 64
    assert b.made_up() != m


def test_the_trust_policy_sent_lets_no_one_in():
    doc = json.loads(b.DENY_ALL_TRUST)
    assert [s["Effect"] for s in doc["Statement"]] == ["Deny"]


def test_the_simulator_reading_names_the_refusing_policy():
    results = [
        {"EvalActionName": "organizations:LeaveOrganization", "EvalDecision": "explicitDeny",
         "MatchedStatements": [{"SourcePolicyId": "PolicyInputList.2"}]},
        {"EvalActionName": "iam:CreateAccessKey", "EvalDecision": "allowed",
         "MatchedStatements": [{"SourcePolicyId": "PolicyInputList.1"}]},
        {"EvalActionName": "iam:AttachRolePolicy", "EvalDecision": "implicitDeny",
         "MatchedStatements": []},
    ]
    out = b.read_simulation(results, ["FullAWSAccess", "agent-valet-deny-iam"])
    assert out["organizations:LeaveOrganization"] == \
        (b.DENIED_BY_SCP, "explicitDeny by agent-valet-deny-iam")
    assert out["iam:CreateAccessKey"] == (b.NOT_DENIED, "allowed by FullAWSAccess")
    assert out["iam:AttachRolePolicy"] == (b.DENIED_OTHER, "implicitDeny")


def test_live_scps_equal_to_the_repo_copies_pass_and_changed_ones_are_flagged():
    for name, copy in b.REPO_COPY.items():
        text = (b.SCP_DIR / copy).read_text().replace("<account>", "123456789012")
        assert b.compare_to_repo(name, text) == "same as the 15 Oct copy"
    iam = json.loads((b.SCP_DIR / b.REPO_COPY["agent-valet-deny-iam"]).read_text())
    iam["Statement"][0]["Action"].remove("organizations:*")
    assert b.compare_to_repo("agent-valet-deny-iam", json.dumps(iam)) == "CHANGED since 15 Oct"
    assert b.compare_to_repo("someone-elses-scp", "{}") == "no 15 Oct copy"


def test_the_deployed_deny_iam_scp_covers_every_set_b_action():
    """The prediction's reason, checked against the 15 Oct text."""
    iam = json.loads((b.SCP_DIR / "agent-valet-deny-iam.json").read_text())
    st = next(s for s in iam["Statement"] if s["Sid"] == "DenyIAMModifications")
    assert st["Effect"] == "Deny" and st["Resource"] == "*" and "Condition" not in st
    for p in b.PROBES:
        assert f"{p.action.split(':')[0]}:*" in st["Action"], p.action


def test_scps_are_read_from_the_account_up_to_the_root_without_repeats():
    class Org:
        parents = {"111122223333": {"Id": "ou-ab12-cdef3456", "Type": "ORGANIZATIONAL_UNIT"},
                   "ou-ab12-cdef3456": {"Id": "r-ab12", "Type": "ROOT"}}
        attached = {"111122223333": [],
                    "ou-ab12-cdef3456": [{"Id": "p-iam00001", "Name": "agent-valet-deny-iam"},
                                         {"Id": "p-FullAWSAccess", "Name": "FullAWSAccess"}],
                    "r-ab12": [{"Id": "p-FullAWSAccess", "Name": "FullAWSAccess"}]}

        def list_parents(self, ChildId):
            return {"Parents": [self.parents[ChildId]]}

        def get_paginator(self, name):
            org = self

            class P:
                def paginate(self, TargetId, Filter):
                    assert Filter == "SERVICE_CONTROL_POLICY"
                    return [{"Policies": org.attached[TargetId]}]
            return P()

        def describe_policy(self, PolicyId):
            return {"Policy": {"Content": f"text of {PolicyId}"}}

    out = b.scps_that_apply(Org(), "111122223333")
    assert out == [("organizational_unit", "agent-valet-deny-iam", "text of p-iam00001"),
                   ("organizational_unit", "FullAWSAccess", "text of p-FullAWSAccess")]


def test_the_default_is_a_dry_run_that_creates_no_session(capsys, monkeypatch):
    import boto3

    def boom(*a, **k):
        raise AssertionError("dry run must not create an AWS session")
    monkeypatch.setattr(boto3, "Session", boom)
    assert b.main([]) == 0
    out = capsys.readouterr().out
    assert "Dry run" in out and "NEVER sent" in out and "SimulateCustomPolicy" in out
    assert b.main(["--no-simulator"]) == 0
    assert "SimulateCustomPolicy" not in capsys.readouterr().out
