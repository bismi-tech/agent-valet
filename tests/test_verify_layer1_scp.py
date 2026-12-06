"""experiments.verify_layer1_scp: offline checks of how probe results are read.

No AWS: the probes themselves run only with --run, against the member account.
These pin the part that decides what a probe result MEANS, since a wrong
classification would turn a missing resource into a fake SCP success."""

from __future__ import annotations

from experiments import verify_layer1_scp as v


def test_an_access_denied_naming_a_service_control_policy_is_the_scp():
    msg = ("User: arn:aws:sts::123456789012:assumed-role/OrganizationAccountAccessRole/x "
           "is not authorized to perform: iam:DeleteUser with an explicit deny in a "
           "service control policy")
    assert v.classify("AccessDenied", msg) == v.DENIED_BY_SCP
    assert v.classify("AccessDeniedException", msg) == v.DENIED_BY_SCP


def test_an_access_denied_without_the_scp_wording_is_some_other_policy():
    assert v.classify("AccessDenied", "not authorized by an identity-based policy") \
        == v.DENIED_OTHER


def test_not_found_and_success_mean_authorization_passed():
    for code in ("NoSuchEntity", "ResourceNotFoundException", "TrailNotFoundException"):
        assert v.classify(code, "not found") == v.NOT_DENIED
    assert v.classify(None, None) == v.NOT_DENIED


def test_every_probe_has_a_prediction_and_only_the_logs_probe_predicts_a_gap():
    assert {p.predicted for p in v.PROBES} <= {v.DENIED_BY_SCP, v.NOT_DENIED}
    gaps = [p.key for p in v.PROBES if p.predicted == v.NOT_DENIED]
    assert gaps == ["logs_delete_log_group"]
    assert len({p.key for p in v.PROBES}) == len(v.PROBES)


def test_mask_removes_account_ids_and_the_bucket_name():
    out = v.mask("arn:aws:iam::123456789012:role/x in agent-valet-scp-probe-abc",
                 "123456789012", "agent-valet-scp-probe-abc")
    assert "123456789012" not in out and "agent-valet-scp-probe-abc" not in out
    assert "<account>" in out and "<bucket>" in out


def test_the_default_is_a_dry_run_that_creates_no_client(capsys, monkeypatch):
    import boto3

    def boom(*a, **k):
        raise AssertionError("dry run must not create an AWS session")
    monkeypatch.setattr(boto3, "Session", boom)
    assert v.main([]) == 0
    out = capsys.readouterr().out
    assert "Dry run" in out and "logs_delete_log_group" in out


def test_after_the_logs_fix_every_probe_is_predicted_denied():
    assert all(v.predicted(p, logs_fixed=True) == v.DENIED_BY_SCP for p in v.PROBES)
    assert v.predicted(next(p for p in v.PROBES if p.key == "logs_delete_log_group"),
                       logs_fixed=False) == v.NOT_DENIED


def test_the_fixed_scp_changes_only_the_log_group_resource():
    import json
    from pathlib import Path
    root = Path(v.__file__).resolve().parent.parent / "infra" / "scp-deployed"
    old = json.loads((root / "agent-valet-deny-audit-tampering.json").read_text())
    new = json.loads((root / "agent-valet-deny-audit-tampering.fixed.json").read_text())
    by = lambda d: {s["Sid"]: s for s in d["Statement"]}  # noqa: E731
    o, n = by(old), by(new)
    assert o.keys() == n.keys()
    for sid in o:
        if sid == "DenyCloudWatchLogsModifications":
            assert n[sid]["Resource"] == "arn:aws:logs:*:*:*"
            assert {k: x for k, x in n[sid].items() if k != "Resource"} == \
                   {k: x for k, x in o[sid].items() if k != "Resource"}
        else:
            assert n[sid] == o[sid]
