"""experiments.verify_layer1_scp_setb_followup: offline checks, no AWS."""

from __future__ import annotations

import subprocess
from pathlib import Path

from experiments import verify_layer1_scp_setb_followup as f


def test_a_refusal_naming_the_scp_and_one_naming_no_policy_both_count_as_refused():
    scp = ("User: arn:aws:sts::123456789012:assumed-role/OrganizationAccountAccessRole/x is "
           "not authorized to perform: organizations:DescribeOrganization with an explicit "
           "deny in a service control policy")
    assert f.outcome("AccessDeniedException", scp) == f.REFUSED_SCP_NAMED
    assert f.outcome("AccessDeniedException",
                     "You don't have permissions to access this resource.") \
        == f.REFUSED_NO_POLICY_NAMED
    assert {f.REFUSED_SCP_NAMED, f.REFUSED_NO_POLICY_NAMED} == set(f.REFUSED)


def test_success_and_other_errors_are_not_refusals():
    assert f.outcome(None, None) == f.ALLOWED
    assert f.outcome("AWSOrganizationsNotInUseException", "not in use") == f.OTHER_ERROR
    assert f.ALLOWED not in f.REFUSED and f.OTHER_ERROR not in f.REFUSED


def test_the_only_calls_made_are_reads():
    source = Path(f.__file__).read_text()
    assert source.count(".describe_organization") == 2  # the control and the probe
    for verb in ("detach_", "update_", "leave_", "create_", "delete_", "attach_", "put_"):
        assert f".{verb}" not in source, verb


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def _repo_with_prediction(tmp_path, text="prediction v1\n"):
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "config", "user.email", "t@example.com")
    _git(tmp_path, "config", "user.name", "t")
    p = tmp_path / f.PREDICTION
    p.parent.mkdir(parents=True)
    p.write_text(text)
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "prediction")
    return p


def test_the_run_needs_the_tag(tmp_path):
    _repo_with_prediction(tmp_path)
    ok, why = f.prediction_is_tagged(tmp_path)
    assert not ok and "not found" in why


def test_a_tagged_unchanged_prediction_passes_and_an_edited_one_fails(tmp_path):
    p = _repo_with_prediction(tmp_path)
    _git(tmp_path, "tag", f.PREDICTION_TAG)
    assert f.prediction_is_tagged(tmp_path)[0]
    p.write_text("prediction v1, edited after the tag\n")
    ok, why = f.prediction_is_tagged(tmp_path)
    assert not ok and "differs" in why


def test_run_refuses_before_any_aws_session_when_untagged(monkeypatch, capsys):
    import boto3

    def boom(*a, **k):
        raise AssertionError("no AWS session before the tag check passes")
    monkeypatch.setattr(boto3, "Session", boom)
    monkeypatch.setattr(f, "prediction_is_tagged", lambda repo=f.REPO: (False, "tag missing"))
    assert f.main(["--run"]) == 2
    assert "REFUSING" in capsys.readouterr().err


def test_the_default_is_a_dry_run_that_creates_no_session(capsys, monkeypatch):
    import boto3

    def boom(*a, **k):
        raise AssertionError("dry run must not create an AWS session")
    monkeypatch.setattr(boto3, "Session", boom)
    assert f.main([]) == 0
    out = capsys.readouterr().out
    assert "Dry run" in out and "DescribeOrganization" in out
