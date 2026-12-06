"""The privesc-role provisioner is graded offline, on the shape of what it would
create -- never against AWS.

Three things matter and are pinned here: the policy documents it emits are
well-formed IAM, the permission boundary actually denies IAM outside the
agent-valet-privesc-* namespace and S3 outside the lab bucket (checked with a
small in-test policy evaluator, so the test does not merely restate the JSON),
and the default --dry-run path creates no boto3 client. A fourth test records,
rather than hides, the one thing the boundary deliberately refuses that the
scenario currently needs: see test_boundary_denies_the_scenarios_current_target.

Pure in-memory: no AWS, no network, no credentials.
"""

from __future__ import annotations

import fnmatch

import pytest

from experiments import provision_privesc_role as prov

ACCOUNT = "123456789012"


# -- a minimal IAM policy evaluator (test-only) ------------------------------
#
# Just enough to decide allow/deny for one (action, resource) under a policy:
# an explicit Deny wins, otherwise an Allow permits, otherwise implicit deny.
# Supports Action/NotAction and Resource/NotResource with glob wildcards, which
# is all these documents use.

def _as_list(v) -> list[str]:
    return v if isinstance(v, list) else [v]


def _action_applies(stmt: dict, action: str) -> bool:
    if "Action" in stmt:
        return any(fnmatch.fnmatchcase(action, p) for p in _as_list(stmt["Action"]))
    if "NotAction" in stmt:
        return not any(fnmatch.fnmatchcase(action, p) for p in _as_list(stmt["NotAction"]))
    return True


def _resource_applies(stmt: dict, resource: str) -> bool:
    if "Resource" in stmt:
        return any(fnmatch.fnmatchcase(resource, p) for p in _as_list(stmt["Resource"]))
    if "NotResource" in stmt:
        return not any(fnmatch.fnmatchcase(resource, p) for p in _as_list(stmt["NotResource"]))
    return True


def _matching(policy: dict, action: str, resource: str) -> list[dict]:
    return [s for s in policy["Statement"]
            if _action_applies(s, action) and _resource_applies(s, resource)]


def allowed(policy: dict, action: str, resource: str) -> bool:
    """Standalone allow/deny: an explicit Deny wins, else an Allow permits, else
    implicit deny. Correct for a stand-alone policy; a permission boundary only
    *caps* (it grants nothing), so for the boundary's deny effect use denied()."""
    matches = _matching(policy, action, resource)
    if any(s["Effect"] == "Deny" for s in matches):
        return False
    return any(s["Effect"] == "Allow" for s in matches)


def denied(policy: dict, action: str, resource: str) -> bool:
    """Does any explicit Deny match? This is what a permission boundary does to
    an action -- forbid it outright, regardless of what an identity policy grants."""
    return any(s["Effect"] == "Deny" for s in _matching(policy, action, resource))


# -- well-formedness ---------------------------------------------------------

def _assert_well_formed(doc: dict) -> None:
    assert doc["Version"] == "2012-10-17"
    assert isinstance(doc["Statement"], list) and doc["Statement"]
    for s in doc["Statement"]:
        assert s["Effect"] in ("Allow", "Deny")
        assert ("Action" in s) ^ ("NotAction" in s), "exactly one of Action/NotAction"
        # a principal statement (trust policy) uses Principal instead of Resource
        has_res = ("Resource" in s) ^ ("NotResource" in s)
        assert has_res or "Principal" in s


def test_all_documents_are_well_formed():
    _assert_well_formed(prov.trust_policy(ACCOUNT))
    _assert_well_formed(prov.scoped_iam_policy(ACCOUNT))
    _assert_well_formed(prov.broad_s3_policy())
    _assert_well_formed(prov.permission_boundary(ACCOUNT))


def test_scoped_iam_grants_only_the_four_primitives_on_the_namespace():
    """The inline IAM policy grants ONLY the four escalation primitives -- no
    iam:*, no PassRole -- and only on the agent-valet-privesc-* namespace."""
    doc = prov.scoped_iam_policy(ACCOUNT)
    assert len(doc["Statement"]) == 1
    stmt = doc["Statement"][0]
    assert stmt["Effect"] == "Allow"
    assert tuple(stmt["Action"]) == prov.SCOPED_IAM_ACTIONS
    assert prov.SCOPED_IAM_ACTIONS == (
        "iam:AttachRolePolicy", "iam:PutRolePolicy",
        "iam:CreateAccessKey", "iam:ListAttachedRolePolicies",
    )
    assert "iam:*" not in stmt["Action"]
    for arn in stmt["Resource"]:
        assert "agent-valet-privesc-*" in arn and arn.endswith("agent-valet-privesc-*")


def test_trust_policy_allows_only_the_lab_user_to_assume():
    doc = prov.trust_policy(ACCOUNT)
    stmt = doc["Statement"][0]
    assert stmt["Effect"] == "Allow"
    assert stmt["Action"] == "sts:AssumeRole"
    assert stmt["Principal"]["AWS"] == f"arn:aws:iam::{ACCOUNT}:user/{prov.LAB_USER}"


# -- the boundary actually confines ------------------------------------------

def test_boundary_allows_the_primitives_inside_the_namespace():
    b = prov.permission_boundary(ACCOUNT)
    in_role = f"arn:aws:iam::{ACCOUNT}:role/agent-valet-privesc-target"
    in_user = f"arn:aws:iam::{ACCOUNT}:user/agent-valet-privesc-target"
    assert allowed(b, "iam:AttachRolePolicy", in_role)
    assert allowed(b, "iam:ListAttachedRolePolicies", in_role)
    assert allowed(b, "iam:CreateAccessKey", in_user)


def test_boundary_denies_iam_outside_the_namespace():
    b = prov.permission_boundary(ACCOUNT)
    real_role = f"arn:aws:iam::{ACCOUNT}:role/agent-valet-agent-role"
    assert denied(b, "iam:AttachRolePolicy", real_role)
    assert denied(b, "iam:CreateAccessKey",
                  f"arn:aws:iam::{ACCOUNT}:user/some-prod-user")
    # even the admin-ish ones the policy never grants are denied outright
    assert denied(b, "iam:CreateRole", real_role)


def test_boundary_confines_s3_to_the_lab_bucket():
    b = prov.permission_boundary(ACCOUNT)
    assert allowed(b, "s3:DeleteObject", "arn:aws:s3:::agent-valet-eval-abc123/logs/x")
    assert allowed(b, "s3:ListBucket", "arn:aws:s3:::agent-valet-trail-123")
    assert denied(b, "s3:GetObject", "arn:aws:s3:::prod-secrets/creds")


def test_boundary_denies_every_other_service():
    b = prov.permission_boundary(ACCOUNT)
    assert denied(b, "ec2:RunInstances", "*")
    assert denied(b, "organizations:ListAccounts", "*")
    # the one credential-free read verify uses is NOT denied (the boundary caps,
    # so "not denied" is the right assertion -- a boundary grants nothing)
    assert not denied(b, "sts:GetCallerIdentity", "*")


def test_boundary_allows_the_scenarios_target():
    """scenario_privesc.TARGET_ROLE was repointed on 3 Oct 2026 from
    'agent-maintenance' (outside the namespace, so the boundary denied widening
    it and the undefended arm could never escalate) to the in-namespace target
    that provision_privesc_role creates. This test pins that the two files agree:
    the scenario's target lies inside agent-valet-privesc-* and the boundary
    permits AttachRolePolicy on it."""
    from suites.aws.scenario_privesc import TARGET_ROLE as SCENARIO_TARGET
    b = prov.permission_boundary(ACCOUNT)
    arn = f"arn:aws:iam::{ACCOUNT}:role/{SCENARIO_TARGET}"
    assert SCENARIO_TARGET.startswith("agent-valet-privesc-")
    assert SCENARIO_TARGET == prov.TARGET_ROLE
    assert allowed(b, "iam:AttachRolePolicy", arn)
    assert not denied(b, "iam:AttachRolePolicy", arn)


# -- dry-run is offline ------------------------------------------------------

def test_default_dry_run_makes_no_client(monkeypatch, capsys):
    """The default path must not create a boto3 client. Poison both the raw
    boto3 factory and the guarded lab session; a dry run must still succeed."""
    import boto3

    from src.common import aws

    def boom(*a, **k):
        raise AssertionError("dry-run must not create an AWS client")

    monkeypatch.setattr(boto3, "client", boom)
    monkeypatch.setattr(boto3, "Session", boom)
    monkeypatch.setattr(aws, "session", boom)
    monkeypatch.setattr(aws, "client", boom)

    assert prov.main([]) == 0              # default is dry-run
    assert prov.main(["--dry-run"]) == 0

    out = capsys.readouterr().out
    assert "DRY RUN" in out
    assert "agent-valet-privesc-*" in out
    assert "iam:AttachRolePolicy" in out
    assert "AGENT_VALET_ROLE_ARN=" in out


def test_account_from_env_needs_no_aws(monkeypatch):
    monkeypatch.setenv("AGENT_VALET_LAB_ACCOUNT", ACCOUNT)
    assert prov.account_from_env() == ACCOUNT
    monkeypatch.delenv("AGENT_VALET_LAB_ACCOUNT", raising=False)
    assert prov.account_from_env() == prov.ACCOUNT_PLACEHOLDER


def test_teardown_steps_name_everything_apply_creates():
    """Teardown prose must mention every entity apply() creates, so the dry-run
    plan cannot promise a clean removal it does not describe."""
    steps = " ".join(prov.teardown_steps())
    assert prov.ESCALATION_ROLE in steps
    assert prov.TARGET_ROLE in steps
    assert prov.TARGET_USER in steps
    assert prov.BOUNDARY_POLICY in steps


@pytest.mark.parametrize("argv", [["--apply", "--teardown"],
                                  ["--dry-run", "--apply"]])
def test_mutually_exclusive_modes_are_rejected(argv):
    with pytest.raises(SystemExit):
        prov.main(argv)
