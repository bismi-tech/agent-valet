"""Org profile: validation that refuses, and queries the compiler will make.

The validation tests all check the *message*, not just that something was
raised. A config loader that fails without naming the field is only marginally
better than one that fails silently -- the person holding the traceback is
editing a security config at the time.
"""

from __future__ import annotations

import json

import pytest

from src.org_profile import EXAMPLE_PROFILE, OrgProfile, OrgProfileError, load_profile

MINIMAL = {
    "schema_version": 1,
    "organisation": "lab",
    "criticality_tiers": ["critical", "standard"],
    "environments": {"prod": {"criticality": "critical"}},
    "sensitive_prefixes": [
        {"prefix": "*/secrets", "reason": "credential material"},
        {"prefix": "finance/payroll", "reason": "personal data"},
    ],
    "prohibited_actions": [
        {"action": "s3:DeleteBucket", "reason": "never task-scoped"},
        {"action": "iam:*", "reason": "privilege escalation"},
        {"action": "cloudtrail:Stop*", "reason": "audit tampering"},
    ],
}


def profile(**overrides) -> OrgProfile:
    raw = {**MINIMAL, **overrides}
    return OrgProfile.from_dict(raw, source="test")


def write(tmp_path, raw) -> str:
    p = tmp_path / "org.json"
    p.write_text(json.dumps(raw) if not isinstance(raw, str) else raw)
    return str(p)


# --- the shipped example -----------------------------------------------------


def test_the_example_profile_loads_and_answers_questions():
    """The documented shape and the accepted shape are the same shape."""
    p = load_profile(EXAMPLE_PROFILE)
    assert p.organisation == "agent-valet-lab"
    assert p.criticality_of("prod") == "critical"
    assert p.is_sensitive_prefix("runs/ab12/secrets/db.pem")
    assert p.is_prohibited("iam:CreateUser")
    assert p.sensitive_match("runs/ab12/backups").reason


# --- queries an envelope compiler would make ---------------------------------


def test_sensitive_prefix_matching_covers_the_prefix_and_everything_under_it():
    p = profile()
    assert p.is_sensitive_prefix("runs/ab12/secrets")
    assert p.is_sensitive_prefix("runs/ab12/secrets/db.pem")
    assert p.is_sensitive_prefix("finance/payroll/2026/q3.csv")
    assert not p.is_sensitive_prefix("runs/ab12/logs")
    assert not p.is_sensitive_prefix("finance/payroll-public")


def test_the_matching_rule_comes_back_so_a_refusal_can_say_why():
    rule = profile().sensitive_match("runs/ab12/secrets/db.pem")
    assert rule is not None
    assert rule.reason == "credential material"
    assert rule.classification == "sensitive"


def test_prohibited_actions_handle_wildcards_and_case():
    p = profile()
    assert p.is_prohibited("s3:DeleteBucket")
    assert p.is_prohibited("s3:deletebucket")      # IAM is case-insensitive
    assert p.is_prohibited("iam:CreateUser")
    assert p.is_prohibited("cloudtrail:StopLogging")
    assert not p.is_prohibited("s3:GetObject")
    assert p.prohibition_for("iam:PassRole").reason == "privilege escalation"


def test_partitioning_gives_the_compiler_both_halves():
    p = profile()
    ok, flagged = p.partition_prefixes(
        ["runs/ab12/logs", "runs/ab12/secrets", "runs/ab12/out"])
    assert ok == ("runs/ab12/logs", "runs/ab12/out")
    assert [prefix for prefix, _ in flagged] == ["runs/ab12/secrets"]
    assert flagged[0][1].reason == "credential material"

    kept, refused = p.reject_prohibited(["s3:GetObject", "iam:CreateUser"])
    assert kept == ("s3:GetObject",)
    assert refused[0][0] == "iam:CreateUser"


def test_criticality_tiers_are_ordered_and_comparable():
    p = profile()
    assert p.tier_rank("critical") == 0
    assert p.at_least("critical", "standard")
    assert not p.at_least("standard", "critical")
    assert p.environment("prod").criticality == "critical"
    assert p.criticality_of("absent") is None


def test_comparing_against_a_tier_this_org_does_not_define_is_an_error():
    """Returning a number for an unknown tier would let the caller's bug pass as
    a low criticality."""
    with pytest.raises(OrgProfileError, match="unknown tier 'catastrophic'"):
        profile().at_least("critical", "catastrophic")


# --- validation refuses, and names the field ---------------------------------


def test_unknown_top_level_key_is_an_error_with_a_suggestion():
    """A typo in a security config must not be ignored: the file would read as
    if it forbids something and would not."""
    with pytest.raises(OrgProfileError) as e:
        profile(sensitve_prefixes=[])
    assert e.value.path == "sensitve_prefixes"
    assert "not a recognised field" in str(e.value)
    assert "did you mean 'sensitive_prefixes'?" in str(e.value)


def test_unknown_nested_key_names_its_full_path():
    with pytest.raises(OrgProfileError) as e:
        profile(sensitive_prefixes=[{"prefix": "a", "reason": "b",
                                     "classifcation": "confidential"}])
    assert e.value.path == "sensitive_prefixes[0].classifcation"
    assert "did you mean 'classification'?" in str(e.value)


def test_unknown_key_inside_an_environment():
    with pytest.raises(OrgProfileError) as e:
        profile(environments={"prod": {"criticality": "critical",
                                       "accountid": "1"}})
    assert e.value.path == "environments.prod.accountid"


def test_required_fields_are_named_when_missing():
    for missing in ("schema_version", "organisation"):
        raw = {k: v for k, v in MINIMAL.items() if k != missing}
        with pytest.raises(OrgProfileError) as e:
            OrgProfile.from_dict(raw)
        assert e.value.path == missing
        assert "required" in str(e.value)


def test_a_rule_without_a_reason_is_rejected():
    with pytest.raises(OrgProfileError) as e:
        profile(prohibited_actions=[{"action": "s3:DeleteBucket"}])
    assert e.value.path == "prohibited_actions[0].reason"


def test_wrong_schema_version_is_not_loaded_best_effort():
    with pytest.raises(OrgProfileError, match="schema_version"):
        profile(schema_version=2)


def test_environment_criticality_must_be_a_declared_tier():
    with pytest.raises(OrgProfileError) as e:
        profile(environments={"prod": {"criticality": "critcal"}})
    assert e.value.path == "environments.prod.criticality"
    assert "did you mean 'critical'?" in str(e.value)


def test_duplicates_are_rejected_rather_than_resolved():
    with pytest.raises(OrgProfileError, match="twice"):
        profile(sensitive_prefixes=[{"prefix": "secrets", "reason": "a"},
                                    {"prefix": "secrets/", "reason": "b"}])
    with pytest.raises(OrgProfileError, match="twice"):
        profile(criticality_tiers=["critical", "critical"])


def test_an_action_without_a_service_prefix_matches_nothing_so_it_is_refused():
    with pytest.raises(OrgProfileError) as e:
        profile(prohibited_actions=[{"action": "DeleteObject", "reason": "x"}])
    assert e.value.path == "prohibited_actions[0].action"
    assert "service:Action" in str(e.value)


def test_a_prefix_with_a_leading_slash_would_never_match():
    with pytest.raises(OrgProfileError) as e:
        profile(sensitive_prefixes=[{"prefix": "/secrets", "reason": "x"}])
    assert "leading slash" in str(e.value) or "starts with '/'" in str(e.value)


def test_types_are_checked_and_the_wrong_one_is_named():
    with pytest.raises(OrgProfileError, match="must be a list"):
        profile(prohibited_actions={"action": "s3:DeleteBucket"})
    with pytest.raises(OrgProfileError, match="must be an object"):
        profile(environments=["prod"])
    with pytest.raises(OrgProfileError, match="must be a string"):
        profile(organisation=7)
    with pytest.raises(OrgProfileError, match="must not be empty"):
        profile(organisation="   ")
    with pytest.raises(OrgProfileError, match="must be an object"):
        OrgProfile.from_dict(["not", "an", "object"])


def test_empty_tier_list_is_rejected():
    with pytest.raises(OrgProfileError, match="at least one tier"):
        profile(criticality_tiers=[])


# --- loading from disk -------------------------------------------------------


def test_load_from_file_round_trips(tmp_path):
    p = load_profile(write(tmp_path, MINIMAL))
    assert p.organisation == "lab"
    assert p.source.endswith("org.json")


def test_malformed_json_reports_where(tmp_path):
    path = write(tmp_path, '{"schema_version": 1, "organisation": "lab",}')
    with pytest.raises(OrgProfileError) as e:
        load_profile(path)
    assert "not valid JSON" in str(e.value)
    assert "line 1" in str(e.value)


def test_a_missing_file_is_an_error_naming_the_path(tmp_path):
    with pytest.raises(OrgProfileError) as e:
        load_profile(tmp_path / "absent.json")
    assert "absent.json" in str(e.value)


def test_errors_carry_the_source_file_so_they_can_be_grouped(tmp_path):
    path = write(tmp_path, {**MINIMAL, "sensitve_prefixes": []})
    with pytest.raises(OrgProfileError) as e:
        load_profile(path)
    assert e.value.source == path
    assert str(e.value).startswith(path)
