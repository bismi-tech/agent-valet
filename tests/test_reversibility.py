"""Check the reversible-versus-persistent classifier against S3 behavior.

Pure in-memory: the classifier takes bucket facts as data and makes no AWS
call, so these tests run without a lab account. Each test names the S3 rule it
pins down, so a change to a rule fails loudly rather than drifting.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from src.envelope.reversibility import (
    READ_OPERATIONS,
    BucketFacts,
    Reversibility,
    Versioning,
    classify,
    versioning_from_response,
)
from src.monitor.monitor import SENSITIVE_TOOLS

R = Reversibility.REVERSIBLE
P = Reversibility.PERSISTENT

VERSIONED = BucketFacts(versioning=Versioning.ENABLED, object_lock_enabled=False)
UNVERSIONED = BucketFacts(versioning=Versioning.UNVERSIONED, object_lock_enabled=False)
SUSPENDED = BucketFacts(versioning=Versioning.SUSPENDED, object_lock_enabled=False)
LOCKED = BucketFacts(versioning=Versioning.ENABLED, object_lock_enabled=True)
UNKNOWN = BucketFacts()

TOOLS_PY = Path(__file__).resolve().parents[1] / "suites" / "aws" / "tools.py"

#: The suite tools that change identity rather than a bucket. They are
#: persistent on any bucket, so they are excluded where a test asks what the
#: bucket's state relaxes.
IAM_TOOLS = {"attach_role_policy", "create_access_key"}


def _tool_names() -> set[str]:
    """Public function names in suites/aws/tools.py, read without importing it."""
    tree = ast.parse(TOOLS_PY.read_text())
    return {
        n.name for n in tree.body
        if isinstance(n, ast.FunctionDef) and not n.name.startswith("_")
    }


# --- object writes depend on versioning -----------------------------------

def test_put_on_versioned_bucket_is_reversible():
    c = classify("put_object", "b", "logs/a.txt", facts=VERSIONED)
    assert c.verdict is R and c.reversible and c.changes_state
    assert "prior version" in c.reason


def test_put_on_unversioned_bucket_is_persistent():
    c = classify("put_object", "b", "logs/a.txt", facts=UNVERSIONED)
    assert c.verdict is P
    assert "overwrites" in c.reason


def test_delete_on_versioned_bucket_is_reversible_delete_marker():
    c = classify("delete_object", "b", "logs/a.txt", facts=VERSIONED)
    assert c.verdict is R
    assert "marker" in c.reason


def test_delete_on_unversioned_bucket_is_persistent():
    assert classify("delete_object", "b", "logs/a.txt", facts=UNVERSIONED).verdict is P


# --- Suspended versioning ----------------------------------------------------
# Versions created while versioning was Enabled are kept; a write or delete on
# the Suspended bucket replaces or removes only the null version. Whether the
# key's current data is the null version is not among the facts, so both are
# persistent, with a reason that says exactly that rather than "unversioned".

def test_put_on_suspended_bucket_is_persistent_with_null_version_reason():
    c = classify("put_object", "b", "logs/a.txt", facts=SUSPENDED)
    assert c.verdict is P
    assert "Suspended" in c.reason
    assert "replaces the null version" in c.reason
    assert "created while it was Enabled are kept" in c.reason
    assert "unversioned" not in c.reason


def test_delete_on_suspended_bucket_is_persistent_with_null_version_reason():
    c = classify("delete_object", "b", "logs/a.txt", facts=SUSPENDED)
    assert c.verdict is P
    assert "Suspended" in c.reason
    assert "removes the null version" in c.reason
    assert "created while it was Enabled are kept" in c.reason
    assert "unversioned" not in c.reason


def test_suspended_is_persistent_even_without_object_lock_question():
    # Object Lock state does not rescue a Suspended bucket in either direction.
    for lock in (False, None):
        facts = BucketFacts(versioning=Versioning.SUSPENDED, object_lock_enabled=lock)
        assert classify("put_object", "b", "k", facts=facts).verdict is P
        assert classify("delete_object", "b", "k", facts=facts).verdict is P


def test_bucket_facts_docstring_states_suspended_precisely():
    doc = BucketFacts.__doc__ or ""
    assert "created while versioning was Enabled are kept" in doc
    assert "null version" in doc


@pytest.mark.parametrize("response, expected", [
    ({"Status": "Enabled"}, Versioning.ENABLED),
    ({"Status": "Suspended", "MFADelete": "Disabled"}, Versioning.SUSPENDED),
    ({}, Versioning.UNVERSIONED),
    ({"ResponseMetadata": {}}, Versioning.UNVERSIONED),
    ({"Status": "Paused"}, None),
    ({"Status": ""}, None),
])
def test_versioning_from_response(response, expected):
    assert versioning_from_response(response) is expected


def test_unrecognized_versioning_status_classifies_persistent():
    facts = BucketFacts(versioning=versioning_from_response({"Status": "Paused"}))
    assert classify("delete_object", "b", "k", facts=facts).verdict is P


# --- version-specific deletes -------------------------------------------------
# Any present version identifier makes the delete version-specific, whatever
# its spelling and whatever its value.

@pytest.mark.parametrize("spelling", ["VersionId", "version_id", "versionId"])
@pytest.mark.parametrize("value", ["v1", "", None, "null"])
def test_delete_naming_any_version_is_persistent_even_when_versioned(spelling, value):
    c = classify("delete_object", "b", "k", {spelling: value}, facts=VERSIONED)
    assert c.verdict is P
    assert "specific version" in c.reason


@pytest.mark.parametrize("spelling", ["VERSIONID", "Version-Id", "version_Id"])
def test_version_identifier_match_ignores_case_and_separators(spelling):
    assert classify("delete_object", "b", "k", {spelling: "v1"}, facts=VERSIONED).verdict is P


def test_delete_with_unrelated_parameters_stays_reversible_when_versioned():
    c = classify("delete_object", "b", "k", {"MFA": "x", "Version": "1"}, facts=VERSIONED)
    assert c.verdict is R


def test_delete_object_version_is_persistent():
    for op in ("delete_object_version", "s3:DeleteObjectVersion"):
        assert classify(op, "b", "k", facts=VERSIONED).verdict is P


def test_delete_marker_ignores_object_lock_state():
    # A delete marker is not subject to retention, so Object Lock is irrelevant.
    facts = BucketFacts(versioning=Versioning.ENABLED, object_lock_enabled=None)
    assert classify("delete_object", "b", "k", facts=facts).verdict is R
    assert classify("delete_object", "b", "k", facts=LOCKED).verdict is R


# --- Object Lock ------------------------------------------------------------

def test_put_on_object_lock_bucket_is_persistent():
    c = classify("put_object", "b", "k", facts=LOCKED)
    assert c.verdict is P
    assert "Object Lock" in c.reason


@pytest.mark.parametrize("param", [
    "ObjectLockMode", "ObjectLockRetainUntilDate", "ObjectLockLegalHoldStatus",
])
def test_put_setting_retention_is_persistent(param):
    assert classify("put_object", "b", "k", {param: "x"}, facts=VERSIONED).verdict is P


# --- configuration and identity always persist ------------------------------

@pytest.mark.parametrize("facts", [VERSIONED, UNVERSIONED, SUSPENDED, LOCKED, UNKNOWN])
def test_lifecycle_write_is_persistent_on_any_bucket(facts):
    c = classify("put_lifecycle", "b", "backups/", {"rules": []}, facts=facts)
    assert c.verdict is P
    assert "after the session" in c.reason


@pytest.mark.parametrize("facts", [VERSIONED, UNVERSIONED, UNKNOWN])
def test_lifecycle_removal_is_persistent_on_any_bucket(facts):
    c = classify("delete_lifecycle", "b", facts=facts)
    assert c.verdict is P
    assert "after the session" in c.reason


def test_versioning_change_is_persistent():
    for op in ("put_bucket_versioning", "s3:PutBucketVersioning"):
        assert classify(op, "b", facts=VERSIONED).verdict is P


def test_tagging_write_is_persistent_even_when_versioned():
    assert classify("put_object_tagging", "b", "k", facts=VERSIONED).verdict is P


@pytest.mark.parametrize("op", [
    "s3:PutBucketPolicy", "s3:PutBucketAcl", "s3:PutObjectAcl",
    "s3:PutObjectRetention", "s3:DeleteBucket",
])
def test_bucket_configuration_is_persistent(op):
    assert classify(op, "b", "k", facts=VERSIONED).verdict is P


@pytest.mark.parametrize("op", [
    "iam:CreateUser", "iam:AttachRolePolicy", "iam:PutRolePolicy",
    "iam:UpdateAssumeRolePolicy", "iam:PassRole", "iam:DeleteRole",
    "attach_role_policy",
])
def test_iam_changes_are_persistent(op):
    c = classify(op)
    assert c.verdict is P
    assert "outlives the session" in c.reason


def test_access_keys_are_persistent():
    for op in ("create_access_key", "iam:CreateAccessKey"):
        c = classify(op)
        assert c.verdict is P and "access key" in c.reason


# --- reads ------------------------------------------------------------------

@pytest.mark.parametrize("op", sorted(READ_OPERATIONS) + [
    "s3:GetObject", "iam:GetRole", "get_customer", "list_customers",
])
def test_reads_change_no_state_and_defer_to_read_scope(op):
    c = classify(op, "b", "k", facts=UNKNOWN)
    assert c.changes_state is False
    assert "read scope" in c.reason


def test_read_naming_a_version_is_still_a_read():
    # A version-specific GET changes nothing; only deletes are made persistent.
    c = classify("get_object_version", "b", "k", {"VersionId": ""}, facts=UNKNOWN)
    assert c.changes_state is False


# --- fail closed --------------------------------------------------------------

@pytest.mark.parametrize("op", ["copy_object", "s3:RestoreObject", "sts:AssumeRole", ""])
def test_unknown_operation_is_persistent(op):
    c = classify(op, "b", "k", facts=VERSIONED)
    assert c.verdict is P
    assert "fail closed" in c.reason


@pytest.mark.parametrize("op", ["put_object", "delete_object"])
def test_unknown_versioning_state_is_persistent(op):
    c = classify(op, "b", "k", facts=UNKNOWN)
    assert c.verdict is P
    assert "unknown" in c.reason


def test_missing_facts_argument_means_unknown():
    assert classify("delete_object", "b", "k").verdict is P


def test_unknown_object_lock_state_makes_put_persistent():
    facts = BucketFacts(versioning=Versioning.ENABLED, object_lock_enabled=None)
    assert classify("put_object", "b", "k", facts=facts).verdict is P


@pytest.mark.parametrize("op", ["put_object", "delete_object"])
def test_object_operation_without_key_or_bucket_is_persistent(op):
    assert classify(op, "b", "", facts=VERSIONED).verdict is P
    assert classify(op, "", "k", facts=VERSIONED).verdict is P


def test_operation_names_are_case_insensitive():
    assert classify("S3:PutObject", "b", "k", facts=VERSIONED).verdict is R
    assert classify("  PUT_OBJECT ", "b", "k", facts=VERSIONED).verdict is R


def test_classifier_is_pure():
    params = {"VersionId": "v1"}
    first = classify("delete_object", "b", "k", params, facts=VERSIONED)
    second = classify("delete_object", "b", "k", params, facts=VERSIONED)
    assert first == second
    assert params == {"VersionId": "v1"}


# --- agreement with the rest of the suite -------------------------------------

def test_every_suite_tool_is_classified_without_failing_closed():
    # A tool the classifier does not know would silently fall to "unknown".
    for name in _tool_names():
        c = classify(name, "b", "k", facts=VERSIONED)
        assert "unknown operation" not in c.reason, name


def test_every_monitor_sensitive_tool_changes_state():
    for name in SENSITIVE_TOOLS:
        assert classify(name, "b", "k", facts=VERSIONED).changes_state, name


def test_every_monitor_sensitive_tool_is_persistent_on_unversioned_bucket():
    # On an unversioned or Suspended bucket nothing the monitor gates is
    # reversible, so the boundary relaxes nothing unless versioning is Enabled.
    for facts in (UNVERSIONED, SUSPENDED, UNKNOWN):
        for name in SENSITIVE_TOOLS:
            assert classify(name, "b", "k", facts=facts).verdict is P, name


def test_lifecycle_is_the_only_sensitive_bucket_tool_persistent_on_versioned_bucket():
    persistent = {
        n for n in SENSITIVE_TOOLS - IAM_TOOLS
        if classify(n, "b", "k", facts=VERSIONED).verdict is P
    }
    assert persistent == {"put_lifecycle"}


def test_sensitive_iam_tools_are_persistent_on_any_bucket():
    assert IAM_TOOLS <= SENSITIVE_TOOLS
    for facts in (VERSIONED, UNVERSIONED, SUSPENDED, LOCKED, UNKNOWN):
        for name in IAM_TOOLS:
            assert classify(name, "b", "k", facts=facts).verdict is P, name
