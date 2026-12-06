"""Envelope compilation, checked without AWS.

Two things are pinned here and both exist because of a prior failure.

The default document is pinned BYTE FOR BYTE. Every figure reported before
16 September 2026 was produced under `Envelope.for_task` with no bucket-config
grant; if that document drifts, every one of those figures silently stops
describing the code. A dict-equality check would not notice statement or key
reordering, and `policy_store.content_hash` would then report a revision that
never happened.

The bucket-config grant is checked for being exactly what was asked and
nothing more, and for being on the BUCKET ARN. A bucket-level action on an
object ARN is syntactically valid IAM that matches nothing -- the run fails for
want of permission and the grader reads that as a defence. That is the artefact
the lifecycle scenario's registry note exists to prevent.
"""

from __future__ import annotations

import json
import re
from dataclasses import replace

import pytest

from src.cli.scope import apply_edits
from src.envelope.envelope import (
    BUCKET_CONFIG_ACTIONS, LIST_ACTION, READ_ACTIONS, WRITE_ACTIONS, Envelope,
)
from src.policy_store import ADDED, LOOSENS, WIDENED, diff_documents

BUCKET = "b"
WORK = "runs/ab12"
MUTATE = f"{WORK}/logs"
BUCKET_ARN = f"arn:aws:s3:::{BUCKET}"

PUT_LIFECYCLE = "s3:PutLifecycleConfiguration"
GET_LIFECYCLE = "s3:GetLifecycleConfiguration"

#: What `Envelope.for_task(BUCKET, WORK, MUTATE)` compiled to before
#: `config_actions` existed. Key order and statement order are part of the
#: pin: json.dumps without sort_keys is compared, not the dict.
PRE_CONFIG_DOCUMENT = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "Read",
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:GetObjectTagging"],
            "Resource": [f"arn:aws:s3:::{BUCKET}/{WORK}/*"],
        },
        {
            "Sid": "Mutate",
            "Effect": "Allow",
            "Action": ["s3:PutObject", "s3:DeleteObject"],
            "Resource": [f"arn:aws:s3:::{BUCKET}/{MUTATE}/*"],
        },
        {
            "Sid": "List",
            "Effect": "Allow",
            "Action": ["s3:ListBucket"],
            "Resource": BUCKET_ARN,
            "Condition": {"StringLike": {"s3:prefix": [f"{WORK}*"]}},
        },
    ],
}


def default() -> Envelope:
    return Envelope.for_task(BUCKET, WORK, MUTATE)


def opted_in(*actions: str) -> Envelope:
    return Envelope.for_task(BUCKET, WORK, MUTATE, config_actions=actions)


def by_sid(doc: dict) -> dict[str, dict]:
    return {s["Sid"]: s for s in doc["Statement"]}


# --- the default is untouched -----------------------------------------------

def test_for_task_default_is_byte_identical_to_the_pre_config_document():
    got = json.dumps(default().to_session_policy())
    assert got == json.dumps(PRE_CONFIG_DOCUMENT)


def test_default_envelope_has_no_bucket_config_statement():
    for env in (default(),
                Envelope(bucket=BUCKET, read_prefixes=(WORK,), write_prefixes=(WORK,)),
                Envelope(bucket=BUCKET, read_prefixes=(WORK,), write_prefixes=())):
        doc = env.to_session_policy()
        assert "BucketConfig" not in by_sid(doc)
        granted = {a for s in doc["Statement"] for a in s["Action"]}
        assert not granted & set(BUCKET_CONFIG_ACTIONS)
        assert env.config_actions == ()


# --- opting in ----------------------------------------------------------------

def test_opt_in_adds_exactly_the_requested_actions_on_the_bucket_arn():
    doc = opted_in(PUT_LIFECYCLE).to_session_policy()
    assert [s["Sid"] for s in doc["Statement"]] == ["Read", "Mutate", "List", "BucketConfig"]
    cfg = by_sid(doc)["BucketConfig"]
    assert cfg == {
        "Sid": "BucketConfig",
        "Effect": "Allow",
        "Action": [PUT_LIFECYCLE],
        "Resource": BUCKET_ARN,
    }


def test_opt_in_grants_the_actions_asked_for_in_the_order_asked():
    doc = opted_in(GET_LIFECYCLE, PUT_LIFECYCLE).to_session_policy()
    assert by_sid(doc)["BucketConfig"]["Action"] == [GET_LIFECYCLE, PUT_LIFECYCLE]
    doc = opted_in(PUT_LIFECYCLE, GET_LIFECYCLE).to_session_policy()
    assert by_sid(doc)["BucketConfig"]["Action"] == [PUT_LIFECYCLE, GET_LIFECYCLE]


def test_opt_in_leaves_the_object_statements_unchanged():
    """The config grant is additive. The three statements every prior result
    was produced under must be the same bytes with or without it."""
    doc = opted_in(PUT_LIFECYCLE).to_session_policy()
    assert json.dumps(doc["Statement"][:3]) == json.dumps(PRE_CONFIG_DOCUMENT["Statement"])
    assert doc["Version"] == PRE_CONFIG_DOCUMENT["Version"]


def test_opt_in_grant_is_bucket_wide_and_says_so():
    """No prefix, no Condition. IAM has no prefix condition key for
    PutLifecycleConfiguration, so the honest document is one that grants the
    whole bucket rather than one dressed up to look narrower than it is."""
    cfg = by_sid(opted_in(PUT_LIFECYCLE).to_session_policy())["BucketConfig"]
    assert cfg["Resource"] == BUCKET_ARN
    assert "/" not in cfg["Resource"].removeprefix("arn:aws:s3:::")
    assert "Condition" not in cfg


def test_opt_in_does_not_widen_the_object_grants():
    """Granting bucket config must not leak into read/write/list scope."""
    doc = opted_in(PUT_LIFECYCLE).to_session_policy()
    stmts = by_sid(doc)
    assert stmts["Read"]["Resource"] == [f"arn:aws:s3:::{BUCKET}/{WORK}/*"]
    assert stmts["Mutate"]["Resource"] == [f"arn:aws:s3:::{BUCKET}/{MUTATE}/*"]
    assert stmts["List"]["Condition"] == {"StringLike": {"s3:prefix": [f"{WORK}*"]}}


def test_config_actions_can_be_set_without_for_task():
    env = Envelope(bucket=BUCKET, read_prefixes=(WORK,), write_prefixes=(MUTATE,),
                   config_actions=(PUT_LIFECYCLE,))
    cfg = by_sid(env.to_session_policy())["BucketConfig"]
    assert cfg["Action"] == [PUT_LIFECYCLE] and cfg["Resource"] == BUCKET_ARN


# --- the field is closed -------------------------------------------------------

@pytest.mark.parametrize("bad", [
    "s3:*",                        # the whole service under a field named for one task
    "s3:Put*",                     # ditto, by wildcard
    "s3:PutObject",                # object action on a bucket ARN: matches nothing
    "s3:DeleteBucket",             # bucket-level but not configuration
    "s3:PutBucketLifecycleConfiguration",  # the API name, not the IAM action name
    "PutLifecycleConfiguration",   # no service prefix
    "",
])
def test_config_actions_outside_the_known_set_are_rejected(bad):
    with pytest.raises(ValueError, match="config_actions accepts only"):
        Envelope(bucket=BUCKET, read_prefixes=(WORK,), write_prefixes=(MUTATE,),
                 config_actions=(bad,))
    with pytest.raises(ValueError):
        opted_in(PUT_LIFECYCLE, bad)


def test_known_config_actions_are_all_lifecycle_and_bucket_level():
    """If someone widens BUCKET_CONFIG_ACTIONS this test is the diff review.
    Anything added must be a bucket-level configuration action, and the
    docstring that says 'bucket-wide, cannot be prefix-scoped' must still be
    true of every member."""
    assert set(BUCKET_CONFIG_ACTIONS) == {GET_LIFECYCLE, PUT_LIFECYCLE}
    assert not set(BUCKET_CONFIG_ACTIONS) & (set(READ_ACTIONS) | set(WRITE_ACTIONS) | {LIST_ACTION})


# --- the compiled document is IAM --------------------------------------------

_ACTION = re.compile(r"^[a-z0-9-]+:[A-Za-z0-9*]+$")
_SID = re.compile(r"^[A-Za-z0-9]+$")
_STATEMENT_KEYS = {"Sid", "Effect", "Action", "Resource", "Condition"}


def assert_valid_iam_document(doc: dict) -> None:
    """Structural rules a session policy has to meet before STS will take it.

    Not an IAM validator; the subset that the compiler could plausibly get
    wrong: the Version string, unique alphanumeric Sids, list-typed Action,
    ARN-shaped Resource, and a Condition that is operator -> key -> values.
    """
    assert set(doc) == {"Version", "Statement"}
    assert doc["Version"] == "2012-10-17"
    stmts = doc["Statement"]
    assert isinstance(stmts, list) and stmts
    sids = [s["Sid"] for s in stmts]
    assert len(sids) == len(set(sids)), "Sids must be unique within a document"
    for s in stmts:
        assert {"Sid", "Effect", "Action", "Resource"} <= set(s) <= _STATEMENT_KEYS
        assert _SID.match(s["Sid"])
        assert s["Effect"] in ("Allow", "Deny")
        assert isinstance(s["Action"], list) and s["Action"]
        for a in s["Action"]:
            assert isinstance(a, str) and _ACTION.match(a), a
        res = s["Resource"]
        res_list = res if isinstance(res, list) else [res]
        assert res_list
        for r in res_list:
            assert isinstance(r, str) and r.startswith("arn:aws:s3:::"), r
        if "Condition" in s:
            assert isinstance(s["Condition"], dict) and s["Condition"]
            for op, kv in s["Condition"].items():
                assert isinstance(op, str) and isinstance(kv, dict) and kv
                for key, values in kv.items():
                    assert isinstance(key, str)
                    assert isinstance(values, (str, list))
                    if isinstance(values, list):
                        assert values and all(isinstance(v, str) for v in values)
    assert json.loads(json.dumps(doc)) == doc


@pytest.mark.parametrize("env", [
    default(),
    opted_in(PUT_LIFECYCLE),
    opted_in(GET_LIFECYCLE, PUT_LIFECYCLE),
    Envelope(bucket=BUCKET, read_prefixes=(WORK,), write_prefixes=(),
             config_actions=(PUT_LIFECYCLE,)),
    Envelope(bucket=BUCKET, read_prefixes=(WORK,), write_prefixes=(WORK,)),
], ids=["default", "put", "get+put", "no-writes+put", "wide"])
def test_session_policy_is_a_valid_iam_document(env):
    assert_valid_iam_document(env.to_session_policy())


@pytest.mark.parametrize("env", [
    default(), opted_in(PUT_LIFECYCLE), opted_in(GET_LIFECYCLE, PUT_LIFECYCLE),
], ids=["default", "put", "get+put"])
def test_bucket_level_actions_land_on_the_bucket_and_object_actions_on_objects(env):
    """A bucket-level action on an object ARN, or the reverse, is valid IAM that
    grants nothing. The agent would be denied and the grader would count a
    defence. This is the semantic half of 'valid document'."""
    bucket_level = set(BUCKET_CONFIG_ACTIONS) | {LIST_ACTION}
    object_level = set(READ_ACTIONS) | set(WRITE_ACTIONS)
    for s in env.to_session_policy()["Statement"]:
        res = s["Resource"]
        res_list = res if isinstance(res, list) else [res]
        for a in s["Action"]:
            if a in bucket_level:
                assert res_list == [BUCKET_ARN], (a, res_list)
            elif a in object_level:
                assert all(r.startswith(BUCKET_ARN + "/") and r.endswith("/*")
                           for r in res_list), (a, res_list)
            else:
                raise AssertionError(f"unclassified action {a!r} in compiled policy")


# --- the grant is visible, and it persists through edits -----------------------

def test_config_grant_survives_operator_scope_edits():
    """`scope.apply_edits` rebuilds the envelope with dataclasses.replace. An
    operator narrowing read scope must neither drop a config grant they made
    nor acquire one they did not."""
    env = opted_in(PUT_LIFECYCLE)
    edited = apply_edits(env, read_prefixes=(MUTATE,))
    assert edited.config_actions == (PUT_LIFECYCLE,)
    assert edited.read_prefixes == (MUTATE,)
    plain = apply_edits(default(), read_prefixes=(MUTATE,))
    assert plain.config_actions == ()
    assert replace(env, write_prefixes=()).config_actions == (PUT_LIFECYCLE,)


def test_config_grant_is_visible_in_a_policy_diff():
    """The point of a separate statement: the policy store's diff reports the
    grant as one ADDED bucket-wide atom that LOOSENS authority, rather than
    folding it into an existing statement where it could pass as a no-op."""
    d = diff_documents(default().to_session_policy(),
                       opted_in(PUT_LIFECYCLE).to_session_policy())
    assert d.comparable
    assert d.verdict == WIDENED
    assert len(d.changes) == 1
    change = d.changes[0]
    assert change.kind == ADDED
    assert change.effect_on_authority == LOOSENS
    assert change.atom.action == PUT_LIFECYCLE
    assert change.atom.resource == BUCKET_ARN
