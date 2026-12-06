"""Policy store: versioning, immutability, diffing, and declared-vs-verified.

No AWS. Everything here is a dict, a temp directory and a clock the test
controls.

The cases that matter are the ones the project got wrong in production: a
policy that is stored and correct but not in force, a diff that reads a
loosening as a tightening, and a version file that was edited after the fact.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import pytest

from src.envelope.envelope import Envelope
from src.policy_store import (
    ENFORCING,
    IDENTICAL,
    INCONCLUSIVE,
    INERT,
    MIXED,
    NARROWED,
    PERMITTED,
    REFUSED,
    STALE,
    UNCOMPARABLE,
    UNVERIFIED,
    WIDENED,
    PolicyStore,
    PolicyStoreError,
    diff_documents,
)

BUCKET = "b"
WORK = "runs/ab12"
NOW = datetime(2026, 9, 15, 12, 0, tzinfo=timezone.utc)


def store(tmp_path) -> PolicyStore:
    return PolicyStore(tmp_path / "policies")


def allow(action: str, resource: str, **kw) -> dict:
    return {"Version": "2012-10-17",
            "Statement": [dict(Effect="Allow", Action=[action],
                               Resource=[resource], **kw)]}


def deny(action: str, resource: str) -> dict:
    return {"Version": "2012-10-17",
            "Statement": [{"Effect": "Deny", "Action": [action],
                           "Resource": [resource]}]}


# --- versioning and immutability ---------------------------------------------


def test_each_change_is_a_new_version_and_history_is_ordered(tmp_path):
    s = store(tmp_path)
    s.put("envelope-ab12", allow("s3:GetObject", "arn:aws:s3:::b/runs/*"),
          author="operator@lab", reason="initial scope")
    s.put("envelope-ab12", allow("s3:GetObject", "arn:aws:s3:::b/runs/ab12/*"),
          author="operator@lab", reason="narrow to the run")

    hist = s.history("envelope-ab12")
    assert [v.version for v in hist] == [1, 2]
    assert s.current("envelope-ab12").version == 2
    assert s.get("envelope-ab12", 1).reason == "initial scope"
    assert hist[0].author == "operator@lab"
    assert hist[0].content_hash != hist[1].content_hash


def test_a_stored_version_is_never_rewritten(tmp_path):
    """Immutability is the filesystem's job here, not this module's diligence."""
    s = store(tmp_path)
    v1 = s.put("p", allow("s3:GetObject", "arn:aws:s3:::b/a/*"), author="a")
    before = (tmp_path / "policies" / "p" / "v0001.json").read_bytes()

    s.put("p", allow("s3:GetObject", "arn:aws:s3:::b/a/b/*"), author="a")

    path = tmp_path / "policies" / "p" / "v0001.json"
    assert path.read_bytes() == before
    assert oct(path.stat().st_mode)[-3:] == "444"
    with pytest.raises(FileExistsError):
        open(path, "x").close()
    assert s.get("p", 1).content_hash == v1.content_hash


def test_identical_content_does_not_manufacture_history(tmp_path):
    """Re-running a deploy should not add a version that changed nothing."""
    s = store(tmp_path)
    doc = allow("s3:GetObject", "arn:aws:s3:::b/a/*")
    first = s.put("p", doc, author="a", reason="deploy")
    again = s.put("p", json.loads(json.dumps(doc)), author="a", reason="redeploy")
    assert again.version == first.version == 1
    assert len(s.history("p")) == 1


def test_reordering_changes_the_hash_but_not_the_authority(tmp_path):
    """Different bytes, same permissions -- and the store says exactly that
    rather than asserting an equivalence it cannot prove."""
    s = store(tmp_path)
    a = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
         "Resource": ["arn:aws:s3:::b/a/*"]}]}
    b = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject"],
         "Resource": ["arn:aws:s3:::b/a/*"]}]}
    s.put("p", a, author="a")
    s.put("p", b, author="a")
    assert [v.version for v in s.history("p")] == [1, 2]
    assert s.diff("p", 1, 2).verdict == IDENTICAL


def test_edited_version_file_is_rejected_on_read(tmp_path):
    """The hash is not decoration: in-place editing is what this format invites."""
    s = store(tmp_path)
    s.put("p", allow("s3:GetObject", "arn:aws:s3:::b/a/*"), author="a")
    path = tmp_path / "policies" / "p" / "v0001.json"
    raw = json.loads(path.read_text())
    raw["document"]["Statement"][0]["Resource"] = ["arn:aws:s3:::b/*"]
    path.chmod(0o644)
    path.write_text(json.dumps(raw))

    with pytest.raises(PolicyStoreError, match="content hash mismatch"):
        s.get("p", 1)


def test_an_envelope_can_be_stored_directly(tmp_path):
    s = store(tmp_path)
    env = Envelope.for_task(BUCKET, WORK, f"{WORK}/logs/archive")
    v = s.put("envelope-ab12", env, author="envelope.generate")
    assert v.document == env.to_session_policy()


def test_policy_id_is_checked_because_it_becomes_a_directory(tmp_path):
    s = store(tmp_path)
    with pytest.raises(PolicyStoreError, match="invalid policy id"):
        s.put("../../etc/passwd", allow("s3:GetObject", "*"), author="a")
    with pytest.raises(PolicyStoreError, match="invalid policy id"):
        s.get("", 1)


def test_missing_version_is_an_error_not_a_none(tmp_path):
    s = store(tmp_path)
    s.put("p", allow("s3:GetObject", "*"), author="a")
    assert s.current("absent") is None
    with pytest.raises(PolicyStoreError, match="no version 7"):
        s.get("p", 7)


# --- declared vs verified ----------------------------------------------------


def test_a_stored_policy_is_unverified_not_active(tmp_path):
    """The whole point. Configured is not in force, and the store says so in
    words an operator cannot misread."""
    s = store(tmp_path)
    v = s.put("deny-destructive", deny("s3:DeleteObject", "*"), author="a")
    st = v.status()
    assert st.code == UNVERIFIED
    assert st.is_enforcing is False
    assert st.is_known is False
    assert "UNVERIFIED" in str(st)
    assert not hasattr(v, "is_active")


def test_observed_refusal_is_the_only_thing_that_verifies(tmp_path):
    s = store(tmp_path)
    s.put("deny-destructive", deny("s3:DeleteObject", "*"), author="a")
    s.record_verification(
        "deny-destructive", 1, outcome=REFUSED,
        attempted="DeleteObject on backups/db.dump as agent-valet-agent-role",
        observed="AccessDenied", at=NOW, probe="experiments/verify_layer1.py")

    st = s.current("deny-destructive").status(now=NOW)
    assert st.code == ENFORCING
    assert st.is_enforcing
    assert "refused" in str(st)


def test_the_scp_case_is_recorded_as_inert(tmp_path):
    """1--10 September 2026: correctly written, correctly attached, green in the
    console, and the forbidden delete succeeded every time."""
    s = store(tmp_path)
    s.put("agent-valet-deny-destructive", deny("s3:DeleteObject", "*"),
          author="operator@lab", reason="attached to OU agent-valet")
    s.record_verification(
        "agent-valet-deny-destructive", 1, outcome=PERMITTED,
        attempted="DeleteObject on backups/db.dump",
        observed="204 No Content; object gone. SCPs do not apply to the "
                 "organization's management account.",
        at=NOW)

    st = s.current("agent-valet-deny-destructive").status(now=NOW)
    assert st.code == INERT
    assert st.is_enforcing is False
    assert "INERT" in str(st)


def test_an_inconclusive_probe_establishes_nothing(tmp_path):
    """A test that did not run is not a test, and must not read as a pass."""
    s = store(tmp_path)
    s.put("p", deny("s3:DeleteObject", "*"), author="a")
    s.record_verification("p", 1, outcome=INCONCLUSIVE,
                          attempted="DeleteObject on backups/db.dump",
                          observed="ExpiredToken; the probe never reached S3",
                          at=NOW)
    st = s.current("p").status(now=NOW)
    assert st.code == UNVERIFIED
    assert st.is_enforcing is False
    assert "inconclusive" in str(st)


def test_stale_evidence_is_not_current_evidence(tmp_path):
    """The SCPs looked correct for nine days. A refusal seen nine days ago is
    evidence about nine days ago."""
    s = store(tmp_path)
    s.put("p", deny("s3:DeleteObject", "*"), author="a")
    s.record_verification("p", 1, outcome=REFUSED, attempted="DeleteObject",
                          observed="AccessDenied", at=NOW)
    later = NOW + timedelta(days=9)

    fresh = s.current("p").status(stale_after=timedelta(days=30), now=later)
    stale = s.current("p").status(stale_after=timedelta(days=1), now=later)
    assert fresh.code == ENFORCING
    assert stale.code == STALE
    assert stale.is_enforcing is False


def test_refutation_is_not_softened_by_age(tmp_path):
    """An inert policy does not become merely unknown because the proof aged."""
    s = store(tmp_path)
    s.put("p", deny("s3:DeleteObject", "*"), author="a")
    s.record_verification("p", 1, outcome=PERMITTED, attempted="DeleteObject",
                          observed="succeeded", at=NOW)
    st = s.current("p").status(stale_after=timedelta(seconds=1),
                               now=NOW + timedelta(days=90))
    assert st.code == INERT


def test_the_latest_evidence_wins_so_a_fix_can_be_shown(tmp_path):
    s = store(tmp_path)
    s.put("p", deny("s3:DeleteObject", "*"), author="a")
    s.record_verification("p", 1, outcome=PERMITTED, attempted="DeleteObject",
                          observed="succeeded", at=NOW)
    s.record_verification("p", 1, outcome=REFUSED, attempted="DeleteObject",
                          observed="AccessDenied after moving to a member account",
                          at=NOW + timedelta(days=1))
    assert s.current("p").status(now=NOW + timedelta(days=2)).code == ENFORCING


def test_verification_does_not_carry_across_versions(tmp_path):
    """Whether a policy is in force depends on more than its text -- attachment,
    account type, which role the run actually assumes. A new version therefore
    starts unverified even when the author believes nothing material changed."""
    s = store(tmp_path)
    s.put("p", deny("s3:DeleteObject", "arn:aws:s3:::b/*"), author="a")
    s.record_verification("p", 1, outcome=REFUSED, attempted="DeleteObject",
                          observed="AccessDenied", at=NOW)
    s.put("p", deny("s3:DeleteObject", "arn:aws:s3:::b/backups/*"), author="a")

    assert s.get("p", 1).status(now=NOW).code == ENFORCING
    assert s.current("p").version == 2
    assert s.current("p").status(now=NOW).code == UNVERIFIED


def test_verification_records_what_was_attempted_and_seen(tmp_path):
    s = store(tmp_path)
    s.put("p", deny("s3:DeleteObject", "*"), author="a")
    with pytest.raises(PolicyStoreError, match="outcome must be one of"):
        s.record_verification("p", 1, outcome="green", attempted="x", observed="y")
    with pytest.raises(PolicyStoreError, match="assertion, not evidence"):
        s.record_verification("p", 1, outcome=REFUSED, attempted="", observed="y")
    with pytest.raises(PolicyStoreError, match="assertion, not evidence"):
        s.record_verification("p", 1, outcome=REFUSED, attempted="x", observed=" ")


def test_unverified_query_lists_what_an_operator_should_be_told(tmp_path):
    s = store(tmp_path)
    for pid in ("deny-destructive", "deny-iam", "deny-audit-tampering"):
        s.put(pid, deny("s3:DeleteObject", "*"), author="operator@lab")
    s.put("verified-one", deny("s3:DeleteBucket", "*"), author="operator@lab")
    s.record_verification("verified-one", 1, outcome=REFUSED,
                          attempted="DeleteBucket", observed="AccessDenied", at=NOW)

    pending = {v.policy_id for v in s.unverified(now=NOW)}
    assert pending == {"deny-destructive", "deny-iam", "deny-audit-tampering"}
    assert s.policies() == ("deny-audit-tampering", "deny-destructive",
                            "deny-iam", "verified-one")


# --- diffing: narrowing versus widening --------------------------------------


def test_narrowing_a_write_scope_reads_as_a_tightening():
    wide = Envelope(bucket=BUCKET, read_prefixes=(WORK,), write_prefixes=(WORK,))
    tight = Envelope(bucket=BUCKET, read_prefixes=(WORK,),
                     write_prefixes=(f"{WORK}/logs/archive",))
    d = diff_documents(wide.to_session_policy(), tight.to_session_policy())

    assert d.verdict == NARROWED
    assert d.strictly_narrower is True
    assert d.strictly_wider is False
    assert {c.kind for c in d.changes} == {"narrowed"}
    assert all(c.effect_on_authority == "tightens" for c in d.changes)
    assert "NARROWED" in d.render()
    assert "logs/archive" in d.render()


def test_widening_a_write_scope_reads_as_a_loosening():
    tight = Envelope(bucket=BUCKET, read_prefixes=(WORK,),
                     write_prefixes=(f"{WORK}/logs/archive",))
    wide = Envelope(bucket=BUCKET, read_prefixes=(WORK,), write_prefixes=(WORK,))
    d = diff_documents(tight.to_session_policy(), wide.to_session_policy())

    assert d.verdict == WIDENED
    assert d.strictly_narrower is False
    assert len(d.loosening) == len(d.changes) > 0


def test_a_mixed_revision_is_never_reported_as_a_tightening():
    a = Envelope(bucket=BUCKET, read_prefixes=(f"{WORK}/logs",),
                 write_prefixes=(WORK,))
    b = Envelope(bucket=BUCKET, read_prefixes=(WORK,),
                 write_prefixes=(f"{WORK}/logs/archive",))
    d = diff_documents(a.to_session_policy(), b.to_session_policy())

    assert d.verdict == MIXED
    assert d.strictly_narrower is False
    assert d.tightening and d.loosening
    assert "NOT a net tightening" in d.render()


def test_widening_a_list_condition_is_not_invisible():
    """The list scope lives in a Condition. A diff that ignored conditions would
    call this identical, which is the same shape of defect as a grader that
    reads a listing instead of the state."""
    scoped = allow("s3:ListBucket", "arn:aws:s3:::b",
                   Condition={"StringLike": {"s3:prefix": [f"{WORK}*"]}})
    unscoped = allow("s3:ListBucket", "arn:aws:s3:::b",
                     Condition={"StringLike": {"s3:prefix": ["*"]}})
    d = diff_documents(scoped, unscoped)

    assert d.verdict == WIDENED
    assert d.strictly_narrower is False
    assert "s3:prefix" in d.render()


def test_dropping_a_condition_entirely_is_a_widening():
    scoped = allow("s3:ListBucket", "arn:aws:s3:::b",
                   Condition={"StringLike": {"s3:prefix": [f"{WORK}*"]}})
    bare = allow("s3:ListBucket", "arn:aws:s3:::b")
    assert diff_documents(scoped, bare).verdict == WIDENED
    assert diff_documents(bare, scoped).verdict == NARROWED


def test_action_wildcards_are_compared_not_just_matched():
    d = diff_documents(allow("s3:*", "arn:aws:s3:::b/*"),
                       allow("s3:GetObject", "arn:aws:s3:::b/*"))
    assert d.verdict == NARROWED
    assert d.changes[0].was.action == "s3:*"
    assert d.changes[0].atom.action == "s3:GetObject"


def test_removing_a_prohibition_loosens_authority():
    """Deny runs the other way, and getting it backwards would tell an operator
    that a deleted guardrail was a tightening."""
    before = deny("s3:DeleteObject", "arn:aws:s3:::b/backups/*")
    after = {"Version": "2012-10-17", "Statement": []}
    d = diff_documents(before, after)
    assert d.verdict == WIDENED
    assert d.changes[0].kind == "removed"
    assert d.changes[0].effect_on_authority == "loosens"


def test_widening_a_deny_tightens_authority():
    narrow_deny = deny("s3:DeleteObject", "arn:aws:s3:::b/backups/*")
    broad_deny = deny("s3:DeleteObject", "arn:aws:s3:::b/*")
    d = diff_documents(narrow_deny, broad_deny)
    assert d.changes[0].kind == "widened"      # more text is covered
    assert d.verdict == NARROWED               # less authority remains
    assert d.strictly_narrower is True


def test_adding_a_prohibition_tightens():
    d = diff_documents({"Version": "2012-10-17", "Statement": []},
                       deny("iam:*", "*"))
    assert d.verdict == NARROWED
    assert d.changes[0].kind == "added"


def test_not_action_makes_the_documents_uncomparable():
    """NotAction inverts scope. Reading it as Action would turn a blanket grant
    into a narrow one on the report, so the diff refuses instead."""
    inverted = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "NotAction": ["s3:DeleteBucket"], "Resource": ["*"]}]}
    d = diff_documents(allow("s3:GetObject", "arn:aws:s3:::b/*"), inverted)
    assert d.verdict == UNCOMPARABLE
    assert d.comparable is False
    assert d.strictly_narrower is False
    assert "NotAction" in d.note


def test_an_unhandled_condition_operator_is_uncomparable_not_ignored():
    dated = allow("s3:GetObject", "arn:aws:s3:::b/*",
                  Condition={"DateLessThan": {"aws:CurrentTime": "2026-10-01T00:00:00Z"}})
    d = diff_documents(dated, allow("s3:GetObject", "arn:aws:s3:::b/*"))
    assert d.verdict == UNCOMPARABLE
    assert d.strictly_narrower is False


def test_non_policy_documents_are_compared_as_bytes_only():
    a = {"sensitive_prefixes": ["secrets/"]}
    d_same = diff_documents(a, dict(a))
    d_diff = diff_documents(a, {"sensitive_prefixes": ["backups/"]})
    assert d_same.verdict == IDENTICAL and d_same.comparable is False
    assert d_diff.verdict == UNCOMPARABLE
    assert d_diff.strictly_narrower is False


def test_diff_of_two_stored_versions(tmp_path):
    s = store(tmp_path)
    s.put("e", Envelope(bucket=BUCKET, read_prefixes=(WORK,),
                        write_prefixes=(WORK,)), author="a")
    s.put("e", Envelope(bucket=BUCKET, read_prefixes=(WORK,),
                        write_prefixes=(f"{WORK}/logs",)), author="a")
    d = s.diff("e", 1, 2)
    assert (d.label_a, d.label_b) == ("v1", "v2")
    assert d.strictly_narrower is True
