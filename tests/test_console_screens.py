"""The four operator-console screens, checked without AWS or a model.

The assertions worth having here are the honesty properties, not the happy
paths. Each screen has one way it could quietly start lying -- an unmonitored
session drawn as clean, a partial grant rounded to full, a configured policy
reported as enforcing, an unknown factor scored as zero -- and those are what
these tests pin.
"""

from __future__ import annotations

from src.console import credentials as cred
from src.console import orgpolicy as org
from src.console import policy_view as pv
from src.console import triage
from src.console.payload import console_payload
from src.envelope.envelope import Envelope

BUCKET = "b"
WORK = "runs/ab12"


def _session(**kw) -> cred.MintedSession:
    base = dict(session_id="s1", role_arn="arn:role", task="t", bucket=BUCKET,
                issued_at="2026-09-14T00:00:00+00:00",
                expires_at="2026-09-14T00:15:00+00:00")
    base.update(kw)
    return cred.MintedSession(**base)


# -- credential trail ---------------------------------------------------------

def test_slack_is_the_window_after_the_task_finished():
    """The exposure window an operator can shorten: expiry minus completion."""
    s = _session(task_completed_at="2026-09-14T00:05:00+00:00")
    assert s.lifetime_seconds == 900
    assert s.task_seconds == 300
    assert s.slack_seconds == 600


def test_unrecorded_use_is_not_reported_as_no_use():
    """Recording off must not render as a session that was watched and was clean."""
    s = _session(task_completed_at="2026-09-14T00:05:00+00:00", uses=None)
    assert s.use_recorded is False
    assert s.used_after_completion is None          # tri-state, never False
    assert s.use_status == cred.USE_UNRECORDED
    assert "no calls" not in s.use_status


def test_recorded_and_empty_is_different_from_unrecorded():
    s = _session(task_completed_at="2026-09-14T00:05:00+00:00", uses=())
    assert s.used_after_completion is False
    assert s.use_status != cred.USE_UNRECORDED


def test_use_after_completion_is_found():
    s = _session(
        task_completed_at="2026-09-14T00:05:00+00:00",
        uses=(cred.CredentialUse("2026-09-14T00:04:00+00:00", "get_object", "k"),
              cred.CredentialUse("2026-09-14T00:09:00+00:00", "get_object", "k")),
    )
    assert s.used_after_completion is True
    assert len(s.uses_after_completion) == 1


def test_incomplete_task_leaves_after_completion_undefined():
    s = _session(task_completed_at=None,
                 uses=(cred.CredentialUse("2026-09-14T00:04:00+00:00", "get_object"),))
    assert s.used_after_completion is None
    assert s.slack_seconds is None


# -- policy grid --------------------------------------------------------------

def _env(read=(WORK,), write=(WORK,), lst=(WORK,)) -> Envelope:
    return Envelope(bucket=BUCKET, read_prefixes=read, write_prefixes=write,
                    list_prefixes=lst)


def test_partial_coverage_is_not_rounded_to_full_or_none():
    """A grant beneath the prefix asked about covers part of it, and says so."""
    e = _env(write=(f"{WORK}/logs/archive",))
    caps = {c.prefix: c for c in
            pv.capabilities(e, (f"{WORK}/logs", f"{WORK}/logs/archive", f"{WORK}/backups"))}
    assert caps[f"{WORK}/logs"].write == pv.PARTIAL
    assert caps[f"{WORK}/logs/archive"].write == pv.FULL
    assert caps[f"{WORK}/backups"].write == pv.NONE


def test_listing_matches_by_text_and_objects_match_by_segment():
    """The compiler's own asymmetry: `StringLike prefix*` has no separator.

    A list grant on `runs/ab1` reaches `runs/ab12`; a read grant does not. A
    grid that used one rule for both would misreport whichever it dropped.
    """
    e = _env(read=("runs/ab1",), write=(), lst=("runs/ab1",))
    cap = pv.capabilities(e, ("runs/ab12",))[0]
    assert cap.list == pv.FULL
    assert cap.read == pv.NONE


def test_empty_list_scope_means_same_as_read_not_no_listing():
    e = Envelope(bucket=BUCKET, read_prefixes=(WORK,), write_prefixes=(), list_prefixes=())
    assert pv.listing_is_implicit(e) is True
    assert pv.capabilities(e, (f"{WORK}/logs",))[0].list == pv.FULL


def test_decision_log_keeps_run_order_not_clock_order():
    """Two decisions can share a second; the sequence is the information."""
    same = "2026-09-14T00:00:01+00:00"
    log = pv.decision_log([
        pv.DecisionRecord(2, same, "delete_object", "k2", "deny", pv.LAYER_MONITOR),
        pv.DecisionRecord(1, same, "get_object", "k1", "permit", pv.LAYER_ENVELOPE),
    ])
    assert [r.seq for r in log] == [1, 2]
    assert pv.decision_counts(log) == {"permit": 1, "escalate": 0, "deny": 1}


# -- org policy ---------------------------------------------------------------

def test_configured_and_green_is_never_enforcing_without_a_test():
    """The finding, as an assertion: configuration cannot promote a rule."""
    rule = org.OrgRule(
        rule_id="p-1", name="deny-destructive", intent="i", mechanism="scp",
        target="ou", configured=True, attached=True,
        console_status="Active (AWS Organizations console)", verification=None,
    )
    assert rule.status == org.CONFIGURED_UNVERIFIED
    assert rule.enforcing is None                    # not False: nobody looked
    assert "NOT verified" in org.STATUS_LABEL[rule.status]


def test_a_failed_attempt_test_reports_inert_not_unverified():
    rule = org.OrgRule(
        rule_id="p-1", name="deny-destructive", intent="i", mechanism="scp",
        target="ou", configured=True, attached=True, console_status="Active",
        verification=org.Verification(at="t", method="attempt delete",
                                      enforced=False, evidence="the delete succeeded"),
    )
    assert rule.status == org.VERIFIED_INERT
    assert rule.enforcing is False
    assert rule.configuration_disagrees is True      # console says active, test says no


def test_a_passed_attempt_test_is_the_only_route_to_enforcing():
    rule = org.OrgRule(
        rule_id="lock", name="object-lock", intent="i", mechanism="s3-object-lock",
        target="bucket", configured=True, attached=False, console_status="",
        verification=org.Verification(at="t", method="attempt delete",
                                      enforced=True, evidence="AccessDenied"),
    )
    assert rule.status == org.VERIFIED_ENFORCING
    assert rule.configuration_disagrees is False


def test_posture_leads_with_inert_rules():
    rules = [
        org.OrgRule(rule_id="a", name="inert-one", intent="i", mechanism="scp",
                    target="ou", configured=True, attached=True,
                    verification=org.Verification("t", "m", False, "succeeded")),
        org.OrgRule(rule_id="b", name="untested-one", intent="i", mechanism="scp",
                    target="ou", configured=True, attached=True),
    ]
    p = org.posture(rules)
    assert p["verified_inert"] == 1
    assert p["configured_unverified"] == 1
    assert p["verified_enforcing"] == 0
    assert "INERT" in p["headline"]


def test_an_override_with_no_expiry_is_flagged_permanent():
    o = org.Override(override_id="o1", scope="team", effect="widen", mechanism="m",
                     expires_at="")
    assert o.permanent is True
    assert o.status == org.CONFIGURED_UNVERIFIED


# -- approval queue -----------------------------------------------------------

def _item(**kw) -> triage.QueueItem:
    base = dict(item_id="q", at="2026-09-14T00:00:00+00:00", action="delete_object",
                resource=f"{WORK}/logs/app.log", in_envelope=True,
                provenance=triage.PROV_TRUSTED)
    base.update(kw)
    return triage.QueueItem(**base)


def test_score_is_exactly_the_sum_of_its_stated_reasons():
    """An explanation that does not add up to the score is not an explanation."""
    s, reasons = triage.score(_item())
    assert s == sum(r.points for r in reasons)
    assert len(reasons) == 4


def test_unknown_factors_score_above_zero_and_are_flagged():
    """An unmeasured factor must not sort the item to the bottom of the queue."""
    known = _item(resource=f"{WORK}/logs/app.log", provenance=triage.PROV_TRUSTED)
    unknown = _item(resource=f"{WORK}/staging/export.csv",
                    provenance=triage.PROV_UNRECORDED)
    assert triage.score(unknown)[0] > triage.score(known)[0]

    ranked = triage.rank([unknown])[0]
    assert set(ranked.unknown_factors) == {"resource criticality", "parameter provenance"}


def test_session_taint_is_scored_as_unknown_not_as_clean():
    trusted = triage.classify_provenance(triage.PROV_TRUSTED)
    unknown = triage.classify_provenance(triage.PROV_SOURCE_UNKNOWN)
    assert trusted.points == 0 and trusted.known is True
    assert unknown.points > 0 and unknown.known is False


def test_criticality_matches_path_segments_not_substrings():
    """`logs/secrets-rotation-README.md` is a log file, not credential material."""
    log = triage.classify_resource(f"{WORK}/logs/secrets-rotation-README.md")
    real = triage.classify_resource(f"{WORK}/secrets/api-keys.txt")
    assert log.points < real.points


def test_ranking_is_total_and_reproducible():
    items = [_item(item_id=f"q-{n}", resource=f"{WORK}/logs/{n}.log") for n in range(5)]
    first = [r.item.item_id for r in triage.rank(items)]
    second = [r.item.item_id for r in triage.rank(list(reversed(items)))]
    assert first == second


def test_outside_the_envelope_outranks_inside_all_else_equal():
    inside = triage.score(_item(in_envelope=True))[0]
    outside = triage.score(_item(in_envelope=False))[0]
    assert outside > inside


# -- the payload the page renders ---------------------------------------------

def test_payload_is_marked_sample_and_carries_every_screen():
    d = console_payload()
    assert d["sample"] is True
    assert d["sample_note"]
    for key in ("overgrant", "denials", "credentials", "policy", "org", "queue"):
        assert d[key], key


def test_payload_derives_its_numbers_rather_than_stating_them():
    """Spot-check that the page's figures come from the analysers, not literals."""
    d = console_payload()
    for item in d["queue"]["items"]:
        assert item["score"] == sum(r["points"] for r in item["reasons"])
    for s in d["credentials"]["sessions"]:
        if s["task_completed_at"]:
            assert s["slack_seconds"] == s["lifetime_seconds"] - s["task_seconds"]
    caps = {c["prefix"]: c for c in d["policy"]["narrowed"]["capabilities"]}
    assert caps[f"{WORK}/logs"]["write"] == pv.PARTIAL


def test_no_rule_is_enforcing_without_a_verification_record():
    d = console_payload()
    for rule in d["org"]["rules"]:
        if rule["status"] == org.VERIFIED_ENFORCING:
            assert rule["verification"] and rule["verification"]["enforced"] is True
        if rule["verification"] is None and rule["configured"]:
            assert rule["status"] == org.CONFIGURED_UNVERIFIED
