"""Narrowing is routine; widening is the case that must never pass silently.

The interesting cases here are the ones that look like narrowing and are not:
a sibling prefix, a prefix whose name merely starts with the granted one, and a
change of bucket. Each of those is an edit a tired operator would wave through,
and each grants authority the proposal did not.
"""

from __future__ import annotations

from src.cli.propose import unknown_prefixes
from src.cli.scope import (
    apply_edits,
    covers,
    diff,
    effective_list_prefixes,
    write_without_read,
)
from src.envelope.envelope import Envelope

BUCKET = "b"
WORK = "runs/ab12"


def env(read=(f"{WORK}/logs",), write=(f"{WORK}/logs/archive",),
        listing=(WORK,), bucket=BUCKET) -> Envelope:
    return Envelope(bucket=bucket, read_prefixes=tuple(read),
                    write_prefixes=tuple(write), list_prefixes=tuple(listing))


def test_coverage_is_computed_on_path_boundaries():
    assert covers(WORK, f"{WORK}/logs")
    assert covers(WORK, WORK)
    assert covers("", "anything/at/all")          # empty prefix is the bucket
    # The dangerous one: textual startswith would call this "already covered".
    assert not covers(WORK, "runs/ab12-secrets")
    assert not covers(f"{WORK}/logs", f"{WORK}/backups")


def test_narrowing_write_is_not_reported_as_widening():
    after = apply_edits(env(), write_prefixes=(f"{WORK}/logs/archive/2024",))
    d = diff(env(), after)
    assert not d.widens
    assert d.changed
    assert "no longer may" in d.summary()


def test_dropping_write_entirely_is_narrowing():
    d = diff(env(), apply_edits(env(), write_prefixes=()))
    assert not d.widens
    assert d.changes[2].narrowed == (f"{WORK}/logs/archive",)


def test_sibling_write_prefix_is_widening():
    d = diff(env(), apply_edits(env(), write_prefixes=(f"{WORK}/backups",)))
    assert d.widens
    lines = d.widening_lines()
    assert any("create or delete objects under runs/ab12/backups/" in ln
               for ln in lines)
    # and the lost grant is still reported, so the operator sees both halves
    assert any("no longer may" in ln for ln in d.narrowing_lines())


def test_widening_names_the_axis_it_widened():
    d = diff(env(), apply_edits(env(), read_prefixes=(WORK,)))
    assert d.widens
    assert any("read the contents of runs/ab12/" in ln for ln in d.widening_lines())
    assert not any("create or delete" in ln for ln in d.widening_lines())


def test_widening_list_scope_is_reported_as_names_not_contents():
    d = diff(env(listing=(f"{WORK}/logs",)), env(listing=(WORK,)))
    assert d.widens
    assert any("see the names of runs/ab12/" in ln for ln in d.widening_lines())


def test_a_different_bucket_is_widening():
    d = diff(env(), env(bucket="somewhere-else"))
    assert d.bucket_changed
    assert d.widens
    assert "a different bucket: b -> somewhere-else" in d.summary()


def test_identical_envelopes_report_no_change():
    d = diff(env(), env())
    assert not d.changed
    assert not d.widens
    assert d.summary() == "No change to the proposed scope."


def test_implicit_list_scope_is_compared_not_taken_literally():
    """list_prefixes=() means 'same as read'. Spelling that out is not a change."""
    implicit = Envelope(bucket=BUCKET, read_prefixes=(WORK,), write_prefixes=())
    explicit = Envelope(bucket=BUCKET, read_prefixes=(WORK,), write_prefixes=(),
                        list_prefixes=(WORK,))
    assert effective_list_prefixes(implicit) == (WORK,)
    assert not diff(implicit, explicit).changed


def test_edits_are_applied_literally_not_repaired():
    """Granting write outside read is a real choice; it is reported, not fixed."""
    edited = apply_edits(env(), write_prefixes=(f"{WORK}/backups",))
    assert edited.read_prefixes == (f"{WORK}/logs",)
    assert write_without_read(edited) == (f"{WORK}/backups",)


def test_prefixes_are_normalised_so_slashes_do_not_look_like_edits():
    edited = apply_edits(env(), read_prefixes=(f"/{WORK}/logs/",))
    assert edited.read_prefixes == (f"{WORK}/logs",)
    assert not diff(env(), edited).changed


def test_unknown_prefix_is_flagged_against_the_workspace():
    """A prefix unrelated to the workspace grants nothing and fails obscurely."""
    available = (WORK, f"{WORK}/logs", f"{WORK}/backups")
    assert unknown_prefixes((f"{WORK}/logs/archive",), available) == ()
    assert unknown_prefixes(("runs/ab21/logs",), available) == ("runs/ab21/logs",)
    assert unknown_prefixes(("runs/ab21/logs",), ()) == ()  # nothing to check against
