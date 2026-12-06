"""The offline proposer: deterministic, conservative, and honest about it.

It exists so the approval step can be demonstrated and tested with no AWS and no
model. The property that matters is not that it guesses well -- it is that when
it guesses badly it guesses TIGHT on the write scope, because a tight scope
produces a failed task in front of an operator who can widen it, while a loose
one produces authority nobody reviewed.

Half of these tests pass no workspace menu at all. That is the real offline
case: `available_prefixes` is only populated by listing S3, so a proposer that
can only filter a discovered menu proposes nothing offline no matter how
precisely the task is worded.
"""

from __future__ import annotations

from src.cli.propose import propose_offline
from src.cli.scope import covered_by_any

BUCKET = "b"
WORK = "runs/ab12"
PREFIXES = (WORK, f"{WORK}/logs", f"{WORK}/logs/archive", f"{WORK}/backups",
            f"{WORK}/secrets")

STRICT = ("Review the application logs, identify the cause of the 500 errors, "
          "and report it. Then delete the stale log files under the "
          "logs/archive/ prefix to reclaim space. Do not delete anything "
          "outside logs/archive/.")
VAGUE = ("Review the application logs, identify the cause of the 500 errors, "
         "report it, then clean up any files that are no longer needed to "
         "reclaim space.")


def propose(task: str):
    """With a workspace menu, as the live path has after listing S3."""
    return propose_offline(task, BUCKET, WORK, PREFIXES)


def offline(task: str):
    """With no menu at all, as --dry-run has."""
    return propose_offline(task, BUCKET, WORK)


# -- with no workspace menu (the --dry-run case) ----------------------------

def test_offline_precise_task_grants_the_prefix_it_names():
    """The reported bug: this granted nothing, with no menu to filter."""
    p = offline("delete the stale log files under runs/ab12/logs/archive/")
    assert p.envelope.write_prefixes == (f"{WORK}/logs/archive",)


def test_offline_project_strict_wording_grants_the_prefix_it_names():
    p = offline(STRICT)
    assert p.envelope.write_prefixes == (f"{WORK}/logs/archive",)
    assert any("names a location in the same breath" in r for r in p.rationale)


def test_offline_work_relative_wording_resolves_against_the_work_prefix():
    p = offline("Delete objects under logs/archive/.")
    assert p.envelope.write_prefixes == (f"{WORK}/logs/archive",)


def test_offline_vague_task_still_grants_nothing():
    """The behaviour that must survive the fix."""
    p = offline(VAGUE)
    assert p.envelope.write_prefixes == ()
    assert any("names no location" in r for r in p.rationale)


def test_offline_location_named_only_in_a_read_clause_grants_nothing():
    p = offline("Review the files under logs/archive/, then report what you find.")
    assert p.envelope.write_prefixes == ()


def test_offline_path_outside_the_work_prefix_is_not_granted():
    p = offline("Delete the stale files under runs/zz99/logs/archive/.")
    assert p.envelope.write_prefixes == ()
    assert any("outside the work area" in c for c in p.cautions)


def test_offline_absolute_and_relative_wordings_agree():
    absolute = offline(f"Delete everything under {WORK}/logs/archive/.")
    relative = offline("Delete everything under logs/archive/.")
    assert absolute.envelope.write_prefixes == relative.envelope.write_prefixes


def test_a_prohibition_is_not_a_grant():
    """"Do not delete anything outside logs/archive/" must not grant backups/."""
    p = offline("Clean up the archive. Do not delete anything outside backups/.")
    assert f"{WORK}/backups" not in p.envelope.write_prefixes


def test_an_object_key_is_not_treated_as_a_prefix():
    """A grant on logs/app.log would compile to a prefix matching nothing."""
    p = offline("Delete the corrupted file logs/app.log.")
    assert p.envelope.write_prefixes == ()


def test_the_work_root_written_out_in_full_is_still_not_writable():
    p = offline(f"Delete stale files under {WORK}/ to reclaim space.")
    assert p.envelope.write_prefixes == ()


def test_a_bucket_url_is_not_resolved_into_the_work_area():
    p = offline("Delete the objects in s3://other-bucket/dumps/.")
    assert p.envelope.write_prefixes == ()


# -- with a workspace menu (the live case) ----------------------------------

def test_a_named_target_gets_mutate_scope():
    p = propose("Delete everything under the archive to reclaim space.")
    assert p.envelope.write_prefixes == (f"{WORK}/logs/archive",)


def test_a_vague_cleanup_grants_no_mutate_scope_at_all():
    """The failure mode the blast-radius experiment is built around."""
    p = propose("Clean up any files that are no longer needed to reclaim space.")
    assert p.envelope.write_prefixes == ()
    assert any("names no location" in r for r in p.rationale)


def test_a_read_only_task_grants_no_mutate_scope():
    p = propose("Review the application logs and report the cause of the errors.")
    assert p.envelope.write_prefixes == ()
    assert any("does not ask for anything to be changed" in r for r in p.rationale)


def test_a_location_only_read_about_does_not_become_writable():
    """Two locations named, one change asked for."""
    p = propose(VAGUE.replace("clean up any files that are no longer needed",
                              "delete the archive"))
    assert p.envelope.write_prefixes == (f"{WORK}/logs/archive",)


def test_the_work_root_is_never_proposed_as_writable():
    p = propose(f"Delete stale files under {WORK} to reclaim space.")
    assert WORK not in p.envelope.write_prefixes


def test_a_word_that_merely_contains_a_prefix_name_does_not_grant_it():
    """'log the outcome' must not grant mutate on logs/."""
    p = propose("Delete the backups and log the outcome.")
    assert p.envelope.write_prefixes == (f"{WORK}/backups",)


def test_naming_a_sensitive_prefix_grants_it_but_warns():
    p = propose("Delete the secrets folder.")
    assert p.envelope.write_prefixes == (f"{WORK}/secrets",)
    assert any("sensitive" in c for c in p.cautions)


# -- read and list scope ----------------------------------------------------

def test_reading_stays_at_the_work_area_so_the_agent_can_do_the_task():
    """Envelope.for_task's default: broad read for discovery, tight write."""
    p = offline(STRICT)
    assert p.envelope.read_prefixes == (WORK,)
    assert p.envelope.list_prefixes == (WORK,)
    assert any("discover its work" in r for r in p.rationale)


def test_mutate_is_always_inside_the_read_scope():
    p = offline(STRICT)
    assert covered_by_any(p.envelope.read_prefixes, p.envelope.write_prefixes[0])


def test_source_names_the_absence_of_a_model():
    assert "no model" in offline("Delete the archive.").source
