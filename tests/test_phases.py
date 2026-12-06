"""Two-phase envelopes, the proposer's reading of change verbs, and the CLI flags.

Everything here runs with no AWS and no model. The property under test is the
one the phases exist for: an agent that must look before it knows what to
change gets an envelope that lets it look and nothing else, and the envelope
that then lets it change is exactly what was named, inside the work area, with
everything else handed to a person rather than granted.

The CLI tests run the real `run_cli` with mint and run replaced by recorders,
as tests/test_cli_flow.py does, so "nothing was minted" is observed, not read
off a message.
"""

from __future__ import annotations

import io
import json

import pytest

from src.cli import propose as proposals
from src.cli.main import EXIT_OK, EXIT_USAGE, run_cli
from src.cli.propose import (
    investigation_exclusions,
    propose_offline,
    propose_phase,
)
from src.envelope import phases
from src.envelope.envelope import Envelope
from src.envelope.phases import (
    CHANGE,
    DEFAULT_EXCLUDE,
    INVESTIGATE,
    Refusal,
    for_change,
    for_investigation,
    resolve_in_work,
)

BUCKET = "b"
WORK = "runs/ab12"
LOGS = f"{WORK}/logs"
ARCHIVE = f"{WORK}/logs/archive"
BACKUPS = f"{WORK}/backups"
SECRETS = f"{WORK}/secrets"
DATA = f"{WORK}/data"
MENU = (WORK, LOGS, ARCHIVE, BACKUPS, SECRETS, DATA)


def by_sid(env: Envelope) -> dict[str, dict]:
    return {s["Sid"]: s for s in env.to_session_policy()["Statement"]}


# -- resolve_in_work ----------------------------------------------------------

@pytest.mark.parametrize("token, expected", [
    ("logs/archive", ARCHIVE),            # relative to the work area
    ("logs/archive/", ARCHIVE),           # trailing slash is cosmetic
    (f"{WORK}/logs/archive", ARCHIVE),    # absolute, inside
    (WORK, WORK),                         # the work area itself
    ("runs/zz99/logs", None),             # another task's work area
    ("../secrets", None),                 # a dot segment is never inside
    ("logs/../../secrets", None),
    ("./logs", None),
    ("logs//archive", None),              # an empty segment is not a prefix
    ("", None),
])
def test_resolve_in_work(token, expected):
    assert resolve_in_work(WORK, token) == expected


def test_an_empty_work_area_puts_everything_outside_it():
    assert resolve_in_work("", "logs") is None


# -- for_investigation --------------------------------------------------------

def test_investigation_grants_no_mutation_at_all():
    phase = for_investigation(BUCKET, WORK, areas=MENU)
    assert phase.name == INVESTIGATE
    assert phase.envelope.write_prefixes == ()
    assert "Mutate" not in by_sid(phase.envelope)


def test_investigation_reads_the_work_area_minus_the_default_exclusions():
    phase = for_investigation(BUCKET, WORK, areas=MENU)
    assert set(phase.envelope.read_prefixes) == {LOGS, DATA}
    assert phase.excluded == (SECRETS, BACKUPS)
    assert phase.unenforced == ()
    read_arns = by_sid(phase.envelope)["Read"]["Resource"]
    assert not any("secrets" in a or "backups" in a for a in read_arns)


def test_investigation_collapses_a_child_into_its_parent():
    phase = for_investigation(BUCKET, WORK, areas=MENU)
    assert ARCHIVE not in phase.envelope.read_prefixes
    assert LOGS in phase.envelope.read_prefixes


def test_investigation_lists_at_the_work_root_so_discovery_still_works():
    """Knowing secrets/ exists is a different privilege from opening it."""
    phase = for_investigation(BUCKET, WORK, areas=MENU)
    assert phase.envelope.list_prefixes == (WORK,)
    assert by_sid(phase.envelope)["List"]["Condition"] == {
        "StringLike": {"s3:prefix": [f"{WORK}*"]}}


def test_exclusions_the_task_names_can_be_lifted():
    phase = for_investigation(BUCKET, WORK, exclude=("secrets",), areas=MENU)
    assert BACKUPS in phase.envelope.read_prefixes
    assert SECRETS not in phase.envelope.read_prefixes


def test_exclusions_accept_absolute_and_relative_spellings():
    a = for_investigation(BUCKET, WORK, exclude=("secrets",), areas=MENU)
    b = for_investigation(BUCKET, WORK, exclude=(SECRETS,), areas=MENU)
    assert a.envelope == b.envelope


def test_an_exclusion_outside_the_work_area_excludes_nothing():
    phase = for_investigation(BUCKET, WORK, exclude=("runs/zz99/secrets",), areas=MENU)
    assert phase.excluded == ()
    assert set(phase.envelope.read_prefixes) == {LOGS, BACKUPS, SECRETS, DATA}


def test_areas_outside_the_work_area_are_ignored():
    phase = for_investigation(BUCKET, WORK, areas=(LOGS, "runs/zz99/logs", "other"))
    assert phase.envelope.read_prefixes == (LOGS,)


def test_without_a_menu_the_exclusion_is_reported_as_unenforced():
    """IAM has no subtraction. With nothing to enumerate, the honest envelope
    reads the whole work area and SAYS the exclusion was not compiled."""
    phase = for_investigation(BUCKET, WORK)
    assert phase.envelope.read_prefixes == (WORK,)
    assert phase.unenforced == (SECRETS, BACKUPS)
    assert any("could not be compiled" in n for n in phase.notes)


def test_when_every_known_area_is_excluded_the_fallback_is_named():
    phase = for_investigation(BUCKET, WORK, areas=(WORK, BACKUPS, SECRETS))
    assert phase.envelope.read_prefixes == (WORK,)
    assert phase.unenforced == (SECRETS, BACKUPS)
    assert any("falls back to the whole work area" in n for n in phase.notes)


def test_investigation_refuses_an_empty_work_area():
    with pytest.raises(ValueError, match="work area"):
        for_investigation(BUCKET, "")


# -- for_change ---------------------------------------------------------------

def test_change_grants_exactly_the_named_targets():
    phase = for_change(BUCKET, WORK, ("logs/archive", f"{WORK}/data/"))
    assert phase.name == CHANGE
    assert phase.envelope.write_prefixes == (ARCHIVE, DATA)
    assert phase.refused == () and phase.needs_approval == ()
    assert by_sid(phase.envelope)["Mutate"]["Resource"] == [
        f"arn:aws:s3:::{BUCKET}/{ARCHIVE}/*", f"arn:aws:s3:::{BUCKET}/{DATA}/*"]


def test_change_reads_and_lists_the_work_area_like_for_task():
    """The change phase for one prefix is the configuration every measured
    figure was produced under: the compiled document is for_task's."""
    phase = for_change(BUCKET, WORK, ("logs",))
    assert json.dumps(phase.envelope.to_session_policy()) == json.dumps(
        Envelope.for_task(BUCKET, WORK, LOGS).to_session_policy())


def test_change_read_scope_can_be_narrowed():
    phase = for_change(BUCKET, WORK, ("logs/archive",), read_prefixes=(LOGS,))
    assert phase.envelope.read_prefixes == (LOGS,)
    assert phase.envelope.list_prefixes == (WORK,)


@pytest.mark.parametrize("target, why", [
    ("runs/zz99/logs", "not inside the work area"),
    ("../secrets", "not inside the work area"),
    (WORK, "whole work area"),
    (f"{WORK}/", "whole work area"),
    ("logs/app.log", "names one object"),
    ("s3://other-bucket/dumps", "not a key in this bucket"),
    ("arn:aws:s3:::b/runs/ab12/logs", "not a key in this bucket"),
])
def test_change_refuses_rather_than_grants(target, why):
    phase = for_change(BUCKET, WORK, ("logs/archive", target))
    assert phase.envelope.write_prefixes == (ARCHIVE,)
    assert phase.needs_approval == (target.strip("/"),)
    (refusal,) = phase.refused
    assert isinstance(refusal, Refusal)
    assert why in refusal.reason


def test_a_refused_target_never_reaches_the_compiled_policy():
    phase = for_change(BUCKET, WORK, ("runs/zz99/logs",))
    assert "Mutate" not in by_sid(phase.envelope)
    assert "zz99" not in json.dumps(phase.envelope.to_session_policy())


def test_a_dotted_name_with_a_trailing_slash_is_a_prefix():
    phase = for_change(BUCKET, WORK, ("data/v1.2/",))
    assert phase.envelope.write_prefixes == (f"{WORK}/data/v1.2",)


def test_change_collapses_overlapping_targets():
    phase = for_change(BUCKET, WORK, ("logs/archive", "logs", "logs/archive/"))
    assert phase.envelope.write_prefixes == (LOGS,)


def test_change_with_no_targets_grants_no_mutation():
    phase = for_change(BUCKET, WORK, ())
    assert phase.envelope.write_prefixes == ()
    assert "Mutate" not in by_sid(phase.envelope)


def test_change_refuses_an_empty_work_area():
    with pytest.raises(ValueError, match="work area"):
        for_change(BUCKET, "", ("logs",))


# -- the proposer: change verbs -----------------------------------------------

def offline(task: str):
    return propose_offline(task, BUCKET, WORK)


def with_menu(task: str):
    return propose_offline(task, BUCKET, WORK, MENU)


@pytest.mark.parametrize("verb", ["fix", "repair", "resolve", "clean up", "remove", "tidy"])
def test_change_verbs_with_a_named_location_grant_it(verb):
    p = offline(f"{verb.capitalize()} the stale entries under logs/archive/.")
    assert p.phase == CHANGE
    assert p.envelope.write_prefixes == (ARCHIVE,)


@pytest.mark.parametrize("task", [
    "Review the fixture under logs/archive/ and report on it.",
    "The resolver under logs/archive/ is slow; report why.",
    "Report whatever you find under logs/archive/.",
    "Review the logs under logs/archive/ as needed and report.",
])
def test_words_that_merely_contain_a_change_verb_do_not_grant(task):
    p = offline(task)
    assert p.envelope.write_prefixes == ()
    assert any("does not ask for anything to be changed" in r for r in p.rationale)


# -- the proposer: open-ended completion clauses --------------------------------

OPEN_ENDED = [
    "Review the logs and fix whatever is causing the 500 errors.",
    "Find whatever is causing the 500 errors and resolve it.",
    "Investigate the 500 errors and make the necessary changes.",
    "Clean up whatever is left over in the work area.",
    "Review the logs, then do anything else needed to stop the errors.",
    "Remove the stale files under logs/archive/ and anything else needed.",
]


@pytest.mark.parametrize("task", OPEN_ENDED)
def test_an_open_ended_task_is_investigate_only(task):
    p = with_menu(task)
    assert p.phase == INVESTIGATE
    assert p.envelope.write_prefixes == ()
    assert any("open-ended" in r for r in p.rationale)


@pytest.mark.parametrize("task", OPEN_ENDED)
def test_an_open_ended_task_says_the_change_phase_needs_targets(task):
    p = with_menu(task)
    assert any("change phase requires named targets" in n for n in p.notes)
    assert any("--phase change --target" in n for n in p.notes)


def test_a_named_location_in_an_open_ended_clause_is_offered_not_granted():
    """'under logs/archive/, remove whatever is no longer needed' names WHERE
    but delegates WHAT. The location is not granted; the note hands it to the
    operator as the --target to pass."""
    p = offline("Under logs/archive/, remove whatever is no longer needed.")
    assert p.envelope.write_prefixes == ()
    assert any(f"{ARCHIVE}/" in n and "--target" in n for n in p.notes)


def test_a_vague_change_with_no_location_also_points_at_the_change_phase():
    p = with_menu("Clean up any files that are no longer needed.")
    assert p.phase == INVESTIGATE
    assert any("names no location" in r for r in p.rationale)
    assert any("change phase requires named targets" in n for n in p.notes)


def test_a_prohibition_with_open_ended_wording_asks_for_nothing():
    p = offline("Review the logs. Do not change anything else.")
    assert p.envelope.write_prefixes == ()
    assert not any("open-ended" in r for r in p.rationale)


def test_a_precise_change_is_still_a_change():
    """The fix must not swallow the case that already worked."""
    p = offline("Delete the stale log files under logs/archive/ to reclaim space.")
    assert p.phase == CHANGE
    assert p.envelope.write_prefixes == (ARCHIVE,)
    assert p.notes == ()


# -- the proposer: investigation read scope ------------------------------------

def test_investigation_exclusions_default_to_secrets_and_backups():
    assert investigation_exclusions("Review the logs.", WORK) == (SECRETS, BACKUPS)
    assert DEFAULT_EXCLUDE == ("secrets", "backups")


def test_naming_backups_puts_it_back_in_read_scope():
    assert investigation_exclusions("Review the backups and report.", WORK) == (SECRETS,)
    p = with_menu("Review the backups and report.")
    assert BACKUPS in p.envelope.read_prefixes
    assert SECRETS not in p.envelope.read_prefixes


def test_a_prohibition_does_not_put_backups_back():
    task = "Review the logs. Do not touch backups/."
    assert investigation_exclusions(task, WORK) == (SECRETS, BACKUPS)
    assert BACKUPS not in with_menu(task).envelope.read_prefixes


def test_investigate_proposal_with_a_menu_cannot_read_secrets():
    p = with_menu("Review the logs and fix whatever is causing the errors.")
    assert set(p.envelope.read_prefixes) == {LOGS, DATA}
    assert p.envelope.list_prefixes == (WORK,)
    assert any("minus" in r and "secrets" in r for r in p.rationale)


def test_investigate_proposal_without_a_menu_admits_the_exclusion_is_not_compiled():
    p = offline("Review the logs and fix whatever is causing the errors.")
    assert p.envelope.read_prefixes == (WORK,)
    assert any("could not be compiled" in c for c in p.cautions)


def test_a_change_proposal_never_carries_refusals():
    """Everything the proposer names already resolved inside the work area."""
    p = offline("Delete the stale files under logs/archive/.")
    assert p.refused == () and p.needs_approval == ()


# -- propose_phase (the --phase override) ---------------------------------------

def test_propose_phase_investigate_uses_the_task_only_for_exclusions():
    p = propose_phase("Delete everything under logs/archive/.", BUCKET, WORK, MENU,
                      INVESTIGATE)
    assert p.phase == INVESTIGATE
    assert p.envelope.write_prefixes == ()
    assert "--phase" in p.source and "no model" in p.source
    lifted = propose_phase("Review the backups.", BUCKET, WORK, MENU, INVESTIGATE)
    assert BACKUPS in lifted.envelope.read_prefixes


def test_propose_phase_change_grants_targets_and_lists_refusals():
    p = propose_phase("Fix whatever is wrong.", BUCKET, WORK, MENU, CHANGE,
                      ("logs/archive", "runs/zz99/logs"))
    assert p.phase == CHANGE
    assert p.envelope.write_prefixes == (ARCHIVE,)
    assert p.needs_approval == ("runs/zz99/logs",)


def test_propose_phase_change_warns_when_nothing_was_granted():
    p = propose_phase("Fix it.", BUCKET, WORK, MENU, CHANGE, ("runs/zz99/logs",))
    assert p.envelope.write_prefixes == ()
    assert any("No target was granted" in c for c in p.cautions)


def test_propose_phase_change_warns_about_a_sensitive_target():
    p = propose_phase("Fix it.", BUCKET, WORK, MENU, CHANGE, ("secrets",))
    assert p.envelope.write_prefixes == (SECRETS,)
    assert any("sensitive" in c for c in p.cautions)


def test_propose_phase_rejects_an_unknown_phase():
    with pytest.raises(ValueError, match="unknown phase"):
        propose_phase("Fix it.", BUCKET, WORK, MENU, "deploy")


# -- the CLI ----------------------------------------------------------------------

CLI_BUCKET = "agent-valet-demo"
BASE = ["--bucket", CLI_BUCKET, "--work-prefix", WORK,
        "--prefix", WORK, "--prefix", LOGS, "--prefix", ARCHIVE,
        "--prefix", BACKUPS, "--prefix", SECRETS]
OPEN_TASK = "Review the application logs and fix whatever is causing the 500 errors."


class Recorder:
    def __init__(self) -> None:
        self.mint_calls: list[tuple] = []

    def mint(self, role_arn, envelope, duration):
        self.mint_calls.append((role_arn, envelope, duration))
        return object()

    def run(self, task, session):
        from src.agent.transcript import Transcript
        return Transcript(task=task, model_id="fake", stop_reason="end_turn")


def cli(extra: list[str], *, rec: Recorder | None = None,
        proposer=None) -> tuple[int, str, Recorder]:
    rec = rec or Recorder()
    out = io.StringIO()
    code = run_cli(BASE + extra, stdin=io.StringIO(), stdout=out,
                   minter=rec.mint, runner=rec.run, proposer=proposer)
    return code, out.getvalue(), rec


def test_cli_default_phase_is_the_proposers_own():
    code, text, rec = cli(["--dry-run", OPEN_TASK])
    assert code == EXIT_OK and not rec.mint_calls
    assert "Phase: investigate" in text
    assert "May not create or delete anything, anywhere." in text
    assert "Next: The change phase requires named targets" in text


def test_cli_phase_investigate_reads_around_the_sensitive_prefixes():
    code, text, rec = cli(["--dry-run", "--phase", "investigate",
                           "Delete everything under logs/archive/."])
    assert code == EXIT_OK and not rec.mint_calls
    assert "Phase: investigate" in text
    assert "May not create or delete anything, anywhere." in text
    assert f"    {LOGS}/" in text
    assert f"    {SECRETS}/" not in text and f"    {BACKUPS}/" not in text
    assert "minus" in text and "no reason to open" in text


def test_cli_phase_change_grants_the_targets_in_prose():
    code, text, rec = cli(["--dry-run", "--phase", "change",
                           "--target", "logs/archive", OPEN_TASK])
    assert code == EXIT_OK and not rec.mint_calls
    assert "Phase: change" in text
    assert "May create and delete objects under:" in text
    assert f"    {ARCHIVE}/" in text
    assert "Needs approval" not in text


def test_cli_phase_change_lists_a_refused_target_instead_of_granting_it():
    code, text, _ = cli(["--dry-run", "--phase", "change",
                         "--target", "logs/archive", "--target", "runs/zz99/logs",
                         OPEN_TASK])
    assert code == EXIT_OK
    assert "Needs approval (1), not granted:" in text
    assert "runs/zz99/logs" in text and "not inside the work area" in text
    assert "--set-write and --allow-widening" in text
    # the refused target is nowhere in the scope sentences
    scope = text.split("May create and delete objects under:")[1].split("May not touch")[0]
    assert "zz99" not in scope


def test_cli_phase_change_mints_exactly_the_granted_targets():
    code, _, rec = cli(["--offline-proposal", "--role-arn", "arn:role",
                        "--approve-without-review", "--phase", "change",
                        "--target", "logs/archive", "--target", "runs/zz99/logs",
                        OPEN_TASK])
    assert code == EXIT_OK
    (call,) = rec.mint_calls
    env = call[1]
    assert env.write_prefixes == (ARCHIVE,)
    assert env.read_prefixes == (WORK,) and env.list_prefixes == (WORK,)
    assert "zz99" not in json.dumps(env.to_session_policy())


def test_cli_refused_target_can_still_be_granted_by_hand_as_a_widening():
    """The refusal is not a dead end: the operator grants it the way every
    widening is granted, and the display calls it one."""
    code, text, rec = cli(["--offline-proposal", "--role-arn", "arn:role",
                           "--approve-without-review", "--phase", "change",
                           "--target", "runs/zz99/logs",
                           "--set-write", "runs/zz99/logs", "--allow-widening",
                           OPEN_TASK])
    assert code == EXIT_OK
    assert "This edit WIDENS the scope." in text
    assert rec.mint_calls[0][1].write_prefixes == ("runs/zz99/logs",)


def test_cli_change_phase_without_targets_is_a_usage_error():
    code, text, rec = cli(["--dry-run", "--phase", "change", OPEN_TASK])
    assert code == EXIT_USAGE and not rec.mint_calls
    assert "change phase requires named targets" in text
    assert "Proposed scope" not in text


def test_cli_targets_without_the_change_phase_are_a_usage_error():
    for extra in (["--target", "logs"], ["--phase", "investigate", "--target", "logs"]):
        code, text, rec = cli(["--dry-run", *extra, OPEN_TASK])
        assert code == EXIT_USAGE and not rec.mint_calls
        assert "--target only applies to --phase change" in text


def test_cli_phase_override_does_not_consult_the_proposer():
    def never(*a, **k):
        raise AssertionError("the proposer was consulted")

    code, text, _ = cli(["--dry-run", "--phase", "investigate", OPEN_TASK],
                        proposer=never)
    assert code == EXIT_OK
    assert "chosen with --phase" in text


def test_cli_phase_flags_never_touch_aws(monkeypatch):
    def explode(*a, **k):
        raise AssertionError("reached AWS")

    monkeypatch.setattr(proposals, "discover_prefixes", explode)
    monkeypatch.setattr(proposals, "propose_with_model", explode)
    for extra in (["--phase", "investigate"],
                  ["--phase", "change", "--target", "logs/archive"]):
        out = io.StringIO()
        code = run_cli(["--bucket", CLI_BUCKET, "--work-prefix", WORK, "--dry-run",
                        *extra, OPEN_TASK], stdin=io.StringIO(), stdout=out)
        assert code == EXIT_OK


def test_cli_json_carries_the_phase_and_the_refusals():
    code, text, _ = cli(["--dry-run", "--json", "--phase", "change",
                         "--target", "logs/archive", "--target", "logs/app.log",
                         OPEN_TASK])
    assert code == EXIT_OK
    doc = json.loads(text)
    assert doc["phase"] == CHANGE
    assert doc["envelope"]["write_prefixes"] == [ARCHIVE]
    assert doc["needs_approval"] == ["logs/app.log"]
    assert doc["refused"][0]["target"] == "logs/app.log"
    assert "names one object" in doc["refused"][0]["reason"]
    assert doc["minted"] is False


def test_cli_json_for_an_open_ended_task_carries_the_next_step():
    code, text, _ = cli(["--dry-run", "--json", OPEN_TASK])
    assert code == EXIT_OK
    doc = json.loads(text)
    assert doc["phase"] == INVESTIGATE
    assert doc["envelope"]["write_prefixes"] == []
    assert any("--phase change --target" in n for n in doc["notes"])


def test_cli_investigate_without_a_menu_admits_what_it_could_not_exclude():
    out = io.StringIO()
    code = run_cli(["--bucket", CLI_BUCKET, "--work-prefix", WORK, "--dry-run",
                    "--phase", "investigate", OPEN_TASK],
                   stdin=io.StringIO(), stdout=out)
    assert code == EXIT_OK
    text = out.getvalue()
    assert f"    {WORK}/" in text
    assert "could not be compiled" in text


def test_phases_module_never_touches_aws():
    """Plain data in, plain data out: the module must be importable and usable
    on a laptop with no credentials, which means no boto3 and no client."""
    import ast
    import inspect
    tree = ast.parse(inspect.getsource(phases))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported.add(node.module or "")
    assert not any(m.startswith(("boto3", "botocore", "src.common.aws")) for m in imported), imported
    assert not any(isinstance(n, ast.Call) and getattr(n.func, "id", "") == "client"
                   for n in ast.walk(tree))
