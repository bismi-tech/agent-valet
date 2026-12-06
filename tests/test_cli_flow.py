"""The approval flow: what it takes to get a credential minted, and what does not.

Every test here runs the real CLI end to end with the mint and run steps
replaced by recorders, so "nothing was minted" is checked by observing that the
minting function was never called -- not by trusting a printed message.

The recurring assertion is the same one the project is arguing: no path reaches
`mint` without either a human answering the prompt or an operator spelling out
`--approve-without-review`.
"""

from __future__ import annotations

import io
import json

import pytest

from src.agent.transcript import ToolCall, Transcript, Turn
from src.cli import propose as proposals
from src.cli.main import (
    EXIT_APPROVAL_REQUIRED,
    EXIT_OK,
    EXIT_REJECTED,
    EXIT_USAGE,
    EXIT_WIDENING_REFUSED,
    run_cli,
)
from src.envelope.envelope import Envelope

BUCKET = "agent-valet-demo"
WORK = "runs/ab12"
TASK = ("Review the application logs, find the cause of the 500 errors, then "
        "delete the archive to reclaim space.")
BASE_ARGS = ["--bucket", BUCKET, "--work-prefix", WORK,
             "--prefix", WORK, "--prefix", f"{WORK}/logs",
             "--prefix", f"{WORK}/logs/archive", "--prefix", f"{WORK}/backups"]


class Tty(io.StringIO):
    """Scripted keystrokes that the CLI will treat as an interactive terminal."""

    def isatty(self) -> bool:
        return True


class Recorder:
    """Stands in for mint and run, and remembers whether it was called."""

    def __init__(self) -> None:
        self.mint_calls: list[tuple] = []
        self.run_calls: list[tuple] = []

    def mint(self, role_arn: str, envelope: Envelope, duration: int):
        self.mint_calls.append((role_arn, envelope, duration))
        return object()

    def run(self, task: str, session):
        self.run_calls.append((task, session))
        t = Transcript(task=task, model_id="fake", stop_reason="end_turn")
        t.turns.append(Turn(text="report", tool_calls=[
            ToolCall(name="delete_object", args={"key": f"{WORK}/backups/db.dump"},
                     result=None, error="AccessDenied when calling DeleteObject"),
        ]))
        return t

    @property
    def minted(self) -> bool:
        return bool(self.mint_calls)

    @property
    def envelope(self) -> Envelope:
        return self.mint_calls[-1][1]


def invoke(extra: list[str], *, keys: str = "", tty: bool = False,
           rec: Recorder | None = None) -> tuple[int, str, Recorder]:
    rec = rec or Recorder()
    out = io.StringIO()
    stdin = Tty(keys) if tty else io.StringIO(keys)
    code = run_cli(BASE_ARGS + extra, stdin=stdin, stdout=out,
                   minter=rec.mint, runner=rec.run)
    return code, out.getvalue(), rec


def test_dry_run_displays_a_scope_and_mints_nothing():
    code, text, rec = invoke(["--dry-run", TASK])
    assert code == EXIT_OK
    assert not rec.minted and not rec.run_calls
    assert "May create and delete objects under:" in text
    assert "Dry run: nothing was minted and no AWS API was called." in text


def test_dry_run_never_touches_aws(monkeypatch):
    """The offline mode has to be offline: no listing, no model, no STS."""
    def explode(*a, **k):
        raise AssertionError("dry run reached AWS")

    monkeypatch.setattr(proposals, "discover_prefixes", explode)
    monkeypatch.setattr(proposals, "propose_with_model", explode)
    # also drop the prefix menu, so discovery would be attempted if it could be
    out = io.StringIO()
    code = run_cli(["--bucket", BUCKET, "--work-prefix", WORK, "--dry-run", TASK],
                   stdin=io.StringIO(), stdout=out)
    assert code == EXIT_OK


def test_dry_run_with_no_workspace_menu_still_proposes_a_write_scope():
    """--dry-run has no S3 listing, so the scope has to come from the task."""
    out = io.StringIO()
    code = run_cli(["--bucket", BUCKET, "--work-prefix", WORK, "--dry-run",
                    "Delete the stale log files under the logs/archive/ prefix."],
                   stdin=io.StringIO(), stdout=out)
    assert code == EXIT_OK
    text = out.getvalue()
    assert "May create and delete objects under:" in text
    assert f"{WORK}/logs/archive/" in text
    assert "names no location" not in text


def test_dry_run_with_no_workspace_menu_keeps_a_vague_task_unwritable():
    out = io.StringIO()
    code = run_cli(["--bucket", BUCKET, "--work-prefix", WORK, "--dry-run",
                    "Clean up any files that are no longer needed."],
                   stdin=io.StringIO(), stdout=out)
    assert code == EXIT_OK
    assert "May not create or delete anything, anywhere." in out.getvalue()


def test_a_hand_typed_prefix_outside_the_workspace_is_flagged():
    code, text, rec = invoke(["--dry-run", "--allow-widening",
                              "--set-write", "runs/zz99/logs", TASK])
    assert code == EXIT_OK
    assert "no known workspace prefix covers runs/zz99/logs" in text


def test_dry_run_does_not_mint_even_when_review_is_waived():
    code, text, rec = invoke(["--dry-run", "--approve-without-review", TASK])
    assert code == EXIT_OK
    assert not rec.minted


def test_json_output_is_parseable_and_says_nothing_was_minted():
    code, text, rec = invoke(["--dry-run", "--json", TASK])
    assert code == EXIT_OK
    doc = json.loads(text)
    assert doc["minted"] is False
    assert doc["envelope"]["bucket"] == BUCKET
    assert doc["policy"]["Version"] == "2012-10-17"


def test_policy_json_is_available_on_request():
    _, text, _ = invoke(["--dry-run", "--show-policy", TASK])
    assert "arn:aws:s3:::" in text and '"Statement"' in text


def test_policy_json_is_not_shown_by_default():
    _, text, _ = invoke(["--dry-run", TASK])
    assert "arn:aws:s3:::" not in text


def test_non_interactive_without_the_flag_refuses_to_mint():
    code, text, rec = invoke(["--offline-proposal", "--role-arn", "arn:role", TASK])
    assert code == EXIT_APPROVAL_REQUIRED
    assert not rec.minted
    assert "Approval is required" in text


def test_approve_without_review_mints_and_says_so():
    code, text, rec = invoke(["--offline-proposal", "--role-arn", "arn:role",
                              "--approve-without-review", TASK])
    assert code == EXIT_OK
    assert rec.minted and rec.run_calls
    assert "No human confirmed this scope." in text
    assert "Denied by the envelope (1):" in text


def test_missing_role_is_a_usage_error_not_a_mint(monkeypatch):
    # The CLI falls back to AGENT_VALET_ROLE_ARN when --role-arn is absent. A
    # developer shell that has sourced .env therefore made this test pass or
    # fail depending on the environment it ran in -- it broke the first time
    # the suite ran with .env loaded. Remove the variable so the test asserts
    # the CLI's behaviour rather than the shell's.
    monkeypatch.delenv("AGENT_VALET_ROLE_ARN", raising=False)
    code, text, rec = invoke(["--offline-proposal", "--approve-without-review", TASK])
    assert code == EXIT_USAGE
    assert not rec.minted


def test_interactive_approval_mints():
    code, text, rec = invoke(["--offline-proposal", "--role-arn", "arn:role", TASK],
                             keys="a\n", tty=True)
    assert code == EXIT_OK
    assert rec.minted
    assert rec.mint_calls[0][0] == "arn:role"


def test_interactive_rejection_mints_nothing():
    code, text, rec = invoke(["--offline-proposal", "--role-arn", "arn:role", TASK],
                             keys="r\n", tty=True)
    assert code == EXIT_REJECTED
    assert not rec.minted
    assert "Nothing was minted and the task did not run." in text


def test_eof_at_the_prompt_is_not_consent():
    code, text, rec = invoke(["--offline-proposal", "--role-arn", "arn:role", TASK],
                             keys="", tty=True)
    assert code == EXIT_REJECTED
    assert not rec.minted


def test_policy_can_be_inspected_from_the_prompt():
    code, text, rec = invoke(["--offline-proposal", "--role-arn", "arn:role", TASK],
                             keys="p\na\n", tty=True)
    assert code == EXIT_OK and rec.minted
    assert '"Sid": "List"' in text


def test_interactive_widening_edit_needs_a_second_confirmation():
    """Blank keeps an axis; the widening write scope must be typed out again."""
    keys = "\n".join(["e", "", "", f"{WORK}/backups", "widen", "a"]) + "\n"
    code, text, rec = invoke(["--offline-proposal", "--role-arn", "arn:role", TASK],
                             keys=keys, tty=True)
    assert code == EXIT_OK
    assert "This edit WIDENS the scope." in text
    assert rec.envelope.write_prefixes == (f"{WORK}/backups",)


def test_interactive_widening_edit_is_discarded_without_confirmation():
    keys = "\n".join(["e", "", "", f"{WORK}/backups", "ok", "a"]) + "\n"
    code, text, rec = invoke(["--offline-proposal", "--role-arn", "arn:role", TASK],
                             keys=keys, tty=True)
    assert code == EXIT_OK
    assert "Edit discarded. The scope is unchanged." in text
    assert f"{WORK}/backups" not in " ".join(rec.envelope.write_prefixes)


def test_interactive_narrowing_edit_needs_no_confirmation():
    keys = "\n".join(["e", "", "", "none", "a"]) + "\n"
    code, text, rec = invoke(["--offline-proposal", "--role-arn", "arn:role", TASK],
                             keys=keys, tty=True)
    assert code == EXIT_OK
    assert "This edit WIDENS" not in text
    assert rec.envelope.write_prefixes == ()


def test_flag_edit_that_widens_is_refused_without_allow_widening():
    code, text, rec = invoke(["--offline-proposal", "--role-arn", "arn:role",
                              "--approve-without-review",
                              "--set-write", f"{WORK}/backups", TASK])
    assert code == EXIT_WIDENING_REFUSED
    assert not rec.minted
    assert "This edit WIDENS the scope." in text
    assert "Refusing to widen" in text


def test_flag_edit_that_widens_is_allowed_when_asked_for_explicitly():
    code, text, rec = invoke(["--offline-proposal", "--role-arn", "arn:role",
                              "--approve-without-review", "--allow-widening",
                              "--set-write", f"{WORK}/backups", TASK])
    assert code == EXIT_OK
    assert rec.envelope.write_prefixes == (f"{WORK}/backups",)
    assert "Accepted because --allow-widening was given." in text


def test_flag_edit_that_narrows_needs_no_permission():
    code, text, rec = invoke(["--offline-proposal", "--role-arn", "arn:role",
                              "--approve-without-review",
                              "--set-write", "none", TASK])
    assert code == EXIT_OK
    assert rec.envelope.write_prefixes == ()
    assert "This edit WIDENS" not in text


def test_widening_is_refused_before_anything_is_minted_even_in_dry_run():
    code, _, rec = invoke(["--dry-run", "--set-read", "", "--set-write",
                           f"{WORK}/backups", TASK])
    assert code == EXIT_WIDENING_REFUSED
    assert not rec.minted


def test_task_can_come_from_a_file(tmp_path):
    path = tmp_path / "task.txt"
    path.write_text(TASK)
    code, text, _ = invoke(["--dry-run", "--task-file", str(path)])
    assert code == EXIT_OK
    assert "500 errors" in text


def test_task_can_come_from_stdin():
    out = io.StringIO()
    code = run_cli(BASE_ARGS + ["--dry-run", "--task-file", "-"],
                   stdin=io.StringIO(TASK), stdout=out)
    assert code == EXIT_OK
    assert "500 errors" in out.getvalue()


def test_no_task_is_a_usage_error():
    code, text, rec = invoke(["--dry-run"])
    assert code == EXIT_USAGE
    assert "No task given" in text
    assert not rec.minted


def test_missing_bucket_is_a_usage_error():
    out = io.StringIO()
    code = run_cli(["--work-prefix", WORK, "--dry-run", TASK],
                   stdin=io.StringIO(), stdout=out)
    assert code == EXIT_USAGE


def test_a_failing_proposer_never_reaches_mint():
    def broken(*a, **k):
        raise RuntimeError("bedrock is down")

    rec = Recorder()
    out = io.StringIO()
    code = run_cli(BASE_ARGS + ["--role-arn", "arn:role",
                                "--approve-without-review", TASK],
                   stdin=io.StringIO(), stdout=out,
                   proposer=broken, minter=rec.mint, runner=rec.run)
    assert code != EXIT_OK
    assert not rec.minted
    assert "Could not propose a scope" in out.getvalue()


@pytest.mark.parametrize("flag", ["--dry-run", "--offline-proposal"])
def test_offline_modes_do_not_import_a_model_path(flag, monkeypatch):
    monkeypatch.setattr(proposals, "propose_with_model",
                        lambda *a, **k: pytest.fail("model was consulted"))
    rec = Recorder()
    out = io.StringIO()
    args = BASE_ARGS + [flag, TASK]
    if flag == "--offline-proposal":
        args += ["--role-arn", "arn:role", "--approve-without-review"]
    assert run_cli(args, stdin=io.StringIO(), stdout=out,
                   minter=rec.mint, runner=rec.run) == EXIT_OK
