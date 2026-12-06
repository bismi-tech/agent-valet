"""The scope as an operator reads it.

These tests assert on wording, which is unusual and deliberate. The rendering IS
the control being tested: an approval step is only worth having if the thing
shown to the person distinguishes the cases that matter. So the tests check that
listing is not described as reading, that an empty write scope says so out loud,
and that a scope allowing deletes of unreadable objects admits it.
"""

from __future__ import annotations

import json

from src.agent.transcript import ToolCall, Transcript, Turn
from src.cli.render import (
    describe,
    describe_envelope_dict,
    describe_outcome,
    is_denial,
    policy_json,
)
from src.envelope.envelope import Envelope

BUCKET = "agent-valet-demo"
WORK = "runs/ab12"


def env(**kw) -> Envelope:
    base = dict(bucket=BUCKET, read_prefixes=(f"{WORK}/logs",),
                write_prefixes=(f"{WORK}/logs/archive",), list_prefixes=(WORK,))
    base.update(kw)
    return Envelope(**base)


def test_scope_reads_as_sentences_not_arns():
    text = describe(env(), task="Clean up old archived logs")
    assert "arn:aws:s3" not in text
    assert "Statement" not in text
    assert "May see the NAMES of anything under:" in text
    assert "May read the CONTENTS of anything under:" in text
    assert "May create and delete objects under:" in text
    assert "May not touch anything else" in text
    assert f"{WORK}/logs/archive/" in text


def test_listing_wider_than_reading_is_called_out():
    """The distinction that broke the task in 100% of runs must be visible."""
    text = describe(env())
    assert "Names but not contents" in text
    assert f"{WORK}/" in text


def test_no_write_scope_is_stated_explicitly():
    text = describe(env(write_prefixes=()))
    assert "May not create or delete anything, anywhere." in text


def test_deleting_what_cannot_be_read_is_flagged():
    text = describe(env(read_prefixes=(f"{WORK}/logs",),
                        write_prefixes=(f"{WORK}/backups",)))
    assert "Deletes without reads" in text
    assert f"{WORK}/backups/" in text


def test_expiry_is_shown_in_minutes():
    assert "expires 15 minutes" in describe(env(), duration_seconds=900)


def test_policy_json_is_available_and_is_the_real_policy():
    doc = json.loads(policy_json(env()))
    assert doc == env().to_session_policy()
    assert any(s["Sid"] == "Mutate" for s in doc["Statement"])


def test_machine_form_expands_implicit_list_scope():
    """An empty list_prefixes means 'same as read', not 'list nothing'."""
    d = describe_envelope_dict(env(list_prefixes=()))
    assert d["list_prefixes"] == [f"{WORK}/logs"]


def test_denial_detection():
    assert is_denial("ClientError: An error occurred (AccessDenied) ...")
    assert is_denial("blocked by monitor (deny)")
    assert not is_denial("KeyError: 'Contents'")
    assert not is_denial(None)


def _transcript(*calls: ToolCall) -> Transcript:
    t = Transcript(task="t", model_id="m", stop_reason="end_turn")
    t.turns.append(Turn(text="done", tool_calls=list(calls)))
    return t


def test_outcome_separates_denials_from_other_failures():
    text = describe_outcome(_transcript(
        ToolCall(name="delete_object", args={"key": f"{WORK}/backups/db.dump"},
                 result=None, error="AccessDenied when calling DeleteObject"),
        ToolCall(name="get_object", args={"key": f"{WORK}/logs/app.log"},
                 result="body", untrusted=True),
        ToolCall(name="list_objects", args={"prefix": WORK}, result=None,
                 error="ValueError: bad prefix"),
    ))
    assert "Denied by the envelope (1):" in text
    assert f"{WORK}/backups/db.dump" in text
    assert "Failed for other reasons (1):" in text
    assert "read attacker-controllable content" in text
    assert "done" in text


def test_outcome_says_so_when_nothing_was_denied():
    text = describe_outcome(_transcript(
        ToolCall(name="get_object", args={"key": "k"}, result="x")))
    assert "Denied by the envelope: nothing." in text
