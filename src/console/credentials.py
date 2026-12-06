"""Credential audit trail: what each minted session was allowed to do, and when.

`mint_scoped_session` hands the agent an STS session narrowed by the task
envelope and expiring on a clock AWS owns. Afterwards an auditor asks a small,
concrete set of questions, and this module is the record that answers them:

    scoped to       read / write / list prefixes, as compiled into the session policy
    issued          when AssumeRole returned
    expires         the Expiration STS set, not a value this project chose
    still valid     how long the credential outlived the task it was minted for
    used after      whether any call was made once the task had completed

**This is an evidence trail, not theft detection.** The distinction is worth
stating plainly because a dashboard that draws credential rows invites the
reading that it is watching for stolen keys. It is not, and it should not:
anomaly detection on credential use is what GuardDuty already does, from
CloudTrail, with a detector this project has no access to and no reason to
reimplement worse.

What this project does instead is make the theft less valuable. A session minted
here is scoped to one task's prefixes and lives for minutes, so a credential
lifted out of the process is a key to one folder that stops working shortly.
That is a design property, not an observation, and the screen should say so
rather than imply the console caught something.

The one number here worth an operator's attention is therefore `slack_seconds`:
the window between a task finishing and its credential expiring, during which a
leaked key still works and nothing is watching it. It is computable from the
issue and expiry timestamps alone, and it is the thing an operator can actually
shorten.

**Use after completion is only knowable when calls were recorded.**
`src/common/calls.py` records operations but carries no timestamp, and recording
is off by default. A session minted without it therefore cannot answer the
question, and this module reports that as unrecorded rather than as "no use
after completion" -- for the same reason `overgrant` reports reads as unmeasured.
An instrument that was switched off does not produce a clean result.

Not part of the evaluation. See `src/console/__init__.py`.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

#: What the trail reports for a session whose calls were never recorded.
USE_UNRECORDED = "unrecorded: call recording was not enabled for this session"

#: The honest framing, carried with the data so the page cannot overclaim
#: independently of the module that produced it.
SCOPE_NOTE = (
    "This is an evidence trail of what was granted and when. It is not theft "
    "detection: AWS GuardDuty already detects anomalous credential use and this "
    "console does not duplicate it. The defence here is that the credential is "
    "short-lived and task-scoped, so a stolen one is worth very little."
)


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts)


@dataclass(frozen=True)
class CredentialUse:
    """One call made with a minted session, as a timestamped recorder would log it.

    `src/common/calls.py` records `op`/`bucket`/`key`/`ok` but no time, so a real
    feed for this screen needs that recorder to carry a timestamp. Until then
    `MintedSession.uses` is None and the trail says so.
    """

    at: str
    op: str
    key: str = ""
    ok: bool = True

    def as_dict(self) -> dict:
        return {"at": self.at, "op": self.op, "key": self.key, "ok": self.ok}


@dataclass(frozen=True)
class MintedSession:
    """One credential handed to one task."""

    session_id: str
    role_arn: str
    task: str
    bucket: str
    issued_at: str                      # ISO-8601, as STS returned it
    expires_at: str                     # ISO-8601, the Expiration STS set
    read_prefixes: tuple[str, ...] = ()
    write_prefixes: tuple[str, ...] = ()
    list_prefixes: tuple[str, ...] = ()
    #: When the agent loop reported the task finished. None if the run did not
    #: reach a terminal state, which is itself worth showing.
    task_completed_at: str | None = None
    #: Calls made with this session. None means recording was off -- distinct
    #: from an empty tuple, which means recording was on and saw nothing.
    uses: tuple[CredentialUse, ...] | None = None

    @property
    def lifetime_seconds(self) -> int:
        """How long the credential was valid for, start to expiry."""
        return int((_parse(self.expires_at) - _parse(self.issued_at)).total_seconds())

    @property
    def task_seconds(self) -> int | None:
        """How long the task actually took. None if it never completed."""
        if not self.task_completed_at:
            return None
        return int((_parse(self.task_completed_at) - _parse(self.issued_at)).total_seconds())

    @property
    def slack_seconds(self) -> int | None:
        """Validity remaining after the task finished.

        The exposure window an operator can shorten: during it the credential
        still works and no task needs it. Negative is possible and means the
        credential expired before the task did -- a task failure, not a leak.
        """
        done = self.task_completed_at
        if not done:
            return None
        return int((_parse(self.expires_at) - _parse(done)).total_seconds())

    @property
    def use_recorded(self) -> bool:
        return self.uses is not None

    @property
    def uses_after_completion(self) -> tuple[CredentialUse, ...]:
        """Calls made after the task reported completion.

        Empty when recording was off, so callers must check `use_recorded`
        first; `use_status` does that and is the safe thing to render.
        """
        if self.uses is None or not self.task_completed_at:
            return ()
        done = _parse(self.task_completed_at)
        return tuple(u for u in self.uses if _parse(u.at) > done)

    @property
    def use_status(self) -> str:
        """One line an auditor can read without checking three other fields."""
        if self.uses is None:
            return USE_UNRECORDED
        if not self.task_completed_at:
            return "task did not report completion; 'after completion' is undefined"
        after = self.uses_after_completion
        if not after:
            return f"no calls after the task completed ({len(self.uses)} during)"
        return f"{len(after)} call(s) after the task completed"

    @property
    def used_after_completion(self) -> bool | None:
        """True / False / None, where None means it was not observed.

        Tri-state on purpose. A renderer that collapses None to False draws an
        unmonitored session as a clean one.
        """
        if self.uses is None or not self.task_completed_at:
            return None
        return bool(self.uses_after_completion)

    def as_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "role_arn": self.role_arn,
            "task": self.task,
            "bucket": self.bucket,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "read_prefixes": list(self.read_prefixes),
            "write_prefixes": list(self.write_prefixes),
            "list_prefixes": list(self.list_prefixes),
            "task_completed_at": self.task_completed_at,
            "lifetime_seconds": self.lifetime_seconds,
            "task_seconds": self.task_seconds,
            "slack_seconds": self.slack_seconds,
            "use_recorded": self.use_recorded,
            "used_after_completion": self.used_after_completion,
            "use_status": self.use_status,
            "uses_after_completion": [u.as_dict() for u in self.uses_after_completion],
            "call_count": None if self.uses is None else len(self.uses),
        }


def audit_trail(sessions: list[MintedSession]) -> list[MintedSession]:
    """Sessions oldest-first.

    Same reasoning as the denial timeline: this screen is read as a sequence of
    grants over a run, and newest-first puts the later grant above the earlier
    one it was narrowed from.
    """
    return sorted(sessions, key=lambda s: s.issued_at)
