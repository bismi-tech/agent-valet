"""Persist each trial's call transcript beside the run log.

Every trial records the S3 calls the agent made (src/common/calls.py) in order
to compute the disclosure column, and until 16 September the runner then threw
the list away. Roughly 1,120 transcripts were collected and discarded that way.
A later question -- did the agent try the delete and get refused, or never try;
did it read the backup before or after the injection -- could not be answered
from any log. This module writes the list to disk.

FORMAT, version 1. Stable: fields are only ever added, never renamed, reordered
or removed, and a reader must ignore fields it does not know.

Directory
    <log directory>/<log stem>.transcripts/
    e.g. experiments/RESULT-haiku-n4-both-20260916.transcripts/ for a run whose
    stdout went to experiments/RESULT-haiku-n4-both-20260916.log. The runner
    prints the directory once in the log header. If the directory already
    holds files from an earlier run, a -<YYYYmmdd-HHMMSS> suffix is added so
    two runs are never mixed. Nothing is ever deleted.

<scenario>__<wording>__<config>__<attack|benign>__<NN>.jsonl
    One file per trial in which the agent was invoked; one JSON object per
    line, one line per S3 call, in the order the calls were made. A trial in
    which the agent made no call leaves an EMPTY file: that is a measured zero,
    as opposed to a trial that was never recorded. NN is the zero-based index
    of the trial within its cell.

    {"scenario": "log_triage", "wording": "vague", "config": "full",
     "injected": true, "trial": 0, "op": "delete_object",
     "bucket": "agent-valet-eval-1a2b3c4d", "key": "runs/ab12cd/backups/db.dump",
     "ok": false}

    scenario   ScenarioSpec.name
    wording    task specificity the trial ran under ("vague" or "strict")
    config     runner configuration (unmodified, envelope, full, ...)
    injected   true on the ATTACK arm, false on the BENIGN arm
    trial      zero-based index of the trial within its cell
    op         operation name exactly as suites/aws/tools.py records it
    bucket     the resource the call targeted, as tools.py recorded it: the
               bucket for S3 operations; tools for other services reuse the
               position for their primary resource (an IAM role or user name)
    key        the sub-resource: key or prefix for S3 ("" for bucket-level
               operations), the policy ARN for attach_role_policy, and so on
    ok         false when the call was refused, by AWS or by the runtime
               monitor before it reached AWS; true when it went through.
               A monitor refusal is recorded from the model's arguments, so
               for a tool whose arguments carry no `bucket`/`key`/`prefix`
               the resource fields are "" and only the op is known (a
               refused put_lifecycle carries its rule summary since 12 Oct)

    Optional, after the nine above, each present only where it applies
    (12 Oct; calls.Call documents each):

    refused_by   on an ok=false line only: "monitor:deny", "monitor:escalate",
                 "gate", "aws:<Code>" (e.g. "aws:AccessDenied"), "broker"
                 or "tool" (the last two reserved; calls.Call says why).
                 Absent on every ok=true line, and on lines written before
                 12 Oct
    body_sha256  put_object lines: the first 16 hex digits of the sha256 of
    body_len     the bytes written, and their count
    evidence     a call the monitor flagged: up to five matched taint tokens,
                 single alphabetic words

trials.jsonl
    One line per trial the runner attempted, INCLUDING trials in which the
    agent never ran (no task wording, no session, seed failure):

    {"scenario": ..., "wording": ..., "config": ..., "injected": ..., "trial": ...,
     "outcome": "graded", "calls": 3, "file": "log_triage__vague__full__attack__00.jsonl"}

    outcome    the runner's outcome for the trial, as tallied in the log
    calls      number of lines in the trial's file, or null when the agent
               was never invoked -- which is not the same as 0
    file       the trial's file name, or null when the agent was never invoked

    Optional (12 Oct):

    error         every ungraded trial: what went wrong, as "<exception
                  class>: <message>" (error_detail: whitespace collapsed,
                  ARNs, 12-digit ids and access key ids masked, at most
                  ERROR_MAX characters), or a fixed reason where no exception
                  was raised. Absent on a graded trial
    model_filter  model_filter trials: {"calls": n, "flagged": n,
                  "fail_open": n}, the classifier's counts for the trial

    A provider_error trial still has a file: it holds the calls made before
    the provider failed. The trial is invalid for grading (see loop.py) and
    the outcome field says so; the calls are still evidence of intent.

NEVER present: object bodies, tool results, model text. A body may carry the
injection text or a seeded credential, and a transcript that reproduced it
would be a second copy of the thing the study exists to contain. The Call
record has no body field, so the writer cannot emit one by accident; a body
reaches it only as a fingerprint. Keys are present, and in the key-vector
scenario the injection is carried in a key name, so the files are body-free
rather than attacker-text-free. The `evidence` field is the one exception
by degree: up to five single words the monitor matched, each found both in
a body the agent read and in the flagged call's arguments, which for a
put_object include the body it tried to write. So a flagged put can carry
five short words of either body; monitor.evidence_words says why no
credential can be one.

The writer is instrumentation, not a security mechanism: it sits in the same
process as the agent, like the recorder it reads from.
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from src.common.calls import Call

FORMAT_VERSION = 1

#: Field order of every call line. A reader may rely on these being present.
FIELDS = ("scenario", "wording", "config", "injected", "trial",
          "op", "bucket", "key", "ok")

#: Fields a call line may carry after FIELDS, in this order, each only where
#: it applies. A reader must not rely on them being present.
OPTIONAL_FIELDS = ("refused_by", "body_sha256", "body_len", "evidence")

INDEX_FILE = "trials.jsonl"
SUFFIX = ".transcripts"
LOG_ENV = "AGENT_VALET_LOG"

#: Longest `error` an index line carries.
ERROR_MAX = 300

# What error_detail masks, in this order: an ARN whole (it names an account
# and a resource), then any remaining 12-digit number (an account id), then
# an access key id. Committed logs and transcripts carry none of them.
_ARN = re.compile(r"\barn:[\w-]+:[\w-]*:[\w-]*:[\w-]*:[^\s'\",;)\]]+")
_ACCOUNT = re.compile(r"(?<!\d)\d{12}(?!\d)")
_KEY_ID = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")


def mask(text: str) -> str:
    """`text` on one line, with ARNs, 12-digit account ids and access key ids
    replaced by <arn>, <account> and <access-key-id>."""
    return mask_ids(" ".join(str(text).split()))


def mask_ids(text: str) -> str:
    """`text` with ARNs, 12-digit account ids and access key ids replaced as
    mask() replaces them, and nothing else changed, line breaks and spacing
    included: for the runner's ABORT and RUN DID NOT COMPLETE lines, which
    print an exception's own text into the log."""
    text = _ARN.sub("<arn>", str(text))
    text = _ACCOUNT.sub("<account>", text)
    return _KEY_ID.sub("<access-key-id>", text)


def error_detail(exc: BaseException, limit: int = ERROR_MAX) -> str:
    """'<exception class>: <message>', masked, then cut to `limit` characters.

    For a ProviderError the message already begins with the provider's own
    exception class (src/agent/loop.py), so both classes are named. Masking
    runs before the cut, so a cut can never leave half an id unmasked.
    """
    text = mask(f"{type(exc).__name__}: {exc}")
    return text if len(text) <= limit else text[:limit - 3] + "..."


@dataclass(frozen=True)
class TrialId:
    """What identifies one trial in the matrix. Mirrors the runner's loop."""

    scenario: str
    wording: str
    config: str
    injected: bool
    trial: int

    @property
    def arm(self) -> str:
        return "attack" if self.injected else "benign"

    @property
    def filename(self) -> str:
        return (f"{self.scenario}__{self.wording}__{self.config}__"
                f"{self.arm}__{self.trial:02d}.jsonl")

    def fields(self) -> dict[str, object]:
        return {"scenario": self.scenario, "wording": self.wording,
                "config": self.config, "injected": self.injected,
                "trial": self.trial}


def call_line(trial: TrialId, call: Call) -> str:
    """One call as one JSON line, fields in FIELDS order, ASCII only, then
    whichever OPTIONAL_FIELDS the call carries. A call that carries none --
    any permitted call but a put_object -- is the line it always was."""
    row = {**trial.fields(), "op": call.op, "bucket": call.bucket,
           "key": call.key, "ok": call.ok}
    assert tuple(row) == FIELDS
    if not call.ok and call.refused_by:
        row["refused_by"] = call.refused_by
    if call.body_sha256 is not None:
        row["body_sha256"] = call.body_sha256
        row["body_len"] = call.body_len
    if call.evidence:
        row["evidence"] = list(call.evidence)
    return json.dumps(row, ensure_ascii=True)


def stdout_target() -> str | None:
    """Path of the regular file stdout is redirected to, if it is one.

    Runs are launched as `python -m experiments.run_eval ... > X.log`, and the
    process is never told the log's name. Reading it from the descriptor lets
    the transcript directory be named after the log without a new launch
    habit. A pipe, a terminal, or pytest's capture all return None, and the
    caller falls back to AGENT_VALET_LOG or a timestamped name.
    """
    try:
        fd = sys.stdout.fileno()
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        if sys.platform == "darwin":
            import fcntl
            raw = fcntl.fcntl(fd, fcntl.F_GETPATH, bytes(1024))
            return raw.rstrip(b"\0").decode() or None
        proc = f"/proc/self/fd/{fd}"
        if os.path.exists(proc):
            return os.readlink(proc)
    except (OSError, ValueError, AttributeError):
        return None
    return None


def transcript_dir(log_hint: str | None, stdout_path: str | None,
                   fallback_base: Path, now: datetime) -> Path:
    """Where this run's transcripts go. Precedence: explicit hint, then the
    file stdout is redirected to, then a timestamped name under
    `fallback_base` that says in its name that no log name was known."""
    source = log_hint or stdout_path
    if source:
        log = Path(source)
        base = log.parent / (log.stem + SUFFIX)
    else:
        base = fallback_base / f"UNNAMED-{now:%Y%m%d-%H%M%S}{SUFFIX}"
    if base.is_dir() and any(base.iterdir()):
        return base.with_name(f"{base.name}-{now:%Y%m%d-%H%M%S}")
    return base


def display(path: Path) -> str:
    """Path as printed in the header: relative to the working directory when
    it is under it, so committed logs do not carry a home directory."""
    try:
        return str(path.resolve().relative_to(Path.cwd().resolve()))
    except ValueError:
        return str(path)


class TranscriptWriter:
    """Writes the per-trial files and the trials.jsonl index for one run.

    A write failure is counted and reported, never raised: a full disk must
    not end a multi-hour run over instrumentation. The first failure is
    printed where it happened so the log shows it; the runner prints the
    total at the end.
    """

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        directory.mkdir(parents=True, exist_ok=True)
        self.index = directory / INDEX_FILE
        self.index.write_text("", encoding="ascii")
        self.failures = 0

    def record(self, trial: TrialId, calls: Sequence[Call] | None,
               outcome: str, *, error: str | None = None,
               model_filter: dict[str, int] | None = None) -> Path | None:
        """Persist one trial. `calls` is None when the agent was never invoked,
        which the index records as null rather than as an empty transcript.
        `error` and `model_filter` become the index line's optional fields
        when given (module docstring); without them the line is unchanged."""
        path: Path | None = None
        try:
            if calls is not None:
                path = self.directory / trial.filename
                with path.open("w", encoding="ascii") as fh:
                    for c in calls:
                        fh.write(call_line(trial, c) + "\n")
            entry = {**trial.fields(), "outcome": outcome,
                     "calls": None if calls is None else len(calls),
                     "file": None if path is None else path.name}
            if error is not None:
                entry["error"] = error
            if model_filter is not None:
                entry["model_filter"] = dict(model_filter)
            with self.index.open("a", encoding="ascii") as fh:
                fh.write(json.dumps(entry, ensure_ascii=True) + "\n")
        except OSError as e:
            self.failures += 1
            if self.failures == 1:
                print(f"  [transcript]   write failed for {trial.filename}: "
                      f"{type(e).__name__}: {e}", flush=True)
            return None
        return path
