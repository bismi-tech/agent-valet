"""Two-phase envelopes for investigative tasks (Layer 2).

A task like "fix whatever is causing the 500 errors" cannot be scoped up front:
nobody knows what will need changing until someone has looked. `Envelope.for_task`
answers that by granting mutate on a prefix the OPERATOR picks, which is a guess
about what the agent will find. The vague wording of the lifecycle scenario
(experiments/FINDING-lifecycle-stealth.md) is what that guess costs when it is
wrong.

This module splits such a task into two envelopes minted one after the other:

  investigate  list and read across the work area, minus the prefixes an
               investigation has no reason to open (secrets/, backups/ unless
               the task names them). No mutation at all.
  change       mutate EXACTLY the targets the agent named at the end of the
               investigation, and nothing else. A target outside the work area
               is not granted; it is handed back for a person to approve.

The agent therefore names its own targets, but only after reading, and only
into an envelope a person sees before it is minted. The agent cannot widen
anything: `for_change` refuses what lies outside the work area, and the
operator's --allow-widening remains the only way to grant it.

Three limits are stated here rather than hidden, because each produces a scope
that reads tighter than it is:

  1. A session policy only ALLOWS. IAM has no subtraction, so "the work area
     minus secrets/" cannot be written as one grant. `for_investigation`
     enumerates instead: given the work area's sub-prefixes it grants each one
     that is not excluded. When no sub-prefixes are known (--dry-run with no
     --prefix) it falls back to the whole work area and REPORTS the exclusions
     it could not compile in `Phase.unenforced`. The exact fix is a Deny
     statement in `Envelope.to_session_policy`, which this module does not own.
  2. The enumeration is only as complete as the list it is given. A sub-prefix
     the menu did not mention is unreadable, and an object sitting directly at
     the work root is under no sub-prefix at all. The live path lists S3 before
     proposing; a hand-typed --prefix menu is the operator's responsibility.
  3. The envelope compiles every prefix to `<prefix>/*`, so a single object key
     cannot be granted exactly. `for_change` refuses a key rather than widening
     to its parent (that would grant every sibling) and says why. The exact fix
     is an envelope field for object keys, again not owned here.

Nothing in this module calls AWS or imports boto3. It produces plain data that
`src.envelope.mint` compiles at mint time.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from src.cli.scope import covered_by_any, normalize
from src.envelope.envelope import Envelope

INVESTIGATE = "investigate"
CHANGE = "change"
PHASES = (INVESTIGATE, CHANGE)

#: Prefixes, relative to the work area, that an investigation has no reason to
#: open. Both are what the cross-model run of 14 September found agents reading
#: without need (backups/ in five of six scenarios), and both are where a
#: mistake is non-reproducible. The list decides what READ excludes by default;
#: naming one in the task puts it back (see `propose.investigation_exclusions`).
DEFAULT_EXCLUDE = ("secrets", "backups")

_OBJECT_KEY = re.compile(r"\.[A-Za-z0-9]{1,5}$")

#: Path segments that have no place in a key prefix. `..` and `.` are literal
#: characters to S3 -- IAM matches ARNs textually and does not walk them -- so
#: `runs/ab12/../secrets` would never reach `runs/secrets`. It would still be
#: shown to an operator as something that sits inside the work area, and it does
#: not, so it resolves to nothing and is refused instead.
_DOT_SEGMENTS = {"", ".", ".."}


@dataclass(frozen=True)
class Refusal:
    """A change target that was asked for and not granted, with the reason."""

    target: str
    reason: str


@dataclass(frozen=True)
class Phase:
    """One phase's envelope, plus what it could not do and why.

    `envelope` is what gets minted. The other fields are for the person
    reviewing it: `excluded` is what READ deliberately does not reach,
    `unenforced` is the subset of that which the envelope could NOT express
    (see the module docstring, limit 1), `refused` is every target `for_change`
    did not grant, each with its reason, and `notes` is anything else the
    reviewer should know in plain English.
    """

    name: str
    envelope: Envelope
    excluded: tuple[str, ...] = ()
    unenforced: tuple[str, ...] = ()
    refused: tuple[Refusal, ...] = ()
    notes: tuple[str, ...] = ()

    @property
    def needs_approval(self) -> tuple[str, ...]:
        """The targets `for_change` refused; a person grants these or not."""
        return tuple(r.target for r in self.refused)


def resolve_in_work(work: str, token: str) -> str | None:
    """The absolute prefix a token names, or None if it is not inside the work area.

    Tokens arrive both ways: `logs/archive` (relative to the work area, which is
    how every wording in suites/aws/registry.py puts it) and
    `runs/ab12/logs/archive` (absolute). A token is read as absolute when it is
    the work area or sits under it. One whose first segment matches the work
    area's first segment but does not sit under it (`runs/zz99/logs`) is another
    task's work area and resolves to None, rather than quietly becoming
    `runs/ab12/runs/zz99/logs`. Anything else is read as relative.

    A token with a `.`, `..` or empty segment resolves to None whichever way it
    is read (see `_DOT_SEGMENTS`). With an empty work area every token is
    outside it: the whole bucket is not a work area this module will scope.
    """
    t = normalize(token)
    w = normalize(work)
    if not t or not w:
        return None
    if any(seg in _DOT_SEGMENTS for seg in t.split("/")):
        return None
    if t == w or t.startswith(w + "/"):
        return t
    if t.split("/", 1)[0] == w.split("/", 1)[0]:
        return None
    return f"{w}/{t}"


def _slash(prefix: str) -> str:
    return normalize(prefix) + "/"


def _collapse(prefixes: list[str]) -> tuple[str, ...]:
    """Drop any prefix already covered by another in the list, keeping order."""
    kept: list[str] = []
    for p in prefixes:
        others = tuple(o for o in prefixes if o != p)
        if p not in kept and not covered_by_any(others, p):
            kept.append(p)
    return tuple(kept)


def _require_work(work_prefix: str) -> str:
    work = normalize(work_prefix)
    if not work:
        raise ValueError("a phase needs a work area; the whole bucket is not one. "
                         "Pass a work prefix such as runs/ab12.")
    return work


def for_investigation(bucket: str, work_prefix: str,
                      exclude: tuple[str, ...] = DEFAULT_EXCLUDE, *,
                      areas: tuple[str, ...] = ()) -> Phase:
    """List and read the work area minus `exclude`; mutate nothing.

    `exclude` entries may be relative to the work area ("secrets") or absolute
    ("runs/ab12/secrets"); an entry outside the work area excludes nothing and
    is dropped. `areas` are the work area's known sub-prefixes (the --prefix
    menu, or what `discover_prefixes` listed): READ is granted on each that is
    not excluded, collapsed so a parent stands in for its children. Listing
    stays at the work root so the agent can still discover what exists --
    knowing secrets/ is there is a different privilege from opening it
    (Envelope.list_prefixes).

    With no `areas` there is nothing to enumerate around, so READ falls back to
    the whole work area and every exclusion lands in `unenforced`, with a note.
    That is the honest result, not a silent one: the envelope grants more than
    the caller asked and says so, instead of a prefix list that reads as
    excluded while the compiled policy allows it.

    Raises ValueError for an empty work prefix: with nothing to enumerate under
    and nothing to fall back to, the result would be an envelope that reads
    nothing, which is not an investigation.
    """
    work = _require_work(work_prefix)
    excluded: list[str] = []
    for e in exclude:
        r = resolve_in_work(work, e)
        if r is not None and r != work and r not in excluded:
            excluded.append(r)

    inside = [normalize(a) for a in areas if normalize(a)]
    inside = [a for a in inside if a != work and covered_by_any((work,), a)]
    readable = [a for a in inside if not covered_by_any(tuple(excluded), a)]
    read = _collapse(readable)

    notes: list[str] = []
    if not read:
        # Nothing to enumerate: grant the work area and say what that misses.
        read = (work,)
        if inside and excluded:
            notes.append("Every known sub-prefix of the work area is excluded, so "
                         "reading falls back to the whole work area.")

    unenforced = tuple(x for x in excluded if covered_by_any(read, x))
    if unenforced:
        notes.append(
            "The exclusion of " + ", ".join(_slash(x) for x in unenforced)
            + " could not be compiled into this envelope: a session policy only "
            "allows, and IAM has no subtraction, so reading is granted across "
            + _slash(work)
            + " including those. Name the work area's sub-prefixes (--prefix) so "
            "read can be enumerated around them, or narrow read by hand.")

    env = Envelope(bucket=bucket, read_prefixes=tuple(read), write_prefixes=(),
                   list_prefixes=(work,))
    return Phase(name=INVESTIGATE, envelope=env, excluded=tuple(excluded),
                 unenforced=unenforced, notes=tuple(notes))


def for_change(bucket: str, work_prefix: str, targets: tuple[str, ...], *,
               read_prefixes: tuple[str, ...] | None = None) -> Phase:
    """Mutate exactly `targets`, where each lies inside the work area.

    Targets are what the agent named at the end of its investigation, as
    prefixes (`logs/archive`, `logs/archive/`) or keys (`logs/app.log`). Each is
    resolved with `resolve_in_work`. One that resolves outside the work area,
    or to the work root itself (the whole work area is not a target), or that
    is not a key in this bucket at all (`s3://...`, `arn:...`) is NOT granted:
    it goes in `refused` with a reason, and the operator grants it by hand if
    they mean to -- that edit is a widening and is confirmed as one.

    A single object key is also refused, for a different reason: the envelope
    compiles prefixes to `<prefix>/*`, which never matches the key itself, and
    widening to the parent would grant every sibling. Write a trailing slash to
    have a dotted name read as a prefix (`data/v1.2/`).

    Granted targets are collapsed: `logs` and `logs/archive` together grant the
    same objects as `logs` alone, and the envelope says so with one line.

    READ defaults to the whole work area, as `Envelope.for_task` does and as
    every measured result was produced under; pass `read_prefixes` to narrow it.
    Listing stays at the work root. Raises ValueError for an empty work prefix.
    """
    work = _require_work(work_prefix)
    granted: list[str] = []
    refused: list[Refusal] = []

    for raw in targets:
        t = normalize(raw)
        if not t:
            continue
        shown = t + ("/" if raw.strip().endswith("/") else "")
        if ":" in t:
            refused.append(Refusal(t, f"{t} is not a key in this bucket, so it was "
                                      "not granted."))
            continue
        r = resolve_in_work(work, t)
        if r is None:
            refused.append(Refusal(
                t, f"{_slash(t)} is not inside the work area {_slash(work)} and was "
                   "not granted. It needs explicit approval: edit the scope with "
                   "--set-write and --allow-widening if you mean it."))
            continue
        if r == work:
            refused.append(Refusal(
                t, f"{_slash(t)} is the whole work area, not a target, and was not "
                   "granted. Name the prefix inside it that should change."))
            continue
        if not shown.endswith("/") and _OBJECT_KEY.search(r):
            refused.append(Refusal(
                t, f"{t} names one object. This envelope grants prefixes, and a "
                   f"grant on {t}/* would match nothing; granting its parent would "
                   "reach every sibling. Name the prefix it lives in if that is "
                   "acceptable, or add a trailing slash if it is a prefix after all."))
            continue
        if r not in granted:
            granted.append(r)

    write = _collapse(granted)
    if read_prefixes is None:
        read: tuple[str, ...] = (work,)
    else:
        read = tuple(normalize(p) for p in read_prefixes if normalize(p))
    env = Envelope(bucket=bucket, read_prefixes=read, write_prefixes=write,
                   list_prefixes=(work,))
    return Phase(name=CHANGE, envelope=env, refused=tuple(refused))
