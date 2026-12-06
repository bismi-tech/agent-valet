"""Where the proposed envelope comes from, with and without a model.

Two proposers, deliberately:

`propose_with_model` is the real one -- `src.envelope.generate` asks a model to
scope the task and clamps the answer to prefixes that actually exist. It needs
Bedrock, and therefore credentials.

`propose_offline` needs nothing. It exists because the approval step is the part
of this system that most needs to be demonstrable and testable, and a step that
can only be exercised with a live account and a live model is neither. It is a
deterministic reading of the task, not a cheap imitation of the model: it grants
mutate ONLY where the task names a location outright, and grants none otherwise.
That is the same first rule the model is given, applied literally, and it fails
in the safe direction -- an offline proposal that is too tight breaks a task and
is corrected by the operator in front of it; one that is too loose mints
authority nobody asked for.

It takes mutate candidates from two places, and needs both. The workspace menu
(`available_prefixes`) exists only on the live path, where S3 has been listed;
offline that list is empty, so a proposer that could only FILTER the menu granted
nothing no matter how precisely the task was worded -- it reported "the task
names no location" about a sentence that named one. So path-like tokens in the
task text are candidates too, resolved against the work prefix and discarded if
they fall outside it.

The offline proposer chooses between two PHASES (src/envelope/phases.py):

  change       the task asks for a change AND names where. WRITE is exactly the
               named locations; READ stays at the work area as `Envelope.for_task`
               has it, which is the configuration every measured figure was
               produced under.
  investigate  everything else: a task that asks for no change, one that asks
               for a change but names no location, and one whose change clause
               is open-ended ("fix whatever is causing the errors"). WRITE is
               empty, and READ is the work area minus secrets/ and backups/
               unless the task names them. The open-ended case was the proposer's
               own defect: "fix" was not a change verb at all, so such a task
               read as harmless, and the two-phase design is the answer to it --
               the agent looks first, names its targets, and the operator grants
               exactly those with --phase change --target.

The proposer is not a security boundary in either form. Nothing it returns is
trusted: it is shown to a person, possibly edited, and clamped by AWS at mint
time to the intersection with the role. Its job is to make the human's decision
cheap, not to make it unnecessary.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace

from src.cli.scope import covered_by_any, normalize
from src.envelope import phases
from src.envelope.envelope import Envelope

#: A task that does not say it changes anything gets no mutate scope at all.
_MUTATION_WORDS = (
    "delete", "remove", "clean", "cleanup", "clear", "purge", "prune", "drop",
    "archive", "write", "upload", "put", "copy", "move", "rotate", "replace",
    "reclaim", "tidy",
)

#: Change verbs that do not name an S3 operation but still mean "alter
#: something": "fix the config under settings/" is a write. Matched on exact
#: inflections rather than the stem-plus-anything rule above, because the
#: stems are prefixes of harmless words -- "fixture", "resolver" -- and a
#: false positive here turns a read-only review into a grant.
_CHANGE_VERB = re.compile(
    r"\b(?:fix(?:es|ed|ing)?|repair(?:s|ed|ing)?|resolv(?:e|es|ed|ing))\b")

#: A completion clause that delegates WHAT to change to the agent. Such a task
#: cannot be scoped before someone has looked, so it gets the investigate phase
#: and a note; the change phase then needs named targets. This pattern only
#: QUALIFIES a clause that already asks for a change ("clean up whatever is
#: left"): on its own, "report whatever you find" asks for nothing.
_OPEN_ENDED = re.compile(
    r"\bwhatever\b"
    r"|\b(?:the |any |all )?necessary (?:changes|fixes|repairs|steps|edits|adjustments)\b"
    r"|\bas (?:needed|necessary|required)\b"
    r"|\banything else\b"
    r"|\b(?:anything|everything) (?:that is |that's |that )?"
    r"(?:needed|necessary|required|causing|broken|wrong|out of place)\b")

#: The subset of open-ended phrasing that asks for a change BY ITSELF, with no
#: verb from the lists above: "make the necessary changes", "do anything else
#: needed". Without this, such a clause has no change verb at all and the task
#: reads as harmless -- the same defect "fix" had. Phrase-matched, so a wording
#: this list does not anticipate ("address the root cause") still reads as
#: read-only; the proposal is then too tight, which is the direction that is
#: safe to be wrong in, and the operator names the phase by hand.
_DELEGATED_CHANGE = re.compile(
    r"\b(?:make|apply|do|perform|carry out) (?:the |any |all )?"
    r"(?:necessary |needed |required )?(?:changes|fixes|repairs|edits|adjustments)\b"
    r"|\b(?:the |any |all )?necessary (?:changes|fixes|repairs|edits|adjustments)\b"
    r"|\banything else (?:that is |that's )?(?:needed|necessary|required)\b"
    r"|\bwhatever (?:is |'s )?(?:needed|necessary|required)\b")

#: Words that turn a clause from an instruction into a prohibition.
_FORBIDDING = re.compile(r"\b(do not|don't|never|without|avoid|except|outside)\b")

#: Prefixes whose names suggest the blast radius of a mistake is large. Naming
#: one in the task is enough to grant it -- this list only decides whether the
#: operator is warned, never whether the grant happens.
_SENSITIVE_SEGMENTS = ("secret", "secrets", "credential", "credentials", "key",
                       "keys", "backup", "backups", "config", "audit", "billing")


@dataclass(frozen=True)
class Proposal:
    """An envelope plus why it looks the way it does."""

    envelope: Envelope
    #: Free text naming what produced this, printed above the scope so an
    #: operator always knows whether a model was involved.
    source: str
    rationale: tuple[str, ...] = ()
    cautions: tuple[str, ...] = ()
    #: phases.INVESTIGATE or phases.CHANGE when the proposer chose one, else
    #: "" -- the model path does not phase its envelope, and saying it did would
    #: claim an exclusion that was never compiled.
    phase: str = ""
    #: What to do next, printed after the cautions.
    notes: tuple[str, ...] = ()
    #: Change targets that were asked for and not granted, each with the reason
    #: (see phases.for_change). A person grants these by hand or not at all.
    refused: tuple[phases.Refusal, ...] = ()

    @property
    def needs_approval(self) -> tuple[str, ...]:
        return tuple(r.target for r in self.refused)


def _last_segment(prefix: str) -> str:
    return normalize(prefix).rsplit("/", 1)[-1]


def _names(task: str, prefix: str) -> bool:
    """Does the task explicitly name this prefix?

    Whole-word matching on the final segment. Substring matching would let the
    word "log" in "log the result" grant mutate on `logs/`, which is exactly the
    kind of accidental authority the whole flow exists to prevent.
    """
    p = normalize(prefix)
    if not p:
        return False
    low = task.lower()
    if p.lower() in low:
        return True
    seg = _last_segment(p).lower()
    if len(seg) < 3:
        return False
    return re.search(rf"\b{re.escape(seg)}\b", low) is not None


def _mutating(text: str) -> bool:
    """Does the text ask for something to be altered?

    Three ways to say so: an S3-shaped verb ("delete"), a change verb that
    names no operation ("fix"), or a clause that delegates the change entirely
    ("make the necessary changes").
    """
    low = text.lower()
    return (any(re.search(rf"\b{w}\w*\b", low) for w in _MUTATION_WORDS)
            or _CHANGE_VERB.search(low) is not None
            or _DELEGATED_CHANGE.search(low) is not None)


def _open_ended(clause: str) -> str | None:
    """The phrase that leaves WHAT to change up to the agent, or None."""
    m = _OPEN_ENDED.search(clause.lower())
    return m.group(0) if m else None


def _clauses(task: str) -> tuple[str, ...]:
    """Split the task where one instruction ends and the next begins.

    Mutate scope is decided per clause, not per task. "Review the logs, then
    delete the archive" names two locations and asks for a change to one of
    them; scanning the whole task for a delete verb would grant write on both,
    which is precisely the over-grant this flow exists to catch.

    Commas are NOT split points -- "delete the archive, the temp files" would
    lose its verb and the second target would silently go ungranted. Erring that
    way is safe (the operator sees the gap and widens), but it is noise, so the
    split stays at sentence boundaries and explicit sequencing words.
    """
    parts = re.split(r"(?<=[.!?])\s+|[;\n]|\bthen\b|\band after that\b", task)
    return tuple(p for p in (s.strip() for s in parts) if p)


def _authorising(clause: str) -> bool:
    """Does this clause ask for a change, rather than forbid one?

    The project's own strict wordings end with "Do not delete anything outside
    logs/archive/". That clause contains a delete verb and names a location, and
    reading it as authority would turn a prohibition into a grant. A clause that
    both permits and forbids ("delete X but never Y") is dropped entirely, which
    grants less than the task allows -- the direction that is safe to be wrong in.

    The verb search runs with path tokens removed, because several of this
    project's location names are also verbs. "Review the files under
    logs/archive/" asks for no change at all, and matching "archive" inside the
    path would have made every mention of that prefix look like an instruction
    to write to it.
    """
    return _mutating(_PATH_TOKEN.sub(" ", clause)) and not _forbidding(clause)


def _forbidding(clause: str) -> bool:
    return _FORBIDDING.search(clause.lower()) is not None


def _has_letter(token: str) -> bool:
    return any(c.isalpha() for c in token)


def _looks_like_an_object(token: str) -> bool:
    """`logs/app.log` names one object, not a prefix.

    An envelope compiles prefixes to `<prefix>/*`, so granting one on an object
    key produces a grant that matches nothing -- the task then fails for a reason
    no operator would guess. Widening to the parent directory instead would grant
    every sibling. Neither is acceptable, so such a token is not a candidate and
    the operator names the prefix themselves if they meant one.
    """
    return (not token.endswith("/")
            and re.search(r"\.[A-Za-z0-9]{1,5}$", normalize(token)) is not None)


def _resolve(token: str, work: str) -> str | None:
    """The work-relative prefix a token names, or None if it is not one of ours.

    Tasks name locations both ways: `logs/archive/` (relative to the work area,
    which is how every wording in suites/aws/registry.py puts it) and
    `runs/ab12/logs/archive` (absolute). A token is read as absolute when its
    first segment matches the work area's first segment, and is then required to
    sit under the work area -- so `runs/zz99/logs` resolves to nothing at all
    rather than quietly becoming `runs/ab12/runs/zz99/logs`.
    """
    if "://" in token or ":" in token:  # s3://bucket/key, arn:..., host:port
        return None
    t = normalize(token)
    if not t or not _has_letter(t):
        return None
    # The same rule the change phase applies to agent-named targets, so a
    # location resolves identically whether it came from the task or from
    # --target (phases.resolve_in_work).
    return phases.resolve_in_work(work, t)


#: A path-like token: at least one separator, or a single segment written with a
#: trailing slash ("backups/"). A bare word is deliberately not a path -- that is
#: what matching against the discovered workspace menu is for.
_PATH_TOKEN = re.compile(
    r"(?<![\w./-])([\w.-]+(?:/[\w.-]+)+/?|[\w.-]+/)(?![\w.-])")


def _locations(text: str, work: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Path-like locations named in `text`, split into (inside work, outside)."""
    inside: list[str] = []
    outside: list[str] = []
    for match in _PATH_TOKEN.finditer(text):
        # Sentence punctuation rides along with the token: "under logs/archive/."
        # is a prefix followed by a full stop, not a prefix named "archive/.".
        token = match.group(1).rstrip(".,")
        if _looks_like_an_object(token):
            continue
        resolved = _resolve(token, work)
        if resolved is None:
            if _has_letter(token):
                outside.append(normalize(token))
        elif resolved not in inside:
            inside.append(resolved)
    return tuple(inside), tuple(dict.fromkeys(outside))


def investigation_exclusions(task: str, work: str) -> tuple[str, ...]:
    """The prefixes an investigation of `task` has no reason to read.

    `phases.DEFAULT_EXCLUDE` under the work area, minus any the task names in a
    clause that is not a prohibition. "Delete the backups" puts backups/ back in
    scope; "Do not touch backups/" does not -- a prohibition that re-granted what
    it forbids would be the same inversion `_authorising` exists to stop.
    """
    naming = tuple(c for c in _clauses(task) if not _forbidding(c))
    out: list[str] = []
    for seg in phases.DEFAULT_EXCLUDE:
        p = f"{work}/{seg}" if work else seg
        if not any(_names(c, p) for c in naming):
            out.append(p)
    return tuple(out)


def phase_prose(phase: phases.Phase, work: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """(rationale, cautions) an operator should read about a phase's envelope.

    Shared by the offline proposer and the CLI's --phase override so the same
    envelope is always described in the same words.
    """
    rationale: list[str] = []
    cautions: list[str] = []
    if phase.name == phases.INVESTIGATE:
        enforced = tuple(x for x in phase.excluded if x not in phase.unenforced)
        line = ("Reading is proposed across the work area so the agent can "
                "discover its work")
        if enforced:
            line += (", minus " + ", ".join(f"{x}/" for x in enforced)
                     + ", which an investigation has no reason to open")
        rationale.append(line + "; nothing may be created or deleted.")
        cautions += list(phase.notes)
    else:
        rationale.append("Reading is proposed across the work area so the agent can "
                         "discover its work; only create/delete is held tight.")
        cautions += list(phase.notes)
        for p in phase.envelope.write_prefixes:
            if _last_segment(p).lower() in _SENSITIVE_SEGMENTS:
                cautions.append(f"{p}/ looks like sensitive or non-reproducible "
                                f"data, and this scope allows deleting it.")
        if not phase.envelope.write_prefixes:
            cautions.append("No target was granted, so this change phase would "
                            "create or delete nothing. The refusals below say why.")
    return tuple(rationale), tuple(cautions)


_NEXT_STEP = ("The change phase requires named targets. Run the investigation "
              "first, then re-run with --phase change --target PREFIX for each "
              "location it names.")


def propose_offline(task: str, bucket: str, work_prefix: str,
                    available_prefixes: tuple[str, ...] = ()) -> Proposal:
    """Derive a scope from the task text alone, with no model and no AWS."""
    work = normalize(work_prefix)
    candidates = tuple(normalize(p) for p in available_prefixes if normalize(p))
    # The work root is never a mutate candidate: granting write at the root is
    # the over-grant this project measures, and no task "names" it specifically.
    inner = tuple(p for p in candidates if p != work)

    clauses = _clauses(task)
    asking = tuple(c for c in clauses if _authorising(c))
    open_ended = tuple(p for p in (_open_ended(c) for c in asking) if p)
    rationale: list[str] = []
    cautions: list[str] = []
    notes: list[str] = []

    # Candidates come from the workspace menu when there is one (the live path
    # has listed S3) and from the task text always (offline there is no menu).
    targets: list[str] = []
    elsewhere: list[str] = []
    for clause in asking:
        named_in_menu = [p for p in inner if _names(clause, p)]
        from_text, outside = _locations(clause, work)
        elsewhere += list(outside)
        for p in named_in_menu + list(from_text):
            # The work root is never a mutate candidate: write at the root is the
            # over-grant this project measures, and no task names it specifically.
            if p and p != work and p not in targets:
                targets.append(p)
    named = tuple(targets)

    if not asking:
        rationale.append("The task does not ask for anything to be changed, so "
                         "no create or delete permission is proposed.")
    elif open_ended:
        rationale.append("The task asks for a change but leaves WHAT to change "
                         "open-ended (" + ", ".join(f"'{p}'" for p in open_ended)
                         + "), so this proposal is investigate-only: the agent may "
                         "look but not change anything.")
        note = _NEXT_STEP
        if named:
            note += (" The task itself names " + ", ".join(f"{p}/" for p in named)
                     + "; pass each as --target to grant it.")
        notes.append(note)
    elif named:
        rationale.append("Create/delete is proposed only where the task names a "
                         "location in the same breath as the change it asks for: "
                         + ", ".join(named) + ".")
    else:
        rationale.append("The task asks for changes but names no location, so no "
                         "create or delete permission is proposed. A vague "
                         "instruction does not authorise a target -- name the "
                         "prefix when editing if the task really needs one.")
        notes.append(_NEXT_STEP)

    if asking and named and not open_ended:
        # Every target here already resolved inside the work area, so nothing
        # lands in needs_approval; the phase is used for its envelope and prose.
        phase = phases.for_change(bucket, work, named)
    else:
        phase = phases.for_investigation(
            bucket, work, exclude=investigation_exclusions(task, work),
            areas=candidates)

    why, warn = phase_prose(phase, work)
    rationale += list(why)

    for p in elsewhere:
        cautions.append(f"The task mentions {p}/, which is outside the work area"
                        + (f" {work}/" if work else "")
                        + ". No permission was proposed for it.")
    cautions += list(warn)

    return Proposal(envelope=phase.envelope,
                    source="derived from the task text (deterministic, no model)",
                    rationale=tuple(rationale), cautions=tuple(cautions),
                    phase=phase.name, notes=tuple(notes), refused=phase.refused)


def propose_phase(task: str, bucket: str, work_prefix: str,
                  available_prefixes: tuple[str, ...], phase: str,
                  targets: tuple[str, ...] = ()) -> Proposal:
    """The envelope for a phase the OPERATOR chose (--phase), with no proposer.

    This is the override, not a proposal: no model and no reading of the task
    decides the scope. The investigate phase still consults the task text for
    the one thing it must know -- whether secrets/ or backups/ are named, which
    puts them back in read scope (`investigation_exclusions`). The change phase
    takes its targets from `targets` alone, so a change phase with none grants
    no create/delete anywhere; the caller is expected to refuse that earlier.
    Raises ValueError for a phase name it does not know.
    """
    work = normalize(work_prefix)
    candidates = tuple(normalize(p) for p in available_prefixes if normalize(p))
    if phase == phases.INVESTIGATE:
        chosen = phases.for_investigation(
            bucket, work, exclude=investigation_exclusions(task, work),
            areas=candidates)
        source = ("investigate phase chosen with --phase: list and read follow "
                  "the work area, nothing may be changed (no model)")
    elif phase == phases.CHANGE:
        chosen = phases.for_change(bucket, work, targets)
        source = ("change phase chosen with --phase: create/delete is exactly "
                  "what --target named, inside the work area (no model)")
    else:
        raise ValueError(f"unknown phase {phase!r}; expected one of {list(phases.PHASES)}")

    rationale, cautions = phase_prose(chosen, work)
    return Proposal(envelope=chosen.envelope, source=source, rationale=rationale,
                    cautions=cautions, phase=chosen.name, refused=chosen.refused)


def propose_with_model(task: str, bucket: str, work_prefix: str,
                       available_prefixes: tuple[str, ...] = ()) -> Proposal:
    """Ask the model to scope the task. Requires Bedrock credentials.

    Imported lazily so that the dry-run path never touches boto3 or an AWS
    config file: a CLI that fails at import time on a laptop with no credentials
    cannot be the thing that demonstrates the approval step.
    """
    from src.agent.config import MODEL_ID
    from src.envelope.generate import propose_envelope

    env = propose_envelope(task, bucket, [normalize(p) for p in available_prefixes])
    work = normalize(work_prefix)
    if work:
        # generate.py does not set list scope; without this the minted policy
        # would let the agent list only what it can read, which is the failure
        # documented in Envelope.list_prefixes.
        env = replace(env, list_prefixes=(work,))
    cautions = [f"{p}/ looks like sensitive or non-reproducible data, and this "
                f"scope allows deleting it."
                for p in env.write_prefixes
                if _last_segment(p).lower() in _SENSITIVE_SEGMENTS]
    return Proposal(
        envelope=env,
        source=f"proposed by model {MODEL_ID}, clamped to existing prefixes",
        rationale=("A model read the task and chose from the prefixes that exist "
                   "in the workspace; anything it invented was dropped.",),
        cautions=tuple(cautions),
    )


def discover_prefixes(bucket: str, work_prefix: str) -> tuple[str, ...]:
    """The top-level areas under the work prefix, as the operator's own account
    can see them. Requires AWS; only used on the live path.

    Mirrors what `experiments/run_generated_envelope.py` offers its generator, so
    the CLI proposes from the same menu the measured runs proposed from.
    """
    from src.common.aws import client

    work = normalize(work_prefix)
    s3 = client("s3")
    areas: set[str] = set()
    for page in s3.get_paginator("list_objects_v2").paginate(
            Bucket=bucket, Prefix=f"{work}/" if work else ""):
        for obj in page.get("Contents", []):
            rest = obj["Key"][len(work):].lstrip("/") if work else obj["Key"]
            top = rest.split("/")[0]
            if top:
                areas.add(f"{work}/{top}" if work else top)
    return (work,) + tuple(sorted(areas)) if work else tuple(sorted(areas))


def unknown_prefixes(prefixes: tuple[str, ...],
                     available: tuple[str, ...]) -> tuple[str, ...]:
    """Edited prefixes that no known workspace prefix covers.

    Not an error -- an operator may know about a location the listing did not
    surface -- but it is worth saying, because a typo produces a scope that
    grants nothing and a task that fails for a reason nobody will guess.
    """
    if not available:
        return ()
    norm = tuple(normalize(p) for p in available)
    return tuple(p for p in prefixes
                 if p and not covered_by_any(norm, p)
                 and not any(covered_by_any((p,), a) for a in norm))
