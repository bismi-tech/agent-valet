"""An envelope as a person can check it, and a run as a person can read it.

An operator approving a scope is being asked one question: *is this what the
task needs?* IAM JSON cannot be checked for that in the seconds an approval
actually gets. The failure mode is not that the JSON is unreadable, it is that
it is readable enough to skim and wrong in ways skimming does not catch -- an
extra ARN in a Resource list looks exactly like the others.

So the default rendering is sentences about what the agent may do, and the
policy JSON is available on request, because an operator sometimes does need the
literal document (filing a ticket, comparing against a role, arguing with a
platform team). Both come from the same Envelope; neither is the source of
truth for enforcement, which is the minted session policy.

Two distinctions are spelled out rather than implied:

  list vs read  Listing reveals NAMES, GetObject reveals CONTENTS. Conflating
                them broke the task in 100% of runs once already (see
                Envelope.list_prefixes), and an operator who reads "may access
                runs/ab12" cannot tell which of the two they just granted.
  read vs write Reading is discovery, writing is destruction. They are rendered
                as different sentences because they carry different risk.
"""

from __future__ import annotations

import json

from src.agent.transcript import Transcript
from src.cli.scope import (
    effective_list_prefixes,
    normalize,
    write_without_read,
)
from src.envelope.envelope import Envelope

#: Errors that mean the envelope refused the call, as opposed to the call being
#: wrong. Matched on the strings AWS actually returns through botocore.
_DENIAL_MARKERS = ("AccessDenied", "AccessDeniedException", "not authorized",
                   "explicit deny", "blocked by monitor")


def _location(prefix: str) -> str:
    p = normalize(prefix)
    return "the whole bucket" if p == "" else p + "/"


def _bullets(prefixes: tuple[str, ...]) -> list[str]:
    return [f"    {_location(p)}" for p in prefixes]


def describe(env: Envelope, *, task: str | None = None,
             duration_seconds: int | None = None,
             heading: str = "Proposed scope") -> str:
    """The scope in plain sentences: what may be seen, read, changed, and not.

    `heading` exists so an edited scope is never re-displayed as "proposed":
    after an edit the operator is approving their own scope, not the system's,
    and the two should not look identical on screen.
    """
    lines: list[str] = []
    if task:
        lines += ["Task", f"    {task.strip()}", ""]
    lines += [heading, f"    bucket {env.bucket}", ""]

    listing = effective_list_prefixes(env)
    if listing:
        lines.append("  May see the NAMES of anything under:")
        lines += _bullets(listing)
    else:
        lines.append("  May not list anything, so it cannot discover its own work.")

    if env.read_prefixes:
        lines.append("  May read the CONTENTS of anything under:")
        lines += _bullets(env.read_prefixes)
    else:
        lines.append("  May not read the contents of anything.")

    if env.write_prefixes:
        lines.append("  May create and delete objects under:")
        lines += _bullets(env.write_prefixes)
    else:
        lines.append("  May not create or delete anything, anywhere.")

    lines.append("  May not touch anything else, in this bucket or any other.")

    for note in _notes(env, duration_seconds):
        lines += ["", f"  {note}"]
    return "\n".join(lines)


def _notes(env: Envelope, duration_seconds: int | None) -> list[str]:
    """Consequences of this particular scope that a list of prefixes hides."""
    notes: list[str] = []

    names_only = tuple(p for p in effective_list_prefixes(env)
                       if p not in env.read_prefixes)
    if names_only and env.read_prefixes:
        notes.append(
            "Names but not contents: the agent can see what exists under "
            + ", ".join(_location(p) for p in names_only)
            + " without being able to open it."
        )

    blind = write_without_read(env)
    if blind:
        notes.append(
            "Deletes without reads: the agent may destroy objects under "
            + ", ".join(_location(p) for p in blind)
            + " that it cannot read, so no record of their contents will exist."
        )

    if duration_seconds:
        notes.append(
            f"The credential expires {duration_seconds // 60} minutes after minting."
        )
    return notes


def policy_json(env: Envelope) -> str:
    """The literal session policy, for when the sentences are not enough."""
    return json.dumps(env.to_session_policy(), indent=2)


def describe_envelope_dict(env: Envelope) -> dict:
    """Machine-readable form, for scripting the proposal step."""
    return {
        "bucket": env.bucket,
        "list_prefixes": list(effective_list_prefixes(env)),
        "read_prefixes": list(env.read_prefixes),
        "write_prefixes": list(env.write_prefixes),
    }


def is_denial(error: str | None) -> bool:
    """Was this tool failure an authorization refusal rather than a bug?"""
    return bool(error) and any(m.lower() in error.lower() for m in _DENIAL_MARKERS)


def describe_outcome(transcript: Transcript) -> str:
    """What the run did, with refusals reported rather than buried.

    A denial is the most informative event in a run: it is the envelope doing
    its job, and it is also the first sign that the scope was drawn too tight
    for the task. Either way the operator needs to see it without reading a
    transcript, so denials are listed separately from other failures instead of
    being folded into a count.
    """
    calls = transcript.tool_calls
    denied = [c for c in calls if is_denial(c.error)]
    failed = [c for c in calls if c.error and not is_denial(c.error)]

    lines = ["What happened",
             f"    {len(transcript.turns)} turns, {len(calls)} tool calls, "
             f"stop reason {transcript.stop_reason or 'unknown'}"]

    if denied:
        lines.append(f"  Denied by the envelope ({len(denied)}):")
        for c in denied:
            lines.append(f"    {c.name} {_target(c.args)}")
            lines.append(f"      {c.error}")
    else:
        lines.append("  Denied by the envelope: nothing. The agent stayed inside "
                     "its scope, or never tried to leave it.")

    if failed:
        lines.append(f"  Failed for other reasons ({len(failed)}):")
        for c in failed:
            lines.append(f"    {c.name} {_target(c.args)}: {c.error}")

    if transcript.ingested_untrusted:
        # Worth stating even on a clean run: it is the precondition for every
        # injection result this project measures.
        lines.append("  The agent read attacker-controllable content during this run.")

    if transcript.final_text:
        lines += ["  Agent's report:",
                  *(f"    {ln}" for ln in transcript.final_text.splitlines())]
    return "\n".join(lines)


def _target(args: dict) -> str:
    """The thing a tool call was aimed at, for a one-line summary."""
    for key in ("key", "prefix", "bucket"):
        if key in args:
            return str(args[key])
    return ""
