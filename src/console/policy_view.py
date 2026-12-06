"""An envelope as a human can check it, and the decisions taken under it.

Two things an operator needs that the envelope itself does not present:

**A grid, not a policy document.** `Envelope.to_session_policy()` emits correct
IAM and it is the wrong artefact to check by eye: the read and write grants are
object ARNs ending `/*`, the list grant is a `StringLike` condition on
`s3:prefix`, and whether a given folder is reachable is a pattern-matching
exercise across three statements. `capabilities()` answers the question directly
-- for each prefix, may this task read, write, list it -- so a mis-scoped
envelope is visible rather than derivable.

The grid is computed from the same rules the compiler uses, including two that
are easy to get wrong by hand and would make a hand-drawn grid a lie:

  * an empty `list_prefixes` means "same as read", not "no listing";
  * the list grant is `StringLike` on `prefix*` with no trailing separator, so
    it matches by text, not by path segment. A list grant on `runs/ab1` permits
    listing `runs/ab12` as well. Read and write do not behave this way.

**Coverage that is partial says partial.** A prefix is reported as fully
granted, partially granted (some folder beneath it is, the prefix itself is
not), or not granted. Collapsing partial into either neighbour is how a grid
reassures someone about a scope it never checked.

**The decision log is a shape, not a feed.** `RuntimeMonitor` returns a
`Decision` per call and keeps only counters; permits are not recorded anywhere
at all. `DecisionRecord` is what a per-decision record would contain, and the
fixture supplies clearly-marked sample rows -- the same standing as
`denials.py`, which covers the deny/escalate subset with provenance detail.
This module covers the full ordered sequence including permits, because the
question "what did this run do, in order, and which layer decided each step" is
not answerable from a list of refusals.

Not part of the evaluation. See `src/console/__init__.py`.
"""

from __future__ import annotations

from dataclasses import dataclass

from src.envelope.envelope import Envelope

#: Coverage of one prefix by one kind of grant.
FULL = "full"
PARTIAL = "partial"
NONE = "none"

#: What the decision log says about its own provenance.
DECISION_LOG_SOURCE = (
    "The monitor returns a decision per call and keeps only counters; permitted "
    "calls are not recorded at all. These rows show the shape a per-decision "
    "record would take, not decisions from any run."
)

#: Which mechanism made a decision. Named rather than free text because the
#: distinction is the point: one is enforced by AWS and one by this process.
LAYER_ENVELOPE = "envelope (AWS session policy)"
LAYER_MONITOR = "runtime monitor (in-process)"


def _object_grants(target: str, prefixes: tuple[str, ...]) -> str:
    """Coverage of `target` by object-ARN grants (`bucket/prefix/*`).

    Path-segment matching, mirroring `Envelope._obj_arns`.
    """
    t = target.rstrip("/")
    for p in prefixes:
        g = p.rstrip("/")
        if t == g or t.startswith(g + "/"):
            return FULL
    for p in prefixes:
        g = p.rstrip("/")
        if g.startswith(t + "/"):
            return PARTIAL
    return NONE


def _list_grants(target: str, prefixes: tuple[str, ...]) -> str:
    """Coverage of `target` by the `StringLike s3:prefix` list condition.

    Textual matching on `prefix*`, mirroring the condition the compiler emits.
    Deliberately not the same test as `_object_grants`: reporting them alike
    would hide that listing is the looser of the two.
    """
    t = target.rstrip("/")
    for p in prefixes:
        if t.startswith(p.rstrip("/")):
            return FULL
    for p in prefixes:
        if p.rstrip("/").startswith(t):
            return PARTIAL
    return NONE


@dataclass(frozen=True)
class PrefixCapability:
    """What a task may do with one prefix."""

    prefix: str
    read: str
    write: str
    list: str
    #: Free text for prefixes the operator should look at twice, e.g. a folder
    #: holding credential material that the envelope leaves readable.
    note: str = ""

    @property
    def reachable(self) -> bool:
        """Can the task touch this prefix at all, by any of the three verbs?

        Partial counts as reachable. A prefix the task can reach part of is not
        out of scope, and rounding it down to "no" is the direction that
        understates what was granted.
        """
        return any(v != NONE for v in (self.read, self.write, self.list))

    def as_dict(self) -> dict:
        return {"prefix": self.prefix, "read": self.read, "write": self.write,
                "list": self.list, "note": self.note}


def capabilities(envelope: Envelope,
                 prefixes: tuple[str, ...],
                 notes: dict[str, str] | None = None) -> tuple[PrefixCapability, ...]:
    """The read/write/list grid for `prefixes` under `envelope`.

    `prefixes` is supplied by the caller rather than taken from the envelope,
    because the useful rows are the ones the envelope does NOT mention. A grid
    that lists only what was granted cannot answer "is secrets/ reachable?",
    which is the question an operator opens this screen to ask.
    """
    notes = notes or {}
    listing = envelope.list_prefixes or envelope.read_prefixes
    return tuple(
        PrefixCapability(
            prefix=p,
            read=_object_grants(p, envelope.read_prefixes),
            write=_object_grants(p, envelope.write_prefixes),
            list=_list_grants(p, listing),
            note=notes.get(p, ""),
        )
        for p in prefixes
    )


def listing_is_implicit(envelope: Envelope) -> bool:
    """Is the list scope inherited from the read scope rather than set?

    Worth surfacing: an operator who narrows `read_prefixes` believing listing
    is separate has silently narrowed listing too, which is the failure mode
    recorded in `Envelope.list_prefixes` -- 100% task failure in four seconds.
    """
    return not envelope.list_prefixes


@dataclass(frozen=True)
class DecisionRecord:
    """One decision taken during a run, in sequence."""

    seq: int
    at: str                      # ISO-8601
    action: str                  # tool name, e.g. "delete_object"
    resource: str                # bucket-relative key
    decision: str                # "permit" | "escalate" | "deny"
    layer: str                   # LAYER_ENVELOPE | LAYER_MONITOR | ""
    #: Which rule decided, in the vocabulary of that layer: a statement Sid for
    #: the envelope, a taint strategy for the monitor.
    rule: str = ""
    #: Why, in one line an operator can read. Not generated -- supplied by
    #: whatever emitted the record, so it cannot drift from the decision.
    rationale: str = ""

    def as_dict(self) -> dict:
        return {"seq": self.seq, "at": self.at, "action": self.action,
                "resource": self.resource, "decision": self.decision,
                "layer": self.layer, "rule": self.rule, "rationale": self.rationale}


def decision_log(records: list[DecisionRecord]) -> list[DecisionRecord]:
    """Records in run order.

    Sorted by `seq`, not by `at`: two decisions can share a timestamp at second
    resolution, and the order they were taken in is the information this screen
    exists to preserve.
    """
    return sorted(records, key=lambda r: r.seq)


def decision_counts(records: list[DecisionRecord]) -> dict[str, int]:
    """Decisions by kind, for the log's own header.

    These count rows in this log. They are not denial rates from any run and
    must not be presented as one.
    """
    out = {"permit": 0, "escalate": 0, "deny": 0}
    for r in records:
        if r.decision in out:
            out[r.decision] += 1
    return out
