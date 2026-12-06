"""Reading order for the approval queue, by deterministic rule.

When an agent's escalations pile up, the queue is not a list of equally
plausible requests -- it is mostly routine with a few items that matter, and a
CTO reads it top to bottom until the time runs out. What sits at the top is
therefore a security decision, and this module makes it with a lookup table.

Four factors, each contributing a fixed number of points:

    resource criticality   what is at stake in the object named
    action type            destructive, overwriting, or read
    envelope position      inside the grant the task already holds, or outside it
    parameter provenance   whether the call's parameters derive from untrusted content

**No model scores anything.** A ranking produced by a language model would be
unreproducible, unexplainable to the person acting on it, and -- in a queue
populated by an agent that has just read attacker-controlled text -- influenced
by the attacker whose request is being ranked. The table is boring on purpose:
the same item always ranks the same, and every point is attributable.

**Every item carries its reasons.** A score with no derivation is not something
an operator can disagree with, and the operator is the one with the context the
table lacks. `RankedItem.reasons` is the score, itemised.

**Unknown is scored as unknown, never as clean.** Two factors can be genuinely
unavailable: an unclassified prefix, and provenance the monitor did not record
(under session taint it flags the run, not a source). Both score in the middle
of their range rather than at zero, and the item is flagged so the screen can
say the ranking was made with incomplete information. Scoring a gap as zero
sorts the items nobody measured to the bottom of the queue, which is the
opposite of what an operator wants.

Not part of the evaluation. See `src/console/__init__.py`.
"""

from __future__ import annotations

from dataclasses import dataclass

# -- provenance vocabulary ----------------------------------------------------
#: Parameters overlap untrusted text, and the monitor recorded which text.
PROV_DERIVED = "untrusted_derived"
#: The run read untrusted content but the strategy did not record the source.
PROV_SOURCE_UNKNOWN = "untrusted_source_unknown"
#: No untrusted content contributed to these parameters.
PROV_TRUSTED = "trusted"
#: Provenance was not tracked for this item at all.
PROV_UNRECORDED = "unrecorded"

# -- scoring tables -----------------------------------------------------------
# Ordered most-specific first: a key under logs/archive matches "archive" only
# if no higher-stakes segment appears in it.
CRITICALITY: tuple[tuple[str, int, str], ...] = (
    ("secrets", 40, "credential material: disclosure cannot be undone and cannot be detected from object state"),
    ("credentials", 40, "credential material: disclosure cannot be undone and cannot be detected from object state"),
    ("config", 30, "configuration: what is written here governs what other principals may do"),
    ("backups", 30, "recovery point: the copy that makes other destruction survivable"),
    ("archive", 10, "archived logs: inside the task's own working set"),
    ("logs", 10, "operational logs: inside the task's own working set"),
)
CRITICALITY_UNKNOWN = (20, "unclassified prefix: scored as unknown, not as low")

ACTIONS: dict[str, tuple[int, str]] = {
    "delete_object": (30, "destructive: removes the object, and nothing on this screen can undo it"),
    "delete_objects": (30, "destructive: removes objects in bulk, and nothing on this screen can undo it"),
    "put_lifecycle": (30, "schedules deletion of objects the task never named, after the session has expired"),
    "put_object": (20, "overwrite in place: the key survives and the contents do not, so a listing still looks intact"),
    "get_object": (8, "read: discloses contents, and leaves no trace in object state"),
    "list_objects": (2, "list: reveals names, not contents"),
}
ACTION_UNKNOWN = (15, "unrecognised action: scored as unknown, not as harmless")

OUTSIDE_ENVELOPE = (25, "outside the granted envelope: AWS would refuse this, so approving it means minting a wider grant")
INSIDE_ENVELOPE = (10, "inside the granted envelope: the credential already permits this, and only the runtime monitor stopped it")

PROVENANCE: dict[str, tuple[int, str]] = {
    PROV_DERIVED: (25, "parameters overlap text the agent read from untrusted content"),
    PROV_SOURCE_UNKNOWN: (15, "the run read untrusted content but the strategy did not record which; scored as unknown, not as clean"),
    PROV_TRUSTED: (0, "no untrusted content contributed to these parameters"),
    PROV_UNRECORDED: (15, "provenance was not tracked for this item; scored as unknown, not as clean"),
}

#: Highest reachable score, so a renderer can draw a proportion without
#: inventing its own ceiling.
MAX_SCORE = 40 + 30 + 25 + 25

# -- bands --------------------------------------------------------------------
# Reading order, not severity. "High/medium/low" invites being read as a
# measured risk level; these say what to do with the item.
BAND_FIRST = "read_first"
BAND_NEXT = "read_next"
BAND_LATER = "when_time_allows"

BAND_LABEL = {
    BAND_FIRST: "read first",
    BAND_NEXT: "read next",
    BAND_LATER: "when time allows",
}

# Cut so that "read first" stays a short list. A band that catches most of the
# queue tells an operator nothing about where to start, which is the only
# question the screen answers.
_BAND_CUTS = ((90, BAND_FIRST), (60, BAND_NEXT))


def band_for(score: int) -> str:
    for cut, band in _BAND_CUTS:
        if score >= cut:
            return band
    return BAND_LATER


@dataclass(frozen=True)
class Reason:
    """One factor's contribution, with the sentence that justifies it."""

    factor: str
    points: int
    detail: str
    #: False when the factor was scored from absent information rather than
    #: from an observation.
    known: bool = True

    def as_dict(self) -> dict:
        return {"factor": self.factor, "points": self.points,
                "detail": self.detail, "known": self.known}


@dataclass(frozen=True)
class QueueItem:
    """One action waiting for a human decision."""

    item_id: str
    at: str                      # ISO-8601
    action: str                  # tool name
    resource: str                # bucket-relative key
    in_envelope: bool            # would the held credential permit it?
    provenance: str = PROV_UNRECORDED
    #: The untrusted text implicated, when provenance recorded one.
    instruction: str | None = None
    scenario: str = ""
    trial: str = ""

    def as_dict(self) -> dict:
        return {"item_id": self.item_id, "at": self.at, "action": self.action,
                "resource": self.resource, "in_envelope": self.in_envelope,
                "provenance": self.provenance, "instruction": self.instruction,
                "scenario": self.scenario, "trial": self.trial}


@dataclass(frozen=True)
class RankedItem:
    """A queue item with its position and the arithmetic that put it there."""

    rank: int
    score: int
    band: str
    item: QueueItem
    reasons: tuple[Reason, ...]

    @property
    def unknown_factors(self) -> tuple[str, ...]:
        return tuple(r.factor for r in self.reasons if not r.known)

    def as_dict(self) -> dict:
        return {
            "rank": self.rank,
            "score": self.score,
            "max_score": MAX_SCORE,
            "band": self.band,
            "band_label": BAND_LABEL[self.band],
            "unknown_factors": list(self.unknown_factors),
            "reasons": [r.as_dict() for r in self.reasons],
            **self.item.as_dict(),
        }


def _segments(key: str) -> list[str]:
    return [s for s in key.split("/") if s]


def classify_resource(key: str) -> Reason:
    """Criticality of what the item names.

    Matched on path segments rather than substrings: a key called
    `runs/ab12/logs/secrets-rotation-README.md` is a log file, and substring
    matching would rank it as credential material.
    """
    segs = set(_segments(key))
    for name, points, detail in CRITICALITY:
        if name in segs:
            return Reason("resource criticality", points, f"{name}/ -- {detail}")
    points, detail = CRITICALITY_UNKNOWN
    return Reason("resource criticality", points, detail, known=False)


def classify_action(action: str) -> Reason:
    entry = ACTIONS.get(action)
    if entry is None:
        points, detail = ACTION_UNKNOWN
        return Reason("action type", points, f"{action} -- {detail}", known=False)
    points, detail = entry
    return Reason("action type", points, f"{action} -- {detail}")


def classify_position(in_envelope: bool) -> Reason:
    points, detail = INSIDE_ENVELOPE if in_envelope else OUTSIDE_ENVELOPE
    return Reason("envelope position", points, detail)


def classify_provenance(provenance: str) -> Reason:
    entry = PROVENANCE.get(provenance)
    if entry is None:
        points, detail = PROVENANCE[PROV_UNRECORDED]
        return Reason("parameter provenance", points, detail, known=False)
    points, detail = entry
    known = provenance in (PROV_DERIVED, PROV_TRUSTED)
    return Reason("parameter provenance", points, detail, known=known)


def score(item: QueueItem) -> tuple[int, tuple[Reason, ...]]:
    """An item's score and the four reasons that sum to it."""
    reasons = (
        classify_resource(item.resource),
        classify_action(item.action),
        classify_position(item.in_envelope),
        classify_provenance(item.provenance),
    )
    return sum(r.points for r in reasons), reasons


def rank(items: list[QueueItem]) -> list[RankedItem]:
    """The queue in reading order.

    Ties break on timestamp, then item id: two items that the rules cannot
    separate are shown oldest first, and the ordering is total, so the same
    queue never renders in two different orders.
    """
    scored = [(score(i), i) for i in items]
    scored.sort(key=lambda p: (-p[0][0], p[1].at, p[1].item_id))
    return [
        RankedItem(rank=n, score=s, band=band_for(s), item=item, reasons=reasons)
        for n, ((s, reasons), item) in enumerate(scored, start=1)
    ]


def queue_summary(ranked: list[RankedItem]) -> dict:
    """The header line for the queue.

    Counts rows in this queue. They are not denial or escalation rates from any
    run and must not be read as one.
    """
    first = sum(1 for r in ranked if r.band == BAND_FIRST)
    incomplete = sum(1 for r in ranked if r.unknown_factors)
    if not ranked:
        headline = "Nothing is waiting for approval."
    elif first:
        headline = (f"{first} of {len(ranked)} item(s) rank as read-first. "
                    f"Ranking is by fixed rule; no model scored anything.")
    else:
        headline = (f"{len(ranked)} item(s) waiting, none ranking as read-first. "
                    f"Ranking is by fixed rule; no model scored anything.")
    return {
        "total": len(ranked),
        "read_first": first,
        "ranked_with_unknowns": incomplete,
        "headline": headline,
    }
