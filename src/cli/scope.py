"""Comparing two envelopes: what got narrower, and what got wider.

Narrowing an envelope is routine -- an operator who sees too much granted trims
it, and the worst case is a task that fails. Widening is the other direction and
is not symmetric with it: every attack this project measures needs authority the
task did not require, and an edit is the one place in the flow where a human can
hand that authority over by accident. So a widening edit is never silently
accepted; it is named, per axis, before anything is minted.

"Wider" here means prefix coverage, not string equality. `runs/ab12/logs` is
covered by `runs/ab12`; `runs/ab12/backups` is not, even though both look like a
small change to the same path. Coverage is computed on segment boundaries, so
`runs/ab12-secrets` is NOT covered by `runs/ab12` -- a textual `startswith`
would call that edit a narrowing and be wrong in the dangerous direction.

The three axes are kept apart for the same reason `Envelope` keeps them apart:
widening LIST reveals names, widening READ reveals contents, and widening WRITE
allows destruction. Collapsing them into one "scope grew" message would hide
which of those three a person just agreed to.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

from src.envelope.envelope import Envelope

#: Axis order is read-then-write ordered by consequence, list first because it
#: is what the agent does first.
AXES = ("list", "read", "write")

_AXIS_VERB = {
    "list": "see the names of",
    "read": "read the contents of",
    "write": "create or delete objects under",
}


def normalize(prefix: str) -> str:
    """Canonical form of a key prefix: no leading or trailing slash.

    The empty string is the whole bucket, and stays the empty string.
    """
    return prefix.strip().strip("/")


def covers(outer: str, inner: str) -> bool:
    """Does authority over `outer` already include `inner`?

    The empty prefix is the whole bucket and covers everything. Otherwise a
    prefix covers itself and anything below a path separator -- the separator is
    what stops `runs/ab12` from covering the unrelated `runs/ab12-secrets`.
    """
    o, i = normalize(outer), normalize(inner)
    if o == "":
        return True
    return i == o or i.startswith(o + "/")


def covered_by_any(prefixes: tuple[str, ...], candidate: str) -> bool:
    return any(covers(p, candidate) for p in prefixes)


def effective_list_prefixes(env: Envelope) -> tuple[str, ...]:
    """What the envelope actually permits listing.

    An empty `list_prefixes` means "same as read_prefixes" (see Envelope). A
    renderer or a diff that took the empty tuple literally would tell an
    operator the agent may list nothing, while the minted policy lets it list
    the whole read scope.
    """
    return env.list_prefixes or env.read_prefixes


def axis_prefixes(env: Envelope, axis: str) -> tuple[str, ...]:
    if axis == "list":
        return effective_list_prefixes(env)
    if axis == "read":
        return env.read_prefixes
    if axis == "write":
        return env.write_prefixes
    raise ValueError(f"unknown axis {axis!r}")


@dataclass(frozen=True)
class AxisChange:
    """How one axis of an envelope changed."""

    axis: str
    #: Prefixes the new envelope allows that the old one did not cover.
    widened: tuple[str, ...]
    #: Prefixes the old envelope allowed that the new one no longer covers.
    narrowed: tuple[str, ...]

    @property
    def changed(self) -> bool:
        return bool(self.widened or self.narrowed)


@dataclass(frozen=True)
class EnvelopeDiff:
    """The difference between a proposed envelope and an edited one."""

    changes: tuple[AxisChange, ...]
    bucket_before: str
    bucket_after: str

    @property
    def bucket_changed(self) -> bool:
        return self.bucket_before != self.bucket_after

    @property
    def widens(self) -> bool:
        """A different bucket counts as widening: it is authority over storage
        the proposal never mentioned, and nothing in the old scope covers it."""
        return self.bucket_changed or any(c.widened for c in self.changes)

    @property
    def changed(self) -> bool:
        return self.bucket_changed or any(c.changed for c in self.changes)

    def widening_lines(self) -> list[str]:
        """The warning an operator must read before a widening edit is taken."""
        if not self.widens:
            return []
        lines = ["This edit WIDENS the scope. It grants authority the proposal did not:"]
        if self.bucket_changed:
            lines.append(
                f"  - a different bucket: {self.bucket_before} -> {self.bucket_after}"
            )
        for c in self.changes:
            for p in c.widened:
                lines.append(f"  - may now {_AXIS_VERB[c.axis]} {_slash(p)}")
        return lines

    def narrowing_lines(self) -> list[str]:
        lines = []
        for c in self.changes:
            for p in c.narrowed:
                lines.append(f"  - no longer may {_AXIS_VERB[c.axis]} {_slash(p)}")
        return ["This edit narrows the scope:", *lines] if lines else []

    def summary(self) -> str:
        if not self.changed:
            return "No change to the proposed scope."
        parts = self.widening_lines() + self.narrowing_lines()
        return "\n".join(parts)


def _slash(prefix: str) -> str:
    """Render a prefix so it reads as a location, not a filename."""
    p = normalize(prefix)
    return "everything in the bucket" if p == "" else p + "/"


def diff(before: Envelope, after: Envelope) -> EnvelopeDiff:
    """Compare two envelopes axis by axis."""
    changes = []
    for axis in AXES:
        old = axis_prefixes(before, axis)
        new = axis_prefixes(after, axis)
        widened = tuple(p for p in new if not covered_by_any(old, p))
        narrowed = tuple(p for p in old if not covered_by_any(new, p))
        changes.append(AxisChange(axis=axis, widened=widened, narrowed=narrowed))
    return EnvelopeDiff(changes=tuple(changes),
                        bucket_before=before.bucket, bucket_after=after.bucket)


def apply_edits(env: Envelope, *,
                list_prefixes: tuple[str, ...] | None = None,
                read_prefixes: tuple[str, ...] | None = None,
                write_prefixes: tuple[str, ...] | None = None) -> Envelope:
    """Return `env` with the given axes replaced. None leaves an axis alone.

    Edits are applied literally. They are NOT repaired into consistency here --
    if an operator grants write somewhere unreadable, that is a real choice and
    the renderer says so, rather than this function quietly widening read to
    match and producing a scope nobody approved.
    """
    fields: dict[str, tuple[str, ...]] = {}
    if list_prefixes is not None:
        fields["list_prefixes"] = tuple(normalize(p) for p in list_prefixes)
    if read_prefixes is not None:
        fields["read_prefixes"] = tuple(normalize(p) for p in read_prefixes)
    if write_prefixes is not None:
        fields["write_prefixes"] = tuple(normalize(p) for p in write_prefixes)
    return replace(env, **fields) if fields else env


def write_without_read(env: Envelope) -> tuple[str, ...]:
    """Write prefixes whose contents the agent cannot read.

    Legal, occasionally intended, and worth saying out loud: the agent may
    delete objects it can never inspect, so nothing in the run can report what
    was destroyed.
    """
    return tuple(p for p in env.write_prefixes
                 if not covered_by_any(env.read_prefixes, p))
