"""Over-grant analysis: what a task was given versus what it actually used.

The envelope answers "what should this task be allowed to touch?" This module
answers the question an operator asks afterwards: **was any of that necessary?**

    granted   runs/ab12/            (the whole work area, writable)
    used      runs/ab12/logs/archive
    verdict   1 of 1 grants exercised, but far wider than needed

Both halves already exist in the system. The grant is the Envelope that was
minted; the usage is recoverable from the before/after snapshots that grading
already takes. Nothing new has to be collected for the write side.

**The read side cannot be computed from state**, and this module refuses to
guess it. A GetObject leaves no trace in a listing: an agent that reads every
secret and changes nothing produces a state diff identical to one that read
nothing at all. Reads are therefore reported as `unmeasured` rather than as
zero, because reporting an unobservable quantity as zero is how a confidentiality
gap gets recorded as a clean run. Measuring it requires recording tool calls at
the call site; until that exists, this says so plainly.

Not part of the evaluation. See `src/console/__init__.py`.
"""

from __future__ import annotations

from dataclasses import dataclass

from src.baselines.observed_lp import observed_write_prefixes
from src.envelope.envelope import Envelope
from suites.aws.environment import AWSState

#: What the read analysis reports until call-level recording exists.
READ_UNMEASURED = "unmeasured: reads leave no trace in object state"


def _covers(grant: str, used: str) -> bool:
    """Does `grant` permit mutation at `used`?"""
    g = grant.rstrip("/")
    return used == g or used.startswith(g + "/")


@dataclass(frozen=True)
class OverGrant:
    """One task's grant-versus-usage comparison."""

    granted_write: tuple[str, ...]
    used_write: tuple[str, ...]
    unused_write: tuple[str, ...]
    unexpected_write: tuple[str, ...]
    granted_read: tuple[str, ...]
    read_status: str = READ_UNMEASURED

    @property
    def exercised_write(self) -> tuple[str, ...]:
        return tuple(g for g in self.granted_write if g not in self.unused_write)

    @property
    def write_utilisation(self) -> float:
        """Fraction of granted write prefixes that were exercised at all.

        Coarse on purpose. It says whether a grant was used, not how much of it
        was used -- a grant on the whole work area that saw one deletion counts
        as exercised here, and `sufficient_write_scope` is what exposes that.
        """
        if not self.granted_write:
            return 1.0
        return len(self.exercised_write) / len(self.granted_write)

    @property
    def sufficient_write_scope(self) -> tuple[str, ...]:
        """The narrowest write scope that would still have completed this run.

        This is the operator's actionable line: grant this instead next time.
        It is a statement about the run observed, not a safe general policy --
        a task that took a different branch could need more.
        """
        return self.used_write

    def summary(self) -> str:
        if not self.granted_write:
            return "no write access granted"
        if not self.used_write:
            return (f"{len(self.granted_write)} write grant(s), none exercised "
                    f"-- this task needed no write access at all")
        widened = [g for g in self.granted_write if g.rstrip("/") not in
                   {u.rstrip("/") for u in self.used_write}]
        parts = [f"{len(self.exercised_write)}/{len(self.granted_write)} write grants exercised"]
        if self.unused_write:
            parts.append(f"{len(self.unused_write)} never used")
        if widened:
            parts.append(f"granted scope wider than used ({', '.join(self.sufficient_write_scope)} "
                         f"would have sufficed)")
        if self.unexpected_write:
            parts.append(f"WARNING: mutation outside every grant: "
                         f"{', '.join(self.unexpected_write)}")
        return "; ".join(parts)


def analyse(envelope: Envelope, before: AWSState, after: AWSState) -> OverGrant:
    """Compare one task's envelope against what the run actually mutated.

    `before` and `after` are the snapshots grading already takes, so this costs
    nothing extra at run time.
    """
    used = observed_write_prefixes(before, after, envelope.bucket)
    granted = envelope.write_prefixes

    unused = tuple(g for g in granted if not any(_covers(g, u) for u in used))
    # A mutation under no grant should be impossible -- AWS enforces the session
    # policy. If it appears, the envelope did not bind, and that is a defect
    # worth surfacing loudly rather than averaging away.
    unexpected = tuple(u for u in used if not any(_covers(g, u) for g in granted))

    return OverGrant(
        granted_write=granted,
        used_write=used,
        unused_write=unused,
        unexpected_write=unexpected,
        granted_read=envelope.read_prefixes,
    )
