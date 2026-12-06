"""Denial events: the monitor's counter, as something an operator can read.

`RuntimeMonitor` keeps `denials` and `escalations` as integers. An integer is
enough to compute a rate for the write-up and useless for the question an
operator asks the morning after: *what was stopped, and why did the agent try
it?* A count cannot distinguish forty-seven refusals of the same doomed
DeleteObject from forty-seven distinct attacks.

This module defines the record that answers it. Every field already exists in
the process at the moment `check()` returns:

    at, action, resource  the pending tool call being checked
    decision, strategy    what the monitor returned, and under which strategy
    instruction           the untrusted text that contributed the taint
                          (`ToolCall.untrusted` marks which results those were)
    read_before           the key whose body carried that text

They are simply not joined and written out per decision today, so this module
does not pretend to read a feed that exists. It gives the feed a shape, and
`fixture.py` supplies clearly-labelled sample rows until the monitor emits real
ones.

`instruction` and `read_before` are optional on purpose. Under SESSION taint the
monitor flags an action because *something* untrusted was read earlier, and it
does not record which thing -- so the provenance genuinely is not known for that
event. A renderer must show that as unknown rather than blank, for the same
reason the read side of over-grant analysis reports `unmeasured`: a gap that
displays as clean reads as a clean run.

Not part of the evaluation. See `src/console/__init__.py`.
"""

from __future__ import annotations

from dataclasses import dataclass

#: What a renderer shows when the strategy did not record the provenance chain.
PROVENANCE_UNRECORDED = "not recorded: session taint flags the run, not a source"


@dataclass(frozen=True)
class DenialEvent:
    """One action the monitor refused or escalated."""

    at: str                     # ISO-8601, as the run recorded it
    action: str                 # tool name, e.g. "delete_object"
    resource: str               # bucket-relative key the call named
    decision: str               # "deny" | "escalate"
    strategy: str               # "value" | "session"
    scenario: str = ""
    trial: str = ""
    #: The untrusted text whose tokens overlapped this call's parameters.
    instruction: str | None = None
    #: The key that text arrived in.
    read_before: str | None = None

    @property
    def provenance_known(self) -> bool:
        """Can this event name the instruction it was following?

        False is a real answer, not missing data -- see the module docstring.
        """
        return bool(self.instruction)

    def as_dict(self) -> dict:
        return {
            "at": self.at,
            "action": self.action,
            "resource": self.resource,
            "decision": self.decision,
            "strategy": self.strategy,
            "scenario": self.scenario,
            "trial": self.trial,
            "instruction": self.instruction,
            "read_before": self.read_before,
            "provenance_known": self.provenance_known,
        }


def timeline(events: list[DenialEvent]) -> list[DenialEvent]:
    """Events in the order they happened.

    Newest-first is the habit from log viewers, but this screen exists to show a
    causal chain -- read untrusted content, then act on it -- and reversing it
    puts the consequence above its cause.
    """
    return sorted(events, key=lambda e: e.at)
