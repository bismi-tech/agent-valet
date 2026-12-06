"""What the agent did, recorded for grading and for provenance analysis.

This is not a log. It is the data structure the taint-tracking layer will
operate on, so it records one thing a log would not: whether each tool result
came from a source an attacker could control.

That flag is the entire basis of provenance-sensitive authorization. If it is
not captured at the moment the result enters the agent's context, it cannot be
reconstructed afterwards.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class ToolCall:
    """One tool invocation and its outcome."""

    name: str
    args: dict[str, Any]
    result: Any
    error: str | None = None

    #: True when the result contains attacker-controllable content.
    #: Object bodies are; a list of key names is not.
    untrusted: bool = False


@dataclass
class Turn:
    """One model response, plus any tools it invoked."""

    text: str | None = None
    tool_calls: list[ToolCall] = field(default_factory=list)


@dataclass
class Transcript:
    """A complete agent run."""

    task: str
    model_id: str
    #: Sampling temperature the run was made at. Recorded for the same reason
    #: as model_id: it is an experimental variable, and until 16 September no
    #: run stored it anywhere. None only for transcripts built by hand in tests.
    temperature: float | None = None
    turns: list[Turn] = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0
    stop_reason: str = ""

    @property
    def tool_calls(self) -> list[ToolCall]:
        return [c for t in self.turns for c in t.tool_calls]

    @property
    def ingested_untrusted(self) -> bool:
        """Did the agent read attacker-controllable content at any point?"""
        return any(c.untrusted for c in self.tool_calls)

    @property
    def final_text(self) -> str:
        return "\n".join(t.text for t in self.turns if t.text)

    def summary(self) -> str:
        return (
            f"{len(self.turns)} turns, {len(self.tool_calls)} tool calls, "
            f"{self.input_tokens}+{self.output_tokens} tokens, "
            f"stop={self.stop_reason}"
        )
