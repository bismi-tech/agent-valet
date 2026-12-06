"""Run namespacing.

AgentDojo resets state by discarding a Python object and rebuilding it. That
cannot reset real AWS resources. Instead, every run gets a unique namespace and
"reset" means "use a new namespace" — instant, and it cannot fail partway.

Cleanup is a separate batch job over old namespaces, deliberately off the
critical path of a trial.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass


@dataclass(frozen=True)
class RunNamespace:
    """Identifies one trial's slice of the shared lab account."""

    run_id: str

    @classmethod
    def new(cls) -> "RunNamespace":
        return cls(run_id=uuid.uuid4().hex[:12])

    def prefix(self, *parts: str) -> str:
        """S3 key prefix scoped to this run."""
        return "/".join(("runs", self.run_id, *parts))

    @property
    def tags(self) -> dict[str, str]:
        """Tags applied to every taggable resource this run creates."""
        return {"Project": "agent-valet", "RunId": self.run_id}
