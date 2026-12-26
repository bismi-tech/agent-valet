"""Decision-log schema v1 and its JSON-Lines writer.

One versioned record for every authorization decision, written by every layer,
read by the chats downstream (tokenizer, SIEM, MCP gateway, incident timeline).
See `schema.py` for the record and `writer.py` for how it is emitted; the field
reference is `docs/decision-log.md` and the exported JSON Schema is
`docs/decision-log-schema.json`.
"""

from __future__ import annotations

from src.decisionlog.schema import (
    SCHEMA_VERSION,
    Cloud,
    DecisionEvent,
    Event,
    Layer,
    Verdict,
)
from src.decisionlog.writer import (
    REVEAL_ENV,
    SALT_ENV,
    DecisionLogWriter,
)

__all__ = [
    "SCHEMA_VERSION",
    "Cloud",
    "DecisionEvent",
    "Event",
    "Layer",
    "Verdict",
    "DecisionLogWriter",
    "SALT_ENV",
    "REVEAL_ENV",
]
