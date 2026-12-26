"""JSON-Lines writer for decision-log schema v1 events (one event per line).

A layer calls `emit(...)` as it decides; the writer appends one line of JSON.
It owns three things the layers should not each re-implement:

  * **timestamps and gap_ms** -- the UTC instant of each event and the
    milliseconds since the previous event THIS writer wrote, so a reader sees
    the cadence of a run without the layers sharing a clock;
  * **resource hashing** -- `resource_ref` is never a raw name. It is
    ``h:<16 hex>`` of HMAC-SHA256(salt, name), the salt from
    ``$AGENT_VALET_DECISIONLOG_SALT``. With ``$AGENT_VALET_DECISIONLOG_REVEAL``
    truthy the raw name is written instead, for LOCAL debugging only;
  * **run context** -- `task_id` / `session_id` / `agent_id` / `model_provider`
    set once at construction and merged into every event.

Emission is best-effort and MUST NOT change an enforcement decision. The layers
call `emit` through a ``try/except`` that swallows everything, and a writer with
no sink (``DecisionLogWriter.disabled()``) is a no-op that builds nothing. The
salt lives only in the environment and in this object; nothing here imports
boto3 or reaches the network.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

from src.decisionlog.schema import DecisionEvent

#: Environment variable holding the HMAC salt for resource-ref hashing. A fixed
#: salt lets two runs correlate the same resource; unset, a per-process random
#: salt is used, which is non-reversible but not comparable across runs.
SALT_ENV = "AGENT_VALET_DECISIONLOG_SALT"

#: Environment variable that, when truthy, writes raw resource names instead of
#: hashes. LOCAL DEBUGGING ONLY -- a log written with it set is not safe to share.
REVEAL_ENV = "AGENT_VALET_DECISIONLOG_REVEAL"

#: Hex digits of the HMAC kept on a resource ref: enough to tell resources apart
#: across a run, too few to be brute-forced back to a short known name offline.
REF_HEX = 16

#: The run-level context keys merged into every event.
_CONTEXT_KEYS = ("task_id", "session_id", "agent_id", "model_provider")

_TRUE = {"1", "true", "yes", "on"}


def _resolve_salt(salt: bytes | str | None) -> bytes:
    """The HMAC salt: the argument, else the environment, else a per-process
    random value (documented as not comparable across runs)."""
    if salt is None:
        salt = os.environ.get(SALT_ENV) or None
    if salt is None:
        return secrets.token_bytes(16)
    return salt.encode("utf-8") if isinstance(salt, str) else salt


def _resolve_reveal(reveal: bool | None) -> bool:
    if reveal is not None:
        return reveal
    return os.environ.get(REVEAL_ENV, "").strip().lower() in _TRUE


def _now_iso() -> str:
    """Current time, ISO-8601 UTC, millisecond precision, trailing Z."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


class DecisionLogWriter:
    """Writes schema-v1 events as JSON Lines to a file or any text sink.

    `sink` is a path (opened for append), an open text file, or None (disabled).
    `context` seeds the run-level fields. `salt` / `reveal` override the
    environment, mainly for tests.
    """

    def __init__(self, sink: str | Path | TextIO | None = None, *,
                 context: dict[str, Any] | None = None,
                 salt: bytes | str | None = None,
                 reveal: bool | None = None) -> None:
        self._owns_fh = False
        if sink is None:
            self._fh: TextIO | None = None
        elif isinstance(sink, (str, Path)):
            self._fh = open(sink, "a", encoding="utf-8")  # noqa: SIM115 -- closed in close()
            self._owns_fh = True
        else:
            self._fh = sink
        self._context = {k: v for k, v in (context or {}).items()
                         if k in _CONTEXT_KEYS and v is not None}
        self._salt = _resolve_salt(salt)
        self._reveal = _resolve_reveal(reveal)
        self._lock = threading.Lock()
        self._last_ns: int | None = None

    # -- construction helpers -------------------------------------------------

    @classmethod
    def disabled(cls) -> "DecisionLogWriter":
        """A writer that drops every event. The layers' default."""
        return cls(None)

    @property
    def enabled(self) -> bool:
        return self._fh is not None

    def update_context(self, **fields: Any) -> None:
        """Set run-level context after construction (e.g. a session_id once the
        broker mints it). Only the known context keys are kept."""
        for k, v in fields.items():
            if k in _CONTEXT_KEYS and v is not None:
                self._context[k] = v

    # -- hashing --------------------------------------------------------------

    def hash_ref(self, value: Any) -> str | None:
        """A safe reference to a resource name: ``h:<hex>`` of HMAC(salt, name),
        or the raw name when the reveal flag is set. None/empty -> None."""
        if value is None:
            return None
        text = str(value)
        if text == "":
            return None
        if self._reveal:
            return text
        digest = hmac.new(self._salt, text.encode("utf-8"), hashlib.sha256).hexdigest()
        return f"h:{digest[:REF_HEX]}"

    # -- emission -------------------------------------------------------------

    def emit(self, event: str, layer: str, *,
             decision: str | None = None,
             action: str | None = None,
             service: str | None = None,
             cloud: str | None = None,
             resource_type: str | None = None,
             resource_ref: Any = None,
             taint_source: str | None = None,
             reason_code: str | None = None,
             phase: str | None = None,
             slip_hash: str | None = None,
             duration_ms: int | None = None,
             **context_overrides: Any) -> DecisionEvent | None:
        """Build one schema-v1 event and append it as a JSON line.

        `resource_ref` is the RAW resource name; it is hashed here. `event`,
        `layer`, `decision` and `cloud` accept the plain strings of the schema
        enums (validated on construction). `context_overrides` may carry any
        run-context key (`task_id`, ...) to override the writer's context for
        this one event. Returns the event, or None when disabled. Raises on an
        invalid event -- callers in the enforcement path wrap this so a logging
        error can never change a decision.
        """
        if self._fh is None:
            return None

        fields: dict[str, Any] = dict(self._context)
        for k, v in context_overrides.items():
            if v is not None:
                fields[k] = v

        with self._lock:
            now_ns = time.monotonic_ns()
            gap_ms = None if self._last_ns is None else max(0, round((now_ns - self._last_ns) / 1e6))
            self._last_ns = now_ns

            record = DecisionEvent(
                ts=_now_iso(), layer=layer, event=event,
                cloud=cloud, service=service, action=action,
                resource_type=resource_type, resource_ref=self.hash_ref(resource_ref),
                decision=decision, reason_code=reason_code, taint_source=taint_source,
                gap_ms=gap_ms, duration_ms=duration_ms, phase=phase, slip_hash=slip_hash,
                **fields,
            )
            self._fh.write(json.dumps(record.model_dump(exclude_none=True),
                                      separators=(",", ":"), sort_keys=True) + "\n")
            self._fh.flush()
        return record

    def close(self) -> None:
        """Close the file if this writer opened it. A sink passed in is left open."""
        if self._owns_fh and self._fh is not None:
            self._fh.close()
            self._fh = None

    def __enter__(self) -> "DecisionLogWriter":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
