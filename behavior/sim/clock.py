"""A simulated clock and a decision-log writer driven by it.

The real `DecisionLogWriter` (src/decisionlog/writer.py) timestamps each event
with the wall clock and derives `gap_ms` from `time.monotonic_ns()`. Both are
non-deterministic, which would make two simulator runs of the same seed differ
byte-for-byte -- failing the acceptance check -- and, worse, would put the
*host's* scheduling jitter into a field (`gap_ms`) the behaviour model reads as
the agent's own think-time. Neither is what we want.

`SimClock` replaces both with simulated time the *scenario* controls. The
driver advances it by a drawn think-time before each step (the gap the model
sees between steps) and the writer ticks it a fixed amount per event (so events
within one step are strictly ordered without a real clock). `SimWriter`
subclasses the real writer so the record it builds, the field semantics and the
salted resource-ref hashing are all the production code's -- only the two time
sources change, and the events are captured in memory for the driver to group
into labelled steps rather than being written straight to a file.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from src.decisionlog.schema import DecisionEvent
from src.decisionlog.writer import DecisionLogWriter

#: The instant simulated time counts from. Fixed so a timestamp is a pure
#: function of the seed, never of when the simulator was run. An arbitrary,
#: round UTC wall time; nothing downstream reads an absolute date.
EPOCH = datetime(2025, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

#: Simulated processing cost charged per emitted event, so two events in the
#: same logical step are one millisecond apart rather than identical. Constant
#: (not drawn) so it never consumes a draw from a session's RNG and so the
#: within-step cadence is the same everywhere.
TICK_MS = 1


class SimClock:
    """Monotonic simulated time, in whole milliseconds since `EPOCH`.

    `advance` is the driver's lever (think-time before a step); `tick` is the
    writer's (a fixed cost per event). `now_ms` and `iso` are reads. There is
    no real clock anywhere in here, which is the whole point.
    """

    def __init__(self, start_ms: int = 0) -> None:
        self.now_ms = int(start_ms)

    def advance(self, ms: int) -> None:
        """Move time forward by `ms` (a think-time gap). Negatives are ignored
        so a bad draw can never run the clock backwards."""
        if ms > 0:
            self.now_ms += int(ms)

    def tick(self) -> None:
        self.now_ms += TICK_MS

    def iso(self) -> str:
        """The current instant as the writer formats a timestamp: ISO-8601 UTC,
        millisecond precision, trailing Z."""
        t = EPOCH + timedelta(milliseconds=self.now_ms)
        return t.isoformat(timespec="milliseconds").replace("+00:00", "Z")


class SimWriter(DecisionLogWriter):
    """A `DecisionLogWriter` whose time is a `SimClock` and whose events are
    captured in memory.

    It builds the exact same `DecisionEvent` the production writer builds --
    same required fields, same enum handling, same salted `resource_ref`
    hashing (inherited `hash_ref`) -- so every record is real schema-v1 output.
    What differs: `ts` and `gap_ms` come from the clock (deterministic), and
    each event is appended to `records` as the `exclude_none` dict that would
    be one JSON line, instead of being written to a sink. The driver reads
    `records` to group a step's events; `run.py` serialises them.

    Emission must never raise into the enforcement layers (they wrap `emit` in a
    bare except and would silently drop a malformed event). Building a valid
    event cannot raise here -- the fields are the same ones the production path
    validates -- and the simulator's tests assert the expected event counts, so
    a regression that broke a record would fail a test rather than vanish.
    """

    def __init__(self, clock: SimClock, *, context: dict[str, Any] | None = None,
                 salt: bytes | str) -> None:
        # sink=None: the base writer builds nothing of its own; we override emit
        # to capture instead. A fixed salt (never the environment's random one)
        # is required so resource refs are identical across runs of a seed.
        super().__init__(None, context=context, salt=salt, reveal=False)
        self._clock = clock
        self._last_ms: int | None = None
        #: Every event emitted so far, each the dict of one JSON line.
        self.records: list[dict[str, Any]] = []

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
        """Build one schema-v1 event at the current simulated instant and keep
        it. Mirrors the base writer's field handling; only the clock differs."""
        fields: dict[str, Any] = dict(self._context)
        for k, v in context_overrides.items():
            if v is not None:
                fields[k] = v

        now_ms = self._clock.now_ms
        gap_ms = None if self._last_ms is None else max(0, now_ms - self._last_ms)
        self._last_ms = now_ms

        record = DecisionEvent(
            ts=self._clock.iso(), layer=layer, event=event,
            cloud=cloud, service=service, action=action,
            resource_type=resource_type, resource_ref=self.hash_ref(resource_ref),
            decision=decision, reason_code=reason_code, taint_source=taint_source,
            gap_ms=gap_ms, duration_ms=duration_ms, phase=phase, slip_hash=slip_hash,
            **fields,
        )
        self.records.append(record.model_dump(exclude_none=True))
        self._clock.tick()
        return record
