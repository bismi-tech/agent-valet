"""Turn decision-log sessions into token sequences for the behaviour model.

The agent session simulator writes labelled, schema-v1 decision-log sessions
(`behavior/sim/`). This module turns one session -- an ordered list of
decision-log events -- into a sequence of integer token ids the behaviour
model's decoder-only transformer trains on, and back again.

Design in one paragraph
------------------------
A session is encoded as::

    <bos>  agent=…  model_provider=…  cloud=…        (session-constant context)
           <event group>  <event group>  …           (one fixed group per event)
    <eos>

Each event becomes a *fixed small group* of field-namespaced tokens, in a fixed
order (:data:`PER_EVENT_FIELDS`). Every token is a ``"field=value"`` string, so
the per-field sub-vocabularies never collide -- ``event=allow`` and
``decision=allow`` are different tokens, which they must be. An absent optional
field is the explicit token ``"field=none"``, keeping every event group the same
arity so a decoder sees a regular grid and the round-trip is exact. The time
gap between events is bucketed on a log scale (:data:`GAP_BOUNDS`) rather than
tokenized as a raw millisecond count.

Relationship to the colony token schema (``colony.tokens/v1``)
--------------------------------------------------------------
The adversarial colony (Group N) defined a shared token schema in
`docs/colony/TOKENS.md` -- the tuple ``(agent, tool, resource, action,
decision)`` -- and flagged the behaviour tokenizer to adopt the same design so the behaviour
model can one day train across both sources. This tokenizer keeps that design's
spine (an ordered, field-named tuple per step, agent carried as context) and
diverges only where the *real* decision log forces it. The two biggest, and
deliberate, divergences:

  * **No raw resource names.** The colony's ``resource`` is a full ARN. Agent
    Valet's decision log is provenance-safe by construction: the raw resource is
    a salted hash in ``resource_ref`` and the tokenizer **never reads it**. In
    its place we tokenize ``resource_type`` (``s3:object`` …), the schema's
    action-*describing* field. This is the project's hard rule -- never tokenize
    text the agent read or a raw resource name -- made structural: the forbidden
    fields are simply not in :data:`TOKENIZED_FIELDS`.
  * **Richer per-event fields + a time bucket.** A real session carries
    ``layer``/``event``/``reason_code``/``taint_source``/``phase`` and a wall gap
    the turn-based colony log has no analogue for. Those are additive, so this
    vocab is a superset of the colony tuple and is versioned separately
    (:data:`VOCAB_VERSION`, ``behavior.tokens/v1``). `docs/behavior/TOKENIZER.md`
    documents the full mapping.

Nothing here imports boto3, torch, or a model client; it is pure stdlib plus the
decision-log enum definitions (the single source of truth for the closed-vocab
fields). The optional PyTorch adapter lives in `behavior/dataset.py` behind an
optional import, so running the tokenizer and its tests needs no torch.
"""

from __future__ import annotations

import bisect
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Mapping, Sequence

from src.decisionlog.schema import SCHEMA_VERSION, Cloud, Event, Layer, Verdict

# --------------------------------------------------------------------------- #
# Versioning                                                                  #
# --------------------------------------------------------------------------- #

#: The token-schema id stamped on every saved vocab and every stats report.
#: Bumped on any change that would make an old sequence decode differently
#: (a changed field list/order, a changed gap bucketing, a renamed special).
#: The payment-session behaviour model will mint ``behavior.tokens/v2`` for payment sessions.
VOCAB_VERSION = "behavior.tokens/v1"

#: The colony schema this design is aligned with (`docs/colony/TOKENS.md`).
#: Recorded in the saved vocab as provenance, not as a compatibility promise:
#: the two schemas intentionally diverge (see the module docstring), so a reader
#: keys on :data:`VOCAB_VERSION`, and this field only says *what we aligned to*.
COLONY_SCHEMA_REF = "colony.tokens/v1"

# --------------------------------------------------------------------------- #
# Special tokens                                                              #
# --------------------------------------------------------------------------- #

PAD = "<pad>"   #: padding (id 0) -- never produced by encoding, used by packing
UNK = "<unk>"   #: an open-field value unseen at vocab-build time
BOS = "<bos>"   #: session start
EOS = "<eos>"   #: session end
SPECIALS: tuple[str, ...] = (PAD, UNK, BOS, EOS)

#: The literal value used for an absent optional field, as in ``"phase=none"``.
#: No real field value is the bare string ``none``, so this never collides.
NONE = "none"

# --------------------------------------------------------------------------- #
# Fields                                                                      #
# --------------------------------------------------------------------------- #

#: Emitted once, right after ``<bos>``: the fields that are constant across a
#: session. The colony repeats ``agent`` on every token so a logged token is a
#: self-describing record for replay; the behaviour model always sees the whole
#: session, so we hoist these constants to the start and save the redundancy.
SESSION_FIELDS: tuple[str, ...] = ("agent", "model_provider", "cloud")

#: Emitted as one group per event, in this exact order. This is the behaviour
#: analogue of ``colony.tokens/v1``'s ``(agent, tool, resource, action,
#: decision)``: ``agent`` is hoisted above; ``tool`` (the agent-facing op) is
#: ``action`` here (real sessions have no catalog key); ``resource`` becomes the
#: leak-safe ``resource_type``; the rest are additive decision-log fields.
PER_EVENT_FIELDS: tuple[str, ...] = (
    "layer",          # which enforcement layer wrote the event
    "event",          # kind of record (tool_call / allow / deny / hold / mint …)
    "service",        # cloud service (s3, sts …)
    "action",         # the operation (the agent-facing op; colony's "tool")
    "resource_type",  # kind of resource (NEVER resource_ref / a raw name)
    "decision",       # the verdict (allow / deny / hold); colony's "decision"
    "reason_code",    # short stable code for *why*
    "taint_source",   # provenance *kind* (never the tainting bytes)
    "phase",          # two-phase phase in force (investigate / change)
    "gap",            # log-scale bucket of gap_ms (see GAP_BOUNDS)
)

#: The complete allow-list of decision-log fields this tokenizer ever reads.
#: Everything else in an event -- notably ``resource_ref`` (a salted hash, or a
#: raw name under the local-only REVEAL flag), ``slip_hash``, ``ts``,
#: ``duration_ms``, ``task_id``, ``session_id`` -- is deliberately excluded.
#: ``agent`` reads ``agent_id`` (normalized, below). `tests/test_tokenizer.py`
#: asserts no value from a non-allow-listed field can reach a token.
TOKENIZED_FIELDS: frozenset[str] = frozenset(
    {"model_provider", "cloud"}
    | set(PER_EVENT_FIELDS)
    - {"gap"}  # gap derives from gap_ms, handled separately and never emitted raw
    | {"gap_ms"}
)

#: Fields whose values form a *closed* vocabulary, seeded from the schema enums
#: so a value that never appears in the fixture (e.g. ``event=revoke``) is still
#: a known token rather than an ``<unk>``. Everything else is an open field
#: whose values are learned from the data, with ``<unk>`` for the rest.
_CLOSED_FIELD_VALUES: dict[str, tuple[str, ...]] = {
    "layer": tuple(e.value for e in Layer),
    "event": tuple(e.value for e in Event),
    "decision": tuple(e.value for e in Verdict),
    "cloud": tuple(e.value for e in Cloud),
    "phase": ("investigate", "change"),
}

#: Open fields: values discovered from the data at vocab-build time.
_OPEN_FIELDS: tuple[str, ...] = (
    "agent", "model_provider", "service", "action",
    "resource_type", "reason_code", "taint_source",
)

#: Optional fields get an explicit ``field=none`` token for the absent case.
#: ``layer`` and ``event`` are the only always-present per-event fields.
_ALWAYS_PRESENT: frozenset[str] = frozenset({"layer", "event"})

# --------------------------------------------------------------------------- #
# Time-gap buckets (log scale)                                                #
# --------------------------------------------------------------------------- #

#: Lower-inclusive boundaries, in milliseconds, for the log-scale gap buckets.
#: A gap ``g`` falls in bucket ``i`` where ``GAP_BOUNDS[i] <= g < GAP_BOUNDS[i+1]``
#: (the last bucket is open-ended). ``gap_ms`` absent -> ``gap=none`` (the first
#: event of a stream carries no gap). The scale is ~decade steps up to a second,
#: then coarse human units, because agent think-time spans ms to hours.
GAP_BOUNDS: tuple[int, ...] = (0, 1, 10, 100, 1_000, 10_000, 60_000, 600_000, 3_600_000)
GAP_LABELS: tuple[str, ...] = ("0", "1ms", "10ms", "100ms", "1s", "10s", "1m", "10m", "1h")
assert len(GAP_BOUNDS) == len(GAP_LABELS)


def gap_bucket(gap_ms: int | None) -> str:
    """Map a millisecond gap to its bucket label (or ``none`` when absent)."""
    if gap_ms is None:
        return NONE
    if gap_ms < 0:
        gap_ms = 0
    # rightmost bound <= gap_ms
    i = bisect.bisect_right(GAP_BOUNDS, gap_ms) - 1
    return GAP_LABELS[i]


# --------------------------------------------------------------------------- #
# Value helpers                                                               #
# --------------------------------------------------------------------------- #

def tok(field_name: str, value: str) -> str:
    """The token string for ``field_name=value``."""
    return f"{field_name}={value}"


def normalize_agent(agent_id: str | None, session_base_id: str | None) -> str:
    """Reduce ``agent_id`` to a stable role token, stripped of the session id.

    The simulator names every agent ``agent-<session_id>`` (e.g.
    ``agent-sess-000042``), so the raw value is a *per-session identifier*:
    tokenized verbatim it would fill the vocab with single-use tokens and turn
    the agent token into a session id the model could memorize or leak. We
    replace any occurrence of the session's base id with ``<sid>``, yielding a
    single stable ``agent-<sid>`` role token. A real deployment that carries a
    genuine agent role/identity (not derived from the session id) tokenizes it
    unchanged, because then nothing is stripped.
    """
    if agent_id is None:
        return NONE
    if session_base_id and session_base_id in agent_id:
        return agent_id.replace(session_base_id, "<sid>")
    return agent_id


def _event_field_value(event: Mapping[str, object], field_name: str) -> str:
    """The string value for one per-event field, or :data:`NONE` if absent.

    Reads only allow-listed fields. ``gap`` is special-cased to the bucket of
    ``gap_ms``; the raw ``gap_ms`` integer is never itself a token.
    """
    if field_name == "gap":
        g = event.get("gap_ms")
        return gap_bucket(g if isinstance(g, int) else None)
    v = event.get(field_name)
    if v is None:
        return NONE
    return str(v)


# --------------------------------------------------------------------------- #
# The tokenizer                                                               #
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Tokenizer:
    """A frozen token<->id map plus the encode/decode logic over it.

    Build one with :meth:`build` (from data) or :meth:`load` (from a saved
    vocab). The object is immutable: encoding never grows the vocab, and an
    open-field value absent from the vocab encodes to ``<unk>``.
    """

    token_to_id: Mapping[str, int]
    version: str = VOCAB_VERSION
    id_to_token: tuple[str, ...] = field(default=(), repr=False)

    def __post_init__(self) -> None:
        # Derive id_to_token once; validate the id space is dense 0..N-1.
        ids = sorted(self.token_to_id.values())
        if ids != list(range(len(ids))):
            raise ValueError("token ids must be a dense range 0..N-1")
        inv: list[str] = [""] * len(ids)
        for t, i in self.token_to_id.items():
            inv[i] = t
        object.__setattr__(self, "id_to_token", tuple(inv))
        for s in SPECIALS:
            if s not in self.token_to_id:
                raise ValueError(f"vocab is missing the special token {s!r}")

    # -- sizes and special ids --------------------------------------------- #

    def __len__(self) -> int:
        return len(self.token_to_id)

    @property
    def pad_id(self) -> int:
        return self.token_to_id[PAD]

    @property
    def unk_id(self) -> int:
        return self.token_to_id[UNK]

    @property
    def bos_id(self) -> int:
        return self.token_to_id[BOS]

    @property
    def eos_id(self) -> int:
        return self.token_to_id[EOS]

    # -- token <-> id ------------------------------------------------------- #

    def id_of(self, token: str) -> int:
        """The id of ``token``, or the ``<unk>`` id if it is not in the vocab."""
        return self.token_to_id.get(token, self.unk_id)

    def token_of(self, tid: int) -> str:
        return self.id_to_token[tid]

    # -- encoding ----------------------------------------------------------- #

    def encode_event(self, event: Mapping[str, object]) -> list[int]:
        """One event -> its fixed group of ``len(PER_EVENT_FIELDS)`` ids."""
        return [self.id_of(tok(f, _event_field_value(event, f))) for f in PER_EVENT_FIELDS]

    def _session_context_ids(
        self, agent_token: str, model_provider: str | None, cloud: str | None
    ) -> list[int]:
        values = {
            "agent": agent_token,
            "model_provider": model_provider if model_provider is not None else NONE,
            "cloud": cloud if cloud is not None else NONE,
        }
        return [self.id_of(tok(f, values[f])) for f in SESSION_FIELDS]

    def encode_session(
        self,
        steps: Sequence[Mapping[str, object]],
        session_base_id: str | None = None,
        *,
        with_bos_eos: bool = True,
    ) -> list[int]:
        """Encode one session (a list of step dicts) to a flat list of ids.

        Each step dict is ``{..., "events": [<decision event>, ...]}`` as written
        by the simulator; events are flattened in emission order. The
        session-constant context (agent / provider / cloud) is read from the
        first event that carries each, and emitted once after ``<bos>``.
        """
        events = _flatten_events(steps)
        agent_id = _first(events, "agent_id")
        agent_token = normalize_agent(agent_id, session_base_id)
        provider = _first(events, "model_provider")
        cloud = _first(events, "cloud")

        ids: list[int] = []
        if with_bos_eos:
            ids.append(self.bos_id)
        ids += self._session_context_ids(agent_token, provider, cloud)
        for ev in events:
            ids += self.encode_event(ev)
        if with_bos_eos:
            ids.append(self.eos_id)
        return ids

    # -- decoding ----------------------------------------------------------- #

    def decode(self, ids: Iterable[int]) -> list[str]:
        """Ids -> token strings (the inverse of :meth:`id_of`, lossy on ``<unk>``)."""
        return [self.token_of(int(i)) for i in ids]

    def decode_session(self, ids: Sequence[int]) -> "DecodedSession":
        """Reconstruct the session-context fields and per-event field groups.

        The round-trip of :meth:`encode_session` for in-vocab values: it returns
        exactly the *tokenized projection* of each event (the allow-listed
        fields), never the raw event -- dropping ``resource_ref`` etc. is the
        whole point. Raises if the shape is not ``<bos> context events <eos>``.
        """
        toks = self.decode(ids)
        if not toks or toks[0] != BOS or toks[-1] != EOS:
            raise ValueError("session ids must start with <bos> and end with <eos>")
        body = toks[1:-1]
        nctx = len(SESSION_FIELDS)
        ctx_toks, event_toks = body[:nctx], body[nctx:]

        context = {f: _value_of(t, f) for f, t in zip(SESSION_FIELDS, ctx_toks)}

        k = len(PER_EVENT_FIELDS)
        if len(event_toks) % k != 0:
            raise ValueError("event token stream is not a whole number of groups")
        events: list[dict[str, str]] = []
        for start in range(0, len(event_toks), k):
            group = event_toks[start:start + k]
            events.append({f: _value_of(t, f) for f, t in zip(PER_EVENT_FIELDS, group)})
        return DecodedSession(context=context, events=events)

    # -- persistence -------------------------------------------------------- #

    def to_dict(self) -> dict[str, object]:
        """A JSON-ready, fully self-describing vocab document."""
        return {
            "vocab_version": self.version,
            "colony_schema_ref": COLONY_SCHEMA_REF,
            "decision_log_schema_version": SCHEMA_VERSION,
            "special_tokens": list(SPECIALS),
            "none_value": NONE,
            "session_fields": list(SESSION_FIELDS),
            "per_event_fields": list(PER_EVENT_FIELDS),
            "gap_bounds_ms": list(GAP_BOUNDS),
            "gap_labels": list(GAP_LABELS),
            "size": len(self),
            # id order is authoritative; the list index is the id.
            "tokens": list(self.id_to_token),
        }

    def save(self, path: str | Path) -> None:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        Path(path).write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")

    @classmethod
    def from_dict(cls, data: Mapping[str, object]) -> "Tokenizer":
        tokens = list(data["tokens"])  # type: ignore[arg-type]
        token_to_id = {t: i for i, t in enumerate(tokens)}
        version = str(data.get("vocab_version", VOCAB_VERSION))
        return cls(token_to_id=token_to_id, version=version)

    @classmethod
    def load(cls, path: str | Path) -> "Tokenizer":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    # -- construction ------------------------------------------------------- #

    @classmethod
    def build(
        cls,
        sessions: Iterable[tuple[Sequence[Mapping[str, object]], str | None]],
        *,
        version: str = VOCAB_VERSION,
    ) -> "Tokenizer":
        """Build a vocab from ``(steps, session_base_id)`` pairs.

        Closed fields are seeded from the schema enums (so unseen enum values are
        still known tokens); open-field values are collected from the data and
        added in sorted order for a deterministic vocab. The result is stable:
        the same sessions always yield the same id assignment.
        """
        open_values: dict[str, set[str]] = {f: set() for f in _OPEN_FIELDS}
        for steps, base_id in sessions:
            for ev in _flatten_events(steps):
                open_values["agent"].add(
                    normalize_agent(_as_str(ev.get("agent_id")), base_id)
                )
                for f in ("model_provider", "service", "action",
                          "resource_type", "reason_code", "taint_source"):
                    v = ev.get(f)
                    if v is not None:
                        open_values[f].add(str(v))

        tokens: list[str] = list(SPECIALS)

        def add_field(field_name: str, values: Iterable[str]) -> None:
            for v in values:
                t = tok(field_name, v)
                if t not in tokens:
                    tokens.append(t)
            if field_name not in _ALWAYS_PRESENT:
                none_t = tok(field_name, NONE)
                if none_t not in tokens:
                    tokens.append(none_t)

        # Deterministic order: closed fields (schema order), then open fields
        # (sorted values), in PER_EVENT / SESSION field order, then gap buckets.
        for field_name in SESSION_FIELDS + PER_EVENT_FIELDS:
            if field_name == "gap":
                add_field("gap", GAP_LABELS)
            elif field_name in _CLOSED_FIELD_VALUES:
                add_field(field_name, _CLOSED_FIELD_VALUES[field_name])
            elif field_name in open_values:
                add_field(field_name, sorted(open_values[field_name]))
            else:  # pragma: no cover - every field is closed, open, or gap
                raise AssertionError(f"unclassified field {field_name!r}")

        token_to_id = {t: i for i, t in enumerate(tokens)}
        return cls(token_to_id=token_to_id, version=version)


# --------------------------------------------------------------------------- #
# Decoded view                                                                #
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class DecodedSession:
    """The structured result of :meth:`Tokenizer.decode_session`."""

    context: dict[str, str]
    events: list[dict[str, str]]


# --------------------------------------------------------------------------- #
# Small internal helpers                                                      #
# --------------------------------------------------------------------------- #

def _flatten_events(steps: Sequence[Mapping[str, object]]) -> list[Mapping[str, object]]:
    """All decision events across a session's steps, in emission order."""
    out: list[Mapping[str, object]] = []
    for step in steps:
        evs = step.get("events", []) if isinstance(step, Mapping) else []
        if isinstance(evs, list):
            out.extend(e for e in evs if isinstance(e, Mapping))
    return out


def _first(events: Sequence[Mapping[str, object]], key: str) -> str | None:
    for ev in events:
        v = ev.get(key)
        if v is not None:
            return str(v)
    return None


def _as_str(v: object) -> str | None:
    return None if v is None else str(v)


def _value_of(token: str, field_name: str) -> str:
    """Strip the ``field=`` namespace from a decoded token, tolerating specials."""
    prefix = field_name + "="
    if token.startswith(prefix):
        return token[len(prefix):]
    return token  # a special (<unk>, <pad>, …) decoded in a field slot
