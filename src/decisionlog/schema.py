"""Decision-log schema v1: one JSON object per authorization decision.

Agent Valet decides, deterministically and at three layers, whether an agent
holding cloud credentials may take an action. This module defines the single,
versioned record those decisions are written as, so every later reader parses
one shape instead of each layer's own:

    chats 08, 09  behaviour-model tokenizer   read every field as features
    chat 24       SIEM shipper                maps fields to ECS and ships them
    chat 26       MCP gateway                 emits the same record at the edge
    chat 39       incident timeline           orders events by `ts`/`gap_ms`

`docs/decision-log.md` is the field reference and names which of those chats
reads each field. The exported JSON Schema (`docs/decision-log-schema.json`) is
generated from this model.

Three properties are deliberate:

  * **Provenance-safe.** No text the agent READ is ever a field. `resource_ref`
    is a salted hash (see writer.py) and `taint_source` is a short provenance
    reference/kind, never the untrusted bytes that tainted a value.
    `tests/test_decisionlog_schema.py` asserts no planted text reaches an event.
  * **Mostly optional.** Only the four fields that pin a record are required
    (`schema_version`, `ts`, `layer`, `event`). No single layer fills them all:
    the broker has no taint, the monitor has no mint, the cloud boundary has no
    phase. A reader keys on `layer` + `event` and reads the fields that apply.
  * **Versioned.** `schema_version` is "1". New fields may be ADDED under "1"
    (an older reader ignores what it does not know); `schema_version` is bumped
    only on a breaking change -- a removed or re-typed field -- as the handoff
    to the reader chats requires.

Pydantic (v2) validates on construction, so a malformed event fails at the
writer rather than three chats downstream. Nothing here imports boto3.
"""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, ConfigDict, Field

#: The one schema version this module writes. Bump ONLY on a breaking change.
SCHEMA_VERSION = "1"


class Layer(str, Enum):
    """Which enforcement layer wrote the event.

    The three numeric layers are Agent Valet's architecture (README): Layer 1 is
    the cloud-side guardrail (organization SCPs, and IAM as the final arbiter of
    an executed call); Layer 2 is the session-policy envelope, including minting
    and the kill switch; Layer 3 is the deterministic runtime watchdog. `broker`
    is the two-phase phase broker, a Layer-2 control given its own value because
    the tokenizer treats a scope request differently from a mint. `behavior` is
    the behaviour model, which only ever holds or denies (chats 08, 09); it
    writes no events here yet but is named so readers can switch on it.
    """

    CLOUD = "1"
    ENVELOPE = "2"
    MONITOR = "3"
    BROKER = "broker"
    BEHAVIOR = "behavior"


class Event(str, Enum):
    """What kind of record this is.

    `tool_call` is the agent's actual action against the cloud, with its
    outcome; `mint`, `phase_change` and `revoke` are Layer-2 lifecycle events;
    `allow`, `deny` and `hold` are a layer's verdict on a single action (the
    monitor and the broker). An `allow`/`deny`/`hold` event always carries a
    matching `decision`; the lifecycle events leave `decision` empty.
    """

    TOOL_CALL = "tool_call"
    MINT = "mint"
    PHASE_CHANGE = "phase_change"
    REVOKE = "revoke"
    ALLOW = "allow"
    DENY = "deny"
    HOLD = "hold"


class Cloud(str, Enum):
    """The cloud the action targets. Only AWS is exercised today; the others are
    named so the MCP gateway (chat 26) and later providers reuse the field."""

    AWS = "aws"
    AZURE = "azure"
    GCP = "gcp"
    K8S = "k8s"


class Verdict(str, Enum):
    """A layer's decision on one action. `hold` is "needs human approval" (the
    monitor's escalate, the behaviour model's hold): the call did not run and
    no approver was present."""

    ALLOW = "allow"
    DENY = "deny"
    HOLD = "hold"


class DecisionEvent(BaseModel):
    """One decision-log record, schema v1. Immutable once built.

    `extra="forbid"` rejects an unknown field at construction so a typo in a
    layer surfaces at the writer, not in a downstream chat. `use_enum_values`
    stores the plain string of each enum, so `model_dump()` is already
    JSON-ready and a consumer never has to know these enum classes.
    """

    model_config = ConfigDict(extra="forbid", use_enum_values=True, frozen=True)

    # -- the four fields that pin every record --------------------------------
    schema_version: str = Field(
        default=SCHEMA_VERSION,
        description="Schema version of this record. Always \"1\" for now; bumped "
                    "only on a breaking change.")
    ts: str = Field(
        description="Event time, ISO-8601 UTC with a trailing Z, millisecond "
                    "precision. The writer fills it; the incident timeline "
                    "(chat 39) orders on it.")
    layer: Layer = Field(description="The enforcement layer that wrote the event.")
    event: Event = Field(description="The kind of record (see Event).")

    # -- run identity (constant across a run; set from writer context) --------
    task_id: str | None = Field(
        default=None, description="The task/trial this run serves. Groups a run's events.")
    session_id: str | None = Field(
        default=None, description="The agent session (one minted credential set). "
                                  "Changes when the broker mints a new phase.")
    agent_id: str | None = Field(
        default=None, description="Stable id of the agent identity holding the credentials.")
    model_provider: str | None = Field(
        default=None, description="The model provider behind the agent, e.g. "
                                  "\"aws-bedrock\". A feature for the tokenizer (chats 08, 09).")

    # -- the action ------------------------------------------------------------
    cloud: Cloud | None = Field(
        default=None, description="The cloud the action targets.")
    service: str | None = Field(
        default=None, description="The cloud service, e.g. \"s3\", \"iam\", \"sts\".")
    action: str | None = Field(
        default=None, description="The operation, e.g. \"put_object\", \"attach_role_policy\".")
    resource_type: str | None = Field(
        default=None, description="The kind of resource, e.g. \"s3:object\", \"iam:role\".")
    resource_ref: str | None = Field(
        default=None, description="A reference to the resource, HASHED or redacted by the "
                                  "writer. NEVER a raw name or any text the agent read.")

    # -- the decision ----------------------------------------------------------
    decision: Verdict | None = Field(
        default=None, description="The verdict on the action, for allow/deny/hold events and "
                                  "for a tool_call's outcome. Empty on lifecycle events.")
    reason_code: str | None = Field(
        default=None, description="A short, stable code for WHY, e.g. \"value_taint\", "
                                  "\"out_of_scope\", \"AccessDenied\". Not free text.")
    taint_source: str | None = Field(
        default=None, description="Provenance reference/kind when a verdict turned on taint, "
                                  "e.g. \"untrusted_read\". An object reference, never raw text.")

    # -- timing and state ------------------------------------------------------
    gap_ms: int | None = Field(
        default=None, description="Milliseconds since the previous event in this log stream. "
                                  "Empty on the first event. Set by the writer.")
    duration_ms: int | None = Field(
        default=None, description="Wall-clock duration of the action, for tool_call events.")
    phase: str | None = Field(
        default=None, description="The two-phase phase in force: \"investigate\" or \"change\".")
    slip_hash: str | None = Field(
        default=None, description="A stable hash of the authorization slip (the minted "
                                  "envelope / grant) in force, to correlate events to a grant "
                                  "without revealing its contents.")
