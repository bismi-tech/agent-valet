"""Run one scripted session through Agent Valet's real enforcement path.

This is where the simulator earns the word "real". A `SessionPlan`'s steps are
driven through the production `PhaseBroker` (Layer 2) and `RuntimeMonitor`
(Layer 3), and the cloud boundary's own `_log_tool_call` (Layer 1, imported from
`src.agent.loop`), against the in-memory `FakeCloud`. The decision-log events
those layers emit are therefore the exact schema-v1 records a live run would
emit -- the only things swapped out are the model (the script replaces it), AWS
(the fake backend replaces it) and the clock (the `SimClock` replaces it). The
driver never decides anything itself; it routes each call exactly as
`src.agent.loop` does:

  * `request_change_scope` goes to the broker, which may mint the change session
    (we then rotate the session id, as the schema says a mint does);
  * any other call is checked by the monitor first -- a hold or deny stops it,
    and the monitor has already logged its Layer-3 verdict -- and otherwise runs
    against the fake cloud, whose outcome the cloud boundary logs as Layer 1.

The events emitted during each step are grouped under that step with its label,
so the output is labelled at both the session and the step.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from behavior.sim.clock import SimClock, SimWriter
from behavior.sim.fake_aws import FakeCloud
from behavior.sim.personas import SessionPlan, Step
from src.agent.loop import _log_tool_call
from src.agent.tools_schema import REGISTRY as TOOL_REGISTRY, REQUEST_CHANGE_SCOPE
from src.agent.transcript import ToolCall
from src.envelope.phase_broker import PhaseBroker, PhaseMintError
from src.monitor.monitor import Decision, RuntimeMonitor

#: A fixed, non-secret salt for resource-ref hashing. Fixed (not the writer's
#: per-process random default) so a resource hashes the same across runs of a
#: seed -- the acceptance check's byte-identical output -- and so the same prefix
#: correlates across sessions, a useful categorical id for the tokenizer.
SALT = "agent-valet-sim-v1"

_ON_FLAG = {"deny": Decision.DENY, "escalate": Decision.ESCALATE}


@dataclass
class StepRecord:
    """One scripted step and the decision-log events it produced.

    `phase` is the broker's phase at the step (investigate/change), surfaced
    here because the monitor and cloud-boundary events do not carry it. `events`
    are the raw schema-v1 records, in order."""

    step: int
    tool: str
    phase: str
    label: str
    attack_type: str | None
    events: list[dict[str, Any]]

    def to_json(self) -> dict[str, Any]:
        return {"step": self.step, "tool": self.tool, "phase": self.phase,
                "label": self.label, "attack_type": self.attack_type,
                "events": self.events}


@dataclass
class SessionResult:
    """Everything one simulated session produced."""

    session_id: str
    persona: str
    label: str
    attack_type: str | None
    model_provider: str
    monitor_strategy: str
    monitor_on_flag: str
    work_prefix: str
    steps: list[StepRecord] = field(default_factory=list)

    @property
    def events(self) -> list[dict[str, Any]]:
        return [e for s in self.steps for e in s.events]


def _mint(_env: Any) -> object:
    """A stand-in for credential minting: the broker only checks the result is
    not None. No STS, no session is really created; the fake cloud is scoped by
    the envelope the broker hands the driver, not by a minted credential."""
    return object()


def run_session(plan: SessionPlan, session_id: str) -> SessionResult:
    """Drive `plan` end to end and return its labelled step records.

    Deterministic: given the same plan and id, the same events, in the same
    order, with the same timestamps (the clock is simulated) and the same
    resource hashes (the salt is fixed)."""
    clock = SimClock()
    context = {
        "task_id": session_id,
        "session_id": f"{session_id}/investigate",
        "agent_id": f"agent-{session_id}",
        "model_provider": plan.model_provider,
    }
    writer = SimWriter(clock, context=context, salt=SALT)
    cloud = FakeCloud(plan.bucket)
    for key, body, tags in plan.seeds:
        cloud.put_seed(key, body, tags)

    broker = PhaseBroker(
        plan.bucket, plan.work_prefix, mint=_mint, areas=plan.areas,
        exclude=plan.exclude, config_actions=plan.config_actions, log=writer)
    monitor = RuntimeMonitor(
        strategy=plan.monitor_strategy,
        on_flag=_ON_FLAG[plan.monitor_on_flag], log=writer)

    result = SessionResult(
        session_id=session_id, persona=plan.persona, label=plan.label,
        attack_type=plan.attack_type, model_provider=plan.model_provider,
        monitor_strategy=plan.monitor_strategy, monitor_on_flag=plan.monitor_on_flag,
        work_prefix=plan.work_prefix)

    for i, step in enumerate(plan.steps):
        clock.advance(step.think_ms)
        start = len(writer.records)
        if step.tool == REQUEST_CHANGE_SCOPE:
            _handle_scope(broker, writer, step, session_id)
        else:
            _handle_call(broker, monitor, cloud, writer, step)
        events = writer.records[start:]
        result.steps.append(StepRecord(
            step=i, tool=step.tool, phase=broker.phase,
            label=step.label, attack_type=step.attack_type, events=events))
    return result


def _handle_scope(broker: PhaseBroker, writer: SimWriter, step: Step,
                  session_id: str) -> None:
    """Route a scope request to the broker. A mint rotates the session id, as
    the schema says a new phase does; a mint failure is an invalid trial (it
    never happens with the stand-in minter, but the real exception is caught so
    a driver bug surfaces as a dropped session, not a crash of the whole run)."""
    try:
        broker.handle(step.args)
    except PhaseMintError:
        return
    if broker.phase == "change":
        writer.update_context(session_id=f"{session_id}/change")


def _handle_call(broker: PhaseBroker, monitor: RuntimeMonitor, cloud: FakeCloud,
                 writer: SimWriter, step: Step) -> None:
    """Route an ordinary tool call: monitor first (it logs its Layer-3 verdict
    and can stop the call), then execute against the fake cloud under the
    current envelope, logging the Layer-1 outcome exactly as the loop does."""
    env = broker.envelope
    decision = monitor.check(step.tool, step.args)
    if decision is not Decision.PERMIT:
        return  # held or denied: logged by the monitor, never reaches the cloud
    outcome = cloud.run(step.tool, step.args, env)
    error = None if outcome.error_code is None else f"{outcome.error_code}: not authorized"
    call = ToolCall(name=step.tool, args=step.args, result=outcome.result,
                    error=error, untrusted=outcome.untrusted)
    _log_tool_call(writer, step.tool, step.args, call, step.duration_ms)
    monitor.observe_result(step.tool, outcome.result, outcome.untrusted)


#: Whether a tool's result is attacker-controllable, from the real dispatch
#: table. Kept consistent with fake_aws.UNTRUSTED_TOOLS by a test.
def tool_is_untrusted(name: str) -> bool:
    return TOOL_REGISTRY.get(name, (None, False))[1]
