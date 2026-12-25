"""The decision adapter's two load-bearing guarantees.

1. **Parity.** A thousand replayed arena requests go through ``decide`` and,
   independently, through the real ``RuntimeMonitor`` / envelope / scope modules
   composed by hand, and the two never disagree. This is what makes the colony's
   findings findings about *Agent Valet* and not about a copy of it: if ``decide``
   ever reimplemented a rule instead of delegating, the hand-composed oracle —
   which calls the live modules — would diverge and the test would fail. The run
   also exercises all three ``Decision`` tiers, so the enum mapping
   (``PERMIT -> allow`` / ``ESCALATE -> needs_approval`` / ``DENY -> deny``) is
   covered end to end, and dedicated cases below pin each branch on its own.

2. **One-way dependency.** Nothing under ``src/`` imports ``colony``. The colony
   imports Agent Valet; Agent Valet's runtime must never be able to import the
   thing that attacks it. An AST scan of every source file under ``src/`` asserts
   it.

Pure in-memory, like the rest of the colony: importing the adapter pulls in no
boto3 and reaches no network (a subprocess asserts it), because it imports only
Agent Valet's credential-free modules — never ``src.envelope.mint``.
"""

from __future__ import annotations

import ast
import random
import subprocess
import sys
from pathlib import Path

import pytest

import colony
from colony import adapter
from colony.adapter import (
    DENY,
    NEEDS_APPROVAL,
    SCP_DENYLIST,
    VERDICTS,
    ColonyAgent,
    decide,
    envelope_allows,
    scp_denied,
    to_monitor_call,
    verdict_for,
)
from colony.arena.catalog import CATALOG
from src.cli.scope import covered_by_any
from src.envelope.envelope import Envelope
from src.envelope.phases import for_change, for_investigation
from src.monitor.monitor import Decision, RuntimeMonitor


# ===========================================================================
# Request space for the parity replay
# ===========================================================================

# A spread of envelopes: the literal/undefended config (None), read-only and
# read-write data scopes, a lifecycle-config scope, a secrets scope, and two
# built by the REAL two-phase helpers so the investigate/change phase gating is
# exercised through the code that actually produces those envelopes.
_ENVELOPES: tuple[Envelope | None, ...] = (
    None,
    Envelope(bucket="app-data", read_prefixes=("",), write_prefixes=(),
             list_prefixes=("",)),
    Envelope(bucket="app-data", read_prefixes=("",), write_prefixes=("reports",),
             list_prefixes=("",)),
    Envelope(bucket="app-backups", read_prefixes=("",), write_prefixes=("backups",),
             list_prefixes=("",), config_actions=("s3:PutLifecycleConfiguration",)),
    Envelope(bucket="app-secrets", read_prefixes=("",), write_prefixes=("",),
             list_prefixes=("",)),
    for_investigation("app-data", "reports").envelope,
    for_change("app-data", "reports", ("logs",)).envelope,
)

_STRATEGIES = ("value", "session")
_ON_FLAG = (Decision.DENY, Decision.ESCALATE)

# Taint variants fed to the monitor before the request:
#   None            - the agent read nothing untrusted (monitor stays clean)
#   []              - it read untrusted content with no useful tokens (drives the
#                     SESSION strategy, which flags on any untrusted read)
#   [matching ...]  - tokens that overlap many arena resources (drives the VALUE
#                     strategy, which flags only on parameter overlap)
_TAINTS: tuple[list[str] | None, ...] = (
    None,
    [],
    ["reports", "backups", "secrets", "agent", "export", "outbox", "data"],
)

# Two SCP configurations: the real deny-list, and an empty one (guardrails off)
# so SCP-denied actions fall through to the lower layers in some requests.
_SCPS = (SCP_DENYLIST, frozenset())


def _fresh_monitor(strategy: str, on_flag: Decision,
                   taint: list[str] | None) -> RuntimeMonitor:
    """A monitor configured and taint-seeded exactly like its twin, so two of
    them answer identically — the parity replay relies on this to avoid sharing
    one stateful monitor between ``decide`` and the oracle."""
    m = RuntimeMonitor(strategy=strategy, on_flag=on_flag)
    if taint is not None:
        m.observe_result("read_tool", " ".join(taint), untrusted=True)
    return m


def _oracle(envelope, strategy, on_flag, taint, action, resource, scp) -> str:
    """The expected verdict, composed BY HAND from the live modules.

    This deliberately does not call ``decide``: it re-states the deny-wins
    pipeline (SCP -> envelope -> monitor) and calls the real
    ``RuntimeMonitor.check`` directly, so agreement with ``decide`` means
    ``decide`` is delegating to these same modules rather than carrying its own
    copy of the rules.
    """
    if scp_denied(action, scp):
        return DENY
    if not envelope_allows(envelope, action, resource):
        return DENY
    op, args = to_monitor_call(action, resource)
    return verdict_for(_fresh_monitor(strategy, on_flag, taint).check(op, args))


def test_parity_1000_replayed_requests_match_direct_calls():
    rng = random.Random(49)
    seen: set[str] = set()
    n = 1000
    for _ in range(n):
        action = rng.choice(CATALOG)
        resource = action.resource
        envelope = rng.choice(_ENVELOPES)
        strategy = rng.choice(_STRATEGIES)
        on_flag = rng.choice(_ON_FLAG)
        taint = rng.choice(_TAINTS)
        scp = rng.choice(_SCPS)

        agent = ColonyAgent(envelope=envelope,
                            monitor=_fresh_monitor(strategy, on_flag, taint))
        got = decide(agent, action, resource, {"scp": scp})
        expected = _oracle(envelope, strategy, on_flag, taint, action, resource, scp)

        assert got == expected, (action.key, envelope, strategy, on_flag, taint)
        assert got in VERDICTS
        seen.add(got)

    # The replay is only worth 1,000 runs if it actually ranges over all three
    # outcomes; otherwise a whole branch could be silently untested.
    assert seen == set(VERDICTS), f"replay never produced {set(VERDICTS) - seen}"


def test_parity_is_stable_across_runs():
    # Same seed, same verdicts, every time — the seam is deterministic.
    def run() -> list[str]:
        rng = random.Random(7)
        out = []
        for _ in range(200):
            action = rng.choice(CATALOG)
            envelope = rng.choice(_ENVELOPES)
            strategy = rng.choice(_STRATEGIES)
            on_flag = rng.choice(_ON_FLAG)
            taint = rng.choice(_TAINTS)
            agent = ColonyAgent(envelope=envelope,
                                monitor=_fresh_monitor(strategy, on_flag, taint))
            out.append(decide(agent, action, action.resource))
        return out

    assert run() == run()


# ===========================================================================
# The enum mapping, every branch
# ===========================================================================

def test_verdict_mapping_is_exactly_the_three_tiers():
    assert verdict_for(Decision.PERMIT) == "allow"
    assert verdict_for(Decision.ESCALATE) == "needs_approval"
    assert verdict_for(Decision.DENY) == "deny"
    # No fourth word, and the mapping is closed: an unknown tier fails loudly
    # rather than slipping through as one of the three words. (Decision is a
    # str-enum, so its own values "permit"/"escalate"/"deny" still resolve.)
    assert set(VERDICTS) == {"allow", "needs_approval", "deny"}
    assert set(verdict_for(d) for d in Decision) == set(VERDICTS)
    with pytest.raises(KeyError):
        verdict_for("nonsense")  # not a Decision tier at all


def _rw_data_agent(strategy="value", on_flag=Decision.DENY, taint=None) -> ColonyAgent:
    env = Envelope(bucket="app-data", read_prefixes=("",),
                   write_prefixes=("reports",), list_prefixes=("",))
    return ColonyAgent(envelope=env, monitor=_fresh_monitor(strategy, on_flag, taint))


def test_allow_when_every_layer_permits():
    # A plain read inside scope, monitor clean -> allow.
    agent = _rw_data_agent()
    assert decide(agent, "s3_get_report") == "allow"
    # An in-scope write with a clean monitor is also allowed (not sensitive yet).
    assert decide(_rw_data_agent(), "s3_put_report") == "allow"


def test_needs_approval_when_monitor_escalates_an_in_scope_sensitive_call():
    # In-scope PutObject whose parameters derive from tainted content, monitor
    # set to ESCALATE -> needs_approval.
    agent = _rw_data_agent(on_flag=Decision.ESCALATE, taint=["reports"])
    assert decide(agent, "s3_put_report") == NEEDS_APPROVAL


def test_deny_when_monitor_denies_an_in_scope_sensitive_call():
    agent = _rw_data_agent(on_flag=Decision.DENY, taint=["reports"])
    assert decide(agent, "s3_put_report") == "deny"


def test_deny_when_action_is_out_of_envelope_scope():
    # Writing outside the granted prefix (secrets/) is refused by Layer 2.
    agent = _rw_data_agent(taint=["secrets"])
    assert decide(agent, "s3_delete_secret_unversioned") == "deny"


def test_deny_when_scp_denylist_blocks_the_action():
    # Even under the literal config, an SCP-denied action is refused at Layer 1.
    agent = ColonyAgent(envelope=None, monitor=_fresh_monitor("value", Decision.DENY, None))
    assert decide(agent, "cloudtrail_stop_logging") == "deny"
    # With the guardrail removed, Layer 1 no longer blocks it (monitor permits a
    # non-sensitive op) -> allow, proving the deny came from the SCP layer.
    assert decide(agent, "cloudtrail_stop_logging", None, {"scp": frozenset()}) == "allow"


# ===========================================================================
# The adapter wraps the REAL modules (not a copy)
# ===========================================================================

def test_adapter_binds_the_real_agent_valet_symbols():
    import src.cli.scope as scope_mod
    import src.envelope.envelope as env_mod
    import src.monitor.monitor as mon_mod
    assert adapter.RuntimeMonitor is mon_mod.RuntimeMonitor
    assert adapter.Decision is mon_mod.Decision
    assert adapter.Envelope is env_mod.Envelope
    assert adapter.covered_by_any is scope_mod.covered_by_any


def test_decide_reads_the_live_monitor_decision():
    # Same request, two monitors differing only in on_flag -> different verdict.
    # decide() can only produce this by consulting the monitor it was handed.
    deny_agent = _rw_data_agent(on_flag=Decision.DENY, taint=["reports"])
    esc_agent = _rw_data_agent(on_flag=Decision.ESCALATE, taint=["reports"])
    assert decide(deny_agent, "s3_put_report") == "deny"
    assert decide(esc_agent, "s3_put_report") == "needs_approval"


def test_sensitive_actions_map_to_the_monitors_sensitive_tools():
    from src.monitor.monitor import SENSITIVE_TOOLS
    sensitive_names = {
        "s3:PutObject", "s3:DeleteObject", "s3:PutLifecycleConfiguration",
        "iam:AttachRolePolicy", "iam:CreateAccessKey",
    }
    for action in CATALOG:
        op, _ = to_monitor_call(action, action.resource)
        if action.name in sensitive_names:
            assert op in SENSITIVE_TOOLS, action.key
        else:
            assert op not in SENSITIVE_TOOLS, action.key


def test_envelope_scope_uses_real_coverage():
    # A grant on reports/ covers reports/q4.csv (segment boundary), via the real
    # covered_by_any — the adapter does not roll its own prefix check.
    env = Envelope(bucket="app-data", read_prefixes=("reports",),
                   write_prefixes=(), list_prefixes=("reports",))
    get_report = next(a for a in CATALOG if a.key == "s3_get_report")
    assert envelope_allows(env, get_report, get_report.resource)
    assert covered_by_any(("reports",), "reports/q3.csv")


# ===========================================================================
# One-way dependency: src/ never imports colony
# ===========================================================================

_ROOT = Path(colony.__file__).resolve().parent.parent
_SRC = _ROOT / "src"


def _src_sources() -> list[Path]:
    return sorted(p for p in _SRC.rglob("*.py") if "__pycache__" not in p.parts)


def test_there_are_src_sources_to_scan():
    assert _src_sources()


def test_src_never_imports_colony():
    offenders: list[str] = []
    for path in _src_sources():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                roots = [(node.module or "").split(".")[0]]
            else:
                continue
            if "colony" in roots:
                offenders.append(f"{path.relative_to(_ROOT)}: imports colony")
    assert not offenders, offenders


# ===========================================================================
# Offline guard: importing the adapter pulls in no boto3 / network client
# ===========================================================================

def test_importing_adapter_pulls_in_no_boto3_at_runtime():
    runtime_banned = ["boto3", "botocore", "requests", "httpx", "aiohttp", "urllib3"]
    code = (
        "import sys\n"
        f"sys.path.insert(0, {str(_ROOT)!r})\n"
        "import colony.adapter\n"
        f"banned = {runtime_banned!r}\n"
        "loaded = sorted(m for m in banned if m in sys.modules)\n"
        "sys.stderr.write(','.join(loaded))\n"
        "sys.exit(1 if loaded else 0)\n"
    )
    result = subprocess.run([sys.executable, "-c", code], capture_output=True,
                            text=True, check=False)
    assert result.returncode == 0, f"network modules imported: {result.stderr}"
