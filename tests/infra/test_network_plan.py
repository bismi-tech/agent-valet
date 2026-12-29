"""Offline guardrail for the infra/network VPC plan.

Parses a `terraform show -json` plan and asserts the two network-hardening
invariants from Chat 22:

  1. No security group allows 0.0.0.0/0 (or ::/0) INGRESS.
  2. VPC Flow Logs are on.

There are no AWS credentials in CI, so a `terraform plan` can't run here. The
test runs against a committed, hand-authored sample (``sample_network_plan.json``)
shaped exactly like the real plan JSON. To check the invariants against the
real infrastructure, regenerate the sample from a live plan::

    cd infra/network
    terraform plan -out=tfplan
    terraform show -json tfplan > ../../tests/infra/sample_network_plan.json
    # then scrub any account IDs / ARNs before committing

The checker handles the three ways a security group ingress shows up in plan
JSON: an inline ``ingress`` block on ``aws_security_group``, a standalone
``aws_vpc_security_group_ingress_rule`` (the current form in sg.tf), and the
legacy ``aws_security_group_rule`` with ``type = "ingress"``.
"""

import json
from pathlib import Path

import pytest

SAMPLE_PLAN = Path(__file__).with_name("sample_network_plan.json")

OPEN_V4 = "0.0.0.0/0"
OPEN_V6 = "::/0"


def _iter_resources(plan):
    """Yield every managed resource in the plan, recursing into child modules."""
    pv = plan.get("planned_values", {})

    def walk(module):
        for res in module.get("resources", []):
            yield res
        for child in module.get("child_modules", []):
            yield from walk(child)

    yield from walk(pv.get("root_module", {}))


def open_ingress_offenders(plan):
    """Return the addresses of security-group ingress that is open to the world."""
    offenders = []
    for res in _iter_resources(plan):
        rtype = res.get("type")
        values = res.get("values", {}) or {}
        addr = res.get("address", "<unknown>")

        if rtype == "aws_security_group":
            for block in values.get("ingress", []) or []:
                if OPEN_V4 in (block.get("cidr_blocks") or []):
                    offenders.append(addr)
                if OPEN_V6 in (block.get("ipv6_cidr_blocks") or []):
                    offenders.append(addr)

        elif rtype == "aws_vpc_security_group_ingress_rule":
            if values.get("cidr_ipv4") == OPEN_V4 or values.get("cidr_ipv6") == OPEN_V6:
                offenders.append(addr)

        elif rtype == "aws_security_group_rule" and values.get("type") == "ingress":
            if OPEN_V4 in (values.get("cidr_blocks") or []):
                offenders.append(addr)
            if OPEN_V6 in (values.get("ipv6_cidr_blocks") or []):
                offenders.append(addr)

    return offenders


def has_flow_logs(plan):
    """True if the plan creates at least one VPC flow log."""
    return any(res.get("type") == "aws_flow_log" for res in _iter_resources(plan))


@pytest.fixture(scope="module")
def sample_plan():
    assert SAMPLE_PLAN.exists(), f"missing sample plan: {SAMPLE_PLAN}"
    return json.loads(SAMPLE_PLAN.read_text())


# --- the invariants, against the representative sample --------------------


def test_no_security_group_allows_world_ingress(sample_plan):
    offenders = open_ingress_offenders(sample_plan)
    assert offenders == [], f"security groups open 0.0.0.0/0 ingress: {offenders}"


def test_flow_logs_are_on(sample_plan):
    assert has_flow_logs(sample_plan), "no aws_flow_log in the plan"


def test_sample_is_representative(sample_plan):
    """Guard against an empty/degenerate sample that would pass vacuously."""
    types = {res.get("type") for res in _iter_resources(sample_plan)}
    assert "aws_security_group" in types
    assert "aws_vpc_security_group_ingress_rule" in types
    assert "aws_vpc_endpoint" in types
    # There is at least one real ingress rule to actually check.
    ingress = [
        r for r in _iter_resources(sample_plan)
        if r.get("type") == "aws_vpc_security_group_ingress_rule"
    ]
    assert ingress, "sample has no ingress rules to validate"


# --- the checker itself is not vacuous: it flags bad plans ----------------


def test_detects_open_standalone_ingress_rule():
    bad = {
        "planned_values": {"root_module": {"resources": [
            {
                "address": "aws_vpc_security_group_ingress_rule.wide_open",
                "type": "aws_vpc_security_group_ingress_rule",
                "values": {"cidr_ipv4": OPEN_V4, "from_port": 22, "to_port": 22},
            },
        ]}}
    }
    assert open_ingress_offenders(bad) == ["aws_vpc_security_group_ingress_rule.wide_open"]


def test_detects_open_inline_ingress_block():
    bad = {
        "planned_values": {"root_module": {"resources": [
            {
                "address": "aws_security_group.legacy",
                "type": "aws_security_group",
                "values": {"ingress": [{"from_port": 0, "to_port": 0, "cidr_blocks": [OPEN_V4]}]},
            },
        ]}}
    }
    assert open_ingress_offenders(bad) == ["aws_security_group.legacy"]


def test_detects_open_ipv6_ingress():
    bad = {
        "planned_values": {"root_module": {"resources": [
            {
                "address": "aws_vpc_security_group_ingress_rule.v6",
                "type": "aws_vpc_security_group_ingress_rule",
                "values": {"cidr_ipv6": OPEN_V6},
            },
        ]}}
    }
    assert open_ingress_offenders(bad) == ["aws_vpc_security_group_ingress_rule.v6"]


def test_detects_open_ingress_in_child_module():
    bad = {
        "planned_values": {"root_module": {"resources": [], "child_modules": [
            {"resources": [
                {
                    "address": "module.net.aws_security_group_rule.open",
                    "type": "aws_security_group_rule",
                    "values": {"type": "ingress", "cidr_blocks": [OPEN_V4]},
                },
            ]},
        ]}}
    }
    assert open_ingress_offenders(bad) == ["module.net.aws_security_group_rule.open"]


def test_egress_to_world_is_not_flagged():
    """Egress to 0.0.0.0/0 (the proxy's upstream) must not count as open ingress."""
    plan = {
        "planned_values": {"root_module": {"resources": [
            {
                "address": "aws_vpc_security_group_egress_rule.proxy_out",
                "type": "aws_vpc_security_group_egress_rule",
                "values": {"cidr_ipv4": OPEN_V4, "from_port": 443, "to_port": 443},
            },
        ]}}
    }
    assert open_ingress_offenders(plan) == []


def test_detects_missing_flow_logs():
    plan = {"planned_values": {"root_module": {"resources": [
        {"address": "aws_vpc.this", "type": "aws_vpc", "values": {}},
    ]}}}
    assert has_flow_logs(plan) is False
