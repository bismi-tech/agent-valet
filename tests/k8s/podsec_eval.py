"""Reference pod-security evaluator (standard library only).

This is a deterministic, dependency-free re-implementation of the three
admission rules enforced on the live cluster, so the policy *logic* can be
tested offline in CI without a cluster, without PyYAML, and without the
kyverno / conftest / gatekeeper binaries installed:

    - not privileged   (live: Kyverno  -> k8s/policies/kyverno/)
    - no hostPath       (live: Gatekeeper -> k8s/policies/gatekeeper/)
    - no root           (live: Gatekeeper -> k8s/policies/gatekeeper/)

It is the Python mirror of tests/k8s/policy/pod-security.rego (the conftest
policy). Keep the three in sync. The authoritative tests are still the CLI
tools run against the live policies (tests/k8s/run_policy_tests.sh); this
evaluator exists so there is a real check that runs with `pytest` offline.

`evaluate(pod)` takes a Pod manifest as a dict and returns the list of
violation messages (empty list == admitted).
"""
from __future__ import annotations


def _containers(pod: dict) -> list[dict]:
    spec = pod.get("spec", {}) or {}
    out: list[dict] = []
    for key in ("containers", "initContainers", "ephemeralContainers"):
        out.extend(spec.get(key) or [])
    return out


def _runs_as_nonroot(pod_sc: dict, c_sc: dict) -> bool:
    if c_sc.get("runAsNonRoot") is True:
        return True
    if pod_sc.get("runAsNonRoot") is True and c_sc.get("runAsNonRoot") is not False:
        return True
    return False


def _explicit_root(pod_sc: dict, c_sc: dict) -> bool:
    if c_sc.get("runAsUser") == 0:
        return True
    if "runAsUser" not in c_sc and pod_sc.get("runAsUser") == 0:
        return True
    return False


def evaluate(pod: dict) -> list[str]:
    """Return violation messages for a Pod manifest; empty list == allowed."""
    violations: list[str] = []
    spec = pod.get("spec", {}) or {}
    pod_sc = spec.get("securityContext", {}) or {}
    containers = _containers(pod)

    # Rule: not privileged
    for c in containers:
        if (c.get("securityContext") or {}).get("privileged") is True:
            violations.append(f"container {c.get('name')!r} must not be privileged")

    # Rule: no hostPath volumes
    for vol in spec.get("volumes") or []:
        if vol.get("hostPath"):
            violations.append(
                f"hostPath volumes are not allowed: volume {vol.get('name')!r}"
            )

    # Rule: no root
    for c in containers:
        c_sc = c.get("securityContext") or {}
        if _explicit_root(pod_sc, c_sc):
            violations.append(f"container {c.get('name')!r} must not run as UID 0")
        elif not _runs_as_nonroot(pod_sc, c_sc):
            violations.append(
                f"container {c.get('name')!r} must set runAsNonRoot: true"
            )

    return violations


def is_allowed(pod: dict) -> bool:
    return not evaluate(pod)
