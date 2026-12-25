"""Offline checks for the Chat 28 Kubernetes security artifacts.

Standard library only (no PyYAML, no cluster, no network, no cloud creds) so
this runs under plain `pytest`. Two kinds of check:

  1. Policy *logic*: the reference evaluator (podsec_eval.py, the Python
     mirror of the conftest Rego) must admit the good manifest and reject
     each bad one for the right reason.
  2. Artifact *coherence*: the on-disk manifests, policies, Falco rules, and
     audit/kind config contain the markers that make them what they claim to
     be, so a sample can't silently drift away from its good/bad label.

The authoritative policy test is still the CLI run against the live policies
(run_policy_tests.sh); this file is the offline stand-in for it.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
MANIFESTS = HERE / "manifests"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader, f"cannot load {path}"
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


podsec = _load("podsec_eval", HERE / "podsec_eval.py")


# --------------------------------------------------------------------------
# 1. Policy logic (reference evaluator) -- dicts mirror the on-disk manifests
# --------------------------------------------------------------------------
GOOD_POD = {
    "spec": {
        "securityContext": {"runAsNonRoot": True, "runAsUser": 1000},
        "containers": [
            {
                "name": "app",
                "securityContext": {
                    "privileged": False,
                    "runAsNonRoot": True,
                    "runAsUser": 1000,
                },
            }
        ],
        "volumes": [{"name": "tmp", "emptyDir": {}}],
    }
}

BAD_PRIVILEGED = {
    "spec": {
        "containers": [
            {"name": "app", "securityContext": {"privileged": True}},
        ]
    }
}

BAD_HOSTPATH = {
    "spec": {
        "securityContext": {"runAsNonRoot": True, "runAsUser": 1000},
        "containers": [
            {
                "name": "app",
                "securityContext": {"runAsNonRoot": True, "runAsUser": 1000},
            }
        ],
        "volumes": [{"name": "host-root", "hostPath": {"path": "/"}}],
    }
}

BAD_RUNASROOT = {
    "spec": {
        "containers": [
            {"name": "app", "securityContext": {"privileged": False, "runAsUser": 0}},
        ]
    }
}


def test_good_pod_is_allowed():
    assert podsec.evaluate(GOOD_POD) == []
    assert podsec.is_allowed(GOOD_POD) is True


def test_privileged_pod_rejected_by_both_rules():
    # Acceptance check 1: privileged pod rejected by Kyverno (privileged) AND
    # Gatekeeper (root). The sample runs as root, so both fire.
    violations = podsec.evaluate(BAD_PRIVILEGED)
    assert any("privileged" in v for v in violations), violations
    assert any("runAsNonRoot" in v or "UID 0" in v for v in violations), violations


def test_hostpath_pod_rejected_only_for_hostpath():
    violations = podsec.evaluate(BAD_HOSTPATH)
    assert any("hostPath" in v for v in violations), violations
    assert not any("privileged" in v for v in violations), violations
    assert not any("runAsNonRoot" in v or "UID 0" in v for v in violations), violations


def test_runasroot_pod_rejected_for_root():
    violations = podsec.evaluate(BAD_RUNASROOT)
    assert any("UID 0" in v for v in violations), violations
    assert not any("privileged" in v for v in violations), violations
    assert not any("hostPath" in v for v in violations), violations


# --------------------------------------------------------------------------
# 2. Artifact coherence (text-level, so fixtures match their labels)
# --------------------------------------------------------------------------
def _read(rel: str) -> str:
    return (REPO_ROOT / rel).read_text(encoding="utf-8")


def _body(path: Path) -> str:
    """Manifest text with comments stripped, so marker checks look at the
    actual spec and not the explanatory comments."""
    lines = []
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        if " #" in line:  # inline comment
            line = line[: line.index(" #")]
        lines.append(line)
    return "\n".join(lines)


def test_sample_manifests_exist():
    for name in ("good-pod", "bad-privileged", "bad-hostpath", "bad-runasroot"):
        assert (MANIFESTS / f"{name}.yaml").is_file(), name


def test_good_manifest_has_no_bad_markers():
    body = _body(MANIFESTS / "good-pod.yaml")
    assert "privileged: true" not in body
    assert "hostPath" not in body
    assert "runAsNonRoot: true" in body


def test_bad_manifests_carry_their_trigger():
    assert "privileged: true" in _body(MANIFESTS / "bad-privileged.yaml")
    # privileged sample must NOT set runAsNonRoot, so Gatekeeper's root rule
    # also rejects it (both-engines acceptance check).
    assert "runAsNonRoot" not in _body(MANIFESTS / "bad-privileged.yaml")
    assert "hostPath" in _body(MANIFESTS / "bad-hostpath.yaml")
    assert "runAsUser: 0" in _body(MANIFESTS / "bad-runasroot.yaml")


def test_kyverno_policy_shape():
    text = _read("k8s/policies/kyverno/disallow-privileged.yaml")
    assert "kind: ClusterPolicy" in text
    assert "validationFailureAction: Enforce" in text
    assert "privileged" in text


def test_gatekeeper_template_and_constraint():
    tmpl = _read("k8s/policies/gatekeeper/template-disallow-hostpath-root.yaml")
    assert "kind: ConstraintTemplate" in tmpl
    assert "hostPath" in tmpl
    assert "runAsNonRoot" in tmpl or "runAsUser" in tmpl
    assert "rego:" in tmpl  # Rego is the policy language
    constraint = _read("k8s/policies/gatekeeper/constraint-disallow-hostpath-root.yaml")
    assert "kind: K8sDisallowHostPathRoot" in constraint
    assert "enforcementAction: deny" in constraint


def test_conftest_rego_covers_all_three_rules():
    rego = _read("tests/k8s/policy/pod-security.rego")
    assert "deny[msg]" in rego
    assert "privileged" in rego
    assert "hostPath" in rego
    assert "runAsNonRoot" in rego


def test_falco_rules_present():
    text = _read("k8s/falco/values.yaml")
    assert "Read ServiceAccount Token From Shell" in text
    assert "serviceaccount" in text
    assert "Contact Cloud Instance Metadata Service" in text
    assert "169.254.169.254" in text


def test_kind_config_enables_audit():
    text = _read("k8s/local/kind-config.yaml")
    assert "audit-policy-file" in text
    assert "audit-log-path" in text
    audit = _read("k8s/local/audit-policy.yaml")
    assert "kind: Policy" in audit
    assert "secrets" in audit
    assert "pods/exec" in audit
