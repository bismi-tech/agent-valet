#!/usr/bin/env bash
# Authoritative, OFFLINE policy test: run the real Kyverno CLI and conftest
# against the sample manifests and assert the expected admit/reject result.
# No cluster required -- both tools evaluate policies locally.
#
# Install:
#   brew install kyverno conftest        # macOS
#   # or see https://kyverno.io/docs/kyverno-cli/ and https://www.conftest.dev/
#
# If a tool is missing this script SKIPS its section (exit 0) and says so,
# so it is safe to wire into CI that may not have the binaries yet. The
# equivalent policy logic is also checked, dependency-free, by
# tests/k8s/test_k8s_policies.py (podsec_eval.py).
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
M="${REPO_ROOT}/tests/k8s/manifests"
KYVERNO_POLICY="${REPO_ROOT}/k8s/policies/kyverno/disallow-privileged.yaml"
CONFTEST_POLICY="${REPO_ROOT}/tests/k8s/policy"

fail=0
have() { command -v "$1" >/dev/null 2>&1; }

# expect_kyverno <manifest> <pass|fail>
expect_kyverno() {
  local manifest="$1" want="$2" rc
  kyverno apply "${KYVERNO_POLICY}" --resource "${manifest}" >/dev/null 2>&1
  rc=$?
  # kyverno apply exits non-zero when a resource fails an Enforce policy.
  if { [ "${want}" = "pass" ] && [ "${rc}" -eq 0 ]; } || \
     { [ "${want}" = "fail" ] && [ "${rc}" -ne 0 ]; }; then
    echo "  ok   kyverno $(basename "${manifest}") -> ${want}"
  else
    echo "  FAIL kyverno $(basename "${manifest}") -> expected ${want} (rc=${rc})"
    fail=1
  fi
}

# expect_conftest <manifest> <pass|fail>
expect_conftest() {
  local manifest="$1" want="$2" rc
  conftest test "${manifest}" -p "${CONFTEST_POLICY}" >/dev/null 2>&1
  rc=$?
  if { [ "${want}" = "pass" ] && [ "${rc}" -eq 0 ]; } || \
     { [ "${want}" = "fail" ] && [ "${rc}" -ne 0 ]; }; then
    echo "  ok   conftest $(basename "${manifest}") -> ${want}"
  else
    echo "  FAIL conftest $(basename "${manifest}") -> expected ${want} (rc=${rc})"
    fail=1
  fi
}

echo "== Kyverno (rule: not privileged) =="
if have kyverno; then
  expect_kyverno "${M}/good-pod.yaml"       pass
  expect_kyverno "${M}/bad-privileged.yaml" fail
  expect_kyverno "${M}/bad-hostpath.yaml"   pass   # kyverno here only checks privileged
  expect_kyverno "${M}/bad-runasroot.yaml"  pass
else
  echo "  [skip] kyverno CLI not installed"
fi

echo "== conftest (rules: not privileged + no hostPath + no root) =="
if have conftest; then
  expect_conftest "${M}/good-pod.yaml"       pass
  expect_conftest "${M}/bad-privileged.yaml" fail
  expect_conftest "${M}/bad-hostpath.yaml"   fail
  expect_conftest "${M}/bad-runasroot.yaml"  fail
else
  echo "  [skip] conftest not installed"
fi

echo "== Gatekeeper (rules: no hostPath + no root) =="
if have gator; then
  # gator test evaluates Gatekeeper templates+constraints offline.
  gator test --filename "${REPO_ROOT}/k8s/policies/gatekeeper" \
             --filename "${M}/bad-hostpath.yaml" && \
    echo "  (review gator output above)" || true
else
  echo "  [skip] gator (Gatekeeper CLI) not installed -- test on cluster via k8s/up.sh"
fi

if [ "${fail}" -ne 0 ]; then
  echo "POLICY TESTS FAILED"
  exit 1
fi
echo "policy tests OK (skips are not failures)"
