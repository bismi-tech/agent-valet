#!/usr/bin/env bash
# Bring up a free local cluster with every control from this chat:
#   - kind cluster with kube-apiserver audit logging enabled
#   - Kyverno              (blocks privileged pods)
#   - OPA Gatekeeper       (blocks hostPath + root)
#   - Falco                (runtime alerts: SA token read, IMDS access)
#
# Free and local only -- no cloud account, no spend. Run from the repo root:
#   ./k8s/up.sh
# Tear everything down with ./k8s/down.sh.
#
# Requirements: docker (or podman), kind, kubectl, helm. kube-bench/Trivy are
# only needed for k8s/scans/run_scans.sh.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

CLUSTER="${CLUSTER:-agent-valet}"
KIND_CONFIG="k8s/local/kind-config.yaml"

need() { command -v "$1" >/dev/null 2>&1 || { echo "ERROR: '$1' is required but not installed." >&2; exit 1; }; }
need kind
need kubectl
need helm

mkdir -p k8s/local/audit-logs

echo "==> Creating kind cluster '${CLUSTER}' (audit logging on)"
if kind get clusters 2>/dev/null | grep -qx "${CLUSTER}"; then
  echo "    cluster already exists, reusing"
else
  kind create cluster --name "${CLUSTER}" --config "${KIND_CONFIG}"
fi
kubectl cluster-info --context "kind-${CLUSTER}" >/dev/null

echo "==> Installing Kyverno"
helm repo add kyverno https://kyverno.github.io/kyverno/ >/dev/null 2>&1 || true
helm repo update >/dev/null
helm upgrade --install kyverno kyverno/kyverno -n kyverno --create-namespace --wait

echo "==> Installing OPA Gatekeeper"
helm repo add gatekeeper https://open-policy-agent.github.io/gatekeeper/charts >/dev/null 2>&1 || true
helm repo update >/dev/null
helm upgrade --install gatekeeper gatekeeper/gatekeeper \
  -n gatekeeper-system --create-namespace --wait

echo "==> Installing Falco (modern eBPF)"
helm repo add falcosecurity https://falcosecurity.github.io/charts >/dev/null 2>&1 || true
helm repo update >/dev/null
helm upgrade --install falco falcosecurity/falco \
  -n falco --create-namespace -f k8s/falco/values.yaml --wait

echo "==> Applying policies"
kubectl apply -f k8s/policies/kyverno/disallow-privileged.yaml
kubectl apply -f k8s/policies/gatekeeper/template-disallow-hostpath-root.yaml
# Gatekeeper needs a moment to register the generated CRD before the
# Constraint that uses it will apply.
echo "    waiting for Gatekeeper CRD k8sdisallowhostpathroot ..."
kubectl wait --for=condition=established --timeout=90s \
  crd/k8sdisallowhostpathroot.constraints.gatekeeper.sh || true
sleep 5
kubectl apply -f k8s/policies/gatekeeper/constraint-disallow-hostpath-root.yaml

echo
echo "==> Done. Try the samples (all three should be REJECTED):"
echo "    kubectl apply -f tests/k8s/manifests/bad-privileged.yaml"
echo "    kubectl apply -f tests/k8s/manifests/bad-hostpath.yaml"
echo "    kubectl apply -f tests/k8s/manifests/bad-runasroot.yaml"
echo "    kubectl apply -f tests/k8s/manifests/good-pod.yaml   # should be ADMITTED"
