#!/usr/bin/env bash
# Tear down the local cluster created by k8s/up.sh. Free/local only.
set -euo pipefail

CLUSTER="${CLUSTER:-agent-valet}"

if command -v kind >/dev/null 2>&1 && kind get clusters 2>/dev/null | grep -qx "${CLUSTER}"; then
  echo "==> Deleting kind cluster '${CLUSTER}'"
  kind delete cluster --name "${CLUSTER}"
else
  echo "==> No kind cluster '${CLUSTER}' to delete"
fi

# Audit logs are local scratch; remove them too.
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
rm -rf "${REPO_ROOT}/k8s/local/audit-logs" "${REPO_ROOT}/k8s/scans/out"
echo "==> Removed local audit logs and scan output"
