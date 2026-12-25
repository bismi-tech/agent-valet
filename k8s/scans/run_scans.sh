#!/usr/bin/env bash
# Run kube-bench (CIS Kubernetes benchmark) and Trivy (image + cluster
# vulnerability scan), save raw JSON, then print counts via summarize.py.
#
# Needs a live cluster and the scanners installed:
#   - kubectl, pointed at the kind/minikube cluster (k8s/up.sh)
#   - trivy        (brew install trivy)
#   - kube-bench   (run as a Job in-cluster; no host install required)
#
# No cloud calls, no spend -- everything targets the local cluster and
# local image registry. Output JSON is gitignored (k8s/.gitignore); copy
# anything you want to quote into experiments/ alongside a PREDICTION note.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${OUT_DIR:-${REPO_ROOT}/k8s/scans/out}"
TRIVY_DIR="${OUT_DIR}/trivy"
KUBE_BENCH_JSON="${OUT_DIR}/kube-bench.json"
# Space-separated list of images to scan (override with IMAGES=...).
IMAGES="${IMAGES:-nginxinc/nginx-unprivileged:1.27-alpine busybox:1.36}"

mkdir -p "${TRIVY_DIR}"

have() { command -v "$1" >/dev/null 2>&1; }

# --- kube-bench ------------------------------------------------------------
# Runs as an in-cluster Job (official manifest) and we collect its logs.
run_kube_bench() {
  if ! have kubectl; then
    echo "[skip] kubectl not found -- skipping kube-bench" >&2
    return 0
  fi
  echo "[kube-bench] applying job..."
  kubectl apply -f https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job.yaml
  kubectl wait --for=condition=complete --timeout=180s job/kube-bench || true
  # The job prints a JSON report to stdout when started with --json; the
  # upstream job.yaml prints text, so we also accept text and note it.
  kubectl logs -l app=kube-bench --tail=-1 > "${KUBE_BENCH_JSON}" 2>/dev/null || true
  kubectl delete -f https://raw.githubusercontent.com/aquasecurity/kube-bench/main/job.yaml --ignore-not-found
  echo "[kube-bench] saved ${KUBE_BENCH_JSON}"
}

# --- Trivy -----------------------------------------------------------------
run_trivy() {
  if ! have trivy; then
    echo "[skip] trivy not found -- skipping image scans" >&2
    return 0
  fi
  for image in ${IMAGES}; do
    safe="$(echo "${image}" | tr '/:' '__')"
    out="${TRIVY_DIR}/${safe}.json"
    echo "[trivy] scanning ${image} ..."
    trivy image --quiet --format json --output "${out}" "${image}" || \
      echo "[trivy] scan failed for ${image}" >&2
  done
  # Cluster scan (Trivy's k8s mode), best-effort.
  if have kubectl; then
    echo "[trivy] scanning cluster (summary) ..."
    trivy k8s --quiet --format json --output "${TRIVY_DIR}/_cluster.json" cluster \
      2>/dev/null || echo "[trivy] cluster scan unavailable (ok)" >&2
  fi
}

run_kube_bench
run_trivy

echo
echo "=== SUMMARY ==="
python3 "${REPO_ROOT}/k8s/scans/summarize.py" \
  --trivy "${TRIVY_DIR}" \
  --kube-bench "${KUBE_BENCH_JSON}" \
  --json
