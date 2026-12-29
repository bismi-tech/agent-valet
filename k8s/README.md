# Kubernetes security practice cluster

A free, local Kubernetes lab that rehearses the controls Agent Valet needs on
EKS (the EKS per-task service-accounts work reuses these policies there). Everything here runs on **kind** or
**minikube** — **no cloud account and no spend**.

What it sets up:

| Control | Tool | Rule(s) |
|---|---|---|
| Admission — not privileged | **Kyverno** | reject `securityContext.privileged: true` |
| Admission — no hostPath, no root | **OPA Gatekeeper** (Rego) | reject `hostPath` volumes and UID‑0 containers |
| Runtime alerts | **Falco** | service‑account token read from a shell; outbound to IMDS `169.254.169.254` |
| Benchmarks / CVEs | **kube-bench** + **Trivy** | CIS benchmark + image/cluster vulnerabilities, JSON out |
| Audit trail | kube-apiserver audit policy → **Wazuh** | secrets, exec/attach, RBAC & policy changes |

> Keeping with Agent Valet's core rule, **no language model is in any
> enforcement path** here. Admission decisions are made by Kyverno/Gatekeeper
> against static policies; alerts are deterministic Falco rules.

## Layout

```
k8s/
  up.sh / down.sh                 bring the whole lab up / tear it down
  local/
    kind-config.yaml              kind cluster with audit logging enabled
    audit-policy.yaml             kube-apiserver audit policy
  policies/
    kyverno/disallow-privileged.yaml
    gatekeeper/                   ConstraintTemplate (Rego) + Constraint
  falco/values.yaml               Helm values + the two custom rules
  scans/
    run_scans.sh                  kube-bench + Trivy, JSON out, counts
    summarize.py                  turn scanner JSON into plain counts
  logging/                        audit logs → Wazuh agent (see its README)
tests/k8s/
  manifests/                      good + 3 bad sample pods
  policy/pod-security.rego        conftest policy (all three rules)
  podsec_eval.py                  stdlib mirror of the policy logic
  test_k8s_policies.py            offline pytest (logic + artifact coherence)
  test_scan_summary.py            offline pytest for summarize.py
  run_policy_tests.sh             kyverno CLI + conftest + gator (live, offline)
```

## Quick start

```bash
# 1. Bring the lab up (needs docker, kind, kubectl, helm)
./k8s/up.sh

# 2. Try the samples — the three bad pods must be REJECTED, good one ADMITTED
kubectl apply -f tests/k8s/manifests/bad-privileged.yaml   # denied (Kyverno + Gatekeeper)
kubectl apply -f tests/k8s/manifests/bad-hostpath.yaml     # denied (Gatekeeper)
kubectl apply -f tests/k8s/manifests/bad-runasroot.yaml    # denied (Gatekeeper)
kubectl apply -f tests/k8s/manifests/good-pod.yaml         # admitted

# 3. Trip a Falco rule
kubectl exec -it good-pod -- sh -c 'cat /var/run/secrets/kubernetes.io/serviceaccount/token'
kubectl logs -n falco -l app.kubernetes.io/name=falco | grep -i "service account token"

# 4. Scan + summarize
IMAGES="busybox:1.36" ./k8s/scans/run_scans.sh

# 5. Tear down
./k8s/down.sh
```

minikube instead of kind: start with
`minikube start --extra-config=apiserver.audit-policy-file=... --extra-config=apiserver.audit-log-path=...`
(mount `k8s/local/audit-policy.yaml` via `minikube mount`), then run the Kyverno
/ Gatekeeper / Falco helm installs from `up.sh`.

## Testing the policies offline

Two layers, both needing **no cluster and no network**:

```bash
# A. Pure-Python checks (logic + artifact coherence) — runs in CI as-is:
pytest tests/k8s

# B. Authoritative CLI checks against the real policies (installs kyverno +
#    conftest; gator optional). Skips any tool that isn't installed:
./tests/k8s/run_policy_tests.sh
```

`podsec_eval.py` is a dependency-free reimplementation of the three admission
rules; it is the mirror of `tests/k8s/policy/pod-security.rego`. Keep the two
in sync with the live Kyverno/Gatekeeper policies when you change a rule.

Expected results on the four samples:

| Manifest | Kyverno (privileged) | Gatekeeper / conftest (hostPath, root) |
|---|---|---|
| `good-pod.yaml` | admit | admit |
| `bad-privileged.yaml` | **reject** | **reject** (also runs as root) |
| `bad-hostpath.yaml` | admit | **reject** (hostPath) |
| `bad-runasroot.yaml` | admit | **reject** (root) |

## Scan counts (the "numbers come from logs" rule)

`run_scans.sh` saves raw kube-bench/Trivy JSON under `k8s/scans/out/`
(gitignored) and prints counts via `summarize.py`. Any count quoted in a
README, episode, or the paper must come from a **saved** JSON run copied into
`experiments/` next to a PREDICTION note — do not hand-type scan numbers.

## What each control misses (be honest)

- **Kyverno / Gatekeeper** are *admission* controls: they stop a bad pod from
  being created, not a workload that is already running, and not a change made
  directly on the node. They see the manifest, not runtime behaviour.
- **Falco** is detect-only: it *alerts*, it does not block. The token-read rule
  keys on shell process names and the standard mount path; an app reading the
  token through its SDK won't (and shouldn't) fire, and a renamed/static-linked
  binary can evade the process-name match.
- **IMDS rule** matches the IP `169.254.169.254`; it won't catch a proxy/CNAME
  in front of the metadata endpoint.
- **Audit policy** trades completeness for legibility — high-noise reads are
  dropped to `None`, so not every API call is on record.
- Image scanners report **known** CVEs only; a clean Trivy run is not proof of
  safety.

## Status

Built and verified **offline** (no cluster was available in the build
environment): manifests, policies, Falco rules, audit config, scripts, and the
two pytest suites. The live acceptance checks — pods actually rejected on a
running cluster, a real Falco alert, saved kube-bench/Trivy counts, and audit
logs visible in Wazuh (the decision-log shipping pipeline) — still need a live kind/minikube cluster with
the tools installed. See the PR body for the exact commands.
