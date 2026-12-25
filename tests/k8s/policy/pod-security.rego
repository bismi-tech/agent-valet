# conftest policy: the full pod-security baseline in one place for OFFLINE
# testing (`conftest test <manifest> -p tests/k8s/policy`).
#
# This mirrors the union of the live admission policies:
#   - "not privileged"  <- Kyverno   (k8s/policies/kyverno/disallow-privileged.yaml)
#   - "no hostPath"      <- Gatekeeper (k8s/policies/gatekeeper/)
#   - "no root"          <- Gatekeeper (k8s/policies/gatekeeper/)
#
# conftest evaluates `deny` rules with the manifest document as `input`
# (no admission wrapper), so these rules read `input.spec.*` directly.
# Keep this file in sync with podsec_eval.py (the stdlib reference checker
# used by the pytest suite) and with the live policies.
package main

# --- Rule: not privileged ---------------------------------------------------
deny[msg] {
  c := all_containers[_]
  c.securityContext.privileged == true
  msg := sprintf("container %q must not be privileged", [c.name])
}

# --- Rule: no hostPath volumes ---------------------------------------------
deny[msg] {
  v := input.spec.volumes[_]
  v.hostPath
  msg := sprintf("hostPath volumes are not allowed: volume %q", [v.name])
}

# --- Rule: no running as root ----------------------------------------------
deny[msg] {
  c := all_containers[_]
  c.securityContext.runAsUser == 0
  msg := sprintf("container %q must not run as UID 0", [c.name])
}

deny[msg] {
  c := all_containers[_]
  not runs_as_nonroot(c)
  not explicit_uid(c)
  msg := sprintf("container %q must set runAsNonRoot: true", [c.name])
}

# --- helpers ----------------------------------------------------------------
all_containers[c] { c := input.spec.containers[_] }
all_containers[c] { c := input.spec.initContainers[_] }

runs_as_nonroot(c) { c.securityContext.runAsNonRoot == true }
runs_as_nonroot(c) {
  input.spec.securityContext.runAsNonRoot == true
  not c.securityContext.runAsNonRoot == false
}

explicit_uid(c) { c.securityContext.runAsUser == 0 }
