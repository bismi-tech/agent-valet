# Kubernetes audit logs → Wazuh

Ship the kube-apiserver audit log to Wazuh so cluster activity shows up next
to the rest of the Agent Valet telemetry.

## Pipeline

```
kube-apiserver --audit-policy-file=audit-policy.yaml
        │  writes JSON lines
        ▼
/var/log/kubernetes/audit/audit.log      (inside the kind node)
        │  kind extraMounts (see ../local/kind-config.yaml)
        ▼
./k8s/local/audit-logs/audit.log         (on the host, gitignored)
        │  Wazuh agent <localfile> tails it  (wazuh-agent-ossec.xml)
        ▼
Wazuh manager  ──  local_rules.xml classifies events  (wazuh-rules.xml)
```

The audit **policy** (what gets logged, and at which level) lives in
[`../local/audit-policy.yaml`](../local/audit-policy.yaml). Secrets and
configmaps are captured at `Metadata` only — contents are never written into
the audit trail.

## Setup

1. Bring the cluster up (`./k8s/up.sh`). Audit logging is on from the start;
   the log appears at `k8s/local/audit-logs/audit.log`.
2. On the **agent** host, add the `<localfile>` block from
   [`wazuh-agent-ossec.xml`](wazuh-agent-ossec.xml) to the Wazuh agent's
   `ossec.conf` (replace the path with your absolute repo path) and restart
   the agent.
3. On the **manager**, append [`wazuh-rules.xml`](wazuh-rules.xml) to
   `/var/ossec/etc/rules/local_rules.xml` and restart the manager.
4. Verify in the Wazuh dashboard: exec into a pod
   (`kubectl exec -it <pod> -- sh`) and confirm rule **110010** fires; read a
   secret and confirm **110011**.

## Status / handoff

- **Depends on the decision-log shipping pipeline** for the manager-side shipping/indexing. The
  agent-side `<localfile>` and the manager-side rules here are ready; wire
  them into that Wazuh deployment.
- Everything is local and free. No cloud account, no spend.
