# Prediction: Layer 1 SCP probes in the member account (15 October 2026)

Written before any probe ran. The probes are in `verify_layer1_scp.py`; the
deployed SCP texts they were written against are in `infra/scp-deployed/`
(read 15 October with `organizations describe-policy`, account ids masked in
anything committed).

Setting: a member account created 15 October in the agent-valet OU, which has
the three agent-valet SCPs attached. Probes run as the member account's own
admin role, OrganizationAccountAccessRole, so any deny observed is the SCP and
not a missing permission.

| Probe | SCP statement | Predicted | Why |
|---|---|---|---|
| IAM user delete | deny-iam / DenyIAMModifications | denied by SCP | `iam:*` denied on every resource |
| AssumeRole from inside the member account | deny-iam / DenyAssumeOtherRoles | denied by SCP | denied unless `aws:SourceArn` equals a management-account role; that key is absent on an ordinary AssumeRole call, so the condition is true |
| S3 object delete | deny-destructive / DenyS3Deletions | denied by SCP | `s3:DeleteObject` denied on every resource |
| S3 lifecycle rule | deny-destructive / DenyS3Deletions | denied by SCP | `s3:PutLifecycleConfiguration` denied on every resource |
| CloudTrail stop logging | deny-audit-tampering / DenyCloudTrailModifications | denied by SCP | denied on every resource |
| EventBridge disable rule | deny-audit-tampering / DenyCloudWatchEventsDisable | denied by SCP | denied on every resource |
| CloudWatch log group delete | deny-audit-tampering / DenyCloudWatchLogsModifications | NOT denied | the statement's resource names only the management account's log groups |

What each outcome would mean for the report:

- The six "denied" predictions holding would be the project's first observation
  of Layer 1 enforcing, against a fully privileged principal.
- The S3 lifecycle denial is the Layer 1 answer to the lifecycle finding
  (scheduled deletion that Layer 2 cannot narrow): in a member account under
  this SCP, no agent can schedule a deletion at all. The cost is that no
  legitimate task can either.
- The AssumeRole denial means Layer 2 as built (minting a task-scoped session
  by assuming a role) could not run from inside a member account under this
  SCP. The SCP and the envelope would need reconciling before the workload
  moved there.
- The log group probe NOT being denied would be a real gap in the deployed
  SCP: it protects the management account's log groups only.
