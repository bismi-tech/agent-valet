# Deployed Layer 1 SCPs

Read from AWS Organizations on 15 October 2026 with `describe-policy`, account
ids masked as `<account>`. All four are attached to the agent-valet OU.

| File | Status |
|---|---|
| `agent-valet-deny-iam.json` | live as deployed 1 Sep |
| `agent-valet-deny-destructive.json` | live as deployed 1 Sep |
| `agent-valet-deny-audit-tampering.json` | as deployed 1 Sep; **superseded 15 Oct** |
| `agent-valet-deny-audit-tampering.fixed.json` | **live since 15 Oct** (tracker 164): the CloudWatch Logs statement's resource widened from the management account's log groups to `arn:aws:logs:*:*:*`; nothing else changed |
| `FullAWSAccess.json` | AWS managed default |

Verification: `experiments/verify_layer1_scp.py` run in the member account,
records `experiments/verify-layer1-scp-20261015.txt` (as deployed: 7 of 7
predictions held, including the log-group gap) and
`experiments/verify-layer1-scp-20261015-after-logs-fix.txt` (after the fix: all
7 probes denied by SCP).
