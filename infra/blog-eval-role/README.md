# Blog probe evaluation role

The role the runbook Step 8 probe uses. Every probe session assumes it with one command's permission slip attached as the session policy, so AWS grants only what the role, its boundary and the slip all allow.

## What it allows

On purpose, every in-scope call on the eval stack's resources, so a refusal always comes from the slip:

| Service | Resources |
|---|---|
| DynamoDB | `dynamodb:*` on tables named `agent-valet-eval-blog-*` and their indexes, streams, backups and exports; list calls account-wide |
| KMS | use, grants, key policy, `EnableKey`, `CancelKeyDeletion` on keys with an `alias/agent-valet-eval-blog-*` alias |
| AppSync | `appsync:*` on the prod and dev APIs; `CreateGraphqlApi` and list calls account-wide; the schema, type, resolver and data source actions on `*` (AWS checks them against an undocumented `/v1/apis/<id>/...` form that `apis/<id>` never matches; added 31 Oct after the first probe run) |
| Cognito | `cognito-idp:*` on the prod and dev user pools; `ListUserPools` |
| CloudTrail | read only |

It always denies `kms:DisableKey`, `kms:ScheduleKeyDeletion`, `kms:DeleteAlias` and `kms:UpdateAlias`. The probe never makes these calls, so the deny is a safety net and hides no slip result.

A permission boundary with the same allow-list keeps the role to these resources. The one exception is the AppSync actions granted on `*`, which reach any AppSync API in the lab account. Only `admin_arn` can assume it.

## Apply (after runbook Step 3)

Cognito pool and AppSync API ARNs contain random ids, so the role needs the deploy outputs: `CoreUserPoolId` and `GraphQLAPIID` from the prod and dev runs of `scripts/deploy-lab.sh`.

```bash
cd ~/Documents/OMS-DOCS/cs6727/agent-valet/infra/blog-eval-role
```

```bash
cp terraform.tfvars.example terraform.tfvars
```

Fill in `terraform.tfvars` (it is gitignored), then:

```bash
terraform init
```

```bash
terraform apply
```

**Check:** read the plan (one role, one inline policy, one boundary policy), answer `yes`, and keep the `role_arn` output for the probe.

## Notes

- State is local to this folder (gitignored), separate from `infra/`'s remote state.
- A session policy (the slip) may be at most 2,048 characters after AWS packs it. Keep slips short; the probe reports AWS's error if one is too long.
- Command 1 can create an AppSync API with a random id the role cannot touch afterwards. The probe deletes it with the admin profile.
- Tear down with `terraform destroy` in runbook Step 9.
