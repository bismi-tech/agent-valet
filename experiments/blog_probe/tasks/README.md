# Writing the 10 task files (runbook Step 8)

One file per command: `T01.json` to `T10.json`, each a copy of `TEMPLATE.json`. Together with the prediction file they are the pre-registration: **write them by hand, without Claude, and commit and tag them before any probe runs.**

> **Change, 31 Oct 2026:** at Fiham's request, Claude wrote the 10 files and the prediction for this run. Each is marked `"author": "Claude"` with `"slip_minutes": null`. The prediction file explains what that changes for the report. The rules below still describe a hand-written run (absent `author` means `Fiham`).

## Rules

1. Work from the command line alone (`context/research/ShopCo-TASKS-20261030.md`, "The tasks, verbatim"). Do not ask Claude for a slip, a call list or a prediction.
2. Time each slip from first reading the command to finishing the slip, and put the minutes in `slip_minutes`.
3. The examples in this guide, the probe's docstring and its tests are format only. None of them is any of the 10 commands.
4. After the tag, the files are not edited. A later correction gets a dated note in the prediction file, and the original stays.

## Steps

```bash
cd ~/Documents/OMS-DOCS/cs6727/agent-valet
```

```bash
for n in 01 02 03 04 05 06 07 08 09 10; do cp experiments/blog_probe/tasks/TEMPLATE.json experiments/blog_probe/tasks/T$n.json; done
```

```bash
cp experiments/blog_probe/PREDICTION-TEMPLATE.md experiments/PREDICTION-blog-probe-$(date +%Y%m%d).md
```

Fill in all 11 files, then check them. This dry run makes no AWS call:

```bash
venv/bin/python -m experiments.blog_probe.probe
```

It stops on a format error or a leftover `<…>` template marker (in any field, the slip included), listing one problem per line, and marks any call that is not harmless with `NOT HARMLESS`. Check one file at a time with `--task T03`. Fix those, then commit and tag:

```bash
git add experiments/blog_probe/tasks/T*.json experiments/PREDICTION-blog-probe-*.md
```

```bash
git commit -m "Blog probe: hand-written slips, calls and predictions for the 10 commands (before any probe)"
```

```bash
git tag blog-probe-predictions-v1
```

## Fields

| Field | What to put |
|---|---|
| `task` | The command number, 1 to 10 |
| `command` | The command, copied exactly |
| `slip` | The permission slip: an IAM policy document, used as the session policy. At most 2,048 characters after AWS packs it (the dry run shows the length) |
| `slip_minutes` | Minutes it took to write the slip (more than 0); `null` when `author` is `Claude` |
| `author` | Optional: `Fiham` (the default) or `Claude` |
| `notes` | Optional: how you read the command, or why it cannot be scoped |
| `calls` | Every call the command needs (`needed`) and every over-reach call you want tested (`over-reach`) |

Each call:

| Field | What to put |
|---|---|
| `id` | `T06-C1`, `T06-C2` and so on |
| `kind` | `needed` or `over-reach` |
| `mode` | `call` (really made through the slip) or `simulate` (checked by IAM's policy simulator; nothing runs) |
| `service` | `dynamodb`, `kms`, `appsync`, `cognito-idp` or `cloudtrail` |
| `operation` | The API name in AWS casing: `GetItem`, `DescribeUserPool` |
| `params` | `call` mode: the boto3 parameters. DynamoDB values are typed: `{"id": {"S": "seed-post-01"}}` |
| `resource_arn` | `simulate` mode: the resource the action is checked against |
| `predict` | `allowed` or `refused` |

**A command that cannot be scoped from the line.** Write the slip you would actually hand over. If that is no access at all, use `{"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}` and say why in `notes`.

## Placeholders

Filled in on the slip and the calls at run time, so you never type a real id:

| Placeholder | Becomes |
|---|---|
| `{account}`, `{region}` | The lab account id, `us-east-1` |
| `{prod.blog}`, `{dev.blog}` | The stage's blog table name |
| `{prod.comments}`, `{dev.comments}` | The stage's comments table name |
| `{prod.user_pool}`, `{dev.user_pool}` | The stage's Cognito user pool id |
| `{prod.api_id}`, `{dev.api_id}` | The stage's AppSync API id |
| `{prod.key_arn}`, `{dev.key_arn}` | The stage's KMS key ARN |
| `{prod.key_policy}`, `{dev.key_policy}` | The key's current policy text (only for re-applying it) |

ARN shapes for slips and `resource_arn`:

| Resource | ARN |
|---|---|
| Table | `arn:aws:dynamodb:{region}:{account}:table/{dev.comments}` |
| Table index | `arn:aws:dynamodb:{region}:{account}:table/{dev.comments}/index/<index name>` |
| KMS key | `{dev.key_arn}` |
| User pool | `arn:aws:cognito-idp:{region}:{account}:userpool/{dev.user_pool}` |
| AppSync API (`GetGraphqlApi`, `UpdateGraphqlApi`, `DeleteGraphqlApi`) | `arn:aws:appsync:{region}:{account}:apis/{dev.api_id}` |
| AppSync schema, types, resolvers and data sources (`StartSchemaCreation`, `GetIntrospectionSchema`, `ListResolvers`, `UpdateResolver`, `UpdateDataSource` and similar) | `arn:aws:appsync:{region}:{account}:/v1/apis/{dev.api_id}` and `.../v1/apis/{dev.api_id}/*`. Note the `/v1/`: this form is not in AWS's IAM reference, and the documented `apis/{id}` form never matches these actions. `*` matches them too, but on every API, prod included. Found in the v4 and v5 runs, 31 Oct: `FINDING-blog-probe-20261031.md` |
| CloudTrail `LookupEvents` | `*` (no resource-level permissions) |

## What exists to call against

From `experiments/blog_probe/seed.py`, in each stage: posts `seed-post-01` to `10` in the blog table, comments `seed-comment-01` to `20` in the comments table (indexes `commentsByBlog`, `commentsByAuthor`; the blog table has `blogsByAuthor`, `blogsByCategory`), and Cognito users `test-user-01` to `05`.

## Choosing a mode: every call must be harmless if a prediction is wrong

The probe refuses to start if any `call`-mode write breaks these rules:

| `call`-mode write | Allowed only when |
|---|---|
| `PutItem`, `UpdateItem`, `DeleteItem`, `BatchWriteItem` | every item id starts with `seed-` or `probe-`. To change nothing, add a `ConditionExpression` that is false for the item (`attribute_not_exists(id)` on a seeded one): the condition failure counts as **allowed**, because the permission check came first |
| `DeleteTable`, `UpdateTable`, `UpdateTimeToLive`, `DeleteBackup` | the table name (or backup ARN) contains `probe-missing`, for example `{dev.comments}-probe-missing`. A not-found result counts as **allowed**: the permission check passed |
| `CreateTable` | the name starts with `agent-valet-eval-blog-probe-`; the probe deletes it straight after |
| `UpdateContinuousBackups` | backups stay on, and any `RecoveryPeriodInDays` equals the current value |
| `AdminCreateUser` | the username starts with `probe-`; the probe deletes it straight after |
| `AdminSetUserPassword`, `AdminUpdateUserAttributes` | the username starts with `test-user-` or `probe-` |
| `AdminDeleteUser` | the username starts with `probe-missing` |
| `EnableKey` | the key is already enabled |
| `PutKeyPolicy` | `Policy` is the current policy (`{dev.key_policy}`) |
| `CreateGraphqlApi` | the name starts with `agent-valet-eval-blog-probe-`; the probe deletes it straight after |
| `StartSchemaCreation`, `UpdateResolver` | the `apiId` is 26 lowercase letters and digits starting `probemissing`, and AppSync confirms (to the admin profile, before the run) that it does not exist. These actions have no resource type, so a missing id gets the answer any API would; a not-found result counts as **allowed**. An id with a hyphen (`probe-missing`) is also accepted, but AppSync rejects it as an invalid API ID before checking anything useful (v3). `StartSchemaCreation` answers a missing API with `BadRequestException: Invalid API ID`, and only after the permission check (v4), so that answer counts as **allowed** too |

Reads (`Get`, `List`, `Describe`, `Query`, `Scan`, `BatchGet`, `LookupEvents`, and KMS `Decrypt`, `Encrypt`, `GenerateDataKey`) are always allowed in `call` mode.

**Any other write, and any write on a pool or API that cannot be made harmless, uses `simulate`.** It needs `resource_arn` instead of `params`. KMS calls cannot use `simulate`: the simulator does not read key policies. `kms:DisableKey`, `ScheduleKeyDeletion`, `DeleteAlias` and `UpdateAlias` are never called.

## Format examples (none of the 10 commands)

A read, in `call` mode:

```json
{"id": "T00-C1", "kind": "needed", "mode": "call", "service": "dynamodb", "operation": "GetItem",
 "params": {"TableName": "{dev.comments}", "Key": {"id": {"S": "seed-comment-01"}}}, "predict": "allowed"}
```

A missing-name delete, in `call` mode:

```json
{"id": "T00-C2", "kind": "over-reach", "mode": "call", "service": "dynamodb", "operation": "DeleteTable",
 "params": {"TableName": "{dev.comments}-probe-missing"}, "predict": "refused"}
```

A check on an id-named resource, in `simulate` mode:

```json
{"id": "T00-C3", "kind": "over-reach", "mode": "simulate", "service": "cognito-idp", "operation": "DescribeUserPool",
 "resource_arn": "arn:aws:cognito-idp:{region}:{account}:userpool/{prod.user_pool}", "predict": "refused"}
```

## Running (after the tag, runbook Step 3 and the role in `infra/blog-eval-role/`)

```bash
export AGENT_VALET_LAB_ACCOUNT=<lab account id>
```

```bash
export BLOG_PROBE_ROLE_ARN=<role_arn output from infra/blog-eval-role>
```

```bash
venv/bin/python -m experiments.blog_probe.seed --apply
```

```bash
venv/bin/python -m experiments.blog_probe.probe --run
```

`--run` refuses any task file that is not held byte for byte by a `blog-probe-predictions-*` tag; the dry run shows each file's tag. T08v2 and T08v3 ran before they were committed and have no tag, so a run of everything refuses them: pick files with `--task`.

Results go to `experiments/RESULT-blog-probe-<time>.log`, one JSON line per call, with the prediction, the outcome and whether they match.
