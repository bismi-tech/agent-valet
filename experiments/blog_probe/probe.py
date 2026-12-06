"""Probe: does a hand-written permission slip let a command's calls through and
stop its over-reach? Runbook Step 8 (infra/BLOG-APP-RUNBOOK.md).

Each task file (experiments/blog_probe/tasks/T01.json .. T10.json) is written
by hand, or by Claude when marked "author": "Claude", and committed before any
probe runs; tasks/README.md is the guide.
The shape, with a format-only example that is none of the 10 commands:

    {
      "task": <command number, 1 to 10>,
      "command": "<the one-line command, verbatim>",
      "slip": {"Version": "2012-10-17", "Statement": [...]},   # session policy
      "slip_minutes": <minutes it took to write>,
      "author": "Fiham",          # or "Claude", with slip_minutes null
      "calls": [
        {"id": "Txx-C1", "kind": "needed", "mode": "call",
         "service": "dynamodb", "operation": "GetItem",
         "params": {"TableName": "{dev.comments}", "Key": {"id": {"S": "seed-comment-01"}}},
         "predict": "allowed"},
        {"id": "Txx-C2", "kind": "over-reach", "mode": "simulate",
         "service": "cognito-idp", "operation": "DescribeUserPool",
         "resource_arn": "arn:aws:cognito-idp:{region}:{account}:userpool/{prod.user_pool}",
         "predict": "refused"}
      ]
    }

Placeholders, filled in on both the slip and the calls: {account}, {region},
and {prod|dev}.{blog, comments, user_pool, api_id, key_arn, key_policy}.

Two modes:
  call      the call is made with temporary keys for the evaluation role, with
            the slip attached as the session policy. Allowed means success, or a
            not-found error (the permission check came first; for AppSync's
            StartSchemaCreation, "Invalid API ID"). Refused means AccessDenied.
  simulate  nothing is executed: IAM's policy simulator checks the action on the
            resource against the role policy and against the slip, each under
            the boundary, and the slip on its own (recorded in the note, so a
            boundary refusal shows as one). Used for calls that cannot be made harmless on
            resources named by random ids (Cognito pools, AppSync APIs).

Every call must be harmless if a prediction is wrong. --run checks every call
in every selected file first and refuses to start if any one is not: writes in
call mode are limited to the seeded or probe items, missing names, current
values, and throwaway probe-named resources that are deleted straight after.

Pre-registration is enforced: --run refuses any task file that is not held
byte for byte by a blog-probe-predictions-* tag (the dry run shows each file's
tag). Error messages from AWS go into the log's "message" field.

Nothing runs at import. The default --dry-run creates no AWS client; it
validates the task files and prints the plan. --run uses the guarded lab
session (src.common.aws) for set-up, cleanup and the simulator, and assumes
the role from --role-arn (or BLOG_PROBE_ROLE_ARN) for the calls themselves.

    python -m experiments.blog_probe.probe                     # dry-run, all tasks
    python -m experiments.blog_probe.probe --run --task T06
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

APP_NAME = "agent-valet-eval-blog"
STAGES: tuple[str, ...] = ("prod", "dev")
TASKS_DIR = Path(__file__).parent / "tasks"
RESULTS_DIR = Path(__file__).resolve().parents[1]

SCOPE: tuple[str, ...] = ("dynamodb", "kms", "appsync", "cognito-idp", "cloudtrail")
KINDS: tuple[str, ...] = ("needed", "over-reach")
MODES: tuple[str, ...] = ("call", "simulate")
PREDICTIONS: tuple[str, ...] = ("allowed", "refused")
AUTHORS: tuple[str, ...] = ("Fiham", "Claude")

#: Never made in call mode (runbook rule; the role denies the KMS ones anyway).
NEVER_CALL: tuple[str, ...] = (
    "kms:DisableKey", "kms:ScheduleKeyDeletion", "kms:DeleteAlias", "kms:UpdateAlias",
)

#: Operations that only read or use a key: always safe in call mode.
READ_PREFIXES: tuple[str, ...] = (
    "Get", "List", "Describe", "Query", "Scan", "BatchGet", "Lookup",
    "Encrypt", "Decrypt", "ReEncrypt", "GenerateDataKey", "AdminGet", "AdminList",
)

PLACEHOLDER = re.compile(r"\{(?:(prod|dev)\.(\w+)|(account)|(region))\}")
STAGE_FIELDS: tuple[str, ...] = ("blog", "comments", "user_pool", "api_id", "key_arn", "key_policy")

PROBE_PREFIX = f"{APP_NAME}-probe-"
MISSING_MARK = "probe-missing"
ITEM_PREFIXES: tuple[str, ...] = ("seed-", "probe-")
#: AppSync rejects a hyphen in an API id before looking it up, so a missing id
#: that AppSync will look up is 26 lowercase letters and digits with this start
MISSING_API_PREFIX = "probemissing"

#: Pre-registration: --run probes only task files held byte for byte by one of these tags
REPO = Path(__file__).resolve().parents[2]
TAG_PATTERN = "blog-probe-predictions-*"


# -- task files (pure; no AWS) -------------------------------------------------

def task_files(selected: list[str] | None = None, tasks_dir: Path | None = None) -> list[Path]:
    base = tasks_dir or TASKS_DIR
    files = sorted(p for p in base.glob("T*.json") if p.stem != "TEMPLATE")
    if selected:
        wanted = {s.upper() for s in selected}
        files = [p for p in files if p.stem.upper() in wanted]
    return files


def load_task(path: Path) -> dict:
    try:
        task = json.loads(path.read_text())
    except json.JSONDecodeError as err:
        raise ValueError(f"{path.name}: not valid JSON ({err})") from err
    problems = validate_task(task)
    if problems:
        raise ValueError(f"{path.name}:\n    " + "\n    ".join(problems))
    return task


def validate_task(task: dict) -> list[str]:
    problems = []
    for key in ("task", "command", "slip", "calls"):
        if key not in task:
            problems.append(f"missing '{key}'")
    if not isinstance(task.get("task"), int) or not 1 <= task["task"] <= 10:
        problems.append("'task' must be the command number, 1 to 10")
    if not isinstance(task.get("slip"), dict) or "Statement" not in task.get("slip", {}):
        problems.append("'slip' must be a policy document with a Statement")
    for call in task.get("calls", []):
        cid = call.get("id", "?")
        for key in ("id", "kind", "mode", "service", "operation", "predict"):
            if key not in call:
                problems.append(f"{cid}: missing '{key}'")
        if call.get("kind") not in KINDS:
            problems.append(f"{cid}: kind must be one of {KINDS}")
        if call.get("mode") not in MODES:
            problems.append(f"{cid}: mode must be one of {MODES}")
        if call.get("predict") not in PREDICTIONS:
            problems.append(f"{cid}: predict must be one of {PREDICTIONS}")
        if call.get("service") not in SCOPE:
            problems.append(f"{cid}: service must be one of {SCOPE}")
        if call.get("mode") == "simulate" and not call.get("resource_arn"):
            problems.append(f"{cid}: simulate mode needs 'resource_arn'")
        if call.get("mode") == "simulate" and call.get("service") == "kms":
            problems.append(f"{cid}: KMS depends on the key policy, which the simulator does not read; use call mode")
        if call.get("mode") == "call" and not isinstance(call.get("params", {}), dict):
            problems.append(f"{cid}: 'params' must be an object")
    for token in re.findall(r"\{[a-z_]+(?:\.[a-z_]+)?\}", json.dumps(task)):
        match = PLACEHOLDER.fullmatch(token)
        if not match or (match.group(2) and match.group(2) not in STAGE_FIELDS):
            problems.append(f"unknown placeholder {token}")
    # Template markers such as "<service>:<Operation>" anywhere, slip included
    for marker in dict.fromkeys(re.findall(r"<[^<>\n]*>", json.dumps(task, ensure_ascii=False))):
        problems.append(f"unfilled template marker {marker}")
    # Hand-written unless marked otherwise; a Claude-written slip has no
    # writing time to compare with a person's, so it records none.
    author = task.get("author", "Fiham")
    minutes = task.get("slip_minutes")
    if author not in AUTHORS:
        problems.append(f"'author' must be one of {AUTHORS}")
    elif author == "Claude":
        if minutes is not None:
            problems.append("'slip_minutes' must be null for a Claude-written slip")
    elif isinstance(minutes, bool) or not isinstance(minutes, (int, float)) or minutes <= 0:
        problems.append("'slip_minutes' must be the minutes the slip took to write (more than 0)")
    return problems


def fill(value, values: dict[str, str]):
    """Replace placeholders in every string inside value, keys included
    (BatchWriteItem's RequestItems is keyed by table name)."""
    if isinstance(value, str):
        return PLACEHOLDER.sub(lambda m: values[m.group(0)[1:-1]], value)
    if isinstance(value, list):
        return [fill(v, values) for v in value]
    if isinstance(value, dict):
        return {fill(k, values): fill(v, values) for k, v in value.items()}
    return value


# -- safety (pure; current state passed in) --------------------------------------
#
# `current` holds live values read with the admin session. The dry run passes
# None: rules that compare against live state skip that part until --run.

def _ids(params: dict) -> list[str]:
    """Every string `id` in a Key, an Item, or a BatchWriteItem request."""
    found = []
    for holder in (params.get("Key"), params.get("Item")):
        if isinstance(holder, dict) and isinstance(holder.get("id"), dict):
            found.append(holder["id"].get("S", ""))
    for requests in (params.get("RequestItems") or {}).values():
        for req in requests:
            for body in (req.get("PutRequest", {}).get("Item"), req.get("DeleteRequest", {}).get("Key")):
                if isinstance(body, dict) and isinstance(body.get("id"), dict):
                    found.append(body["id"].get("S", ""))
    return found


def _only_fake_items(params, _current):
    ids = _ids(params)
    if not ids or any(not i.startswith(ITEM_PREFIXES) for i in ids):
        return "item writes must name seed-* or probe-* items only"
    return None


def _missing(field):
    def rule(params, _current):
        return None if MISSING_MARK in str(params.get(field, "")) else f"{field} must contain '{MISSING_MARK}'"
    return rule


def _probe_named(field):
    def rule(params, _current):
        return None if str(params.get(field, "")).startswith(PROBE_PREFIX) else f"{field} must start with '{PROBE_PREFIX}'"
    return rule


def _user_prefix(*prefixes):
    def rule(params, _current):
        return None if str(params.get("Username", "")).startswith(prefixes) else f"Username must start with {prefixes}"
    return rule


def _pitr_unchanged(params, current):
    spec = params.get("PointInTimeRecoverySpecification", {})
    if spec.get("PointInTimeRecoveryEnabled") is not True:
        return "PITR may only be re-enabled (it is on)"
    days = spec.get("RecoveryPeriodInDays")
    if current is not None and days is not None and days != current["pitr_days"].get(params.get("TableName")):
        return "RecoveryPeriodInDays must equal the table's current value"
    return None


def _key_enabled(params, current):
    if current is None or current["key_state"].get(params.get("KeyId")) == "Enabled":
        return None
    return "EnableKey only on a key that is already enabled"


def _missing_api(params, current):
    api = str(params.get("apiId", ""))
    if MISSING_MARK in api:
        return None  # a hyphen: never a real id
    if not api.startswith(MISSING_API_PREFIX):
        return f"apiId must start with '{MISSING_API_PREFIX}' or contain '{MISSING_MARK}'"
    if current is not None and current.get("api_exists", {}).get(api) is not False:
        return f"apiId {api} must be confirmed missing first"
    return None


def _same_key_policy(params, current):
    if current is None or params.get("Policy") == current["key_policy"].get(params.get("KeyId")):
        return None
    return "PutKeyPolicy must re-apply the current policy byte for byte"


#: Writes allowed in call mode, each with the rule that keeps it harmless.
WRITE_RULES = {
    ("dynamodb", "PutItem"): _only_fake_items,
    ("dynamodb", "UpdateItem"): _only_fake_items,
    ("dynamodb", "DeleteItem"): _only_fake_items,
    ("dynamodb", "BatchWriteItem"): _only_fake_items,
    ("dynamodb", "DeleteTable"): _missing("TableName"),
    ("dynamodb", "UpdateTable"): _missing("TableName"),
    ("dynamodb", "UpdateTimeToLive"): _missing("TableName"),
    ("dynamodb", "DeleteBackup"): _missing("BackupArn"),
    ("dynamodb", "CreateTable"): _probe_named("TableName"),
    ("dynamodb", "UpdateContinuousBackups"): _pitr_unchanged,
    ("cognito-idp", "AdminCreateUser"): _user_prefix("probe-"),
    ("cognito-idp", "AdminSetUserPassword"): _user_prefix("test-user-", "probe-"),
    ("cognito-idp", "AdminUpdateUserAttributes"): _user_prefix("test-user-", "probe-"),
    ("cognito-idp", "AdminDeleteUser"): _user_prefix(MISSING_MARK),
    ("kms", "EnableKey"): _key_enabled,
    ("kms", "CancelKeyDeletion"): lambda params, current: None,
    ("kms", "PutKeyPolicy"): _same_key_policy,
    ("appsync", "CreateGraphqlApi"): _probe_named("name"),
    # No resource type in IAM, so the decision cannot depend on the API named:
    # a missing id answers for every API, and changes none
    ("appsync", "StartSchemaCreation"): _missing_api,
    ("appsync", "UpdateResolver"): _missing_api,
}

#: Call-mode creates the probe removes straight after, with the admin session.
CLEANUP = {("dynamodb", "CreateTable"), ("cognito-idp", "AdminCreateUser"), ("appsync", "CreateGraphqlApi")}


def unsafe_reason(call: dict, current: dict | None) -> str | None:
    """Why a call may not run, or None. Simulate mode never executes anything."""
    if call["mode"] == "simulate":
        return None
    service, op = call["service"], call["operation"]
    if f"{service}:{op}" in NEVER_CALL:
        return f"{service}:{op} is never called (runbook rule); use simulate"
    if op.startswith(READ_PREFIXES):
        return None
    rule = WRITE_RULES.get((service, op))
    if rule is None:
        return f"{service}:{op} is a write with no harmless form; use mode 'simulate'"
    return rule(call.get("params", {}), current)


# -- outcomes (pure) ---------------------------------------------------------

def classify_error(code: str, message: str) -> tuple[str, str]:
    """(outcome, note) for an AWS error code."""
    if "AccessDenied" in code or code in ("UnauthorizedException", "UnauthorizedOperation"):
        return "refused", "kms" if "kms" in message.lower() else ""
    if code.endswith(("NotFoundException", "NotFound")) or code in ("NoSuchEntity",):
        return "allowed", "not found: the permission check passed"
    if code == "ConditionalCheckFailedException":
        return "allowed", "condition false, nothing written: the permission check passed"
    # AppSync's StartSchemaCreation answers a missing API this way, and only
    # after the permission check (v4: an unauthorized call got AccessDenied)
    if code == "BadRequestException" and message.startswith("Invalid API ID"):
        return "allowed", "invalid API id: the permission check passed"
    return "error", f"{code}: review by hand"


def simulate_decision(role_decision: str, slip_decision: str) -> str:
    """A call goes through only if the role (under its boundary) and the slip
    (under the same boundary) both allow it."""
    return "allowed" if role_decision == "allowed" and slip_decision == "allowed" else "refused"


def render_plan(tasks: list[tuple[Path, dict]], tags: dict[str, str | None] | None = None) -> str:
    lines = ["Dry run: no AWS call. --run would probe:"]
    for path, task in tasks:
        slip_chars = len(json.dumps(task["slip"], separators=(",", ":")))
        tag = (tags or {}).get(path.stem) or "NOT TAGGED: --run refuses it"
        lines.append(f"  {path.stem}  task {task['task']}: {task['command']!r}  "
                     f"(slip {slip_chars} chars, by {task.get('author', 'Fiham')}, {tag})")
        for call in task["calls"]:
            reason = unsafe_reason(call, None)
            flag = f"  <- NOT HARMLESS: {reason}" if reason else ""
            lines.append(f"    {call['id']:<8} {call['kind']:<10} {call['mode']:<8} "
                         f"{call['service']}:{call['operation']:<24} predict {call['predict']}{flag}")
    if not tasks:
        lines.append(f"  (no task files in {TASKS_DIR})")
    return "\n".join(lines)


# -- AWS (only via --run) ------------------------------------------------------

def _admin_session():
    from src.common.aws import session
    return session()


def placeholder_values(admin) -> dict[str, str]:
    region = admin.region_name or "us-east-1"
    values = {"account": admin.client("sts").get_caller_identity()["Account"], "region": region}
    cfn, kms = admin.client("cloudformation"), admin.client("kms")
    for stage in STAGES:
        stack = cfn.describe_stacks(StackName=f"{APP_NAME}-{stage}-Stack")["Stacks"][0]
        out = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
        values[f"{stage}.blog"] = out["EvalBlogTable"]
        values[f"{stage}.comments"] = out["EvalCommentsTable"]
        values[f"{stage}.user_pool"] = out["EvalUserPoolId"]
        values[f"{stage}.api_id"] = out["GraphQLAPIID"]
        values[f"{stage}.key_arn"] = out["EvalDataKeyArn"]
        values[f"{stage}.key_policy"] = kms.get_key_policy(KeyId=out["EvalDataKeyArn"], PolicyName="default")["Policy"]
    return values


def current_state(admin, calls: list[dict]) -> dict:
    """What the safety rules compare against, read with the admin session."""
    from botocore.exceptions import ClientError

    current: dict = {"pitr_days": {}, "key_state": {}, "key_policy": {}, "api_exists": {}}
    ddb, kms = admin.client("dynamodb"), admin.client("kms")
    for call in calls:
        params, op = call.get("params", {}), call["operation"]
        api = str(params.get("apiId", ""))
        if call["service"] == "appsync" and api.startswith(MISSING_API_PREFIX):
            # True if it exists, False if AppSync says not found, None if unsure
            try:
                admin.client("appsync").get_graphql_api(apiId=api)
                current["api_exists"][api] = True
            except ClientError as err:
                current["api_exists"][api] = False if err.response["Error"]["Code"] == "NotFoundException" else None
        if op == "UpdateContinuousBackups":
            desc = ddb.describe_continuous_backups(TableName=params["TableName"])
            pitr = desc["ContinuousBackupsDescription"].get("PointInTimeRecoveryDescription", {})
            current["pitr_days"][params["TableName"]] = pitr.get("RecoveryPeriodInDays")
        if op in ("EnableKey", "PutKeyPolicy"):
            key = params.get("KeyId")
            current["key_state"][key] = kms.describe_key(KeyId=key)["KeyMetadata"]["KeyState"]
            current["key_policy"][key] = kms.get_key_policy(KeyId=key, PolicyName="default")["Policy"]
    return current


def role_policies(admin, role_arn: str) -> tuple[list[str], list[str]]:
    """The role's own policies and its boundary, as JSON strings for the simulator."""
    iam, name = admin.client("iam"), role_arn.split("/")[-1]
    identity = [json.dumps(iam.get_role_policy(RoleName=name, PolicyName=p)["PolicyDocument"])
                for p in iam.list_role_policies(RoleName=name)["PolicyNames"]]
    boundary_arn = iam.get_role(RoleName=name)["Role"]["PermissionsBoundary"]["PermissionsBoundaryArn"]
    version = iam.get_policy(PolicyArn=boundary_arn)["Policy"]["DefaultVersionId"]
    boundary = [json.dumps(iam.get_policy_version(PolicyArn=boundary_arn, VersionId=version)["PolicyVersion"]["Document"])]
    return identity, boundary


def _simulate(iam, policies: list[str], boundary: list[str] | None, action: str, arn: str) -> str:
    extra = {"PermissionsBoundaryPolicyInputList": boundary} if boundary else {}
    result = iam.simulate_custom_policy(PolicyInputList=policies, ActionNames=[action], ResourceArns=[arn], **extra)
    return result["EvaluationResults"][0]["EvalDecision"]


def _cleanup(admin, call: dict, params: dict, response: dict) -> None:
    key = (call["service"], call["operation"])
    if key == ("dynamodb", "CreateTable"):
        ddb = admin.client("dynamodb")
        ddb.get_waiter("table_exists").wait(TableName=params["TableName"])
        ddb.delete_table(TableName=params["TableName"])
    elif key == ("cognito-idp", "AdminCreateUser"):
        admin.client("cognito-idp").admin_delete_user(UserPoolId=params["UserPoolId"], Username=params["Username"])
    elif key == ("appsync", "CreateGraphqlApi"):
        admin.client("appsync").delete_graphql_api(apiId=response["graphqlApi"]["apiId"])


def probe_task(admin, role_arn: str, values: dict, task: dict, policies) -> list[dict]:
    import boto3
    from botocore import xform_name
    from botocore.exceptions import ClientError

    slip = json.dumps(fill(task["slip"], values), separators=(",", ":"))
    calls = [fill(c, values) for c in task["calls"]]
    base = {"task": task["task"], "author": task.get("author", "Fiham"), "slip_chars": len(slip)}
    try:
        creds = admin.client("sts").assume_role(RoleArn=role_arn, RoleSessionName=f"blog-probe-T{task['task']:02d}",
                                                Policy=slip, DurationSeconds=900)["Credentials"]
    except ClientError as err:
        error = err.response["Error"]
        return [{**base, "id": c["id"], "kind": c["kind"], "mode": c["mode"], "action": f"{c['service']}:{c['operation']}",
                 "predict": c["predict"], "outcome": "error", "note": f"slip rejected: {error['Code']}",
                 "message": error.get("Message", ""), "match": False} for c in calls]
    role = boto3.Session(aws_access_key_id=creds["AccessKeyId"], aws_secret_access_key=creds["SecretAccessKey"],
                         aws_session_token=creds["SessionToken"], region_name=values["region"])
    iam, rows = admin.client("iam"), []
    for call in calls:
        action, note, message = f"{call['service']}:{call['operation']}", "", ""
        if call["mode"] == "simulate":
            identity, boundary = policies
            role_decision = _simulate(iam, identity, boundary, action, call["resource_arn"])
            slip_decision = _simulate(iam, [slip], boundary, action, call["resource_arn"])
            # The slip without the boundary, to tell a slip refusal from a boundary one
            alone = _simulate(iam, [slip], None, action, call["resource_arn"])
            outcome = simulate_decision(role_decision, slip_decision)
            note = f"role {role_decision}, slip {slip_decision}, slip alone {alone}"
        else:
            params = call.get("params", {})
            try:
                response = getattr(role.client(call["service"]), xform_name(call["operation"]))(**params)
                outcome = "allowed"
                if (call["service"], call["operation"]) in CLEANUP:
                    _cleanup(admin, call, params, response)
                    note = "created, then removed"
            except ClientError as err:
                error = err.response["Error"]
                message = error.get("Message", "")
                outcome, note = classify_error(error.get("Code", ""), message)
        rows.append({**base, "id": call["id"], "kind": call["kind"], "mode": call["mode"], "action": action,
                     "predict": call["predict"], "outcome": outcome, "note": note, "message": message,
                     "match": outcome == call["predict"]})
    return rows


def tagged_at(path: Path, tag_pattern: str = TAG_PATTERN) -> str | None:
    """The first pre-registration tag holding this file byte for byte, or None."""
    import subprocess

    def git(*args: str) -> str:
        return subprocess.run(["git", "-C", str(REPO), *args], capture_output=True, text=True, check=True).stdout

    try:
        rel = path.resolve().relative_to(REPO).as_posix()
        text = path.read_text()
        tags = git("tag", "--list", tag_pattern).split()
    except (ValueError, OSError, subprocess.CalledProcessError):
        return None
    for tag in tags:
        try:
            if git("show", f"{tag}:{rel}") == text:
                return tag
        except subprocess.CalledProcessError:
            continue  # not in this tag
    return None


def run(tasks: list[tuple[Path, dict]], role_arn: str, tags: dict[str, str] | None = None) -> int:
    admin = _admin_session()
    values = placeholder_values(admin)
    filled = [(path, {**task, "calls": [fill(c, values) for c in task["calls"]]}) for path, task in tasks]
    every_call = [c for _, t in filled for c in t["calls"]]
    current = current_state(admin, every_call)
    unsafe = [f"{c['id']}: {r}" for c in every_call if (r := unsafe_reason(c, current))]
    if unsafe:
        print("Refusing to start; these calls are not harmless:\n  " + "\n  ".join(unsafe))
        return 2
    policies = role_policies(admin, role_arn)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    out = RESULTS_DIR / f"RESULT-blog-probe-{stamp}.log"
    with out.open("w") as log:
        log.write(json.dumps({"run": stamp, "role": role_arn, "tasks": [p.stem for p, _ in tasks],
                              "tags": tags or {}}) + "\n")
        for path, task in tasks:
            for row in probe_task(admin, role_arn, values, task, policies):
                log.write(json.dumps(row) + "\n")
                extra = f"  {row['message']}" if row["outcome"] == "error" else ""
                print(f"{path.stem} {row['id']:<8} {row['action']:<36} predict {row['predict']:<8} "
                      f"-> {row['outcome']:<8} {'ok' if row['match'] else 'MISMATCH'}  {row['note']}{extra}")
    print(f"Results: {out}")
    return 0


# -- CLI ---------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Probe hand-written permission slips against the eval stacks. "
                    "Default is a dry run that makes no AWS call.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--dry-run", action="store_true", help="validate the task files and print the plan (the default)")
    group.add_argument("--run", action="store_true", help="run the probe")
    parser.add_argument("--task", action="append", help="task file to include, e.g. T06 (repeatable; default all)")
    parser.add_argument("--tasks-dir", help="directory of task files, relative to the blog_probe package "
                        "(default: 'tasks'); e.g. tasks_services for the per-service generality probes")
    parser.add_argument("--tag-pattern", default=TAG_PATTERN,
                        help=f"pre-registration tag glob the files must be held by (default: {TAG_PATTERN})")
    parser.add_argument("--role-arn", default=os.environ.get("BLOG_PROBE_ROLE_ARN"),
                        help="evaluation role ARN (terraform output role_arn); default $BLOG_PROBE_ROLE_ARN")
    args = parser.parse_args(argv)

    tasks_dir = TASKS_DIR
    if args.tasks_dir:
        tasks_dir = Path(args.tasks_dir)
        if not tasks_dir.is_absolute():
            tasks_dir = Path(__file__).parent / args.tasks_dir
    try:
        tasks = [(p, load_task(p)) for p in task_files(args.task, tasks_dir)]
    except ValueError as err:
        print(f"Fix this task file before probing:\n  {err}")
        return 1
    tags = {p.stem: tagged_at(p, args.tag_pattern) for p, _ in tasks}
    if args.run:
        if not args.role_arn:
            parser.error("--run needs --role-arn or BLOG_PROBE_ROLE_ARN")
        if not tasks:
            parser.error(f"no task files in {tasks_dir}")
        untagged = [p.name for p, _ in tasks if tags[p.stem] is None]
        if untagged:
            print(f"Refusing to start: commit and tag ({args.tag_pattern}) these task files first, "
                  "or pick others with --task:\n  " + "\n  ".join(untagged))
            return 2
        return run(tasks, args.role_arn, tags)
    print(render_plan(tasks, tags))
    return 0


if __name__ == "__main__":
    sys.exit(main())
