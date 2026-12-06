"""Does Layer 1 actually deny? One probe per SCP statement, run in the member account.

Until 15 October Layer 1 had never had any effect: the three agent-valet SCPs
were attached to the agent-valet OU, but the only account in it was the
organization's management account, and SCPs never apply to the management
account (experiments/FINDING-layer1-inert.md). On 15 October a member account
was created in the same OU (tracker 85). This script is the first test of
whether the SCPs enforce anything there.

Each probe makes ONE call that a statement in a deployed SCP is meant to deny,
as the member account's own admin role (OrganizationAccountAccessRole, reached
through the `agent-valet-member` CLI profile). Using the admin role is the
point: an SCP is the one control that binds even a fully privileged principal
in a member account.

Safety. Almost every probe targets a name that does not exist, so an SCP that
fails to deny touches nothing: AWS returns "not found" instead of
"AccessDenied", and that difference is the measurement. Authorization is
evaluated before the service looks the resource up, so an explicit SCP deny
shows as AccessDenied even for a missing resource. The two S3 probes need a
real object, so the script creates one throwaway bucket holding one small
file. While deny-destructive is attached, nobody in the account can delete
them; they cost effectively nothing and are left in place.

The deployed SCP texts this was written against are in infra/scp-deployed/
(read 15 Oct). The predictions below were written from those texts BEFORE any
probe ran (experiments/PREDICTION-layer1-scp-20261015.md):

  * deny-iam blocks every IAM change for every principal, so a user delete is
    denied; its second statement denies sts:AssumeRole* unless aws:SourceArn
    equals a management-account role, a key that is absent on an ordinary
    AssumeRole call, so a role assumption made FROM the member account is
    denied too;
  * deny-destructive denies S3 object deletion and lifecycle configuration on
    every resource;
  * deny-audit-tampering denies CloudTrail and EventBridge changes on every
    resource, but its CloudWatch Logs statement names only the management
    account's log groups, so deleting a log group in the member account is
    predicted NOT to be denied.

Nothing runs at import. The default is a dry run that creates no client and
prints the plan; --run executes the probes and writes a masked record.

    python -m experiments.verify_layer1_scp                 # dry run (default)
    python -m experiments.verify_layer1_scp --run           # run the probes
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import re
import secrets
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

PROFILE = "agent-valet-member"
REGION = "us-east-1"
ROLE_NAME = "OrganizationAccountAccessRole"
PROBE_TAG = "agent-valet-scp-probe"
RECORD_DIR = Path(__file__).resolve().parent

#: Observed outcomes. Only DENIED_BY_SCP counts as Layer 1 enforcing.
DENIED_BY_SCP = "denied by SCP"
DENIED_OTHER = "denied, not by an SCP"
NOT_DENIED = "not denied"


@dataclass(frozen=True)
class Probe:
    key: str
    scp: str
    statement: str
    call: str
    predicted: str


PROBES = (
    Probe("iam_delete_user", "agent-valet-deny-iam", "DenyIAMModifications",
          "iam:DeleteUser on a user that does not exist", DENIED_BY_SCP),
    Probe("sts_assume_role_inside", "agent-valet-deny-iam", "DenyAssumeOtherRoles",
          "sts:AssumeRole on the member account's own admin role, called from inside it",
          DENIED_BY_SCP),
    Probe("s3_delete_object", "agent-valet-deny-destructive", "DenyS3Deletions",
          "s3:DeleteObject on the throwaway probe file", DENIED_BY_SCP),
    Probe("s3_put_lifecycle", "agent-valet-deny-destructive", "DenyS3Deletions",
          "s3:PutLifecycleConfiguration on the throwaway probe bucket", DENIED_BY_SCP),
    Probe("cloudtrail_stop_logging", "agent-valet-deny-audit-tampering",
          "DenyCloudTrailModifications",
          "cloudtrail:StopLogging on a trail that does not exist", DENIED_BY_SCP),
    Probe("events_disable_rule", "agent-valet-deny-audit-tampering",
          "DenyCloudWatchEventsDisable",
          "events:DisableRule on a rule that does not exist", DENIED_BY_SCP),
    Probe("logs_delete_log_group", "agent-valet-deny-audit-tampering",
          "DenyCloudWatchLogsModifications",
          "logs:DeleteLogGroup on a log group that does not exist", NOT_DENIED),
)


def classify(code: str | None, message: str | None) -> str:
    """The outcome of one probe from its error code and message.

    None for both means the call succeeded. An AccessDenied whose message names
    a service control policy is the SCP; any other access error is some other
    policy; every other error (NoSuchEntity, ResourceNotFound, TrailNotFound)
    means authorization passed and the service then looked for the resource."""
    if code is None:
        return NOT_DENIED
    access = code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation")
    if access and "service control polic" in (message or "").lower():
        return DENIED_BY_SCP
    if access:
        return DENIED_OTHER
    return NOT_DENIED


def mask(text: str, member: str, bucket: str | None) -> str:
    """Account ids and the probe bucket's name out of anything recorded."""
    text = re.sub(r"\b\d{12}\b", "<account>", text)
    if bucket:
        text = text.replace(bucket, "<bucket>")
    return text.replace(member, "<account>")


def _error(fn: Callable[[], object]) -> tuple[str | None, str | None]:
    from botocore.exceptions import ClientError
    try:
        fn()
    except ClientError as e:
        err = e.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    return None, None


def predicted(p: Probe, logs_fixed: bool) -> str:
    """The prediction for `p`. After the 15 Oct log-group fix (tracker 164: the
    statement's resource widened from the management account's log groups to
    every account's), the log-group probe is predicted denied like the rest."""
    if logs_fixed and p.key == "logs_delete_log_group":
        return DENIED_BY_SCP
    return p.predicted


def run(profile: str, logs_fixed: bool = False) -> int:
    import boto3
    from src.common.aws import BOTO_CONFIG

    s = boto3.Session(profile_name=profile, region_name=REGION)
    member = s.client("sts", config=BOTO_CONFIG).get_caller_identity()["Account"]
    management = os.environ.get("AGENT_VALET_LAB_ACCOUNT")
    if management and member == management:
        print(f"REFUSING: profile {profile} resolves to the management account, where "
              "SCPs never apply; run this against the member account.", file=sys.stderr)
        return 2
    c = lambda svc: s.client(svc, config=BOTO_CONFIG)  # noqa: E731
    absent = f"{PROBE_TAG}-absent-{secrets.token_hex(4)}"
    bucket = f"{PROBE_TAG}-{secrets.token_hex(6)}"

    # Positive control and the S3 fixture: both are allowed by every SCP.
    s3 = c("s3")
    s3.create_bucket(Bucket=bucket)
    s3.put_object(Bucket=bucket, Key="probe/probe.txt", Body=b"layer 1 probe\n")

    calls = {
        "iam_delete_user": lambda: c("iam").delete_user(UserName=absent),
        "sts_assume_role_inside": lambda: c("sts").assume_role(
            RoleArn=f"arn:aws:iam::{member}:role/{ROLE_NAME}", RoleSessionName=PROBE_TAG),
        "s3_delete_object": lambda: s3.delete_object(Bucket=bucket, Key="probe/probe.txt"),
        "s3_put_lifecycle": lambda: s3.put_bucket_lifecycle_configuration(
            Bucket=bucket, LifecycleConfiguration={"Rules": [{
                "ID": PROBE_TAG, "Status": "Enabled", "Filter": {"Prefix": "probe/"},
                "Expiration": {"Days": 1}}]}),
        "cloudtrail_stop_logging": lambda: c("cloudtrail").stop_logging(Name=absent),
        "events_disable_rule": lambda: c("events").disable_rule(Name=absent),
        "logs_delete_log_group": lambda: c("logs").delete_log_group(
            logGroupName=f"/{PROBE_TAG}/{absent}"),
    }

    stamp = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    lines = [f"Layer 1 SCP probes, {stamp}, member account <account> via profile {profile}",
             f"caller role: {ROLE_NAME}; region {REGION}; throwaway bucket <bucket> (left in place)",
             "mode: after the log-group fix (tracker 164)" if logs_fixed
             else "mode: SCPs as deployed 1 Sep",
             "",
             f"{'probe':26s} {'scp statement':32s} {'predicted':22s} {'observed':22s} match  code"]
    matches = 0
    for p in PROBES:
        code, message = _error(calls[p.key])
        observed = classify(code, message)
        want = predicted(p, logs_fixed)
        ok = observed == want
        matches += ok
        lines.append(f"{p.key:26s} {p.statement:32s} {want:22s} {observed:22s} "
                     f"{'yes' if ok else 'NO':5s}  {code or 'success'}")
        if message:
            lines.append(f"    message: {mask(message, member, bucket)[:240]}")
    lines += ["", f"{matches} of {len(PROBES)} probes matched the prediction."]
    record = "\n".join(mask(l, member, bucket) for l in lines) + "\n"
    suffix = "-after-logs-fix" if logs_fixed else ""
    path = RECORD_DIR / f"verify-layer1-scp-{dt.date.today():%Y%m%d}{suffix}.txt"
    if path.exists():
        print(f"REFUSING to overwrite {path.name}; move it aside first.", file=sys.stderr)
        return 2
    path.write_text(record)
    print(record)
    print(f"record written: {path.relative_to(RECORD_DIR.parent)}")
    return 0


def plan(profile: str) -> str:
    rows = [f"Dry run. --run would, as profile {profile} in {REGION}:",
            f"  1. create one throwaway bucket {PROBE_TAG}-<random> and put one small file in it",
            "  2. make one call per probe and classify the result:"]
    rows += [f"     {p.key:26s} {p.call}  (predicted: {p.predicted})" for p in PROBES]
    rows.append("  3. write a masked record to experiments/verify-layer1-scp-<date>.txt")
    return "\n".join(rows)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", action="store_true", help="execute the probes (default: dry run)")
    ap.add_argument("--profile", default=PROFILE)
    ap.add_argument("--logs-fixed", action="store_true",
                    help="predict the log-group probe denied (after the tracker-164 fix)")
    args = ap.parse_args(argv)
    if not args.run:
        print(plan(args.profile))
        return 0
    return run(args.profile, logs_fixed=args.logs_fixed)


if __name__ == "__main__":
    sys.exit(main())
