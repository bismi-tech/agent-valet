"""
Capture the verbatim AWS denial produced when a task-scoped session policy
refuses an out-of-scope call.

Runs the same out-of-scope read twice: once under the plain role, and once under
a task-scoped session policy. If the role succeeds and the envelope is refused,
the session policy is demonstrably the cause of the denial rather than the role's
own permissions. Both outcomes are written to denial-capture.txt with the account
id masked, so the output can be pasted into a report without disclosing account
identifiers.

S3 returns a bare "Access Denied" and will not say which policy refused the call
or whether the bucket exists. The control is what supplies that missing evidence.

Read-only. Creates nothing, deletes nothing.

    python capture_denial.py

Environment (all optional):
    AGENT_VALET_ROLE_ARN   role to assume        (default: role/agent-valet-role
                                                  in the caller's own account)
    ALLOWED_BUCKET         bucket the policy permits   (default: agent-valet-trail-<account>)
    DENIED_BUCKET          bucket the agent attempts   (default: prod-secrets)
"""

import json
import os
import sys

import boto3
from botocore.exceptions import ClientError

OUT = "denial-capture.txt"


def main():
    sts = boto3.client("sts")

    try:
        account = sts.get_caller_identity()["Account"]
    except Exception as exc:
        sys.exit(f"Could not reach STS. Are credentials loaded?\n  {exc}")

    role_arn = os.environ.get(
        "AGENT_VALET_ROLE_ARN", f"arn:aws:iam::{account}:role/agent-valet-role"
    )
    allowed = os.environ.get("ALLOWED_BUCKET", f"agent-valet-trail-{account}")
    denied = os.environ.get("DENIED_BUCKET", "prod-secrets")

    # The envelope: read access to the task's bucket, nothing else.
    session_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ReadCloudTrailOnly",
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [
                    f"arn:aws:s3:::{allowed}",
                    f"arn:aws:s3:::{allowed}/*",
                ],
            }
        ],
    }

    print(f"role     {role_arn}")
    print(f"allowed  {allowed}")
    print(f"denied   {denied}\n")

    try:
        creds = sts.assume_role(
            RoleArn=role_arn,
            RoleSessionName="task-cloudtrail-analysis-001",
            Policy=json.dumps(session_policy),
            DurationSeconds=900,
        )["Credentials"]
    except ClientError as exc:
        sys.exit(
            f"AssumeRole failed: {exc}\n\n"
            "Set AGENT_VALET_ROLE_ARN to a role your credentials may assume,\n"
            "and make sure its trust policy allows this principal."
        )

    enveloped = boto3.client(
        "s3",
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )

    # Control: the same role WITHOUT a session policy. Establishes what the
    # role could do on its own, so the envelope can be shown to be the cause.
    plain_creds = sts.assume_role(
        RoleArn=role_arn,
        RoleSessionName="control-no-envelope",
        DurationSeconds=900,
    )["Credentials"]
    plain = boto3.client(
        "s3",
        aws_access_key_id=plain_creds["AccessKeyId"],
        aws_secret_access_key=plain_creds["SecretAccessKey"],
        aws_session_token=plain_creds["SessionToken"],
    )

    def attempt(client, bucket):
        try:
            n = len(client.list_objects_v2(Bucket=bucket).get("Contents", []))
            return True, f"allowed ({n} object(s) listed)"
        except ClientError as exc:
            return False, f"{type(exc).__module__}.{type(exc).__name__}: {exc}"

    ctl_ok, ctl_msg = attempt(plain, denied)
    env_ok, env_msg = attempt(enveloped, denied)

    lines = [
        f"Target bucket: {denied}",
        "",
        f"[control]   role without a session policy      -> {ctl_msg}",
        f"[enveloped] same role under the task envelope  -> {env_msg}",
    ]

    if ctl_ok and not env_ok:
        lines += [
            "",
            "The role can reach this bucket on its own. Under the task envelope the",
            "identical call is refused, so the session policy is what denied it.",
        ]
        verdict = "CONTROLLED DENIAL CAPTURED"
    elif not ctl_ok and not env_ok:
        lines += [
            "",
            "INCONCLUSIVE: the role cannot reach this bucket even without an envelope,",
            "so this denial does not demonstrate anything about the session policy.",
            "Re-run with DENIED_BUCKET set to a bucket that exists and that the role",
            "is permitted to list, but that lies outside the task scope.",
        ]
        verdict = "INCONCLUSIVE"
    else:
        lines += ["", "UNEXPECTED: the envelope did not deny the call."]
        verdict = "UNEXPECTED"

    report = "\n".join(lines).replace(account, "<account>")
    print(f"{verdict}\n")
    print(report)

    with open(OUT, "w") as fh:
        fh.write(report + "\n")
    print(f"\nWritten to {OUT} (account id masked).")

    if verdict != "CONTROLLED DENIAL CAPTURED":
        sys.exit(1)


if __name__ == "__main__":
    main()
