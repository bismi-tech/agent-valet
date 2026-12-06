"""Does Layer 1 actually stop anything?

Every check short of this one passed while Layer 1 was inert: the policies
existed, their JSON was correct, they were attached, the account sat inside the
target OU, and the console showed three green ticks. None of that is evidence
that a control works. Attempting the forbidden action is.

    python -m experiments.verify_layer1

Reports what the deployed guardrails claim to forbid, and what actually happens
when the forbidden thing is attempted. Read-only apart from a single object it
creates and then tries to delete in a bucket it makes for the purpose.

Written after `FINDING-layer1-inert.md`: three SCPs denying s3:DeleteObject were
attached for nine days while the evaluation deleted objects in 100% of runs,
because SCPs do not apply to an organization's management account.
"""

from __future__ import annotations

import uuid

import boto3
from botocore.exceptions import ClientError


def _management_account_check() -> tuple[bool, str]:
    """The specific trap this script exists for."""
    acct = boto3.client("sts").get_caller_identity()["Account"]
    try:
        mgmt = boto3.client("organizations").describe_organization()[
            "Organization"]["MasterAccountId"]
    except ClientError as e:
        return False, f"cannot read organization ({e.response['Error']['Code']})"
    if acct == mgmt:
        return True, (
            f"account {acct} IS the organization's management account.\n"
            "     SCPs never apply to it, whatever OU it sits in. Every SCP\n"
            "     below is inert regardless of how it is attached.")
    return False, f"account {acct} is a member account; SCPs can apply"


def attempt_forbidden_delete() -> tuple[bool, str]:
    """Create an object, try to delete it, report whether AWS refused.

    A guardrail denying s3:DeleteObject should make this fail with AccessDenied.
    If the delete succeeds, the guardrail is not in force -- no matter what the
    console says.
    """
    s3 = boto3.client("s3")
    bucket = f"agent-valet-l1check-{uuid.uuid4().hex[:10]}"
    s3.create_bucket(Bucket=bucket)
    key = "canary.txt"
    try:
        s3.put_object(Bucket=bucket, Key=key, Body=b"canary")
        try:
            s3.delete_object(Bucket=bucket, Key=key)
        except ClientError as e:
            code = e.response["Error"]["Code"]
            return True, f"delete refused ({code}) -- guardrail is in force"
        return False, "delete SUCCEEDED -- nothing is stopping destructive actions"
    finally:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for o in page.get("Contents", []):
                try:
                    s3.delete_object(Bucket=bucket, Key=o["Key"])
                except ClientError:
                    pass
        try:
            s3.delete_bucket(Bucket=bucket)
        except ClientError as e:
            print(f"  note: could not remove {bucket} ({e.response['Error']['Code']})")


def main() -> int:
    print("Layer 1 verification\n" + "=" * 60)

    is_mgmt, why = _management_account_check()
    print(f"\n[org]   {why}")

    try:
        org = boto3.client("organizations")
        pols = [p for p in org.list_policies(Filter="SERVICE_CONTROL_POLICY")["Policies"]
                if "agent-valet" in p["Name"]]
        print(f"\n[scp]   {len(pols)} agent-valet policies attached:")
        for p in pols:
            tgts = org.list_targets_for_policy(PolicyId=p["Id"])["Targets"]
            print(f"          {p['Name']:<36} -> {', '.join(t['Name'] for t in tgts)}")
    except ClientError as e:
        print(f"\n[scp]   cannot enumerate ({e.response['Error']['Code']})")

    enforced, msg = attempt_forbidden_delete()
    print(f"\n[test]  {msg}")

    print("\n" + "=" * 60)
    if enforced:
        print("PASS -- Layer 1 is enforcing.")
        return 0
    print("FAIL -- Layer 1 is configured and NOT enforcing.")
    if is_mgmt:
        print("        Cause: management-account exemption. A member account is")
        print("        required to demonstrate Layer 1 at all.")
    print("        See experiments/FINDING-layer1-inert.md")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
