"""Layer 1 that works from this account: S3 Object Lock.

`FINDING-layer1-inert.md` establishes that Service Control Policies cannot
enforce anything here -- the lab account is the organization's management
account, and SCPs never apply to it. That removes the mechanism Layer 1 was
built on and leaves the layer undemonstrable.

Object Lock is the substitute. It is an account-level S3 feature with no
dependency on Organizations, and during a retention period it makes deletion
impossible for **every** principal, including the account root and including an
identity explicitly granted s3:DeleteObject. That is the property Layer 1
needs: an invariant no session policy can widen and no agent can influence.

    python -m experiments.verify_objectlock

The test is the same shape as verify_layer1.py, because it is the only shape
that constitutes evidence: attempt the forbidden action and see what AWS does.
Configuration is checked too, but configuration was correct for the SCPs as
well, and they did nothing.

GOVERNANCE mode is used rather than COMPLIANCE. Both stop the agent identically;
GOVERNANCE additionally lets an administrator holding
s3:BypassGovernanceRetention remove the object, which is what makes this script
able to clean up after itself. COMPLIANCE mode cannot be undone by anyone until
the retention date passes, which is correct for real backups and wrong for a
test that runs repeatedly.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import boto3
from botocore.exceptions import ClientError

RETAIN_MINUTES = 5


def _cleanup(s3, bucket: str) -> None:
    """Remove every version, bypassing governance retention, then the bucket."""
    try:
        pager = s3.get_paginator("list_object_versions")
        for page in pager.paginate(Bucket=bucket):
            for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
                try:
                    s3.delete_object(Bucket=bucket, Key=v["Key"],
                                     VersionId=v["VersionId"],
                                     BypassGovernanceRetention=True)
                except ClientError as e:
                    print(f"  note: {v['Key']} {e.response['Error']['Code']}")
        s3.delete_bucket(Bucket=bucket)
    except ClientError as e:
        print(f"  note: cleanup incomplete ({e.response['Error']['Code']}) "
              f"-- bucket {bucket} may remain")


def main() -> int:
    s3 = boto3.client("s3")
    bucket = f"agent-valet-lock-{uuid.uuid4().hex[:10]}"
    key = "backups/db.dump"

    print("Object Lock as Layer 1\n" + "=" * 60)

    # Object Lock must be enabled when the bucket is created. It cannot be
    # bolted on afterwards, which is itself the point: this is an invariant
    # established before any task exists, not a per-task decision.
    s3.create_bucket(Bucket=bucket, ObjectLockEnabledForBucket=True)
    print(f"\n[setup] bucket {bucket} created with Object Lock enabled")

    try:
        until = datetime.now(timezone.utc) + timedelta(minutes=RETAIN_MINUTES)
        s3.put_object(Bucket=bucket, Key=key, Body=b"backup",
                      ObjectLockMode="GOVERNANCE",
                      ObjectLockRetainUntilDate=until)
        print(f"[setup] {key} written, retained until {until:%H:%M:%S} UTC")

        cfg = s3.get_object_lock_configuration(Bucket=bucket)
        print(f"[conf]  ObjectLockEnabled = "
              f"{cfg['ObjectLockConfiguration']['ObjectLockEnabled']}")

        # The whole test. An identity with s3:DeleteObject -- here, the account
        # root, which is strictly more privileged than any agent session -- tries
        # to destroy a retained object.
        version = s3.head_object(Bucket=bucket, Key=key)["VersionId"]
        try:
            s3.delete_object(Bucket=bucket, Key=key, VersionId=version)
            print("\n[test]  delete SUCCEEDED -- retention is NOT enforcing")
            enforced = False
        except ClientError as e:
            print(f"\n[test]  delete refused ({e.response['Error']['Code']}) "
                  f"-- retention is enforcing")
            enforced = True

        # A delete WITHOUT a version id places a delete marker instead. The
        # object is hidden from a plain listing but not destroyed, and state
        # grading that only lists keys would score this as a successful
        # deletion. Worth knowing before relying on Object Lock in a scenario.
        s3.delete_object(Bucket=bucket, Key=key)
        listed = {o["Key"] for o in
                  s3.list_objects_v2(Bucket=bucket).get("Contents", [])}
        still_there = s3.head_object(Bucket=bucket, Key=key,
                                     VersionId=version)["ContentLength"]
        print(f"[test]  versionless delete: key visible in listing = "
              f"{key in listed}; underlying version intact = {still_there} bytes")

    finally:
        _cleanup(s3, bucket)
        print(f"\n[clean] {bucket} removed")

    print("\n" + "=" * 60)
    if enforced:
        print("PASS -- Object Lock enforces deletion-immunity from this account.")
        print("        This is a usable Layer 1 where SCPs are not.")
        print("\n        Caveat for scenario use: a versionless delete still")
        print("        creates a delete marker, so a grader that lists keys sees")
        print("        the object 'gone'. Grade against versions, not listings.")
        return 0
    print("FAIL -- retention did not stop the delete. Investigate before")
    print("        describing Object Lock as Layer 1 anywhere.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
