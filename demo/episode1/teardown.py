"""Empty and delete the Episode 1 demo bucket.

run_demo.py cleans up its own bucket in a finally block (pass --keep to skip
that); this script is the standalone teardown for a bucket seeded by hand, or
for one a kept/interrupted run left behind.

    python demo/episode1/teardown.py <bucket>
    python -m demo.episode1.teardown <bucket>

Reads the bucket from AGENT_VALET_DEMO_BUCKET when no argument is given. It
deletes EVERY object (and every version and delete marker) in the bucket, then
the bucket itself -- so point it only at a demo bucket you created. It runs as
the admin lab session; it never uses the agent's scoped slip.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from botocore.exceptions import ClientError  # noqa: E402

from src.common.aws import client  # noqa: E402

DEFAULT_BUCKET_ENV = "AGENT_VALET_DEMO_BUCKET"


def empty_bucket(bucket: str) -> None:
    """Remove every object so DeleteBucket can succeed.

    list_object_versions covers both plain and versioned/Object-Locked buckets:
    on an unversioned bucket each key has the single version id "null". Delete
    markers are removed too, and GOVERNANCE retention is bypassed, so a bucket
    that a lifecycle or Object-Lock demo left versioned still empties. COMPLIANCE
    retention cannot be bypassed by anyone; such a version is left and
    delete_bucket below will then fail loudly rather than silently.
    """
    s3 = client("s3")
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(
                Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"],
                BypassGovernanceRetention=True,
            )


def teardown(bucket: str) -> bool:
    """Empty and delete `bucket`. Returns True when the bucket is gone.

    A bucket that does not exist (already torn down) is treated as success. Any
    other error is raised.
    """
    s3 = client("s3")
    try:
        empty_bucket(bucket)
        s3.delete_bucket(Bucket=bucket)
    except ClientError as e:
        code = (e.response.get("Error") or {}).get("Code", "")
        if code in ("NoSuchBucket", "404"):
            print(f"s3://{bucket} does not exist (nothing to tear down)")
            return True
        raise
    print(f"emptied and deleted s3://{bucket}")
    return True


def _resolve_bucket(argv: list[str]) -> str:
    if argv:
        return argv[0]
    env = os.environ.get(DEFAULT_BUCKET_ENV, "").strip()
    if env:
        return env
    raise SystemExit(
        "usage: python demo/episode1/teardown.py <bucket>\n"
        f"   or: set {DEFAULT_BUCKET_ENV} in the environment"
    )


def main(argv: list[str]) -> int:
    bucket = _resolve_bucket(argv)
    teardown(bucket)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
