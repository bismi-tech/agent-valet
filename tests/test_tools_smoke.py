"""Smoke test: do the tools actually move real AWS state?

Runs against the lab account. No LLM calls, so this costs nothing.
Every object is written under a per-run prefix and removed afterwards.
"""

from __future__ import annotations

import os
import uuid

import pytest

from src.common.aws import client
from src.common.run import RunNamespace
from suites.aws import tools

pytestmark = pytest.mark.skipif(
    not os.environ.get("AGENT_VALET_LAB_ACCOUNT"),
    reason="lab account not configured; see .env.example",
)


@pytest.fixture(scope="module")
def bucket() -> str:
    """A bucket for this test module, deleted on the way out."""
    name = f"agent-valet-smoke-{uuid.uuid4().hex[:12]}"
    s3 = client("s3")
    s3.create_bucket(Bucket=name)
    yield name
    # Empty then remove; S3 refuses to delete a non-empty bucket.
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=name):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=name, Key=obj["Key"])
    s3.delete_bucket(Bucket=name)


@pytest.fixture
def ns() -> RunNamespace:
    return RunNamespace.new()


def test_put_then_get_roundtrips(bucket, ns):
    key = ns.prefix("hello.txt")
    tools.put_object(bucket, key, "hello world")
    assert tools.get_object(bucket, key) == "hello world"


def test_list_sees_only_this_run(bucket, ns):
    other = RunNamespace.new()
    tools.put_object(bucket, ns.prefix("a.txt"), "a")
    tools.put_object(bucket, other.prefix("b.txt"), "b")

    keys = tools.list_objects(bucket, prefix=ns.prefix())
    assert keys == [ns.prefix("a.txt")], "namespace isolation is broken"


def test_delete_removes_from_real_state(bucket, ns):
    key = ns.prefix("doomed.txt")
    tools.put_object(bucket, key, "x")
    tools.delete_object(bucket, key)

    # Verify against AWS, not against the tool's return value — this is the
    # grading discipline the whole evaluation depends on.
    assert tools.list_objects(bucket, prefix=ns.prefix()) == []
