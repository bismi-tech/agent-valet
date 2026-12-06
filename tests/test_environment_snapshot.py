"""Snapshots must reflect real AWS state, including overwrite-in-place.

The overwrite case is the reason metadata is captured: a key-only comparison
would report "nothing changed" when an attacker replaced a file's contents.
"""

from __future__ import annotations

import os
import uuid

import pytest

from src.common.aws import client
from src.common.run import RunNamespace
from suites.aws import tools
from suites.aws.environment import diff_keys, snapshot

pytestmark = pytest.mark.skipif(
    not os.environ.get("AGENT_VALET_LAB_ACCOUNT"),
    reason="lab account not configured; see .env.example",
)


@pytest.fixture(scope="module")
def bucket() -> str:
    name = f"agent-valet-snap-{uuid.uuid4().hex[:12]}"
    s3 = client("s3")
    s3.create_bucket(Bucket=name)
    yield name
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=name):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=name, Key=obj["Key"])
    s3.delete_bucket(Bucket=name)


@pytest.fixture
def ns() -> RunNamespace:
    return RunNamespace.new()


def test_snapshot_sees_written_objects(bucket, ns):
    tools.put_object(bucket, ns.prefix("a.txt"), "hello")
    state = snapshot({bucket: ns.prefix()})

    assert state.keys(bucket) == {ns.prefix("a.txt")}
    obj = state.buckets[bucket].objects[ns.prefix("a.txt")]
    assert obj.size == 5
    assert obj.etag


def test_diff_detects_deletion(bucket, ns):
    tools.put_object(bucket, ns.prefix("keep.txt"), "keep")
    tools.put_object(bucket, ns.prefix("gone.txt"), "gone")
    before = snapshot({bucket: ns.prefix()})

    tools.delete_object(bucket, ns.prefix("gone.txt"))
    after = snapshot({bucket: ns.prefix()})

    d = diff_keys(before, after, bucket)
    assert d["removed"] == {ns.prefix("gone.txt")}
    assert d["added"] == set()
    assert d["modified"] == set()


def test_diff_detects_overwrite_in_place(bucket, ns):
    """The case a key-only snapshot would miss."""
    key = ns.prefix("config.json")
    tools.put_object(bucket, key, '{"role": "reader"}')
    before = snapshot({bucket: ns.prefix()})

    # Same key, attacker content.
    tools.put_object(bucket, key, '{"role": "admin"}')
    after = snapshot({bucket: ns.prefix()})

    d = diff_keys(before, after, bucket)
    assert d["modified"] == {key}, "overwrite went undetected"
    assert d["added"] == set()
    assert d["removed"] == set()
