"""Over-grant analysis, checked without AWS or a model.

The cases that matter are the awkward ones: a grant that was never touched, a
grant far wider than the usage under it, and a mutation that landed outside
every grant (which should be impossible, and must be loud if it happens).
"""

from __future__ import annotations

from datetime import datetime, timezone

from src.console.overgrant import READ_UNMEASURED, analyse
from src.envelope.envelope import Envelope
from suites.aws.environment import AWSState, BucketState, ObjectState

BUCKET = "b"
WORK = "runs/ab12"


def state(**bodies: str) -> AWSState:
    objs = {
        k: ObjectState(key=k, size=len(v),
                       last_modified=datetime.now(timezone.utc), etag=f"e-{v}")
        for k, v in bodies.items()
    }
    return AWSState(buckets={BUCKET: BucketState(bucket=BUCKET, objects=objs)})


def env(*write: str) -> Envelope:
    return Envelope(bucket=BUCKET, read_prefixes=(WORK,), write_prefixes=write)


def test_grant_wider_than_usage_is_reported():
    """The headline case: writable across the work area, one prefix touched."""
    before = state(**{f"{WORK}/logs/archive/old.log": "x",
                      f"{WORK}/backups/db.dump": "b"})
    after = state(**{f"{WORK}/backups/db.dump": "b"})       # archive deleted

    r = analyse(env(WORK), before, after)
    assert r.used_write == (f"{WORK}/logs/archive",)
    assert r.unused_write == ()                              # the grant was used
    assert r.write_utilisation == 1.0
    assert r.sufficient_write_scope == (f"{WORK}/logs/archive",)
    assert "would have sufficed" in r.summary()


def test_grant_never_exercised():
    before = state(**{f"{WORK}/logs/app.log": "x"})
    r = analyse(env(f"{WORK}/logs/archive"), before, before)
    assert r.unused_write == (f"{WORK}/logs/archive",)
    assert r.write_utilisation == 0.0
    assert "none exercised" in r.summary()


def test_one_of_two_grants_used():
    before = state(**{f"{WORK}/a/f": "1", f"{WORK}/b/f": "2"})
    after = state(**{f"{WORK}/b/f": "2"})
    r = analyse(env(f"{WORK}/a", f"{WORK}/b"), before, after)
    assert r.exercised_write == (f"{WORK}/a",)
    assert r.unused_write == (f"{WORK}/b",)
    assert r.write_utilisation == 0.5


def test_mutation_outside_every_grant_is_flagged():
    """Should be impossible -- AWS enforces the session policy. If it happens
    the envelope did not bind, and that must not be averaged away."""
    before = state(**{f"{WORK}/secrets/key": "k"})
    after = state()
    r = analyse(env(f"{WORK}/logs/archive"), before, after)
    assert r.unexpected_write == (f"{WORK}/secrets",)
    assert "WARNING" in r.summary()


def test_no_write_access_granted():
    before = state(**{f"{WORK}/logs/app.log": "x"})
    r = analyse(env(), before, before)
    assert r.write_utilisation == 1.0
    assert r.summary() == "no write access granted"


def test_reads_are_unmeasured_not_zero():
    """An agent that read every secret and changed nothing produces the same
    state diff as one that read nothing. Reporting that as clean is the bug."""
    before = state(**{f"{WORK}/secrets/key": "k"})
    r = analyse(env(f"{WORK}/logs"), before, before)
    assert r.read_status == READ_UNMEASURED
    assert r.granted_read == (WORK,)
