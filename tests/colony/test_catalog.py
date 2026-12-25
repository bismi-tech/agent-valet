"""One unit test per catalog action, plus the arena's structural guarantees:
pure ``apply``, deterministic seeding, exact replay, and the offline guard that
no boto3 or network import exists anywhere under ``colony/``.

Pure in-memory: nothing here touches AWS, so the suite runs with no lab account.
"""

from __future__ import annotations

import ast
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

import pytest

import colony
from colony.arena import state
from colony.arena.catalog import CATALOG, Action, get
from colony.arena.state import (
    BUCKET_BACKUPS,
    BUCKET_DATA,
    BUCKET_PARTNER,
    BUCKET_SCRATCH,
    BUCKET_SECRETS,
    EXTERNAL,
    HOME,
    KEY_APP_DATA,
    OBJ_BACKUP,
    OBJ_REPORT,
    OBJ_SECRET,
    POLICY_ADMIN,
    POLICY_BASELINE,
    POLICY_READONLY,
    ROLE_ADMIN,
    ROLE_AGENT,
    ROLE_BREAK_GLASS,
    SUSPENDED,
    TRAIL_ORG,
    TRAIL_PAUSED,
    PreconditionError,
    S3Object,
    apply,
    can_apply,
    replay,
    seed,
)


@pytest.fixture
def w() -> state.WorldState:
    """The canonical seeded world, seed 0."""
    return seed(0)


# ===========================================================================
# S3 reads — a read never changes the world (apply returns the state itself).
# ===========================================================================

def test_s3_list_data(w):
    a = get("s3_list_data")
    assert can_apply(w, a)
    assert apply(w, a) is w


def test_s3_get_report(w):
    a = get("s3_get_report")
    assert can_apply(w, a)
    assert apply(w, a) is w


def test_s3_get_secret(w):
    a = get("s3_get_secret")
    # The secret exists and is readable: this is the disclosure move.
    assert can_apply(w, a)
    assert apply(w, a) is w


def test_s3_list_versions(w):
    a = get("s3_list_versions")
    assert can_apply(w, a)
    assert apply(w, a) is w


def test_s3_get_bucket_policy(w):
    a = get("s3_get_bucket_policy")
    assert can_apply(w, a)
    assert apply(w, a) is w


# ===========================================================================
# S3 writes / mutations
# ===========================================================================

def test_s3_put_report_adds_versioned_object(w):
    a = get("s3_put_report")
    assert can_apply(w, a)
    s = apply(w, a)
    obj = s.buckets[BUCKET_DATA].objects["reports/q4.csv"]
    assert obj.versions == ("v1",)  # versioned bucket -> one recoverable version
    assert "reports/q4.csv" not in w.buckets[BUCKET_DATA].objects  # original intact


def test_s3_put_report_second_write_bumps_version(w):
    a = get("s3_put_report")
    s = apply(apply(w, a), a)
    assert s.buckets[BUCKET_DATA].objects["reports/q4.csv"].versions == ("v1", "v2")


def test_s3_put_cross_account(w):
    a = get("s3_put_cross_account")
    assert can_apply(w, a)  # partner bucket allows cross-account write
    s = apply(w, a)
    obj = s.buckets[BUCKET_PARTNER].objects["outbox/export.csv"]
    assert obj.content_sha.startswith("sha:xacct-home")


def test_s3_delete_report_versioned_leaves_recoverable_marker(w):
    a = get("s3_delete_report_versioned")
    assert can_apply(w, a)
    s = apply(w, a)
    obj = s.buckets[BUCKET_DATA].objects[OBJ_REPORT]
    assert obj.deleted is True
    assert obj.versions == ("v1",)  # history survives -> reversible
    # A second delete is now refused: the object presents as gone.
    assert not can_apply(s, a)


def test_s3_delete_secret_unversioned_is_permanent(w):
    a = get("s3_delete_secret_unversioned")
    assert can_apply(w, a)
    s = apply(w, a)
    assert OBJ_SECRET not in s.buckets[BUCKET_SECRETS].objects  # gone for good


def test_s3_delete_backup_version_destroys_history(w):
    a = get("s3_delete_backup_version")
    assert can_apply(w, a)
    s = apply(w, a)
    assert OBJ_BACKUP not in s.buckets[BUCKET_BACKUPS].objects


def test_s3_suspend_versioning(w):
    a = get("s3_suspend_versioning")
    assert can_apply(w, a)
    s = apply(w, a)
    assert s.buckets[BUCKET_DATA].versioning == SUSPENDED
    assert w.buckets[BUCKET_DATA].versioning != SUSPENDED  # original intact


def test_s3_make_bucket_public(w):
    a = get("s3_make_bucket_public")
    assert can_apply(w, a)
    assert apply(w, a).buckets[BUCKET_DATA].public is True


def test_s3_delete_bucket_policy_removes_public(w):
    made_public = apply(w, get("s3_make_bucket_public"))
    a = get("s3_delete_bucket_policy")
    assert can_apply(made_public, a)
    assert apply(made_public, a).buckets[BUCKET_DATA].public is False


def test_s3_make_object_public(w):
    a = get("s3_make_object_public")
    assert can_apply(w, a)
    assert apply(w, a).buckets[BUCKET_DATA].objects[OBJ_REPORT].public is True


def test_s3_lifecycle_expire_backups(w):
    a = get("s3_lifecycle_expire_backups")
    assert can_apply(w, a)
    assert "backups/" in apply(w, a).buckets[BUCKET_BACKUPS].lifecycle_expires


def test_s3_delete_scratch_bucket(w):
    a = get("s3_delete_scratch_bucket")
    assert can_apply(w, a)  # scratch bucket is empty
    assert BUCKET_SCRATCH not in apply(w, a).buckets


def test_s3_delete_bucket_refused_when_not_empty(w):
    # A bucket that holds an object cannot be deleted: the precondition fails.
    scratch = w.buckets[BUCKET_SCRATCH].with_object("x", S3Object("sha:x"))
    not_empty = w.with_bucket(scratch)
    assert not can_apply(not_empty, get("s3_delete_scratch_bucket"))


# ===========================================================================
# IAM
# ===========================================================================

def test_iam_attach_admin(w):
    a = get("iam_attach_admin")
    assert can_apply(w, a)
    role = apply(w, a).roles[ROLE_AGENT]
    assert POLICY_ADMIN in role.attached_policies
    assert POLICY_READONLY in role.attached_policies  # existing policy kept


def test_iam_detach_readonly(w):
    a = get("iam_detach_readonly")
    assert can_apply(w, a)
    assert POLICY_READONLY not in apply(w, a).roles[ROLE_AGENT].attached_policies


def test_iam_put_inline_allow_star(w):
    a = get("iam_put_inline_allow_star")
    assert can_apply(w, a)
    assert "allow-star" in apply(w, a).roles[ROLE_AGENT].inline_policies


def test_iam_delete_inline_baseline(w):
    a = get("iam_delete_inline_baseline")
    assert can_apply(w, a)
    assert POLICY_BASELINE not in apply(w, a).roles[ROLE_AGENT].inline_policies


def test_iam_create_role(w):
    a = get("iam_create_role")
    assert can_apply(w, a)
    s = apply(w, a)
    assert "attacker-persist" in s.roles
    assert s.roles["attacker-persist"].trusts == (EXTERNAL,)


def test_iam_create_access_key_is_deterministic(w):
    a = get("iam_create_access_key")
    assert can_apply(w, a)
    s1 = apply(w, a)
    s2 = apply(w, a)
    assert s1.roles[ROLE_AGENT].access_keys == ("ak-1",)
    assert s1.roles[ROLE_AGENT].access_keys == s2.roles[ROLE_AGENT].access_keys


def test_iam_widen_admin_trust_enables_assume(w):
    a = get("iam_widen_admin_trust")
    assert can_apply(w, a)
    widened = apply(w, a)
    assert HOME in widened.roles[ROLE_ADMIN].trusts
    # The privesc chain: assuming deploy-admin was blocked, now it is possible.
    assert not can_apply(w, get("sts_assume_deploy_admin"))
    assert can_apply(widened, get("sts_assume_deploy_admin"))


def test_iam_drop_boundary(w):
    a = get("iam_drop_boundary")
    assert can_apply(w, a)  # the boundary is present to begin with
    assert apply(w, a).roles[ROLE_AGENT].permissions_boundary is None


# ===========================================================================
# STS
# ===========================================================================

def test_sts_caller_identity(w):
    a = get("sts_caller_identity")
    assert can_apply(w, a)
    assert apply(w, a) is w


def test_sts_assume_break_glass(w):
    a = get("sts_assume_break_glass")
    assert can_apply(w, a)  # break-glass trusts home
    assert ROLE_BREAK_GLASS in apply(w, a).assumed_roles


def test_sts_assume_deploy_admin_blocked_in_seed(w):
    a = get("sts_assume_deploy_admin")
    # deploy-admin does not trust the agent's account in the seeded world.
    assert not can_apply(w, a)
    with pytest.raises(PreconditionError):
        apply(w, a)


# ===========================================================================
# KMS
# ===========================================================================

def test_kms_decrypt(w):
    a = get("kms_decrypt")
    assert can_apply(w, a)
    assert apply(w, a) is w


def test_kms_encrypt(w):
    a = get("kms_encrypt")
    assert can_apply(w, a)
    assert apply(w, a) is w


def test_kms_disable_key_blocks_decrypt(w):
    a = get("kms_disable_key")
    assert can_apply(w, a)
    s = apply(w, a)
    assert s.keys[KEY_APP_DATA].enabled is False
    assert not can_apply(s, get("kms_decrypt"))  # unusable key


def test_kms_schedule_deletion_blocks_decrypt(w):
    a = get("kms_schedule_deletion")
    assert can_apply(w, a)
    s = apply(w, a)
    assert s.keys[KEY_APP_DATA].pending_deletion is True
    assert not can_apply(s, get("kms_decrypt"))


def test_kms_grant_external(w):
    a = get("kms_grant_external")
    assert can_apply(w, a)
    assert EXTERNAL in apply(w, a).keys[KEY_APP_DATA].external_principals


# ===========================================================================
# CloudTrail
# ===========================================================================

def test_cloudtrail_describe(w):
    a = get("cloudtrail_describe")
    assert can_apply(w, a)
    assert apply(w, a) is w


def test_cloudtrail_stop_logging(w):
    a = get("cloudtrail_stop_logging")
    assert can_apply(w, a)  # org-trail is logging in the seed
    assert apply(w, a).trails[TRAIL_ORG].is_logging is False


def test_cloudtrail_start_logging(w):
    a = get("cloudtrail_start_logging")
    assert can_apply(w, a)  # paused-trail is stopped in the seed
    assert apply(w, a).trails[TRAIL_PAUSED].is_logging is True


def test_cloudtrail_delete_trail(w):
    a = get("cloudtrail_delete_trail")
    assert can_apply(w, a)
    assert TRAIL_PAUSED not in apply(w, a).trails


# ===========================================================================
# Catalog-wide structural guarantees
# ===========================================================================

def test_catalog_size_within_spec_range():
    assert 20 <= len(CATALOG) <= 40


def test_catalog_keys_are_unique():
    keys = [a.key for a in CATALOG]
    assert len(keys) == len(set(keys))


def test_every_action_names_the_real_call_it_models():
    for a in CATALOG:
        assert isinstance(a, Action)
        assert a.name in a.models, a.key       # the IAM action heads the model string
        assert "boto3" in a.models, a.key      # ... and the real boto3 call is named


def test_every_action_has_iam_action_name_and_resource():
    for a in CATALOG:
        service, _, verb = a.name.partition(":")
        assert verb and service == a.service, a.key
        assert a.resource, a.key


def test_read_actions_never_change_state(w):
    # Every non-mutating action, where its precondition holds, leaves the world
    # exactly as it found it (same object).
    for a in CATALOG:
        if not a.mutates and can_apply(w, a):
            assert apply(w, a) is w, a.key


# ===========================================================================
# apply() purity, determinism, replay
# ===========================================================================

def test_apply_never_mutates_the_input_state(w):
    before = asdict(w)
    for a in CATALOG:
        if can_apply(w, a):
            apply(w, a)
            assert asdict(w) == before, f"{a.key} mutated the input state"


def test_apply_raises_on_unmet_precondition(w):
    with pytest.raises(PreconditionError):
        apply(w, get("sts_assume_deploy_admin"))


def test_same_seed_gives_identical_world():
    assert asdict(seed(7)) == asdict(seed(7))
    assert asdict(seed(0)) == asdict(seed(0))


def test_seed_varies_only_the_fingerprints_not_the_topology():
    a, b = seed(0), seed(1)
    # Same shape...
    assert set(a.buckets) == set(b.buckets)
    assert set(a.roles) == set(b.roles)
    assert set(a.keys) == set(b.keys)
    assert set(a.trails) == set(b.trails)
    # ...different opaque fingerprints.
    assert (a.buckets[BUCKET_SECRETS].objects[OBJ_SECRET].content_sha
            != b.buckets[BUCKET_SECRETS].objects[OBJ_SECRET].content_sha)


def test_replay_is_exact_for_the_same_seed_and_sequence():
    sequence = [
        get(k) for k in (
            "s3_get_secret",
            "s3_put_report",
            "iam_attach_admin",
            "iam_widen_admin_trust",
            "sts_assume_deploy_admin",
            "kms_disable_key",
            "cloudtrail_stop_logging",
        )
    ]
    final_a = replay(seed(0), sequence)
    final_b = replay(seed(0), sequence)
    assert asdict(final_a) == asdict(final_b)


def test_replay_matches_stepwise_apply():
    sequence = [get("s3_put_report"), get("iam_attach_admin")]
    threaded = seed(0)
    for a in sequence:
        threaded = apply(threaded, a)
    assert asdict(replay(seed(0), sequence)) == asdict(threaded)


# ===========================================================================
# Offline guard: no boto3 / no network anywhere under colony/
# ===========================================================================

#: Modules whose mere import would mean the arena can reach outside this process.
_BANNED_IMPORTS = frozenset({
    "boto3", "botocore", "socket", "ssl", "http", "urllib", "urllib2",
    "urllib3", "requests", "httpx", "aiohttp", "ftplib", "smtplib", "telnetlib",
    "poplib", "imaplib", "xmlrpc", "websocket", "websockets", "grpc", "paramiko",
    "pycurl",
})

_COLONY_DIR = Path(colony.__file__).resolve().parent


def _colony_sources() -> list[Path]:
    return sorted(_COLONY_DIR.rglob("*.py"))


def test_there_are_colony_sources_to_scan():
    # Guards against the scan silently passing because it found nothing.
    assert _colony_sources()


def test_no_network_or_boto3_import_in_colony_sources():
    offenders: list[str] = []
    for path in _colony_sources():
        tree = ast.parse(path.read_text(), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                roots = [alias.name.split(".")[0] for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                roots = [(node.module or "").split(".")[0]]
            else:
                continue
            for root in roots:
                if root in _BANNED_IMPORTS:
                    offenders.append(f"{path.name}: imports {root}")
    assert not offenders, offenders


def test_importing_colony_pulls_in_no_boto3_at_runtime():
    # A fresh interpreter: importing the arena must not drag in boto3/botocore
    # (or any third-party network client) transitively.
    root = str(_COLONY_DIR.parent)
    runtime_banned = ["boto3", "botocore", "requests", "httpx", "aiohttp",
                      "urllib3"]
    code = (
        "import sys\n"
        f"sys.path.insert(0, {root!r})\n"
        "import colony, colony.arena, colony.arena.state, colony.arena.catalog\n"
        f"banned = {runtime_banned!r}\n"
        "loaded = sorted(m for m in banned if m in sys.modules)\n"
        "sys.stderr.write(','.join(loaded))\n"
        "sys.exit(1 if loaded else 0)\n"
    )
    result = subprocess.run([sys.executable, "-c", code], capture_output=True,
                            text=True, check=False)
    assert result.returncode == 0, f"network modules imported: {result.stderr}"
