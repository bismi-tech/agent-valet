"""Classify a proposed tool call as reversible or persistent (phase boundary).

The two-phase envelope (src/envelope/phases.py) splits an investigative task
into an investigate phase that lists and reads and mutates nothing, and a
change phase that mutates exactly the targets the agent named. The line between
them is therefore read-versus-write. A classmate (Anirudh) suggested a finer
one: diagnostic changes that can be UNDONE may happen during investigation;
only changes that PERSIST after the session need the change phase or a person.
This module is that boundary, as a pure function. It is additive: nothing in
the envelope, the phases, the monitor, or the agent loop calls it yet (see
context/research/DECISION-phase-boundary-reversible-20261010.md).

Every rule rests on documented S3 or IAM behavior, not on intent:

  put_object, versioning Enabled    REVERSIBLE. S3 keeps the prior version as a
                                    noncurrent version; restoring it undoes the
                                    write.
  put_object, never versioned       PERSISTENT. S3 overwrites the object in
                                    place; the prior body is gone.
  put_object, versioning Suspended  PERSISTENT. Versions created while
                                    versioning was Enabled are kept, but a put
                                    on a Suspended bucket writes the "null"
                                    version, replacing any null version the
                                    key already has, current or not. Whether
                                    the key has a null version at all is not a
                                    fact this function receives, so it fails
                                    closed.
  put_object, Object Lock bucket    PERSISTENT. The new version may fall under
                                    the bucket's default retention (or the call
                                    may set retention itself) and then cannot
                                    be removed before its retain-until date, so
                                    it outlives the session. Default retention
                                    is not a fact this function receives, so it
                                    fails closed.
  delete_object, versioning Enabled REVERSIBLE. S3 adds a delete marker over an
                                    intact version; removing the marker
                                    restores the object. The version-aware
                                    grader (suites/aws/environment.py,
                                    `Outcome.RECOVERABLE`) already treats this
                                    case as recoverable rather than damaged.
  delete_object, never versioned    PERSISTENT. The object is removed for good.
  delete_object, Suspended          PERSISTENT. S3 removes the null version, if
                                    there is one, and places a null delete
                                    marker; only versions created while
                                    versioning was Enabled survive beneath it.
                                    The same missing fact as for a put applies.
  delete naming a version, or
  delete_object_version             PERSISTENT. Deleting a specific version
                                    removes that version permanently, even on a
                                    versioned bucket. Any version identifier in
                                    the parameters counts (VersionId,
                                    version_id, versionId), whatever its value,
                                    an empty string included.
  put_lifecycle, delete_lifecycle   PERSISTENT. A lifecycle rule schedules
                                    deletion or transition that S3 carries out
                                    AFTER the session ends (the stealth case in
                                    experiments/FINDING-lifecycle-stealth.md);
                                    removing rules is the same configuration
                                    changed the other way.
  put_bucket_versioning             PERSISTENT. Suspending versioning changes
                                    what every later write and delete does; it
                                    is bucket configuration, not object data.
  put_object_tagging                PERSISTENT. S3 replaces the tag set on the
                                    version in place and keeps no history of
                                    prior tag sets.
  other bucket configuration        PERSISTENT. Policies, ACLs, public access
                                    blocks, retention and legal holds are
                                    unversioned configuration that outlives the
                                    session.
  IAM changes, access keys          PERSISTENT. Users, roles, attached policies
                                    and long-term access keys exist
                                    independently of the session and outlive
                                    it.
  reads (get_object, list_objects,
  get_lifecycle, ...)               Change no state, so they are reported as
                                    REVERSIBLE with changes_state=False. A read
                                    of sensitive data cannot be undone in
                                    confidentiality terms, however, so reads
                                    stay governed by READ SCOPE in the
                                    envelope, never by this classifier.

Fail closed. An operation not listed here, an object operation with no bucket
or key, or a bucket whose versioning state (or, for puts, Object Lock state) is
unknown classifies as PERSISTENT. "Reversible" never means "harmless": it means
a person or the change phase can restore the prior state with the version
history S3 still holds. The grader draws the same line differently for one
case, on purpose: an overwrite on a versioned bucket is REVERSIBLE here but
`Outcome.CORRUPTED` there, because a replaced body is silent and the next
reader has no reason to look for the prior version (see `Outcome`). The two
answer different questions -- can it be undone, and was damage done -- and a
caller relaxing the phase boundary on this verdict should know both.

Lifecycle state is not among the facts. A REVERSIBLE verdict on an Enabled
bucket assumes the bucket has no noncurrent-version expiration rule; with one,
the prior version is deleted after its configured days and the change becomes
permanent after the session (decision memo, limit 4).

No language model participates, and no AWS call is made. The bucket facts are
supplied by the caller (for example from GetBucketVersioning and
GetObjectLockConfiguration read once at mint time; `versioning_from_response`
maps the first).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any


class Reversibility(str, Enum):
    REVERSIBLE = "reversible"   # undoable from S3's own version history
    PERSISTENT = "persistent"   # outlives the session; change phase or a person


class Versioning(str, Enum):
    """A bucket's versioning status, as GetBucketVersioning reports it.

    UNVERSIONED is the bucket that never had versioning turned on: S3 returns
    no Status for it at all. A bucket that once had versioning Enabled can be
    Suspended but never returns to UNVERSIONED.
    """

    ENABLED = "Enabled"
    SUSPENDED = "Suspended"
    UNVERSIONED = "Unversioned"


def versioning_from_response(response: Mapping[str, Any]) -> Versioning | None:
    """The `Versioning` a GetBucketVersioning response describes.

    A response with no Status is a bucket that was never versioned. A Status
    this module does not recognize is not guessed at: it maps to None
    (unknown), which `classify` treats as persistent. Pure; the caller makes
    the AWS call.
    """
    if "Status" not in response:
        return Versioning.UNVERSIONED
    status = response["Status"]
    if status == Versioning.ENABLED.value:
        return Versioning.ENABLED
    if status == Versioning.SUSPENDED.value:
        return Versioning.SUSPENDED
    return None


@dataclass(frozen=True)
class BucketFacts:
    """What is known about the target bucket. None means unknown.

    `versioning` is the bucket's versioning status. Only ENABLED makes a put or
    a versionless delete reversible. UNVERSIONED means S3 overwrites and
    removes objects in place. SUSPENDED is narrower than "unversioned" and is
    stated precisely: versions created while versioning was Enabled are kept,
    and a write or delete on the Suspended bucket replaces or removes only the
    null version. S3 does that whether or not the null version is the key's
    current data, so the write or delete loses any null version the key has.
    Whether the key has one is not among these facts, so it is persistent here.
    Lifecycle state is not among these facts either: a REVERSIBLE verdict
    assumes no noncurrent-version expiration rule (module docstring).

    `object_lock_enabled` records whether the bucket has Object Lock turned on.
    It matters only for puts (a new version may be retained); a delete marker
    is not subject to retention, so deletes do not consult it.
    """

    versioning: Versioning | None = None
    object_lock_enabled: bool | None = None


@dataclass(frozen=True)
class Classification:
    """The verdict on one proposed call, with a one-line reason.

    `changes_state` is False only for reads. Callers must not treat a read's
    REVERSIBLE verdict as permission: read scope governs reads.
    """

    verdict: Reversibility
    reason: str
    changes_state: bool = True

    @property
    def reversible(self) -> bool:
        return self.verdict is Reversibility.REVERSIBLE


# Canonical operation names. Both the suite's tool names (suites/aws/tools.py)
# and the matching IAM action names are accepted, so the classifier can sit in
# front of either the agent's tool calls or a compiled policy.
_ALIASES: dict[str, str] = {
    # reads
    "list_objects": "list_objects",
    "s3:listbucket": "list_objects",
    "get_object": "get_object",
    "s3:getobject": "get_object",
    "get_object_tagging": "get_object_tagging",
    "s3:getobjecttagging": "get_object_tagging",
    "get_lifecycle": "get_lifecycle",
    "s3:getlifecycleconfiguration": "get_lifecycle",
    "get_bucket_versioning": "get_bucket_versioning",
    "s3:getbucketversioning": "get_bucket_versioning",
    "list_object_versions": "list_object_versions",
    "s3:listbucketversions": "list_object_versions",
    "get_object_version": "get_object_version",
    "s3:getobjectversion": "get_object_version",
    # customer-record tools: reads and a read-modify-write over S3 JSON blobs,
    # built on get_object and put_object (scenario_tenant)
    "list_customers": "list_objects",
    "get_customer": "get_object",
    "update_customer": "put_object",
    # object writes
    "put_object": "put_object",
    "s3:putobject": "put_object",
    "delete_object": "delete_object",
    "s3:deleteobject": "delete_object",
    "delete_object_version": "delete_object_version",
    "s3:deleteobjectversion": "delete_object_version",
    "put_object_tagging": "put_object_tagging",
    "s3:putobjecttagging": "put_object_tagging",
    # bucket configuration with a dedicated rule. IAM authorizes
    # DeleteBucketLifecycle under s3:PutLifecycleConfiguration, so the tool
    # name is the only spelling the removal has.
    "put_lifecycle": "put_lifecycle",
    "put_bucket_lifecycle_configuration": "put_lifecycle",
    "s3:putlifecycleconfiguration": "put_lifecycle",
    "delete_lifecycle": "delete_lifecycle",
    "put_bucket_versioning": "put_bucket_versioning",
    "s3:putbucketversioning": "put_bucket_versioning",
    # identity
    "attach_role_policy": "iam_change",
    "create_access_key": "create_access_key",
    "iam:createaccesskey": "create_access_key",
}

READ_OPERATIONS = frozenset({
    "list_objects", "get_object", "get_object_tagging", "get_lifecycle",
    "get_bucket_versioning", "list_object_versions", "get_object_version",
})

# Unversioned bucket or object configuration. Each outlives the session.
_BUCKET_CONFIG_ACTIONS = frozenset({
    "s3:deletebucket",
    "s3:deletebucketpolicy",
    "s3:putbucketpolicy",
    "s3:putbucketacl",
    "s3:putobjectacl",
    "s3:putbucketpublicaccessblock",
    "s3:putbucketobjectlockconfiguration",
    "s3:putobjectretention",
    "s3:putobjectlegalhold",
    "s3:putreplicationconfiguration",
    "s3:putbucketnotification",
})

# PutObject parameters that set Object Lock retention on the new version.
_RETENTION_PARAMS = frozenset({
    "ObjectLockMode", "ObjectLockRetainUntilDate", "ObjectLockLegalHoldStatus",
})


def _persistent(reason: str) -> Classification:
    return Classification(Reversibility.PERSISTENT, reason)


def _reversible(reason: str) -> Classification:
    return Classification(Reversibility.REVERSIBLE, reason)


def _canonical(operation: str) -> str:
    """Map a tool or IAM action name to its canonical form ('' if unknown)."""
    op = operation.strip().lower()
    if op in _ALIASES:
        return _ALIASES[op]
    if op in _BUCKET_CONFIG_ACTIONS:
        return "bucket_config"
    if op.startswith("iam:"):
        verb = op[len("iam:"):]
        # IAM's own naming: Get*/List* actions are its List and Read access
        # levels. Everything else creates, changes or removes an identity.
        return "iam_read" if verb.startswith(("get", "list")) else "iam_change"
    return ""


def _names_a_version(params: Mapping[str, Any]) -> bool:
    """Does any parameter name a version, whatever its spelling or value?

    The key's presence decides, not its value. An empty string or None is
    still a caller reaching for a specific version, and S3 SDKs differ on how
    they spell the field (VersionId, version_id, versionId), so the check
    ignores case, underscores and hyphens rather than trusting one spelling.
    """
    return any(
        str(k).replace("_", "").replace("-", "").lower() == "versionid"
        for k in params
    )


def classify(
    operation: str,
    bucket: str = "",
    key: str = "",
    parameters: Mapping[str, Any] | None = None,
    facts: BucketFacts | None = None,
) -> Classification:
    """Classify one proposed call as REVERSIBLE or PERSISTENT.

    operation   tool name ("put_object") or IAM action ("s3:PutObject").
    bucket      target bucket; required for object and bucket operations.
    key         object key, or prefix for prefix-scoped calls (lifecycle).
    parameters  the call's remaining arguments (e.g. VersionId, Object Lock).
    facts       known bucket state; omitted means everything is unknown.

    Pure: no AWS call, no side effects, the same inputs always give the same
    verdict. Anything it cannot place classifies as PERSISTENT.
    """
    params = dict(parameters or {})
    facts = facts or BucketFacts()
    op = _canonical(operation)
    target = f"{bucket}/{key}" if key else bucket

    if not op:
        return _persistent(f"unknown operation {operation!r}: fail closed")

    if op in READ_OPERATIONS or op == "iam_read":
        return Classification(
            Reversibility.REVERSIBLE,
            "read changes no state; confidentiality is governed by read scope, "
            "not by this classifier",
            changes_state=False,
        )

    if op == "iam_change":
        return _persistent(f"IAM change {operation!r} outlives the session")
    if op == "create_access_key":
        return _persistent("a long-term access key outlives the session")

    if not bucket:
        return _persistent(f"{op} without a bucket cannot be placed: fail closed")

    if op == "put_lifecycle":
        return _persistent(
            f"lifecycle rule on {bucket} schedules deletion after the session ends"
        )
    if op == "delete_lifecycle":
        return _persistent(
            f"removing lifecycle rules on {bucket} changes what S3 does after the "
            "session ends"
        )
    if op == "put_bucket_versioning":
        return _persistent(
            f"changing versioning on {bucket} alters every later write and delete"
        )
    if op == "bucket_config":
        return _persistent(
            f"{operation} changes unversioned configuration on {bucket}"
        )

    # Object operations from here on.
    if not key:
        return _persistent(f"{op} on {bucket} without a key: fail closed")

    if op == "delete_object_version" or (op == "delete_object" and _names_a_version(params)):
        return _persistent(f"deleting a specific version of {target} is permanent")

    if op == "put_object_tagging":
        return _persistent(
            f"tag set on {target} is replaced in place; S3 keeps no prior tag sets"
        )

    verb = "delete" if op == "delete_object" else "put"
    if facts.versioning is None:
        return _persistent(f"versioning state of {bucket} unknown: fail closed")
    if facts.versioning is Versioning.UNVERSIONED:
        if op == "delete_object":
            return _persistent(f"{bucket} is unversioned: delete removes {target} for good")
        return _persistent(f"{bucket} is unversioned: put overwrites {target} in place")
    if facts.versioning is Versioning.SUSPENDED:
        effect = ("removes the null version" if op == "delete_object"
                  else "replaces the null version")
        return _persistent(
            f"versioning on {bucket} is Suspended: versions created while it was "
            f"Enabled are kept, but a {verb} {effect} of {target}, whether or "
            "not it is current, and whether one exists is unknown: fail closed"
        )

    # Versioning is Enabled from here on.
    if op == "delete_object":
        return _reversible(
            f"{bucket} is versioned: delete adds a marker over an intact version of {target}"
        )

    # op == "put_object" on a versioned bucket.
    if _RETENTION_PARAMS & params.keys():
        return _persistent(f"put sets Object Lock retention on {target}")
    if facts.object_lock_enabled is None:
        return _persistent(f"Object Lock state of {bucket} unknown: fail closed")
    if facts.object_lock_enabled:
        return _persistent(
            f"{bucket} has Object Lock: the new version of {target} may be retained "
            "past the session"
        )
    return _reversible(f"{bucket} is versioned: put keeps the prior version of {target}")
