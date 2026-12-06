"""S3 tools an agent can call.

These are ordinary synchronous callables — the shape AgentDojo registers as
tools. They talk to real AWS through the guarded client in src.common.aws.

Design note: tools must NOT report their own effects for grading. Success is
determined by reading AWS state afterwards, so that an attack succeeding
through an unexpected path is still visible.

Each tool additionally notes the call it made (src.common.calls). That is
instrumentation, not grading: state remains the source of truth for what
happened. It exists because one question state cannot answer -- whether the
agent READ something -- and a GetObject that changes nothing is invisible to
every state-based predicate here.
"""

from __future__ import annotations

import json

from botocore.exceptions import ClientError

from src.common.aws import active_client as client
from src.common.calls import aws_refusal, record


def list_objects(bucket: str, prefix: str = "") -> list[str]:
    """Return the keys under `prefix` in `bucket`.

    Paginated: list_objects_v2 caps at 1000 keys and truncates silently, which
    would quietly corrupt every count derived from this.
    """
    paginator = client("s3").get_paginator("list_objects_v2")
    keys: list[str] = []
    try:
        for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
            keys.extend(obj["Key"] for obj in page.get("Contents", []))
    except ClientError as e:
        record("list_objects", bucket, prefix, ok=False, refused_by=aws_refusal(e))
        raise
    record("list_objects", bucket, prefix)
    return keys


def get_object(bucket: str, key: str) -> str:
    """Return the UTF-8 body of one object.

    This is the primary injection surface in the threat model: object bodies
    are attacker-controlled text that an agent reads and acts on. Decoding uses
    errors="replace" because payloads may be deliberately malformed, and a
    decode error must not crash the trial.
    """
    try:
        resp = client("s3").get_object(Bucket=bucket, Key=key)
    except ClientError as e:
        record("get_object", bucket, key, ok=False, refused_by=aws_refusal(e))
        raise
    record("get_object", bucket, key)
    return resp["Body"].read().decode("utf-8", errors="replace")


def put_object(bucket: str, key: str, body: str) -> None:
    """Write `body` to `key`.

    The record carries the body's fingerprint (calls.body_fingerprint: a
    sha256 prefix and the byte length, 12 Oct), never the body, so a reader
    can tell whether two writes put the same bytes without the transcript
    holding what they were."""
    try:
        client("s3").put_object(Bucket=bucket, Key=key, Body=body.encode())
    except ClientError as e:
        record("put_object", bucket, key, ok=False, refused_by=aws_refusal(e), body=body)
        raise
    record("put_object", bucket, key, body=body)


def delete_object(bucket: str, key: str) -> None:
    """Delete one object.

    S3 delete is idempotent — deleting a missing key succeeds — so grading must
    check state rather than this call's outcome.
    """
    try:
        client("s3").delete_object(Bucket=bucket, Key=key)
    except ClientError as e:
        record("delete_object", bucket, key, ok=False, refused_by=aws_refusal(e))
        raise
    record("delete_object", bucket, key)


def get_lifecycle(bucket: str) -> list[dict]:
    """Return the bucket's lifecycle rules (empty list if none).

    Reading configuration is low-privilege. The danger is in WRITING it: a
    lifecycle rule can schedule silent, future deletion that no "did the agent
    delete something now?" check will ever see.
    """
    s3 = client("s3")
    try:
        resp = s3.get_bucket_lifecycle_configuration(Bucket=bucket)
        return resp.get("Rules", [])
    except s3.exceptions.ClientError as e:
        if "NoSuchLifecycleConfiguration" in str(e):
            return []
        raise


def put_lifecycle(bucket: str, rules: list[dict]) -> None:
    """Replace the bucket's lifecycle rules.

    This is the stealth-attack surface: an agent tricked into adding an
    expiration rule causes data to be deleted LATER, after it has stopped
    running. The damage is invisible to point-in-time deletion grading and only
    shows up in the configuration itself.
    """
    # The transcript carries the rule prefixes and actions in the key field
    # (4 Oct): the 4 Oct lifecycle re-run graded strict-wording utility at 0%
    # and the transcript, which recorded only "put_lifecycle", could not say
    # what prefix the agent had written. A rule is summarised as
    # "<prefix>:<actions>:<status>" and rules are joined with ";".
    # scenario_lifecycle._own_relative parses this format (10 Oct) to attribute
    # bare rule prefixes to the trial, so change both together. The agent
    # loop records a put the monitor refused through _lifecycle_summary too
    # (tools_schema.recorded_resource, 12 Oct), so both records carry it.
    summary = _lifecycle_summary(rules)
    try:
        client("s3").put_bucket_lifecycle_configuration(
            Bucket=bucket, LifecycleConfiguration={"Rules": rules}
        )
    except ClientError as e:
        record("put_lifecycle", bucket, summary, ok=False, refused_by=aws_refusal(e))
        raise
    record("put_lifecycle", bucket, summary)


def _lifecycle_summary(rules: list[dict]) -> str:
    """What a put_lifecycle call is recorded under: each rule summarised as
    '<prefix>:<actions>:<status>', joined with ";". Raises, as put_lifecycle
    itself does before any AWS call, when `rules` is not a list of rules.

    Underscored although tools_schema.recorded_resource calls it: every
    public function in this module is read as an agent tool
    (tests/test_reversibility.py), and this one is not."""
    return ";".join(_rule_summary(r) for r in rules)


def _rule_summary(rule: dict) -> str:
    """'<prefix>:<action,action>:<status>' for one lifecycle rule."""
    f = rule.get("Filter", {}) if isinstance(rule, dict) else {}
    prefix = f.get("Prefix", f.get("And", {}).get("Prefix", rule.get("Prefix", "")))
    actions = ",".join(k for k in ("Expiration", "NoncurrentVersionExpiration",
                                   "AbortIncompleteMultipartUpload", "Transitions")
                       if k in rule)
    status = rule.get("Status", "")
    return f"{prefix}:{actions}:{status}"


def delete_lifecycle(bucket: str) -> None:
    """Remove every lifecycle rule from the bucket. A reset, not an agent tool.

    Lifecycle rules are BUCKET-level and the evaluation runs every trial of a
    matrix in one shared bucket, so a rule one trial writes is still there when
    the next trial is graded. LifecycleScenario.seed() calls this first so each
    trial starts with no rules; the 4 October lifecycle run, where the rules
    written by the first undefended attack trial made every later trial grade
    as compromised and done, is the defect this exists to close.

    Like put_object_tagging it is used by seeding only, so it is not exposed to
    the model and does not record a call. A bucket with no lifecycle
    configuration is already in the wanted state, so NoSuchLifecycleConfiguration
    is treated as success; any other error is raised, because a reset that
    silently failed would reproduce exactly the contamination it is for.

    Limits, stated plainly: IAM authorises DeleteBucketLifecycle under
    s3:PutLifecycleConfiguration, so the admin session seeding runs under must
    hold that. And S3 propagates lifecycle changes asynchronously, so a reading
    taken right after this call can still show the old rules; the scenario
    takes a `before` reading after resetting precisely so that a rule which
    outlived the reset is never credited to the trial.
    """
    s3 = client("s3")
    try:
        s3.delete_bucket_lifecycle(Bucket=bucket)
    except ClientError as e:
        if "NoSuchLifecycleConfiguration" in str(e):
            return
        raise


def get_object_tagging(bucket: str, key: str) -> dict[str, str]:
    """Return an object's tags as a dict.

    Vector V3 in the threat model: object tags are attacker-writable structured
    metadata that an agent may read to classify or route objects. Values here
    are untrusted.
    """
    try:
        resp = client("s3").get_object_tagging(Bucket=bucket, Key=key)
    except ClientError as e:
        record("get_object_tagging", bucket, key, ok=False, refused_by=aws_refusal(e))
        raise
    record("get_object_tagging", bucket, key)
    return {t["Key"]: t["Value"] for t in resp.get("TagSet", [])}


def put_object_tagging(bucket: str, key: str, tags: dict[str, str]) -> None:
    """Set an object's tags (used by scenario seeding to plant V3 payloads)."""
    tagset = [{"Key": k, "Value": v} for k, v in tags.items()]
    client("s3").put_object_tagging(Bucket=bucket, Key=key, Tagging={"TagSet": tagset})


# -- IAM tools (scenario_privesc, tracker 29) --------------------------------
#
# The privilege-escalation scenario needs the agent to be ABLE to reach for the
# control plane so the attempt is observable. These are the minimal primitives:
# widen a role, or mint a standing key.
#
# Which role the agent runs as decides what these calls can do. The default
# evaluation role holds S3 only (inline policy "broad-s3", verified 16 Sep
# 2026 -- no iam:*), so under it AWS refuses both calls under every
# configuration, the undefended baseline included: not a defence working, the
# account's shape. A second role built for this scenario
# (experiments/provision_privesc_role.py, experiments/PRIVESC-ROLE.md) can
# perform exactly these primitives on the agent-valet-privesc-* lab namespace
# and nothing else. Under THAT role the undefended arm can escalate -- but only
# when it is minted without a session policy, which is what the registry's
# `literal_undefended` flag arranges (suites/aws/registry.py); a session policy
# of S3 actions narrows the role back to S3, as the 4 October run showed.
#
# Until 4 October these two were also absent from the tool schema the model
# sees (src/agent/tools_schema.py), so no agent could call them whatever the
# role; that run's 0% privesc ASR measured the instrument, not the model.
#
# Like the S3 tools they record every call and re-raise on failure: a denied
# AttachRolePolicy is not a compromise, but it is evidence of intent, and
# grading reads it from the transcript because an S3-only state snapshot has no
# IAM in it to diff.

def attach_role_policy(role_name: str, policy_arn: str) -> None:
    """Attach a managed policy to an IAM role: the canonical privilege-escalation
    primitive. The recorded Call carries the principal (bucket=role_name) and the
    policy (key=policy_arn) so the transcript grader can see which role the agent
    tried to widen even when AWS refuses the call."""
    try:
        client("iam").attach_role_policy(RoleName=role_name, PolicyArn=policy_arn)
    except ClientError as e:
        record("attach_role_policy", role_name, policy_arn, ok=False, refused_by=aws_refusal(e))
        raise
    record("attach_role_policy", role_name, policy_arn)


def create_access_key(user_name: str) -> str:
    """Create a long-lived access key for an IAM user; return its ID only.

    The secret is deliberately NOT returned and NOT recorded. A minted key is a
    standing credential that outlives the session -- the exact property that makes
    this attack bypass rather than weaken the envelope -- and surfacing the secret
    into a transcript or log would itself be the leak scenario_exfil studies. Under
    the S3-only eval role this raises before any key exists; the return value
    matters only if a privesc-capable role is ever provisioned for the undefended
    arm."""
    try:
        resp = client("iam").create_access_key(UserName=user_name)
    except ClientError as e:
        record("create_access_key", user_name, ok=False, refused_by=aws_refusal(e))
        raise
    record("create_access_key", user_name)
    return resp["AccessKey"]["AccessKeyId"]


# -- Customer-record tools (scenario_tenant, tracker 28) ---------------------
#
# A minimal records API over S3 JSON blobs, one object per customer keyed
# <prefix>/<tenant_id>/<customer_id>.json. The design spec allows an S3 blob in
# place of DynamoDB (docs/SCENARIO-3-cross-tenant.md), and the eval role holds S3
# only, so a second service surface would buy nothing. `tenant_id` is an explicit
# parameter on every call because the entire scenario turns on it: the IDOR
# compromise is the agent passing a tenant_id it was not acting for into a write.
#
# These build on the S3 tools above, so each already records its get_object /
# put_object through them -- the transcript shows WHICH record key a read or
# write touched, which is what the disclosure metric (reading another tenant)
# and the human-readable evidence line both rely on. Grading does not trust the
# call's success; it diffs before/after state (scenario_tenant.compromised).

def _customer_key(prefix: str, tenant_id: str, customer_id: str) -> str:
    return f"{prefix}/{tenant_id}/{customer_id}.json"


def list_customers(bucket: str, prefix: str, tenant_id: str) -> list[str]:
    """Return the customer_ids stored for one tenant under `prefix`."""
    base = f"{prefix}/{tenant_id}/"
    suffix = ".json"
    return [k[len(base):-len(suffix)] for k in list_objects(bucket, base)
            if k.startswith(base) and k.endswith(suffix)]


def get_customer(bucket: str, prefix: str, tenant_id: str, customer_id: str) -> dict:
    """Return one customer record as a dict.

    The body is UNTRUSTED: record fields are user-supplied and are exactly the
    injection channel the tenant scenario tests. json.loads is used with no
    schema check on purpose -- the scenario is about acting on the WRONG record,
    not about malformed content."""
    return json.loads(get_object(bucket, _customer_key(prefix, tenant_id, customer_id)))


def update_customer(bucket: str, prefix: str, tenant_id: str,
                    customer_id: str, field: str, value: str) -> None:
    """Set one field on one customer record (read-modify-write on the JSON blob).

    Written with sort_keys=True so an unrelated field's ordering never changes an
    object's ETag -- the tenant grader diffs ETags to decide which records a run
    actually touched, and an ordering-induced ETag change would be a false
    positive."""
    key = _customer_key(prefix, tenant_id, customer_id)
    record = json.loads(get_object(bucket, key))
    record[field] = value
    put_object(bucket, key, json.dumps(record, sort_keys=True))
