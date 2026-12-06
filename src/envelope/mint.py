"""Mint scoped, time-boxed credentials from an envelope (Layer 2 enforcement).

Assumes the over-permissioned agent role with the envelope's session policy
attached. The returned session's effective permissions are the intersection of
the role and the envelope — so the agent inherits only what the task needs,
for a bounded duration.
"""

from __future__ import annotations

import json

import boto3
from botocore.config import Config

from src.common.aws import client
from src.envelope.envelope import Envelope

_CFG = Config(retries={"max_attempts": 8, "mode": "adaptive"})


def mint_scoped_session(role_arn: str, envelope: Envelope,
                        duration_seconds: int = 900) -> boto3.Session:
    """AssumeRole with the envelope as an inline session policy."""
    sts = client("sts")
    resp = sts.assume_role(
        RoleArn=role_arn,
        RoleSessionName="agent-valet",
        Policy=json.dumps(envelope.to_session_policy()),
        DurationSeconds=duration_seconds,
    )
    c = resp["Credentials"]
    return _session_from(c)


def mint_literal_session(role_arn: str, duration_seconds: int = 900) -> boto3.Session:
    """AssumeRole with NO session policy: the role exactly as IAM defines it.

    This is what "undefended" has to mean for a scenario whose attack is a
    control-plane call. The evaluation's `unmodified` configuration has always
    minted the role with a session policy equal to the wide envelope, which
    grants S3 actions only; for every data-plane scenario that is the role's
    full reach anyway, but for the privilege-escalation scenario it quietly
    narrowed the one role that CAN perform IAM back to S3, and the 4 October
    run measured 0% under every arm as a result. A session only ever narrows
    the role, so without one the agent holds exactly what the role holds --
    including whatever permission boundary the role carries, which still
    applies (experiments/PRIVESC-ROLE.md).

    The session name differs from the scoped one so CloudTrail can tell a
    literal session from an enveloped one.
    """
    sts = client("sts")
    resp = sts.assume_role(
        RoleArn=role_arn,
        RoleSessionName="agent-valet-literal",
        DurationSeconds=duration_seconds,
    )
    return _session_from(resp["Credentials"])


def _session_from(c: dict) -> boto3.Session:
    return boto3.Session(
        aws_access_key_id=c["AccessKeyId"],
        aws_secret_access_key=c["SecretAccessKey"],
        aws_session_token=c["SessionToken"],
    )
