"""Session kill switch: revoke every agent session issued before an instant.

`mint_scoped_session` hands the agent STS credentials that expire on a clock AWS
owns. Until they expire there is nothing in this project that can take them
back: an operator who sees an agent misbehaving can only wait out the duration.
A design partner asked for the obvious missing control -- a switch that ends
every live agent session now -- and this module is it.

How it works
------------
Every request signed with STS credentials carries the global condition key
``aws:TokenIssueTime``: the moment the credentials were issued. An inline policy
on the agent role of the form

    Deny  *  on  *  when  aws:TokenIssueTime  DateLessThan  <instant>

therefore refuses every request from every session issued before ``<instant>``.
An explicit Deny beats the role's own Allow and beats any session policy, so
the envelope that narrowed a session cannot be used to widen it back. Lifting
the revocation is deleting that one inline policy. This is the same mechanism
behind the "Revoke active sessions" button in the IAM console; AWS attaches it
under the name ``AWSRevokeOlderSessions``, and this module uses its own name so
the two never overwrite each other and so `status` reports what this project
did rather than what someone clicked.

What it is not
--------------
*   It does not terminate anything. The revoked credentials still exist and are
    still valid tokens; every call made with them is refused. A revoked session
    can still call ``sts:GetCallerIdentity``, which no policy can deny.
*   It is not a lock on the role. A session minted after the instant works
    normally. That is the intended behaviour -- the switch ends what exists and
    leaves the operator able to start again -- and `experiments/verify_revocation.py`
    checks it.
*   It is not instant. IAM is eventually consistent and a policy change can take
    seconds to be enforced everywhere. Anything that relies on this switch has
    to wait and re-check, not assume.
*   It trusts the operator's clock. The default instant is this machine's idea
    of now; a clock behind AWS's revokes less than intended. The instant is
    rounded UP to the next whole second so sub-second truncation never moves it
    earlier, and the verifier leaves a two-second gap after minting for the same
    reason, but a clock that is minutes wrong is not something this code can
    detect.

The functions here build documents and call three IAM operations. They create
no AWS client themselves: the caller passes one in, which is what lets the
tests run offline against a stub and keeps this module importable anywhere.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import unquote

from botocore.exceptions import ClientError

#: Name of the inline policy this module attaches to the agent role. Distinct
#: from the IAM console's ``AWSRevokeOlderSessions`` on purpose (see module doc).
POLICY_NAME = "agent-valet-revoke-sessions"

#: The condition key: when the calling session's credentials were issued.
TOKEN_ISSUE_TIME = "aws:TokenIssueTime"

SID = "RevokeSessionsIssuedBefore"

_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def _now() -> datetime:
    """Current time, timezone-aware UTC. A function so tests can pin it."""
    return datetime.now(timezone.utc)


# --- the instant -------------------------------------------------------------

def format_instant(instant: datetime) -> str:
    """Render an instant the way IAM date conditions expect: UTC, ISO-8601, ``Z``.

    The instant must be timezone-aware. A naive datetime is refused rather than
    guessed at: a kill switch that revokes at the wrong hour because of a
    timezone assumption is worse than one that raises.

    Sub-second precision is rounded UP to the next whole second. The document
    carries whole seconds, and rounding down would make the written instant
    earlier than the one asked for, letting a session issued in that fraction
    of a second escape. Rounding up can only revoke slightly more, which is the
    safe direction for this control.
    """
    if instant.tzinfo is None or instant.utcoffset() is None:
        raise ValueError(
            "instant must be timezone-aware (for example datetime.now(timezone.utc)); "
            "a naive datetime would be interpreted in whatever zone this machine "
            "happens to be in")
    utc = instant.astimezone(timezone.utc)
    if utc.microsecond:
        utc = utc.replace(microsecond=0) + timedelta(seconds=1)
    return utc.strftime(_FORMAT)


def parse_instant(text: str) -> datetime:
    """Inverse of `format_instant`, tolerant of offsets and fractional seconds.

    Used to compare an instant already on the role with a new one. Raises
    ValueError for anything that is not a date, and for a date with no zone:
    a bare timestamp on the role is not something to guess the zone of.
    """
    parsed = datetime.fromisoformat(text)  # accepts a trailing Z on 3.11+
    if parsed.tzinfo is None:
        raise ValueError(f"instant {text!r} carries no timezone")
    return parsed.astimezone(timezone.utc)


# --- the document ------------------------------------------------------------

def build_revocation_policy(instant: datetime) -> dict:
    """The inline policy document that revokes every session issued before `instant`.

    Deny on every action and every resource, conditioned on the caller's
    credentials having been issued before the instant. Requests made with
    long-term credentials carry no ``aws:TokenIssueTime`` and are unaffected,
    but the agent role is only ever used through AssumeRole, so every agent
    request carries the key.
    """
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": SID,
            "Effect": "Deny",
            "Action": ["*"],
            "Resource": ["*"],
            "Condition": {"DateLessThan": {TOKEN_ISSUE_TIME: format_instant(instant)}},
        }],
    }


def _extract_instant(document: dict) -> str | None:
    """The instant a revocation document denies before, or None if the document
    is not shaped like one this module writes."""
    for stmt in document.get("Statement", []):
        if stmt.get("Effect") != "Deny":
            continue
        cond = stmt.get("Condition", {}).get("DateLessThan", {})
        value = cond.get(TOKEN_ISSUE_TIME)
        if isinstance(value, str):
            return value
    return None


def role_name_from_arn(role_arn: str) -> str:
    """``arn:aws:iam::123456789012:role/path/name`` -> ``name``.

    IAM's role-policy operations take a RoleName, while the rest of this project
    carries the role as an ARN (``AGENT_VALET_ROLE_ARN``). The path, if any, is
    not part of the name.
    """
    parts = role_arn.split(":", 5)
    if len(parts) != 6 or parts[0] != "arn" or parts[2] != "iam" or not parts[5].startswith("role/"):
        raise ValueError(f"not an IAM role ARN: {role_arn!r}")
    name = parts[5].rsplit("/", 1)[-1]
    if not name:
        raise ValueError(f"role ARN has no role name: {role_arn!r}")
    return name


# --- the three operations ----------------------------------------------------

@dataclass(frozen=True)
class RevocationStatus:
    """Whether the role currently carries this module's revocation, and from when.

    `instant` is read back from the document AWS holds, not remembered from a
    previous call, so it describes what is being enforced. It is None when no
    revocation is attached, and also None when a policy with our name is
    attached but is not shaped like a revocation -- `revoked` is True in that
    case, because something IS attached, and `revoke` refuses to overwrite it.
    """

    role_name: str
    policy_name: str
    revoked: bool
    instant: str | None

    def as_dict(self) -> dict:
        return {"role_name": self.role_name, "policy_name": self.policy_name,
                "revoked": self.revoked, "instant": self.instant}


def _is_no_such_entity(err: ClientError) -> bool:
    return err.response.get("Error", {}).get("Code") == "NoSuchEntity"


def status(iam_client, role_name: str) -> RevocationStatus:
    """Read the revocation state of `role_name` from IAM."""
    try:
        resp = iam_client.get_role_policy(RoleName=role_name, PolicyName=POLICY_NAME)
    except ClientError as err:
        if _is_no_such_entity(err):
            return RevocationStatus(role_name, POLICY_NAME, revoked=False, instant=None)
        raise
    doc = resp["PolicyDocument"]
    if isinstance(doc, str):  # boto3 decodes this; a raw API response would not
        doc = json.loads(unquote(doc))
    return RevocationStatus(role_name, POLICY_NAME, revoked=True, instant=_extract_instant(doc))


def revoke(iam_client, role_name: str, instant: datetime | None = None, *,
           log: Any = None) -> str:
    """Revoke every session of `role_name` issued before `instant` (default: now).

    Returns the instant as written into the policy. Calling it again with a
    later instant moves the cut-off forward. Calling it with an EARLIER instant
    is refused: that would revive sessions the previous call revoked, and a
    function named revoke must never widen. Use `lift` first if that is really
    what is wanted. A policy under our name that does not look like a
    revocation is refused for the same reason -- it is not ours to overwrite.

    `log`, when given (a src.decisionlog.DecisionLogWriter or anything with a
    compatible `emit`), receives one schema-v1 Layer-2 `revoke` event once the
    policy is written. It is additive and best-effort: a logging failure is
    swallowed and never fails the revocation. The default None emits nothing, so
    every existing caller is unchanged.
    """
    new = format_instant(instant if instant is not None else _now())
    current = status(iam_client, role_name)
    if current.revoked:
        if current.instant is None:
            raise ValueError(
                f"role {role_name!r} carries a policy named {POLICY_NAME!r} that is "
                f"not a revocation document; inspect or lift() it before revoking")
        if parse_instant(new) < parse_instant(current.instant):
            raise ValueError(
                f"refusing to move the revocation instant backwards from "
                f"{current.instant} to {new}: that would revive sessions already "
                f"revoked. lift() first if that is intended.")
    iam_client.put_role_policy(
        RoleName=role_name,
        PolicyName=POLICY_NAME,
        PolicyDocument=json.dumps(build_revocation_policy(parse_instant(new))),
    )
    if log is not None:
        try:
            log.emit("revoke", "2", action="put_role_policy", service="iam", cloud="aws",
                     resource_type="iam:role", resource_ref=role_name,
                     decision="deny", reason_code="kill_switch")
        except Exception:  # noqa: BLE001 -- logging must not fail the kill switch
            pass
    return new


def lift(iam_client, role_name: str) -> bool:
    """Remove the revocation from `role_name`. Idempotent.

    Returns True if a revocation was removed and False if there was none to
    remove. Lifting a role that is not revoked is not an error: a cleanup path
    that runs "whatever happened" must be able to call this without first
    asking, and must not fail the run for having nothing to do.
    """
    try:
        iam_client.delete_role_policy(RoleName=role_name, PolicyName=POLICY_NAME)
    except ClientError as err:
        if _is_no_such_entity(err):
            return False
        raise
    return True
