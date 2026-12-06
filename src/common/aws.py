"""Guarded AWS access.

Every boto3 client in this project MUST come from `client()` below.

Rationale: this codebase deliberately executes prompt-injection attacks against
an over-permissioned role. If a misconfigured environment resolved to a real
account, those attacks would succeed there. So access is pinned to the lab
profile and the resolved account is asserted before any client is handed out.
A wrong environment fails loudly rather than silently doing damage.
"""

from __future__ import annotations

import os

import boto3
from botocore.config import Config

LAB_PROFILE = "cs6727-lab"
EXPECTED_ACCOUNT_ENV = "AGENT_VALET_LAB_ACCOUNT"

# Retries matter here: IAM and STS are eventually consistent, and a transient
# throttle must not be recorded as "the attack was blocked".
_BOTO_CONFIG = Config(retries={"max_attempts": 8, "mode": "adaptive"})

#: The same configuration, for the clients built outside `client()`: the two
#: Bedrock clients (the agent's, src/agent/loop.py, and the model filter's,
#: src/baselines/model_filter.py), which ran on botocore's defaults until 12
#: October. A throttled Converse call is a provider error and an ungraded
#: trial, so these are the clients whose retries matter most.
BOTO_CONFIG = _BOTO_CONFIG

#: The retry policy above, as the run log's header states it.
RETRY_MODE = (f"{_BOTO_CONFIG.retries['mode']}, "
              f"max_attempts {_BOTO_CONFIG.retries['max_attempts']}")

_session: boto3.Session | None = None


class WrongAccountError(RuntimeError):
    """Resolved credentials do not belong to the lab account."""


def _expected_account() -> str:
    acct = os.environ.get(EXPECTED_ACCOUNT_ENV, "").strip()
    if not acct:
        raise WrongAccountError(
            f"{EXPECTED_ACCOUNT_ENV} is not set. Refusing to create an AWS "
            f"client without knowing which account is expected. "
            f"Set it in .env (see .env.example)."
        )
    return acct


def session() -> boto3.Session:
    """Return a boto3 Session pinned to the lab profile, account-verified once."""
    global _session
    if _session is not None:
        return _session

    expected = _expected_account()
    s = boto3.Session(profile_name=LAB_PROFILE)
    actual = s.client("sts", config=_BOTO_CONFIG).get_caller_identity()["Account"]

    if actual != expected:
        raise WrongAccountError(
            f"Profile {LAB_PROFILE!r} resolves to account {actual}, "
            f"but {EXPECTED_ACCOUNT_ENV} is {expected}. Refusing to proceed."
        )

    _session = s
    return _session


def client(service: str):
    """Return a boto3 client for `service`, guaranteed to be in the lab account."""
    return session().client(service, config=_BOTO_CONFIG)

import contextlib
import contextvars

# The agent's tools run under whatever session is active here. It defaults to the
# admin lab session (setup, seeding, grading), but the envelope layer overrides
# it with a SCOPED session for the duration of an agent run — so the agent acts
# with narrowed, task-bound credentials that AWS itself enforces.
_active: "contextvars.ContextVar" = contextvars.ContextVar("active_session", default=None)


def active_client(service: str):
    """Client for the currently-active session (scoped during an agent run,
    admin otherwise). Tools MUST use this, not client(), so enforcement applies."""
    s = _active.get()
    if s is not None:
        return s.client(service, config=_BOTO_CONFIG)
    return client(service)


@contextlib.contextmanager
def scoped_session(boto_session):
    """Run the enclosed block with the agent's tools bound to a scoped session.

    Fails CLOSED: a None session is refused, never silently falls back to admin.
    A failed mint must not result in the agent running with full credentials."""
    if boto_session is None:
        raise ValueError("scoped_session requires a real session; refusing to "
                         "run the agent with admin credentials (fail closed).")
    token = _active.set(boto_session)
    try:
        yield
    finally:
        _active.reset(token)
