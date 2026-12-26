"""Tiny helpers for API Gateway (proxy integration) Lambda handlers."""

from __future__ import annotations

import json


def parse_body(event: dict) -> dict:
    """Return the JSON body of an API Gateway proxy event as a dict."""
    body = event.get("body")
    if body is None:
        return {}
    if isinstance(body, (bytes, bytearray)):
        body = body.decode("utf-8")
    if isinstance(body, str):
        return json.loads(body) if body.strip() else {}
    # Already-decoded (e.g. a direct test invocation).
    return dict(body)


def caller_role(event: dict) -> str:
    """Best-effort IAM role/identity of the caller from the request context."""
    ctx = event.get("requestContext", {}) or {}
    identity = ctx.get("identity", {}) or {}
    # userArn/arn like .../assumed-role/<role>/<session>; take the role segment.
    arn = identity.get("userArn") or identity.get("arn") or ""
    if "assumed-role/" in arn:
        return arn.split("assumed-role/", 1)[1].split("/", 1)[0]
    return event.get("caller_role", "")


def response(status: int, payload: dict) -> dict:
    """Build an API Gateway proxy response."""
    return {
        "statusCode": status,
        "headers": {"content-type": "application/json"},
        "body": json.dumps(payload),
    }
