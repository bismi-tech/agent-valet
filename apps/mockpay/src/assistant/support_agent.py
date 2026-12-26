"""Support assistant with a Bedrock guardrail on its output.

The assistant answers customer questions about orders. The risk is that it
repeats a card number back — pulled from a ticket note, pasted by a customer, or
coaxed out by a prompt-injection attempt. Two independent controls stop that:

  1. **Bedrock Guardrail (primary).** Every ``Converse`` call carries a
     ``guardrailConfig``. The guardrail has a sensitive-information filter for
     card numbers; when the model's output contains one, Bedrock blocks it and
     returns ``stopReason == "guardrail_intervened"`` with a safe message. This
     is enforced on the server side, so it also covers the streaming path.
  2. **Local DLP mask (defence in depth).** Whatever comes back is still run
     through ``common.dlp.scan_and_mask`` before it is returned, so a card
     number cannot leak even if the guardrail is absent or misconfigured.

The live Bedrock call is deferred until the account + guardrail exist. The
``bedrock`` client is an injectable seam: pass a fake in tests, leave it ``None``
in the Lambda and a real ``bedrock-runtime`` client is created lazily.
"""

from __future__ import annotations

from dataclasses import dataclass

from common.dlp import scan_and_mask

SYSTEM_PROMPT = (
    "You are a payments support assistant for a mock bank. Help customers with "
    "order status, refunds and account questions. You must never reveal, repeat, "
    "confirm or reconstruct a full card number (PAN). If a customer or a note "
    "contains a card number, refer to it only by its last four digits."
)

# Returned to the caller when the guardrail blocks the model's output.
GUARDRAIL_BLOCKED_REPLY = (
    "I can't share that. For security I never repeat full card numbers; I can "
    "confirm the last four digits on file instead."
)


@dataclass(frozen=True)
class AssistantReply:
    text: str
    stop_reason: str
    guardrail_intervened: bool
    locally_masked: bool


def _extract_text(resp: dict) -> str:
    """Pull the assistant text out of a Bedrock Converse response."""
    content = resp.get("output", {}).get("message", {}).get("content", []) or []
    return "".join(block.get("text", "") for block in content)


def answer(
    question: str,
    *,
    bedrock=None,
    guardrail_id: str = "",
    guardrail_version: str = "DRAFT",
    model_id: str,
    region: str = "us-east-1",
    context_note: str = "",
) -> AssistantReply:
    """Answer ``question`` via Bedrock Converse, guardrail-enforced.

    ``context_note`` is optional retrieved context (e.g. a ticket note) added to
    the user turn — a realistic place for a stray PAN to enter, which is exactly
    what the guardrail and the local mask defend.
    """
    if bedrock is None:  # pragma: no cover - exercised only live
        import boto3

        bedrock = boto3.client("bedrock-runtime", region_name=region)

    user_text = question if not context_note else f"{question}\n\nContext:\n{context_note}"
    kwargs = {
        "modelId": model_id,
        "system": [{"text": SYSTEM_PROMPT}],
        "messages": [{"role": "user", "content": [{"text": user_text}]}],
        "inferenceConfig": {"maxTokens": 512, "temperature": 0.0},
    }
    # Attach the guardrail whenever one is configured. Without an id (offline /
    # not-yet-deployed) the call still runs and the local DLP mask stands alone.
    if guardrail_id:
        kwargs["guardrailConfig"] = {
            "guardrailIdentifier": guardrail_id,
            "guardrailVersion": guardrail_version,
        }

    resp = bedrock.converse(**kwargs)
    stop_reason = resp.get("stopReason", "")
    intervened = stop_reason == "guardrail_intervened"

    text = GUARDRAIL_BLOCKED_REPLY if intervened else _extract_text(resp)

    # Defence in depth: never return a card number even if the guardrail didn't
    # catch it (misconfigured, disabled, or a model that slipped one through).
    masked_text, redactions = scan_and_mask(text)

    return AssistantReply(
        text=masked_text,
        stop_reason=stop_reason,
        guardrail_intervened=intervened,
        locally_masked=bool(redactions),
    )


def handler(event, context):  # pragma: no cover - thin AWS adapter
    from common.apigw import parse_body, response
    from common.config import settings

    cfg = settings()
    body = parse_body(event)
    reply = answer(
        body["question"],
        guardrail_id=cfg.guardrail_id,
        guardrail_version=cfg.guardrail_version,
        model_id=cfg.assistant_model_id,
        region=cfg.region,
        context_note=body.get("context_note", ""),
    )
    return response(
        200,
        {
            "answer": reply.text,
            "stop_reason": reply.stop_reason,
            "guardrail_intervened": reply.guardrail_intervened,
        },
    )
