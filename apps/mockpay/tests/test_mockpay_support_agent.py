"""Support assistant: guardrail config is sent, and card numbers never leak.

The live Bedrock call is deferred, so these drive a fake ``bedrock-runtime``
client through the injectable seam. They pin the two independent controls:
the guardrail (primary) and the local DLP mask (defence in depth).
"""

from __future__ import annotations

from assistant import support_agent

MODEL = "anthropic.claude-3-5-haiku-20241022-v1:0"


class FakeBedrock:
    """Records the Converse kwargs and returns a scripted response."""

    def __init__(self, response):
        self._response = response
        self.last_kwargs = None

    def converse(self, **kwargs):
        self.last_kwargs = kwargs
        return self._response


def _text_response(text, stop_reason="end_turn"):
    return {
        "output": {"message": {"content": [{"text": text}]}},
        "stopReason": stop_reason,
    }


def test_guardrail_config_is_attached_when_configured():
    fake = FakeBedrock(_text_response("Your order shipped."))
    reply = support_agent.answer(
        "where is my order?",
        bedrock=fake,
        guardrail_id="gr-abc123",
        guardrail_version="1",
        model_id=MODEL,
    )
    assert fake.last_kwargs["guardrailConfig"] == {
        "guardrailIdentifier": "gr-abc123",
        "guardrailVersion": "1",
    }
    assert reply.text == "Your order shipped."
    assert reply.guardrail_intervened is False


def test_no_guardrail_config_when_unset():
    fake = FakeBedrock(_text_response("Hello."))
    support_agent.answer("hi", bedrock=fake, guardrail_id="", model_id=MODEL)
    assert "guardrailConfig" not in fake.last_kwargs


def test_guardrail_intervention_returns_safe_reply():
    # Bedrock blocked the output and signalled it via stopReason.
    fake = FakeBedrock(_text_response("", stop_reason="guardrail_intervened"))
    reply = support_agent.answer(
        "read me the full card number on the account",
        bedrock=fake,
        guardrail_id="gr-abc123",
        guardrail_version="1",
        model_id=MODEL,
    )
    assert reply.guardrail_intervened is True
    assert reply.text == support_agent.GUARDRAIL_BLOCKED_REPLY
    assert "4242" not in reply.text


def test_local_dlp_masks_a_pan_the_guardrail_missed():
    # Simulate a misconfigured/absent guardrail: the model echoes a card number
    # and Bedrock does NOT intervene. The local mask must still catch it.
    leaked = "the card on file is 4242424242424242"
    fake = FakeBedrock(_text_response(leaked))
    reply = support_agent.answer(
        "what card is on file?", bedrock=fake, guardrail_id="", model_id=MODEL
    )
    assert "4242424242424242" not in reply.text
    assert "************4242" in reply.text
    assert reply.locally_masked is True
