# Bedrock guardrail for the support assistant. Its sensitive-information filter
# blocks card numbers (and CVV/expiry) in the model's INPUT and OUTPUT, so the
# assistant cannot be coaxed into repeating a PAN. This is the primary control;
# the Lambda also runs a local DLP mask as defence in depth.
#
# The live guardrail behaviour can only be checked after apply (ACCEPTANCE: the
# guardrail blocks the assistant repeating a card number). The code path and its
# offline mock are tested in tests/test_mockpay_support_agent.py.

resource "aws_bedrock_guardrail" "support" {
  name                      = "${local.prefix}-support"
  description               = "Blocks card numbers in the mock bank support assistant"
  blocked_input_messaging   = "I can't help with that request."
  blocked_outputs_messaging = "I can't share that. For security I never repeat full card numbers."

  sensitive_information_policy_config {
    pii_entities_config {
      action = "BLOCK"
      type   = "CREDIT_DEBIT_CARD_NUMBER"
    }
    pii_entities_config {
      action = "BLOCK"
      type   = "CREDIT_DEBIT_CARD_CVV"
    }
    pii_entities_config {
      action = "BLOCK"
      type   = "CREDIT_DEBIT_CARD_EXPIRY"
    }

    # Belt-and-suspenders pattern for 13-19 digit runs the PII model might miss.
    regexes_config {
      name        = "card-number-digits"
      description = "13-19 digit sequences with optional space/hyphen separators"
      pattern     = "\\b(?:\\d[ -]?){13,19}\\b"
      action      = "BLOCK"
    }
  }
}

# An immutable published version to pin the assistant to (never DRAFT in prod).
resource "aws_bedrock_guardrail_version" "support" {
  guardrail_arn = aws_bedrock_guardrail.support.guardrail_arn
  description   = "mockpay support guardrail v1"
}
