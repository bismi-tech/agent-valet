"""Runtime configuration, read from the environment the Lambdas run in.

Terraform sets these variables on each function (table names, the KMS key id,
the Bedrock guardrail, and the role that is allowed to detokenize). Defaults
exist only so the code is importable offline; the tests inject explicit clients
and names and never rely on them.

Reading is lazy (``settings()`` reads ``os.environ`` on each call) so a test or
a warm Lambda can change the environment between invocations.
"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    region: str
    orders_table: str
    tokens_table: str
    tickets_table: str
    kms_key_id: str
    # The ONLY principal permitted to turn a token back into a PAN. In AWS this
    # is enforced by IAM (only this role's policy grants kms:Decrypt on the
    # vault key + GetItem on the tokens table); the code mirrors it as
    # defence in depth so a mis-wired caller fails closed, not open.
    detokenize_role: str
    guardrail_id: str
    guardrail_version: str
    assistant_model_id: str


def settings() -> Settings:
    return Settings(
        region=os.environ.get("AWS_REGION", "us-east-1"),
        orders_table=os.environ.get("MOCKPAY_ORDERS_TABLE", "mockpay-orders"),
        tokens_table=os.environ.get("MOCKPAY_TOKENS_TABLE", "mockpay-tokens"),
        tickets_table=os.environ.get("MOCKPAY_TICKETS_TABLE", "mockpay-tickets"),
        kms_key_id=os.environ.get("MOCKPAY_KMS_KEY_ID", "alias/mockpay-vault"),
        detokenize_role=os.environ.get(
            "MOCKPAY_DETOKENIZE_ROLE", "mockpay-detokenizer"
        ),
        guardrail_id=os.environ.get("MOCKPAY_GUARDRAIL_ID", ""),
        guardrail_version=os.environ.get("MOCKPAY_GUARDRAIL_VERSION", "DRAFT"),
        assistant_model_id=os.environ.get(
            "MOCKPAY_ASSISTANT_MODEL_ID",
            "anthropic.claude-3-5-haiku-20241022-v1:0",
        ),
    )
