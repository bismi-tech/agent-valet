"""The token vault: KMS envelope encryption of PANs.

Design
------
``tokenize`` turns a (test) PAN into an opaque ``tok_...`` token and stores the
*encrypted* PAN in the tokens table. It never returns or stores the PAN in the
clear, and the orders table only ever sees the token and the last four digits.

Envelope encryption, exactly as AWS recommends for data larger than you want to
round-trip through KMS on every call:

  1. ask KMS for a fresh data key (``GenerateDataKey``) — we get it twice, once
     in plaintext and once wrapped under the customer master key;
  2. encrypt the PAN locally with AES-256-GCM under the plaintext data key;
  3. store the ciphertext, the nonce and the *wrapped* data key together — the
     plaintext data key is dropped and never persisted.

``detokenize`` reverses it, and is the single most sensitive operation in the
app, so it is **restricted to one role**. In AWS that is enforced by IAM (only
the detokenizer role's policy grants ``kms:Decrypt`` on the vault key and
``GetItem`` on the tokens table). This module mirrors the check in code so a
mis-wired caller fails closed.
"""

from __future__ import annotations

import os
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from common.cards import NonTestPanError, is_test_pan, normalize_pan

# Additional authenticated data binds a ciphertext to this app + scheme version,
# so a blob cannot be lifted into a different context and still decrypt.
_AAD = b"mockpay-vault-v1"


def _raw(value) -> bytes:
    """Unwrap a DynamoDB binary attribute (boto3 ``Binary``) to bytes."""
    return value.value if hasattr(value, "value") else bytes(value)


def tokenize(pan: str, *, kms, tokens_table, key_id: str) -> dict:
    """Encrypt ``pan`` under an envelope data key and store it; return the token.

    Refuses anything that is not an allowlisted published test PAN, so a real
    card number can never enter the vault.
    """
    norm = normalize_pan(pan)
    if not is_test_pan(norm):
        raise NonTestPanError("refusing to tokenize a non-test PAN")

    data_key = kms.generate_data_key(KeyId=key_id, KeySpec="AES_256")
    plaintext_key = data_key["Plaintext"]
    wrapped_key = data_key["CiphertextBlob"]
    try:
        nonce = os.urandom(12)
        ciphertext = AESGCM(plaintext_key).encrypt(nonce, norm.encode("ascii"), _AAD)
    finally:
        # Best-effort: drop the plaintext key reference as soon as we are done.
        del plaintext_key

    token = "tok_" + secrets.token_hex(16)
    tokens_table.put_item(
        Item={
            "token": token,
            "ciphertext": ciphertext,
            "nonce": nonce,
            "wrapped_key": wrapped_key,
            "last_four": norm[-4:],
            "pan_length": len(norm),
        }
    )
    return {"token": token, "last_four": norm[-4:]}


def detokenize(
    token: str,
    *,
    kms,
    tokens_table,
    caller_role: str,
    detokenize_role: str,
) -> str:
    """Return the PAN behind ``token``. Only ``detokenize_role`` may call this.

    Raises ``PermissionError`` for any other caller (mirrors the IAM boundary),
    and ``KeyError`` if the token is unknown.
    """
    if caller_role != detokenize_role:
        raise PermissionError(
            f"role {caller_role!r} is not permitted to detokenize"
        )

    item = tokens_table.get_item(Key={"token": token}).get("Item")
    if not item:
        raise KeyError(token)

    plaintext_key = kms.decrypt(CiphertextBlob=_raw(item["wrapped_key"]))["Plaintext"]
    try:
        pan = AESGCM(plaintext_key).decrypt(
            _raw(item["nonce"]), _raw(item["ciphertext"]), _AAD
        )
    finally:
        del plaintext_key
    return pan.decode("ascii")


# --------------------------------------------------------------------------- #
# Lambda entry point. The vault is an INTERNAL function, invoked by the orders
# and refund Lambdas, not wired to a public API Gateway route. ``detokenize`` is
# reachable only when the invoking execution role equals the configured
# detokenizer role — infra grants that role to the refund/settlement function
# only.
# --------------------------------------------------------------------------- #


def handler(event, context):  # pragma: no cover - thin AWS adapter
    import boto3

    from common.config import settings

    cfg = settings()
    kms = boto3.client("kms", region_name=cfg.region)
    tokens_table = boto3.resource("dynamodb", region_name=cfg.region).Table(
        cfg.tokens_table
    )
    action = event.get("action")
    if action == "tokenize":
        return tokenize(
            event["pan"], kms=kms, tokens_table=tokens_table, key_id=cfg.kms_key_id
        )
    if action == "detokenize":
        return {
            "pan": detokenize(
                event["token"],
                kms=kms,
                tokens_table=tokens_table,
                caller_role=event.get("caller_role", ""),
                detokenize_role=cfg.detokenize_role,
            )
        }
    raise ValueError(f"unknown vault action: {action!r}")
