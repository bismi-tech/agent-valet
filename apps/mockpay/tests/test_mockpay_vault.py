"""The KMS-envelope token vault, under moto."""

from __future__ import annotations

import pytest

from common.cards import NonTestPanError
from handlers import vault

DETOK_ROLE = "mockpay-detokenizer"


def test_tokenize_then_detokenize_roundtrips(kms, key_id, tables):
    pan = "4242424242424242"
    out = vault.tokenize(pan, kms=kms, tokens_table=tables.tokens, key_id=key_id)
    assert out["token"].startswith("tok_")
    assert out["last_four"] == "4242"

    back = vault.detokenize(
        out["token"],
        kms=kms,
        tokens_table=tables.tokens,
        caller_role=DETOK_ROLE,
        detokenize_role=DETOK_ROLE,
    )
    assert back == pan


def test_stored_item_holds_no_plaintext_pan(kms, key_id, tables):
    pan = "5555555555554444"
    out = vault.tokenize(pan, kms=kms, tokens_table=tables.tokens, key_id=key_id)
    item = tables.tokens.get_item(Key={"token": out["token"]})["Item"]
    # The PAN is only ever present encrypted; last four + length are metadata.
    assert pan not in str({k: v for k, v in item.items()})
    assert item["last_four"] == "4444"
    assert "ciphertext" in item and "wrapped_key" in item and "nonce" in item


def test_detokenize_denied_for_other_roles(kms, key_id, tables):
    out = vault.tokenize(
        "4111111111111111", kms=kms, tokens_table=tables.tokens, key_id=key_id
    )
    with pytest.raises(PermissionError):
        vault.detokenize(
            out["token"],
            kms=kms,
            tokens_table=tables.tokens,
            caller_role="mockpay-orders",  # not the detokenizer role
            detokenize_role=DETOK_ROLE,
        )


def test_tokenize_refuses_non_test_pan(kms, key_id, tables):
    with pytest.raises(NonTestPanError):
        # Luhn-invalid and not on the allowlist.
        vault.tokenize(
            "4242424242424241", kms=kms, tokens_table=tables.tokens, key_id=key_id
        )


def test_detokenize_unknown_token_raises(kms, tables):
    with pytest.raises(KeyError):
        vault.detokenize(
            "tok_does_not_exist",
            kms=kms,
            tokens_table=tables.tokens,
            caller_role=DETOK_ROLE,
            detokenize_role=DETOK_ROLE,
        )
