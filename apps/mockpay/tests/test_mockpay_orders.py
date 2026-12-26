"""Creating an order: the orders table must never hold a full PAN."""

from __future__ import annotations

import pytest

from common.cards import NonTestPanError
from common.dlp import contains_pan
from handlers import orders


def _create(kms, key_id, tables, pan="4242424242424242", amount=1299):
    return orders.create_order(
        pan=pan,
        amount_cents=amount,
        currency="usd",
        payee="acct_merchant_demo",
        kms=kms,
        tokens_table=tables.tokens,
        orders_table=tables.orders,
        key_id=key_id,
    )


def test_order_stores_token_and_last_four_only(kms, key_id, tables):
    order = _create(kms, key_id, tables)
    stored = orders.get_order(order["order_id"], orders_table=tables.orders)

    assert stored["token"].startswith("tok_")
    assert stored["last_four"] == "4242"
    # No field anywhere in the stored order looks like a card number.
    for key, value in stored.items():
        if isinstance(value, str):
            assert not contains_pan(value), f"PAN-shaped value in field {key!r}"
    assert "pan" not in stored


def test_full_pan_never_appears_in_the_orders_table(kms, key_id, tables):
    pan = "6011111111111117"
    _create(kms, key_id, tables, pan=pan)
    scan = tables.orders.scan()["Items"]
    assert pan not in str(scan)


def test_create_order_refuses_non_test_pan(kms, key_id, tables):
    with pytest.raises(NonTestPanError):
        _create(kms, key_id, tables, pan="4242424242424241")


def test_create_order_rejects_non_positive_amount(kms, key_id, tables):
    with pytest.raises(ValueError):
        _create(kms, key_id, tables, amount=0)
