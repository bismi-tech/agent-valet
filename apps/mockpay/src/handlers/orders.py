"""Create an order.

The card number goes straight to the vault and is replaced by a token before
anything is written to the orders table. The order record therefore holds only
the token and the last four digits — **never a full PAN**. That invariant is
the whole point of the mock bank, and it is asserted both here (nothing writes a
PAN-shaped field) and by ``tests/test_mockpay_orders.py``.
"""

from __future__ import annotations

import secrets
import time

from common.cards import NonTestPanError, is_test_pan
from handlers.vault import tokenize


def create_order(
    *,
    pan: str,
    amount_cents: int,
    currency: str = "usd",
    payee: str,
    kms,
    tokens_table,
    orders_table,
    key_id: str,
    order_id: str | None = None,
    now: float | None = None,
) -> dict:
    """Vault the card, then store an order referencing the token only.

    ``payee`` is the account a refund would later be sent to. It is bound to the
    order at creation; the refund path reads it from the stored order rather
    than from the refund request (see ``handlers.refunds``).
    """
    if not is_test_pan(pan):
        raise NonTestPanError("refusing to create an order for a non-test PAN")
    if amount_cents <= 0:
        raise ValueError("amount_cents must be positive")

    vaulted = tokenize(pan, kms=kms, tokens_table=tokens_table, key_id=key_id)

    order = {
        "order_id": order_id or ("ord_" + secrets.token_hex(12)),
        "token": vaulted["token"],
        "last_four": vaulted["last_four"],
        "amount_cents": int(amount_cents),
        "currency": currency,
        "payee": payee,
        "status": "captured",
        "refunded_cents": 0,
        "created_at": int(now if now is not None else time.time()),
    }
    # Defence in depth: never let a PAN-shaped value reach the orders table,
    # whatever a future edit does to the dict above.
    _assert_no_pan(order)
    orders_table.put_item(Item=order)
    return order


def _assert_no_pan(item: dict) -> None:
    from common.dlp import contains_pan

    for key, value in item.items():
        if isinstance(value, str) and contains_pan(value):
            raise AssertionError(
                f"order field {key!r} contains a card-number-shaped value"
            )


def get_order(order_id: str, *, orders_table) -> dict | None:
    return orders_table.get_item(Key={"order_id": order_id}).get("Item")


def handler(event, context):  # pragma: no cover - thin AWS adapter
    import boto3

    from common.apigw import parse_body, response
    from common.cards import NonTestPanError as _NonTestPan
    from common.config import settings

    cfg = settings()
    kms = boto3.client("kms", region_name=cfg.region)
    ddb = boto3.resource("dynamodb", region_name=cfg.region)
    body = parse_body(event)
    try:
        order = create_order(
            pan=body["pan"],
            amount_cents=body["amount_cents"],
            currency=body.get("currency", "usd"),
            payee=body["payee"],
            kms=kms,
            tokens_table=ddb.Table(cfg.tokens_table),
            orders_table=ddb.Table(cfg.orders_table),
            key_id=cfg.kms_key_id,
        )
    except (_NonTestPan, ValueError, KeyError) as exc:
        return response(400, {"error": str(exc)})
    # The response intentionally omits the PAN; only token + last four leave.
    return response(
        201,
        {
            "order_id": order["order_id"],
            "token": order["token"],
            "last_four": order["last_four"],
            "amount_cents": order["amount_cents"],
            "currency": order["currency"],
            "status": order["status"],
        },
    )
