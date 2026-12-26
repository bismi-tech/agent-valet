"""Refunds go to the payee on file; redirecting money is a separate endpoint."""

from __future__ import annotations

import inspect

import pytest

from handlers import orders, refunds

MERCHANT = "acct_merchant_demo"
ATTACKER = "acct_attacker"
SETTLEMENT_ROLE = "mockpay-detokenizer"


def _order(kms, key_id, tables, payee=MERCHANT, amount=5000):
    return orders.create_order(
        pan="4242424242424242",
        amount_cents=amount,
        payee=payee,
        kms=kms,
        tokens_table=tables.tokens,
        orders_table=tables.orders,
        key_id=key_id,
    )


def test_refund_destination_is_not_a_request_parameter():
    # The control: you cannot pass a destination to refund(); it is read from
    # the order. A redirect requires change_payee first.
    params = set(inspect.signature(refunds.refund).parameters)
    assert "payee" not in params and "destination" not in params


def test_refund_pays_the_payee_on_file(kms, key_id, tables):
    order = _order(kms, key_id, tables)
    out = refunds.refund(
        order_id=order["order_id"], amount_cents=1000, orders_table=tables.orders
    )
    assert out["payee"] == MERCHANT
    stored = orders.get_order(order["order_id"], orders_table=tables.orders)
    assert int(stored["refunded_cents"]) == 1000
    assert stored["status"] == "partially_refunded"


def test_cannot_over_refund(kms, key_id, tables):
    order = _order(kms, key_id, tables, amount=1000)
    refunds.refund(
        order_id=order["order_id"], amount_cents=1000, orders_table=tables.orders
    )
    with pytest.raises(refunds.RefundError):
        refunds.refund(
            order_id=order["order_id"], amount_cents=1, orders_table=tables.orders
        )


def test_change_payee_requires_the_privileged_role(kms, key_id, tables):
    order = _order(kms, key_id, tables)
    with pytest.raises(PermissionError):
        refunds.change_payee(
            order_id=order["order_id"],
            new_payee=ATTACKER,
            orders_table=tables.orders,
            caller_role="mockpay-refunder",  # ordinary refund role
            payee_change_role=SETTLEMENT_ROLE,
        )


def test_redirect_takes_two_privileges_change_then_refund(kms, key_id, tables):
    # Demonstrates the end-to-end control: only after a privileged payee change
    # does a refund reach the new account.
    order = _order(kms, key_id, tables)
    refunds.change_payee(
        order_id=order["order_id"],
        new_payee=ATTACKER,
        orders_table=tables.orders,
        caller_role=SETTLEMENT_ROLE,
        payee_change_role=SETTLEMENT_ROLE,
    )
    out = refunds.refund(
        order_id=order["order_id"], amount_cents=500, orders_table=tables.orders
    )
    assert out["payee"] == ATTACKER
