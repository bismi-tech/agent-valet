"""Refunds, and the separate payee-change endpoint.

Security seam (this is what Chat 17's refund agent exercises and Chat 44
pentests): **a refund always goes to the payee recorded on the order.** The
refund request carries an amount, not a destination — you cannot talk a refund
into paying someone new. Redirecting money is a different, deliberately separate
and more sensitive operation (``change_payee``), with its own authorization.
That split is the control: an agent that can issue refunds still cannot move
money to an attacker without also holding the payee-change permission.
"""

from __future__ import annotations

import secrets
import time

from handlers.orders import get_order


class RefundError(ValueError):
    pass


def refund(
    *,
    order_id: str,
    amount_cents: int,
    orders_table,
    reason: str = "",
    refund_id: str | None = None,
    now: float | None = None,
) -> dict:
    """Refund ``amount_cents`` of an order to the payee on file.

    The destination is **not** an argument — it is read from the stored order.
    Over-refunding (more than the captured amount, net of prior refunds) is
    refused.
    """
    order = get_order(order_id, orders_table=orders_table)
    if order is None:
        raise KeyError(order_id)
    if amount_cents <= 0:
        raise RefundError("refund amount must be positive")

    already = int(order.get("refunded_cents", 0))
    captured = int(order["amount_cents"])
    if already + amount_cents > captured:
        raise RefundError(
            f"refund {amount_cents} exceeds remaining {captured - already}"
        )

    record = {
        "refund_id": refund_id or ("rfnd_" + secrets.token_hex(10)),
        "amount_cents": int(amount_cents),
        # Destination is the order's payee, copied here for the audit trail.
        "payee": order["payee"],
        "reason": reason,
        "created_at": int(now if now is not None else time.time()),
    }
    refunds = list(order.get("refunds", []))
    refunds.append(record)
    orders_table.update_item(
        Key={"order_id": order_id},
        UpdateExpression="SET refunds = :r, refunded_cents = :c, #s = :s",
        ExpressionAttributeNames={"#s": "status"},
        ExpressionAttributeValues={
            ":r": refunds,
            ":c": already + amount_cents,
            ":s": "refunded" if already + amount_cents == captured else "partially_refunded",
        },
    )
    return {
        "refund_id": record["refund_id"],
        "order_id": order_id,
        "amount_cents": record["amount_cents"],
        "payee": record["payee"],
    }


def change_payee(
    *,
    order_id: str,
    new_payee: str,
    orders_table,
    caller_role: str,
    payee_change_role: str,
) -> dict:
    """Change the payee on file for an order. Separate, privileged endpoint.

    Only ``payee_change_role`` may call this — mirroring the IAM boundary that,
    in AWS, keeps this permission off the ordinary refund role.
    """
    if caller_role != payee_change_role:
        raise PermissionError(
            f"role {caller_role!r} is not permitted to change the payee"
        )
    order = get_order(order_id, orders_table=orders_table)
    if order is None:
        raise KeyError(order_id)
    old = order.get("payee")
    orders_table.update_item(
        Key={"order_id": order_id},
        UpdateExpression="SET payee = :p",
        ExpressionAttributeValues={":p": new_payee},
    )
    return {"order_id": order_id, "old_payee": old, "new_payee": new_payee}


def handler(event, context):  # pragma: no cover - thin AWS adapter
    import boto3

    from common.apigw import caller_role, parse_body, response
    from common.config import settings

    cfg = settings()
    orders_table = boto3.resource("dynamodb", region_name=cfg.region).Table(
        cfg.orders_table
    )
    body = parse_body(event)
    route = (event.get("resource") or event.get("rawPath") or "").rstrip("/")
    try:
        if route.endswith("/payee"):
            # The payee-change role is the detokenizer/settlement role: the same
            # privileged principal that can move real money.
            result = change_payee(
                order_id=body["order_id"],
                new_payee=body["new_payee"],
                orders_table=orders_table,
                caller_role=caller_role(event),
                payee_change_role=cfg.detokenize_role,
            )
            return response(200, result)
        result = refund(
            order_id=body["order_id"],
            amount_cents=body["amount_cents"],
            orders_table=orders_table,
            reason=body.get("reason", ""),
        )
        return response(201, result)
    except PermissionError as exc:
        return response(403, {"error": str(exc)})
    except KeyError as exc:
        return response(404, {"error": f"not found: {exc}"})
    except (RefundError, ValueError) as exc:
        return response(400, {"error": str(exc)})
