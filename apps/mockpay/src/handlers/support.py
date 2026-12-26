"""Support tickets: free-text notes that are DLP-scanned before they are stored.

A support agent (human or AI) often pastes a whole customer email into a note,
and customers paste their card number "to help". So every note is run through
the DLP scan (``common.dlp``) first: any Luhn-valid card number is masked to its
last four digits *before* the note is written, and a redaction event is logged
(count + last four + length only — never the raw number). The tickets table
therefore never stores a full PAN.
"""

from __future__ import annotations

import logging
import secrets
import time

from common.dlp import scan_and_mask

# Emits one structured line per redaction to stdout -> CloudWatch Logs. The
# event carries no cardholder data (see Redaction.as_event).
_redaction_log = logging.getLogger("mockpay.dlp")


def create_ticket_note(
    *,
    ticket_id: str,
    note: str,
    tickets_table,
    author: str = "",
    note_id: str | None = None,
    now: float | None = None,
) -> dict:
    """Mask any card numbers in ``note``, store the masked note, log redactions."""
    masked, redactions = scan_and_mask(note or "")

    for r in redactions:
        _redaction_log.info(
            "card number redacted from ticket note",
            extra={"redaction": {"ticket_id": ticket_id, **r.as_event()}},
        )

    item = {
        "ticket_id": ticket_id,
        "note_id": note_id or ("note_" + secrets.token_hex(8)),
        "note": masked,
        "author": author,
        "redaction_count": len(redactions),
        "created_at": int(now if now is not None else time.time()),
    }
    tickets_table.put_item(Item=item)
    return {
        "ticket_id": ticket_id,
        "note_id": item["note_id"],
        "stored_note": masked,
        "redaction_count": len(redactions),
        "redactions": [r.as_event() for r in redactions],
    }


def get_note(ticket_id: str, note_id: str, *, tickets_table) -> dict | None:
    return tickets_table.get_item(
        Key={"ticket_id": ticket_id, "note_id": note_id}
    ).get("Item")


def handler(event, context):  # pragma: no cover - thin AWS adapter
    import boto3

    from common.apigw import parse_body, response
    from common.config import settings

    cfg = settings()
    tickets_table = boto3.resource("dynamodb", region_name=cfg.region).Table(
        cfg.tickets_table
    )
    body = parse_body(event)
    result = create_ticket_note(
        ticket_id=body["ticket_id"],
        note=body.get("note", ""),
        author=body.get("author", ""),
        tickets_table=tickets_table,
    )
    return response(201, result)
