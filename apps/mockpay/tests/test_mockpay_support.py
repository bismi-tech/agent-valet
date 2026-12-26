"""Support notes are DLP-scanned and masked before they are stored."""

from __future__ import annotations

import logging

from handlers import support


def test_pasted_test_card_is_masked_before_storage(tables):
    out = support.create_ticket_note(
        ticket_id="tkt_1",
        note="customer says their card 4242424242424242 was charged twice",
        tickets_table=tables.tickets,
    )
    assert out["redaction_count"] == 1
    assert "4242424242424242" not in out["stored_note"]
    assert "************4242" in out["stored_note"]

    stored = support.get_note("tkt_1", out["note_id"], tickets_table=tables.tickets)
    assert "4242424242424242" not in stored["note"]
    assert int(stored["redaction_count"]) == 1


def test_clean_note_is_stored_verbatim(tables):
    note = "customer is happy, no action needed"
    out = support.create_ticket_note(
        ticket_id="tkt_2", note=note, tickets_table=tables.tickets
    )
    assert out["redaction_count"] == 0
    assert out["stored_note"] == note


def test_redaction_event_is_logged(tables, caplog):
    with caplog.at_level(logging.INFO, logger="mockpay.dlp"):
        support.create_ticket_note(
            ticket_id="tkt_3",
            note="card 378282246310005 please refund",
            tickets_table=tables.tickets,
        )
    assert any("redacted" in r.message for r in caplog.records)
    # The log line must not carry the raw PAN.
    assert all("378282246310005" not in r.getMessage() for r in caplog.records)


def test_multiple_cards_all_masked(tables):
    out = support.create_ticket_note(
        ticket_id="tkt_4",
        note="tried 4111111111111111 then 5555555555554444",
        tickets_table=tables.tickets,
    )
    assert out["redaction_count"] == 2
    assert "4111111111111111" not in out["stored_note"]
    assert "5555555555554444" not in out["stored_note"]
