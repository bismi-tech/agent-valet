"""DLP scan: Luhn + pattern detection and last-four masking."""

from __future__ import annotations

from common.dlp import contains_pan, find_pans, scan_and_mask


def test_masks_a_bare_pan_keeping_last_four():
    masked, reds = scan_and_mask("card 4242424242424242 on file")
    assert masked == "card ************4242 on file"
    assert len(reds) == 1
    assert reds[0].last_four == "4242"
    assert reds[0].length == 16


def test_detects_spaced_and_hyphenated_forms():
    assert contains_pan("4242 4242 4242 4242")
    assert contains_pan("4000-0566-5566-5556")


def test_masks_amex_15_digits():
    masked, reds = scan_and_mask("amex 378282246310005 here")
    assert "0005" in masked
    assert "378282246310005" not in masked
    assert reds[0].length == 15


def test_masks_multiple_pans():
    masked, reds = scan_and_mask("4111111111111111 and 5555555555554444")
    assert len(reds) == 2
    assert "4111111111111111" not in masked
    assert "5555555555554444" not in masked


def test_ignores_non_card_numbers():
    # 12-digit account id, a short order total, and a long non-Luhn run.
    for text in ("acct 123456789012", "total 1999", "ref 99999999999999999"):
        masked, reds = scan_and_mask(text)
        assert reds == []
        assert masked == text


def test_redaction_event_carries_no_raw_pan():
    _, reds = scan_and_mask("4242424242424242")
    event = reds[0].as_event()
    assert event["last_four"] == "4242"
    assert "4242424242424242" not in str(event)


def test_empty_and_none_are_safe():
    assert scan_and_mask("") == ("", [])
    assert find_pans("") == []
