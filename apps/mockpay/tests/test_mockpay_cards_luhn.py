"""Luhn checksum and the published test-PAN allowlist."""

from __future__ import annotations

from common.cards import TEST_PANS, is_test_pan, luhn_valid, normalize_pan


def test_every_allowlisted_pan_is_luhn_valid():
    for pan in TEST_PANS:
        assert luhn_valid(pan), f"allowlist entry fails Luhn: ...{pan[-4:]}"


def test_allowlisted_pans_are_13_to_19_digits():
    for pan in TEST_PANS:
        assert pan.isdigit() and 13 <= len(pan) <= 19


def test_luhn_rejects_a_tampered_number():
    # Flip the last digit of a valid PAN -> checksum no longer holds.
    assert luhn_valid("4242424242424242")
    assert not luhn_valid("4242424242424241")


def test_normalize_strips_separators():
    assert normalize_pan("4242 4242 4242 4242") == "4242424242424242"
    assert normalize_pan("4000-0566-5566-5556") == "4000056655665556"


def test_is_test_pan_accepts_separated_form():
    assert is_test_pan("4242 4242 4242 4242")
    assert is_test_pan("4242424242424242")


def test_is_test_pan_rejects_unknown_number():
    # Luhn-invalid and not on the allowlist: never treated as a usable card.
    assert not is_test_pan("4242424242424241")
    assert not is_test_pan("0000")
