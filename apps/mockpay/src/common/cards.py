"""Published, network-free test card numbers (PANs) and the Luhn check.

SAFETY CONTRACT
---------------
This repository must never contain a real primary account number (PAN). Only
the *published* test numbers below — the ones the card networks and payment
processors hand out precisely because they are not routable — may appear
anywhere in this app, its tests, its docs or its infra.

``tests/test_mockpay_no_real_pans.py`` enforces this: it walks the whole
``apps/mockpay`` tree plus the Episode 7 docs, pulls out every Luhn-valid
13-to-19-digit sequence, and fails the build if any of them is not in
``TEST_PANS``. So adding a real card number anywhere — even in a comment — turns
CI red. Do not "fix" that test by adding the number here; a real PAN never
belongs in version control.

Every entry below is Luhn-valid and is a documented test value:
  * Visa / Visa debit, Mastercard (incl. the 2-series) / Mastercard debit,
    American Express, Discover, Diners Club (16- and 14-digit), JCB, UnionPay.
"""

from __future__ import annotations

# Canonical published test PANs, stored normalized (digits only). Sourced from
# the card networks' and processors' public test-card documentation.
TEST_PANS: frozenset[str] = frozenset(
    {
        # Visa
        "4242424242424242",
        "4111111111111111",
        "4012888888881881",
        "4000056655665556",  # Visa debit
        "4000002760003184",
        # Mastercard
        "5555555555554444",
        "5105105105105100",
        "5200828282828210",  # Mastercard debit
        "2223003122003222",  # Mastercard 2-series
        # American Express (15 digits)
        "378282246310005",
        "371449635398431",
        # Discover
        "6011111111111117",
        "6011000990139424",
        # Diners Club
        "3056930009020004",
        "36227206271667",  # 14 digits
        # JCB
        "3566002020360505",
        # UnionPay
        "6200000000000005",
    }
)


def normalize_pan(number: str) -> str:
    """Return just the digits of a candidate card number (drop spaces/hyphens)."""
    return "".join(ch for ch in number if ch.isdigit())


def luhn_valid(number: str) -> bool:
    """True if ``number``'s digits satisfy the Luhn checksum.

    Separators (spaces, hyphens) are ignored. Length is not constrained here;
    the PAN-length window is applied by the DLP candidate matcher, so this stays
    a pure, reusable checksum.
    """
    digits = [int(ch) for ch in number if ch.isdigit()]
    if len(digits) < 2:
        return False
    checksum = 0
    for i, digit in enumerate(reversed(digits)):
        if i % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def is_test_pan(number: str) -> bool:
    """True only for a number on the published test-PAN allowlist."""
    return normalize_pan(number) in TEST_PANS


class NonTestPanError(ValueError):
    """Raised when something tries to handle a PAN that is not an allowlisted
    test number. The mock bank refuses to touch anything that might be a real
    card, so a real PAN can never flow through tokenization or an order."""
