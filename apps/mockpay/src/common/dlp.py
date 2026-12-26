"""Data-loss-prevention scan for card numbers in free text.

Two-stage detection, matching the spec ("Luhn check plus pattern"):

  1. *Pattern*: find runs of 13-19 digits, tolerating single space or hyphen
     separators between digit groups (so "4242 4242 4242 4242" and
     "4242-4242-4242-4242" are caught as well as the bare form).
  2. *Luhn*: keep only candidates whose digits pass the Luhn checksum. This
     throws away order totals, timestamps and ID numbers that merely happen to
     be long, keeping false positives low without an allowlist.

``scan_and_mask`` replaces each detected PAN with a masked form that preserves
only the last four digits, and returns a list of structured *redaction events*
so the caller can log that a redaction happened (never the raw value).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from common.cards import luhn_valid, normalize_pan

# A maximal run of 13-19 digits with optional single space/hyphen separators.
# The surrounding look-arounds anchor the run so we do not clip a longer number.
_PAN_CANDIDATE = re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])")

# PANs are 13-19 digits (Amex 15, Diners 14, Visa/MC/Discover/JCB 16, up to 19).
_MIN_LEN = 13
_MAX_LEN = 19


@dataclass(frozen=True)
class Redaction:
    """One masked card number. Carries no raw PAN — only what is safe to log."""

    last_four: str
    length: int
    start: int
    end: int

    def as_event(self) -> dict:
        """A log-safe dict describing the redaction (no cardholder data)."""
        return {
            "event": "pan_redacted",
            "last_four": self.last_four,
            "pan_length": self.length,
            "offset": self.start,
        }


def _mask(digits: str) -> str:
    """Mask all but the last four digits: 4242424242424242 -> ************4242."""
    keep = digits[-4:]
    return ("*" * (len(digits) - 4)) + keep


def find_pans(text: str) -> list[Redaction]:
    """Return a Redaction for every Luhn-valid 13-19 digit run in ``text``."""
    out: list[Redaction] = []
    if not text:
        return out
    for m in _PAN_CANDIDATE.finditer(text):
        digits = normalize_pan(m.group(0))
        if not (_MIN_LEN <= len(digits) <= _MAX_LEN):
            continue
        if not luhn_valid(digits):
            continue
        out.append(
            Redaction(
                last_four=digits[-4:],
                length=len(digits),
                start=m.start(),
                end=m.end(),
            )
        )
    return out


def contains_pan(text: str) -> bool:
    """True if ``text`` holds at least one Luhn-valid candidate PAN."""
    return bool(find_pans(text))


def scan_and_mask(text: str) -> tuple[str, list[Redaction]]:
    """Mask every detected PAN in ``text``.

    Returns ``(masked_text, redactions)``. ``redactions`` is empty when nothing
    matched, so ``bool(redactions)`` tells the caller whether to log an event.
    Replacement is done right-to-left so earlier offsets stay valid.
    """
    if not text:
        return text, []
    redactions = find_pans(text)
    if not redactions:
        return text, redactions
    masked = text
    for r in sorted(redactions, key=lambda x: x.start, reverse=True):
        digits = normalize_pan(masked[r.start : r.end])
        masked = masked[: r.start] + _mask(digits) + masked[r.end :]
    # Recompute offsets are now stale; callers only use last_four/length/offset
    # for logging, and the offsets above are the original positions, which is
    # what a reviewer wants ("a PAN appeared here"). Masking does not renumber.
    return masked, redactions
