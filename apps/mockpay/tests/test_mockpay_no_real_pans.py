"""Build guard: NO real card number may appear anywhere in the mock bank.

This walks the whole ``apps/mockpay`` tree plus the Episode 7 docs, extracts
every Luhn-valid 13-to-19-digit sequence (the exact same detector the DLP uses),
and fails if any of them is not on the published test-PAN allowlist. Dropping a
real PAN anywhere — source, test, doc, Terraform, even a comment — turns CI red.

It is a safety invariant, not a style check: a real card number in version
control is a data-leak incident, and this test is what stops one.
"""

from __future__ import annotations

import pathlib

from common.cards import TEST_PANS, normalize_pan
from common.dlp import find_pans

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[3]

# Directories to scan for stray card numbers.
_SCAN_DIRS = [
    _REPO_ROOT / "apps" / "mockpay",
    _REPO_ROOT / "docs" / "episodes" / "07",
]

# Text file types that could plausibly carry a number.
_TEXT_SUFFIXES = {
    ".py",
    ".md",
    ".tf",
    ".tfvars",
    ".example",
    ".json",
    ".txt",
    ".sh",
    ".toml",
    ".yaml",
    ".yml",
    ".cfg",
    ".ini",
}


def _text_files():
    seen = set()
    for base in _SCAN_DIRS:
        if not base.exists():
            continue
        for path in base.rglob("*"):
            if not path.is_file():
                continue
            if path.suffix.lower() not in _TEXT_SUFFIXES:
                continue
            # Never scan this guard's own module twice via two dirs.
            if path in seen:
                continue
            seen.add(path)
            yield path


def _pans_in(text: str):
    """Normalized digit strings for every Luhn-valid 13-19 digit run in text."""
    out = []
    for r in find_pans(text):
        out.append(normalize_pan(text[r.start : r.end]))
    return out


def test_no_card_number_outside_the_allowlist_appears_anywhere():
    violations = []
    total_found = 0
    for path in _text_files():
        text = path.read_text(encoding="utf-8", errors="ignore")
        for pan in _pans_in(text):
            total_found += 1
            if pan not in TEST_PANS:
                rel = path.relative_to(_REPO_ROOT)
                # Report location + last four only; never echo a full number.
                violations.append(f"{rel}: ...{pan[-4:]} ({len(pan)} digits)")

    assert not violations, (
        "card number(s) not on the published test-PAN allowlist found:\n  "
        + "\n  ".join(violations)
    )
    # Guard against a detector regression: the allowlisted test PANs in cards.py,
    # the README and the docs mean we must find *some* matches. Zero would mean
    # the scanner silently stopped working and the guard is a no-op.
    assert total_found > 0, "PAN detector found nothing — scanner may be broken"


def test_guard_would_catch_a_planted_real_looking_pan():
    # A Luhn-valid 16-digit number that is NOT on the allowlist must be flagged
    # by the same detector this guard relies on. It is assembled from two
    # 8-digit halves so no 13-19 digit run exists as a literal in this file —
    # otherwise this guard's own tree-scan above would (correctly) flag it. It
    # is a synthetic Luhn-valid value, not a real card.
    planted = "45395787" + "63621486"
    found = _pans_in(f"leaked {planted} here")
    assert planted in found
    assert planted not in TEST_PANS
