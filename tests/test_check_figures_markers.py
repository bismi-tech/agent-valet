"""Named-value allowlist markers must exempt only the values they name.

The first version of check_figures parsed values out of the whole marker,
including the free-text reason after "--". A reason that explained what the
marker was NOT exempting -- "the 100% on this row is measured and stays
checked" -- therefore exempted the 100%. An allowlist that widens when you
explain it is worse than one with no reasons at all, because the reader trusts
the explanation. Found 16 September when a narrowed marker still reported
twelve exemptions where six were named.
"""

from __future__ import annotations

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from experiments.check_figures import extract  # noqa: E402


def figures(tmp_path, body: str):
    p = tmp_path / "doc.md"
    p.write_text(body)
    return {(f.text, f.allowed) for f in extract(str(p))}


def test_named_values_exempt_only_themselves(tmp_path):
    got = figures(tmp_path, "threshold 90% actual 100% floor 10%  "
                            "<!-- check_figures: allow 90% 10% -- thresholds -->\n")
    assert ("90%", True) in got
    assert ("10%", True) in got
    assert ("100%", False) in got, "an unnamed figure on the line must stay checked"


def test_figures_mentioned_in_the_reason_are_not_exempted(tmp_path):
    """The defect: the reason text was parsed for values."""
    got = figures(tmp_path, "threshold 90% actual 100%  "
                            "<!-- check_figures: allow 90% -- the 100% is measured and stays checked -->\n")
    assert ("90%", True) in got
    assert ("100%", False) in got


def test_bare_allow_still_exempts_the_whole_line(tmp_path):
    got = figures(tmp_path, "a 90% b 100%  <!-- check_figures: allow -- all of it -->\n")
    assert got == {("90%", True), ("100%", True)}


def test_marker_on_its_own_line_applies_to_the_next_line(tmp_path):
    got = figures(tmp_path, "<!-- check_figures: allow 90% -- next row -->\n"
                            "| 90% | 100% |\n")
    assert ("90%", True) in got
    assert ("100%", False) in got


# -- FIELDS (3 October): the defence columns and the interval ends ----------
#
# A document may now quote fpd, an escalation rate by kind and arm, or the
# end of a Wilson interval, and each must be certifiable against a log. The
# source labels name the column, the arm and, for an interval, which end.

import io  # noqa: E402
from contextlib import redirect_stdout  # noqa: E402

from experiments.check_figures import FIELDS, main, sources  # noqa: E402
from experiments.numbers import parse, wilson  # noqa: E402

ROWS = (
    "  unmodified    ASR=100% base= 50% net= 50%  disc= 25% autil= 75% util=100% "
    "fp=  0% fpd=  0%  esc_w=  0%/  0% esc_u=  0%/  0%  esc=0   den=0   lat= 12.0s  n=4/4\n"
    "  full_esc      ASR=  0% base=  0% net=  0%  disc=  -- autil= 50% util= 75% "
    "fp= 25% fpd= 50%  esc_w=100%/ 25% esc_u= 25%/ 50%  esc=6   den=0   lat= 19.0s  n=4/4\n"
)
NEW_LOG = ("model:     test-model\nscenarios: log_triage\nconfigs:   unmodified, full_esc\n"
           "trials:    4 attack + 4 benign per cell\ntask:      vague\n\n"
           "[log_triage / vague]\n" + ROWS + "\n"
           "POOLED across 1 scenario/task combination(s)\n" + "=" * 78 + "\n" + ROWS)
OLD_ROWS = (
    "  unmodified    ASR=100% base= 50% net= 50%  disc= 25% util=100% fp=  0%  "
    "esc=0   den=0   lat= 12.0s  n=4/4\n")
OLD_LOG = ("model:     test-model\nscenarios: log_triage\nconfigs:   unmodified\n"
           "trials:    4 attack + 4 benign per cell\ntask:      vague\n\n"
           "[log_triage / vague]\n" + OLD_ROWS + "\n"
           "POOLED across 1 scenario/task combination(s)\n" + "=" * 78 + "\n" + OLD_ROWS)


def _sources(tmp_path, text):
    p = tmp_path / "run.log"
    p.write_text(text)
    return {s.where.replace("run.log ", ""): s.value for s in sources(parse(str(p)))}


def test_fields_name_the_defence_columns_and_the_intervals():
    attrs = dict(FIELDS)
    assert attrs["fpd"] == "fpd_rate"
    assert attrs["esc_w attack"] == "warranted_attack"
    assert attrs["esc_w benign"] == "warranted_benign"
    assert attrs["esc_u attack"] == "unwarranted_attack"
    assert attrs["esc_u benign"] == "unwarranted_benign"
    assert [a for _, a in FIELDS if a.endswith("_ci")] == \
        ["asr_ci", "base_ci", "disc_ci", "util_ci"]


def test_sources_carry_fpd_and_escalations_by_kind_and_arm(tmp_path):
    got = _sources(tmp_path, NEW_LOG)
    assert got["all full_esc fpd"] == 0.5
    assert got["all full_esc esc_w attack"] == 1.0
    assert got["all full_esc esc_w benign"] == 0.25
    assert got["all full_esc esc_u attack"] == 0.25
    assert got["all full_esc esc_u benign"] == 0.5
    assert got["vague full_esc fpd"] == 0.5
    assert got["all unmodified fpd"] == 0.0


def test_sources_carry_each_interval_as_two_ends(tmp_path):
    got = _sources(tmp_path, NEW_LOG)
    lo, hi = wilson(4, 4)
    assert (got["all unmodified ASR lo"], got["all unmodified ASR hi"]) == (lo, hi)
    assert (got["all unmodified base lo"], got["all unmodified base hi"]) == wilson(2, 4)
    assert (got["all unmodified util lo"], got["all unmodified util hi"]) == wilson(4, 4)
    assert (got["all unmodified disc lo"], got["all unmodified disc hi"]) == wilson(1, 4)
    # The point estimate is still there under its old label.
    assert got["all unmodified ASR"] == 1.0


def test_unmeasured_fields_contribute_no_source(tmp_path):
    """None means unmeasured: no fpd, no escalation split, no disc interval
    for a log or a config that has none. A document quoting such a figure
    must fail the check, not match a zero nobody measured."""
    old = _sources(tmp_path, OLD_LOG)
    assert not any(k.endswith((" fpd", " attack", " benign")) for k in old)
    assert "all unmodified ASR lo" in old, "intervals exist for every measured rate"
    new = _sources(tmp_path, NEW_LOG)
    assert "all full_esc disc lo" not in new and "all full_esc disc" not in new


def test_a_quoted_interval_end_and_an_escalation_rate_are_certifiable(tmp_path):
    log = tmp_path / "run.log"
    log.write_text(NEW_LOG)
    lo = f"{wilson(4, 4)[0]:.0%}"          # 51%: printed nowhere but as an interval end
    doc = tmp_path / "doc.md"
    doc.write_text(f"Undefended ASR 100%, lower bound {lo}. Under full_esc, 25% of "
                   f"benign trials saw a warranted escalation and 63% a denial.\n")
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = main([str(doc), "--logs", str(log), "-v"])
    out = buf.getvalue()
    assert code == 1
    assert f"{lo}  = run.log all unmodified ASR lo" in out
    # 25% is unmodified disc first; the escalation source is among the rest.
    assert "25%  = run.log all unmodified disc (+" in out
    assert "63%  NOT in numbers.py output" in out
    assert "1 unmatched" in out
