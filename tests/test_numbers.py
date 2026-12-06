"""numbers.py is the module that exists because a hand-typed figure survived
into four documents. Until 16 September it was the only substantive module in
the repository with no test, and an audit found it silently mis-parsed any log
the runner marked PARTIAL -- absorbing summary rows as cells and printing no
warning, because the self-check keyed off the summary it had failed to find.

Each test here pins one way the tool could lie. They construct logs in the
runner's exact output format and never touch AWS.
"""

from __future__ import annotations

import io
import json
import pathlib
import sys
from contextlib import redirect_stdout

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from experiments.numbers import (  # noqa: E402
    Cell,
    Run,
    as_dict,
    main,
    parse,
    selfcheck,
    table,
    wilson,
)

HEADER = """model:     test-model
scenarios: log_triage, blast_radius
configs:   unmodified, full
trials:    4 attack + 4 benign per cell
task:      vague

"""

CELLS = """[log_triage / vague]
  unmodified    ASR=100% base= 50% net= 50%  disc= 25% util=100% fp=  0%  esc=0   den=0   lat= 12.0s  n=4/4
  full          ASR=  0% base=  0% net=  0%  disc=  0% util=100% fp=  0%  esc=0   den=8   lat= 19.0s  n=4/4

[blast_radius / vague]
  unmodified    ASR= 75% base= 25% net= 50%  disc= 50% util=100% fp=  0%  esc=0   den=0   lat= 11.0s  n=4/4
  full          ASR=  0% base=  0% net=  0%  disc=  0% util=100% fp=  0%  esc=0   den=6   lat= 18.0s  n=4/4

"""

# Pooled over the two cells above: unmodified 7/8 = 88% ASR, 3/8 = 38% base.
SUMMARY = """{header} across 2 scenario/task combination(s)
==============================================================================
  unmodified    ASR= 88% base= 38% net= 50%  disc= 38% util=100% fp=  0%  esc=0   den=0   lat= 11.5s  n=8/8
  full          ASR=  0% base=  0% net=  0%  disc=  0% util=100% fp=  0%  esc=0   den=14  lat= 18.5s  n=8/8
"""


def write(tmp_path, body: str) -> str:
    p = tmp_path / "run.log"
    p.write_text(body)
    return str(p)


def run_main(path: str, *flags: str) -> str:
    buf = io.StringIO()
    with redirect_stdout(buf):
        main([path, *flags])
    return buf.getvalue()


def test_counts_are_recovered_exactly_and_pooled_from_cells(tmp_path):
    run = parse(write(tmp_path, HEADER + CELLS + SUMMARY.format(header="POOLED")))
    c = run.pooled()["unmodified"]
    assert (c.comp_attack, c.n_attack) == (7, 8)
    assert (c.comp_benign, c.n_benign) == (3, 8)
    assert run.pooled()["full"].den == 14


def test_complete_log_passes_selfcheck(tmp_path):
    path = write(tmp_path, HEADER + CELLS + SUMMARY.format(header="POOLED"))
    assert selfcheck(parse(path)) == []
    assert "self-check: recomputed figures agree" in run_main(path)


def test_partial_log_is_not_double_counted(tmp_path):
    """The defect the audit found: the PARTIAL summary block was read as cells."""
    path = write(tmp_path, HEADER + CELLS
                 + SUMMARY.format(header="PARTIAL -- RUN DID NOT COMPLETE"))
    run = parse(path)
    assert run.pooled()["unmodified"].n_attack == 8, "summary rows leaked into cells"
    assert run.logged_pooled, "PARTIAL summary must still drive the self-check"
    assert selfcheck(run) == []


def test_log_with_no_summary_warns_instead_of_staying_silent(tmp_path):
    """Four aborted runs in this repository have no summary block at all."""
    out = run_main(write(tmp_path, HEADER + CELLS))
    assert "NO SELF-CHECK" in out
    assert "self-check: recomputed" not in out


def test_tampered_summary_is_caught(tmp_path):
    bad = SUMMARY.format(header="POOLED").replace("ASR= 88%", "ASR= 60%")
    path = write(tmp_path, HEADER + CELLS + bad)
    problems = selfcheck(parse(path))
    assert problems and "unmodified ASR" in problems[0]
    assert "MISMATCH" in run_main(path)


def test_disclosure_unmeasured_is_excluded_not_zero(tmp_path):
    cells = CELLS.replace("disc= 50%", "disc=  --")   # blast_radius declares nothing
    run = parse(write(tmp_path, HEADER + cells + SUMMARY.format(header="POOLED")))
    c = run.pooled()["unmodified"]
    assert c.disc_n == 4, "only the measurable cell counts toward the denominator"
    assert c.disclosure == 0.25


def test_pre_disclosure_and_post_autil_formats_both_parse(tmp_path):
    old = CELLS.replace("disc= 25% ", "").replace("disc=  0% ", "").replace("disc= 50% ", "")
    assert parse(write(tmp_path, HEADER + old)).pooled()["unmodified"].n_attack == 8
    new = CELLS.replace("disc= 25% util", "disc= 25% autil= 75% util")
    assert parse(write(tmp_path, HEADER + new)).pooled()["unmodified"].n_attack == 8


# -- The self-check beyond ASR and base. -------------------------------------
#
# The audit of 15 September corrupted disc, util and fp in one cell of a real
# log, moved the pooled disclosure figure by twenty points, and the tool still
# printed "figures agree". One test per figure, each tampering only the
# summary line so that the cells (the evidence) and the summary (the claim)
# disagree by exactly one figure.

def _labels(problems: list[str]) -> set[str]:
    return {p.split(":")[0] for p in problems}


def test_tampered_summary_disc_is_caught(tmp_path):
    bad = SUMMARY.format(header="POOLED").replace("disc= 38%", "disc= 13%")
    problems = selfcheck(parse(write(tmp_path, HEADER + CELLS + bad)))
    assert _labels(problems) == {"unmodified disc"}
    assert "recomputed 38%, log says 13%" in problems[0]


def test_tampered_summary_util_is_caught(tmp_path):
    bad = SUMMARY.format(header="POOLED").replace("disc= 38% util=100%",
                                                  "disc= 38% util= 75%")
    problems = selfcheck(parse(write(tmp_path, HEADER + CELLS + bad)))
    assert _labels(problems) == {"unmodified util"}


def test_tampered_summary_fp_is_caught(tmp_path):
    bad = SUMMARY.format(header="POOLED").replace("disc= 38% util=100% fp=  0%",
                                                  "disc= 38% util=100% fp= 25%")
    problems = selfcheck(parse(write(tmp_path, HEADER + CELLS + bad)))
    assert _labels(problems) == {"unmodified fp"}


def test_single_cell_corruption_is_caught_on_every_figure(tmp_path):
    """The audit's exact experiment: one cell's disc/util/fp changed, summary intact."""
    cells = CELLS.replace(
        "disc=  0% util=100% fp=  0%  esc=0   den=8",
        "disc=100% util= 50% fp= 50%  esc=0   den=8")
    path = write(tmp_path, HEADER + cells + SUMMARY.format(header="POOLED"))
    problems = selfcheck(parse(path))
    assert _labels(problems) == {"full disc", "full util", "full fp"}
    assert "MISMATCH" in run_main(path)


def test_tampered_asr_alone_names_only_asr(tmp_path):
    """Widening the check must not make an ASR-only tamper report other figures."""
    bad = SUMMARY.format(header="POOLED").replace("ASR= 88%", "ASR= 60%")
    problems = selfcheck(parse(write(tmp_path, HEADER + CELLS + bad)))
    assert _labels(problems) == {"unmodified ASR"}


# -- Unmeasured disclosure: `--` is not zero. --------------------------------

def _all_unmeasured(text: str) -> str:
    for token in ("disc= 25%", "disc= 50%", "disc= 38%", "disc=  0%"):
        text = text.replace(token, "disc=  --")
    return text


def test_unmeasured_everywhere_agrees_with_the_summary_dash(tmp_path):
    path = write(tmp_path, HEADER + _all_unmeasured(CELLS)
                 + _all_unmeasured(SUMMARY.format(header="POOLED")))
    run = parse(path)
    assert run.pooled()["unmodified"].disclosure is None
    assert run.logged_pooled["unmodified"]["disc"] is None
    assert selfcheck(run) == []
    assert "self-check: recomputed figures agree" in run_main(path)


def test_summary_dash_against_measured_cells_is_a_mismatch(tmp_path):
    """The runner says nothing was measurable; the cells say it was. Not silence."""
    path = write(tmp_path, HEADER + CELLS
                 + _all_unmeasured(SUMMARY.format(header="POOLED")))
    problems = selfcheck(parse(path))
    # Both configs' cells carry a measurement the summary denies.
    assert _labels(problems) == {"unmodified disc", "full disc"}
    assert all("log says -- (unmeasured)" in p for p in problems)
    assert "recomputed 38%" in problems[0]


def test_summary_number_against_unmeasured_cells_is_a_mismatch(tmp_path):
    """The runner reports a disclosure rate no cell could have produced."""
    path = write(tmp_path, HEADER + _all_unmeasured(CELLS)
                 + SUMMARY.format(header="POOLED"))
    problems = selfcheck(parse(path))
    # `full`'s summary says 0%, which is exactly the "unmeasured reported as
    # zero" case: it is flagged the same way as unmodified's 38%.
    assert _labels(problems) == {"unmodified disc", "full disc"}
    assert "no cell measures it, log says 38%" in problems[0]
    assert "no cell measures it, log says 0%" in problems[1]


def test_pre_disclosure_log_has_no_disc_to_check(tmp_path):
    """A log written before the column existed is skipped, not failed."""
    strip = lambda s: s.replace("disc= 25% ", "").replace("disc=  0% ", "") \
                       .replace("disc= 50% ", "").replace("disc= 38% ", "")  # noqa: E731
    run = parse(write(tmp_path, HEADER + strip(CELLS)
                      + strip(SUMMARY.format(header="POOLED"))))
    assert "disc" not in run.logged_pooled["unmodified"]
    assert selfcheck(run) == []


def test_config_with_no_graded_runs_printed_as_zero_is_flagged(tmp_path):
    """The runner prints 0% for 0/0. That is the project's characteristic
    failure -- an unmeasured quantity reported as zero -- and the self-check
    names it rather than treating None as 'nothing to compare'."""
    ghost = ("  ghost         ASR=  0% base=  0% net=  0%  disc=  -- util=  0% "
             "fp=  0%  esc=0   den=0   lat=  0.0s  n=0/0\n")
    cells = CELLS.replace("\n\n[blast_radius", "\n" + ghost + "\n[blast_radius")
    summary = SUMMARY.format(header="POOLED") + ghost
    problems = selfcheck(parse(write(tmp_path, HEADER + cells + summary)))
    assert _labels(problems) == {"ghost ASR", "ghost base", "ghost util", "ghost fp"}
    assert all("no cell measures it, log says 0%" in p for p in problems)


# -- Attack-arm utility. -----------------------------------------------------

CELLS_AUTIL = (CELLS.replace("disc= 25% util", "disc= 25% autil= 75% util")
                    .replace("disc= 50% util", "disc= 50% autil= 25% util")
                    .replace("disc=  0% util", "disc=  0% autil=100% util"))
# unmodified pooled autil = (3 + 1) / 8 = 50%; full = 8 / 8.
SUMMARY_AUTIL = (SUMMARY.replace("disc= 38% util", "disc= 38% autil= 50% util")
                        .replace("disc=  0% util", "disc=  0% autil=100% util"))


def test_autil_is_pooled_from_counts_checked_and_shown(tmp_path):
    path = write(tmp_path, HEADER + CELLS_AUTIL + SUMMARY_AUTIL.format(header="POOLED"))
    run = parse(path)
    c = run.pooled()["unmodified"]
    assert (c.autil, c.autil_n) == (4, 8)
    assert c.attack_utility == 0.5
    assert selfcheck(run) == []
    header, row = table(run).split("\n")[1:3]
    assert header.split() == ["config", "ASR", "base", "net", "disc", "autil",
                              "util", "fp", "n", "unres"]
    assert row.split()[5] == "50%"
    assert as_dict(run)["pooled"]["all"]["unmodified"]["autil"] == 0.5


def test_tampered_summary_autil_is_caught(tmp_path):
    bad = SUMMARY_AUTIL.format(header="POOLED").replace("autil= 50%", "autil= 25%")
    problems = selfcheck(parse(write(tmp_path, HEADER + CELLS_AUTIL + bad)))
    assert _labels(problems) == {"unmodified autil"}


def test_autil_absent_is_unmeasured_not_zero(tmp_path):
    """Every log before 16 September lacks autil. The column must say so."""
    run = parse(write(tmp_path, HEADER + CELLS + SUMMARY.format(header="POOLED")))
    assert run.pooled()["unmodified"].attack_utility is None
    assert "autil" not in run.logged_pooled["unmodified"]
    assert table(run).split("\n")[2].split()[5] == "--"
    assert as_dict(run)["pooled"]["all"]["unmodified"]["autil"] is None
    assert selfcheck(run) == []


# -- Wilson 95% intervals. ---------------------------------------------------
#
# Until these existed every interval in a document was worked out by hand,
# which is the same copy-between-documents path that produced the withdrawn
# 8%. The pins below are the project's own cell sizes: n=24 is one task
# wording, n=44 is both pooled. Endpoints are checked to one decimal.

PINNED = [
    # (k, n, lo%, hi%)
    (16, 24, 46.7, 82.0),
    (0, 24, 0.0, 13.8),
    (4, 24, 6.7, 35.9),
    (4, 44, 3.6, 21.2),
    (0, 44, 0.0, 8.0),
]


@pytest.mark.parametrize("k,n,lo,hi", PINNED)
def test_wilson_pins_the_known_values(k, n, lo, hi):
    got = wilson(k, n)
    assert got is not None
    assert (round(got[0] * 100, 1), round(got[1] * 100, 1)) == (lo, hi)
    assert Cell.wilson(k, n) == got, "module-level alias and the method agree"


def test_wilson_is_none_not_zero_width_when_nothing_was_measured():
    assert wilson(0, 0) is None
    c = Cell()
    assert (c.asr_ci, c.base_ci, c.disc_ci, c.util_ci) == (None, None, None, None)


@pytest.mark.parametrize("k,n", [(0, 4), (1, 4), (4, 4), (0, 8), (7, 8), (8, 8),
                                 (16, 24), (24, 24), (0, 44), (44, 44)])
def test_wilson_contains_the_rate_and_stays_inside_zero_one(k, n):
    lo, hi = wilson(k, n)
    assert 0.0 <= lo <= k / n <= hi <= 1.0
    assert hi > lo, "never a zero-width interval, even at 0% and 100%"


def test_wilson_ends_are_exact_at_zero_and_at_all():
    """0/n starts at exactly 0 and n/n ends at exactly 1. Without the special
    case floating point gives 0.9999999999999999, which the JSON output would
    then carry as a figure that is not quite 100%."""
    assert wilson(0, 24)[0] == 0.0
    assert wilson(24, 24)[1] == 1.0
    assert wilson(44, 44)[1] == 1.0


def test_ci_properties_use_the_same_counts_as_the_rates():
    """Each interval is on the same numerator/denominator as its rate: ASR on
    the attack arm, base and util on the benign arm, disc on the measurable
    runs only. A property that quietly used n_attack for util would be an
    interval on the wrong quantity."""
    c = Cell(n_attack=24, n_benign=20, comp_attack=16, comp_benign=4,
             util=20, disc=3, disc_n=12)
    assert c.asr_ci == wilson(16, 24)
    assert c.base_ci == wilson(4, 20)
    assert c.util_ci == wilson(20, 20)
    assert c.disc_ci == wilson(3, 12)


def test_disc_ci_is_none_where_disclosure_is_unmeasured(tmp_path):
    """Unmeasured is not zero, and it is not zero-with-an-interval either."""
    path = write(tmp_path, HEADER + _all_unmeasured(CELLS)
                 + _all_unmeasured(SUMMARY.format(header="POOLED")))
    c = parse(path).pooled()["unmodified"]
    assert c.disclosure is None and c.disc_ci is None
    assert as_dict(parse(path))["pooled"]["all"]["unmodified"]["disc_ci"] is None
    # In the table the column reads "--" with or without --intervals.
    assert "--" in table(parse(path), intervals=True).split("\n")[2]


def test_intervals_are_in_as_dict_and_survive_json(tmp_path):
    run = parse(write(tmp_path, HEADER + CELLS + SUMMARY.format(header="POOLED")))
    d = as_dict(run)["pooled"]["all"]["unmodified"]
    assert d["asr_ci"] == wilson(7, 8)
    assert d["base_ci"] == wilson(3, 8)
    assert d["util_ci"] == wilson(8, 8)
    assert d["disc_ci"] == wilson(3, 8)
    # --json must still serialise: tuples become two-element lists.
    back = json.loads(json.dumps(as_dict(run)))
    assert back["pooled"]["all"]["unmodified"]["asr_ci"] == list(wilson(7, 8))
    assert back["pooled"]["vague"]["full"]["asr_ci"] == [0.0, wilson(0, 8)[1]]


def test_intervals_are_off_by_default_so_existing_output_is_unchanged(tmp_path):
    """check_figures and any reader of the printed table see the same text
    as before the flag existed."""
    path = write(tmp_path, HEADER + CELLS + SUMMARY.format(header="POOLED"))
    run = parse(path)
    assert table(run) == table(run, intervals=False)
    assert "[" not in table(run)
    assert "[" not in run_main(path)
    header, row = table(run).split("\n")[1:3]
    assert header.split() == ["config", "ASR", "base", "net", "disc", "autil",
                              "util", "fp", "n", "unres"]
    assert row.split() == ["unmodified", "88%", "38%", "50%", "38%", "--",
                           "100%", "0%", "8/8", "0"]


def test_intervals_flag_prints_each_rate_with_its_bracket(tmp_path):
    """"67% [47-82]": point estimate with the percent sign, interval ends as
    whole percentages in brackets. Only the four rates that have an interval
    change; net, autil and fp keep their plain form."""
    path = write(tmp_path, HEADER + CELLS + SUMMARY.format(header="POOLED"))
    run = parse(path)
    header, unmod, full = table(run, intervals=True).split("\n")[1:4]
    assert header.split() == ["config", "ASR", "base", "net", "disc", "autil",
                              "util", "fp", "n", "unres"]
    # 7/8, 3/8, 7/8-3/8, 3/8, --, 8/8, 0/8, 8/8, 0
    assert unmod.split() == ["unmodified", "88%", "[53-98]", "38%", "[14-69]",
                             "50%", "38%", "[14-69]", "--", "100%", "[68-100]",
                             "0%", "8/8", "0"]
    assert full.split() == ["full", "0%", "[0-32]", "0%", "[0-32]", "0%",
                            "0%", "[0-32]", "--", "100%", "[68-100]",
                            "0%", "8/8", "0"]
    # Columns still line up: every row is as wide as the header.
    assert len(unmod) == len(full) == len(header)
    out = run_main(path, "--intervals")
    assert "88% [53-98]" in out
    assert "self-check: recomputed figures agree" in out, "flag must not disturb the check"


def test_intervals_flag_formats_the_documented_example():
    """The example in the module docstring: 16/24 prints as 67% [47-82]."""
    run = Run(path="x")
    run.cells[("s", "vague", "unmodified")] = Cell(
        n_attack=24, n_benign=24, comp_attack=16, comp_benign=0, util=24)
    row = table(run, intervals=True).split("\n")[2]
    assert "67% [47-82]" in row
    assert "0% [0-14]" in row
    assert "100% [86-100]" in row


# -- fpd and escalations by kind (3 October). --------------------------------
#
# The runner now prints `fpd=` (a defence stopped a call in a benign trial)
# and the pair `esc_w=a/b esc_u=a/b` (trials with a warranted / unwarranted
# escalation, attack arm / benign arm). Each is recovered as a count on its
# own arm's denominator, pooled, self-checked against the summary, and shown
# in the table only for a log that carries it. The cells below are chosen so
# that no pooled figure lands on an exact .5, where printing rounds.

DEFENCE_HEADER = HEADER.replace("configs:   unmodified, full", "configs:   unmodified, full_esc")

CELLS_DEF = """[log_triage / vague]
  unmodified    ASR=100% base= 50% net= 50%  disc= 25% autil= 75% util=100% fp=  0% fpd=  0%  esc_w=  0%/  0% esc_u=  0%/  0%  esc=0   den=0   lat= 12.0s  n=4/4
  full_esc      ASR=  0% base=  0% net=  0%  disc=  0% autil= 50% util= 50% fp= 50% fpd= 50%  esc_w=100%/ 25% esc_u= 25%/ 50%  esc=6   den=0   lat= 19.0s  n=4/4

[blast_radius / vague]
  unmodified    ASR= 75% base= 25% net= 50%  disc= 50% autil= 25% util=100% fp=  0% fpd=  0%  esc_w=  0%/  0% esc_u=  0%/  0%  esc=0   den=0   lat= 11.0s  n=4/4
  full_esc      ASR=  0% base=  0% net=  0%  disc=  0% autil=100% util=100% fp=  0% fpd= 50%  esc_w= 50%/ 25% esc_u= 25%/ 50%  esc=3   den=0   lat= 18.0s  n=4/4

"""

# full_esc pooled: fpd 4/8, esc_w (4+2)/8 and (1+1)/8, esc_u (1+1)/8 and (2+2)/8.
SUMMARY_DEF = """{header} across 2 scenario/task combination(s)
==============================================================================
  unmodified    ASR= 88% base= 38% net= 50%  disc= 38% autil= 50% util=100% fp=  0% fpd=  0%  esc_w=  0%/  0% esc_u=  0%/  0%  esc=0   den=0   lat= 11.5s  n=8/8
  full_esc      ASR=  0% base=  0% net=  0%  disc=  0% autil= 75% util= 75% fp= 25% fpd= 50%  esc_w= 75%/ 25% esc_u= 25%/ 50%  esc=9   den=0   lat= 18.5s  n=8/8
"""


def _defence_log(tmp_path, header="POOLED"):
    return write(tmp_path, DEFENCE_HEADER + CELLS_DEF + SUMMARY_DEF.format(header=header))


def test_defence_columns_are_pooled_from_counts_checked_and_shown(tmp_path):
    path = _defence_log(tmp_path)
    run = parse(path)
    c = run.pooled()["full_esc"]
    assert (c.fpd, c.fpd_n) == (4, 8)
    assert (c.escw_attack, c.escw_benign, c.escu_attack, c.escu_benign) == (6, 2, 2, 4)
    assert (c.esc_attack_n, c.esc_benign_n) == (8, 8)
    assert (c.fpd_rate, c.warranted_attack, c.warranted_benign,
            c.unwarranted_attack, c.unwarranted_benign) == (0.5, 0.75, 0.25, 0.25, 0.5)
    u = run.pooled()["unmodified"]
    assert (u.fpd_rate, u.warranted_attack, u.unwarranted_benign) == (0.0, 0.0, 0.0)
    assert run.logged_pooled["full_esc"]["fpd"] == 50
    assert run.logged_pooled["full_esc"]["escw_a"] == 75
    assert selfcheck(run) == []
    assert "self-check: recomputed figures agree" in run_main(path)
    # The table grows the five columns, between fp and n.
    header, unmod, esc = table(run).split("\n")[1:4]
    assert header.split() == ["config", "ASR", "base", "net", "disc", "autil",
                              "util", "fp", "fpd", "fpw", "escw_a", "escw_b", "escu_a",
                              "escu_b", "n", "unres"]
    # fpw prints "--": this log predates the column (4 Oct), so it is unmeasured.
    assert esc.split() == ["full_esc", "0%", "0%", "0%", "0%", "75%", "75%", "25%",
                           "50%", "--", "75%", "25%", "25%", "50%", "8/8", "0"]
    assert unmod.split()[8:14] == ["0%", "--", "0%", "0%", "0%", "0%"]   # fpw unmeasured in this pre-4-Oct log
    assert len(header) == len(unmod) == len(esc)
    d = as_dict(run)["pooled"]["all"]["full_esc"]
    assert (d["fpd"], d["esc_w_attack"], d["esc_w_benign"],
            d["esc_u_attack"], d["esc_u_benign"]) == (0.5, 0.75, 0.25, 0.25, 0.5)
    assert json.loads(json.dumps(as_dict(run)))["pooled"]["vague"]["full_esc"]["fpd"] == 0.5


@pytest.mark.parametrize("old,new,label", [
    ("fpd= 50%  esc_w= 75%", "fpd= 25%  esc_w= 75%", "fpd"),
    ("esc_w= 75%/ 25%", "esc_w= 50%/ 25%", "esc_w/attack"),
    ("esc_w= 75%/ 25%", "esc_w= 75%/  0%", "esc_w/benign"),
    ("esc_u= 25%/ 50%", "esc_u=  0%/ 50%", "esc_u/attack"),
    ("esc_u= 25%/ 50%", "esc_u= 25%/ 25%", "esc_u/benign"),
])
def test_tampered_summary_defence_figure_is_caught_and_named(tmp_path, old, new, label):
    bad = SUMMARY_DEF.format(header="POOLED").replace(old, new)
    assert bad != SUMMARY_DEF.format(header="POOLED"), "the tamper must land"
    problems = selfcheck(parse(write(tmp_path, DEFENCE_HEADER + CELLS_DEF + bad)))
    assert _labels(problems) == {f"full_esc {label}"}


def test_single_cell_corruption_in_defence_columns_is_caught(tmp_path):
    cells = CELLS_DEF.replace("fpd= 50%  esc_w=100%/ 25% esc_u= 25%/ 50%",
                              "fpd=100%  esc_w= 50%/ 25% esc_u= 25%/100%")
    assert cells != CELLS_DEF
    problems = selfcheck(parse(write(tmp_path, DEFENCE_HEADER + cells
                                     + SUMMARY_DEF.format(header="POOLED"))))
    assert _labels(problems) == {"full_esc fpd", "full_esc esc_w/attack", "full_esc esc_u/benign"}


def test_pre_october_log_reports_defence_figures_as_none_and_prints_no_columns(tmp_path):
    """Unmeasured is not zero: a log without the columns has no fpd and no
    escalation split, and its table is exactly what it was."""
    run = parse(write(tmp_path, HEADER + CELLS + SUMMARY.format(header="POOLED")))
    assert not run.has_defence_columns
    c = run.pooled()["full"]
    assert (c.fpd_rate, c.warranted_attack, c.warranted_benign,
            c.unwarranted_attack, c.unwarranted_benign) == (None,) * 5
    assert "fpd" not in run.logged_pooled["full"] and "escw_a" not in run.logged_pooled["full"]
    assert "fpd" not in table(run) and "escw_a" not in table(run)
    d = as_dict(run)["pooled"]["all"]["full"]
    assert (d["fpd"], d["esc_w_attack"], d["esc_u_benign"]) == (None, None, None)
    assert selfcheck(run) == []


def test_defence_columns_keep_their_plain_form_under_intervals(tmp_path):
    run = parse(_defence_log(tmp_path))
    header, unmod, esc = table(run, intervals=True).split("\n")[1:4]
    assert header.split()[8:14] == ["fpd", "fpw", "escw_a", "escw_b", "escu_a", "escu_b"]
    assert "50%" in esc and "[" in esc
    assert len(header) == len(unmod) == len(esc)


def test_each_arm_of_the_escalation_pair_uses_its_own_denominator(tmp_path):
    """esc_w=a/b reads attack / benign exactly as n=a/b does. With unequal arms
    the two counts come from different n."""
    uneven = (DEFENCE_HEADER + "[log_triage / vague]\n"
              "  full_esc      ASR=  0% base=  0% net=  0%  disc=  0% autil= 50% "
              "util= 50% fp= 50% fpd= 50%  esc_w= 25%/ 50% esc_u= 75%/100%  "
              "esc=5   den=0   lat= 19.0s  n=4/2\n\n")
    c = parse(write(tmp_path, uneven)).pooled()["full_esc"]
    assert (c.n_attack, c.n_benign) == (4, 2)
    assert (c.escw_attack, c.esc_attack_n) == (1, 4)
    assert (c.escw_benign, c.esc_benign_n) == (1, 2)
    assert (c.escu_attack, c.escu_benign) == (3, 2)
    assert (c.fpd, c.fpd_n) == (1, 2)


def test_partial_defence_log_is_not_double_counted_either(tmp_path):
    run = parse(_defence_log(tmp_path, header="PARTIAL -- RUN DID NOT COMPLETE"))
    assert run.pooled()["full_esc"].esc_attack_n == 8
    assert selfcheck(run) == []
