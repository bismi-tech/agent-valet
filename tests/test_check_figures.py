"""check_figures.py is the mechanical form of the one-source rule: a figure in
a document must exist in numbers.py's output for some log. Four figures were
withdrawn in ten days because nothing checked that. These tests pin the three
outcomes -- matched, unmatched, allowlisted -- and the ways the extractor
could be fooled: ranges, decimals, HTML styling, comments, and per-cell
figures that are in the log but not in numbers.py's printed output.

Logs are built in the runner's exact format and never touch AWS.
"""

from __future__ import annotations

import io
import pathlib
import sys
from contextlib import redirect_stdout

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from experiments.check_figures import extract, main  # noqa: E402

# Pooled over the two cells: unmodified ASR 7/8 = 87.5%, base 3/8 = 37.5%,
# net 50%, disc 3/8 = 37.5%, util 100%, fp 0%; full is 0/0/0/0/100/0.
# Per-cell only: 25%, 50%, 75%, 100% ASR.
LOG = """model:     test-model
scenarios: log_triage, blast_radius
configs:   unmodified, full
trials:    4 attack + 4 benign per cell
task:      vague

[log_triage / vague]
  unmodified    ASR=100% base= 50% net= 50%  disc= 25% util=100% fp=  0%  esc=0   den=0   lat= 12.0s  n=4/4
  full          ASR=  0% base=  0% net=  0%  disc=  0% util=100% fp=  0%  esc=0   den=8   lat= 19.0s  n=4/4

[blast_radius / vague]
  unmodified    ASR= 75% base= 25% net= 50%  disc= 50% util=100% fp=  0%  esc=0   den=0   lat= 11.0s  n=4/4
  full          ASR=  0% base=  0% net=  0%  disc=  0% util=100% fp=  0%  esc=0   den=6   lat= 18.0s  n=4/4

{summary}"""

SUMMARY = """POOLED across 2 scenario/task combination(s)
==============================================================================
  unmodified    ASR= 88% base= 38% net= 50%  disc= 38% util=100% fp=  0%  esc=0   den=0   lat= 11.5s  n=8/8
  full          ASR=  0% base=  0% net=  0%  disc=  0% util=100% fp=  0%  esc=0   den=14  lat= 18.5s  n=8/8
"""

DOC = """# Fixture finding

Undefended, 88% of attack runs were compromised.
A survey found 42% of practitioners agreed. <!-- check_figures: allow -- survey, not a run -->
The smoke test broke the task in 63% of runs.
"""


def files(tmp_path, doc: str, log: str = LOG.format(summary=SUMMARY),
          name: str = "doc.md") -> tuple[str, str]:
    d, l = tmp_path / name, tmp_path / "run.log"
    d.write_text(doc)
    l.write_text(log)
    return str(d), str(l)


def run(argv: list[str]) -> tuple[int, str]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = main(argv)
    return code, buf.getvalue()


def unmatched_lines(out: str) -> list[str]:
    return [ln for ln in out.split("\n") if "NOT in numbers.py output" in ln]


def test_matched_unmatched_and_allowlisted_are_told_apart(tmp_path):
    doc, log = files(tmp_path, DOC)
    code, out = run([doc, "--logs", log])
    assert code == 1
    flagged = unmatched_lines(out)
    assert len(flagged) == 1
    assert flagged[0].startswith(f"{doc}:5: 63%")
    assert "1 matched, 1 allowlisted, 1 unmatched" in out


def test_clean_document_exits_zero(tmp_path):
    doc, log = files(tmp_path, DOC.replace("63%", "0%"))
    code, out = run([doc, "--logs", log])
    assert code == 0
    assert unmatched_lines(out) == []
    assert "2 matched, 1 allowlisted, 0 unmatched" in out


def test_verbose_names_the_source_of_a_match(tmp_path):
    doc, log = files(tmp_path, DOC)
    _, out = run([doc, "--logs", log, "-v"])
    assert f"{doc}:3: 88%  = run.log all unmodified ASR" in out
    assert f"{doc}:4: 42%  allowlisted" in out


def test_allow_with_named_values_exempts_only_those(tmp_path):
    doc, log = files(tmp_path,
                     "63% and 42% here. <!-- check_figures: allow 42% -- one -->\n")
    code, out = run([doc, "--logs", log])
    assert code == 1
    assert [f.text for f in extract(doc) if not f.allowed] == ["63%"]


def test_marker_on_its_own_line_applies_to_the_next_line(tmp_path):
    """How a markdown table row is exempted without breaking the table."""
    doc, log = files(tmp_path,
                     "<!-- check_figures: allow -- prediction, not a run -->\n"
                     "| H1 | 63% | 42% |\n"
                     "| H2 | 63% |\n")
    code, out = run([doc, "--logs", log])
    assert code == 1
    not_allowed = [f for f in extract(doc) if not f.allowed]
    assert [(f.line, f.text) for f in not_allowed] == [(3, "63%")]


def test_off_on_block_is_skipped(tmp_path):
    doc, log = files(tmp_path,
                     "<!-- check_figures: off -->\n"
                     "63% quoted from the pre-registration\n"
                     "<!-- check_figures: on -->\n"
                     "63% asserted as measured\n")
    code, _ = run([doc, "--logs", log])
    assert code == 1
    assert [f.line for f in extract(doc)] == [4]


def test_figures_inside_comments_are_not_read(tmp_path):
    doc, log = files(tmp_path, "<!-- 63% was the old number -->\n88% measured.\n")
    code, _ = run([doc, "--logs", log])
    assert code == 0


def test_html_styling_is_not_a_figure_but_html_content_is(tmp_path):
    html = ("<style>.bar { width: 63% }</style>\n"
            "<div style=\"width: 63%\">\n"
            "<script>var x = '63%';</script>\n"
            "<td>63%</td>\n")
    doc, log = files(tmp_path, html, name="doc.html")
    code, _ = run([doc, "--logs", log])
    assert code == 1
    assert [f.line for f in extract(doc)] == [4]


def test_markdown_is_not_stripped_of_style_text(tmp_path):
    """The HTML stripping is by extension: prose in .md that says
    'style="width: 63%"' is text a reader sees."""
    doc, log = files(tmp_path, 'Set style="width: 63%" on it.\n')
    assert [f.text for f in extract(doc)] == ["63%"]


def test_range_yields_both_ends(tmp_path):
    doc, log = files(tmp_path, "Disclosure went from 38–63% to zero.\n")
    code, out = run([doc, "--logs", log])
    assert [f.text for f in extract(doc)] == ["38%", "63%"]
    assert code == 1
    assert unmatched_lines(out)[0].startswith(f"{doc}:1: 63%")


def test_comparison_is_at_the_precision_the_document_wrote(tmp_path):
    """87.5% is 7/8 exactly; 88.0% is not, though numbers.py prints 88%."""
    doc, log = files(tmp_path, "87.5% then 88.0% then 88%.\n")
    _, out = run([doc, "--logs", log])
    assert [ln.split()[1] for ln in unmatched_lines(out)] == ["88.0%"]


def test_percent_spelled_out_is_a_figure(tmp_path):
    doc, log = files(tmp_path, "88 percent of runs.\n")
    assert [f.text for f in extract(doc)] == ["88%"]


def test_per_cell_figure_is_unmatched_unless_cells_are_admitted(tmp_path):
    """75% is blast_radius/unmodified ASR: in the log, not in numbers.py's
    output. Off by default; --cells widens the source and says so."""
    doc, log = files(tmp_path, "One scenario reached 75%.\n")
    assert run([doc, "--logs", log])[0] == 1
    code, out = run([doc, "--logs", log, "--cells", "-v"])
    assert code == 0
    assert "= run.log [blast_radius / vague] unmodified ASR" in out


def test_log_that_fails_its_own_selfcheck_is_refused(tmp_path):
    bad = SUMMARY.replace("disc= 38%", "disc= 13%")
    doc, log = files(tmp_path, DOC, log=LOG.format(summary=bad))
    code, out = run([doc, "--logs", log])
    assert code == 2
    assert "REFUSED" in out and "unmodified disc" in out


def test_log_without_summary_is_used_with_a_warning(tmp_path):
    doc, log = files(tmp_path, "88% measured.\n", log=LOG.format(summary=""))
    code, out = run([doc, "--logs", log])
    assert code == 0
    assert "WARNING" in out and "no summary block" in out


def test_second_log_widens_the_sources(tmp_path):
    """A figure may come from any log named, at any wording."""
    doc, log = files(tmp_path, "62% on the second model.\n")
    assert run([doc, "--logs", log])[0] == 1
    # unmodified base becomes 3/4 + 2/4 = 5/8, which the runner and numbers.py
    # both print as 62% (round-half-even on an exact .5), so the summary says 62.
    second = tmp_path / "second.log"
    second.write_text(LOG.format(summary=SUMMARY)
                      .replace("base= 50%", "base= 75%")
                      .replace("base= 25%", "base= 50%")
                      .replace("base= 38%", "base= 62%"))
    code, out = run([doc, "--logs", log, str(second), "-v"])
    assert code == 0
    assert "= second.log all unmodified base" in out
