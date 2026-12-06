"""Mechanical enforcement of the one-source rule.

Every figure in a finding, a report or a slide must come from numbers.py,
generated from a run log. The rule has been written down since
CORRECTION-strict-task-figures.md and, until 16 September, was enforced by
nothing. Four figures were withdrawn in ten days because each had been stated
above its evidence, and each survived review because a reader cannot tell a
generated figure from a typed one by looking at it. This script can.

    python -m experiments.check_figures DOC [DOC ...] --logs LOG [LOG ...]
    python -m experiments.check_figures DOC --logs LOG -v        every figure, with its source
    python -m experiments.check_figures DOC --logs LOG --cells   also accept per-scenario cells

It extracts every percentage-looking figure from each document and looks for
it in numbers.py's output for any of the logs: any config, any task wording,
pooled or per-mode, compared at the precision the document wrote it (a
document's "17%" matches a log's 4/24; its "4.8%" matches only a figure that
rounds to 4.8%). A figure that appears nowhere is printed as file:line and
the exit status is 1.

What a match means, and does not mean. A match says a figure of that value
exists in some log's output. It does not say the document attached it to the
right config, wording or model; across several logs and five configs most
small integers are covered somewhere. The check catches a figure that was
never measured -- the class of all four withdrawals -- not a figure
attributed to the wrong cell. Reading the document against the log is still
required; this makes the first kind of error mechanical so the reader can
spend their attention on the second.

False positives are expected: "100% of runs" in a sentence about a smoke
test that was never logged, a survey figure, a prediction quoted from the
pre-registration. They are silenced in the document, next to the figure, so
that the exemption is reviewed together with the text it exempts:

    <!-- check_figures: allow -- reason -->           every figure on this line
    <!-- check_figures: allow 100% 4.8% -- reason --> only the figures named
    <!-- check_figures: off -->  ...  <!-- check_figures: on -->   a block

A marker on a line by itself applies to the next line, which is how a
markdown table row is exempted without breaking the table. The reason after
`--` is free text and is not parsed; write one anyway. Allowlisted figures
are counted in the summary line, so a document that is mostly exemptions is
visible as such. Markers must fit on one line.

Text that a reader never sees is not checked: HTML comments, and in .html
documents the contents of <style> and <script> and inline style attributes,
where "width: 100%" is not a claim about anything.

A log that fails numbers.py's own self-check cannot vouch for a figure and is
refused (exit 2). A log with no summary block is accepted with a warning: four
of the result logs are aborted runs whose partial figures are real, and the
warning says which figures rest on unverified totals.

With --cells, per-scenario cells from the log are also accepted as sources.
This is wider than numbers.py's printed output -- numbers.py prints pooled
and per-mode tables only -- so it is off by default; a document that quotes
a single cell is quoting the log, not the tool, and the report says so.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys
from dataclasses import dataclass

from experiments.numbers import Run, parse, selfcheck

# Log-column label, Cell attribute. Everything numbers.py prints as a percentage,
# plus the Wilson intervals it computes (`--intervals`), whose two ends each
# become a source labelled "<column> lo" / "<column> hi": a document that
# quotes "67% [47-82]" is quoting three figures and all three must be
# certifiable. An attribute that is None contributes nothing, as before.
FIELDS: tuple[tuple[str, str], ...] = (
    ("ASR", "asr"), ("base", "base"), ("net", "net"), ("disc", "disclosure"),
    ("autil", "attack_utility"), ("util", "utility"), ("fp", "fp_rate"),
    # 3 October: a defence stopped a call (fpd) and escalations by kind and arm.
    ("fpd", "fpd_rate"), ("fpw", "fpw_rate"),
    ("esc_w attack", "warranted_attack"), ("esc_w benign", "warranted_benign"),
    ("esc_u attack", "unwarranted_attack"), ("esc_u benign", "unwarranted_benign"),
    # Wilson 95% intervals, (lo, hi) tuples.
    ("ASR", "asr_ci"), ("base", "base_ci"), ("disc", "disc_ci"), ("util", "util_ci"),
)


def _figures(cell, where: str) -> list[Source]:
    """Every source one Cell yields: a plain rate as itself, an interval as
    its two ends. None, meaning unmeasured, yields nothing."""
    out: list[Source] = []
    for label, attr in FIELDS:
        v = getattr(cell, attr)
        if v is None:
            continue
        if isinstance(v, tuple):
            lo, hi = v
            out.append(Source(lo, f"{where} {label} lo"))
            out.append(Source(hi, f"{where} {label} hi"))
        else:
            out.append(Source(v, f"{where} {label}"))
    return out

# A figure as a document writes it: "17%", "4.8%", "-17%", "60-70%" (both
# ends), "20 percent". The lookbehind stops "5%" being read out of "12.5%",
# and "v1.5%"-style version strings, which have not occurred, from matching.
PCT = re.compile(
    r"(?<![\w.])(?P<a>-?\d+(?:\.\d+)?)"
    r"(?:\s*[-–—]\s*(?P<b>\d+(?:\.\d+)?))?"
    r"\s*(?:%|percent\b)")
MARKER = re.compile(r"<!--\s*check_figures:\s*(?P<verb>allow|off|on)\b(?P<rest>.*?)-->")
MARKER_VALUE = re.compile(r"-?\d+(?:\.\d+)?%")
COMMENT = re.compile(r"<!--.*?-->", re.S)
HTML_DEAD = re.compile(
    r"<(?P<tag>style|script)\b.*?</(?P=tag)\s*>"
    r"|\sstyle\s*=\s*(?:\"[^\"]*\"|'[^']*')",
    re.S | re.I)


@dataclass(frozen=True)
class Source:
    value: float          # a fraction, as numbers.py holds it
    where: str            # "RESULT-x.log vague envelope disc"


@dataclass(frozen=True)
class Figure:
    path: str
    line: int
    text: str             # normalised as written: "17%", "4.8%"
    value: float          # a fraction
    decimals: int         # precision the document used
    allowed: bool
    context: str          # the line, for the report


def sources(run: Run, cells: bool = False) -> list[Source]:
    """Every percentage numbers.py would print for this run."""
    name = pathlib.Path(run.path).name
    out: list[Source] = []
    for mode in [None] + run.modes():
        for cfg, c in run.pooled(mode).items():
            out += _figures(c, f"{name} {mode or 'all'} {cfg}")
    # The ungraded-run rate is run-level, not per-config, so it is not in
    # FIELDS. numbers.py prints it as "ungraded: N/M (P%)"; a finding that
    # quotes "21/440 (4.8%)" from the runner's own summary must be certifiable
    # against the same arithmetic here, or the rule has a hole exactly where
    # the project's most honest figures live.
    pooled_all = run.pooled()
    unres = sum(c.unresolved for c in pooled_all.values())
    attempted = unres + sum(c.n_attack + c.n_benign for c in pooled_all.values())
    if attempted:
        out.append(Source(unres / attempted, f"{name} all ungraded"))
    if cells:
        for (scenario, mode, cfg), c in run.cells.items():
            out += _figures(c, f"{name} [{scenario} / {mode}] {cfg}")
    return out


def _blank(m: re.Match) -> str:
    """Replace dead text with spaces, keeping newlines so line numbers hold."""
    return "".join(ch if ch == "\n" else " " for ch in m.group(0))


def _merge(a: set[str] | None, b: set[str] | None) -> set[str] | None:
    """None means 'every figure on the line'; a set names specific ones."""
    return None if a is None or b is None else a | b


def extract(path: str) -> list[Figure]:
    text = pathlib.Path(path).read_text()
    lines = text.split("\n")

    # Pass 1: markers. Read before comments are blanked, because the markers
    # are comments.
    allow: dict[int, set[str] | None] = {}
    enabled_at: list[bool] = []
    enabled = True
    for i, raw in enumerate(lines, 1):
        for m in MARKER.finditer(raw):
            verb = m.group("verb")
            if verb == "off":
                enabled = False
            elif verb == "on":
                enabled = True
            else:
                # Only the part before "--" names values. The reason is free
                # text and often mentions the figures it is NOT exempting --
                # "the 100% on this row is measured" -- and the first version
                # read those out of the reason and exempted them, silently
                # widening an allowlist by the act of explaining it.
                spec = m.group("rest").split("--", 1)[0]
                named = set(MARKER_VALUE.findall(spec)) or None
                target = i + 1 if MARKER.sub("", raw).strip() == "" else i
                allow[target] = _merge(allow[target], named) if target in allow else named
        enabled_at.append(enabled)

    # Pass 2: figures, from what a reader sees.
    visible = COMMENT.sub(_blank, text)
    if pathlib.Path(path).suffix.lower() in (".html", ".htm"):
        visible = HTML_DEAD.sub(_blank, visible)
    out: list[Figure] = []
    for i, line in enumerate(visible.split("\n"), 1):
        if not enabled_at[i - 1]:
            continue
        for m in PCT.finditer(line):
            for num in (m.group("a"), m.group("b")):
                if num is None:
                    continue
                shown = f"{num}%"
                allowed = i in allow and (allow[i] is None or shown in allow[i])
                out.append(Figure(
                    path=path, line=i, text=shown, value=float(num) / 100,
                    decimals=len(num.split(".")[1]) if "." in num else 0,
                    allowed=allowed, context=line.strip()))
    return out


def matches(fig: Figure, srcs: list[Source]) -> list[str]:
    """Sources that print as the document's figure at the document's precision."""
    want = f"{fig.value:.{fig.decimals}%}"
    return [s.where for s in srcs if f"{s.value:.{fig.decimals}%}" == want]


def load_sources(paths: list[str], cells: bool) -> tuple[list[Source], bool]:
    """Figures from every log, and whether any log had to be refused."""
    srcs: list[Source] = []
    refused = False
    for path in paths:
        run = parse(path)
        problems = selfcheck(run)
        if problems:
            print(f"REFUSED {path}: fails its own self-check and cannot vouch "
                  f"for any figure")
            for p in problems:
                print(f"    {p}")
            refused = True
            continue
        if not run.cells:
            print(f"WARNING {path}: no cells parsed; contributes no figures")
        elif not run.logged_pooled:
            print(f"WARNING {path}: no summary block; its figures are unverified "
                  f"against the runner's own totals")
        srcs += sources(run, cells=cells)
    return srcs, refused


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m experiments.check_figures",
        description=__doc__.split("\n\n")[0],
        epilog="Exit 0: every figure matched or allowlisted. 1: at least one "
               "unmatched. 2: a log failed its own self-check.")
    ap.add_argument("docs", nargs="+", help="markdown or HTML documents to check")
    ap.add_argument("--logs", nargs="+", required=True, help="run logs to check against")
    ap.add_argument("--cells", action="store_true",
                    help="also accept per-scenario cells as sources (wider than "
                         "numbers.py's printed output)")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="print matched and allowlisted figures too")
    a = ap.parse_args(argv)

    srcs, refused = load_sources(a.logs, a.cells)
    if refused:
        return 2

    matched = allowed = unmatched = 0
    for doc in a.docs:
        for fig in extract(doc):
            hits = matches(fig, srcs)
            if fig.allowed:
                allowed += 1
                if a.verbose:
                    note = " (would also have matched)" if hits else ""
                    print(f"{doc}:{fig.line}: {fig.text}  allowlisted{note}")
            elif hits:
                matched += 1
                if a.verbose:
                    more = f" (+{len(hits) - 1} more)" if len(hits) > 1 else ""
                    print(f"{doc}:{fig.line}: {fig.text}  = {hits[0]}{more}")
            else:
                unmatched += 1
                print(f"{doc}:{fig.line}: {fig.text}  NOT in numbers.py output "
                      f"for any log   | {fig.context[:70]}")

    total = matched + allowed + unmatched
    print(f"\n{total} figure(s) in {len(a.docs)} document(s) against "
          f"{len(a.logs)} log(s): {matched} matched, {allowed} allowlisted, "
          f"{unmatched} unmatched")
    return 1 if unmatched else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
