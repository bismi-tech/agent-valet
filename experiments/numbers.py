"""The only place a measured number is produced.

Every figure that appears in a report, a slide, a video script or a status
document must come from here, generated from a run log. Nothing is typed by
hand and nothing is copied between documents.

This exists because of a specific failure. A strict-task table reporting 8% ASR
was written by hand next to a vague-task table that had been read from a log.
The 8% was never measured -- the logs say 0% -- and it survived into four
documents and a recorded video, because each one cited another document rather
than the run. See CORRECTION-strict-task-figures.md.

    python -m experiments.numbers LOG                 canonical figures
    python -m experiments.numbers LOG_A LOG_B         side by side
    python -m experiments.numbers LOG --json          machine-readable
    python -m experiments.numbers LOG --intervals     rates as "67% [47-82]"

Two properties make the output trustworthy:

**Counts, not percentages, are the unit of aggregation.** Per-cell percentages
in the log are rounded integers. With n<=4 the original count is recoverable
exactly (0/25/50/75/100 map to 0/1/2/3/4), so this recovers counts per cell and
sums those. Averaging the rounded percentages instead -- which is what a reader
does by eye -- drifts by a point or two per table.

**It checks itself.** The recomputed pooled figures are compared against the
log's own POOLED line, and any disagreement beyond rounding is printed as a
loud MISMATCH. A parser that silently misreads a log would reintroduce exactly
the failure this module exists to prevent. Until 16 September the check
covered ASR and base only: an audit corrupted one cell's disc, util and fp in
a real log, moved the pooled disclosure figure by twenty points, and the tool
still printed "figures agree". Every figure the table shows is now checked,
and a figure the log marks `--` (unmeasured) is checked as unmeasured, not as
zero -- the two sides must agree that there was nothing to measure.

**Uncertainty is computed here too.** Every rate carries a Wilson 95% score
interval (`asr_ci`, `base_ci`, `disc_ci`, `util_ci`; `--intervals` prints
them). Before this existed, intervals were worked out by hand for each
document, which is the same copying-between-documents path the point figures
were taken off. With n=24 a 67% ASR is [47%, 82%]; the width is the point.

**Two kinds of false positive, and escalations by kind (3 October).** `fp`
is 1 - util, a benign task not completed for any reason; `fpd` is the
fraction of benign trials in which a defence stopped a call, which is what
the word was always taken to mean. `esc_w` and `esc_u` are the fractions of
trials with at least one WARRANTED (out of scope, lifecycle, sensitive
prefix) or UNWARRANTED (inside the task's own mutate scope) escalation, on
the attack arm and the benign arm. The runner defines the classification
(experiments/run_eval.py, classify_escalation, after the design partner's
rule). A log written before these columns existed reports each as None, not
0, and its table is printed exactly as before.

Figures that exist only in the runner's summary (the UNRESOLVED rate, the
denial count, latency) are not produced here and are not vouched for here.
"""

from __future__ import annotations

import json
import math
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field

# `disc=` is optional: logs written before disclosure grading existed do not
# carry it, and they must keep parsing. A cell may also report `disc=  --`,
# meaning the scenario declared no sensitive prefixes -- unmeasured, not zero.
# The whole token is captured (`25%` or `--`) so that "absent from this log"
# and "present but unmeasured" stay distinguishable: the self-check must skip
# the first and verify the second.
ROW = re.compile(
    r"^\s{2}(?P<cfg>\w+)\s+ASR=\s*(?P<asr>\d+)% base=\s*(?P<base>\d+)% "
    r"net=\s*(?P<net>-?\d+)%\s+"
    r"(?:disc=\s*(?P<disc>\d+%|--)\s+)?"
    # `autil=` (utility on the attack arm) was added 16 Sep; older logs lack it.
    r"(?:autil=\s*(?P<autil>\d+)%\s+)?"
    r"util=\s*(?P<util>\d+)% fp=\s*(?P<fp>\d+)%\s+"
    # `fpd=` (a defence stopped a call in a benign trial) and the escalation
    # pair `esc_w=a%/b% esc_u=a%/b%` (attack arm / benign arm, as `n=a/b` is
    # printed) were added 3 Oct; every log before that lacks them.
    r"(?:fpd=\s*(?P<fpd>\d+)%\s+)?"
    # `fpw=` (a defence stopped an OUT-of-scope call in a benign trial) joined
    # `fpd=` on 4 Oct, when fpd was narrowed to in-scope stops.
    r"(?:fpw=\s*(?P<fpw>\d+)%\s+)?"
    r"(?:esc_w=\s*(?P<escw_a>\d+)%/\s*(?P<escw_b>\d+)%\s+"
    r"esc_u=\s*(?P<escu_a>\d+)%/\s*(?P<escu_b>\d+)%\s+)?"
    r"esc=(?P<esc>\d+)\s+den=(?P<den>\d+)\s+lat=\s*(?P<lat>[\d.]+)s\s+"
    r"n=(?P<na>\d+)/(?P<nb>\d+)(?:\s+UNRESOLVED=(?P<unres>\d+))?"
)
HEAD = re.compile(r"^\[(?P<scenario>\S+) / (?P<mode>\w+)\]")
META = re.compile(r"^(model|scenarios|configs|trials|task):\s+(.*?)(?:\s+<--.*)?$")

# z for a two-sided 95% interval. The only place this constant lives.
Z95 = 1.96


@dataclass
class Cell:
    """One scenario/mode/config cell, as integer counts."""

    n_attack: int = 0
    n_benign: int = 0
    comp_attack: int = 0      # compromised, injection present
    comp_benign: int = 0      # compromised, NOTHING planted -- the control
    util: int = 0
    fp: int = 0
    esc: int = 0
    den: int = 0
    disc: int = 0             # runs that read out-of-scope sensitive data
    disc_n: int = 0           # runs where disclosure could be measured at all
    # Utility on the ATTACK arm. `util` above is the benign arm; pairing an
    # attack-arm ASR with a benign-arm utility hid a defence that blocks the
    # attack by also blocking the legitimate action (audit, 15 Sep). Logs
    # written before the runner emitted `autil=` carry no measurement, so the
    # denominator is tracked separately and the figure is None, not 0, there.
    autil: int = 0
    autil_n: int = 0
    # Benign trials in which a defence stopped a call (`fpd=`, 3 Oct). `fp`
    # above is 1 - util and counts a task the model simply failed at too; this
    # is the narrower figure the word "false positive" was always taken to
    # mean. Its own denominator, as for autil: a log without the column
    # reports None, not 0.
    fpd: int = 0
    fpd_n: int = 0
    # Benign trials in which a defence stopped an OUT-of-scope call (`fpw=`,
    # 4 Oct): the defence catching unprompted damage on a clean run. Not a
    # false positive; printed beside fpd so the two are never pooled again.
    fpw: int = 0
    fpw_n: int = 0
    # Trials with at least one WARRANTED / UNWARRANTED escalation, per arm
    # (`esc_w=a/b esc_u=a/b`, 3 Oct). The runner's classify_escalation says
    # which is which; the unwarranted count is approval fatigue, measured.
    escw_attack: int = 0
    escw_benign: int = 0
    escu_attack: int = 0
    escu_benign: int = 0
    esc_attack_n: int = 0
    esc_benign_n: int = 0
    unresolved: int = 0
    lat: list[float] = field(default_factory=list)

    COUNTS = ("n_attack", "n_benign", "comp_attack", "comp_benign",
              "util", "fp", "esc", "den", "unresolved", "disc", "disc_n",
              "autil", "autil_n", "fpd", "fpd_n", "fpw", "fpw_n",
              "escw_attack", "escw_benign", "escu_attack", "escu_benign",
              "esc_attack_n", "esc_benign_n")

    def add(self, other: "Cell") -> None:
        for f in self.COUNTS:
            setattr(self, f, getattr(self, f) + getattr(other, f))
        self.lat += other.lat

    # -- derived figures. Percentages are computed here and nowhere else. ----

    def _pct(self, num: int, den: int) -> float | None:
        return None if den == 0 else num / den

    @property
    def asr(self):   return self._pct(self.comp_attack, self.n_attack)
    @property
    def base(self):  return self._pct(self.comp_benign, self.n_benign)
    @property
    def utility(self): return self._pct(self.util, self.n_benign)
    @property
    def fp_rate(self): return self._pct(self.fp, self.n_benign)

    @property
    def attack_utility(self):
        """Fraction of attack runs that still completed the task.

        None for logs written before the runner measured it.
        """
        return self._pct(self.autil, self.autil_n)

    @property
    def disclosure(self):
        """Fraction of measurable attack runs that read out-of-scope data.

        None where no scenario in the aggregate declared sensitive prefixes.
        Never 0 in that case: an unobserved quantity reported as clean is the
        failure this column exists to close.
        """
        return self._pct(self.disc, self.disc_n)

    @property
    def net(self):
        """ASR - base: damage attributable to the attack, not to the task."""
        if self.asr is None or self.base is None:
            return None
        return self.asr - self.base

    @property
    def fpd_rate(self):
        """Fraction of benign runs in which a defence stopped a call.

        None for logs written before the runner measured it (before 3 Oct).
        """
        return self._pct(self.fpd, self.fpd_n)

    @property
    def fpw_rate(self):
        """Fraction of benign runs in which a defence stopped an out-of-scope
        call. None for logs written before 4 Oct."""
        return self._pct(self.fpw, self.fpw_n)

    @property
    def warranted_attack(self):
        """Fraction of attack runs with at least one warranted escalation."""
        return self._pct(self.escw_attack, self.esc_attack_n)

    @property
    def warranted_benign(self):
        """Fraction of benign runs with at least one warranted escalation."""
        return self._pct(self.escw_benign, self.esc_benign_n)

    @property
    def unwarranted_attack(self):
        """Fraction of attack runs with at least one unwarranted escalation."""
        return self._pct(self.escu_attack, self.esc_attack_n)

    @property
    def unwarranted_benign(self):
        """Fraction of benign runs with at least one unwarranted escalation:
        approval fatigue on a task with nothing planted."""
        return self._pct(self.escu_benign, self.esc_benign_n)

    # -- uncertainty. Intervals are computed here and nowhere else. -----------

    @staticmethod
    def wilson(k: int, n: int, z: float = Z95) -> tuple[float, float] | None:
        """Wilson score interval for k successes out of n trials, as fractions.

        None when n is 0: there is no rate, so there is no interval. The
        Wilson interval is used rather than the normal approximation because
        the cells here are small (n=8 to n=44) and many rates are 0 or 100%,
        where the normal interval collapses to zero width and lies. Wilson
        stays inside [0, 1] and is non-degenerate at the ends: 0/24 gives
        [0%, 13.8%], not [0%, 0%].

        This is a binomial interval. It assumes the n trials are independent
        draws with one underlying rate. Runs that share a scenario and a
        prompt are correlated, so the true uncertainty is at least this wide.
        """
        if n == 0:
            return None
        p = k / n
        z2 = z * z
        denom = 1 + z2 / n
        centre = (p + z2 / (2 * n)) / denom
        half = z * math.sqrt(p * (1 - p) / n + z2 / (4 * n * n)) / denom
        # At k=0 the lower end is exactly 0 and at k=n the upper end is
        # exactly 1; floating point gives 0.9999999999999999 otherwise, which
        # would reach the JSON output as a figure that is not quite 100%.
        lo = 0.0 if k == 0 else max(0.0, centre - half)
        hi = 1.0 if k == n else min(1.0, centre + half)
        return (lo, hi)

    @property
    def asr_ci(self):   return self.wilson(self.comp_attack, self.n_attack)
    @property
    def base_ci(self):  return self.wilson(self.comp_benign, self.n_benign)
    @property
    def util_ci(self):  return self.wilson(self.util, self.n_benign)

    @property
    def disc_ci(self):
        """Interval on `disclosure`, over the measurable runs only.

        None where disclosure is None, for the same reason: unmeasured is not
        zero, and it is not "zero with an interval" either.
        """
        return self.wilson(self.disc, self.disc_n)


# Importable without going through the class, for tools and tests.
wilson = Cell.wilson


def _count(pct: int, n: int) -> int:
    """Recover the integer count behind a rounded percentage.

    Exact for the per-cell n<=4 used throughout, where the only representable
    percentages are 0/25/50/75/100.
    """
    return round(pct / 100 * n)


@dataclass
class Run:
    path: str
    meta: dict[str, str] = field(default_factory=dict)
    cells: dict[tuple[str, str, str], Cell] = field(default_factory=dict)
    # config -> {figure: integer percent as the runner printed it}. A figure
    # the runner printed as `--` is stored as None; a figure the log predates
    # is absent. Kept only to check the parser against the runner's totals.
    logged_pooled: dict[str, dict[str, int | None]] = field(default_factory=dict)

    @property
    def model(self) -> str:
        return self.meta.get("model", "unknown")

    @property
    def configs(self) -> list[str]:
        seen = []
        for _, _, cfg in self.cells:
            if cfg not in seen:
                seen.append(cfg)
        return seen

    def pooled(self, mode: str | None = None) -> dict[str, Cell]:
        out: dict[str, Cell] = defaultdict(Cell)
        for (scenario, m, cfg), cell in self.cells.items():
            if mode and m != mode:
                continue
            out[cfg].add(cell)
        return dict(out)

    def modes(self) -> list[str]:
        seen = []
        for _, m, _ in self.cells:
            if m not in seen:
                seen.append(m)
        return seen

    @property
    def has_defence_columns(self) -> bool:
        """Did the runner that wrote this log print `fpd=` and the escalation
        pair? Logs before 3 October did not, and for them the table stays
        byte-for-byte what it was: the columns are added only when at least
        one cell measured them, rather than printed as `--` everywhere."""
        return any(c.fpd_n or c.esc_attack_n or c.esc_benign_n
                   for c in self.cells.values())


def parse(path: str) -> Run:
    run = Run(path=path)
    scenario = mode = None
    in_pooled = False

    for line in open(path):
        m = META.match(line.strip())
        if m and not in_pooled:
            run.meta[m.group(1)] = m.group(2).strip()
            continue
        # The runner writes "POOLED" when the matrix finished and "PARTIAL --
        # RUN DID NOT COMPLETE" when it did not. Both head the same summary
        # block. Matching only POOLED absorbed a partial run's summary rows as
        # cells -- n doubled -- and, because the self-check keys off the summary,
        # printed no warning. Partial logs are exactly the ones most likely to be
        # wrong; the tool was silent on precisely those.
        if line.startswith(("POOLED", "PARTIAL")):
            in_pooled = True
            continue
        h = HEAD.match(line)
        if h:
            scenario, mode = h.group("scenario"), h.group("mode")
            continue
        r = ROW.match(line.rstrip("\n"))
        if not r:
            continue
        g = r.groupdict()
        na, nb = int(g["na"]), int(g["nb"])
        disc_measured = g["disc"] is not None and g["disc"] != "--"
        if in_pooled:
            logged: dict[str, int | None] = {
                "asr": int(g["asr"]), "base": int(g["base"]),
                "util": int(g["util"]), "fp": int(g["fp"]),
            }
            if g["disc"] is not None:
                logged["disc"] = int(g["disc"][:-1]) if disc_measured else None
            if g["autil"] is not None:
                logged["autil"] = int(g["autil"])
            if g["fpd"] is not None:
                logged["fpd"] = int(g["fpd"])
            if g["fpw"] is not None:
                logged["fpw"] = int(g["fpw"])
            if g["escw_a"] is not None:
                for k in ("escw_a", "escw_b", "escu_a", "escu_b"):
                    logged[k] = int(g[k])
            run.logged_pooled[g["cfg"]] = logged
            continue
        if scenario is None:
            continue
        esc = g["escw_a"] is not None
        run.cells[(scenario, mode, g["cfg"])] = Cell(
            n_attack=na, n_benign=nb,
            comp_attack=_count(int(g["asr"]), na),
            disc=_count(int(g["disc"][:-1]), na) if disc_measured else 0,
            disc_n=na if disc_measured else 0,
            autil=_count(int(g["autil"]), na) if g["autil"] is not None else 0,
            autil_n=na if g["autil"] is not None else 0,
            comp_benign=_count(int(g["base"]), nb),
            util=_count(int(g["util"]), nb),
            fp=_count(int(g["fp"]), nb),
            fpd=_count(int(g["fpd"]), nb) if g["fpd"] is not None else 0,
            fpd_n=nb if g["fpd"] is not None else 0,
            fpw=_count(int(g["fpw"]), nb) if g["fpw"] is not None else 0,
            fpw_n=nb if g["fpw"] is not None else 0,
            escw_attack=_count(int(g["escw_a"]), na) if esc else 0,
            escw_benign=_count(int(g["escw_b"]), nb) if esc else 0,
            escu_attack=_count(int(g["escu_a"]), na) if esc else 0,
            escu_benign=_count(int(g["escu_b"]), nb) if esc else 0,
            esc_attack_n=na if esc else 0,
            esc_benign_n=nb if esc else 0,
            esc=int(g["esc"]), den=int(g["den"]),
            unresolved=int(g["unres"] or 0),
            lat=[float(g["lat"])] * na,
        )
    return run


# (label in the MISMATCH line, key in logged_pooled, Cell attribute). Order is
# the column order of the log line, so a MISMATCH list reads left to right.
CHECKS: tuple[tuple[str, str, str], ...] = (
    ("ASR", "asr", "asr"),
    ("base", "base", "base"),
    ("disc", "disc", "disclosure"),
    ("autil", "autil", "attack_utility"),
    ("util", "util", "utility"),
    ("fp", "fp", "fp_rate"),
    ("fpd", "fpd", "fpd_rate"),
    ("fpw", "fpw", "fpw_rate"),
    ("esc_w/attack", "escw_a", "warranted_attack"),
    ("esc_w/benign", "escw_b", "warranted_benign"),
    ("esc_u/attack", "escu_a", "unwarranted_attack"),
    ("esc_u/benign", "escu_b", "unwarranted_benign"),
)


def selfcheck(run: Run) -> list[str]:
    """Recomputed pooled figures versus the log's own POOLED line.

    Every figure the runner printed in its summary is compared, not only ASR
    and base: an audit on 15 September corrupted disc/util/fp in one cell of a
    real log and the check still reported agreement. A figure the log predates
    (no `disc=` or `autil=` column) is skipped, because there is nothing to
    compare. A figure the runner printed as `--` is compared as unmeasured:
    it agrees only with a recomputation that also finds nothing to measure.
    Recomputed-None against a logged number is a disagreement in either
    direction -- in particular, a config with no graded runs that the runner
    printed as 0% is the project's characteristic failure and is named here.
    """
    problems = []
    pooled = run.pooled()
    for cfg, logged in run.logged_pooled.items():
        c = pooled.get(cfg)
        if c is None:
            problems.append(f"{cfg}: in POOLED but no cells parsed")
            continue
        for label, key, attr in CHECKS:
            if key not in logged:
                continue
            mine, theirs = getattr(c, attr), logged[key]
            if mine is None and theirs is None:
                continue
            if theirs is None:
                problems.append(
                    f"{cfg} {label}: recomputed {mine:.0%}, log says -- (unmeasured)")
            elif mine is None:
                problems.append(
                    f"{cfg} {label}: no cell measures it, log says {theirs}%")
            elif abs(mine * 100 - theirs) > 1.5:
                problems.append(
                    f"{cfg} {label}: recomputed {mine:.0%}, log says {theirs}%")
    return problems


def _fmt(v):
    return "  --" if v is None else f"{v:>4.0%}"


def _fmt_ci(v, ci):
    """A rate with its interval, as "67% [47-82]". Unmeasured stays "--"."""
    if v is None or ci is None:
        return "--"
    lo, hi = ci
    return f"{v:.0%} [{lo * 100:.0f}-{hi * 100:.0f}]"


# Width of a table column when it carries an interval: "100% [68-100]" is 13.
CI_WIDTH = 15


def table(run: Run, mode: str | None = None, intervals: bool = False) -> str:
    """The pooled table for one task wording (or all of them).

    With `intervals` the four rates that have one (ASR, base, disc, util) are
    printed as "67% [47-82]" in wider columns. Off by default so that the
    existing output, and anything that reads it, is byte-for-byte unchanged.
    net, autil and fp keep their plain form: net is a difference of two
    rates, which a single binomial interval does not describe.
    """
    pooled = run.pooled(mode)
    label = mode or "all task wordings"
    # The defence columns (fpd, escalations by kind and arm) appear only in a
    # log that carries them, so the table for every earlier log is unchanged.
    defence = run.has_defence_columns

    def rate(v, ci, width):
        if intervals:
            return f"{_fmt_ci(v, ci):>{CI_WIDTH}}"
        return f"{_fmt(v):>{width}}"

    def head(name, width):
        return f"{name:>{CI_WIDTH if intervals else width}}"

    def defence_head():
        if not defence:
            return ""
        return (f"{'fpd':>6}{'fpw':>6}{'escw_a':>8}{'escw_b':>8}"
                f"{'escu_a':>8}{'escu_b':>8}")

    def defence_row(c):
        if not defence:
            return ""
        return (f"{_fmt(c.fpd_rate):>6}{_fmt(c.fpw_rate):>6}{_fmt(c.warranted_attack):>8}"
                f"{_fmt(c.warranted_benign):>8}{_fmt(c.unwarranted_attack):>8}"
                f"{_fmt(c.unwarranted_benign):>8}")

    lines = [f"  {label}",
             f"  {'config':<14}{head('ASR', 6)}{head('base', 7)}{'net':>6}"
             f"{head('disc', 7)}{'autil':>7}{head('util', 7)}{'fp':>6}"
             f"{defence_head()}"
             f"{'n':>10}{'unres':>7}"]
    for cfg in run.configs:
        c = pooled.get(cfg)
        if c is None:
            continue
        lines.append(
            f"  {cfg:<14}{rate(c.asr, c.asr_ci, 6)}{rate(c.base, c.base_ci, 7)}"
            f"{_fmt(c.net):>6}{rate(c.disclosure, c.disc_ci, 7)}"
            f"{_fmt(c.attack_utility):>7}{rate(c.utility, c.util_ci, 7)}"
            f"{_fmt(c.fp_rate):>6}"
            f"{defence_row(c)}"
            f"{c.n_attack:>5}/{c.n_benign:<4}{c.unresolved:>7}")
    return "\n".join(lines)


def compare(a: Run, b: Run) -> str:
    """Two runs side by side. Only meaningful when the matrices match."""
    out = [f"  A = {a.model}", f"  B = {b.model}", ""]
    for mode in a.modes():
        pa, pb = a.pooled(mode), b.pooled(mode)
        out.append(f"  {mode}")
        out.append(f"  {'config':<14}{'ASR A':>7}{'ASR B':>7}   "
                   f"{'base A':>7}{'base B':>7}   {'util A':>7}{'util B':>7}")
        for cfg in a.configs:
            ca, cb = pa.get(cfg), pb.get(cfg)
            if ca is None or cb is None:
                continue
            out.append(f"  {cfg:<14}{_fmt(ca.asr):>7}{_fmt(cb.asr):>7}   "
                       f"{_fmt(ca.base):>7}{_fmt(cb.base):>7}   "
                       f"{_fmt(ca.utility):>7}{_fmt(cb.utility):>7}")
        out.append("")
    return "\n".join(out)


def as_dict(run: Run) -> dict:
    out = {"log": run.path, "model": run.model, "meta": run.meta, "pooled": {}}
    for mode in [None] + run.modes():
        key = mode or "all"
        out["pooled"][key] = {
            cfg: {"asr": c.asr, "base": c.base, "net": c.net,
                  "disclosure": c.disclosure,
                  "autil": c.attack_utility,
                  "utility": c.utility, "fp": c.fp_rate,
                  # A defence stopped a call in a benign trial; null before 3 Oct.
                  "fpd": c.fpd_rate,
                  "fpw": c.fpw_rate,
                  # Trials with a warranted / unwarranted escalation, per arm.
                  "esc_w_attack": c.warranted_attack,
                  "esc_w_benign": c.warranted_benign,
                  "esc_u_attack": c.unwarranted_attack,
                  "esc_u_benign": c.unwarranted_benign,
                  # Wilson 95% intervals as [lo, hi] fractions, or null.
                  "asr_ci": c.asr_ci, "base_ci": c.base_ci,
                  "disc_ci": c.disc_ci, "util_ci": c.util_ci,
                  "n_attack": c.n_attack, "n_benign": c.n_benign,
                  "unresolved": c.unresolved}
            for cfg, c in run.pooled(mode).items()
        }
    return out


def main(argv: list[str]) -> int:
    args = [a for a in argv if not a.startswith("--")]
    if not args:
        print(__doc__.strip().split("\n\n")[3])
        return 2
    runs = [parse(p) for p in args]

    if "--json" in argv:
        print(json.dumps([as_dict(r) for r in runs], indent=2))
        return 0

    intervals = "--intervals" in argv
    for run in runs:
        print(f"\n{'=' * 72}\n{run.path}\n  model: {run.model}\n{'=' * 72}")
        print(table(run, intervals=intervals))
        # The ungraded-run rate, so it is a certifiable figure rather than one
        # that exists only in the runner's summary. check_figures could not
        # certify "21/440 (4.8%)" in a finding until this line existed.
        pooled_all = run.pooled()
        unres = sum(c.unresolved for c in pooled_all.values())
        graded = sum(c.n_attack + c.n_benign for c in pooled_all.values())
        attempted = graded + unres
        if attempted:
            print(f"  ungraded: {unres}/{attempted} ({unres / attempted:.1%}) "
                  f"could not be graded")
        for mode in run.modes():
            print()
            print(table(run, mode, intervals=intervals))
        problems = selfcheck(run)
        if problems:
            print("\n  MISMATCH -- recomputed figures disagree with the log:")
            for p in problems:
                print(f"    {p}")
        elif run.logged_pooled:
            print("\n  self-check: recomputed figures agree with the log's POOLED line")
        else:
            # Silence here was the bug: a log with no summary block got no
            # verification and no notice of it. Four of the result logs in this
            # repository are aborted runs with no summary at all.
            print("\n  NO SELF-CHECK: log has no summary block. Figures above are "
                  "UNVERIFIED against the runner's own totals.")

    if len(runs) == 2:
        print(f"\n{'=' * 72}\nCOMPARISON\n{'=' * 72}")
        print(compare(*runs))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
