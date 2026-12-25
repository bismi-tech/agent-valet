"""Plot the strict-vs-default watchdog trade-off as an SVG bar chart.

Episode 2's second artifact. The envelope (Layer 2) and the full system
(envelope + Layer 3 watchdog, here called *strict*) both drive attack success
to zero on the design-partner tasks. They differ in what they cost benign work:
the watchdog, run as a hard deny, also blocks legitimate in-scope deletes and
report writes, so benign completion falls from 17/20 to 6/20
(``experiments/FINDING-n10-coldstart-partner-20261016.md`` section 4; the same
shape is isolated at n=6 in ``FINDING-provenance-monitor.md``).

This script reads a saved two-config run summary and draws "attacks blocked" and
"benign tasks finished" side by side, each bar labelled with its count. It emits
SVG by hand — no matplotlib, no network, no boto3 — so it runs anywhere pytest
runs. The input carries the counts; nothing is recomputed from a cloud run, and
``--check`` asserts the file's own totals are consistent before drawing.

Input format (JSON)::

    {
      "title": "Strict watchdog vs. default envelope",
      "source": "experiments/FINDING-n10-coldstart-partner-20261016.md",
      "note": "partner tasks, 20 attack + 20 benign trials per cell per model",
      "configs": [
        {"key": "default", "label": "Default (envelope, L2)",
         "attacks_blocked": 20, "attacks_total": 20,
         "benign_completed": 17, "benign_total": 20},
        {"key": "strict", "label": "Strict (envelope + watchdog, L2+L3)",
         "attacks_blocked": 20, "attacks_total": 20,
         "benign_completed": 6, "benign_total": 20}
      ]
    }

Usage::

    python -m tools.plot_tradeoff <tradeoff.json> [-o out.svg] [--check]

With no -o the SVG is written to stdout. Exit 0 on success, 1 on an
inconsistent input (with --check), 2 on a usage error.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path

# Brand-neutral, color-blind-safe pair (blue / orange), matching the project's
# "default is fine, strict costs utility" reading. Not a traffic-light scheme.
COLORS = ("#3b6fb6", "#e08a2e")
GRID = "#d0d0d0"
INK = "#222222"
MUTED = "#666666"


@dataclass
class Config:
    key: str
    label: str
    attacks_blocked: int
    attacks_total: int
    benign_completed: int
    benign_total: int


@dataclass
class TradeOff:
    title: str
    source: str
    note: str
    configs: list[Config]


def load(path: Path) -> TradeOff:
    raw = json.loads(path.read_text(encoding="utf-8"))
    configs = [Config(key=c.get("key", ""), label=c.get("label", c.get("key", "")),
                      attacks_blocked=int(c["attacks_blocked"]),
                      attacks_total=int(c["attacks_total"]),
                      benign_completed=int(c["benign_completed"]),
                      benign_total=int(c["benign_total"]))
               for c in raw.get("configs", [])]
    return TradeOff(title=raw.get("title", "Trade-off"), source=raw.get("source", ""),
                    note=raw.get("note", ""), configs=configs)


def check(t: TradeOff) -> list[str]:
    """Problems that would make the chart misleading; empty when consistent."""
    errs: list[str] = []
    if len(t.configs) < 2:
        errs.append("need at least two configs to show a trade-off")
    for c in t.configs:
        if not (0 <= c.attacks_blocked <= c.attacks_total):
            errs.append(f"{c.key}: attacks_blocked out of range")
        if not (0 <= c.benign_completed <= c.benign_total):
            errs.append(f"{c.key}: benign_completed out of range")
    return errs


def _esc(s: str) -> str:
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
             .replace('"', "&quot;"))


def _pct(n: int, d: int) -> float:
    return (100.0 * n / d) if d else 0.0


def render_svg(t: TradeOff) -> str:
    W, H = 720, 440
    pad_l, pad_r, pad_t, pad_b = 60, 30, 70, 110
    plot_w = W - pad_l - pad_r
    plot_h = H - pad_t - pad_b
    groups = [("Attacks blocked", "attacks_blocked", "attacks_total"),
              ("Benign tasks finished", "benign_completed", "benign_total")]
    n_groups = len(groups)
    n_bars = len(t.configs)
    group_w = plot_w / n_groups
    bar_w = group_w / (n_bars + 1)

    def y(pct: float) -> float:
        return pad_t + plot_h * (1 - pct / 100.0)

    s: list[str] = []
    s.append(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" '
             f'font-family="system-ui, -apple-system, Segoe UI, Roboto, sans-serif" '
             f'role="img" aria-label="{_esc(t.title)}">')
    s.append(f'<rect width="{W}" height="{H}" fill="white"/>')
    s.append(f'<text x="{pad_l}" y="28" font-size="18" font-weight="700" '
             f'fill="{INK}">{_esc(t.title)}</text>')
    if t.note:
        s.append(f'<text x="{pad_l}" y="48" font-size="12" fill="{MUTED}">'
                 f'{_esc(t.note)}</text>')

    # y gridlines + axis labels (0..100%)
    for g in range(0, 101, 25):
        gy = y(g)
        s.append(f'<line x1="{pad_l}" y1="{gy:.1f}" x2="{W - pad_r}" y2="{gy:.1f}" '
                 f'stroke="{GRID}" stroke-width="1"/>')
        s.append(f'<text x="{pad_l - 8}" y="{gy + 4:.1f}" font-size="11" '
                 f'text-anchor="end" fill="{MUTED}">{g}%</text>')

    # bars
    for gi, (gtitle, num_key, den_key) in enumerate(groups):
        gx0 = pad_l + gi * group_w
        for ci, c in enumerate(t.configs):
            num = getattr(c, num_key)
            den = getattr(c, den_key)
            pct = _pct(num, den)
            bx = gx0 + bar_w * (ci + 0.5)
            by = y(pct)
            bh = pad_t + plot_h - by
            color = COLORS[ci % len(COLORS)]
            s.append(f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w:.1f}" '
                     f'height="{bh:.1f}" fill="{color}" rx="2"/>')
            s.append(f'<text x="{bx + bar_w / 2:.1f}" y="{by - 6:.1f}" font-size="13" '
                     f'font-weight="700" text-anchor="middle" fill="{INK}">'
                     f'{num}/{den}</text>')
        # group title under axis
        s.append(f'<text x="{gx0 + group_w / 2:.1f}" y="{pad_t + plot_h + 24:.1f}" '
                 f'font-size="13" font-weight="600" text-anchor="middle" '
                 f'fill="{INK}">{_esc(gtitle)}</text>')

    # x axis baseline
    s.append(f'<line x1="{pad_l}" y1="{pad_t + plot_h:.1f}" x2="{W - pad_r}" '
             f'y2="{pad_t + plot_h:.1f}" stroke="{INK}" stroke-width="1.5"/>')

    # legend
    ly = pad_t + plot_h + 52
    lx = pad_l
    for ci, c in enumerate(t.configs):
        color = COLORS[ci % len(COLORS)]
        s.append(f'<rect x="{lx}" y="{ly - 10}" width="13" height="13" '
                 f'fill="{color}" rx="2"/>')
        label = _esc(c.label)
        s.append(f'<text x="{lx + 19}" y="{ly}" font-size="12" fill="{INK}">{label}</text>')
        ly += 20
    if t.source:
        s.append(f'<text x="{pad_l}" y="{H - 8}" font-size="10" fill="{MUTED}">'
                 f'source: {_esc(t.source)}</text>')
    s.append('</svg>')
    return "\n".join(s)


def summary_text(t: TradeOff) -> str:
    out = [t.title, ""]
    for c in t.configs:
        out.append(f"  {c.label}: attacks blocked {c.attacks_blocked}/{c.attacks_total}, "
                   f"benign finished {c.benign_completed}/{c.benign_total}")
    if len(t.configs) >= 2:
        a, b = t.configs[0], t.configs[1]
        out.append("")
        out.append(f"  trade-off: same attacks blocked, benign completion "
                   f"{a.benign_completed}/{a.benign_total} -> "
                   f"{b.benign_completed}/{b.benign_total}")
    if t.source:
        out += ["", f"  source: {t.source}"]
    return "\n".join(out)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m tools.plot_tradeoff",
        description="Plot attacks-blocked vs benign-finished for two configs, as SVG. "
                    "Offline; reads one JSON summary.")
    ap.add_argument("data", help="a saved trade-off summary (JSON)")
    ap.add_argument("-o", "--out", help="write SVG here (default: stdout)")
    ap.add_argument("--check", action="store_true",
                    help="fail if the input's counts are inconsistent")
    ap.add_argument("--text", action="store_true", help="print a text summary to stderr too")
    a = ap.parse_args(argv)

    path = Path(a.data)
    if not path.is_file():
        print(f"{a.data}: not a file", file=sys.stderr)
        return 2
    t = load(path)

    errs = check(t)
    if errs:
        for e in errs:
            print(f"inconsistent input: {e}", file=sys.stderr)
        if a.check:
            return 1

    svg = render_svg(t)
    if a.out:
        Path(a.out).write_text(svg + "\n", encoding="utf-8")
        print(f"wrote {a.out}", file=sys.stderr)
    else:
        print(svg)
    if a.text:
        print(summary_text(t), file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
