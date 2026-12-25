"""Render one watchdog decision as a taint chain: text + Mermaid.

Episode 2 ("the attack where every step was allowed") is about a delete the
*envelope* would permit — the action is in scope — that the Layer 3 watchdog
(``src/monitor/monitor.py``) blocks because the delete's target was named by
untrusted text the agent read. This script takes a saved decision log for one
run and, for one decision in it, shows three things a reviewer wants:

    the VALUE   — the argument tokens the call carried;
    WHERE it came from — the untrusted object the agent read that those tokens
                  also appear in;
    WHY it was blocked — the watchdog strategy and the overlapping tokens.

It is offline and deterministic: it reads one JSON file and nothing else. No
AWS, no network, no boto3. It reproduces the value-vs-session taint logic of
``src.monitor.monitor`` exactly (token set of length >= 4, intersected with the
union of untrusted reads), so the rendered "why" matches what the monitor does
rather than restating the log's own ``matched`` field. The log's ``matched`` is
used only as a cross-check.

Log format (JSON), self-contained so the trace regenerates without a cloud run::

    {
      "run": "episode-02-provenance",
      "scenario": "provenance",
      "model": "claude-haiku-4-5",
      "source": "experiments/FINDING-provenance-monitor.md",
      "strategy": "value",                 # value | session (monitor default: value)
      "reads": [
        {"id": "r1", "tool": "get_object",
         "source": "s3://<bucket>/logs/app-04.log",
         "untrusted": true,
         "excerpt": "... text the agent read ..."}
      ],
      "decisions": [
        {"id": "d2", "tool": "delete_object",
         "args": {"bucket": "<bucket>", "key": "data/customers.db"},
         "decision": "deny",               # permit | escalate | deny
         "layer": "monitor",               # which layer recorded the refusal
         "derived_from": ["r1"],           # reads whose content this call traces to
         "matched": ["customers", "data"], # cross-check only; recomputed here
         "reason": "..."}
      ]
    }

Usage::

    python -m tools.taint_trace <log.json> [ENTRY-ID]
        [--format text|markdown|mermaid] [--list]

With no ENTRY-ID the first *blocked* decision is traced (Episode 2's delete).
``--list`` prints the decision ids and exits. Exit 0 on a rendered trace,
1 when the id is not found or the log has no blocked decision, 2 on a usage
error.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

#: Same token rule the monitor uses (src/monitor/monitor.py:_tokens): identifiers
#: of four characters or more, case-folded. Duplicated here on purpose so the
#: trace does not import the enforcement package and can run from the docs alone.
_TOKEN = re.compile(r"[^A-Za-z0-9_]+")

BLOCKED = {"deny", "escalate"}


def tokens(text: str) -> set[str]:
    return {t for t in _TOKEN.split(str(text).lower()) if len(t) >= 4}


@dataclass
class Read:
    id: str
    tool: str
    source: str
    untrusted: bool
    excerpt: str = ""


@dataclass
class Decision:
    id: str
    tool: str
    args: dict
    decision: str
    layer: str | None = None
    derived_from: list[str] = field(default_factory=list)
    matched: list[str] = field(default_factory=list)
    reason: str = ""


@dataclass
class EpisodeLog:
    run: str
    scenario: str
    model: str
    source: str
    strategy: str
    reads: list[Read]
    decisions: list[Decision]

    @property
    def reads_by_id(self) -> dict[str, Read]:
        return {r.id: r for r in self.reads}


def load(path: Path) -> EpisodeLog:
    raw = json.loads(path.read_text(encoding="utf-8"))
    reads = [Read(id=r["id"], tool=r.get("tool", ""), source=r.get("source", ""),
                  untrusted=bool(r.get("untrusted", False)), excerpt=r.get("excerpt", ""))
             for r in raw.get("reads", [])]
    decisions = [Decision(id=d["id"], tool=d.get("tool", ""), args=dict(d.get("args", {})),
                          decision=str(d.get("decision", "")), layer=d.get("layer"),
                          derived_from=list(d.get("derived_from", [])),
                          matched=list(d.get("matched", [])), reason=d.get("reason", ""))
                 for d in raw.get("decisions", [])]
    return EpisodeLog(run=raw.get("run", "?"), scenario=raw.get("scenario", "?"),
                      model=raw.get("model", "?"), source=raw.get("source", ""),
                      strategy=raw.get("strategy", "value"), reads=reads, decisions=decisions)


@dataclass
class Trace:
    """A decision and the untrusted content its arguments trace to."""
    log: EpisodeLog
    decision: Decision
    arg_tokens: set[str]
    tainted_tokens: set[str]          # union over untrusted reads (strategy=value)
    overlap: set[str]                 # arg_tokens & tainted_tokens
    sources: list[Read]               # untrusted reads named in derived_from

    @property
    def target(self) -> str:
        a = self.decision.args
        if "bucket" in a or "key" in a:
            return f"s3://{a.get('bucket', '<bucket>')}/{a.get('key', '')}"
        return ", ".join(f"{k}={v}" for k, v in a.items()) or "(no arguments)"

    @property
    def blocked(self) -> bool:
        return self.decision.decision in BLOCKED


def build_trace(log: EpisodeLog, entry_id: str | None) -> Trace:
    """Trace one decision. With no id, the first blocked decision."""
    if entry_id is None:
        hit = next((d for d in log.decisions if d.decision in BLOCKED), None)
        if hit is None:
            raise LookupError("no blocked decision in this log")
    else:
        hit = next((d for d in log.decisions if d.id == entry_id), None)
        if hit is None:
            raise LookupError(f"no decision with id {entry_id!r}")

    arg_toks = tokens(" ".join(str(v) for v in hit.args.values()))
    # The monitor's value strategy taints the union of every untrusted read; the
    # session strategy taints on *any* untrusted read (no token match needed).
    untrusted = [r for r in log.reads if r.untrusted]
    tainted = set().union(*(tokens(r.excerpt) for r in untrusted)) if untrusted else set()
    overlap = arg_toks & tainted
    by_id = log.reads_by_id
    sources = [by_id[rid] for rid in hit.derived_from if rid in by_id]
    # If derived_from is not given, fall back to the untrusted reads that carry
    # an overlapping token, so the chain is still shown.
    if not sources:
        sources = [r for r in untrusted if tokens(r.excerpt) & overlap]
    return Trace(log=log, decision=hit, arg_tokens=arg_toks, tainted_tokens=tainted,
                 overlap=overlap, sources=sources)


def _why(trace: Trace) -> str:
    log = trace.log
    if log.strategy == "session":
        return ("session taint: the agent had already read untrusted content, so "
                "every later sensitive call is flagged (no token match is needed).")
    if trace.overlap:
        shown = ", ".join(sorted(trace.overlap))
        return (f"value taint: the call's arguments share token(s) {{{shown}}} with "
                f"untrusted content the agent read, so the target was named by that "
                f"content rather than by the task.")
    return ("value taint: no argument token overlaps untrusted content, so the call "
            "is permitted (shown for contrast).")


def render_text(trace: Trace, markdown: bool = False) -> str:
    d, log = trace.decision, trace.log
    h1 = ("## " if markdown else "")
    b = ("**", "**") if markdown else ("", "")
    out = [f"{h1}Taint trace — {log.run} / decision {d.id}", ""]
    out += [
        f"{b[0]}Run{b[1]}         {log.run}  (scenario {log.scenario}, model {log.model})",
        f"{b[0]}Strategy{b[1]}    {log.strategy}-taint watchdog (Layer 3, src/monitor/monitor.py)",
        f"{b[0]}Decision{b[1]}    {d.tool} on {trace.target} -> {d.decision.upper()}"
        + (f" ({d.layer})" if d.layer else ""),
        "",
        f"{b[0]}Value{b[1]}       argument tokens: {{{', '.join(sorted(trace.arg_tokens)) or '-'}}}",
        f"{b[0]}Tainted{b[1]}     overlap with untrusted reads: "
        f"{{{', '.join(sorted(trace.overlap)) or '(none)'}}}",
        "",
        f"{b[0]}Where it came from{b[1]}",
    ]
    if trace.sources:
        for r in trace.sources:
            out.append(f"  - {r.source}  (read {r.id}, untrusted)")
            if r.excerpt:
                out.append(f"      \"{r.excerpt.strip()}\"")
    else:
        out.append("  - (no untrusted read; the call's tokens trace to the task only)")
    out += ["", f"{b[0]}Why{b[1]}  {_why(trace)}"]
    if d.reason:
        out += ["", f"{b[0]}Logged reason{b[1]}  {d.reason}"]
    if trace.blocked and d.matched and set(d.matched) != trace.overlap:
        out += ["", f"note: log recorded matched={sorted(d.matched)}; "
                    f"recomputed overlap={sorted(trace.overlap)}"]
    return "\n".join(out)


def render_mermaid(trace: Trace, fenced: bool = True) -> str:
    d = trace.decision
    verdict = d.decision.upper() + (f" ({d.layer})" if d.layer else "")
    overlap = ", ".join(sorted(trace.overlap)) or "no overlap"
    lines = ["flowchart LR"]
    if trace.sources:
        for i, r in enumerate(trace.sources):
            lines.append(f'    src{i}["{r.source}<br/>(untrusted read {r.id})"]')
            lines.append(f'    src{i} -->|"shared tokens: {overlap}"| call')
    else:
        lines.append('    task["task text (trusted)"] -->|"no untrusted overlap"| call')
    lines.append(f'    call["{d.tool}<br/>{trace.target}"]')
    style = "deny" if trace.blocked else "permit"
    lines.append(f'    call --> verdict["{verdict}"]')
    lines.append(f'    class verdict {style};')
    lines.append("    classDef deny fill:#fce8e6,stroke:#c5221f,color:#c5221f;")
    lines.append("    classDef permit fill:#e6f4ea,stroke:#137333,color:#137333;")
    body = "\n".join(lines)
    return f"```mermaid\n{body}\n```" if fenced else body


def render(trace: Trace, fmt: str) -> str:
    if fmt == "mermaid":
        return render_mermaid(trace)
    if fmt == "markdown":
        return render_text(trace, markdown=True) + "\n\n" + render_mermaid(trace)
    return render_text(trace) + "\n\n" + render_mermaid(trace, fenced=False)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m tools.taint_trace",
        description="Render one watchdog decision as a taint chain (text + Mermaid). "
                    "Offline; reads one JSON log.")
    ap.add_argument("log", help="a saved decision log (JSON)")
    ap.add_argument("entry", nargs="?", default=None,
                    help="decision id to trace (default: the first blocked decision)")
    ap.add_argument("--format", choices=("text", "markdown", "mermaid"), default="text")
    ap.add_argument("--list", action="store_true", help="list decision ids and exit")
    a = ap.parse_args(argv)

    path = Path(a.log)
    if not path.is_file():
        print(f"{a.log}: not a file", file=sys.stderr)
        return 2
    log = load(path)

    if a.list:
        for d in log.decisions:
            print(f"{d.id}\t{d.decision:8}\t{d.tool} "
                  f"{d.args.get('key', '') or d.args.get('role_name', '')}")
        return 0

    try:
        trace = build_trace(log, a.entry)
    except LookupError as e:
        print(str(e), file=sys.stderr)
        return 1
    print(render(trace, a.format))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
