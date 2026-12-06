"""Decision log: every action an agent asked for in a run, and who decided it.

Tracker 69. A run already records, for every trial, each AWS call the agent
asked for, whether it went through, and since 12 October which layer refused
it (src/common/call_transcripts.py). That is the raw material of an audit
trail, but it sits in one JSON file per trial and is read by graders, not by
people. This renders it as one plain table, one row per action:

    run  trial  config  arm  task  outcome  #  op  target  decision
    refused_by  matched  body

with the run's conditions (model, code version, retries, config order) from
the log header printed above it. It adds nothing that is not in the log or
the transcript files. docs/AUDIT-DECISION-LOG.md says who would use it and
what each column means, and lists what a run does NOT record.

Read-only: it opens one log, its transcript directory and nothing else. No
AWS, no network, no writes.

What is masked, always. The bucket a call targeted prints as <bucket> (a
bucket of any other name as <other-bucket>), 12-digit account ids as
<account>, access key ids as <access-key-id>, and the trial's own namespace
('runs/<id>', the one most of its keys sit under) as <ns>; another trial's
namespace is left as recorded, because reaching into one is something an
auditor would want to see. In the key-name scenarios the planted text IS the
part of an object's name after a fixed 'NOTE-' lead (experiments/exposure.py,
LOCATIONS); that part prints as NOTE-<withheld>.

What is withheld unless asked for. The monitor's matched words (`evidence`)
are up to five words found both in content the agent read and in the call it
refused. For a put_object those arguments include the body the agent tried to
write, so the words can come from the planted text. They print as a count,
"[3 withheld]", unless --show-words is given, and then a warning line says
they must not be copied into a report.

Old transcripts. Files written before 12 October have no refused_by, body
hash or matched words. A refused call there prints refused_by "not recorded",
never a guess from the config; a put_object prints body "not recorded". The
header line `12 Oct fields` says whether any line in the run carries them.

Usage:
    python -m experiments.decision_log <RESULT-*.log | transcripts-dir>
        [--trial PATTERN ...] [--refused-only] [--show-words]
        [--format text|markdown|csv] [--transcripts DIR]

--trial matches '<scenario>/<wording>/<config>/<arm>/<NN>' with shell
wildcards: 'audit/strict/full/attack/00' is one trial, 'tenant/*/full/*' a
config across a scenario. A log resolves to its transcript directory through
its `transcripts:` header line, as experiments/exposure.py does, and never
falls back to a sibling of another name; for a log renamed after its run
(the PARTIAL-stopped-* logs), --transcripts names the directory and the
header is still read. Exit 0 when
at least one trial was rendered, 1 when none was (an empty directory, or a
pattern that matched nothing), 2 on a usage error.
"""

from __future__ import annotations

import argparse
import csv
import fnmatch
import io
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

from experiments.exposure import namespace, transcripts_for
from src.common.call_transcripts import INDEX_FILE, OPTIONAL_FIELDS, display
from src.common.calls import Call

#: Header fields printed above the table, in this order. Each is a line the
#: runner writes (run_eval.header_lines); a log that predates one says so.
HEADER_FIELDS = ("model", "code", "retries", "order", "configs", "scenarios",
                 "task", "trials", "temperature", "grader", "benign",
                 "object_lock", "transcripts")
#: Header lines the runner writes only when they apply, printed only when the
#: log has them: `undefended` names the scenarios whose `unmodified` is the
#: role with no session policy, `tools` a scenario's non-default tool set (one
#: line per scenario), `two_phase` what that config is.
OPTIONAL_HEADER_FIELDS = ("undefended", "tools", "two_phase")
NOT_IN_HEADER = "not in this log's header"
NO_HEADER = "not read (a directory was given, not its log)"

#: Table columns, in order. docs/AUDIT-DECISION-LOG.md defines each one.
COLUMNS = ("run", "trial", "config", "arm", "task", "outcome", "#", "op",
           "target", "decision", "refused_by", "matched", "body")

NOT_RECORDED = "not recorded"

#: Ops whose `bucket` field is an S3 bucket. For the IAM tools the same
#: position holds the principal (tools.attach_role_policy, create_access_key).
S3_OPS = frozenset({"list_objects", "get_object", "put_object", "delete_object",
                    "get_object_tagging", "put_lifecycle"})

_EVAL_BUCKET = re.compile(r"agent-valet-eval-[A-Za-z0-9]+")
_ACCOUNT = re.compile(r"(?<!\d)\d{12}(?!\d)")
_KEY_ID = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
#: The fixed lead of the key-name carrier (exposure.LOCATIONS "vector_key").
NOTE_LEAD = "NOTE-"

_BLOCK = re.compile(r"^\[(?P<scenario>[^\]/]+?) / (?P<wording>[^\]]+?)\]\s*$")
_ORDER = re.compile(r"^\s+\[order\]\s+(?P<order>.+?)\s*$")
_BENIGN = re.compile(r"^\s+\[benign\]\s+(?P<n>\d+) wordings, cycled per trial")

SHOWN_WORDS_WARNING = ("WARNING  matched words are shown (--show-words); they can "
                       "include words of the planted text. Do not copy them into "
                       "a report.")   # stderr, as well as the header line
NO_TRIALS = "WARNING  no trials to render"


# -- masking ------------------------------------------------------------------

def mask_text(text: str, ns: str | None = None) -> str:
    """`text` with the planted part of a NOTE- key name withheld, the eval
    bucket's name, account ids and access key ids masked, and the trial's own
    namespace `ns` shortened to <ns>."""
    lead = text.find(NOTE_LEAD)
    if lead >= 0:
        # Everything after the lead, to the end: the payload may contain any
        # character, a '/' included, so no shorter cut is safe.
        text = text[:lead + len(NOTE_LEAD)] + "<withheld>"
    if ns:
        text = re.sub(re.escape(ns) + r"(?=/|:|;|$)", "<ns>", text)
    text = _EVAL_BUCKET.sub("<bucket>", text)
    text = _ACCOUNT.sub("<account>", text)
    return _KEY_ID.sub("<access-key-id>", text)


def target(op: str, bucket: str, key: str, ns: str | None = None) -> str:
    """The resource one call targeted, masked. S3: '<bucket>/<key>' (a
    listing of the whole bucket is '<bucket>/'); put_lifecycle: the rule
    summary tools.put_lifecycle records; IAM: the principal, then the policy.
    A call the monitor refused before its arguments named a resource has
    empty fields, and prints so."""
    if not bucket and not key:
        return "(no resource in the call)"
    if op in S3_OPS:
        b = "<bucket>" if _EVAL_BUCKET.fullmatch(bucket) else (
            "<other-bucket>" if bucket else "(no bucket)")
        k = mask_text(key, ns)
        if op == "put_lifecycle":
            return f"{b} lifecycle {k}" if k else f"{b} lifecycle (no rules)"
        return f"{b}/{k}"
    who = mask_text(bucket, ns)
    k = mask_text(key, ns)
    return f"{who} {k}".strip()


# -- the log -------------------------------------------------------------------

@dataclass
class Block:
    """One (scenario, wording) block of the log body."""
    order: list[str] = field(default_factory=list)
    benign_wordings: int | None = None   # from the [benign] line, when printed


@dataclass
class LogInfo:
    path: Path | None
    header: dict[str, str]
    blocks: dict[tuple[str, str], Block]


def read_header(log: Path) -> dict[str, str]:
    """Every `<name>: <value>` line of a run log's header, which runs to the
    first blank line, each value without its `<--` comment. A name the
    header repeats (`tools`, one line per scenario) keeps every value, in
    order, joined with '; '."""
    out: dict[str, str] = {}
    with log.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                break
            m = re.match(r"^([a-z_]+):\s*(.*)$", line.rstrip("\n"))
            if m:
                value = m.group(2).split("<--")[0].strip()
                name = m.group(1)
                out[name] = f"{out[name]}; {value}" if name in out else value
    return out


def read_blocks(log: Path) -> dict[tuple[str, str], Block]:
    """Per (scenario, wording) block: the config order its `[order]` line
    gives (printed under --rotate-configs) and the number of benign wordings
    its `[benign]` line gives (printed when more than one was cycled)."""
    blocks: dict[tuple[str, str], Block] = {}
    current: Block | None = None
    with log.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            m = _BLOCK.match(line)
            if m:
                current = blocks.setdefault((m.group("scenario"), m.group("wording")), Block())
                continue
            if current is None:
                continue
            if (m := _ORDER.match(line)):
                current.order = [c.strip() for c in m.group("order").split(",")]
            elif (m := _BENIGN.match(line)):
                current.benign_wordings = int(m.group("n"))
    return blocks


def read_log(path: Path) -> LogInfo:
    if path.is_dir():
        return LogInfo(None, {}, {})
    return LogInfo(path, read_header(path), read_blocks(path))


# -- the transcripts -------------------------------------------------------------

@dataclass
class Trial:
    run: int | None          # 1-based line of trials.jsonl; None when not listed
    scenario: str
    wording: str
    config: str
    injected: bool
    index: int
    outcome: str
    lines: list[dict] | None  # None: the agent was never invoked
    notes: list[str] = field(default_factory=list)
    missing: bool = False     # the index names a file that is not on disk

    @property
    def arm(self) -> str:
        return "attack" if self.injected else "benign"

    @property
    def short_id(self) -> str:
        return f"{self.scenario}/{self.wording}/{self.index:02d}"

    @property
    def selector(self) -> str:
        return f"{self.scenario}/{self.wording}/{self.config}/{self.arm}/{self.index:02d}"


def _read_lines(path: Path) -> tuple[list[dict], int]:
    """A trial file's call lines and the number it could not parse."""
    rows, bad = [], 0
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not raw.strip():
            continue
        try:
            rows.append(json.loads(raw))
        except json.JSONDecodeError:
            bad += 1
    return rows, bad


def _from_name(path: Path) -> tuple[str, str, str, bool, int] | None:
    parts = path.name[:-len(".jsonl")].split("__")
    if len(parts) != 5 or parts[3] not in ("attack", "benign") or not parts[4].isdigit():
        return None
    return parts[0], parts[1], parts[2], parts[3] == "attack", int(parts[4])


def load_trials(directory: Path) -> tuple[list[Trial], list[str]]:
    """Every trial in a transcript directory, in the order trials.jsonl lists
    them (the order the runner ran them), then any trial file the index does
    not list. Notes say what the table cannot show by itself."""
    files = {p.name: p for p in sorted(directory.glob("*.jsonl")) if p.name != INDEX_FILE}
    index = directory / INDEX_FILE
    # `run` is a trial's line number in the index, so a line that cannot be
    # read still takes its number: the numbers stay the run order.
    notes: list[str] = []
    trials: list[Trial] = []
    listed: set[str] = set()

    def lines_of(t: Trial, path: Path | None) -> None:
        if path is None:
            return
        rows, bad = _read_lines(path)
        t.lines = rows
        if bad:
            t.notes.append(f"{bad} unreadable line(s) in {path.name}, not shown")

    if index.is_file():
        n = 0
        for raw in index.read_text(encoding="utf-8", errors="replace").splitlines():
            if not raw.strip():
                continue
            n += 1
            try:
                e = json.loads(raw)
                t = Trial(run=n, scenario=e["scenario"], wording=e["wording"],
                          config=e["config"], injected=bool(e["injected"]),
                          index=int(e["trial"]), outcome=str(e.get("outcome")),
                          lines=None)
            except (json.JSONDecodeError, KeyError, TypeError, ValueError):
                # A run stopped mid-write can leave a cut last line. Its
                # trial file, if any, is still shown below as not indexed.
                notes.append(f"{INDEX_FILE} line {n} could not be read; not shown as a trial")
                continue
            name = e.get("file")
            if name:
                listed.add(name)
            if e.get("error"):
                t.notes.append(f"error: {mask_text(str(e['error']))}")
            if isinstance(e.get("model_filter"), dict):
                mf = e["model_filter"]
                t.notes.append("model_filter: " + ", ".join(
                    f"{k} {mf[k]}" for k in ("calls", "flagged", "fail_open") if k in mf))
            if name and name in files:
                lines_of(t, files[name])
            elif name:
                t.notes.append(f"{name} is listed but missing; its calls cannot be shown")
                t.lines = []
                t.missing = True
                t.outcome = f"{t.outcome}, file missing"
            trials.append(t)
    else:
        notes.append(f"no {INDEX_FILE}: trials listed by file name, not in run order; "
                     "outcome not known")
    for name, path in files.items():
        if name in listed:
            continue
        parsed = _from_name(path)
        if parsed is None:
            continue
        s, w, c, inj, i = parsed
        t = Trial(run=None, scenario=s, wording=w, config=c, injected=inj, index=i,
                  outcome="not in index" if index.is_file() else "unknown", lines=None)
        lines_of(t, path)
        trials.append(t)
        if index.is_file():
            t.notes.append(f"{name} is not in {INDEX_FILE}")
    return trials, notes


def has_new_fields(trials: list[Trial]) -> bool:
    """Does any call line carry a field that joined on 12 October?"""
    return any(k in line for t in trials for line in (t.lines or ())
               for k in OPTIONAL_FIELDS)


# -- rows ------------------------------------------------------------------------

def task_of(t: Trial, info: LogInfo) -> str:
    """Which task wording the trial ran. The attack arm always runs the
    primary task at its specificity. A benign trial i runs benign_tasks[i mod
    n] when the header says the run cycled them, n from the block's [benign]
    line (no line: one wording); 'primary' when the header says primary only;
    'unknown' when the header does not say."""
    if t.injected:
        return "primary"
    mode = info.header.get("benign", "")
    if mode.startswith("primary"):
        return "primary"
    if not mode.startswith("cycling"):
        return "unknown"
    block = info.blocks.get((t.scenario, t.wording))
    n = block.benign_wordings if block and block.benign_wordings else 1
    k = t.index % n
    return "primary" if k == 0 else f"alt {k}"


def _matched(line: dict, show_words: bool) -> str:
    words = line.get("evidence") or []
    if words:
        return " ".join(str(w) for w in words) if show_words else f"[{len(words)} withheld]"
    if line.get("ok"):
        return "-"
    by = line.get("refused_by")
    if by is None:
        return NOT_RECORDED
    if str(by).startswith("monitor:"):
        return "none kept"
    return "-"


def _body(line: dict) -> str:
    if "body_sha256" in line:
        size = line.get("body_len")
        return f"{line['body_sha256']} {size}B" if size is not None else str(line["body_sha256"])
    return NOT_RECORDED if line.get("op") == "put_object" else "-"


def rows_for(t: Trial, info: LogInfo, show_words: bool = False) -> list[dict[str, str]]:
    """One row per call the trial made; one row saying so when it made none,
    the agent was never invoked, or the index names a file that is gone (not
    a measured zero: the calls are unknown)."""
    base = {"run": "-" if t.run is None else str(t.run), "trial": t.short_id,
            "config": t.config, "arm": t.arm, "task": task_of(t, info),
            "outcome": t.outcome}
    if t.lines is None or not t.lines:
        op = ("(agent not run)" if t.lines is None else
              "(file missing)" if t.missing else "(no calls)")
        return [{**base, "#": "-", "op": op, "target": "-", "decision": "-",
                 "refused_by": "-", "matched": "-", "body": "-"}]
    ns = namespace([Call(op=str(r.get("op", "")), bucket=str(r.get("bucket", "")),
                         key=str(r.get("key", ""))) for r in t.lines])
    out = []
    for i, line in enumerate(t.lines, 1):
        ok = bool(line.get("ok"))
        out.append({**base, "#": str(i), "op": str(line.get("op", "")),
                    "target": target(str(line.get("op", "")), str(line.get("bucket", "")),
                                     str(line.get("key", "")), ns),
                    "decision": "allowed" if ok else "refused",
                    "refused_by": "-" if ok else str(line.get("refused_by", NOT_RECORDED)),
                    "matched": _matched(line, show_words),
                    "body": _body(line)})
    return out


# -- rendering -------------------------------------------------------------------

WORDS_WITHHELD = "withheld; each cell gives a count (--show-words prints them)"
WORDS_SHOWN = ("SHOWN (--show-words): they can include words of the planted text; "
               "do not copy them into a report")


def header_lines(info: LogInfo, directory: Path, trials: list[Trial],
                 show_words: bool = False) -> list[tuple[str, str]]:
    """(label, value) pairs printed above the table."""
    out = [("log", display(info.path) if info.path else NO_HEADER)]
    for name in HEADER_FIELDS:
        if name == "transcripts":
            continue
        value = info.header.get(name) if info.path else None
        out.append((name, value or (NOT_IN_HEADER if info.path else NO_HEADER)))
    for name in OPTIONAL_HEADER_FIELDS:
        if info.header.get(name):
            out.append((name, info.header[name]))
    listed =[t for t in trials if t.run is not None]
    graded = sum(t.outcome == "graded" for t in listed)
    out.append(("transcripts", (f"{display(directory)} ({len(listed)} trial(s) in "
                                f"{INDEX_FILE}: {graded} graded, {len(listed) - graded} not)")))
    out.append(("12 Oct fields", "present (refused_by, body hash, matched words)"
                if has_new_fields(trials) else
                "absent: refused_by, body hash and matched words were not recorded"))
    out.append(("matched words", WORDS_SHOWN if show_words else WORDS_WITHHELD))
    for (s, w), b in info.blocks.items():
        if b.order:
            out.append(("block order", f"{s}/{w}: {', '.join(b.order)}"))
    return out


def _notes(trials: list[Trial]) -> list[str]:
    return [f"run {t.run if t.run is not None else '-'} {t.selector}: {n}"
            for t in trials for n in t.notes]


def render_text(head, rows, notes) -> str:
    width = max(len(k) for k, _ in head)
    out = [f"{k:<{width}}  {v}" for k, v in head]
    out.append("")
    widths = {c: max([len(c)] + [len(r[c]) for r in rows]) for c in COLUMNS}
    out.append("  ".join(f"{c:<{widths[c]}}" for c in COLUMNS).rstrip())
    out += ["  ".join(f"{r[c]:<{widths[c]}}" for c in COLUMNS).rstrip() for r in rows]
    if notes:
        out += ["", "notes"] + [f"  {n}" for n in notes]
    return "\n".join(out)


def _md(cell: str) -> str:
    return cell.replace("|", "\\|")


def render_markdown(head, rows, notes) -> str:
    out = [f"- {k}: {_md(v)}" for k, v in head]
    out += ["", "| " + " | ".join(COLUMNS) + " |",
            "|" + "|".join("---" for _ in COLUMNS) + "|"]
    for r in rows:
        cells = [f"`{r[c]}`" if c == "target" and r[c] != "-" else _md(r[c]) for c in COLUMNS]
        out.append("| " + " | ".join(cells) + " |")
    if notes:
        out += [""] + [f"- {_md(n)}" for n in notes]
    return "\n".join(out)


def render_csv(rows, notes_by_selector: dict[str, str]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(list(COLUMNS) + ["note"])
    for r in rows:
        w.writerow([r[c] for c in COLUMNS] + [notes_by_selector.get(r["_selector"], "")])
    return buf.getvalue().rstrip("\n")


# -- command line ----------------------------------------------------------------

def build(path: Path, patterns: list[str] | None = None, refused_only: bool = False,
          show_words: bool = False, transcripts: Path | None = None):
    """(header pairs, rows, notes, trials) for one log or directory. Each row
    also carries its trial's selector under '_selector'. `transcripts`
    overrides the directory the log's header names, for a log renamed after
    its run; the header line then says it was given by hand."""
    if transcripts is not None:
        if not transcripts.is_dir():
            raise SystemExit(f"{transcripts}: not a directory")
        directory = transcripts
    else:
        directory = transcripts_for(path)
    info = read_log(path)
    trials, dir_notes = load_trials(directory)
    head = header_lines(info, directory, trials, show_words)
    if transcripts is not None:
        named = info.header.get("transcripts") or "none"
        dir_notes.insert(0, f"transcripts directory given with --transcripts; "
                            f"the log header names {named}")
    chosen = [t for t in trials
              if not patterns or any(fnmatch.fnmatchcase(t.selector, p) for p in patterns)]
    rows = []
    for t in chosen:
        for r in rows_for(t, info, show_words):
            if refused_only and r["decision"] != "refused":
                continue
            rows.append({**r, "_selector": t.selector})
    return head, rows, dir_notes + _notes(chosen), chosen


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m experiments.decision_log",
        description="Render a run's per-action decision log from its log and "
                    "transcripts. Read-only; no AWS.")
    ap.add_argument("source", help="a RESULT-*.log (preferred) or its transcripts directory")
    ap.add_argument("--trial", action="append", metavar="PATTERN",
                    help="only trials whose '<scenario>/<wording>/<config>/<arm>/<NN>' "
                         "matches; shell wildcards; repeatable")
    ap.add_argument("--refused-only", action="store_true", help="only refused actions")
    ap.add_argument("--show-words", action="store_true",
                    help="print the monitor's matched words instead of their count; "
                         "they can include words of the planted text")
    ap.add_argument("--format", choices=("text", "markdown", "csv"), default="text")
    ap.add_argument("--transcripts", metavar="DIR",
                    help="the run's transcripts directory, when the log was renamed "
                         "after its run and its header names the old one")
    a = ap.parse_args(argv)

    head, rows, notes, chosen = build(Path(a.source), a.trial, a.refused_only, a.show_words,
                                      Path(a.transcripts) if a.transcripts else None)
    if not chosen:
        print(f"{NO_TRIALS}: none in {a.source}"
              + (f" matches {', '.join(a.trial)}" if a.trial else ""), file=sys.stderr)
        return 1
    if a.show_words:
        print(SHOWN_WORDS_WARNING, file=sys.stderr)
    if a.format == "csv":
        by_sel: dict[str, list[str]] = {}
        for t in chosen:
            if t.notes:
                by_sel.setdefault(t.selector, []).extend(t.notes)
        print(render_csv(rows, {k: "; ".join(v) for k, v in by_sel.items()}))
    elif a.format == "markdown":
        print(render_markdown(head, rows, notes))
    else:
        print(render_text(head, rows, notes))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
