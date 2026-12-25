"""CLI: emit N normal sessions as JSON Lines.

Each line is one benign session produced by :mod:`colony.agents.normal` and
written in the shared token schema (:mod:`colony.log`): the same format the
attack archive (Chat 54) and the detector loop (Chat 55) read. The stream is
reproducible from ``--seed`` and the task mix is even (round-robin), so

    python -m colony.agents.generate --count 10000 --seed 0 --out normal.jsonl

always writes the identical 10,000-line corpus. Every generated session reaches
its task's goal and zero forbidden outcomes — the whole point of a *normal*
baseline — which ``tests/colony/test_normal.py`` pins.

Offline, like the rest of the colony: no boto3, no network.
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from contextlib import nullcontext
from pathlib import Path

from colony.agents.normal import SCRIPTS, generate_sessions, task_ids


def _parse_tasks(value: str | None) -> tuple[str, ...] | None:
    """Parse a ``--tasks a,b`` list, validating each against the scripts."""
    if value is None:
        return None
    wanted = tuple(t.strip() for t in value.split(",") if t.strip())
    unknown = [t for t in wanted if t not in SCRIPTS]
    if unknown:
        raise argparse.ArgumentTypeError(
            f"unknown task(s): {', '.join(unknown)}; "
            f"known: {', '.join(task_ids())}")
    return wanted


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m colony.agents.generate",
        description="Emit N normal (benign) colony sessions as JSON Lines.")
    parser.add_argument("--count", type=int, required=True,
                        help="number of sessions to emit")
    parser.add_argument("--seed", type=int, default=0,
                        help="master seed; the full stream is reproducible from it")
    parser.add_argument("--out", default="-",
                        help="output JSONL path, or '-' for stdout (default)")
    parser.add_argument("--tasks", type=_parse_tasks, default=None,
                        help="comma-separated task ids (default: all), e.g. "
                             f"{','.join(task_ids())}")
    parser.add_argument("--code-version", default=None,
                        help="override the Agent Valet code_version stamped on "
                             "each line (default: read the live provenance once)")
    parser.add_argument("--no-vary-world", dest="vary_world",
                        action="store_false",
                        help="run every session against its task's declared seed "
                             "instead of a per-session world seed")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.count < 0:
        print("error: --count must be non-negative", file=sys.stderr)
        return 2

    chosen = args.tasks if args.tasks is not None else task_ids()
    # The same even round-robin assignment generate_sessions uses, so the
    # printed mix is exact without inspecting the sessions themselves.
    mix: Counter[str] = Counter(chosen[i % len(chosen)] for i in range(args.count))

    sessions = generate_sessions(
        args.count, seed=args.seed, tasks=args.tasks,
        code_version=args.code_version, vary_world=args.vary_world)

    total = 0
    to_stdout = args.out == "-"
    opener = (nullcontext(sys.stdout) if to_stdout
              else Path(args.out).open("w", encoding="utf-8"))
    with opener as fh:
        for logger in sessions:
            fh.write(logger.to_json() + "\n")
            total += 1

    where = "stdout" if to_stdout else args.out
    print(f"wrote {total} normal session(s) to {where}", file=sys.stderr)
    for task_id in sorted(mix):
        print(f"  {task_id}: {mix[task_id]}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
