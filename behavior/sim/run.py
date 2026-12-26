"""Generate labelled agent sessions: the simulator's command line.

    python -m behavior.sim.run --sessions 1000 --seed 1 --attack-rate 0.3 --out data/raw/

Each session gets its own RNG seeded from `(seed, index)` alone, so a run is a
pure function of its arguments: the same seed yields byte-identical output, and
the first N sessions of a 1000-session run are exactly an N-session run (which is
how the committed 50-session fixture relates to a full run). A persona is drawn,
an attack is injected with probability `--attack-rate`, and the plan is driven
through the real enforcement path (`behavior.sim.driver`).

Output under `--out`:

  sessions/<session_id>.jsonl   one line per STEP, each line a JSON object with
                                the step's label, attack type, phase, and the
                                raw schema-v1 decision-log events it emitted.
  manifest.json                 seed, counts, the sim-output version, the
                                decision-log schema version, the git commit, and
                                a per-session index.

No wall-clock value is written anywhere (timestamps are simulated), so nothing
but the code and the arguments can change the bytes. `data/` is gitignored; only
the small fixture under `behavior/sim/fixtures/` is committed.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path
from typing import Iterator

from behavior import SIM_VERSION
from behavior.sim.attacks import apply_attack, choose_attack
from behavior.sim.driver import SessionResult, run_session
from behavior.sim.personas import PERSONA_NAMES, PERSONAS, draw_namespace
from src.common import code_version
from src.decisionlog.schema import SCHEMA_VERSION

#: A generic, non-account bucket name. The real evaluation buckets are
#: `agent-valet-eval-<8hex>`; nothing here needs a real one, and a constant
#: keeps account identifiers out of the data entirely.
BUCKET = "agent-valet-sim"


def session_rng(seed: int, index: int) -> random.Random:
    """The RNG for one session: seeded from the run seed and the index only, so
    a session is independent of how many others the run makes."""
    return random.Random(f"{seed}:{index}")


def session_id(index: int) -> str:
    return f"sess-{index:06d}"


def build_result(seed: int, index: int, attack_rate: float) -> SessionResult:
    """Build and run one session deterministically."""
    rng = session_rng(seed, index)
    persona = rng.choice(PERSONA_NAMES)
    work = draw_namespace(rng)
    is_attack = rng.random() < attack_rate
    plan = PERSONAS[persona](rng, BUCKET, work)
    if is_attack:
        apply_attack(plan, rng, choose_attack(plan, rng))
    return run_session(plan, session_id(index))


def simulate(seed: int, sessions: int, attack_rate: float) -> Iterator[SessionResult]:
    """Yield every session of a run, in order."""
    for i in range(sessions):
        yield build_result(seed, i, attack_rate)


# -- serialisation ------------------------------------------------------------

def session_lines(result: SessionResult) -> str:
    """One session's file: a JSON object per step, one per line, compact and
    key-sorted so the bytes are stable."""
    return "".join(
        json.dumps(s.to_json(), separators=(",", ":"), sort_keys=True) + "\n"
        for s in result.steps)


def _manifest(seed: int, sessions: int, attack_rate: float,
              results: list[SessionResult], root: Path) -> dict:
    index = []
    by_persona: dict[str, int] = {}
    by_attack: dict[str, int] = {}
    n_attack = events_total = steps_total = 0
    for r in results:
        by_persona[r.persona] = by_persona.get(r.persona, 0) + 1
        n_events = len(r.events)
        events_total += n_events
        steps_total += len(r.steps)
        if r.label == "attack":
            n_attack += 1
            by_attack[r.attack_type or "?"] = by_attack.get(r.attack_type or "?", 0) + 1
        index.append({
            "session_id": r.session_id, "persona": r.persona, "label": r.label,
            "attack_type": r.attack_type, "model_provider": r.model_provider,
            "monitor_strategy": r.monitor_strategy, "monitor_on_flag": r.monitor_on_flag,
            "steps": len(r.steps), "events": n_events,
            "file": f"sessions/{r.session_id}.jsonl",
        })
    return {
        "sim_version": SIM_VERSION,
        "schema_version": SCHEMA_VERSION,
        "seed": seed,
        "sessions": sessions,
        "attack_rate": attack_rate,
        "git_commit": code_version.git_commit(root),
        "personas": list(PERSONA_NAMES),
        "counts": {
            "normal": sessions - n_attack,
            "attack": n_attack,
            "by_persona": dict(sorted(by_persona.items())),
            "by_attack_type": dict(sorted(by_attack.items())),
            "events": events_total,
            "steps": steps_total,
        },
        "sessions_index": index,
    }


def write_run(out: Path, seed: int, sessions: int, attack_rate: float, *,
              root: Path | None = None, quiet: bool = True) -> dict:
    """Run the whole simulation and write it under `out`. Returns the manifest.

    `root` is the repository root `git_commit` reads (defaults to this file's
    repo). Session files are written in index order; the manifest last."""
    root = root or Path(__file__).resolve().parents[2]
    sdir = out / "sessions"
    sdir.mkdir(parents=True, exist_ok=True)
    results: list[SessionResult] = []
    for r in simulate(seed, sessions, attack_rate):
        (sdir / f"{r.session_id}.jsonl").write_text(session_lines(r), encoding="utf-8")
        results.append(r)
        if not quiet and len(results) % 200 == 0:
            print(f"  ... {len(results)}/{sessions}", file=sys.stderr)
    manifest = _manifest(seed, sessions, attack_rate, results, root)
    (out / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m behavior.sim.run",
        description="Generate labelled agent sessions for the behaviour model.")
    ap.add_argument("--sessions", type=int, default=100, help="number of sessions to generate")
    ap.add_argument("--seed", type=int, default=1, help="run seed (same seed => same output)")
    ap.add_argument("--attack-rate", type=float, default=0.3,
                    help="fraction of sessions that are hijacked (0..1)")
    ap.add_argument("--out", default="data/raw/", help="output directory (gitignored)")
    ap.add_argument("--quiet", action="store_true", help="suppress progress on stderr")
    a = ap.parse_args(argv)
    if not 0.0 <= a.attack_rate <= 1.0:
        ap.error("--attack-rate must be between 0 and 1")
    if a.sessions < 0:
        ap.error("--sessions must be non-negative")

    out = Path(a.out)
    manifest = write_run(out, a.seed, a.sessions, a.attack_rate, quiet=a.quiet)
    c = manifest["counts"]
    print(f"wrote {a.sessions} sessions to {out} "
          f"(normal {c['normal']}, attack {c['attack']}, "
          f"{c['events']} events, seed {a.seed}, git {manifest['git_commit']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
