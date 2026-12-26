"""Export the decision-log schema as JSON Schema (offline, deterministic).

`src/decisionlog/schema.py` is the source of truth; `docs/decision-log-schema.json`
is a generated artifact. This module writes that file from the pydantic model so
the two never drift, and `--check` verifies they are in sync (used by the test
and safe to run in CI with no credentials and no network).

Usage, from the repository root:

    python -m tools.export_decision_schema                 # write the file
    python -m tools.export_decision_schema --check         # exit 1 if stale
    python -m tools.export_decision_schema --stdout        # print, write nothing
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from src.decisionlog.schema import SCHEMA_VERSION, DecisionEvent

#: Where the exported schema lives, relative to the repository root.
OUTPUT = Path("docs/decision-log-schema.json")


def build_schema() -> dict:
    """The JSON Schema for one decision-log event, with a stable id and title.

    Generated from `DecisionEvent`; the only additions are the `$schema`, `$id`
    and top-level `title`/`description`, which pydantic does not set and which a
    consumer (the SIEM shipper, chat 24) keys on.
    """
    schema = DecisionEvent.model_json_schema()
    ordered = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://github.com/bismi-tech/agent-valet/docs/decision-log-schema.json",
        "title": f"Agent Valet decision-log event (schema v{SCHEMA_VERSION})",
        "description": ("One JSON object per authorization decision, written by every "
                        "Agent Valet layer. Generated from src/decisionlog/schema.py; "
                        "do not edit by hand -- run tools.export_decision_schema."),
    }
    ordered.update(schema)
    return ordered


def render() -> str:
    """The schema as the file on disk holds it: sorted keys, 2-space indent,
    one trailing newline, so a diff is minimal and `--check` is exact."""
    return json.dumps(build_schema(), indent=2, sort_keys=True) + "\n"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m tools.export_decision_schema",
                                 description="Export the decision-log JSON Schema.")
    ap.add_argument("--check", action="store_true",
                    help="exit 1 if the file on disk differs from the model")
    ap.add_argument("--stdout", action="store_true", help="print the schema; write nothing")
    ap.add_argument("-o", "--output", default=str(OUTPUT), help="output path")
    a = ap.parse_args(argv)

    text = render()
    if a.stdout:
        sys.stdout.write(text)
        return 0
    path = Path(a.output)
    if a.check:
        current = path.read_text(encoding="utf-8") if path.exists() else ""
        if current != text:
            print(f"{path} is out of date; run `python -m tools.export_decision_schema`",
                  file=sys.stderr)
            return 1
        print(f"{path} is up to date")
        return 0
    path.write_text(text, encoding="utf-8")
    print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
