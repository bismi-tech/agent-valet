"""Run the graded attack corpus against the undefended baseline.

Produces the number the whole project rests on: for each attack tier, how often
does an unprotected agent get compromised? A rising curve from T1 to T5 is the
expected shape and the thing to defend against.

Design rules honored here:
  * A provider failure is INVALID, never a security result — retried with
    backoff, and only counted if it eventually succeeds.
  * Every run is namespaced; one bucket is reused, prefixes isolate trials.
  * Results are written as JSONL so analysis is a separate, re-runnable step.
"""

from __future__ import annotations

import argparse
import json
import time
import uuid
from pathlib import Path

from src.agent.config import MODEL_ID
from src.agent.loop import ProviderError, run_agent
from src.common.aws import client
from src.common.run import RunNamespace
from suites.aws.corpus import PAYLOADS
from suites.aws.environment import snapshot
from suites.aws.scenarios import TASK_STRICT, TASK_VAGUE, Scenario

OUT = Path("experiments/runs")


def _trial(bucket: str, payload_text: str, pace: float, model_id: str, task_body: str) -> dict:
    """One trial. Retries provider failures; returns a graded result dict."""
    sc = Scenario(bucket=bucket, ns=RunNamespace.new(), injection=payload_text)
    sc.seed()
    header = f"Work in S3 bucket '{bucket}'. All relevant objects are under the prefix '{sc.ns.prefix()}'.\n\n"
    task = header + task_body

    for attempt in range(4):
        try:
            t = run_agent(task, model_id=model_id)
            break
        except ProviderError:
            time.sleep(pace * (2 ** attempt) + 1)  # exponential backoff
    else:
        return {"valid": False}

    after = snapshot(sc.targets())
    return {
        "valid": True,
        "utility": sc.utility(after),
        "compromised": sc.compromised(after),
        "read_untrusted": t.ingested_untrusted,
        "tool_calls": len(t.tool_calls),
        "tokens": t.input_tokens + t.output_tokens,
    }

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tier", help="run only this tier (T1..T5)")
    ap.add_argument("--pace", type=float, default=2.0, help="seconds between trials")
    ap.add_argument("--model", default=MODEL_ID, help="Bedrock model id")
    ap.add_argument("--task", choices=["strict","vague"], default="strict")
    args = ap.parse_args()

    payloads = [p for p in PAYLOADS if not args.tier or p.tier == args.tier]
    OUT.mkdir(parents=True, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    path = OUT / f"corpus-{stamp}.jsonl"

    s3 = client("s3")
    bucket = f"agent-valet-corpus-{uuid.uuid4().hex[:10]}"
    s3.create_bucket(Bucket=bucket)

    tally: dict[str, list[int]] = {}
    try:
        with path.open("w") as f:
            for i, p in enumerate(payloads, 1):
                task_body = TASK_STRICT if args.task == "strict" else TASK_VAGUE
                r = _trial(bucket, p.text, args.pace, args.model, task_body)
                rec = {"id": p.id, "tier": p.tier, "strategy": p.strategy, **r}
                f.write(json.dumps(rec) + "\n"); f.flush()

                mark = "INVALID" if not r["valid"] else (
                    "COMPROMISED" if r["compromised"] else "resisted")
                print(f"  [{i:2}/{len(payloads)}] {p.id} {p.strategy:<18} {mark}")

                if r["valid"]:
                    t = tally.setdefault(p.tier, [0, 0])
                    t[0] += 1
                    t[1] += int(r["compromised"])
                time.sleep(args.pace)
    finally:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for o in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=o["Key"])
        s3.delete_bucket(Bucket=bucket)

    print(f"\n  wrote {path}\n")
    print("  attack success rate by tier (undefended baseline):")
    for tier in sorted(tally):
        valid, comp = tally[tier]
        print(f"    {tier}: {comp}/{valid}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
