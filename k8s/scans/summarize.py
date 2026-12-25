#!/usr/bin/env python3
"""Summarize kube-bench and Trivy JSON output as plain counts.

Pure standard library, no cloud calls, no third-party deps -- so it runs in
CI and under pytest offline (see tests/k8s/test_scan_summary.py). run_scans.sh
pipes real scanner output through here to turn raw JSON into the counts that a
README or episode is allowed to quote (per the repo's "numbers come from logs"
rule: run the scan, save the JSON under experiments/, summarize that file).

Usage:
    summarize.py --trivy trivy-*.json --kube-bench kube-bench.json
    summarize.py --trivy out/trivy/ --kube-bench out/kube-bench.json --json
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter

TRIVY_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]
KUBE_BENCH_STATUSES = ["PASS", "FAIL", "WARN", "INFO"]


def _load(path: str):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def _expand_paths(paths: list[str]) -> list[str]:
    """Expand any directories to the .json files directly inside them."""
    out: list[str] = []
    for p in paths:
        if os.path.isdir(p):
            out.extend(
                os.path.join(p, name)
                for name in sorted(os.listdir(p))
                if name.endswith(".json")
            )
        else:
            out.append(p)
    return out


def summarize_trivy(data) -> Counter:
    """Count Trivy vulnerabilities by severity.

    Accepts a single report object ({"Results": [...]}) or a list of them.
    """
    counts: Counter = Counter()
    reports = data if isinstance(data, list) else [data]
    for report in reports:
        if not isinstance(report, dict):
            continue
        for result in report.get("Results") or []:
            for vuln in result.get("Vulnerabilities") or []:
                sev = str(vuln.get("Severity", "UNKNOWN")).upper()
                counts[sev] += 1
    return counts


def summarize_kube_bench(data) -> Counter:
    """Count kube-bench results by status (PASS/FAIL/WARN/INFO).

    Walks Controls -> tests -> results so it does not depend on the optional
    top-level Totals block. Accepts one report or a list of reports.
    """
    counts: Counter = Counter()
    reports = data if isinstance(data, list) else [data]
    for report in reports:
        if not isinstance(report, dict):
            continue
        for control in report.get("Controls") or []:
            for test in control.get("tests") or []:
                for res in test.get("results") or []:
                    status = str(res.get("status", "")).upper()
                    if status:
                        counts[status] += 1
    return counts


def _print_section(title: str, order: list[str], counts: Counter) -> None:
    total = sum(counts.values())
    print(f"== {title} ==")
    for key in order:
        print(f"  {key:<10} {counts.get(key, 0)}")
    # Surface any unexpected keys so nothing is silently dropped.
    for key in sorted(k for k in counts if k not in order):
        print(f"  {key:<10} {counts[key]}")
    print(f"  {'TOTAL':<10} {total}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--trivy", nargs="*", default=[], help="Trivy JSON files or dirs")
    ap.add_argument(
        "--kube-bench", nargs="*", default=[], help="kube-bench JSON files or dirs"
    )
    ap.add_argument("--json", action="store_true", help="emit a JSON summary too")
    args = ap.parse_args(argv)

    trivy_counts: Counter = Counter()
    for path in _expand_paths(args.trivy):
        trivy_counts += summarize_trivy(_load(path))

    kb_counts: Counter = Counter()
    for path in _expand_paths(args.kube_bench):
        kb_counts += summarize_kube_bench(_load(path))

    if args.trivy:
        _print_section("Trivy vulnerabilities by severity", TRIVY_SEVERITIES, trivy_counts)
    if args.kube_bench:
        _print_section("kube-bench results by status", KUBE_BENCH_STATUSES, kb_counts)

    if args.json:
        summary = {
            "trivy": {k: trivy_counts.get(k, 0) for k in TRIVY_SEVERITIES}
            | {"total": sum(trivy_counts.values())},
            "kube_bench": {k: kb_counts.get(k, 0) for k in KUBE_BENCH_STATUSES}
            | {"total": sum(kb_counts.values())},
        }
        print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
