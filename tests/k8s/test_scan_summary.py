"""Offline tests for k8s/scans/summarize.py (stdlib only).

Feeds small, representative Trivy and kube-bench JSON documents through the
summarizer and asserts the counts. No scanners, no cluster, no network.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]

spec = importlib.util.spec_from_file_location(
    "summarize", REPO_ROOT / "k8s" / "scans" / "summarize.py"
)
summarize = importlib.util.module_from_spec(spec)
spec.loader.exec_module(summarize)


TRIVY_REPORT = {
    "ArtifactName": "busybox:1.36",
    "Results": [
        {
            "Target": "busybox:1.36 (debian 12)",
            "Vulnerabilities": [
                {"VulnerabilityID": "CVE-1", "Severity": "HIGH"},
                {"VulnerabilityID": "CVE-2", "Severity": "high"},  # case-insensitive
                {"VulnerabilityID": "CVE-3", "Severity": "CRITICAL"},
                {"VulnerabilityID": "CVE-4", "Severity": "LOW"},
            ],
        },
        {"Target": "no-vulns-here"},  # missing Vulnerabilities is fine
    ],
}

KUBE_BENCH_REPORT = {
    "Controls": [
        {
            "tests": [
                {
                    "results": [
                        {"test_number": "1.1.1", "status": "PASS"},
                        {"test_number": "1.1.2", "status": "FAIL"},
                        {"test_number": "1.1.3", "status": "WARN"},
                    ]
                },
                {"results": [{"test_number": "1.2.1", "status": "pass"}]},
            ]
        }
    ]
}


def test_trivy_severity_counts():
    counts = summarize.summarize_trivy(TRIVY_REPORT)
    assert counts["HIGH"] == 2
    assert counts["CRITICAL"] == 1
    assert counts["LOW"] == 1
    assert sum(counts.values()) == 4


def test_trivy_accepts_list_of_reports():
    counts = summarize.summarize_trivy([TRIVY_REPORT, TRIVY_REPORT])
    assert counts["HIGH"] == 4
    assert sum(counts.values()) == 8


def test_kube_bench_status_counts():
    counts = summarize.summarize_kube_bench(KUBE_BENCH_REPORT)
    assert counts["PASS"] == 2
    assert counts["FAIL"] == 1
    assert counts["WARN"] == 1
    assert sum(counts.values()) == 4


def test_empty_inputs_are_zero():
    assert sum(summarize.summarize_trivy({}).values()) == 0
    assert sum(summarize.summarize_kube_bench({}).values()) == 0


def test_main_runs_on_files(tmp_path, capsys):
    import json

    trivy_file = tmp_path / "trivy.json"
    kb_file = tmp_path / "kb.json"
    trivy_file.write_text(json.dumps(TRIVY_REPORT), encoding="utf-8")
    kb_file.write_text(json.dumps(KUBE_BENCH_REPORT), encoding="utf-8")

    rc = summarize.main(
        ["--trivy", str(trivy_file), "--kube-bench", str(kb_file), "--json"]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "Trivy vulnerabilities by severity" in out
    assert "kube-bench results by status" in out
    # The emitted JSON summary should carry the same totals.
    payload = json.loads(out[out.index("{") :])
    assert payload["trivy"]["total"] == 4
    assert payload["kube_bench"]["total"] == 4
