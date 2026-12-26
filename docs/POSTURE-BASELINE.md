# AWS posture baseline (the "before" score)

> **TEMPLATE — not yet filled in.** Every `_TBD_` below is filled **after Fiham
> runs Prowler live** against the lab account (`scripts/prowler_baseline.sh`).
> The numbers come only from a real run — do not invent pass/fail counts.
> Record **counts only**: no account IDs, ARNs, resource names, or emails.

This is the Chat 03 baseline that later episodes score against (Chat 45 compares
its compliance pipeline output to the numbers here). It captures the state of
the lab account right after the posture stack (`infra/posture/`) is applied and
before any hardening work.

## Run metadata

| Field | Value |
| --- | --- |
| Date of scan (UTC) | `_TBD_` |
| Prowler version | `_TBD_` (pinned in `scripts/prowler_baseline.sh`) |
| Scanner | Prowler (open source) |
| Region scanned | `_TBD_` |
| Standards enabled | AWS Foundational Security Best Practices (FSBP), CIS AWS Foundations Benchmark |

## Headline counts

Fill from the Prowler run summary (`evidence/prowler-<stamp>/…`):

| Metric | Count |
| --- | --- |
| Total checks run | `_TBD_` |
| PASS | `_TBD_` |
| FAIL | `_TBD_` |
| Manual / not applicable | `_TBD_` |
| Pass rate | `_TBD_`% |

## Pass / fail by severity

| Severity | PASS | FAIL |
| --- | --- | --- |
| Critical | `_TBD_` | `_TBD_` |
| High | `_TBD_` | `_TBD_` |
| Medium | `_TBD_` | `_TBD_` |
| Low | `_TBD_` | `_TBD_` |

## Pass / fail by section (service)

One row per service group Prowler reports (e.g. iam, s3, ec2, kms, cloudtrail,
config). Add or remove rows to match the real output.

| Section | PASS | FAIL |
| --- | --- | --- |
| iam | `_TBD_` | `_TBD_` |
| s3 | `_TBD_` | `_TBD_` |
| ec2 | `_TBD_` | `_TBD_` |
| kms | `_TBD_` | `_TBD_` |
| cloudtrail | `_TBD_` | `_TBD_` |
| config | `_TBD_` | `_TBD_` |
| … | `_TBD_` | `_TBD_` |

## Notes

- `_TBD_` — top failing checks worth tracking into later episodes (describe by
  check title / category only, no resource identifiers).

## How this file is produced

1. `cd infra/posture && terraform apply` (Fiham; creates billable resources).
2. `bash scripts/prowler_baseline.sh` — writes reports to the gitignored
   `evidence/` directory.
3. Read the counts from the Prowler summary and fill the tables above.
4. Commit **this file only** — never the `evidence/` reports.
