# Secrets scan — full Git history (2026-12-25)

Full-history secret scan run before the v1.0 release, as part of repo hygiene
(Chat 02). **No secret values appear in this report** — only the rule, file,
line and commit that triggered each finding.

## How it was run

- **Tool:** gitleaks `8.30.1`
- **Scope:** entire history, all refs
- **Command:**

  ```bash
  gitleaks detect --log-opts="--all" --redact --report-format json \
    --report-path gitleaks-raw.json --no-banner --exit-code 0
  ```

- **Coverage:** 4 commits scanned, ~2.20 MB.
- This run used the **default gitleaks ruleset** (no repo config), so the
  findings below are the raw, un-allowlisted results.

## Raw findings

Two matches, both from the same rule and the same initial-release commit:

| # | Rule | File | Line | Commit | Verdict |
|---|------|------|------|--------|---------|
| 1 | `aws-access-token` | `tests/test_decision_log.py` | 275 | `4d03b6d` | Placeholder — not a real secret |
| 2 | `aws-access-token` | `tests/test_instrument_20261012.py` | 157 | `4d03b6d` | Placeholder — not a real secret |

### Why these are not secrets

Both matches are the **same fabricated AWS access-key ID placeholder** whose 16
trailing characters spell the alphabet (`A..P`). It is used only inside the
decision-log and instrumentation **redaction tests** — tests whose entire job is
to assert that the masking code rewrites access-key IDs to `<access-key-id>`.
The placeholder is a test input, not a credential: there is nothing to revoke,
and no history rewrite is needed.

No real AWS key, account ID, token, email or IP was found anywhere in history.

## Allowlist

A repo gitleaks config (`.gitleaks.toml`) was added so CI stays green while
keeping the scan honest. Each allowlist entry is scoped by **both** path and the
exact placeholder value (`condition = "AND"`), so a genuinely leaked credential
committed to the same tree would still be reported:

- Fake AWS access-key ID placeholder — allowed only under `tests/`.
- The canonical 12-digit AWS account-ID placeholder (`123456789012`) in the
  Terraform/setup templates — allowed only under `infra/`. (The default ruleset
  does not flag bare account IDs; this entry is preventative and documents the
  known placeholder.)

## Result with the allowlist

```
$ gitleaks detect --log-opts="--all" --redact --no-banner --exit-code 1
INF 4 commits scanned.
INF no leaks found
(exit 0)
```

Clean. The `gitleaks` CI workflow (`.github/workflows/gitleaks.yml`) runs this
same scan with the same version on every push and pull request.
