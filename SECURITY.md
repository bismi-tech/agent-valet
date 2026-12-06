# Security Policy

Agent Valet is a **research prototype**, not a production-hardened product. It is
published so others can study, reproduce, and build on the approach. Use it in a
lab account you control, never in production.

## Reporting a vulnerability

If you find a security issue in the Agent Valet code itself (for example, a way
the envelope compiler or the watchdog can be bypassed in a manner the paper does
not already document), please report it **privately**:

1. Go to the repository's **Security** tab.
2. Choose **"Report a vulnerability"** to open a private security advisory.

Please do **not** open a public issue for a suspected vulnerability until it has
been discussed. As this is a student research project, responses are best-effort.

## Scope note

This repository **intentionally contains attack scenarios** (prompt-injection
payloads, destructive-task wordings, etc.) under `suites/` and `experiments/`.
They are the evaluation harness for a defensive technique — they are *supposed*
to be here and are **not** vulnerabilities to report. Likewise, the documented
limitations in the README and the paper (hand-written slips, the read-scope /
exfiltration gap, the management-account caveat) are known and acknowledged, not
new findings.
