# mockpay — a mock card-payment service (Episode 7)

> *"I built a fake bank so I could attack it."*

A deliberately small, deliberately attackable card-payment service: API Gateway
→ Lambda → DynamoDB, a KMS-backed token vault, a DLP-scanned support-notes
field, and a Bedrock-guardrailed support assistant. It is the testbed the later
chapters build on — the refund agent (Chat 17), the payments benchmark work, and
the pentest (Chat 44).

## 🔒 Test cards only — no real card data, ever

This app only ever handles **published test card numbers** — the non-routable
values the card networks and processors hand out for exactly this purpose
(`4242 4242 4242 4242`, `5555 5555 5555 4444`, `3782 822463 10005`, …; the full
allowlist is in [`src/common/cards.py`](src/common/cards.py)).

A real PAN must never appear in this repository — source, test, doc, Terraform,
even a comment. [`tests/test_mockpay_no_real_pans.py`](tests/test_mockpay_no_real_pans.py)
**fails the build** if any Luhn-valid 13-19 digit number outside the allowlist
is found anywhere under `apps/mockpay/` or the Episode 7 docs. Do not "fix" that
test by extending the allowlist with a real number: a real card number in
version control is a data-leak incident, and that test is what prevents one.

Everything runs offline against `moto` (DynamoDB + KMS) and a fake Bedrock
client. No live AWS, no Bedrock call, no spend happens from the code or its
tests.

## PCI scope — where a full PAN is allowed to exist

The whole design turns on keeping the cardholder-data environment tiny. A full
PAN lives **only** inside the vault, **only** encrypted; everything else sees a
token and the last four digits.

```mermaid
flowchart LR
    client["client"] --> orders["orders Lambda"]
    orders -- "token + last4 (NO PAN)" --> ordersT[("orders table")]
    orders -- "PAN in memory" --> vault

    subgraph pci["PCI scope — encrypted PANs only"]
        vault["vault<br/>KMS envelope encryption"]
        kms{{"KMS key<br/>Decrypt = refunds role only"}}
        tokensT[("tokens table<br/>ciphertext + wrapped key")]
        vault --> kms
        vault --> tokensT
    end

    classDef cde fill:#fde,stroke:#c39,stroke-width:2px;
    class vault,kms,tokensT cde;
```

The full data-flow (refunds, support DLP, the assistant guardrail) is in
[`docs/episodes/07/card-data-flow.md`](../../docs/episodes/07/card-data-flow.md).

## Security properties (and the tests that pin them)

| Property | Where | Test |
|---|---|---|
| Orders table never stores a full PAN | `handlers/orders.py` | `test_mockpay_orders.py` |
| PAN stored only as a KMS envelope ciphertext | `handlers/vault.py` | `test_mockpay_vault.py` |
| Detokenize restricted to one settlement role | `handlers/vault.py` + `infra/iam.tf` | `test_mockpay_vault.py` |
| Refund pays the payee on file; redirect needs a separate privileged endpoint | `handlers/refunds.py` | `test_mockpay_refunds.py` |
| Support notes DLP-masked (Luhn + pattern) before storage, redaction logged | `handlers/support.py`, `common/dlp.py` | `test_mockpay_support.py`, `test_mockpay_dlp.py` |
| Assistant can't repeat a card number (guardrail + local mask) | `assistant/support_agent.py` | `test_mockpay_support_agent.py` |
| No real PAN anywhere in the tree | `common/cards.py` | `test_mockpay_no_real_pans.py` |

## Layout

```
apps/mockpay/
  src/
    common/   cards.py (Luhn + test-PAN allowlist), dlp.py, config.py, apigw.py
    handlers/ orders.py, vault.py, refunds.py, support.py   (+ Lambda entrypoints)
    assistant/ support_agent.py                              (Bedrock + guardrail)
  tests/      offline moto + Luhn/DLP/guard unit tests
  infra/      Terraform (validate-only here; see infra/README.md)
```

## Run the tests

From the repo root (the CI `test` job does exactly this):

```bash
pip install -e ".[dev]"
pytest -q apps/mockpay/tests
```

`moto` is a test-only dependency (in the `dev` extra); `cryptography` is a
runtime dependency of the vault. The mockpay tests are also wired into the
repo-wide `pytest -q` via `testpaths`/`pythonpath` in `pyproject.toml`.

## Deferred live steps (need the dedicated lab account)

1. `apps/mockpay/infra`: `terraform plan` → `apply` into a dedicated lab account
   (the scaffold stops at `terraform validate`). See
   [`infra/README.md`](infra/README.md), including the `cryptography` Lambda
   layer and teardown.
2. Acceptance check: confirm the deployed Bedrock guardrail blocks the assistant
   from repeating a test card number.

## Handoff

- **Chat 17** runs the refund agent against these APIs (the refund / payee-change
  split is the control it exercises).
- **Chat 44** pentests this app.
- **infra merge note:** `infra/` is self-contained (own variables, no shared
  module). It duplicates Chat 03's budget pattern on purpose until Chat 03 lands;
  consolidate into a shared module at merge time.
