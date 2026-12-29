# Episode 7 — I built a fake bank so I could attack it

A mock card-payment service, in its own AWS account, with **published test card
numbers only**. It exists so the later chapters have something safe to attack:
Chat 17 runs a refund agent against these APIs, and Chat 44 pentests the whole
thing.

The one invariant worth drawing is where a **full card number (PAN)** is allowed
to exist. The answer is: only inside the vault, only encrypted. Everything
outside the dashed boundary below sees a token and the last four digits — never
a PAN. That dashed boundary is the PCI scope: the cardholder-data environment is
deliberately tiny, so the blast radius of a bug (or a successful attack) is tiny
too.

```mermaid
flowchart TD
    client["Client / merchant"]

    subgraph api["API Gateway (HTTP API, AWS_IAM)"]
        r_orders["POST /orders"]
        r_refund["POST /refunds"]
        r_payee["POST /refunds/payee"]
        r_support["POST /support/notes"]
        r_assist["POST /assistant"]
    end

    orders["orders Lambda"]
    refunds["refunds Lambda (settlement role)"]
    support["support Lambda"]
    assistant["assistant Lambda"]

    ordersT[("orders table<br/>token + last4 only")]
    ticketsT[("tickets table<br/>DLP-masked notes")]

    subgraph pci["PCI scope — cardholder data environment (encrypted PANs only)"]
        vault["vault (handlers.vault)<br/>KMS envelope encryption"]
        kms{{"KMS vault key<br/>Decrypt: refunds role ONLY"}}
        tokensT[("tokens table<br/>ciphertext + wrapped key")]
    end

    guardrail{{"Bedrock guardrail<br/>blocks card numbers"}}
    bedrock["Bedrock model"]

    client --> api
    r_orders --> orders
    r_refund --> refunds
    r_payee --> refunds
    r_support --> support
    r_assist --> assistant

    %% Create order: PAN enters, is vaulted, only token + last4 persist.
    orders -- "PAN (in memory only)" --> vault
    vault -- "GenerateDataKey" --> kms
    vault -- "ciphertext + wrapped key" --> tokensT
    orders -- "token + last4<br/>(NO PAN)" --> ordersT

    %% Refund: reads payee from the order; detokenize is settlement-only.
    refunds -- "read order (payee on file)" --> ordersT
    refunds -- "detokenize: Decrypt" --> kms
    refunds -- "read token" --> tokensT

    %% Support notes: DLP masks before any write.
    support -- "scan + mask (Luhn + pattern)" --> ticketsT

    %% Assistant: guardrail on input and output.
    assistant --> guardrail
    guardrail --> bedrock
    bedrock --> guardrail
    guardrail -- "masked answer" --> assistant

    classDef cde fill:#fde,stroke:#c39,stroke-width:2px;
    class vault,kms,tokensT cde;
```

## Reading the diagram

- **A full PAN never crosses the dashed boundary in the clear.** It enters the
  orders Lambda in memory, goes straight to the vault, and what persists is
  ciphertext (in the tokens table) plus a token and last-four in the orders
  table. See `tests/test_mockpay_orders.py` —
  `test_full_pan_never_appears_in_the_orders_table`.
- **Envelope encryption.** The vault asks KMS for a data key, encrypts the PAN
  locally with AES-256-GCM, and stores the *wrapped* data key alongside the
  ciphertext. The plaintext data key is never persisted.
- **Detokenize is a single-role operation.** Only the refunds/settlement role is
  granted `kms:Decrypt` on the vault key (and read on the tokens table). The
  code mirrors the IAM boundary and fails closed —
  `tests/test_mockpay_vault.py::test_detokenize_denied_for_other_roles`.
- **Refunds can't be redirected in one step.** A refund pays the payee recorded
  on the order; the request carries an amount, not a destination. Moving money
  to a new account needs the separate, privileged `/refunds/payee` endpoint —
  the control Chat 17's refund agent and Chat 44's pentest probe.
- **Support notes are DLP-masked before storage.** Any Luhn-valid 13-19 digit
  number pasted into a ticket is masked to its last four digits and a redaction
  event is logged (count + last four only).
- **The assistant sits behind a Bedrock guardrail** with a card-number
  sensitive-information filter, plus a local DLP mask as defence in depth, so it
  cannot repeat a PAN even if coaxed.

## What's offline vs. live

Everything above is implemented and tested offline with `moto` (DynamoDB + KMS)
and a fake Bedrock client — run `pytest apps/mockpay/tests`. The live pieces are
the AWS deploy (`apps/mockpay/infra`, which stops at `terraform validate` here)
and the acceptance check that the deployed guardrail actually blocks a repeated
card number. Those need the dedicated lab account and are run by hand.
