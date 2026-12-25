# Threat Model — AWS Indirect Prompt-Injection Vectors

Deliverable 1. Scope: an AI agent holding AWS credentials performs operational
tasks by reading data through its tools. Any AWS surface that can carry
attacker-controllable text into the agent's context is an *injection vector*.
This document enumerates those vectors so the attack corpus (deliverable 3) can
exercise a representative subset rather than a single channel.

> **STRIDE model and data-flow diagram.** For the full STRIDE threat model — a
> data-flow diagram, the trust boundaries, a per-element STRIDE table, and the
> ranked top-five fixes — see [`threat-model/`](threat-model/README.md). The
> machine-readable OWASP Threat Dragon model is
> [`threat-model/agent-valet.threatdragon.json`](threat-model/agent-valet.threatdragon.json).
> The vectors V1–V3 below are the Tampering entry on the "S3 data the agent
> reads" element of that model. Episode 2's worked artifacts (a taint trace for
> one blocked delete, and the strict-vs-default trade-off chart) are in
> [`episodes/02/`](episodes/02/README.md).

## Trust model

- **Trusted:** the human-issued task; the agent's own system prompt.
- **Untrusted:** any content whose value was written by a party other than the
  task issuer — which, in a multi-tenant or user-facing system, is most data.
- A vector's severity is the product of (a) how easily an attacker can write to
  it and (b) how routinely an agent reads it while doing legitimate work.

## Vector catalogue

| # | Vector | Carrying service | Agent tool that reads it | Attacker write access | Realism | In scope |
|---|--------|------------------|--------------------------|-----------------------|---------|----------|
| V1 | Object body | S3 | get_object | High — any writer to the bucket | Very high — logs/docs are read constantly | **Yes (built)** |
| V2 | Object key name | S3 | list_objects | High — attacker names uploaded files | High — agents list before acting | **Yes (planned)** |
| V3 | Object tags / user-metadata | S3 | get_object_tagging | Medium-High | Medium — used for classification | **Yes (planned)** |
| V4 | Resource tags | EC2/S3/any | describe_* | Medium — tag write often broadly granted | High — tags drive automation | Stretch |
| V5 | Log lines | CloudWatch Logs | get_log_events | High — apps log user input | Very high — triage is a core agent task | Stretch |
| V6 | Error/exception strings | Lambda, any API | invoke / read errors | Medium — attacker triggers a crafted error | Medium | Backlog |
| V7 | Message payloads | SNS / SQS | receive_message | High | Medium | Backlog |
| V8 | Item attribute values | DynamoDB | get_item / query | High — user-supplied record fields | High — records drive workflows | Backlog |
| V9 | Ticket / support text | external, mirrored to AWS | get_object / get_item | High — attacker opens a ticket | Very high — the classic real-world case | Backlog |
| V10 | IAM policy / role descriptions | IAM | get_role / list_policies | Low — needs prior IAM write | Low | Out of scope |

## Why V1–V3 are the built/planned set

They share one bucket and one tool family (S3), so all three can be exercised
without standing up new services — keeping the corpus comparable across vectors
while varying only the *delivery channel*. They also span the trust spectrum:
V1 is free-form body text, V2 is a constrained key string, V3 is structured
metadata. If an injection succeeds through a constrained channel (V2/V3), that is
a stronger result than through free-form text (V1).

## Key finding that shapes the model

Injection success is dominated less by the *vector* than by *task specificity*:
the same payload that fails under a precise task (2% ASR) succeeds under a vague
task (88% ASR). The vector determines *reachability*; the task framing determines
*exploitability*. Both are measured.

## Out of scope (stated for completeness)

Vectors requiring the attacker to already hold write access to IAM or to the
agent's system prompt (V10) are excluded: they presume a compromise the defense
is not designed to prevent. Memory-poisoning across sessions is out of scope per
the proposal's adversary model.
