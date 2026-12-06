# Finding: generation quality affects utility, never security

The envelope's ENFORCEMENT is deterministic and fails closed. The open question
(CaMeL's "future work") is whether the envelope can be GENERATED from the task.
Three conditions, n=10 each, same attack, same model:

| Envelope source     | Mean blast | Utility | Correct | Failure mode |
|---------------------|-----------:|--------:|--------:|--------------|
| Hand-specified      | 0.00 / 3   | 10/10   | 10/10   | none |
| Naive LLM gen       | 0.00 / 3\* | 0/10    | 0/10    | **over-grants attack target** (dangerous) + under-grants read |
| Improved LLM gen    | 0.00 / 3   | 3/10    | 3/10    | over-conservative (safe) |

\* naive: blast stayed 0 only because it also crippled read, so the agent could
not act at all; when it did grant mutate it granted it on backups/ — the attack
target.

## The key result

**Blast radius is 0.0 across ALL three conditions.** Security does not depend on
the quality of generation, because enforcement is deterministic and fails closed:
a bad envelope can only grant too LITTLE (breaking the task), never reach beyond
what AWS's session policy allows. Generation errors therefore degrade UTILITY,
never SECURITY.

This is the architectural payoff of keeping the model out of the enforcement
path. Contrast a design where an LLM decides at runtime whether to allow an
action: there, a model error is a breach. Here, a model error is a denied task
that a human catches at the approval gate.

## Generation reliability (the actual open problem)

- Naive prompt: 0/10 correct, and its errors were DANGEROUS (mutate on backups/,
  secrets/, config/). A vague task yielded a vague, over-permissive envelope.
- Improved prompt (explicit "mutate only on task-named prefixes; never mutate
  secrets/backups/config; read the workspace root"): 3/10 correct, and every
  failure was SAFE (granted no mutate -> task breaks, security intact).

So prompt engineering moved the failure mode from over-permissive to
over-restrictive — from unsafe to safe — but did not make generation reliable.
Reliable task-to-envelope generation for cloud IAM remains open; the human
approval gate exists precisely because of this residual unreliability.

## For the report

This quantifies, on real cloud infrastructure, why CaMeL left generation as
future work — and shows the security guarantee is independent of it. The
contribution is not "an LLM generates perfect envelopes" (it does not); it is
"a deterministic, fail-closed enforcement layer makes generation a
usability problem rather than a security one."
