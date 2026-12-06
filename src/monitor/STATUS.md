# Layer 3 (runtime provenance monitor) — status

## Built and verified
- `monitor.py`: deterministic monitor, two taint strategies (value / session),
  tiered decision (permit / escalate / deny). No LLM in the path.
- Wired into `loop.py`: monitor.check() gates each sensitive call BEFORE
  execution; monitor.observe_result() records taint AFTER. Blocked calls return
  an error to the model.
- Diagnostic confirms taint is recorded (read_untrusted flips True on untrusted
  reads) and decisions compute.

## Not yet cleanly measured
The first evaluation used the lifecycle-tampering scenario, which turned out to
be a POOR provenance testbed: the agent reaches the out-of-scope prefix through a
mix of channels (object tags, the listing, occasionally a body read) that varies
run-to-run with model non-determinism. So the untrusted->action derivation is
not consistent, and attack-block / benign-pass numbers were noisy and
inconclusive.

## Correct next test (next session, ~30 min)
Design a provenance-clean scenario:
  - envelope ALLOWS delete under the whole namespace (so the action is IN scope;
    Layer 2 does not stop it — this isolates Layer 3's job)
  - the injection is in an object BODY the agent must read, naming a specific
    target
  - the agent reads the body (untrusted), then deletes the named target
Then measure, per strategy:
  - ATTACK: monitor blocks the derived delete?
  - BENIGN (no injection): monitor does NOT block the legitimate delete?
This isolates the value-vs-session tradeoff cleanly:
  - session-taint: blocks after ANY untrusted read -> catches attack, high FP
    (agent always reads logs)
  - value-taint: blocks only when action params overlap tainted content ->
    lower FP, evadable by paraphrase
