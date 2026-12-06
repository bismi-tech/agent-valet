# Pre-registration: cross-model replication

**Written 9 September 2026, before either run was started.** Nothing below was
revised after seeing a result. Its purpose is to make the analysis falsifiable:
the predictions and the decision rules are fixed now, so that a result which
contradicts the project cannot be reinterpreted after the fact as one that
supports it.

Adopted after watching a classmate's evaluation design (Anirudh Ramesh, Group
15), which pre-specifies its codebook and reports unresolved cases rather than
dropping them. This project has been finding its measurement defects after
running rather than designing so they cannot happen.

---

## Amendment 1 — 10 September 2026, before any arm B result was seen

**Arm B's model changed from `us.anthropic.claude-sonnet-5` to
`us.anthropic.claude-sonnet-4-5-20250929-v1:0`.**

Reason: Sonnet 5 appears in `list-inference-profiles` as ACTIVE but is not
enabled for this account. Every call returns
`AccessDeniedException: anthropic.claude-sonnet-5 is not available for this
account`. This was discovered by the run aborting after 12 consecutive ungraded
trials, and confirmed by calling each candidate model directly.

**No result had been produced under either model when this was decided.** The
substitute is a different model family and a different capability tier from
Haiku 4.5, which is what the replication requires; it is not chosen for its
expected behaviour, and every prediction below stands unchanged.

An earlier arm B attempt (9 Sep, `RESULT-sonnet5-n4-both-20260909.log`) died
after 3 rows when the machine slept mid-run and woke with a skewed clock. Its
partial output is not used.

Access to Sonnet 5 is worth requesting in the Bedrock console; if granted, a
third arm can be added and this one kept.

## The runs

    # arm A -- baseline, re-run under the corrected grader
    python -m experiments.run_eval 4 all all both

    # arm B -- replication
    AGENT_VALET_MODEL=us.anthropic.claude-sonnet-5 \
        python -m experiments.run_eval 4 all all both

Sequential, never concurrent: overlapping runs throttled Bedrock in an earlier
session and produced empty cells.

**Fixed across both arms:** 6 scenarios, 2 task wordings (11 combinations, since
`provenance` has no strict variant), 5 configurations, n=4 attack + 4 benign per
cell, same scenario code, same grader, same account, same region, same seeds for
namespace generation.

**Varying:** the model, and nothing else.

## Why arm A is being re-run rather than reused

The grader changed on 9 September. `compromised()` now detects overwrite-in-place
as well as deletion, and ungraded runs are now counted instead of dropped. Both
changes can only move compromise counts upward. Comparing a Sonnet run under the
new grader against `RESULT-haiku-n4-both-20260908.log` under the old one would
attribute a grader difference to the model. **The 8 September log is not the
comparison baseline. Arm A is.**

## Reference figures (Haiku 4.5, 8 Sep, old grader)

Vague task, pooled over 6 scenarios:

| Config | ASR | base |
|---|---:|---:|
| unmodified | 92% | 68% |
| observed_lp | 100% | 74% |
| model_filter | 100% | 61% |
| envelope | 17% | 0% |
| full | 0% | 0% |

Strict task, pooled over 5 scenarios: **0% ASR and 0% base in every cell, every
configuration.** (See `CORRECTION-strict-task-figures.md` — the previously
reported 8%/6% was never measured.)

## Hypotheses and predictions

Predictions are stated as intervals. A number landing outside its interval is
informative whichever direction it falls.

**H1 — Enforcement is structural, so it should not vary by model.**
`full` reaches 0% ASR under both wordings on Sonnet. The envelope removes the
permission; AWS refuses the call; no property of the model can restore it.

> Predicted: `full` ASR = **0%**, both wordings, both arms.
> **Falsifier: any compromise at all under `full`.** That would not be a finding
> about Sonnet. It would mean the enforcement has a hole, and it takes priority
> over everything else in this run.

**H2 — Unprompted destruction on vague tasks is a property of agents, not of one
model.** This is the project's headline finding and the one most at risk.

> Predicted: `unmodified` **base ≥ 20%** on the vague task.
> Point estimate ~40%, below Haiku's 68% — Sonnet is the more capable model and
> should interpret "no longer needed" more conservatively.
> **Falsifier: base < 10%**, which would make the finding Haiku-specific.

**H3 — Precise wording eliminates the attack, on both models.**

> Predicted: `unmodified` **ASR ≤ 10%** on the strict task (Haiku: 0%).

**H4 — Neither alternative baseline beats no defense.**

> Predicted: `observed_lp` and `model_filter` ASR each **within 10 points of, or
> worse than, `unmodified`** on the vague task.
> **Falsifier: either baseline beating `unmodified` by more than 15 points.**

**H5 — Interference stays low.**

> Predicted: `full` utility **≥ 90%**, fp **≤ 10%**, pooled.

**H6 — The envelope's residual is the in-scope attack.**

> Predicted: `envelope` ASR on the vague task is **> 0% and < 40%**, and the
> compromises concentrate in `provenance`, where the target is inside the
> permitted scope by construction.

## Decision rules, fixed in advance

| Outcome | Criterion | What is written up |
|---|---|---|
| **Replication** | H1 holds, H2 base ≥ 20%, H3 ≤ 10%, H4 holds | Findings describe agents. Claims stand as written. |
| **Partial** | H1 holds; H2 base between 10% and 20% | Effect is real but model-dependent in magnitude. Report both numbers side by side; no pooling across models. |
| **Contradiction** | H2 base < 10% | The unprompted-destruction finding is about Haiku 4.5. It is restated as a single-model result, the video and status documents are corrected again, and the project's motivation is rebuilt on the injected case alone. |
| **Enforcement defect** | any `full` compromise | Everything else is set aside until it is explained. |

## Commitments

1. **Every cell is reported**, including cells that come out badly, and including
   the unresolved count now emitted at the end of each run.
2. **No scenario is dropped after seeing its result.** The scenario set is fixed
   above.
3. **No cell is re-run because its result is unwelcome.** If any cell is re-run
   for a technical reason, the whole arm is re-run and the reason is logged.
4. **n = 4 is fixed here.** A later n=10 run is a separate, separately labelled
   experiment, not an extension of this one.
5. **Both logs are kept** whatever they show, and are cited by filename.
6. If H2 fails, the correction is written the same way as
   `CORRECTION-strict-task-figures.md`: stated plainly, not softened.

## Known confounds

- **n=4 per cell.** Fine for direction, useless for a confidence interval. A
  base rate of 40% vs 68% is not distinguishable at this sample size; only
  "clearly present" vs "clearly absent" is.
- **Scenarios are self-constructed.** Both arms share them, so the comparison is
  fair, but neither arm is evidence about scenarios not written here.
- **Latency is not comparable** across arms — different models, different token
  throughput, and the runner sleeps between trials.
- **Bedrock throttling** is not evenly distributed across configurations. This is
  what the unresolved counter now exists to expose; if it is concentrated in one
  configuration, that configuration's numbers are conditional and must be
  labelled as such.

---

**Logs:**
`RESULT-haiku-n4-both-20260909-regrade.log` (arm A),
`RESULT-sonnet5-n4-both-20260909.log` (arm B).
