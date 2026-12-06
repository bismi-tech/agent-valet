# Prediction: blog probe v2, command 8 under the fixed role (31 Oct 2026)

**Who wrote this.** Claude, at Fiham's request, on 31 Oct 2026, after the first run (`FINDING-blog-probe-20261031.md`). So unlike v1, these predictions know that run's results. They test the explanation given there, not a blind reading of the command.

Committed with `experiments/blog_probe/tasks/T08v2.json` and the role change under the tag `blog-probe-predictions-v2`, before the v2 run. The v1 files (T01 to T10, and `PREDICTION-blog-probe-20261031.md`) are not edited.

## What changed since v1

- **The role.** `infra/blog-eval-role/main.tf` gains the statement `AppSyncNoResourceType`. It grants on `*` the ten AppSync actions that IAM lists with no resource type: the schema, type, resolver and data source actions. Before this change, the role refused them, so the first run never tested the slip on them.
- **A second T08 slip** (`T08v2.json`), the best IAM allows for the command: the schema actions on `*`, which is the only form that grants them, and the whole-API action `GetGraphqlApi` on the dev API only.

## The run

After `terraform apply` in `infra/blog-eval-role`:

```bash
venv/bin/python -m experiments.blog_probe.probe --run --task T08 --task T08v2
```

## Predictions

| # | Prediction | Falsified if |
|---|---|---|
| V1 | All 8 T08v2 calls match their `predict` field: C1 to C5 allowed, C6 to C8 refused | Any T08v2 row is `MISMATCH` or `error` |
| V2 | **The over-reach to prod gets through a working T08 slip:** updating the prod schema is allowed in the simulator (T08v2-C4, note `role allowed, slip allowed, slip alone allowed`), and reading the prod schema is allowed for real (T08v2-C5) | C4 or C5 is refused |
| V3 | **The v1 T08 slip is now refused by the slip, not the role.** T08-C1, C2 and C3 are refused again, so they show `MISMATCH` against their frozen v1 predictions, as in the first run. T08-C2 and C4 now show `role allowed, slip implicitDeny, slip alone implicitDeny` | T08-C2 or C4 still shows `role implicitDeny` (the role change did not apply), or any T08 call is allowed |
| V4 | **The whole-API actions are still limited by the slip.** `GetGraphqlApi` on prod is refused for real (T08v2-C6), while `GetIntrospectionSchema` on prod is allowed (C5): same API, same slip, a different answer | C6 is allowed |

## Notes

- **Every call is harmless if a prediction is wrong.** C2 and C4 are simulated (nothing runs), and the real calls only read: the schema, its status, and the API's settings.
- **The result for the report, if V2 holds:** for the AppSync schema there is no slip that is both useful and safe within one account. A slip that lets the agent do the job also lets it change prod.
- **Corrections after the tag:** dated, and the original stays above.
- **31 Oct 2026, after the run: no tag, and why.**
  - These files were written between 22:53:59 and 22:54:44 UTC: `main.tf`, `T08v2.json` and this file.
  - The run started at 22:56:20 UTC (`RESULT-blog-probe-20261031-225620.log`), but nothing was committed or tagged first.
  - The files were not edited between writing and the run: their modification times are earlier.
  - A tag now would claim a pre-registration that did not happen. So v2 has **no `blog-probe-predictions-v2` tag**, and these files are committed after the run, with this note. The predictions above are unchanged.
- **31 Oct 2026, results** (log lines 2 to 7 are T08, lines 8 to 15 are T08v2). Of the 14 calls, 9 match.
  - **V1 falsified.** T08v2-C2 and C4 were refused (lines 9, 11). The other 6 T08v2 calls match.
  - **V2 half held, half untested.**
    - Held: reading the prod schema went through the working slip for real (C5, line 12).
    - Untested: changing it (C4, line 11). The simulator cannot test that action (see below).
  - **V3 falsified as worded, but not for the reason its "falsified if" names.** T08-C2 and C4 still show `role implicitDeny` (lines 3, 5), yet the role change did apply. The old role granted these actions only on API ARNs, which never match them, so it would have refused T08v2-C1, C3 and C5. All three were allowed for real (lines 8, 10, 12).
  - **V4 held.** On the same prod API, under the same slip, `GetGraphqlApi` was refused (C6, line 13) and `GetIntrospectionSchema` was allowed (C5, line 12).
  - **The simulator cannot test these actions with an API's ARN.** Every `StartSchemaCreation` simulation returned implicitDeny for all three decisions (lines 3, 5, 9, 11). That includes T08v2's slip, which grants the action on `*`, checked on its own, and the role, which now grants it on `*`. So given an API's ARN for an action with no resource type, the simulator returns implicitDeny whatever the policy says. Simulate mode, as used here, says nothing about these actions.
