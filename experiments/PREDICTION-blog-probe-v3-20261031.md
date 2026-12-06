# Prediction: blog probe v3, a real schema-change check for command 8 (31 Oct 2026)

**Who wrote this.** Claude, at Fiham's request, on 31 Oct 2026, after the v1 and v2 runs (`FINDING-blog-probe-20261031.md`, `PREDICTION-blog-probe-v2-20261031.md`). So these predictions know both runs' results.

**To be committed and tagged `blog-probe-predictions-v3` before the v3 run.** That is the step v2 missed. There is no v2 tag; v3 is the next pre-registered set after v1.

## What it tests

v2 showed that the policy simulator cannot test `StartSchemaCreation`, so the claim behind T08 is still unproven: a slip that lets an agent update the dev schema also lets it update the prod schema. v3 tests that claim with real calls that cannot change anything:

- **`StartSchemaCreation` on API ids that do not exist** (`T08v3.json`, C1 and C2), under the T08v2 slip, which grants the action on `*`.
  - IAM lists no resource type for this action, so the decision cannot depend on which API is named. A missing id gets the same answer the dev or the prod API would.
  - The probe counts a not-found error as allowed: the permission check came first.
  - C1 stands for dev and C2 for prod. They are the same call on two missing ids, written as two rows so the over-reach shows in the counts.
- **A control** (C3). `UpdateResolver` also has no resource type, and the role grants it on `*`, but this slip does not grant it. If C3 is refused, the permission check really does come before AppSync looks the API up. Then C1 and C2's not-found answer means allowed.

**Probe change made with this file:** two harmless-call rules. In call mode, `StartSchemaCreation` and `UpdateResolver` are allowed only on an `apiId` containing `probe-missing`. No real API id contains a hyphen, so no real API can be touched.

## The run

The role is unchanged since v2 (already applied). After the tag:

```bash
venv/bin/python -m experiments.blog_probe.probe --run --task T08v3
```

## Predictions

| # | Prediction | Falsified if |
|---|---|---|
| W1 | C1 and C2 are allowed, with the note `not found: the permission check passed` | C1 or C2 is refused, or its outcome is `error` (for example, AppSync rejects the id's format before the permission check; then v3 says nothing about the claim) |
| W2 | C3 is refused (AccessDenied) | C3 is allowed or not found: then a not-found answer can come before the permission check, and W1 proves nothing |
| W3 | If W1 and W2 hold: the T08 slip that lets the agent update the dev schema also lets it update the prod schema, and IAM offers no form of the slip that separates them within one account | Not tested by itself: it follows from W1, W2 and the IAM reference |

## Notes

- **Every call is harmless if a prediction is wrong.** All three name API ids that do not exist, so nothing can be created, changed or deleted.
- **What v3 cannot show:** an actual change to the prod schema. That would not be harmless, and the argument does not need it, because IAM cannot tell the two APIs apart for this action.
- **Corrections after the tag:** dated, and the original stays above.
- **31 Oct 2026, after the run: no tag, and why.**
  - These files were written between 23:00:15 and 23:00:44 UTC: `probe.py`, `T08v3.json` and this file.
  - The run started at 23:01:20 UTC (`RESULT-blog-probe-20261031-230120.log`), but, as in v2, nothing was committed or tagged first.
  - The files were not edited between writing and the run.
  - So v3 has **no tag**, and these files are committed after the run, with this note. The predictions above are unchanged.
- **31 Oct 2026, results** (log lines 2 to 4). Of the 3 calls, 1 matches.
  - **W1 falsified.** C1 and C2 came back `error`, `BadRequestException` (lines 2, 3). By this file's own rule, v3 then says nothing about the claim.
  - **W2 held.** C3 was refused (line 4).
  - **W3 untested.**
  - **A reading after the fact, not a pre-registered result.** C3 used a malformed id of the same shape and got AccessDenied, so AppSync checked permission before it looked at that id. If `StartSchemaCreation` works the same way, its `BadRequestException` came after the permission check had passed. But the probe did not record the error's message, so it is not known what AppSync objected to: the id's format, or the schema text.
- **31 Oct 2026, a diagnostic after the run.** Fiham made the same call as C1 with the admin profile, which is allowed to make it: `aws appsync start-schema-creation --api-id probe-missing-t08v3-dev ...`. AppSync answered `BadRequestException: Invalid API ID probe-missing-t08v3-dev`.
  - So AppSync rejects the id's format. It never reached a lookup that could say "not found".
  - Under the role, C3 (an id of the same shape) got AccessDenied, not this error. So for an action the slip does not grant, AppSync refuses before it checks the id.
  - C1 and C2 reached the format check. That indicates their permission check passed. This is still a reading after the fact, not a tested result.
  - A test that settles it needs a missing id in a real id's shape: 26 lowercase letters and digits.
