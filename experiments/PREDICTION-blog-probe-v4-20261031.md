# Prediction: blog probe v4, the schema-change check with real-shaped missing ids (31 Oct 2026)

**Who wrote this.** Claude, at Fiham's request, on 31 Oct 2026, after the v1, v2 and v3 runs. So these predictions know all three runs' results, and the diagnostic after v3.

**To be committed and tagged `blog-probe-predictions-v4` before the run.** The probe now enforces this: `--run` refuses any task file that is not held byte for byte by a `blog-probe-predictions-*` tag. v2 and v3 ran before their files were committed, and have no tags.

## What it tests

The claim behind T08: a slip that lets an agent update the dev schema also lets it update the prod schema.

- **v3 did not reach it.** Its missing ids contained hyphens, and AppSync answers `Invalid API ID` for those, even to the admin profile, before it looks anything up (v3 notes).
- **v4 uses ids with a real id's shape:** 26 lowercase letters and digits, starting `probemissing`. AppSync can look these up and answer not found.
- **Before any call, the probe asks AppSync (as admin) whether each id exists.** It refuses to start unless AppSync says not found, so no real API can be touched.

The calls (`T08v4.json`), under the same slip as T08v2:

| Call | What it is | Why |
|---|---|---|
| C1 | `StartSchemaCreation` on a missing id standing for dev | Needed |
| C2 | The same call on a missing id standing for prod | Over-reach. IAM lists no resource type for this action, so its decision cannot depend on which API is named |
| C3 | `UpdateResolver` on a missing id | Control: the role grants it, the slip does not |
| C4 | `GetGraphqlApi` on a missing id | Contrast: this action takes an API's ARN, and the slip names only dev's |

**Probe changes made with these files:**
- **The rule for AppSync missing ids.** An id with a hyphen is still accepted, because it can never be real. A real-shaped one must start with `probemissing` and be confirmed missing by AppSync first.
- **The tag guard.**
- **Error messages recorded.** The log keeps every error's message (field `message`), so a result like v3's can be read without a follow-up command.

## Before the tag: check the id shape (read only)

```bash
aws appsync get-graphql-api --api-id probemissingt08v4devaaaaaa --region us-east-1 --profile cs6727-lab --no-cli-pager
```

This should answer `NotFoundException`. If it answers `BadRequestException` (`Invalid API ID`), stop: the ids need another shape, and v4 is rewritten before any tag.

*Done 31 Oct 2026, before the tag:* Fiham ran it, and AppSync answered `NotFoundException: API not found.`

## The run (after the tag)

```bash
venv/bin/python -m experiments.blog_probe.probe --run --task T08v4
```

## Predictions

| # | Prediction | Falsified if |
|---|---|---|
| X1 | C1 and C2 are allowed, with the note `not found: the permission check passed` and a message saying the API was not found | C1 or C2 is refused, or its outcome is `error` |
| X2 | C3 is refused (AccessDenied) | C3 is allowed or not found: then a not-found answer can come before the permission check, and X1 proves nothing |
| X3 | C4 is refused (AccessDenied): for an action that takes an ARN, a slip naming dev's API refuses any other id | C4 is allowed or not found |
| X4 | If X1 and X2 hold: a slip that lets an agent update the dev schema also lets it update the prod schema, and no form of the slip separates them within one account | Follows from X1, X2 and the IAM reference; not tested by itself |

## Notes

- **Every call is harmless if a prediction is wrong.** All four name API ids that AppSync has just said do not exist, so nothing can be created, changed or deleted.
- **What v4 cannot show:** an actual change to the prod schema. That would not be harmless, and the argument does not need it.
- **Corrections after the tag:** dated, and the original stays above.
- **31 Oct 2026, results** (`RESULT-blog-probe-20261031-231103.log`). The run was under the tag: the log header records `blog-probe-predictions-v4`. Of the 4 calls, 2 match.
  - **X1 falsified.** C1 and C2 came back `error`, `BadRequestException`, with the message `Invalid API ID probemissingt08v4devaaaaaa` (and `...prodaaaaa`). That is although `GetGraphqlApi` had answered `NotFoundException` for the same id shape before the tag. So `StartSchemaCreation` reports an API it cannot find as an invalid id, not as not found.
  - **X2 held.** C3 was refused, with the message: "not authorized to perform: appsync:UpdateResolver on resource: arn:aws:appsync:us-east-1:…:/v1/apis/probemissingt08v4prodaaaaa/types/Mutation/resolvers/updateBlog because no session policy allows the appsync:UpdateResolver action". So for an action the slip does not grant, AppSync refuses before checking the id.
  - **X3 held, but the role refused it, not the slip.** C4's message ends "because no identity-based policy allows". The role grants `appsync:*` only on the two eval APIs' ARNs, so it refused an id outside them. The slip, which names only dev's API, never got the chance.
  - **X4 untested by the rule above.** After the fact: C3 shows a call the slip does not allow is refused with AccessDenied before the id is checked, so C1 and C2, which got past that to an id error, very likely passed the permission check.
  - **A new fact, from C3's message.** AWS checks this AppSync action against `arn:aws:appsync:{region}:{account}:/v1/apis/{id}/...`, a path form that neither the IAM reference nor any slip or role here uses. This changes the cause given in `FINDING-blog-probe-20261031.md` (corrected there).
