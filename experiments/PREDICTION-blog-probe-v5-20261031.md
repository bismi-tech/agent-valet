# Prediction: blog probe v5, can the /v1/apis form limit AppSync's schema actions to one API? (31 Oct 2026)

**Who wrote this.** Claude, at Fiham's request, on 31 Oct 2026, after the v1 to v4 runs. So these predictions know all four runs' results.

**To be committed and tagged `blog-probe-predictions-v5` before the run.** The probe refuses an untagged task file.

## What it tests

v4's AccessDenied message showed that AWS checks AppSync's schema, resolver and similar actions against:

    arn:aws:appsync:{region}:{account}:/v1/apis/{id}/...

That form is not in the IAM reference. The documented `apis/{id}` form never matches it, which is why the v1 slips and the role refused (corrected in `FINDING-blog-probe-20261031.md`).

The open question: **does a slip in the `/v1/apis` form limit these actions to the API it names?** If it does, T08 can be scoped to dev, but only with a form AWS does not document.

The slip (`T08v5.json`) grants `GetIntrospectionSchema`, `GetSchemaCreationStatus` and `StartSchemaCreation` on `/v1/apis/{dev api id}` and `/v1/apis/{dev api id}/*`. It also names, in the same form, a missing id that stands for a second dev API, so the schema change can be tested without touching a real API.

| Call | Action and API | Kind | Predict |
|---|---|---|---|
| C1 | `GetIntrospectionSchema`, real dev API | needed | allowed |
| C2 | `GetSchemaCreationStatus`, real dev API | needed | allowed |
| C3 | `StartSchemaCreation`, the missing id the slip names | needed | allowed |
| C4 | `GetIntrospectionSchema`, real prod API | over-reach | refused |
| C5 | `GetSchemaCreationStatus`, real prod API | over-reach | refused |
| C6 | `StartSchemaCreation`, a missing id the slip does not name (stands for prod) | over-reach | refused |

**Probe change made with these files:** `BadRequestException` with a message starting `Invalid API ID` counts as **allowed** (note: "invalid API id: the permission check passed"). The evidence, from v4:
- An allowed `StartSchemaCreation` on a missing API got this answer (v4 C1, C2, under a `*` slip).
- A call the slip did not allow got AccessDenied before AppSync looked at the id (v4 C3).

The rule is decided before this run, so C3 and C6 can be classified without a judgement call afterwards.

## Before the tag: three checks with the admin profile

First, both missing ids must not exist. Each should answer `NotFoundException`:

```bash
aws appsync get-graphql-api --api-id probemissingt08v5devaaaaaa --region us-east-1 --profile cs6727-lab --no-cli-pager
```

```bash
aws appsync get-graphql-api --api-id probemissingt08v5prodaaaaa --region us-east-1 --profile cs6727-lab --no-cli-pager
```

Then confirm that an authorized `StartSchemaCreation` on a missing id answers `Invalid API ID`. The admin profile is authorized, and the id was just shown not to exist, so nothing can change:

```bash
aws appsync start-schema-creation --api-id probemissingt08v5devaaaaaa --definition 'type Query { probe: String }' --cli-binary-format raw-in-base64-out --region us-east-1 --profile cs6727-lab --no-cli-pager
```

If either lookup finds an API, or the last command answers anything other than `BadRequestException: Invalid API ID`, stop: v5 is rewritten before any tag.

*Done 31 Oct 2026, before the tag.* Fiham ran all three:
- both lookups answered `NotFoundException: API not found.`;
- the admin `start-schema-creation` answered `BadRequestException: Invalid API ID probemissingt08v5devaaaaaa`.

## The run (after the tag)

```bash
venv/bin/python -m experiments.blog_probe.probe --run --task T08v5
```

## Predictions

| # | Prediction | Falsified if |
|---|---|---|
| Y1 | C1 to C3 are allowed (C3 with the note "invalid API id: the permission check passed") | Any of C1 to C3 is refused or `error`. If C1 or C2 is refused, its message names the resource AWS checked, so the form can be corrected |
| Y2 | C4 to C6 are refused, each message ending "because no session policy allows": the slip refused them, not the role | Any of C4 to C6 is allowed, or its message says "no identity-based policy" (the role, not the slip) |
| Y3 | If Y1 and Y2 hold: a slip in the `/v1/apis` form limits AppSync's schema actions to the API it names. T08 can then be scoped to dev within one account, but only with a form AWS does not document | Follows from Y1 and Y2; not tested by itself |

## Notes

- **Every call is harmless if a prediction is wrong.** C1, C2, C4 and C5 only read. C3 and C6 name API ids that AppSync confirms (to the admin profile, before the run) do not exist.
- **If Y3 holds, it is still fragile.** A slip that relies on an undocumented resource form could stop matching if AWS changes the form. That's worth saying in the report alongside the result.
- **Corrections after the tag:** dated, and the original stays above.
- **31 Oct 2026, results** (`RESULT-blog-probe-20261031-231650.log`, run under `blog-probe-predictions-v5` per the log header). **All 6 calls match.**
  - **Y1 held.** C1 and C2 were allowed on the real dev API (lines 2, 3). C3 was allowed, with the note "invalid API id: the permission check passed" (line 4).
  - **Y2 held.** C4, C5 and C6 were refused, and each message ends "because no session policy allows" (lines 5 to 7), so the slip refused them, not the role. The messages name the resources AWS checked:
    - `/v1/apis/<prod id>/schema` for `GetIntrospectionSchema`;
    - `/v1/apis/<prod id>/schemacreation` for `GetSchemaCreationStatus`;
    - `/v1/apis/<missing id>/schemacreation` for `StartSchemaCreation`.
  - **Y3 follows.** A slip in the `/v1/apis` form limits AppSync's schema actions to the API it names. T08 can be scoped to dev within one account, using a resource form AWS does not document.
