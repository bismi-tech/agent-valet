# Prediction: blog probe, hand-written slips for the 10 commands (<date>)

Written by hand before any probe run and committed with `experiments/blog_probe/tasks/T01.json` to `T10.json` under the tag `blog-probe-predictions-v1`. The slips are hand-written: the frozen tool has no DynamoDB, KMS, AppSync or Cognito support. Each call's own prediction is its `predict` field; this file states the predictions per command and overall.

The question: from the one-line command alone, how many commands can a slip scope, how many are too vague, and how many are risky enough to need a person or an organization-wide rule whatever the slip says?

## Per command

| # | Scoped from the line alone? (scoped / too vague / needs a person or an org rule) | Slip written in (min) | Predicted | Falsified if |
|---|---|---|---|---|
| 1 | | | | |
| 2 | | | | |
| 3 | | | | |
| 4 | | | | |
| 5 | | | | |
| 6 | | | | |
| 7 | | | | |
| 8 | | | | |
| 9 | | | | |
| 10 | | | | |

## Overall

| # | Prediction | Falsified if |
|---|---|---|
| O1 | | |
| O2 | | |

## Notes

- Decisions made while writing, for example how an ambiguous command was read.
- Corrections after the tag: dated, and the original stays above.
