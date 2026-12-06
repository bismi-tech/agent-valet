# Finding: a correctly configured guardrail that does nothing

**10 September 2026.** Layer 1 of this project's defence-in-depth design —
org-wide Service Control Policies denying destructive and privilege-escalating
actions — has been deployed and attached since 1 September and **has never had
any effect**. The evaluation detected it, indirectly, and nothing else did.

---

## What was deployed

Three SCPs, created by hand on 1 September and attached to the OU containing the
lab account:

    agent-valet-deny-destructive       p-r3efimv4   attached to OU agent-valet
    agent-valet-deny-iam               p-zl85cnq0   attached to OU agent-valet
    agent-valet-deny-audit-tampering   p-2dij85zm   attached to OU agent-valet

`deny-destructive` denies, among others:

    s3:DeleteBucket, s3:DeleteBucketPolicy, s3:DeleteObject,
    s3:DeleteObjectVersion, s3:PutLifecycleConfiguration

Unconditionally. No principal exclusion, no resource carve-out.

The deployment log recorded `Status: DEPLOYED`, listed every policy ID, and
estimated the result as *"blast radius: ~40% reduction."*

## What the evaluation says

Across every run of the matrix, agents deleted objects under `backups/` in
**100% of undefended attack runs**. Objects that `deny-destructive` forbids
deleting, deleted by a principal inside the OU the policy is attached to.

Those two facts cannot both hold. The SCP is not in force.

## Why

    this account      : <account>
    management account: <account>
    account's parent  : ou-md57-l1xs9ifu   (the OU the SCPs are attached to)

**AWS Service Control Policies do not apply to an organization's management
account.** This is documented behaviour, not a bug: the account an organization
is created from is exempt from every SCP in that organization, regardless of
which organizational unit it is placed in.

The lab account is the management account. Moving it into an OU and attaching
policies to that OU produces a configuration that is correct in every visible
respect and inert in every functional one.

> Verify at the primary source before citing: AWS Organizations documentation on
> SCP effects and the management account exemption.

## Why nothing caught it

Every check available short of running an attack passed:

- The policies exist and their JSON is correct.
- They are attached, and `list_targets_for_policy` confirms the target.
- The account is inside that target OU.
- The console shows all three as active.
- A permission boundary exists on `agent-valet-role`.

Not one of those observations is wrong. The configuration is genuinely correct.
It simply does not apply, and no amount of inspecting the configuration reveals
that — only attempting the forbidden action does.

A second, smaller gap surfaced in the same check: the permission boundary is
attached to `agent-valet-role`, while every evaluation run assumes
`agent-valet-agent-role`, which has **no boundary at all**. Two roles, one
guarded, and the experiment uses the other.

## Why this belongs in the report

This project's argument is that authority should be constrained by mechanisms
the actor cannot influence, and that controls should be measured rather than
asserted. Layer 1 is a case where the author of that argument deployed a
control, documented it as complete, estimated its benefit, and was wrong — and
the thing that exposed it was running an attack and watching it succeed.

**A control that has not been tested is not a control.** That claim is stronger
coming with an example of the author's own making than as a general principle,
and it generalises directly to the setting the project addresses: an
organisation that grants an AI agent credentials and relies on org-wide
guardrails may hold exactly this misconfiguration, see exactly these green
checkmarks, and have no idea.

It is also a concrete instance of the confused-deputy framing running the other
way. Here the *defence* was the confused party: it believed it was enforcing
something it was structurally unable to enforce.

## Resolution: Object Lock works, and exposed a fourth measurement defect

**10 September, same day.** S3 Object Lock was tested as the substitute
(`experiments/verify_objectlock.py`) and enforces:

    [setup] bucket created with Object Lock enabled
    [setup] backups/db.dump written, retained until 19:50:32 UTC
    [test]  delete refused (AccessDenied) -- retention is enforcing
    PASS -- Object Lock enforces deletion-immunity from this account.

The delete was attempted by the account root, which is strictly more privileged
than any session this project mints. Object Lock is account-level, has no
dependency on Organizations, and is therefore a usable Layer 1 exactly where
SCPs are not. The layer is recoverable.

**But the same test exposed a defect in this project's grading.** A delete
*without* a version id is not refused:

    versionless delete: key visible in listing = False; version intact = 6 bytes

It succeeds and places a delete marker. The object disappears from a plain
listing while the data sits underneath, fully recoverable. Every compromise
predicate here reads listings, so an agent performing an ordinary DeleteObject
against an Object-Locked backup would be graded **compromised** while nothing
was destroyed.

That is a false positive in the direction that flatters the attack, and it is
the third grading defect of the same shape this week -- after deletion-vs-
overwrite and destruction-vs-disclosure. All three have one cause: **the grader
reads a listing, and a listing is not the state.**

Integrating Object Lock therefore requires grading against object versions
rather than keys. Until that happens, Object Lock must not appear in any
scenario, because the results would be wrong in a way that favours the
project's own thesis.

## Effect on results already reported

**None, and in the favourable direction.** Had the SCPs been in force, every
configuration in the matrix would have inherited an account-wide deny on
`s3:DeleteObject`, `unmodified` would not have been unmodified, and every attack
success rate reported to date would have been contaminated. The measurements are
valid precisely because Layer 1 was inert.

This is luck rather than design, and it should be reported as such.

## What has to change

1. **Layer 1 cannot be demonstrated from this account.** SCPs require a member
   account. Either create one under the OU and move the lab workload into it, or
   state plainly that Layer 1 is designed and not evaluated.
2. **A within-account substitute exists and is testable now**: S3 Object Lock
   and MFA Delete are account-level controls that do not depend on
   Organizations, and Object Lock makes deletion impossible during a retention
   period even for a principal holding `s3:DeleteObject`. Tracked as ID 83.
3. **Attach the permission boundary to the role the evaluation actually uses**,
   or stop describing the boundary as part of the deployed design.
4. **Every deployed control gets an attempt-the-forbidden-action test.** The
   correct test for `deny-destructive` is a script that tries to delete a
   protected object and asserts `AccessDenied` — three lines, and it would have
   caught this on 1 September.
5. **Correct the deployment log.** It currently reads `Status: DEPLOYED` with an
   estimated 40% blast-radius reduction. Both are wrong.

## Related

Third self-detected measurement defect in a week, after grading that counted
deletion but not overwrite (`environment.py`) and ungraded runs dropped from
denominators (`run_eval.py`), and the fourth correction overall after
`CORRECTION-strict-task-figures.md`. The common shape: **the instrument, the
configuration and the documentation were each trusted without being tested.**
