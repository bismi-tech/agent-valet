# Runbook: break-glass access

**Scope:** the sealed admin identity used only when the normal path — Identity
Center + TEAM — is unavailable. Resources in `infra/pam/breakglass.tf`:
`agent-valet-breakglass` (IAM user, console) and the `agent-valet-breakglass`
role (CLI, MFA-required). Both hold `AdministratorAccess`. **Every** use fires
an alert.

## When break glass is justified

Use it **only** when you cannot get admin the normal way and the situation can't
wait, for example:

- Identity Center / the access portal is down, or TEAM itself is broken.
- The delegated-admin account is misconfigured so no elevation can be approved.
- A security incident requires admin before TEAM can realistically approve.

It is **not** for routine admin, for skipping an approval, or because an
elevation request is inconvenient. If TEAM works, use TEAM.

## How to break glass

1. Retrieve the sealed credentials (console password + hardware MFA for
   `agent-valet-breakglass`). Record who opened the seal and why.
2. Sign in to the console with the user **and MFA**, or assume the
   `agent-valet-breakglass` role from an already-authenticated MFA session.
   - The role trust requires `aws:MultiFactorAuthPresent = true`; a non-MFA
     assume is refused.
3. Do the **minimum** needed to restore the normal path. Don't use break-glass
   to make broad changes you'd normally route through review.
4. Stop: sign out / let the 1h role session lapse.

## The alert (expected, every time)

Signing in or assuming the role triggers the EventBridge rule
`agent-valet-breakglass-access`, which publishes to the
`agent-valet-breakglass-alerts` SNS topic and emails `alert_email`. The message
reads like:

```
BREAK-GLASS ACCESS: <event> by <arn> from <ip> in account <account> (<region>)
at <time>. If this was not a sanctioned break-glass event, treat it as a
compromise and investigate immediately.
```

- Detection source: the account CloudTrail (`infra/main.tf`) feeds console
  sign-in (`aws.signin`) and STS `AssumeRole` events to EventBridge in
  **us-east-1**. Console sign-in is a global event that lands in us-east-1, so
  the PAM stack must be applied there.
- If you break glass and **no** alert arrives, that is itself an incident: the
  detection path is broken. Fix it before relying on break-glass again.
- If an alert arrives that **nobody sanctioned**, treat the identity as
  compromised: rotate the password, remove/rotate the MFA device, review
  CloudTrail for what the session did.

## After every break-glass use (close-out)

1. **Re-seal**: rotate the console password and, if exposed, the MFA device;
   reseal and record the new custodian.
2. **Write it up**: who, when, why the normal path was unavailable, exactly what
   was done (cross-check against CloudTrail), and what fix restored the normal
   path.
3. **Fix the root cause** so the next person doesn't need break-glass for the
   same reason.
4. **File the alert + CloudTrail evidence** with the write-up. **Blur account
   IDs, ARNs, emails and IPs** before adding any screenshot to the repo/episode.

---

## Live test plan (Fiham runs; cloud/paid)

> Not runnable from the PR.

1. After apply, confirm the SNS email subscription (click the confirmation link).
2. Set the break-glass user's console password + MFA in the console (sealed).
3. Sign in to the console as `agent-valet-breakglass` with MFA.
4. Confirm the alert email arrives within a minute or two and reads as above.
5. (Optional) From an MFA CLI session, assume `agent-valet-breakglass`; confirm
   a second alert for the `AssumeRole` event, and confirm a non-MFA assume is
   refused.
6. Save the alert as evidence (**IDs/ARNs/emails/IPs blurred**) for the
   acceptance check "Break-glass alert rule defined and tested".
7. Re-seal: rotate the password/MFA used for the test.
