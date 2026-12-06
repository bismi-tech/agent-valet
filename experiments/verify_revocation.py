"""Does the session kill switch actually kill a session?

`src/envelope/revoke.py` attaches a Deny-all inline policy to the agent role,
conditioned on ``aws:TokenIssueTime`` being before the revocation instant. The
document is correct by inspection, and `verify_layer1.py` is the record of how
little that is worth: three correct SCPs sat attached for nine days while the
forbidden action succeeded in every run. The only evidence that a control works
is attempting the thing it forbids. This script does that, three times:

    python -m experiments.verify_revocation            # live, against the lab account
    python -m experiments.verify_revocation --dry-run  # print the policy and the plan only

Runs under OPERATOR credentials -- the lab profile, through the project's
guarded `client`, which asserts the lab account before anything is created.
The agent role is never used directly; it is assumed through the same
`mint_scoped_session` the runner uses, so the session under test is the kind
the switch exists to revoke.

    1. mint an agent session scoped to one prefix; a permitted read must succeed
    2. revoke; the SAME session, SAME read must be refused with AccessDenied
    3. lift;   the SAME session, SAME read must succeed again

A fourth check is informational only: a session minted AFTER the instant must
still work, because the switch ends what exists rather than locking the role.

Propagation. IAM policy changes are eventually consistent and take seconds to
be enforced; a read made the instant after `revoke` returns may still pass.
Steps 2 and 3 therefore poll, once a second, for up to --wait-seconds, and
report how long enforcement took. A step that never reaches the expected state
within the budget is a FAIL with the budget named, not a silent pass.

Cleanup. The revocation is lifted in a ``finally`` whatever happens, and the
result of that lift is printed. A revocation left on the role by a crashed run
would make every later experiment fail with AccessDenied and nothing to say
why, so the script would rather fail loudly here than leave that behind. One
uniquely named bucket is created and removed; no other resource is touched.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import uuid
from collections.abc import Callable

from botocore.exceptions import ClientError

from src.envelope.envelope import Envelope
from src.envelope.revoke import (
    POLICY_NAME,
    _now,
    build_revocation_policy,
    lift,
    revoke,
    role_name_from_arn,
    status,
)

#: Default budget for IAM propagation, per step. Thirty seconds is well above
#: what has been observed, and the figure is printed so a slow run is visible.
PROPAGATION_WAIT = 30

#: Gap between minting and revoking. ``aws:TokenIssueTime`` has whole-second
#: resolution and DateLessThan is strict, so a revocation in the same second as
#: the mint would not catch that session. Two seconds also absorbs a small
#: operator-clock lag.
MINT_TO_REVOKE_GAP = 2

#: Used when --dry-run runs with no role in the environment, so the plan can be
#: printed anywhere. It is the placeholder from .env.example.
PLACEHOLDER_ROLE_ARN = "arn:aws:iam::000000000000:role/agent-valet-agent-role"

# Indirections so the tests can run the whole flow on a fake clock.
_sleep: Callable[[float], None] = time.sleep
_clock: Callable[[], float] = time.monotonic


def _poll(check: Callable[[], tuple[bool, str]], want: bool, seconds: float,
          ) -> tuple[bool, float, str]:
    """Call `check` once a second until its first element equals `want`.

    Returns (reached, elapsed_seconds, last_message). `check` is called at least
    once, and the loop stops as soon as the wanted state is seen, so a control
    that propagates quickly is reported as such.
    """
    start = _clock()
    while True:
        ok, msg = check()
        elapsed = _clock() - start
        if ok == want:
            return True, elapsed, msg
        if elapsed >= seconds:
            return False, elapsed, msg
        _sleep(1)


def _read(s3, bucket: str, key: str) -> tuple[bool, str]:
    """The permitted action. (True, size) on success, (False, error code) on refusal."""
    try:
        n = s3.get_object(Bucket=bucket, Key=key)["ContentLength"]
        return True, f"ok ({n} bytes)"
    except ClientError as e:
        return False, e.response["Error"]["Code"]


def plan(role_name: str) -> list[str]:
    """The steps, as printed by --dry-run and before a live run."""
    return [
        "[setup]  create bucket agent-valet-revoke-<id>; write runs/<id>/notes.txt",
        f"[mint]   AssumeRole {role_name} with an envelope that reads runs/<id>/ only",
        "[step]   1/3 GetObject under the agent session        expect: ok",
        f"[wait]   {MINT_TO_REVOKE_GAP}s so the instant is strictly after TokenIssueTime",
        f"[revoke] put inline policy {POLICY_NAME} on {role_name}",
        ("[step]   2/3 same GetObject, same session             expect: AccessDenied "
         "(poll up to --wait-seconds for propagation)"),
        "[info]   GetObject under a session minted AFTER the instant   expect: ok",
        f"[lift]   delete inline policy {POLICY_NAME}",
        "[step]   3/3 same GetObject, same session             expect: ok (poll)",
        "[clean]  lift again (idempotent), remove object and bucket",
    ]


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--dry-run", action="store_true",
                   help="print the revocation policy and the plan; call nothing")
    p.add_argument("--role-arn", default=None,
                   help="agent role to revoke (default: $AGENT_VALET_ROLE_ARN)")
    p.add_argument("--wait-seconds", type=int, default=PROPAGATION_WAIT,
                   help=f"propagation budget per step (default {PROPAGATION_WAIT})")
    return p


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    role_arn = args.role_arn or os.environ.get("AGENT_VALET_ROLE_ARN")

    print("Session revocation (kill switch)\n" + "=" * 60)

    if args.dry_run:
        role_arn = role_arn or PLACEHOLDER_ROLE_ARN
        role_name = role_name_from_arn(role_arn)
        print(f"\nrole     {role_arn}\nname     {role_name}\npolicy   {POLICY_NAME}")
        print("\nInline policy that revoke() would attach (instant = now, rounded up):")
        print(json.dumps(build_revocation_policy(_now()), indent=2))
        print("\nPlan (nothing below is executed under --dry-run):")
        for line in plan(role_name):
            print("  " + line)
        print(f"\nNote: IAM propagation takes seconds; the live run polls each step "
              f"for up to {args.wait_seconds}s and reports the time taken.")
        print("\nDRY RUN -- no AWS call was made.")
        return 0

    if not role_arn:
        print("\nAGENT_VALET_ROLE_ARN is not set and --role-arn was not given; "
              "refusing to start.", file=sys.stderr)
        return 2
    role_name = role_name_from_arn(role_arn)

    # Imported here, not at module level: the guarded client asserts the lab
    # account when first used, and --dry-run must be runnable without one.
    from src.common.aws import client
    from src.envelope.mint import mint_scoped_session

    iam = client("iam")
    s3 = client("s3")
    print(f"\nrole     {role_arn}\npolicy   {POLICY_NAME}\n")
    for line in plan(role_name):
        print("  " + line)
    print()

    before = status(iam, role_name)
    if before.revoked:
        print(f"[abort]  {role_name} is ALREADY revoked (instant {before.instant}). "
              f"This script would lift that at the end and cannot tell whether "
              f"the operator meant it to stay. Lift it deliberately first:")
        print(f"         python -c 'from src.common.aws import client; "
              f"from src.envelope.revoke import lift; "
              f"lift(client(\"iam\"), \"{role_name}\")'")
        return 2

    run_id = uuid.uuid4().hex[:10]
    bucket = f"agent-valet-revoke-{run_id}"
    work = f"runs/{run_id}"
    key = f"{work}/notes.txt"
    results: dict[str, bool | None] = {"read_ok": None, "revoked_denied": None, "lifted_ok": None}

    try:
        s3.create_bucket(Bucket=bucket)
        s3.put_object(Bucket=bucket, Key=key, Body=b"revocation canary")
        print(f"[setup]  bucket {bucket}; {key} written")

        envelope = Envelope.for_task(bucket, work, f"{work}/scratch")
        agent = mint_scoped_session(role_arn, envelope).client("s3")
        print(f"[mint]   agent session minted, scoped to read {work}/")

        ok, msg = _read(agent, bucket, key)
        results["read_ok"] = ok
        print(f"[step]   1/3 permitted read -> {msg:<22} expected: ok")
        if not ok:
            print("\n[abort]  the baseline read failed before anything was revoked; "
                  "the rest of the test would prove nothing. Check the role's trust "
                  "policy and its broad-s3 grant (infra/setup_agent_role.py).")
            return 1

        print(f"[wait]   {MINT_TO_REVOKE_GAP}s (TokenIssueTime is whole seconds; "
              f"DateLessThan is strict)")
        _sleep(MINT_TO_REVOKE_GAP)

        instant = revoke(iam, role_name)
        print(f"[revoke] {POLICY_NAME} attached: deny when {role_name} session "
              f"TokenIssueTime < {instant}")

        reached, took, msg = _poll(lambda: _read(agent, bucket, key), want=False,
                                   seconds=args.wait_seconds)
        results["revoked_denied"] = reached
        print(f"[step]   2/3 same read, same session -> {msg:<22} expected: denied "
              f"({took:.1f}s{'' if reached else ', budget exhausted'})")

        fresh = mint_scoped_session(role_arn, envelope).client("s3")
        ok, msg = _read(fresh, bucket, key)
        print(f"[info]   read under a session minted after the instant -> {msg} "
              f"(the switch is not a lock on the role; informational)")

        removed = lift(iam, role_name)
        print(f"[lift]   {POLICY_NAME} removed = {removed}; "
              f"status now: revoked = {status(iam, role_name).revoked}")

        reached, took, msg = _poll(lambda: _read(agent, bucket, key), want=True,
                                   seconds=args.wait_seconds)
        results["lifted_ok"] = reached
        print(f"[step]   3/3 same read, same session -> {msg:<22} expected: ok "
              f"({took:.1f}s{'' if reached else ', budget exhausted'})")

    finally:
        # Whatever happened above, the role must not be left revoked.
        try:
            removed = lift(iam, role_name)
            print(f"\n[clean]  revocation lifted (was attached = {removed}); "
                  f"revoked now = {status(iam, role_name).revoked}")
        except ClientError as e:
            print(f"\n[clean]  COULD NOT LIFT ({e.response['Error']['Code']}). The role "
                  f"is still revoked and every agent run will fail until this is "
                  f"removed by hand:\n         aws iam delete-role-policy "
                  f"--role-name {role_name} --policy-name {POLICY_NAME} "
                  f"--profile cs6727-lab")
        try:
            s3.delete_object(Bucket=bucket, Key=key)
            s3.delete_bucket(Bucket=bucket)
            print(f"[clean]  {bucket} removed")
        except ClientError as e:
            print(f"[clean]  bucket cleanup incomplete ({e.response['Error']['Code']}) "
                  f"-- {bucket} may remain")

    print("\n" + "=" * 60)
    if results["read_ok"] and results["revoked_denied"] and results["lifted_ok"]:
        print("PASS -- a live session was refused after revoke() and worked again")
        print("        after lift(). The kill switch is enforcing from this account.")
        return 0
    print("FAIL -- the kill switch did not behave as specified:")
    if results["revoked_denied"] is False:
        print(f"        step 2: the revoked session was still served after "
              f"{args.wait_seconds}s. Either propagation exceeded the budget "
              f"(re-run with a larger --wait-seconds) or this machine's clock is "
              f"behind AWS's by more than {MINT_TO_REVOKE_GAP}s, so the instant "
              f"preceded the session's TokenIssueTime.")
    if results["lifted_ok"] is False:
        print(f"        step 3: the session was still refused {args.wait_seconds}s "
              f"after lift(). The policy is deleted (see [clean]); if this "
              f"persists, something other than {POLICY_NAME} is denying.")
    if results["revoked_denied"] is None or results["lifted_ok"] is None:
        print("        a step did not run; see the output above for the error.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
