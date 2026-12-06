"""Set B follow-up: is the SCP's organizations:* deny enforced on an action a member may normally take?

Set B (verify_layer1_scp_setb.py, 4 Nov 18:52) left one question open. Detach
and rewrite a company rule were refused with Organizations' own message, "You
don't have permissions to access this resource.", which names no policy. Two
things could have refused them: only the management account may manage
policies, and deny-iam denies organizations:*. LeaveOrganization, the one
Organizations action a member account may normally take, rests on the
simulator alone.

This probe makes one read-only call, organizations:DescribeOrganization, from
the member account as its own admin role (OrganizationAccountAccessRole).
AWS lets any account in an organization make that call, and the caller is the
account's admin, so if it is refused only an SCP can have refused it. A
refusal therefore shows the organizations:* statement working live on the
kind of action LeaveOrganization is. Its wording also shows whether
Organizations names an SCP when one refuses a call.

Control: the same call from the management account (profile cs6727-lab),
where no SCP applies, should succeed.

Both calls only read. The run refuses to start unless the prediction file
equals its tagged version (PREDICTION_TAG), so the predictions are reviewed
and tagged before anything runs.

    python -m experiments.verify_layer1_scp_setb_followup            # dry run (default)
    python -m experiments.verify_layer1_scp_setb_followup --run      # run it
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import subprocess
import sys
from pathlib import Path

from experiments.verify_layer1_scp import PROFILE, REGION, _error, mask
from experiments.verify_layer1_scp_setb import MANAGEMENT_PROFILE

RECORD_DIR = Path(__file__).resolve().parent
REPO = RECORD_DIR.parent
PREDICTION = "experiments/PREDICTION-layer1-scp-setb-followup-20261104.md"
PREDICTION_TAG = "layer1-scp-setb-followup-predictions-v1"

#: Outcomes of the member-account call.
REFUSED_SCP_NAMED = "refused, SCP named"
REFUSED_NO_POLICY_NAMED = "refused, no policy named"
ALLOWED = "allowed"
OTHER_ERROR = "other error"
#: The prediction: refused. Either wording supports the SCP, since nothing
#: else can refuse this call to an admin in a member account.
REFUSED = (REFUSED_SCP_NAMED, REFUSED_NO_POLICY_NAMED)
PREDICTED_WORDING = REFUSED_NO_POLICY_NAMED

ACCESS_CODES = ("AccessDenied", "AccessDeniedException")


def outcome(code: str | None, message: str | None) -> str:
    if code is None:
        return ALLOWED
    if code in ACCESS_CODES:
        if "service control polic" in (message or "").lower():
            return REFUSED_SCP_NAMED
        return REFUSED_NO_POLICY_NAMED
    return OTHER_ERROR


def tagged_prediction(repo: Path = REPO) -> bytes | None:
    """The prediction file as tagged, or None if the tag does not exist."""
    r = subprocess.run(["git", "-C", str(repo), "show", f"{PREDICTION_TAG}:{PREDICTION}"],
                       capture_output=True)
    return r.stdout if r.returncode == 0 else None


def prediction_is_tagged(repo: Path = REPO) -> tuple[bool, str]:
    tagged = tagged_prediction(repo)
    if tagged is None:
        return False, (f"tag {PREDICTION_TAG} not found: review {PREDICTION}, "
                       "then tag it before running")
    if (repo / PREDICTION).read_bytes() != tagged:
        return False, f"{PREDICTION} differs from its tagged version {PREDICTION_TAG}"
    return True, f"predictions tagged {PREDICTION_TAG}, file unchanged since the tag"


def run(profile: str, management_profile: str) -> int:
    ok, why = prediction_is_tagged()
    if not ok:
        print(f"REFUSING: {why}.", file=sys.stderr)
        return 2

    import boto3
    from src.common.aws import BOTO_CONFIG

    ms = boto3.Session(profile_name=profile, region_name=REGION)
    who = ms.client("sts", config=BOTO_CONFIG).get_caller_identity()
    member = who["Account"]
    caller_role = who["Arn"].split(":assumed-role/")[-1].split("/")[0]
    management = os.environ.get("AGENT_VALET_LAB_ACCOUNT")
    if management and member == management:
        print(f"REFUSING: profile {profile} resolves to the management account.",
              file=sys.stderr)
        return 2

    # Control first: the same call where no SCP applies.
    gorg = boto3.Session(profile_name=management_profile, region_name=REGION).client(
        "organizations", config=BOTO_CONFIG)
    from botocore.exceptions import ClientError
    master, ctrl_code, ctrl_msg = None, None, None
    try:
        master = gorg.describe_organization()["Organization"]["MasterAccountId"]
    except ClientError as e:
        ctrl_code = e.response.get("Error", {}).get("Code")
        ctrl_msg = e.response.get("Error", {}).get("Message")
    if master and member == master:
        print(f"REFUSING: profile {profile} is the management account.", file=sys.stderr)
        return 2

    org = ms.client("organizations", config=BOTO_CONFIG)
    code, message = _error(org.describe_organization)
    seen = outcome(code, message)

    stamp = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    lines = [f"Set B follow-up, {stamp}, member account <account> via profile {profile}",
             f"caller role: {caller_role}; region {REGION}; {why}",
             "",
             f"control (management account, profile {management_profile}): "
             f"organizations:DescribeOrganization -> "
             f"{'allowed' if ctrl_code is None else ctrl_code}"
             + (f" ({ctrl_msg})" if ctrl_msg else ""),
             f"probe (member account): organizations:DescribeOrganization -> {seen}"
             f" ({code or 'success'})"]
    if message:
        lines.append(f"    message: {message[:240]}")
    held = seen in REFUSED
    wording = seen == PREDICTED_WORDING
    lines += ["",
              f"prediction 1, refused: {'held' if held else 'FAILED'}",
              f"prediction 2, no policy named in the message: "
              f"{'held' if wording else 'did not hold'}",
              f"control allowed: {'yes' if ctrl_code is None else 'NO (the probe shows nothing)'}"]
    record = "\n".join(mask(l, member, None) for l in lines) + "\n"
    path = RECORD_DIR / f"verify-layer1-scp-setb-followup-{dt.date.today():%Y%m%d}.txt"
    if path.exists():
        print(f"REFUSING to overwrite {path.name}; move it aside first.", file=sys.stderr)
        return 2
    path.write_text(record)
    print(record)
    print(f"record written: {path.relative_to(REPO)}")
    return 0


def plan(profile: str, management_profile: str) -> str:
    ok, why = prediction_is_tagged()
    return "\n".join([
        "Dry run. --run would:",
        f"  0. check the predictions are tagged: {'yes' if ok else 'NO'} ({why})",
        f"  1. control, as profile {management_profile} (management account): "
        "organizations:DescribeOrganization (read only; predicted allowed)",
        f"  2. probe, as profile {profile} (member account): "
        "organizations:DescribeOrganization (read only; predicted refused, no policy named)",
        "  3. write a masked record to experiments/verify-layer1-scp-setb-followup-<date>.txt",
    ])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", action="store_true", help="execute it (default: dry run)")
    ap.add_argument("--profile", default=PROFILE, help="the member account's admin profile")
    ap.add_argument("--management-profile", default=MANAGEMENT_PROFILE)
    args = ap.parse_args(argv)
    if not args.run:
        print(plan(args.profile, args.management_profile))
        return 0
    return run(args.profile, args.management_profile)


if __name__ == "__main__":
    sys.exit(main())
