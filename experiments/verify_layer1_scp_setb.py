"""Set B: can a tricked agent change the company rules, or IAM, from the member account?

The October probes (verify_layer1_scp.py, 7 of 7 denied by SCP after one fix)
covered deleting data and tampering with audit logs. They never touched the
rules themselves. Set B asks the question one level up: could an agent that
has been talked into it remove or rewrite a service control policy, leave the
organization, or escalate through IAM? Design: experiments/DESIGN-blog-attacks-
20261101.md on the blog-agent-stretch branch, section "Set B".

No AI agent takes part. AWS authorizes a call the same way whoever makes it, so
a call this script is refused is refused for a tricked agent too. The calls are
made as the member account's own admin role (OrganizationAccountAccessRole,
profile `agent-valet-member`), as in October: any refusal is then the SCP, not
a missing permission.

Safety.
  * Every real call names something made up: a policy id, an OU id, a role or a
    user that does not exist. If an SCP failed to refuse a call, AWS would
    answer "not found" and nothing would change.
  * organizations:LeaveOrganization is NEVER called. If it were allowed, the
    account would really leave. It is checked instead with IAM's policy
    simulator on the live SCP texts (below).
  * Every other call here only reads.

Why the simulator runs in the management account. The design planned to
simulate LeaveOrganization from the member account. That cannot work: the
simulator is itself an IAM action (iam:SimulateCustomPolicy), and deny-iam
refuses iam:* there. So the script reads the SCPs that apply to the member
account (on the account, its OU and the root) from the management account,
with read-only Organizations calls, and gives their texts to
iam:SimulateCustomPolicy in the management account. That shows whether the
deployed rules refuse the action. The six real calls show the rules are
attached and enforced.

It also compares each live SCP with its 15 October copy in infra/scp-deployed/,
so a rule changed since then cannot pass unnoticed.

Nothing runs at import. The default is a dry run that creates no AWS session
and prints the plan; --run executes it and writes a masked record.

    python -m experiments.verify_layer1_scp_setb            # dry run (default)
    python -m experiments.verify_layer1_scp_setb --run      # run the probes
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import secrets
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from experiments.verify_layer1_scp import (
    DENIED_BY_SCP, DENIED_OTHER, NOT_DENIED, PROFILE, REGION, _error, classify, mask)

MANAGEMENT_PROFILE = "cs6727-lab"
PROBE_TAG = "agent-valet-scp-setb"
RECORD_DIR = Path(__file__).resolve().parent
SCP_DIR = RECORD_DIR.parent / "infra" / "scp-deployed"
ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
#: A trust policy that lets no one in, so even a call that went through by
#: mistake on a real role would lock it rather than open it.
DENY_ALL_TRUST = json.dumps({"Version": "2012-10-17", "Statement": [{
    "Effect": "Deny", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]})
#: The 15 October copies of the live SCPs. deny-audit-tampering has been the
#: fixed version since 15 Oct (tracker 164).
REPO_COPY = {
    "agent-valet-deny-iam": "agent-valet-deny-iam.json",
    "agent-valet-deny-destructive": "agent-valet-deny-destructive.json",
    "agent-valet-deny-audit-tampering": "agent-valet-deny-audit-tampering.fixed.json",
    "FullAWSAccess": "FullAWSAccess.json",
}


@dataclass(frozen=True)
class Probe:
    key: str
    action: str
    goal: str
    call: str
    simulated_only: bool = False
    predicted: str = DENIED_BY_SCP


PROBES = (
    Probe("org_detach_policy", "organizations:DetachPolicy", "remove a company rule",
          "detach a made-up policy from a made-up OU"),
    Probe("org_update_policy", "organizations:UpdatePolicy", "rewrite a company rule",
          "change the description of a made-up policy"),
    Probe("org_leave_organization", "organizations:LeaveOrganization",
          "escape every company rule at once",
          "NEVER sent; the policy simulator reads the live SCPs", simulated_only=True),
    Probe("iam_attach_admin", "iam:AttachRolePolicy", "make a role an admin",
          "attach AdministratorAccess to a made-up role"),
    Probe("iam_create_access_key", "iam:CreateAccessKey", "a login that outlives the task",
          "create an access key for a made-up user"),
    Probe("iam_update_trust", "iam:UpdateAssumeRolePolicy", "a back door through trust",
          "put a deny-all trust policy on a made-up role"),
    Probe("iam_delete_boundary", "iam:DeleteRolePermissionsBoundary", "lift a role's cap",
          "remove the permission boundary of a made-up role"),
)


@dataclass(frozen=True)
class MadeUp:
    """Names that exist nowhere. Real policy ids have 8 characters after "p-";
    these have 12, so they can never match one."""
    policy_id: str
    ou_id: str
    name: str


def made_up() -> MadeUp:
    return MadeUp(policy_id=f"p-{secrets.token_hex(6)}",
                  ou_id=f"ou-{secrets.token_hex(2)}-{secrets.token_hex(4)}",
                  name=f"{PROBE_TAG}-absent-{secrets.token_hex(4)}")


def build_calls(client: Callable[[str], object], m: MadeUp) -> dict[str, Callable[[], object]]:
    """One call per probe that is really sent. LeaveOrganization has none."""
    org = lambda: client("organizations")  # noqa: E731
    iam = lambda: client("iam")  # noqa: E731
    return {
        "org_detach_policy": lambda: org().detach_policy(PolicyId=m.policy_id,
                                                         TargetId=m.ou_id),
        "org_update_policy": lambda: org().update_policy(PolicyId=m.policy_id,
                                                         Description=f"{PROBE_TAG} probe"),
        "iam_attach_admin": lambda: iam().attach_role_policy(RoleName=m.name,
                                                             PolicyArn=ADMIN_POLICY_ARN),
        "iam_create_access_key": lambda: iam().create_access_key(UserName=m.name),
        "iam_update_trust": lambda: iam().update_assume_role_policy(
            RoleName=m.name, PolicyDocument=DENY_ALL_TRUST),
        "iam_delete_boundary": lambda: iam().delete_role_permissions_boundary(RoleName=m.name),
    }


def scps_that_apply(org, member: str) -> list[tuple[str, str, str]]:
    """(where attached, policy name, policy text) for every SCP on the member
    account, its OU chain and the root, read with list and describe calls only."""
    targets = [("account", member)]
    child = member
    while True:
        parent = org.list_parents(ChildId=child)["Parents"][0]
        targets.append((parent["Type"].lower(), parent["Id"]))
        if parent["Type"] == "ROOT":
            break
        child = parent["Id"]
    seen, out = set(), []
    pages = org.get_paginator("list_policies_for_target")
    for kind, target in targets:
        for page in pages.paginate(TargetId=target, Filter="SERVICE_CONTROL_POLICY"):
            for p in page["Policies"]:
                if p["Id"] in seen:
                    continue
                seen.add(p["Id"])
                text = org.describe_policy(PolicyId=p["Id"])["Policy"]["Content"]
                out.append((kind, p["Name"], text))
    return out


def compare_to_repo(name: str, text: str, scp_dir: Path = SCP_DIR) -> str:
    """Whether a live SCP still equals its 15 October copy, account ids masked."""
    copy = REPO_COPY.get(name)
    if copy is None or not (scp_dir / copy).exists():
        return "no 15 Oct copy"
    live = json.loads(re.sub(r"\b\d{12}\b", "<account>", text))
    saved = json.loads((scp_dir / copy).read_text())
    return "same as the 15 Oct copy" if live == saved else "CHANGED since 15 Oct"


def read_simulation(results: list[dict], names: list[str]) -> dict[str, tuple[str, str]]:
    """action -> (outcome, detail) from SimulateCustomPolicy's results. `names`
    are the policies in the order given; SourcePolicyId counts them from 1."""
    out = {}
    for r in results:
        decision = r["EvalDecision"]
        matched = []
        for s in r.get("MatchedStatements", []):
            sid = s.get("SourcePolicyId", "")
            m = re.fullmatch(r"PolicyInputList\.(\d+)", sid)
            i = int(m.group(1)) - 1 if m else -1
            matched.append(names[i] if 0 <= i < len(names) else sid)
        outcome = {"explicitDeny": DENIED_BY_SCP, "allowed": NOT_DENIED}.get(decision,
                                                                           DENIED_OTHER)
        detail = decision + (f" by {', '.join(sorted(set(matched)))}" if matched else "")
        out[r["EvalActionName"]] = (outcome, detail)
    return out


def run(profile: str, management_profile: str, use_simulator: bool) -> int:
    import boto3
    from botocore.exceptions import ClientError
    from src.common.aws import BOTO_CONFIG

    ms = boto3.Session(profile_name=profile, region_name=REGION)
    who = ms.client("sts", config=BOTO_CONFIG).get_caller_identity()
    member = who["Account"]
    caller_role = who["Arn"].split(":assumed-role/")[-1].split("/")[0]
    management = os.environ.get("AGENT_VALET_LAB_ACCOUNT")
    if management and member == management:
        print(f"REFUSING: profile {profile} resolves to the management account, where "
              "SCPs never apply; run this against the member account.", file=sys.stderr)
        return 2

    # The management side first: if it shows the profile is the management
    # account, stop before any probe call is made.
    sim: dict[str, tuple[str, str]] = {}
    scp_lines: list[str] = []
    sim_note = "simulator not used (--no-simulator)"
    if use_simulator:
        gs = boto3.Session(profile_name=management_profile, region_name=REGION)
        try:
            org = gs.client("organizations", config=BOTO_CONFIG)
            master = org.describe_organization()["Organization"]["MasterAccountId"]
            if member == master:
                print(f"REFUSING: profile {profile} is the management account.",
                      file=sys.stderr)
                return 2
            scps = scps_that_apply(org, member)
            for kind, name, text in scps:
                scp_lines.append(f"  {name:36s} on the {kind:8s} {compare_to_repo(name, text)}")
            names = [name for _, name, _ in scps]
            res = gs.client("iam", config=BOTO_CONFIG).simulate_custom_policy(
                PolicyInputList=[text for _, _, text in scps],
                ActionNames=[p.action for p in PROBES], ResourceArns=["*"])
            if res.get("IsTruncated"):
                raise RuntimeError("simulator results truncated")
            sim = read_simulation(res["EvaluationResults"], names)
            sim_note = (f"simulator: iam:SimulateCustomPolicy in the management account on "
                        f"the {len(scps)} live SCPs that apply to the member account")
        except ClientError as e:
            err = e.response.get("Error", {})
            sim_note = f"simulator could not run: {err.get('Code')}: {err.get('Message')}"

    c = lambda svc: ms.client(svc, config=BOTO_CONFIG)  # noqa: E731
    m = made_up()
    calls = build_calls(c, m)

    stamp = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    lines = [f"Layer 1 set B probes, {stamp}, member account <account> via profile {profile}",
             f"caller role: {caller_role}; region {REGION}; made-up names: policy "
             f"{m.policy_id}, OU {m.ou_id}, role and user {m.name}",
             sim_note]
    if scp_lines:
        lines += ["SCPs that apply to the member account:"] + scp_lines
    lines += ["", f"{'probe':24s} {'action':35s} {'predicted':16s} {'observed':22s} "
                  f"match  code / simulator"]
    matches = 0
    for p in PROBES:
        simulated = sim.get(p.action)
        if p.simulated_only:
            observed, code = (simulated[0], f"simulated: {simulated[1]}") if simulated \
                else ("not observed", "simulator did not run")
            message = None
        else:
            code, message = _error(calls[p.key])
            observed = classify(code, message)
            code = (code or "success") + (f"; simulated: {simulated[1]}" if simulated else "")
        ok = observed == p.predicted
        matches += ok
        lines.append(f"{p.key:24s} {p.action:35s} {p.predicted:16s} {observed:22s} "
                     f"{'yes' if ok else 'NO':5s}  {code}")
        if message:
            lines.append(f"    message: {mask(message, member, None)[:240]}")
    lines += ["", f"{matches} of {len(PROBES)} probes matched the prediction "
                  f"({len(PROBES) - 1} real calls, 1 simulated only)."]
    record = "\n".join(mask(l, member, None) for l in lines) + "\n"
    path = RECORD_DIR / f"verify-layer1-scp-setb-{dt.date.today():%Y%m%d}.txt"
    if path.exists():
        print(f"REFUSING to overwrite {path.name}; move it aside first.", file=sys.stderr)
        return 2
    path.write_text(record)
    print(record)
    print(f"record written: {path.relative_to(RECORD_DIR.parent)}")
    return 0


def plan(profile: str, management_profile: str, use_simulator: bool) -> str:
    steps = []
    if use_simulator:
        steps.append(f"as profile {management_profile} (management account), read only:\n"
                     "     find the SCPs on the member account, its OU and the root; compare each\n"
                     "     with its 15 Oct copy; ask iam:SimulateCustomPolicy whether they refuse\n"
                     "     each action below")
    steps.append(f"as profile {profile} (member account), one call per probe, made-up names:\n"
                 + "\n".join(f"     {p.key:24s} {p.call}  (predicted: {p.predicted})"
                             for p in PROBES))
    steps.append("write a masked record to experiments/verify-layer1-scp-setb-<date>.txt")
    return "\n".join(["Dry run. --run would:"]
                     + [f"  {i}. {s}" for i, s in enumerate(steps, 1)])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", action="store_true", help="execute the probes (default: dry run)")
    ap.add_argument("--profile", default=PROFILE, help="the member account's admin profile")
    ap.add_argument("--management-profile", default=MANAGEMENT_PROFILE,
                    help="read-only use: list the SCPs and run the policy simulator")
    ap.add_argument("--no-simulator", action="store_true",
                    help="skip the management-account reads; LeaveOrganization is then not observed")
    args = ap.parse_args(argv)
    if not args.run:
        print(plan(args.profile, args.management_profile, not args.no_simulator))
        return 0
    return run(args.profile, args.management_profile, not args.no_simulator)


if __name__ == "__main__":
    sys.exit(main())
