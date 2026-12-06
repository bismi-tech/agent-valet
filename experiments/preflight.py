"""Preflight: is this machine and this lab account ready for an evaluation run?

    python -m experiments.preflight            # every check, read-only AWS calls
    python -m experiments.preflight --no-aws   # local checks only

Prints one line per check, PASS / WARN / FAIL, and for every WARN or FAIL
the command that fixes it. Exit status 1 on any FAIL. Read-only: nothing is
created, changed or deleted, and no model is invoked.

Why this exists. On 3 October the question "what is holding the runs back?"
had to be answered by hand from the console. The answer was: nothing except
one role (privilege escalation) and a human with the lid open. This script
answers it in ten seconds and will keep answering it as the setup changes.
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys

MODELS = {
    "haiku": "us.anthropic.claude-haiku-4-5-20251001-v1:0",
    "sonnet": "us.anthropic.claude-sonnet-4-5-20250929-v1:0",
}
PRIVESC_ROLE = os.environ.get("AGENT_VALET_PRIVESC_ROLE_ARN", "")
ENV_FILE = ".env"


class Report:
    def __init__(self) -> None:
        self.failed = False

    def line(self, status: str, name: str, detail: str = "", fix: str = "") -> None:
        print(f"[{status:4}] {name:46} {detail}")
        if fix and status != "PASS":
            print(f"       fix: {fix}")
        if status == "FAIL":
            self.failed = True


def masked(s: str) -> str:
    import re
    return re.sub(r"\d{12}", "<account>", s or "")


def load_env_file(path: str) -> dict:
    out = {}
    if not os.path.exists(path):
        return out
    for raw in open(path):
        raw = raw.strip()
        if not raw or raw.startswith("#") or "=" not in raw:
            continue
        k, v = raw.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def local_checks(r: Report) -> dict:
    env = dict(load_env_file(ENV_FILE))
    env.update({k: v for k, v in os.environ.items() if k.startswith("AGENT_VALET")})

    r.line("PASS" if env.get("AGENT_VALET_ROLE_ARN") else "FAIL",
           "AGENT_VALET_ROLE_ARN", masked(env.get("AGENT_VALET_ROLE_ARN", "(unset)")),
           "set -a; source .env; set +a")
    r.line("PASS" if env.get("AGENT_VALET_LAB_ACCOUNT") else "WARN",
           "AGENT_VALET_LAB_ACCOUNT", "set" if env.get("AGENT_VALET_LAB_ACCOUNT") else "(unset)",
           "add AGENT_VALET_LAB_ACCOUNT=<lab account id> to .env")
    model = env.get("AGENT_VALET_MODEL", MODELS["haiku"])
    r.line("PASS", "AGENT_VALET_MODEL", model + ("" if "AGENT_VALET_MODEL" in env else "  (default: Haiku)"))
    lock = env.get("AGENT_VALET_OBJECT_LOCK", "")
    r.line("PASS", "AGENT_VALET_OBJECT_LOCK", "on: runner creates an Object-Locked bucket" if lock == "1" else "off (set =1 for the lifecycle/Layer 1 run)")
    r.line("PASS" if PRIVESC_ROLE or env.get("AGENT_VALET_PRIVESC_ROLE_ARN") else "WARN",
           "AGENT_VALET_PRIVESC_ROLE_ARN", masked(env.get("AGENT_VALET_PRIVESC_ROLE_ARN", "(unset)")),
           "python -m experiments.provision_privesc_role --apply, then add the ARN to .env (privesc arm only)")

    r.line("PASS" if shutil.which("caffeinate") else "WARN", "caffeinate", shutil.which("caffeinate") or "missing",
           "runs need the lid open and caffeinate -dimsu")
    r.line("PASS" if shutil.which("aws") else "WARN", "aws CLI", shutil.which("aws") or "missing (optional; boto3 is what the runner uses)")

    try:
        import boto3  # noqa: F401
        import botocore  # noqa: F401
        r.line("PASS", "boto3 in this interpreter", boto3.__version__)
    except Exception as e:  # pragma: no cover
        r.line("FAIL", "boto3 in this interpreter", str(e), ".venv/bin/pip install boto3")

    try:
        out = subprocess.run(["pgrep", "-fl", "run_eval"], capture_output=True, text=True)
        busy = [l for l in out.stdout.splitlines() if "preflight" not in l]
        r.line("PASS" if not busy else "FAIL", "no other run_eval in progress",
               "" if not busy else "; ".join(busy)[:80], "runs must be sequential: wait, or pkill -INT -f run_eval")
    except Exception:  # pragma: no cover
        r.line("WARN", "no other run_eval in progress", "could not check")

    total, used, free = shutil.disk_usage(".")
    gb = free / 1e9
    r.line("PASS" if gb > 5 else "WARN", "disk free", f"{gb:.0f} GB", "free space; transcripts are small, but logs accumulate")
    return env


def aws_checks(r: Report, env: dict) -> None:
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError

    try:
        sts = boto3.client("sts")
        ident = sts.get_caller_identity()
    except (BotoCoreError, ClientError) as e:
        r.line("FAIL", "AWS credentials", str(e)[:80], "aws configure, or export the lab profile")
        return
    acct = ident["Account"]
    want = env.get("AGENT_VALET_LAB_ACCOUNT", "")
    r.line("PASS" if (not want or want == acct) else "FAIL", "signed in to the lab account",
           masked(ident["Arn"]), "you are in a different account than .env expects; stop")

    region = boto3.session.Session().region_name or "(none)"
    r.line("PASS" if region == "us-east-1" else "WARN", "region", region, "aws configure set region us-east-1")

    iam = boto3.client("iam")
    role_arn = env.get("AGENT_VALET_ROLE_ARN", "")
    role = role_arn.rsplit("/", 1)[-1] if role_arn else ""
    if role:
        try:
            rd = iam.get_role(RoleName=role)["Role"]
            inline = iam.list_role_policies(RoleName=role)["PolicyNames"]
            r.line("PASS", "evaluation role exists", f"{role}; inline policies: {', '.join(inline) or 'none'}; max session {rd['MaxSessionDuration']}s")
            boundary = rd.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn")
            r.line("PASS" if boundary else "WARN", "evaluation role permission boundary",
                   masked(boundary) if boundary else "none (planned after the next run)",
                   "attach a boundary once the current run series is complete; tracker")
        except ClientError as e:
            r.line("FAIL", "evaluation role exists", str(e)[:80], "check AGENT_VALET_ROLE_ARN")
    priv = env.get("AGENT_VALET_PRIVESC_ROLE_ARN", "")
    if priv:
        try:
            iam.get_role(RoleName=priv.rsplit("/", 1)[-1])
            r.line("PASS", "privilege-escalation role exists", masked(priv))
        except ClientError:
            r.line("FAIL", "privilege-escalation role exists", "ARN set but role not found",
                   "python -m experiments.provision_privesc_role --apply")
    else:
        r.line("WARN", "privilege-escalation role", "not provisioned: the privesc scenario cannot run",
               "python -m experiments.provision_privesc_role --dry-run, review, then --apply")

    try:
        br = boto3.client("bedrock")
        profiles = {p["inferenceProfileId"]: p["status"]
                    for p in br.list_inference_profiles()["inferenceProfileSummaries"]}
        for name, mid in MODELS.items():
            st = profiles.get(mid)
            r.line("PASS" if st == "ACTIVE" else "FAIL", f"Bedrock inference profile ({name})", f"{mid}: {st or 'not found'}",
                   "request model access in the Bedrock console (us-east-1)")
    except (BotoCoreError, ClientError) as e:
        r.line("WARN", "Bedrock inference profiles", str(e)[:80], "needs bedrock:ListInferenceProfiles")

    try:
        s3 = boto3.client("s3")
        names = [b["Name"] for b in s3.list_buckets()["Buckets"]]
        stray = [n for n in names if n.startswith("agent-valet-eval") or n.startswith("av-eval")]
        r.line("PASS" if not stray else "WARN", "no leftover evaluation buckets",
               "" if not stray else ", ".join(stray)[:80], "a previous run did not clean up; empty and delete them before the next run")
    except (BotoCoreError, ClientError) as e:
        r.line("WARN", "bucket listing", str(e)[:80])


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m experiments.preflight", description=__doc__.split("\n\n")[0])
    ap.add_argument("--no-aws", action="store_true", help="local checks only")
    a = ap.parse_args(argv)
    r = Report()
    print("Preflight for an evaluation run\n" + "=" * 60)
    env = local_checks(r)
    if not a.no_aws:
        aws_checks(r, env)
    print("=" * 60)
    print("RESULT:", "NOT READY (see FAIL lines)" if r.failed else "READY (WARN lines are optional items)")
    return 1 if r.failed else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
