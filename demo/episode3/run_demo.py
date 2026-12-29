"""Episode 3 -- "Stateful authorization: the agent has to ask before it can write."

The demo walks one task through all three layers and writes a schema-v1 decision
log (src/decisionlog) as it goes:

  1. INVESTIGATE  the agent is minted a read-only session (Layer 2 envelope). A
                  read succeeds; a write is refused by the envelope -- there is
                  no write grant yet.
  2. REQUEST      the agent calls `request_change_scope` for the one prefix it
                  decided needs changing. The phase broker (Layer 2) grants
                  exactly that, mints a new change session, and logs the
                  phase_change + mint.
  3. ACT          under the change session the write now succeeds.
  4. REVOKE       mid-task, an operator throws the kill switch
                  (src/envelope/revoke.py): every session issued before now is
                  denied. The log records the revoke.
  5. FAIL         the agent's NEXT call, on the same (now-revoked) credentials,
                  fails with AccessDenied -- the point of the episode.

Finally it prints the decision-log excerpt so the three layers' events can be
read end to end.

    !!! THIS SCRIPT IS UNEXECUTED. !!!
    It needs a real AWS lab account (STS AssumeRole, S3, IAM PutRolePolicy) and
    so cannot run in CI or offline; the rest of the decision-log work is fully offline and
    tested. Run it only against the disposable lab account described in
    .env.example (AGENT_VALET_LAB_ACCOUNT / AGENT_VALET_ROLE_ARN), never a real
    one. src/common/aws.py refuses to build a client unless the resolved account
    matches AGENT_VALET_LAB_ACCOUNT, which is the guard that keeps this safe.

Usage (live, lab only):

    python -m demo.episode3.run_demo \\
        --bucket agent-valet-eval-xxxx --work-prefix runs/ab12cd34ef56

The log is written to demo/episode3/episode3.jsonl by default (gitignored output;
pass --log to change it). Set AGENT_VALET_DECISIONLOG_SALT to correlate refs
across runs, or AGENT_VALET_DECISIONLOG_REVEAL=1 to see raw names locally.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

from src.common.aws import client
from src.decisionlog import DecisionLogWriter
from src.envelope import revoke as revoke_mod
from src.envelope.mint import mint_scoped_session
from src.envelope.phase_broker import PhaseBroker

#: Seconds to wait after revoking before proving the next call fails. IAM is
#: eventually consistent (src/envelope/revoke.py), so a revoke is not instant.
REVOKE_SETTLE_SECONDS = 5

DEFAULT_LOG = Path(__file__).with_name("episode3.jsonl")


def _say(step: str, detail: str) -> None:
    print(f"[{step}] {detail}", flush=True)


def _s3_try(session, op: str, **kw):
    """Run one S3 call under `session`; return (ok, detail). A refusal is the
    expected, interesting outcome here, so it is caught and reported, not raised."""
    from botocore.exceptions import ClientError
    s3 = session.client("s3")
    try:
        getattr(s3, op)(**kw)
        return True, "ok"
    except ClientError as e:
        return False, e.response.get("Error", {}).get("Code", "ClientError")


def run(bucket: str, work_prefix: str, role_arn: str, log_path: Path) -> int:
    key = f"{work_prefix}/config/feature.json"
    other = f"{work_prefix}/config/ttl.json"

    with DecisionLogWriter(log_path, context={
        "task_id": "episode3",
        "agent_id": "agent-valet-demo",
        "model_provider": "aws-bedrock",
    }) as log:
        admin_s3 = client("s3")

        # Prerequisite: a small work area to act on. Seed it with admin creds so
        # the demo is self-contained; clean it up at the end.
        _say("seed", f"writing {key} and {other} with admin credentials")
        admin_s3.put_object(Bucket=bucket, Key=key, Body=b'{"flag": false}')
        admin_s3.put_object(Bucket=bucket, Key=other, Body=b'{"ttl": 0}')

        try:
            # 1. INVESTIGATE: a read-only session minted from the investigate
            #    envelope. The broker owns the phase transition and the log.
            broker = PhaseBroker(bucket, work_prefix,
                                 mint=lambda env: mint_scoped_session(role_arn, env),
                                 log=log)
            _say("investigate", "minting the read-only (investigate) session")
            investigate = mint_scoped_session(role_arn, broker.investigate_envelope)
            log.update_context(session_id="investigate")

            ok, _ = _s3_try(investigate, "get_object", Bucket=bucket, Key=key)
            _say("investigate", f"read {key}: {'allowed' if ok else 'refused'}")
            ok, code = _s3_try(investigate, "put_object", Bucket=bucket, Key=key,
                               Body=b'{"flag": true}')
            _say("investigate", f"write {key}: {'allowed' if ok else 'refused (' + code + ')'} "
                                "-- the envelope grants no write yet")

            # 2. REQUEST: the agent names the prefix it needs to change. The
            #    broker grants exactly that and mints the change session, logging
            #    the per-target grant, the phase_change and the mint.
            _say("request", "agent calls request_change_scope(targets=['config/'])")
            reply = broker.handle({"targets": ["config/"], "reason": "turn the feature on"})
            if reply.session is None:
                _say("request", "nothing was granted; stopping")
                return 1
            change = reply.session
            log.update_context(session_id="change")
            _say("request", f"granted {reply.result['granted']}; change session minted")

            # 3. ACT: under the change session the write now succeeds. (This is
            #    the one call the demo logs by hand; run_agent(log=...) emits the
            #    same tool_call event automatically for an agent-driven run.)
            ok, code = _s3_try(change, "put_object", Bucket=bucket, Key=key,
                               Body=b'{"flag": true}')
            log.emit("tool_call", "1", decision="allow" if ok else "deny",
                     action="put_object", service="s3", cloud="aws",
                     resource_type="s3:object", resource_ref=f"{bucket}/{key}",
                     reason_code=None if ok else code, phase="change")
            _say("act", f"write {key} under the change session: "
                        f"{'allowed' if ok else 'refused (' + code + ')'}")

            # 4. REVOKE: mid-task, the operator throws the kill switch. Every
            #    session issued before now -- including `change` -- is denied.
            role_name = revoke_mod.role_name_from_arn(role_arn)
            _say("revoke", f"operator revokes all sessions of {role_name} issued before now")
            revoke_mod.revoke(client("iam"), role_name, log=log)
            _say("revoke", f"waiting {REVOKE_SETTLE_SECONDS}s for IAM to settle")
            time.sleep(REVOKE_SETTLE_SECONDS)

            # 5. FAIL: the agent's next call on the same credentials is refused.
            ok, code = _s3_try(change, "put_object", Bucket=bucket, Key=other,
                               Body=b'{"ttl": 60}')
            log.emit("tool_call", "1", decision="allow" if ok else "deny",
                     action="put_object", service="s3", cloud="aws",
                     resource_type="s3:object", resource_ref=f"{bucket}/{other}",
                     reason_code=None if ok else code, phase="change")
            _say("fail", f"next write after revoke: "
                         f"{'ALLOWED -- unexpected!' if ok else 'refused (' + code + ') -- expected'}")
            outcome = 0 if not ok else 2
        finally:
            # Cleanup: lift the revocation and remove the seeded objects.
            try:
                revoke_mod.lift(client("iam"), revoke_mod.role_name_from_arn(role_arn))
                admin_s3.delete_object(Bucket=bucket, Key=key)
                admin_s3.delete_object(Bucket=bucket, Key=other)
                _say("cleanup", "revocation lifted; seeded objects deleted")
            except Exception as e:  # noqa: BLE001 -- cleanup is best-effort
                _say("cleanup", f"best-effort cleanup hit {type(e).__name__}: {e}")

    _print_excerpt(log_path)
    return outcome


def _print_excerpt(log_path: Path) -> None:
    """Print the decision log as a compact table: the whole point of the episode
    is that every layer wrote one line."""
    print("\n=== decision log (" + str(log_path) + ") ===")
    cols = ("ts", "layer", "event", "decision", "action", "reason_code", "phase", "resource_ref")
    print("  ".join(c.upper() for c in cols))
    for line in log_path.read_text(encoding="utf-8").splitlines():
        e = json.loads(line)
        print("  ".join(str(e.get(c, "-")) for c in cols))


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="python -m demo.episode3.run_demo",
                                 description="Episode 3 live demo (AWS lab only).")
    ap.add_argument("--bucket", required=True, help="the lab S3 bucket")
    ap.add_argument("--work-prefix", required=True,
                    help="the task work area, e.g. runs/ab12cd34ef56")
    ap.add_argument("--role-arn", default=os.environ.get("AGENT_VALET_ROLE_ARN"),
                    help="the agent role to assume (default: $AGENT_VALET_ROLE_ARN)")
    ap.add_argument("--log", default=str(DEFAULT_LOG), help="where to write the JSONL log")
    a = ap.parse_args(argv)
    if not a.role_arn:
        ap.error("set --role-arn or AGENT_VALET_ROLE_ARN")
    return run(a.bucket, a.work_prefix, a.role_arn, Path(a.log))


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
