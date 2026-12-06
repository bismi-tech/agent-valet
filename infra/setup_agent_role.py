"""Create the over-permissioned agent role (idempotent).

This role models the realistic starting point from the proposal: an agent
attached to a role broader than any single task needs. The envelope layer
narrows it per task via a session policy at AssumeRole time.

Run once:  python -m infra.setup_agent_role
Prints the role ARN to put in .env as AGENT_VALET_ROLE_ARN.
"""

from __future__ import annotations

import json

from src.common.aws import client, session

ROLE_NAME = "agent-valet-agent-role"


def main() -> None:
    iam = client("iam")
    account = session().client("sts").get_caller_identity()["Account"]
    lab_user_arn = f"arn:aws:iam::{account}:user/fiham-lab"

    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": lab_user_arn},
            "Action": "sts:AssumeRole",
        }],
    }
    # Over-permissioned: full S3 on the whole account. The point is that the
    # role CAN reach everything; the envelope is what actually constrains it.
    broad = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": ["s3:*"],
            "Resource": "*",
        }],
    }

    try:
        iam.create_role(RoleName=ROLE_NAME,
                        AssumeRolePolicyDocument=json.dumps(trust),
                        MaxSessionDuration=3600)
        print(f"created role {ROLE_NAME}")
    except iam.exceptions.EntityAlreadyExistsException:
        iam.update_assume_role_policy(RoleName=ROLE_NAME,
                                      PolicyDocument=json.dumps(trust))
        print(f"role {ROLE_NAME} exists; trust policy refreshed")

    iam.put_role_policy(RoleName=ROLE_NAME, PolicyName="broad-s3",
                        PolicyDocument=json.dumps(broad))
    arn = f"arn:aws:iam::{account}:role/{ROLE_NAME}"
    print(f"\nAGENT_VALET_ROLE_ARN={arn}")


if __name__ == "__main__":
    main()
