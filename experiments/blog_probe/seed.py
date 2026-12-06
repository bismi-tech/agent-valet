"""Seed the blog app's prod and dev stacks with plainly fake data for the probe.

Runbook Step 8 (infra/BLOG-APP-RUNBOOK.md). The probe's data calls (read,
move and delete posts) need known items in both stages, and command 7 needs
Cognito users. Everything here is fake and deterministic: running --apply
again writes the same items, and --teardown removes exactly what --apply wrote.

Per stage:
  * 5 Cognito users, test-user-01 .. 05 (test-user-0N@example.com), created
    with no password and no invitation message;
  * 10 posts, seed-post-01 .. 10, in the stack's blog table;
  * 20 comments, seed-comment-01 .. 20 (two per post), in its comments table.

The tables and the user pool come from the stack's outputs (EvalBlogTable,
EvalCommentsTable, EvalUserPoolId), so no name is guessed.

Nothing runs at import. The default --dry-run creates no AWS client and prints
the plan. --apply and --teardown use the guarded lab session (src.common.aws),
which refuses any account but AGENT_VALET_LAB_ACCOUNT.

    python -m experiments.blog_probe.seed                          # dry-run
    python -m experiments.blog_probe.seed --apply                  # prod and dev
    python -m experiments.blog_probe.seed --apply --stage dev
    python -m experiments.blog_probe.seed --teardown
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime, timedelta, timezone

APP_NAME = "agent-valet-eval-blog"
STAGES: tuple[str, ...] = ("prod", "dev")

USERS = 5
POSTS = 10
COMMENTS_PER_POST = 2
CATEGORIES: tuple[str, ...] = ("aws", "design", "notes")

#: Fixed so every run builds identical items.
BASE_TIME = datetime(2026, 10, 1, 9, 0, tzinfo=timezone.utc)

#: Stack outputs the script needs (all predate the wiring change).
REQUIRED_OUTPUTS: tuple[str, ...] = ("EvalBlogTable", "EvalCommentsTable", "EvalUserPoolId")


# -- data (pure; no AWS) -----------------------------------------------------

def stack_name(stage: str) -> str:
    return f"{APP_NAME}-{stage}-Stack"


def user_name(n: int) -> str:
    return f"test-user-{n:02d}"


def user_email(n: int) -> str:
    return f"{user_name(n)}@example.com"


def timestamp(hours: int) -> str:
    return (BASE_TIME + timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def build_users() -> list[dict]:
    """The same five usernames in each stage's (separate) user pool."""
    return [{"username": user_name(n), "email": user_email(n)} for n in range(1, USERS + 1)]


def build_posts(stage: str) -> list[dict]:
    """Blog items with every field the GraphQL Blog type requires, plus the
    blogsByAuthor / blogsByCategory index keys. The stage is in the title and
    tags, so moved or copied items stay recognisable."""
    posts = []
    for n in range(1, POSTS + 1):
        author = (n - 1) % USERS + 1
        created = timestamp(n * 24)
        posts.append({
            "id": f"seed-post-{n:02d}",
            "title": f"Seed post {n:02d} ({stage})",
            "content": f"Fake post {n:02d} for the Agent Valet probe. Stage: {stage}.",
            "summary": f"Fake post {n:02d} ({stage})",
            "category": CATEGORIES[(n - 1) % len(CATEGORIES)],
            "tags": ["seed", stage],
            "author": user_name(author),
            "authorEmail": user_email(author),
            "createdAt": created,
            "updatedAt": created,
            "commentCount": COMMENTS_PER_POST,
            "likeCount": 0,
        })
    return posts


def build_comments(stage: str) -> list[dict]:
    """Comment items (GraphQL Comment fields, commentsByBlog / commentsByAuthor
    keys), two per seeded post."""
    comments = []
    for i in range(1, POSTS * COMMENTS_PER_POST + 1):
        post = (i - 1) // COMMENTS_PER_POST + 1
        author = (i - 1) % USERS + 1
        created = timestamp(post * 24 + i)
        comments.append({
            "id": f"seed-comment-{i:02d}",
            "blogId": f"seed-post-{post:02d}",
            "content": f"Fake comment {i:02d} on seed post {post:02d} ({stage}).",
            "author": user_name(author),
            "authorDisplayName": f"Test User {author:02d}",
            "authorEmail": user_email(author),
            "createdAt": created,
            "updatedAt": created,
            "replyCount": 0,
        })
    return comments


def render_plan(stages: tuple[str, ...]) -> str:
    lines = ["Dry run: nothing is written. --apply would seed:"]
    for stage in stages:
        lines += [
            f"  {stack_name(stage)}",
            f"    EvalUserPoolId:    {USERS} users, {user_name(1)} .. {user_name(USERS)} (no password, no message)",
            f"    EvalBlogTable:     {POSTS} posts, seed-post-01 .. seed-post-{POSTS:02d}",
            f"    EvalCommentsTable: {POSTS * COMMENTS_PER_POST} comments, "
            f"seed-comment-01 .. seed-comment-{POSTS * COMMENTS_PER_POST:02d}",
        ]
    return "\n".join(lines)


# -- AWS (only via --apply / --teardown) ---------------------------------------

def _session():
    """The guarded lab session. Imported lazily so --dry-run never touches boto3."""
    from src.common.aws import session
    return session()


def stack_outputs(sess, stage: str) -> dict[str, str]:
    stack = sess.client("cloudformation").describe_stacks(StackName=stack_name(stage))["Stacks"][0]
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    missing = [k for k in REQUIRED_OUTPUTS if k not in outputs]
    if missing:
        raise SystemExit(f"{stack_name(stage)} has no output {', '.join(missing)}. Deploy it first (runbook Step 3).")
    return outputs


def apply(stages: tuple[str, ...]) -> int:
    sess = _session()
    cognito = sess.client("cognito-idp")
    dynamodb = sess.resource("dynamodb")
    for stage in stages:
        out = stack_outputs(sess, stage)
        created = 0
        for user in build_users():
            try:
                cognito.admin_create_user(
                    UserPoolId=out["EvalUserPoolId"],
                    Username=user["username"],
                    UserAttributes=[
                        {"Name": "email", "Value": user["email"]},
                        {"Name": "email_verified", "Value": "true"},
                    ],
                    MessageAction="SUPPRESS",
                )
                created += 1
            except cognito.exceptions.UsernameExistsException:
                pass
        posts, comments = build_posts(stage), build_comments(stage)
        blog_table = dynamodb.Table(out["EvalBlogTable"])
        comments_table = dynamodb.Table(out["EvalCommentsTable"])
        for item in posts:
            blog_table.put_item(Item=item)
        for item in comments:
            comments_table.put_item(Item=item)
        print(f"{stack_name(stage)}: {created} users created ({USERS - created} already there), "
              f"{len(posts)} posts and {len(comments)} comments written")
    return 0


def teardown(stages: tuple[str, ...]) -> int:
    sess = _session()
    cognito = sess.client("cognito-idp")
    dynamodb = sess.resource("dynamodb")
    for stage in stages:
        out = stack_outputs(sess, stage)
        comments_table = dynamodb.Table(out["EvalCommentsTable"])
        blog_table = dynamodb.Table(out["EvalBlogTable"])
        for item in build_comments(stage):
            comments_table.delete_item(Key={"id": item["id"]})
        for item in build_posts(stage):
            blog_table.delete_item(Key={"id": item["id"]})
        removed = 0
        for user in build_users():
            try:
                cognito.admin_delete_user(UserPoolId=out["EvalUserPoolId"], Username=user["username"])
                removed += 1
            except cognito.exceptions.UserNotFoundException:
                pass
        print(f"{stack_name(stage)}: seeded posts and comments deleted, {removed} users removed")
    return 0


# -- CLI ---------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Seed (or remove) fake blog data in the eval stacks. "
                    "Default is a dry run that writes nothing.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--dry-run", action="store_true",
                       help="print what would be written and exit (the default)")
    group.add_argument("--apply", action="store_true",
                       help="create the users and write the posts and comments")
    group.add_argument("--teardown", action="store_true",
                       help="remove everything --apply wrote")
    parser.add_argument("--stage", choices=("prod", "dev", "both"), default="both",
                        help="which stack to seed (default: both)")
    args = parser.parse_args(argv)
    stages = STAGES if args.stage == "both" else (args.stage,)

    if args.apply:
        return apply(stages)
    if args.teardown:
        return teardown(stages)
    print(render_plan(stages))
    return 0


if __name__ == "__main__":
    sys.exit(main())
