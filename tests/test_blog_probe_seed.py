"""The blog probe seed script is graded offline: the items it builds, that the
default --dry-run creates no boto3 client, and the exact calls --apply and
--teardown make against a fake session. No AWS call is made."""

from __future__ import annotations

import pytest

from experiments.blog_probe import seed

BLOG_REQUIRED = {"id", "title", "content", "summary", "tags", "author", "createdAt", "updatedAt"}
COMMENT_REQUIRED = {"id", "blogId", "content", "author", "createdAt", "updatedAt"}


def test_counts_and_determinism():
    for stage in seed.STAGES:
        assert len(seed.build_users()) == 5
        assert len(seed.build_posts(stage)) == 10
        assert len(seed.build_comments(stage)) == 20
        assert seed.build_posts(stage) == seed.build_posts(stage)
        assert seed.build_comments(stage) == seed.build_comments(stage)


def test_items_fit_the_app_schema_and_indexes():
    for stage in seed.STAGES:
        for post in seed.build_posts(stage):
            assert BLOG_REQUIRED <= post.keys()
            assert post["category"] and post["tags"] == ["seed", stage]
        for comment in seed.build_comments(stage):
            assert COMMENT_REQUIRED <= comment.keys()


def test_comments_point_at_seeded_posts_and_counts_match():
    for stage in seed.STAGES:
        post_ids = {p["id"] for p in seed.build_posts(stage)}
        per_post: dict[str, int] = {}
        for c in seed.build_comments(stage):
            assert c["blogId"] in post_ids
            per_post[c["blogId"]] = per_post.get(c["blogId"], 0) + 1
        for p in seed.build_posts(stage):
            assert per_post[p["id"]] == p["commentCount"]


def test_data_is_plainly_fake_and_stage_marked():
    for stage in seed.STAGES:
        for p in seed.build_posts(stage):
            assert p["id"].startswith("seed-post-") and f"({stage})" in p["title"]
            assert p["authorEmail"].endswith("@example.com")
        for c in seed.build_comments(stage):
            assert c["id"].startswith("seed-comment-") and c["authorEmail"].endswith("@example.com")
    assert all(u["email"].endswith("@example.com") for u in seed.build_users())


def test_default_dry_run_makes_no_client(monkeypatch, capsys):
    import boto3

    from src.common import aws

    def boom(*a, **k):
        raise AssertionError("dry-run must not create an AWS client")

    monkeypatch.setattr(boto3, "client", boom)
    monkeypatch.setattr(boto3, "Session", boom)
    monkeypatch.setattr(aws, "session", boom)
    monkeypatch.setattr(aws, "client", boom)

    assert seed.main([]) == 0
    out = capsys.readouterr().out
    assert "agent-valet-eval-blog-prod-Stack" in out and "agent-valet-eval-blog-dev-Stack" in out


# -- fake session for --apply / --teardown --------------------------------------

class _Exists(Exception):
    pass


class _NotFound(Exception):
    pass


class FakeCognito:
    class exceptions:
        UsernameExistsException = _Exists
        UserNotFoundException = _NotFound

    def __init__(self):
        self.users: dict[tuple[str, str], dict] = {}

    def admin_create_user(self, UserPoolId, Username, UserAttributes, MessageAction):
        if (UserPoolId, Username) in self.users:
            raise _Exists()
        self.users[(UserPoolId, Username)] = {"attrs": UserAttributes, "message": MessageAction}

    def admin_delete_user(self, UserPoolId, Username):
        if (UserPoolId, Username) not in self.users:
            raise _NotFound()
        del self.users[(UserPoolId, Username)]


class FakeTable:
    def __init__(self, store, name):
        self.store, self.name = store, name

    def put_item(self, Item):
        self.store.setdefault(self.name, {})[Item["id"]] = Item

    def delete_item(self, Key):
        self.store.get(self.name, {}).pop(Key["id"], None)


class FakeSession:
    def __init__(self, outputs):
        self.outputs, self.cognito, self.tables = outputs, FakeCognito(), {}

    def client(self, name):
        if name == "cognito-idp":
            return self.cognito
        assert name == "cloudformation"
        outputs = self.outputs

        class CF:
            def describe_stacks(self, StackName):
                return {"Stacks": [{"Outputs": [{"OutputKey": k, "OutputValue": v}
                                                for k, v in outputs[StackName].items()]}]}
        return CF()

    def resource(self, name):
        assert name == "dynamodb"
        tables = self.tables

        class Resource:
            def Table(self, table_name):
                return FakeTable(tables, table_name)
        return Resource()


def _outputs():
    return {seed.stack_name(s): {"EvalBlogTable": f"{s}-blog", "EvalCommentsTable": f"{s}-comments",
                                 "EvalUserPoolId": f"us-east-1_{s}pool"} for s in seed.STAGES}


def test_apply_writes_to_each_stacks_own_resources(monkeypatch, capsys):
    fake = FakeSession(_outputs())
    monkeypatch.setattr(seed, "_session", lambda: fake)

    assert seed.main(["--apply"]) == 0
    for s in seed.STAGES:
        assert sorted(fake.tables[f"{s}-blog"]) == [f"seed-post-{n:02d}" for n in range(1, 11)]
        assert len(fake.tables[f"{s}-comments"]) == 20
        pool_users = [u for (pool, u) in fake.cognito.users if pool == f"us-east-1_{s}pool"]
        assert sorted(pool_users) == [f"test-user-{n:02d}" for n in range(1, 6)]
    assert all(u["message"] == "SUPPRESS" for u in fake.cognito.users.values())

    # A second run is safe: same items, existing users skipped.
    assert seed.main(["--apply"]) == 0
    assert "0 users created (5 already there)" in capsys.readouterr().out


def test_teardown_removes_exactly_what_apply_wrote(monkeypatch):
    fake = FakeSession(_outputs())
    monkeypatch.setattr(seed, "_session", lambda: fake)
    fake.tables["prod-blog"] = {"real-post": {"id": "real-post"}}

    seed.main(["--apply"])
    seed.main(["--teardown"])
    assert fake.tables["prod-blog"] == {"real-post": {"id": "real-post"}}
    assert all(not fake.tables[f"{s}-comments"] for s in seed.STAGES)
    assert fake.cognito.users == {}


def test_missing_stack_output_stops(monkeypatch):
    outputs = _outputs()
    del outputs[seed.stack_name("dev")]["EvalUserPoolId"]
    monkeypatch.setattr(seed, "_session", lambda: FakeSession(outputs))
    with pytest.raises(SystemExit, match="EvalUserPoolId"):
        seed.main(["--apply", "--stage", "dev"])
