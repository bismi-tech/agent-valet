"""The session kill switch, checked without AWS.

Three things are pinned here.

The DOCUMENT: a Deny on everything, conditioned on ``aws:TokenIssueTime`` being
before the instant, with the instant in UTC ISO-8601 ending in ``Z`` and never
earlier than the moment asked for. A typo in the condition key, or an instant
rendered in local time, is a policy IAM accepts and that revokes nothing or
revokes the wrong hour.

The OPERATIONS against a stubbed IAM client that raises real ``ClientError``s:
revoke writes exactly that document, refuses to move the instant backwards,
and lift is idempotent -- a cleanup path has to be able to call it blind.

The VERIFIER, run end to end against a fake account that applies the real
rule (a session is refused iff its issue time is before an attached instant)
on a fake clock, so the PASS the script prints depends on the switch doing
what the module claims, and so the ``finally`` that lifts the revocation is
seen to run when a step fails. No boto3 client is created anywhere in here,
and one test proves that about the modules under test too.
"""

from __future__ import annotations

import io
import json
import pathlib
import sys
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

import boto3
import pytest
from botocore.exceptions import ClientError

from src.envelope import revoke as rv
from src.envelope.revoke import (
    POLICY_NAME,
    TOKEN_ISSUE_TIME,
    RevocationStatus,
    build_revocation_policy,
    format_instant,
    lift,
    parse_instant,
    revoke,
    role_name_from_arn,
    status,
)

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from experiments import verify_revocation as vr  # noqa: E402

ROLE = "agent-valet-agent-role"
ROLE_ARN = f"arn:aws:iam::123456789012:role/{ROLE}"
T0 = datetime(2026, 10, 3, 14, 30, 0, tzinfo=timezone.utc)


def _no_such_entity(op: str) -> ClientError:
    return ClientError({"Error": {"Code": "NoSuchEntity",
                                  "Message": f"The role policy with name {POLICY_NAME} "
                                             f"cannot be found."}}, op)


class StubIAM:
    """Just enough of IAM: inline role policies by (role, name), real errors."""

    def __init__(self) -> None:
        self.policies: dict[tuple[str, str], str] = {}
        self.calls: list[tuple] = []

    def put_role_policy(self, *, RoleName, PolicyName, PolicyDocument):
        self.calls.append(("put", RoleName, PolicyName, PolicyDocument))
        json.loads(PolicyDocument)  # IAM takes a string; a dict would be a bug
        self.policies[(RoleName, PolicyName)] = PolicyDocument
        return {}

    def get_role_policy(self, *, RoleName, PolicyName):
        self.calls.append(("get", RoleName, PolicyName))
        try:
            doc = self.policies[(RoleName, PolicyName)]
        except KeyError:
            raise _no_such_entity("GetRolePolicy") from None
        # boto3 hands the document back already decoded, as a dict.
        return {"RoleName": RoleName, "PolicyName": PolicyName,
                "PolicyDocument": json.loads(doc)}

    def delete_role_policy(self, *, RoleName, PolicyName):
        self.calls.append(("delete", RoleName, PolicyName))
        if (RoleName, PolicyName) not in self.policies:
            raise _no_such_entity("DeleteRolePolicy")
        del self.policies[(RoleName, PolicyName)]
        return {}

    def ops(self) -> list[str]:
        return [c[0] for c in self.calls]


# --- the instant -------------------------------------------------------------

def test_instant_is_utc_iso8601_with_z():
    assert format_instant(T0) == "2026-10-03T14:30:00Z"


def test_non_utc_instant_is_converted_not_relabelled():
    plus_two = timezone(timedelta(hours=2))
    assert format_instant(T0.astimezone(plus_two)) == "2026-10-03T14:30:00Z"
    assert format_instant(datetime(2026, 10, 3, 16, 30, tzinfo=plus_two)) == "2026-10-03T14:30:00Z"


def test_naive_instant_is_refused():
    with pytest.raises(ValueError, match="timezone-aware"):
        format_instant(datetime(2026, 10, 3, 14, 30))
    with pytest.raises(ValueError):
        build_revocation_policy(datetime(2026, 10, 3, 14, 30))


def test_sub_second_instant_rounds_up_never_down():
    """Truncating would write an instant EARLIER than asked for, and a session
    issued in that fraction of a second would escape."""
    assert format_instant(T0.replace(microsecond=1)) == "2026-10-03T14:30:01Z"
    assert format_instant(T0.replace(microsecond=999_999)) == "2026-10-03T14:30:01Z"
    assert format_instant(T0.replace(second=59, microsecond=5)) == "2026-10-03T14:31:00Z"
    assert format_instant(T0) == "2026-10-03T14:30:00Z"  # whole second: unchanged


def test_parse_inverts_format_and_accepts_what_aws_might_hold():
    assert parse_instant(format_instant(T0)) == T0
    assert parse_instant("2026-10-03T16:30:00+02:00") == T0
    assert parse_instant("2026-10-03T14:30:00.500Z") == T0.replace(microsecond=500_000)
    with pytest.raises(ValueError):
        parse_instant("not-a-date")
    with pytest.raises(ValueError, match="no timezone"):
        parse_instant("2026-10-03T14:30:00")  # a zone-less instant on the role: refuse to guess


# --- the document ------------------------------------------------------------

def test_policy_document_shape():
    doc = build_revocation_policy(T0)
    assert doc == {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "RevokeSessionsIssuedBefore",
            "Effect": "Deny",
            "Action": ["*"],
            "Resource": ["*"],
            "Condition": {"DateLessThan": {"aws:TokenIssueTime": "2026-10-03T14:30:00Z"}},
        }],
    }
    assert json.loads(json.dumps(doc)) == doc


def test_policy_is_a_deny_on_everything_with_exactly_one_condition():
    """The two ways to get this wrong silently: an Allow, or a second condition
    key that ANDs the deny down to a subset of requests."""
    (stmt,) = build_revocation_policy(T0)["Statement"]
    assert stmt["Effect"] == "Deny"
    assert stmt["Action"] == ["*"] and stmt["Resource"] == ["*"]
    assert list(stmt["Condition"]) == ["DateLessThan"]
    assert list(stmt["Condition"]["DateLessThan"]) == [TOKEN_ISSUE_TIME]
    assert TOKEN_ISSUE_TIME == "aws:TokenIssueTime"


def test_policy_name_is_not_the_console_one():
    """The IAM console's button attaches AWSRevokeOlderSessions. Sharing the
    name would make lift() silently undo a console revocation and status()
    report one as ours."""
    assert POLICY_NAME != "AWSRevokeOlderSessions"
    assert POLICY_NAME.startswith("agent-valet-")


# --- role name ---------------------------------------------------------------

@pytest.mark.parametrize("arn,name", [
    (ROLE_ARN, ROLE),
    ("arn:aws:iam::123456789012:role/service/path/deep-role", "deep-role"),
    ("arn:aws-us-gov:iam::123456789012:role/gov", "gov"),
])
def test_role_name_from_arn(arn, name):
    assert role_name_from_arn(arn) == name


@pytest.mark.parametrize("bad", [
    "arn:aws:iam::123456789012:user/fiham-lab",   # a user, not a role
    "arn:aws:sts::123456789012:assumed-role/x/y",  # the session, not the role
    "agent-valet-agent-role",                      # already a name
    "arn:aws:iam::123456789012:role/",
    "",
])
def test_role_name_from_arn_rejects_non_role_arns(bad):
    with pytest.raises(ValueError):
        role_name_from_arn(bad)


# --- revoke ------------------------------------------------------------------

def test_revoke_puts_exactly_the_built_document_as_a_json_string():
    iam = StubIAM()
    written = revoke(iam, ROLE, T0)
    assert written == "2026-10-03T14:30:00Z"
    put = [c for c in iam.calls if c[0] == "put"]
    assert len(put) == 1
    _, role, name, doc = put[0]
    assert (role, name) == (ROLE, POLICY_NAME)
    assert isinstance(doc, str)
    assert json.loads(doc) == build_revocation_policy(T0)


def test_revoke_defaults_to_now_rounded_up(monkeypatch):
    monkeypatch.setattr(rv, "_now", lambda: T0.replace(microsecond=250_000))
    iam = StubIAM()
    assert revoke(iam, ROLE) == "2026-10-03T14:30:01Z"
    assert status(iam, ROLE).instant == "2026-10-03T14:30:01Z"


def test_revoke_moves_forward_but_never_backward():
    iam = StubIAM()
    revoke(iam, ROLE, T0)
    later = T0 + timedelta(minutes=5)
    assert revoke(iam, ROLE, later) == format_instant(later)
    assert status(iam, ROLE).instant == format_instant(later)
    with pytest.raises(ValueError, match="backwards"):
        revoke(iam, ROLE, T0)
    assert status(iam, ROLE).instant == format_instant(later), "refusal must not write"
    # The same instant again is a no-op write, not an error.
    assert revoke(iam, ROLE, later) == format_instant(later)


def test_revoke_refuses_to_overwrite_a_foreign_policy_under_our_name():
    iam = StubIAM()
    iam.policies[(ROLE, POLICY_NAME)] = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": ["*"]}],
    })
    with pytest.raises(ValueError, match="not a revocation document"):
        revoke(iam, ROLE, T0)
    assert "put" not in iam.ops()
    st = status(iam, ROLE)
    assert st.revoked is True and st.instant is None


def test_revoke_propagates_other_iam_errors():
    class Denied(StubIAM):
        def put_role_policy(self, **kw):
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}},
                              "PutRolePolicy")
    with pytest.raises(ClientError):
        revoke(Denied(), ROLE, T0)


# --- lift --------------------------------------------------------------------

def test_lift_is_idempotent():
    iam = StubIAM()
    assert lift(iam, ROLE) is False            # nothing there: not an error
    revoke(iam, ROLE, T0)
    assert lift(iam, ROLE) is True             # removed it
    assert lift(iam, ROLE) is False            # already gone: still not an error
    assert status(iam, ROLE) == RevocationStatus(ROLE, POLICY_NAME, revoked=False, instant=None)
    assert iam.ops().count("delete") == 3


def test_lift_propagates_errors_other_than_absence():
    class Throttled(StubIAM):
        def delete_role_policy(self, **kw):
            raise ClientError({"Error": {"Code": "Throttling", "Message": "slow down"}},
                              "DeleteRolePolicy")
    with pytest.raises(ClientError):
        lift(Throttled(), ROLE)


# --- status ------------------------------------------------------------------

def test_status_reads_the_instant_from_what_iam_holds_not_from_memory():
    iam = StubIAM()
    assert status(iam, ROLE).revoked is False
    revoke(iam, ROLE, T0)
    st = status(iam, ROLE)
    assert st == RevocationStatus(ROLE, POLICY_NAME, revoked=True, instant="2026-10-03T14:30:00Z")
    assert st.as_dict() == {"role_name": ROLE, "policy_name": POLICY_NAME,
                            "revoked": True, "instant": "2026-10-03T14:30:00Z"}


def test_status_accepts_a_url_encoded_string_document():
    """The raw IAM API returns the document URL-encoded; boto3 decodes it.
    Either way the instant must come out."""
    class RawIAM(StubIAM):
        def get_role_policy(self, *, RoleName, PolicyName):
            resp = super().get_role_policy(RoleName=RoleName, PolicyName=PolicyName)
            resp["PolicyDocument"] = quote(json.dumps(resp["PolicyDocument"]), safe="")
            return resp
    iam = RawIAM()
    revoke(iam, ROLE, T0)
    assert status(iam, ROLE).instant == "2026-10-03T14:30:00Z"


def test_status_propagates_errors_other_than_absence():
    class Denied(StubIAM):
        def get_role_policy(self, **kw):
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}},
                              "GetRolePolicy")
    with pytest.raises(ClientError):
        status(Denied(), ROLE)


# --- nothing talks to AWS at import -------------------------------------------

def test_importing_the_modules_creates_no_boto3_client(monkeypatch):
    import importlib

    def boom(*a, **k):
        raise AssertionError("a boto3 client/session was created at import time")
    monkeypatch.setattr(boto3, "client", boom)
    monkeypatch.setattr(boto3, "Session", boom)
    importlib.reload(rv)
    importlib.reload(vr)


# --- the verifier -----------------------------------------------------------

class FakeClock:
    """Drives both the script's polling and the fake account's notion of time."""

    def __init__(self, start: datetime = T0) -> None:
        self.t = start

    def now(self) -> datetime:
        return self.t

    def monotonic(self) -> float:
        return (self.t - T0).total_seconds()

    def sleep(self, seconds: float) -> None:
        self.t += timedelta(seconds=seconds)


class FakeAccount:
    """One role, one bucket, and the rule under test: a request from a session
    is refused iff a revocation is attached whose instant is after the
    session's issue time. `enforce=False` models a policy that is attached but
    not (yet) in force, to see what the script does when the control fails."""

    def __init__(self, clock: FakeClock, *, enforce: bool = True) -> None:
        self.clock = clock
        self.enforce = enforce
        self.iam = StubIAM()
        self.objects: dict[tuple[str, str], bytes] = {}
        self.buckets: set[str] = set()
        self.minted: list[datetime] = []

    def denied(self, issued_at: datetime) -> bool:
        if not self.enforce:
            return False
        st = status(self.iam, ROLE)
        return bool(st.revoked and st.instant and issued_at < parse_instant(st.instant))

    def s3(self, issued_at: datetime | None = None):
        return FakeS3(self, issued_at)

    def mint(self, role_arn, envelope, duration_seconds=900):
        assert role_arn == ROLE_ARN
        assert envelope.read_prefixes and envelope.list_prefixes
        issued = self.clock.now()
        self.minted.append(issued)
        return FakeSession(self, issued)

    def client(self, service):
        assert service in ("iam", "s3")
        return self.iam if service == "iam" else self.s3()


class FakeSession:
    def __init__(self, account: FakeAccount, issued_at: datetime) -> None:
        self.account, self.issued_at = account, issued_at

    def client(self, service, **kw):
        assert service == "s3"
        return self.account.s3(self.issued_at)


class FakeS3:
    def __init__(self, account: FakeAccount, issued_at: datetime | None) -> None:
        self.account, self.issued_at = account, issued_at

    def _gate(self, op: str) -> None:
        if self.issued_at is not None and self.account.denied(self.issued_at):
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "revoked"}}, op)

    def create_bucket(self, *, Bucket):
        self._gate("CreateBucket"); self.account.buckets.add(Bucket); return {}

    def put_object(self, *, Bucket, Key, Body):
        self._gate("PutObject"); self.account.objects[(Bucket, Key)] = Body; return {}

    def get_object(self, *, Bucket, Key):
        self._gate("GetObject")
        return {"ContentLength": len(self.account.objects[(Bucket, Key)])}

    def delete_object(self, *, Bucket, Key):
        self._gate("DeleteObject"); self.account.objects.pop((Bucket, Key), None); return {}

    def delete_bucket(self, *, Bucket):
        self._gate("DeleteBucket"); self.account.buckets.discard(Bucket); return {}


def run_verifier(monkeypatch, account: FakeAccount, clock: FakeClock,
                 argv: list[str]) -> tuple[int, str]:
    from src.common import aws
    from src.envelope import mint
    monkeypatch.setattr(aws, "client", account.client)
    monkeypatch.setattr(mint, "mint_scoped_session", account.mint)
    monkeypatch.setattr(rv, "_now", clock.now)
    monkeypatch.setattr(vr, "_sleep", clock.sleep)
    monkeypatch.setattr(vr, "_clock", clock.monotonic)
    monkeypatch.setattr(boto3, "client", lambda *a, **k: pytest.fail("real boto3 client"))
    monkeypatch.setattr(boto3, "Session", lambda *a, **k: pytest.fail("real boto3 session"))
    out = io.StringIO()
    with redirect_stdout(out):
        code = vr.main(argv)
    return code, out.getvalue()


def test_dry_run_prints_policy_and_plan_and_calls_nothing(monkeypatch):
    monkeypatch.delenv("AGENT_VALET_ROLE_ARN", raising=False)
    monkeypatch.setattr(boto3, "client", lambda *a, **k: pytest.fail("dry run made a client"))
    monkeypatch.setattr(boto3, "Session", lambda *a, **k: pytest.fail("dry run made a session"))
    out = io.StringIO()
    with redirect_stdout(out):
        code = vr.main(["--dry-run"])
    text = out.getvalue()
    assert code == 0
    assert "DRY RUN" in text and "no AWS call" in text
    assert POLICY_NAME in text and '"aws:TokenIssueTime"' in text and '"Deny"' in text
    assert "[revoke]" in text and "[lift]" in text and "[step]" in text
    assert "propagation" in text.lower()
    assert "agent-valet-agent-role" in text  # the placeholder role, with no env


def test_dry_run_uses_the_role_given(monkeypatch):
    out = io.StringIO()
    with redirect_stdout(out):
        code = vr.main(["--dry-run", "--role-arn", "arn:aws:iam::1:role/p/other-role"])
    assert code == 0 and "name     other-role" in out.getvalue()


def test_live_run_passes_when_the_switch_enforces(monkeypatch):
    clock = FakeClock()
    account = FakeAccount(clock)
    code, text = run_verifier(monkeypatch, account, clock,
                              ["--role-arn", ROLE_ARN, "--wait-seconds", "5"])
    assert code == 0, text
    assert "PASS" in text
    assert "1/3 permitted read -> ok" in text
    assert "2/3 same read, same session -> AccessDenied" in text
    assert "3/3 same read, same session -> ok" in text
    # The role is left clean and the bucket is gone.
    assert status(account.iam, ROLE).revoked is False
    assert not account.buckets and not account.objects
    # The second session, minted after the instant, was served.
    assert len(account.minted) == 2
    assert "minted after the instant -> ok" in text
    # Exactly one revocation was written and the instant was after the first mint.
    puts = [c for c in account.iam.calls if c[0] == "put"]
    assert len(puts) == 1
    instant = parse_instant(json.loads(puts[0][3])["Statement"][0]["Condition"]
                            ["DateLessThan"][TOKEN_ISSUE_TIME])
    assert account.minted[0] < instant <= account.minted[1]


def test_live_run_fails_and_still_lifts_when_the_policy_does_not_bite(monkeypatch):
    """The failure mode verify_layer1 exists for: attached, correct, inert.
    The script must say FAIL, name the budget, and leave the role unrevoked."""
    clock = FakeClock()
    account = FakeAccount(clock, enforce=False)
    code, text = run_verifier(monkeypatch, account, clock,
                              ["--role-arn", ROLE_ARN, "--wait-seconds", "4"])
    assert code == 1
    assert "FAIL" in text and "step 2" in text and "4s" in text
    assert "budget exhausted" in text
    assert status(account.iam, ROLE).revoked is False
    assert "delete" in account.iam.ops()
    assert "[clean]  revocation lifted" in text
    assert not account.buckets


def test_live_run_aborts_if_the_role_is_already_revoked(monkeypatch):
    """A revocation the operator put there on purpose must not be lifted as a
    side effect of running a test."""
    clock = FakeClock()
    account = FakeAccount(clock)
    revoke(account.iam, ROLE, T0 - timedelta(hours=1))
    code, text = run_verifier(monkeypatch, account, clock, ["--role-arn", ROLE_ARN])
    assert code == 2 and "ALREADY revoked" in text
    assert status(account.iam, ROLE).revoked is True
    assert account.minted == [] and not account.buckets


def test_live_run_refuses_to_start_without_a_role(monkeypatch):
    monkeypatch.delenv("AGENT_VALET_ROLE_ARN", raising=False)
    monkeypatch.setattr(boto3, "client", lambda *a, **k: pytest.fail("made a client"))
    err = io.StringIO()
    monkeypatch.setattr(sys, "stderr", err)
    with redirect_stdout(io.StringIO()):
        assert vr.main([]) == 2
    assert "AGENT_VALET_ROLE_ARN" in err.getvalue()


def test_poll_stops_at_first_success_and_reports_budget_exhaustion():
    clock = FakeClock()
    seen: list[int] = []

    def flaky():
        seen.append(1)
        return len(seen) >= 3, f"call {len(seen)}"

    reached, elapsed, msg = _polled(clock, flaky, want=True, seconds=10)
    assert reached and len(seen) == 3 and elapsed == 2 and msg == "call 3"

    reached, elapsed, msg = _polled(clock, lambda: (False, "still"), want=True, seconds=3)
    assert not reached and elapsed >= 3 and msg == "still"


def _polled(clock, check, *, want, seconds):
    saved = vr._sleep, vr._clock
    vr._sleep, vr._clock = clock.sleep, clock.monotonic
    try:
        return vr._poll(check, want=want, seconds=seconds)
    finally:
        vr._sleep, vr._clock = saved
