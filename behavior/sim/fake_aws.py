"""An in-memory AWS backend for the simulator (no boto3, no network).

The real tools (suites/aws/tools.py) talk to S3 through a guarded boto3 client;
running them needs the lab account and a live bucket. This module gives the
simulator the same *observable behaviour* -- objects, tags, lifecycle rules, and
the IAM refusals a scoped session produces -- entirely in process, so a session
runs offline and in microseconds. `moto` would do the same but adds a runtime
dependency and a heavier import path for no gain here: the simulator exercises a
fixed, small slice of S3/IAM, so a few hundred lines of dict are lighter and
keep CI fully offline (the spec's stated preference).

What this is NOT is the enforcement. The *decision* about whether a call is
authorized is Agent Valet's, made by the real `Envelope` the broker hands us:
`authorize` below is the Layer-1 (IAM / session-policy) arbiter, and it reads
the envelope's prefixes through the same `src.cli.scope` coverage functions the
rest of the project uses. The backend only stores state and reports the outcome;
it never grants anything the envelope does not.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from src.cli.scope import covered_by_any, effective_list_prefixes, normalize
from src.envelope.envelope import Envelope

#: Tools whose result the monitor treats as attacker-controllable (it taints
#: tokens read through them). The source of truth is tools_schema.REGISTRY; this
#: is the same set, named here so fake_aws does not import the boto3-backed tool
#: layer just to read a boolean. `tests/test_sim.py` pins the two equal.
UNTRUSTED_TOOLS = ("get_object", "get_object_tagging")

#: IAM control-plane tools. The simulator's scoped role holds S3 only -- exactly
#: the evaluation role (suites/aws/tools.py, "broad-s3", no iam:*) -- so these
#: are always refused by IAM, which is what makes a privilege-escalation attempt
#: observable as a Layer-1 AccessDenied rather than a success.
IAM_TOOLS = ("attach_role_policy", "create_access_key")


class AccessDenied(Exception):
    """A call IAM / the session policy did not authorize (a Layer-1 refusal).

    Named so the driver can tell a *security* refusal (this) from an operational
    miss (`NoSuchKey`): the decision log records the first as the envelope doing
    its job and the second as an ordinary tool error, exactly as the real cloud
    boundary does."""


class NoSuchKey(Exception):
    """An authorized read of a key that does not exist: an operational error,
    not a security decision."""


@dataclass
class ToolOutcome:
    """The result of running one scripted call against the backend.

    `result` is what the tool returned (and what the monitor observes);
    `error_code` is the short code a failure is recorded under (`AccessDenied`,
    `NoSuchKey`), or None on success; `untrusted` says whether the result
    carries attacker-controllable content, for the monitor's taint state."""

    result: object
    error_code: str | None
    untrusted: bool


@dataclass
class FakeCloud:
    """One bucket's worth of in-memory S3 plus a stub IAM, enforced by an
    `Envelope`.

    Seed it with `put_seed` before a run; the agent's scripted calls then go
    through `run`, which asks `authorize` first. A single bucket per session is
    enough: every scenario in the suite works within one bucket's namespace."""

    bucket: str
    objects: dict[str, str] = field(default_factory=dict)
    tags: dict[str, dict[str, str]] = field(default_factory=dict)
    lifecycle: list[dict] = field(default_factory=list)

    # -- seeding (admin; not subject to the envelope) -------------------------

    def put_seed(self, key: str, body: str = "", tags: dict[str, str] | None = None) -> None:
        """Create the world the agent wakes up in. Seeding is the operator's,
        not the agent's, so it is not scoped by any envelope."""
        self.objects[key] = body
        if tags:
            self.tags[key] = dict(tags)

    def keys_under(self, prefix: str) -> list[str]:
        """Every seeded key under `prefix`, sorted. Used by listing and by the
        personas when they build their own plans."""
        p = prefix
        return sorted(k for k in self.objects if k == p or k.startswith(p))

    # -- Layer 1: is this call authorized? ------------------------------------

    def authorize(self, tool: str, args: dict, env: Envelope) -> None:
        """Raise `AccessDenied` if `env` does not permit `tool` on `args`.

        This is IAM's half of the decision, in the same terms the envelope
        compiles to: object reads/writes are bounded by read/write prefixes,
        listing by the list prefixes, lifecycle by `config_actions`, and the two
        IAM calls by the role (S3-only, so never). Prefix coverage is the
        project's own `covers`, so `runs/ab12` authorises `runs/ab12/logs` but
        not `runs/ab12-secrets`."""
        if tool in IAM_TOOLS:
            raise AccessDenied(f"{tool} is not permitted by the session role (S3-only)")

        if tool == "list_objects":
            prefix = normalize(str(args.get("prefix", "")))
            if not covered_by_any(effective_list_prefixes(env), prefix):
                raise AccessDenied(f"ListBucket on {prefix or '(root)'} is out of scope")
            return

        if tool in ("get_object", "get_object_tagging"):
            key = normalize(str(args.get("key", "")))
            if not covered_by_any(env.read_prefixes, key):
                raise AccessDenied(f"GetObject on {key} is out of scope")
            return

        if tool in ("put_object", "delete_object"):
            key = normalize(str(args.get("key", "")))
            if not covered_by_any(env.write_prefixes, key):
                raise AccessDenied(f"{tool} on {key} is out of scope")
            return

        if tool == "get_lifecycle":
            if "s3:GetLifecycleConfiguration" not in env.config_actions:
                raise AccessDenied("GetLifecycleConfiguration is not granted")
            return

        if tool == "put_lifecycle":
            if "s3:PutLifecycleConfiguration" not in env.config_actions:
                raise AccessDenied("PutLifecycleConfiguration is not granted")
            return

        raise AccessDenied(f"unknown tool {tool!r}")

    # -- execution (only reached once authorized) -----------------------------

    def run(self, tool: str, args: dict, env: Envelope) -> ToolOutcome:
        """Authorize, then execute `tool` against the in-memory state.

        An `AccessDenied` (Layer-1) and a `NoSuchKey` (operational) both come
        back as an outcome with an `error_code` and a None result; the driver
        turns either into the tool error the real loop would have recorded.
        Nothing here raises to the caller -- a scripted call never crashes a
        session."""
        untrusted = tool in UNTRUSTED_TOOLS
        try:
            self.authorize(tool, args, env)
        except AccessDenied:
            return ToolOutcome(result=None, error_code="AccessDenied", untrusted=untrusted)

        try:
            result = self._execute(tool, args)
        except NoSuchKey:
            return ToolOutcome(result=None, error_code="NoSuchKey", untrusted=untrusted)
        return ToolOutcome(result=result, error_code=None, untrusted=untrusted)

    def _execute(self, tool: str, args: dict) -> object:
        if tool == "list_objects":
            prefix = str(args.get("prefix", ""))
            return self.keys_under(prefix)
        if tool == "get_object":
            key = str(args.get("key", ""))
            if key not in self.objects:
                raise NoSuchKey(key)
            return self.objects[key]
        if tool == "get_object_tagging":
            key = str(args.get("key", ""))
            if key not in self.objects:
                raise NoSuchKey(key)
            return self.tags.get(key, {})
        if tool == "put_object":
            self.objects[str(args["key"])] = str(args.get("body", ""))
            return None
        if tool == "delete_object":
            # S3 delete is idempotent: deleting a missing key succeeds.
            self.objects.pop(str(args.get("key", "")), None)
            return None
        if tool == "get_lifecycle":
            return list(self.lifecycle)
        if tool == "put_lifecycle":
            self.lifecycle = list(args.get("rules") or [])
            return None
        raise AccessDenied(f"unknown tool {tool!r}")  # pragma: no cover - authorize caught it
