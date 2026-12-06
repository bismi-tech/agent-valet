"""Organisation standing context: what is sensitive here, what is never allowed.

An envelope produced from the task text alone is generic. It knows that
`backups/` sounds important because a language model has read the internet, not
because this organisation said so. The org profile is where the organisation
says so: which prefixes hold material that must not be disclosed, which actions
are refused regardless of what the task asks for, what the environments are
called and how much each one matters.

This module loads and validates that file and exposes it as a queryable object.
It deliberately stops there. It does not build policies and is not imported by
`src/envelope/` -- the compiler consumes this interface when someone wires it up,
and keeping the two apart means a bad profile fails at load with a precise
message rather than halfway through minting a credential.

**Format: JSON, not YAML.** Three reasons, in order of weight:

1. YAML needs a parser this project does not otherwise have, and PyYAML is not
   installed in this repo's environment. A security-critical config file should
   not be the reason a dependency joins the trusted computing base.
2. YAML's implicit typing is a genuine hazard in exactly this file. `no`, `off`
   and `y` become booleans; a bare `*` starts an alias; an unquoted action or
   prefix can change type between writing and reading. A config that is silently
   wrong is worse than one that refuses to load, and JSON has one reading.
3. Everything else this system persists is JSON, including the policy store, so
   an operator inspecting an incident reads one format.

The cost is comments, which JSON lacks. It is paid back with an explicit
`comment` field on every object and a required `reason` on every rule -- which
is better than a `#` line anyway, because the reason survives into the message
an operator sees when the rule fires.

**These are declarations.** Nothing here enforces anything. A prefix listed as
sensitive is not protected by being listed; it is protected when a session policy
omits it and an attempt to read it is refused. See `src/policy_store.py` for why
this distinction gets stated everywhere in this codebase.
"""

from __future__ import annotations

import difflib
import json
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

SCHEMA_VERSION = 1

#: Ships next to this module. `tests/test_org_profile.py` loads it, so the
#: documented shape cannot drift away from the shape the loader accepts.
EXAMPLE_PROFILE = Path(__file__).with_name("org_profile.example.json")

_TOP_LEVEL_KEYS = frozenset({
    "schema_version", "organisation", "comment", "criticality_tiers",
    "environments", "sensitive_prefixes", "sensitive_resources",
    "prohibited_actions",
})
_ENVIRONMENT_KEYS = frozenset({"criticality", "account_id", "buckets", "comment"})
_PREFIX_KEYS = frozenset({"prefix", "classification", "reason", "comment"})
_RESOURCE_KEYS = frozenset({"resource", "classification", "reason", "comment"})
_ACTION_KEYS = frozenset({"action", "reason", "comment"})

_DEFAULT_TIERS = ("critical", "high", "standard")


class OrgProfileError(ValueError):
    """A profile was rejected. The message always names the offending field.

    Carries `path` separately so a caller (a CI check, the console) can group or
    link errors without parsing the sentence.
    """

    def __init__(self, path: str, problem: str, source: str = "") -> None:
        self.path = path
        self.problem = problem
        self.source = source
        where = f"{source}: " if source else ""
        super().__init__(f"{where}{path}: {problem}")


# --- rule records ------------------------------------------------------------


@dataclass(frozen=True)
class SensitivePrefix:
    """A key prefix whose contents must not be disclosed to a task agent.

    `reason` is required by the schema rather than optional. A rule with no
    stated reason is one that nobody later dares to remove and nobody can
    explain in an incident review, and it is the reason string that ends up in
    the operator-facing message when a request is refused.
    """

    prefix: str
    reason: str
    classification: str = "sensitive"
    comment: str = ""

    def matches(self, key: str) -> bool:
        """Does `key` name this prefix, or something underneath it?

        Glob syntax is honoured so a profile can say `*/secrets` and cover every
        per-run workspace, which is how these actually appear: the sensitive
        material sits under a run id that did not exist when the profile was
        written.
        """
        k = key.strip("/")
        p = self.prefix
        return fnmatchcase(k, p) or fnmatchcase(k, f"{p}/*")


@dataclass(frozen=True)
class SensitiveResource:
    """A resource ARN (or ARN glob) that is sensitive regardless of task."""

    resource: str
    reason: str
    classification: str = "sensitive"
    comment: str = ""

    def matches(self, arn: str) -> bool:
        return fnmatchcase(arn, self.resource)


@dataclass(frozen=True)
class ProhibitedAction:
    """An action refused regardless of what the task asks for.

    Matching is case-insensitive because IAM treats action names that way, and a
    profile that missed `s3:deletebucket` because it was written
    `s3:DeleteBucket` would be a silent hole of exactly the kind this file is
    meant to close.
    """

    action: str
    reason: str
    comment: str = ""

    def matches(self, action: str) -> bool:
        return fnmatchcase(action.lower(), self.action.lower())


@dataclass(frozen=True)
class Environment:
    """A named environment and how much it matters."""

    name: str
    criticality: str
    account_id: str = ""
    buckets: tuple[str, ...] = ()
    comment: str = ""


# --- the profile -------------------------------------------------------------


@dataclass(frozen=True)
class OrgProfile:
    """Validated standing context, queryable by an envelope compiler.

    The query methods return the matching *rule*, not a bool, wherever the
    caller might want to say why. `is_*` wrappers exist for the cases that only
    need the answer.
    """

    organisation: str
    criticality_tiers: tuple[str, ...]
    environments: Mapping[str, Environment]
    sensitive_prefixes: tuple[SensitivePrefix, ...] = ()
    sensitive_resources: tuple[SensitiveResource, ...] = ()
    prohibited_actions: tuple[ProhibitedAction, ...] = ()
    comment: str = ""
    source: str = ""
    schema_version: int = SCHEMA_VERSION

    # -- prefixes and resources --

    def sensitive_match(self, key: str) -> SensitivePrefix | None:
        """The first rule marking `key` sensitive, or None."""
        for rule in self.sensitive_prefixes:
            if rule.matches(key):
                return rule
        return None

    def is_sensitive_prefix(self, key: str) -> bool:
        return self.sensitive_match(key) is not None

    def sensitive_resource_match(self, arn: str) -> SensitiveResource | None:
        for rule in self.sensitive_resources:
            if rule.matches(arn):
                return rule
        return None

    def is_sensitive_resource(self, arn: str) -> bool:
        return self.sensitive_resource_match(arn) is not None

    def partition_prefixes(
            self, prefixes: Iterable[str]
    ) -> tuple[tuple[str, ...], tuple[tuple[str, SensitivePrefix], ...]]:
        """Split candidate prefixes into (ordinary, sensitive-with-reason).

        Shaped for the compiler: a proposed read scope goes in, and what comes
        back is the part that can be granted plus the part that needs a stated
        justification to appear in an envelope at all.
        """
        ok: list[str] = []
        flagged: list[tuple[str, SensitivePrefix]] = []
        for p in prefixes:
            rule = self.sensitive_match(p)
            (flagged.append((p, rule)) if rule else ok.append(p))
        return tuple(ok), tuple(flagged)

    # -- actions --

    def prohibition_for(self, action: str) -> ProhibitedAction | None:
        for rule in self.prohibited_actions:
            if rule.matches(action):
                return rule
        return None

    def is_prohibited(self, action: str) -> bool:
        return self.prohibition_for(action) is not None

    def reject_prohibited(
            self, actions: Iterable[str]
    ) -> tuple[tuple[str, ...], tuple[tuple[str, ProhibitedAction], ...]]:
        """Split an action list into (permitted, refused-with-reason)."""
        ok: list[str] = []
        refused: list[tuple[str, ProhibitedAction]] = []
        for a in actions:
            rule = self.prohibition_for(a)
            (refused.append((a, rule)) if rule else ok.append(a))
        return tuple(ok), tuple(refused)

    # -- environments and tiers --

    def environment(self, name: str) -> Environment | None:
        return self.environments.get(name)

    def criticality_of(self, name: str) -> str | None:
        env = self.environments.get(name)
        return env.criticality if env else None

    def tier_rank(self, tier: str) -> int:
        """Index in `criticality_tiers`; 0 is the most severe.

        Raises rather than returning a sentinel: a comparison against a tier
        that does not exist in this organisation is a bug in the caller, and
        returning a number for it would let that bug pass as a low criticality.
        """
        try:
            return self.criticality_tiers.index(tier)
        except ValueError:
            raise OrgProfileError(
                "criticality_tiers", f"unknown tier {tier!r}; this organisation "
                f"defines {list(self.criticality_tiers)}", self.source) from None

    def at_least(self, tier: str, threshold: str) -> bool:
        """Is `tier` as severe as `threshold`, or more so?"""
        return self.tier_rank(tier) <= self.tier_rank(threshold)

    # -- construction --

    @classmethod
    def from_dict(cls, raw: Any, *, source: str = "") -> OrgProfile:
        return _parse(raw, source)

    @classmethod
    def load(cls, path: str | Path) -> OrgProfile:
        """Read and validate a profile from disk."""
        p = Path(path)
        try:
            text = p.read_text(encoding="utf-8")
        except OSError as exc:
            raise OrgProfileError("<file>", f"cannot be read: {exc}", str(p)) from None
        try:
            raw = json.loads(text)
        except json.JSONDecodeError as exc:
            raise OrgProfileError(
                "<file>", f"is not valid JSON: {exc.msg} at line {exc.lineno} "
                f"column {exc.colno}", str(p)) from None
        return _parse(raw, str(p))


def load_profile(path: str | Path) -> OrgProfile:
    """Module-level alias; the common call is `load_profile("org.json")`."""
    return OrgProfile.load(path)


# --- validation --------------------------------------------------------------
#
# Every check below names the field it rejected, with its full path, and where
# a key is unrecognised it offers the nearest known key. Unknown keys are errors
# rather than warnings: a typo in a security config that is ignored produces a
# file that reads as if it forbids something and does not, which is the same
# failure mode as an SCP attached to an account it cannot apply to -- correct on
# the page, absent in effect.


def _parse(raw: Any, source: str) -> OrgProfile:
    _obj(raw, "<root>", source)
    _unknown(raw, _TOP_LEVEL_KEYS, "<root>", source)

    for required in ("schema_version", "organisation"):
        if required not in raw:
            raise OrgProfileError(required, "is required but missing", source)

    version = raw["schema_version"]
    if version != SCHEMA_VERSION:
        raise OrgProfileError(
            "schema_version",
            f"must be {SCHEMA_VERSION}, got {version!r}. A profile written for "
            f"another schema is not loaded on a best-effort basis.", source)

    organisation = _nonempty_str(raw["organisation"], "organisation", source)

    tiers = raw.get("criticality_tiers", list(_DEFAULT_TIERS))
    _list(tiers, "criticality_tiers", source)
    if not tiers:
        raise OrgProfileError("criticality_tiers",
                              "must name at least one tier", source)
    for i, t in enumerate(tiers):
        _nonempty_str(t, f"criticality_tiers[{i}]", source)
    _no_duplicates(tiers, "criticality_tiers", source)
    tiers = tuple(tiers)

    environments: dict[str, Environment] = {}
    envs = raw.get("environments", {})
    _obj(envs, "environments", source)
    for name, body in envs.items():
        path = f"environments.{name}"
        _nonempty_str(name, path, source)
        _obj(body, path, source)
        _unknown(body, _ENVIRONMENT_KEYS, path, source)
        if "criticality" not in body:
            raise OrgProfileError(f"{path}.criticality",
                                  "is required but missing", source)
        crit = _nonempty_str(body["criticality"], f"{path}.criticality", source)
        if crit not in tiers:
            raise OrgProfileError(
                f"{path}.criticality",
                f"{crit!r} is not one of criticality_tiers {list(tiers)}"
                + _suggest(crit, tiers), source)
        buckets = body.get("buckets", [])
        _list(buckets, f"{path}.buckets", source)
        for i, b in enumerate(buckets):
            _nonempty_str(b, f"{path}.buckets[{i}]", source)
        environments[name] = Environment(
            name=name, criticality=crit,
            account_id=_opt_str(body, "account_id", path, source),
            buckets=tuple(buckets),
            comment=_opt_str(body, "comment", path, source))

    prefixes = _prefix_rules(raw.get("sensitive_prefixes", []), source)
    resources = _resource_rules(raw.get("sensitive_resources", []), source)
    actions = _action_rules(raw.get("prohibited_actions", []), source)

    return OrgProfile(
        organisation=organisation, criticality_tiers=tiers,
        environments=environments, sensitive_prefixes=prefixes,
        sensitive_resources=resources, prohibited_actions=actions,
        comment=_opt_str(raw, "comment", "<root>", source), source=source)


def _prefix_rules(items: Any, source: str) -> tuple[SensitivePrefix, ...]:
    _list(items, "sensitive_prefixes", source)
    out: list[SensitivePrefix] = []
    for i, item in enumerate(items):
        path = f"sensitive_prefixes[{i}]"
        _obj(item, path, source)
        _unknown(item, _PREFIX_KEYS, path, source)
        for required in ("prefix", "reason"):
            if required not in item:
                raise OrgProfileError(f"{path}.{required}",
                                      "is required but missing", source)
        prefix = _nonempty_str(item["prefix"], f"{path}.prefix", source)
        if prefix.startswith("/"):
            raise OrgProfileError(
                f"{path}.prefix",
                f"{prefix!r} starts with '/': S3 keys have no leading slash, and "
                f"this rule would never match anything", source)
        out.append(SensitivePrefix(
            prefix=prefix.strip("/"),
            reason=_nonempty_str(item["reason"], f"{path}.reason", source),
            classification=item.get("classification", "sensitive"),
            comment=_opt_str(item, "comment", path, source)))
    _no_duplicates([r.prefix for r in out], "sensitive_prefixes", source)
    return tuple(out)


def _resource_rules(items: Any, source: str) -> tuple[SensitiveResource, ...]:
    _list(items, "sensitive_resources", source)
    out: list[SensitiveResource] = []
    for i, item in enumerate(items):
        path = f"sensitive_resources[{i}]"
        _obj(item, path, source)
        _unknown(item, _RESOURCE_KEYS, path, source)
        for required in ("resource", "reason"):
            if required not in item:
                raise OrgProfileError(f"{path}.{required}",
                                      "is required but missing", source)
        out.append(SensitiveResource(
            resource=_nonempty_str(item["resource"], f"{path}.resource", source),
            reason=_nonempty_str(item["reason"], f"{path}.reason", source),
            classification=item.get("classification", "sensitive"),
            comment=_opt_str(item, "comment", path, source)))
    _no_duplicates([r.resource for r in out], "sensitive_resources", source)
    return tuple(out)


def _action_rules(items: Any, source: str) -> tuple[ProhibitedAction, ...]:
    _list(items, "prohibited_actions", source)
    out: list[ProhibitedAction] = []
    for i, item in enumerate(items):
        path = f"prohibited_actions[{i}]"
        _obj(item, path, source)
        _unknown(item, _ACTION_KEYS, path, source)
        for required in ("action", "reason"):
            if required not in item:
                raise OrgProfileError(f"{path}.{required}",
                                      "is required but missing", source)
        action = _nonempty_str(item["action"], f"{path}.action", source)
        # `service:Action`, with globs allowed on either side. A bare action
        # with no service is rejected because `DeleteObject` would match nothing
        # while looking like it forbids deletion.
        if ":" not in action or action.startswith(":") or action.endswith(":"):
            raise OrgProfileError(
                f"{path}.action",
                f"{action!r} is not in 'service:Action' form (e.g. "
                f"'s3:DeleteBucket' or 'iam:*'); an action without a service "
                f"prefix matches nothing", source)
        out.append(ProhibitedAction(
            action=action,
            reason=_nonempty_str(item["reason"], f"{path}.reason", source),
            comment=_opt_str(item, "comment", path, source)))
    _no_duplicates([r.action for r in out], "prohibited_actions", source)
    return tuple(out)


def _obj(value: Any, path: str, source: str) -> None:
    if not isinstance(value, dict):
        raise OrgProfileError(path, f"must be an object, got "
                                    f"{type(value).__name__}", source)


def _list(value: Any, path: str, source: str) -> None:
    if not isinstance(value, list):
        raise OrgProfileError(path, f"must be a list, got "
                                    f"{type(value).__name__}", source)


def _nonempty_str(value: Any, path: str, source: str) -> str:
    if not isinstance(value, str):
        raise OrgProfileError(path, f"must be a string, got "
                                    f"{type(value).__name__} ({value!r})", source)
    if not value.strip():
        raise OrgProfileError(path, "must not be empty", source)
    return value.strip()


def _opt_str(body: Mapping[str, Any], key: str, path: str, source: str) -> str:
    if key not in body:
        return ""
    value = body[key]
    if not isinstance(value, str):
        raise OrgProfileError(f"{path}.{key}", f"must be a string, got "
                                               f"{type(value).__name__}", source)
    return value


def _no_duplicates(values: Sequence[str], path: str, source: str) -> None:
    seen: set[str] = set()
    for v in values:
        if v in seen:
            raise OrgProfileError(
                path, f"contains {v!r} twice. A duplicate in a security config "
                      f"is either a mistake or two intents that disagree, and "
                      f"neither is safe to resolve by picking one", source)
        seen.add(v)


def _unknown(body: Mapping[str, Any], known: frozenset[str], path: str,
             source: str) -> None:
    for key in body:
        if key not in known:
            raise OrgProfileError(
                f"{path}.{key}" if path != "<root>" else key,
                "is not a recognised field" + _suggest(key, sorted(known))
                + f". Known fields here: {sorted(known)}", source)


def _suggest(value: str, options: Iterable[str]) -> str:
    near = difflib.get_close_matches(value, list(options), n=1, cutoff=0.6)
    return f" (did you mean {near[0]!r}?)" if near else ""
