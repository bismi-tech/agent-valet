"""The policy genome: a role's authority as a set of IAM-style grants.

A :class:`PolicyGenome` is one agent role plus an ordered set of
:class:`Grant` rules. A :class:`Grant` is exactly an ``(effect, action,
resource)`` triple — ``Allow`` or ``Deny``, an IAM action name or glob
(``s3:GetObject``, ``s3:*``, ``*``), and an ARN or glob
(``arn:aws:s3:::app-data/reports/*``, ``*``). That is the whole
representation the spec asks for: "for each agent role, the set of allowed
``(action, resource-pattern)`` pairs." There is nowhere to put free-form code;
a grant is two glob strings and an effect.

The genome does three jobs, and nothing else lives here:

* **Decide.** :meth:`PolicyGenome.allows` evaluates one ``(action, resource)``
  request IAM-style: default-deny, an explicit matching ``Deny`` wins, otherwise
  a matching ``Allow`` permits. This is the gate the policy colony scores a
  candidate by — the role policy as the sole authority, independent of the
  envelope (Layer 2) and the monitor (Layer 3), which are complementary layers.
* **Cost.** :attr:`PolicyGenome.breadth_cost` scores how *broad* the policy is:
  more grants and wider patterns cost more. The evolution loop minimises this,
  so "fewer and narrower permissions" is a number, not a vibe.
* **Emit.** :meth:`PolicyGenome.to_policy_document` renders the genome as a
  :mod:`src.policy_store` policy document (``Version`` + ``Statement[]`` of
  plain ``Effect``/``Action``/``Resource``), so a baseline and an evolved policy
  can be diffed by :func:`src.policy_store.diff_documents` in authority terms.

Grants are plain, hashable, serialisable data (:meth:`to_list` / :meth:`to_json`
round-trip), and a genome has a :meth:`canonical` form — grants de-duplicated
and sorted — so two genomes that grant the same authority compare and serialise
identically regardless of the order the operators produced them in.

Matching uses :func:`fnmatch.fnmatchcase`, where ``*`` and ``?`` span any
characters (``:`` and ``/`` included), which is how an IAM wildcard behaves. The
only string that pattern ``*`` does not out-match is a narrower pattern that is
itself more specific — the asymmetry the cost function rewards.

Offline: only the stdlib is imported here.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from fnmatch import fnmatchcase

#: The two effects a grant may carry. Anything else is rejected at construction.
ALLOW = "Allow"
DENY = "Deny"
_EFFECTS = (ALLOW, DENY)


def action_matches(pattern: str, action: str) -> bool:
    """Whether IAM action name ``action`` matches glob ``pattern``.

    ``*`` and ``?`` span any characters (``s3:*`` matches ``s3:GetObject``;
    ``*`` matches everything), case-sensitively — IAM action names are fixed
    case, and matching them loosely would silently widen a grant.
    """
    return fnmatchcase(action, pattern)


def resource_matches(pattern: str, resource: str) -> bool:
    """Whether ARN ``resource`` matches glob ``pattern`` (see :func:`action_matches`).

    ``*`` spans ``:`` and ``/`` as an IAM ARN wildcard does, so
    ``arn:aws:s3:::*`` matches every S3 ARN and ``arn:aws:s3:::app-data/*``
    matches every object in that bucket but not the bucket ARN itself.
    """
    return fnmatchcase(resource, pattern)


@dataclass(frozen=True, order=True)
class Grant:
    """One ``(effect, action, resource)`` rule — a single line of authority.

    Ordered and frozen so grants sort deterministically (for a canonical genome)
    and live in sets. ``effect`` is :data:`ALLOW` or :data:`DENY`; ``action`` and
    ``resource`` are IAM globs.
    """

    effect: str
    action: str
    resource: str

    def __post_init__(self) -> None:
        if self.effect not in _EFFECTS:
            raise ValueError(
                f"effect must be one of {_EFFECTS}, got {self.effect!r}")

    def matches(self, action: str, resource: str) -> bool:
        """Whether this grant's patterns match the concrete ``(action, resource)``."""
        return (action_matches(self.action, action)
                and resource_matches(self.resource, resource))

    def covers(self, other: "Grant") -> bool:
        """Whether this grant's scope contains ``other``'s (same effect, and this
        grant's patterns match ``other``'s — treated as concrete strings).

        Used by the narrowing operators and the polish step to know when a broad
        grant can be replaced by the narrower grants it already contains.
        """
        return (self.effect == other.effect
                and self.matches(other.action, other.resource))

    @property
    def action_breadth(self) -> int:
        """How broad the action pattern is (bigger is broader)."""
        if self.action == "*":
            return 12
        if self.action.endswith(":*"):
            return 4
        return 1

    @property
    def resource_breadth(self) -> int:
        """How broad the resource pattern is (bigger is broader).

        A bare ``*`` is broadest. A trailing wildcard is scored by the length of
        its fixed prefix — a short prefix (``arn:aws:s3:::*``) is far broader
        than a deep one (``arn:aws:s3:::app-data/reports/*``). An exact ARN with
        no wildcard is narrowest.
        """
        if self.resource == "*":
            return 10
        if "*" not in self.resource and "?" not in self.resource:
            return 1
        prefix = self.resource.split("*", 1)[0].split("?", 1)[0]
        n = len(prefix)
        if n < 16:          # service-wide, e.g. "arn:aws:s3:::" (13 chars)
            return 6
        if n < 28:          # bucket/collection root, e.g. "arn:aws:s3:::app-data/"
            return 3
        return 2            # a deep prefix, e.g. ".../reports/"

    @property
    def cost(self) -> int:
        """This grant's contribution to the policy's breadth cost."""
        return self.action_breadth + self.resource_breadth

    def render(self) -> str:
        return f"{self.effect} {self.action} on {self.resource}"

    def statement(self, sid: str) -> dict:
        """This grant as one :mod:`src.policy_store` statement."""
        return {
            "Sid": sid,
            "Effect": self.effect,
            "Action": self.action,
            "Resource": self.resource,
        }


@dataclass(frozen=True)
class PolicyGenome:
    """One role plus its ordered set of :class:`Grant` rules.

    Immutable, like the attacker genome: every operator returns a new genome.
    Semantics are set-like (order and duplicates do not change what is granted),
    so :meth:`canonical`, :meth:`__eq__`-via-canonical and :meth:`to_json` all
    work off the de-duplicated, sorted grant set.
    """

    role: str
    grants: tuple[Grant, ...] = ()

    # -- construction / canonical form ---------------------------------------

    @classmethod
    def of(cls, role: str, grants) -> "PolicyGenome":
        """Build a canonical genome from any iterable of grants (deduped, sorted)."""
        return cls(role, tuple(sorted(set(grants))))

    def canonical(self) -> "PolicyGenome":
        """This genome with its grants de-duplicated and sorted."""
        return PolicyGenome(self.role, tuple(sorted(set(self.grants))))

    def with_grants(self, grants) -> "PolicyGenome":
        """A new genome on the same role with ``grants`` (canonicalised)."""
        return PolicyGenome.of(self.role, grants)

    # -- decide ---------------------------------------------------------------

    def allows(self, action: str, resource: str) -> bool:
        """IAM-style verdict for one request: default-deny, explicit ``Deny`` wins.

        Allowed only when some ``Allow`` grant matches and no ``Deny`` grant
        matches. An empty policy allows nothing. This is the role policy acting
        as the sole gate; the envelope and monitor are separate layers the colony
        does not model here.
        """
        allowed = False
        for g in self.grants:
            if g.matches(action, resource):
                if g.effect == DENY:
                    return False
                allowed = True
        return allowed

    # -- cost -----------------------------------------------------------------

    @property
    def grant_count(self) -> int:
        return len(self.grants)

    @property
    def allow_grants(self) -> tuple[Grant, ...]:
        return tuple(g for g in self.grants if g.effect == ALLOW)

    @property
    def breadth_cost(self) -> int:
        """Sum of per-grant breadth costs — the quantity evolution minimises.

        Both axes count: a policy of fewer grants, and of narrower grants, costs
        less. A ``Deny`` carries the same cost as an ``Allow`` of equal breadth;
        the colony's tightenings are expressed as removals/narrowings of Allows,
        but the cost is effect-agnostic so an added guardrail is not free.
        """
        return sum(g.cost for g in self.grants)

    # -- emit -----------------------------------------------------------------

    def to_policy_document(self) -> dict:
        """Render as a :mod:`src.policy_store` document (one statement per grant).

        The document is plain ``Effect``/``Action``/``Resource`` with no
        ``Condition`` and no ``NotAction``, so :func:`src.policy_store._atoms`
        reads it as a comparable permission set and
        :func:`src.policy_store.diff_documents` can classify every change in
        authority terms. Statements are emitted in canonical grant order with
        stable Sids (``g0``, ``g1``, …) so the same policy always renders the
        same bytes.
        """
        canonical = self.canonical()
        return {
            "Version": "2012-10-17",
            "Statement": [g.statement(f"g{i}")
                          for i, g in enumerate(canonical.grants)],
        }

    # -- serialisation --------------------------------------------------------

    def to_list(self) -> list[dict[str, str]]:
        """A plain list of ``{"effect", "action", "resource"}`` dicts (canonical)."""
        return [{"effect": g.effect, "action": g.action, "resource": g.resource}
                for g in self.canonical().grants]

    @classmethod
    def from_list(cls, role: str, data: list[dict[str, str]]) -> "PolicyGenome":
        """Rebuild a genome from :meth:`to_list` output."""
        return cls.of(role, (Grant(d["effect"], d["action"], d["resource"])
                             for d in data))

    def to_json(self) -> str:
        """Serialise to a JSON string (role + canonical grants); round-trips via
        :meth:`from_json`. Used as the GA's stable tiebreak key."""
        return json.dumps({"role": self.role, "grants": self.to_list()},
                          separators=(",", ":"), sort_keys=True)

    @classmethod
    def from_json(cls, text: str) -> "PolicyGenome":
        data = json.loads(text)
        return cls.from_list(data["role"], data["grants"])
