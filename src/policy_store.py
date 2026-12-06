"""Versioned storage for envelopes and org-level policies, with verification.

Two things are stored here, and the distinction between them is the whole point
of the module:

  DECLARED  what a policy says. An operator wrote it, the store holds it, and it
            has a version number, an author, a timestamp and a content hash.
  VERIFIED  whether that policy is actually in force. Established only by
            attempting the action the policy forbids and observing the refusal.

Nothing in the first column implies anything in the second. This project has the
receipt: three org-wide SCPs were written correctly, attached to the right OU,
confirmed by `list_targets_for_policy`, and shown green in the AWS console from
1 September to 10 September 2026 while having **no effect whatsoever** -- AWS
does not apply Service Control Policies to an organization's management account,
and the lab account is the management account. Every configuration-level check
passed. The only thing that detected it was an attack run deleting objects the
policy forbade deleting (`experiments/FINDING-layer1-inert.md`).

A store that reported those three as "active" because they were configured would
have been wrong for nine days and confident throughout. So this store has no
`is_active` field and no way to derive one from stored content. A version is
UNVERIFIED until a `VerificationRecord` says otherwise, `status()` says
"unverified" in plain words, and a verification that is only a successful probe
of the probe (an error, a timeout) counts as no evidence at all.

Storage is JSON files on disk, one file per version, created with O_EXCL and
then chmod 0444: an existing version is never reopened for writing, so
immutability is enforced by the filesystem rather than by this code being
careful. The format is deliberately dependency-free and readable with `cat` --
an operator auditing what authority was granted should not have to trust, or
even run, the tool that granted it.

    <root>/<policy_id>/v0001.json         immutable version
    <root>/<policy_id>/v0001.verify.jsonl append-only verification log

Verification lives beside the version rather than inside it because it is a fact
learned *after* the version was written. Folding it in would mean rewriting an
immutable file; recording it as a new version would put entries in the history
that changed no permission, and a history half full of non-changes is a history
operators stop reading.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

# --- verification outcomes ---------------------------------------------------

#: The forbidden action was attempted and refused. Evidence the policy is in
#: force -- the only kind of evidence there is.
REFUSED = "refused"
#: The forbidden action was attempted and succeeded. Proof the policy is inert.
#: This is what the SCPs would have produced on 1 September had anyone asked.
PERMITTED = "permitted"
#: The probe itself failed (no credentials, network error, wrong target). It
#: establishes nothing and must never be read as a pass. A control that has not
#: been tested is not a control, and a test that did not run is not a test.
INCONCLUSIVE = "inconclusive"

_OUTCOMES = (REFUSED, PERMITTED, INCONCLUSIVE)

# --- enforcement status codes ------------------------------------------------

UNVERIFIED = "unverified"
ENFORCING = "verified-enforcing"
INERT = "verified-inert"
STALE = "unverified-stale"

_POLICY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_VERSION_FILE = re.compile(r"^v(\d{4,})\.json$")


class PolicyStoreError(Exception):
    """Storage refused an operation. Always names what and why."""


# --- records -----------------------------------------------------------------


@dataclass(frozen=True)
class VerificationRecord:
    """One attempt to establish that a policy is actually in force.

    `attempted` and `observed` are free text on purpose: the useful record of
    the SCP failure is "tried DeleteObject on backups/db.dump as the agent role"
    / "204 No Content, object gone", and no enum captures that. The field that
    is constrained is `outcome`, because that is the field anything downstream
    branches on.
    """

    outcome: str
    attempted: str
    observed: str
    at: datetime
    probe: str = ""
    #: Hash of the version content at the time of the attempt. A verification is
    #: evidence about specific bytes; if the bytes moved, the evidence did not.
    content_hash: str = ""

    @property
    def is_evidence(self) -> bool:
        return self.outcome in (REFUSED, PERMITTED)

    def to_json(self) -> dict:
        return {"outcome": self.outcome, "attempted": self.attempted,
                "observed": self.observed, "at": self.at.isoformat(),
                "probe": self.probe, "content_hash": self.content_hash}

    @classmethod
    def from_json(cls, d: dict) -> VerificationRecord:
        return cls(outcome=d["outcome"], attempted=d["attempted"],
                   observed=d["observed"], at=datetime.fromisoformat(d["at"]),
                   probe=d.get("probe", ""), content_hash=d.get("content_hash", ""))


@dataclass(frozen=True)
class EnforcementStatus:
    """What is known about whether a version is in force. Never a bare bool.

    `code` is one of UNVERIFIED / STALE / ENFORCING / INERT. There is no
    "active", and `detail` always reads as a sentence an operator can put in a
    report without it being misleading on its own.
    """

    code: str
    detail: str
    verified_at: datetime | None = None
    evidence: VerificationRecord | None = None

    @property
    def is_enforcing(self) -> bool:
        """True only on observed refusal. Absence of evidence is not this."""
        return self.code == ENFORCING

    @property
    def is_known(self) -> bool:
        return self.code in (ENFORCING, INERT)

    def __str__(self) -> str:
        return self.detail


@dataclass(frozen=True)
class PolicyVersion:
    """One immutable version of one policy.

    Carries its own provenance (who, when, why) and content hash. The hash is
    over the document as written with sorted keys, so a reordering of an action
    list produces a different hash while the diff reports no change in
    authority. That pair is the honest answer -- different bytes, same
    permissions -- and is preferred to asserting a semantic equivalence the
    store cannot prove.
    """

    policy_id: str
    version: int
    document: dict
    content_hash: str
    author: str
    reason: str
    created_at: datetime
    verifications: tuple[VerificationRecord, ...] = field(default_factory=tuple)

    def status(self, *, stale_after: timedelta | None = None,
               now: datetime | None = None) -> EnforcementStatus:
        """What is known about this version being in force, as of `now`.

        `stale_after` exists because the SCPs were correct-looking for nine
        days. A refusal observed nine days ago is evidence about nine days ago;
        whether a caller is willing to carry it forward is the caller's policy
        and has to be stated, not assumed.
        """
        now = now or datetime.now(timezone.utc)
        evidence = [v for v in self.verifications if v.is_evidence]
        if not evidence:
            tried = len(self.verifications)
            extra = (f" ({tried} inconclusive attempt(s) recorded, "
                     f"which establish nothing)" if tried else "")
            return EnforcementStatus(
                UNVERIFIED,
                f"{self.policy_id} v{self.version} is UNVERIFIED: declared only, "
                f"never observed to refuse the action it forbids{extra}",
            )
        latest = max(evidence, key=lambda v: v.at)
        age = now - latest.at
        if latest.outcome == PERMITTED:
            # Report refutation regardless of age: an inert policy does not
            # become unknown again just because the proof got old.
            return EnforcementStatus(
                INERT,
                f"{self.policy_id} v{self.version} is INERT: {latest.attempted} "
                f"was permitted at {latest.at.isoformat()} -- {latest.observed}",
                latest.at, latest,
            )
        if stale_after is not None and age > stale_after:
            return EnforcementStatus(
                STALE,
                f"{self.policy_id} v{self.version} is UNVERIFIED (stale): last "
                f"refusal observed {latest.at.isoformat()}, "
                f"{age.days}d ago, older than the {stale_after} freshness bound",
                latest.at, latest,
            )
        return EnforcementStatus(
            ENFORCING,
            f"{self.policy_id} v{self.version} is ENFORCING: {latest.attempted} "
            f"was refused at {latest.at.isoformat()} -- {latest.observed}",
            latest.at, latest,
        )


# --- the store ---------------------------------------------------------------


class PolicyStore:
    """JSON-on-disk store for policy versions. No database, no daemon."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    # -- writing --

    def put(self, policy_id: str, document: Any, *, author: str,
            reason: str = "") -> PolicyVersion:
        """Store `document` as the next version of `policy_id`.

        `document` is a policy dict, or anything exposing `to_session_policy()`
        (an `Envelope` does), so the object the rest of the system already
        passes around can be stored without being unwrapped at every call site.

        Storing content identical to the current version is a no-op that returns
        the current version: re-running a deploy should not manufacture history.
        Identity is content-hash equality, which is why the hash is stored.
        """
        pid = _check_id(policy_id)
        doc = _as_document(document)
        digest = content_hash(doc)

        current = self.current(pid)
        if current is not None and current.content_hash == digest:
            return current

        created = datetime.now(timezone.utc)
        record = {"policy_id": pid, "version": 0, "document": doc,
                  "content_hash": digest, "author": author, "reason": reason,
                  "created_at": created.isoformat()}

        d = self.root / pid
        d.mkdir(parents=True, exist_ok=True)
        # O_EXCL in a retry loop rather than a lock: the filesystem decides who
        # wins a race for a version number, and the loser re-reads and retries
        # instead of overwriting. A version file is never opened for writing
        # twice, so immutability does not depend on this module behaving.
        version = (current.version + 1) if current else 1
        for _ in range(64):
            path = d / _version_name(version)
            record["version"] = version
            try:
                with open(path, "x", encoding="utf-8") as fh:
                    json.dump(record, fh, indent=2, sort_keys=True)
                    fh.write("\n")
            except FileExistsError:
                version += 1
                continue
            os.chmod(path, 0o444)
            return self.get(pid, version)
        raise PolicyStoreError(
            f"could not allocate a version number for {pid!r} after 64 attempts")

    def record_verification(self, policy_id: str, version: int, *, outcome: str,
                            attempted: str, observed: str,
                            at: datetime | None = None,
                            probe: str = "") -> VerificationRecord:
        """Attach the result of attempting the forbidden action to a version.

        This is the only way a version stops being unverified. The call is
        deliberately verbose -- `attempted` and `observed` are required -- so
        that a record cannot be created by a caller that did not actually do
        anything. "Configured, therefore working" has no expression here.
        """
        if outcome not in _OUTCOMES:
            raise PolicyStoreError(
                f"outcome must be one of {_OUTCOMES}, got {outcome!r}")
        if not attempted.strip() or not observed.strip():
            raise PolicyStoreError(
                "a verification must record what was attempted and what was "
                "observed; a record without both is an assertion, not evidence")
        pv = self.get(policy_id, version)
        rec = VerificationRecord(outcome=outcome, attempted=attempted,
                                 observed=observed,
                                 at=at or datetime.now(timezone.utc),
                                 probe=probe, content_hash=pv.content_hash)
        path = self.root / pv.policy_id / _verify_name(version)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec.to_json(), sort_keys=True) + "\n")
        return rec

    # -- reading --

    def get(self, policy_id: str, version: int) -> PolicyVersion:
        pid = _check_id(policy_id)
        path = self.root / pid / _version_name(version)
        if not path.exists():
            raise PolicyStoreError(f"no version {version} of policy {pid!r}")
        raw = json.loads(path.read_text(encoding="utf-8"))
        doc = raw["document"]
        actual = content_hash(doc)
        if actual != raw["content_hash"]:
            # The hash is not decoration. A version file edited in place is the
            # one failure mode this storage format invites, and it must be loud.
            raise PolicyStoreError(
                f"{path}: content hash mismatch -- stored {raw['content_hash']}, "
                f"computed {actual}. This version file was modified after it was "
                f"written and cannot be trusted.")
        return PolicyVersion(
            policy_id=raw["policy_id"], version=raw["version"], document=doc,
            content_hash=raw["content_hash"], author=raw["author"],
            reason=raw.get("reason", ""),
            created_at=datetime.fromisoformat(raw["created_at"]),
            verifications=self._verifications(pid, raw["version"]),
        )

    def current(self, policy_id: str) -> PolicyVersion | None:
        """Highest-numbered version, or None if the policy has none.

        Derived from the directory rather than held in a pointer file, so there
        is no second copy of the truth to drift out of date.
        """
        versions = self._version_numbers(_check_id(policy_id))
        return self.get(policy_id, versions[-1]) if versions else None

    def history(self, policy_id: str) -> tuple[PolicyVersion, ...]:
        """Every version, oldest first."""
        pid = _check_id(policy_id)
        return tuple(self.get(pid, n) for n in self._version_numbers(pid))

    def policies(self) -> tuple[str, ...]:
        return tuple(sorted(p.name for p in self.root.iterdir()
                            if p.is_dir() and self._version_numbers(p.name)))

    def diff(self, policy_id: str, old: int, new: int) -> PolicyDiff:
        """Compare two stored versions of one policy."""
        a, b = self.get(policy_id, old), self.get(policy_id, new)
        return diff_documents(a.document, b.document,
                              label_a=f"v{a.version}", label_b=f"v{b.version}")

    def unverified(self, *, stale_after: timedelta | None = None,
                   now: datetime | None = None) -> tuple[PolicyVersion, ...]:
        """Current versions that are not known to be in force.

        The operator-facing query. On 1 September this would have returned all
        three SCPs, which is the entire argument for having it.
        """
        out = []
        for pid in self.policies():
            cur = self.current(pid)
            if cur is not None and not cur.status(
                    stale_after=stale_after, now=now).is_enforcing:
                out.append(cur)
        return tuple(out)

    # -- internals --

    def _version_numbers(self, policy_id: str) -> list[int]:
        d = self.root / policy_id
        if not d.is_dir():
            return []
        nums = [int(m.group(1)) for p in d.iterdir()
                if (m := _VERSION_FILE.match(p.name))]
        return sorted(nums)

    def _verifications(self, policy_id: str,
                       version: int) -> tuple[VerificationRecord, ...]:
        path = self.root / policy_id / _verify_name(version)
        if not path.exists():
            return ()
        recs = [VerificationRecord.from_json(json.loads(line))
                for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        return tuple(sorted(recs, key=lambda r: r.at))


def _check_id(policy_id: str) -> str:
    """Policy ids become directory names, so they are checked, not escaped."""
    if not _POLICY_ID.match(policy_id or ""):
        raise PolicyStoreError(
            f"invalid policy id {policy_id!r}: must match {_POLICY_ID.pattern} "
            f"(it is used directly as a directory name)")
    return policy_id


def _version_name(version: int) -> str:
    return f"v{version:04d}.json"


def _verify_name(version: int) -> str:
    return f"v{version:04d}.verify.jsonl"


def _as_document(obj: Any) -> dict:
    if hasattr(obj, "to_session_policy"):       # an Envelope, duck-typed so the
        return obj.to_session_policy()          # store does not import Layer 2
    if isinstance(obj, dict):
        return obj
    raise PolicyStoreError(
        f"cannot store {type(obj).__name__}: pass a policy dict or an object "
        f"with to_session_policy()")


def content_hash(document: dict) -> str:
    """sha256 over canonical JSON (sorted keys, compact separators)."""
    blob = json.dumps(document, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(blob.encode("utf-8")).hexdigest()


# --- diffing -----------------------------------------------------------------

ADDED = "added"
REMOVED = "removed"
NARROWED = "narrowed"
WIDENED = "widened"

TIGHTENS = "tightens"
LOOSENS = "loosens"

#: Overall verdicts.
IDENTICAL = "identical"
UNCOMPARABLE = "uncomparable"
MIXED = "mixed"


@dataclass(frozen=True)
class Atom:
    """One (effect, action, resource, conditions) grant of authority.

    Statements are expanded to atoms so that comparison is set-based and
    order-insensitive, and so that a condition is part of the scope rather than
    a footnote. The `s3:prefix` condition on the List statement IS the list
    scope; a diff that ignored conditions would report widening it from one
    prefix to `*` as no change at all, which is the exact shape of defect this
    project has already found three times in its own grader.
    """

    effect: str
    action: str
    resource: str
    conditions: tuple[tuple[str, str, str], ...] = ()   # (operator, key, value)

    def covers(self, other: Atom) -> bool:
        """Does this atom grant everything `other` grants? Conservative."""
        if self.effect != other.effect:
            return False
        if not _pattern_covers(self.action, other.action):
            return False
        if not _pattern_covers(self.resource, other.resource):
            return False
        # A constraint this atom imposes must be imposed at least as tightly by
        # `other`. Extra constraints on `other` only make it narrower.
        for op, key, val in self.conditions:
            match = [v for o, k, v in other.conditions if o == op and k == key]
            if not match or not any(_pattern_covers(val, m) for m in match):
                return False
        return True

    def render(self) -> str:
        cond = "".join(f" where {k} {op} {v!r}" for op, k, v in self.conditions)
        return f"{self.effect} {self.action} on {self.resource}{cond}"


@dataclass(frozen=True)
class Change:
    """One human-readable difference, classified by its effect on authority."""

    kind: str                 # ADDED / REMOVED / NARROWED / WIDENED
    effect_on_authority: str  # TIGHTENS / LOOSENS
    atom: Atom
    was: Atom | None = None

    def render(self) -> str:
        if self.kind == NARROWED and self.was is not None:
            return (f"NARROWED  {self.was.render()}\n"
                    f"       -> {self.atom.render()}")
        if self.kind == WIDENED and self.was is not None:
            return (f"WIDENED   {self.was.render()}\n"
                    f"       -> {self.atom.render()}")
        return f"{self.kind.upper():9} {self.atom.render()}"


@dataclass(frozen=True)
class PolicyDiff:
    """The difference between two policy documents, in authority terms.

    The question an operator asks is not "what changed" but "did this revision
    tighten or loosen what the agent may do". `verdict` answers that, and
    answers UNCOMPARABLE rather than guessing when the documents use constructs
    this module cannot reason about soundly.
    """

    label_a: str
    label_b: str
    changes: tuple[Change, ...]
    verdict: str
    comparable: bool = True
    note: str = ""

    @property
    def strictly_narrower(self) -> bool:
        """True only if every change tightens. Never true for MIXED."""
        return self.verdict == NARROWED

    @property
    def strictly_wider(self) -> bool:
        return self.verdict == WIDENED

    @property
    def tightening(self) -> tuple[Change, ...]:
        return tuple(c for c in self.changes if c.effect_on_authority == TIGHTENS)

    @property
    def loosening(self) -> tuple[Change, ...]:
        return tuple(c for c in self.changes if c.effect_on_authority == LOOSENS)

    def render(self) -> str:
        head = f"{self.label_a} -> {self.label_b}: {self.verdict}"
        if self.note:
            head += f" ({self.note})"
        if not self.changes:
            return head
        return "\n".join([head, *(c.render() for c in self.changes)])


def diff_documents(a: dict, b: dict, *, label_a: str = "a",
                   label_b: str = "b") -> PolicyDiff:
    """Diff two policy documents in terms of the authority they grant."""
    atoms_a, why_a = _atoms(a)
    atoms_b, why_b = _atoms(b)
    if atoms_a is None or atoms_b is None:
        note = why_a or why_b
        same = content_hash(a) == content_hash(b)
        return PolicyDiff(
            label_a, label_b, (),
            IDENTICAL if same else UNCOMPARABLE, comparable=False,
            note=("byte-identical" if same else
                  f"cannot be read as a permission set: {note}; compared as "
                  f"opaque bytes only, and NOT shown as a tightening"))

    changes: list[Change] = []
    # An old atom no longer covered by the new policy either shrank (some new
    # atom sits strictly inside it) or went away entirely.
    for old in sorted(atoms_a, key=Atom.render):
        if any(new.covers(old) for new in atoms_b):
            continue
        inside = [new for new in atoms_b if old.covers(new)]
        if inside:
            for new in sorted(inside, key=Atom.render):
                changes.append(Change(NARROWED, _authority(old.effect, NARROWED),
                                      new, was=old))
        else:
            changes.append(Change(REMOVED, _authority(old.effect, REMOVED), old))
    for new in sorted(atoms_b, key=Atom.render):
        if any(old.covers(new) for old in atoms_a):
            continue
        outgrown = [old for old in atoms_a if new.covers(old)]
        if outgrown:
            for old in sorted(outgrown, key=Atom.render):
                changes.append(Change(WIDENED, _authority(new.effect, WIDENED),
                                      new, was=old))
        else:
            changes.append(Change(ADDED, _authority(new.effect, ADDED), new))

    effects = {c.effect_on_authority for c in changes}
    if not changes:
        verdict = IDENTICAL
    elif effects == {TIGHTENS}:
        verdict = NARROWED
    elif effects == {LOOSENS}:
        verdict = WIDENED
    else:
        verdict = MIXED
    note = ("some changes tighten and some loosen; this revision is NOT a "
            "net tightening and must be reviewed as a grant"
            if verdict == MIXED else "")
    return PolicyDiff(label_a, label_b, tuple(changes), verdict, note=note)


def _authority(effect: str, kind: str) -> str:
    """Map a text-level change to its effect on what the agent may do.

    Shrinking an Allow and growing a Deny both tighten. Getting this backwards
    for Deny would tell an operator that a removed prohibition was a tightening,
    which is the one error this whole module exists to prevent.
    """
    grows = kind in (ADDED, WIDENED)
    if effect == "Deny":
        return TIGHTENS if grows else LOOSENS
    return LOOSENS if grows else TIGHTENS


def _atoms(document: Any) -> tuple[set[Atom] | None, str]:
    """Expand a policy document into grant atoms, or explain why it cannot be."""
    if not isinstance(document, dict) or "Statement" not in document:
        return None, "no Statement element"
    stmts = document["Statement"]
    if isinstance(stmts, dict):
        stmts = [stmts]
    if not isinstance(stmts, list):
        return None, "Statement is neither an object nor a list"

    out: set[Atom] = set()
    for i, st in enumerate(stmts):
        if not isinstance(st, dict):
            return None, f"Statement[{i}] is not an object"
        # NotAction and NotResource invert the meaning of the statement. Reading
        # them as if they were Action/Resource would turn a blanket grant into a
        # narrow one on the report. Refusing to compare is the safe answer.
        for bad in ("NotAction", "NotResource", "NotPrincipal"):
            if bad in st:
                return None, f"Statement[{i}] uses {bad}, whose scope is an inversion"
        effect = st.get("Effect", "Allow")
        actions = _as_list(st.get("Action", "*"))
        resources = _as_list(st.get("Resource", "*"))
        conds = _conditions(st.get("Condition"))
        if conds is None:
            return None, f"Statement[{i}] has a Condition shape that is not comparable"
        for action in actions:
            for resource in resources:
                for combo in conds:
                    out.add(Atom(effect, str(action), str(resource), combo))
    return out, ""


def _as_list(v: Any) -> list:
    return list(v) if isinstance(v, (list, tuple)) else [v]


_COMPARABLE_OPS = ("StringLike", "StringEquals")


def _conditions(cond: Any) -> list[tuple[tuple[str, str, str], ...]] | None:
    """Expand a Condition block into the constraint combinations it allows.

    Only string-matching operators are handled. Anything else (numeric, IP,
    date, ArnLike, Bool) is reported as not comparable rather than dropped:
    silently ignoring a condition turns a constrained grant into an unconstrained
    one on the diff, which reads as a widening that never happened -- or worse,
    hides one that did.
    """
    if not cond:
        return [()]
    if not isinstance(cond, dict):
        return None
    axes: list[list[tuple[str, str, str]]] = []
    for op, kv in cond.items():
        if op not in _COMPARABLE_OPS or not isinstance(kv, dict):
            return None
        for key, values in kv.items():
            axis = [(op, key, str(v)) for v in _as_list(values)]
            if not axis:
                return None
            axes.append(axis)
    combos: list[tuple[tuple[str, str, str], ...]] = [()]
    for axis in axes:
        combos = [c + (item,) for c in combos for item in axis]
    return combos


def _pattern_covers(p: str, q: str) -> bool:
    """Does every string matching pattern `q` also match pattern `p`?

    Conservative by construction: when the answer is not obvious this returns
    False, which pushes the diff towards MIXED rather than towards claiming a
    narrowing. A wrongly reported narrowing tells an operator that a revision
    was safe when it was not; a wrongly reported "review this" only costs a
    minute. The asymmetry is the design.
    """
    if p == q or p == "*":
        return True
    if "?" in p:
        return False
    star = p.find("*")
    if star == -1:
        return False                      # p is a literal and is not q
    if star != len(p) - 1:
        return False                      # interior wildcard: not reasoned about
    prefix = p[:-1]
    # Every string matching q begins with q's own leading literal, so if that
    # literal already starts with p's prefix, p matches all of them.
    return q.startswith(prefix)


def render_history(versions: Sequence[PolicyVersion], *,
                   stale_after: timedelta | None = None) -> str:
    """One line per version: provenance, hash, and verification status.

    Status is printed for every line because the reason this module exists is
    that a list of correctly configured policies looks exactly like a list of
    working ones.
    """
    lines = []
    for v in versions:
        lines.append(f"v{v.version:<4} {v.created_at.isoformat()}  {v.author}  "
                     f"{v.content_hash[7:19]}  {v.status(stale_after=stale_after).code}"
                     + (f"  {v.reason}" if v.reason else ""))
    return "\n".join(lines)


def summarise(store: PolicyStore, policy_ids: Iterable[str] | None = None) -> str:
    """Operator summary: current version of each policy and what is known."""
    ids = list(policy_ids) if policy_ids is not None else list(store.policies())
    lines = []
    for pid in ids:
        cur = store.current(pid)
        lines.append(f"{pid}: no versions stored" if cur is None
                     else str(cur.status()))
    return "\n".join(lines)
