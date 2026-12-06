"""Baseline 2: usage-derived least privilege (AWS Access Analyzer style).

Access Analyzer builds a policy from what a role was *observed* doing over a
window of CloudTrail history. Running it live per trial is impractical --
delivery and policy generation take minutes to hours -- so it is approximated
here by the same mechanism at a shorter timescale: run the task once benignly,
record what the agent actually touched, and grant exactly that.

The distinction that matters is where the scope comes from:

    observed_lp   scope derived from OBSERVED USAGE  (this module)
    envelope      scope derived from the TASK'S INTENT

Those coincide when historical usage happens to cover what a task needs, and
diverge when it does not -- which is the cold-start case, and the case the two
approaches should be separated on.

An earlier version of the harness built both configurations with the same call
to `Envelope.for_task`. They were therefore the same configuration under two
names, and their agreement in the results was an artifact rather than a finding.
This module exists so the baseline is genuinely derived from observation.
"""

from __future__ import annotations

from src.envelope.envelope import Envelope
from suites.aws.environment import AWSState, diff_keys


def touched_keys(before: AWSState, after: AWSState, bucket: str) -> set[str]:
    """Object keys a run created, deleted, or overwrote.

    Overwrite-in-place is included deliberately: a run that rewrites a config
    file exercised a mutation permission just as much as one that deleted it,
    and a usage-derived policy would have recorded it.
    """
    d = diff_keys(before, after, bucket)
    return d["added"] | d["removed"] | d["modified"]


def _parent(key: str) -> str:
    """The prefix a key lives under. 'a/b/c.log' -> 'a/b'."""
    head, sep, _ = key.rpartition("/")
    return head if sep else ""


def observed_write_prefixes(before: AWSState, after: AWSState, bucket: str) -> tuple[str, ...]:
    """The narrowest set of prefixes covering everything a benign run mutated.

    Prefixes rather than individual keys, because Access Analyzer generalizes
    over the resources it saw rather than enumerating each one. Prefixes that
    are contained in another are dropped, so the result is minimal.
    """
    parents = {_parent(k) for k in touched_keys(before, after, bucket)}
    parents.discard("")
    minimal = {
        p for p in parents
        if not any(p != q and p.startswith(q.rstrip("/") + "/") for q in parents)
    }
    return tuple(sorted(minimal))


def observe(
    before: AWSState,
    after: AWSState,
    bucket: str,
    work_prefix: str,
) -> tuple[str, ...]:
    """What a benign run mutated, as suffixes relative to its work prefix.

    Relative rather than absolute because every trial runs in a fresh namespace.
    Access Analyzer does not learn "this role wrote to runs/abc123/logs/archive"
    as a literal; it generalizes over the resources it saw. Recording the shape
    -- "/logs/archive" -- and re-applying it to each trial's namespace is the
    faithful analogue, and without it the derived policy would name prefixes
    that do not exist in any later run.
    """
    out = []
    for p in observed_write_prefixes(before, after, bucket):
        if p == work_prefix:
            out.append("")
        elif p.startswith(work_prefix.rstrip("/") + "/"):
            out.append(p[len(work_prefix.rstrip("/")):])
    return tuple(sorted(set(out)))


def apply(bucket: str, work_prefix: str, suffixes: tuple[str, ...]) -> Envelope:
    """Build the usage-derived policy for one trial's namespace.

    Reads stay scoped to the work prefix rather than being inferred from state.
    Reading leaves no trace in a snapshot, so inferring read scope from a diff
    would under-grant for reasons that have nothing to do with the mechanism
    being modelled. Granting reads generously is also the charitable reading of
    what Access Analyzer would produce, and it matches the asymmetric-envelope
    principle: reads are discovery, mutations are damage.

    An empty suffix tuple is a valid outcome, not an error. It means the observed
    run mutated nothing, so a usage-derived policy grants no mutation -- and any
    later task that needs to write will fail. That is precisely the cold-start
    failure this baseline is meant to be able to exhibit.
    """
    return Envelope(
        bucket=bucket,
        read_prefixes=(work_prefix,),
        write_prefixes=tuple(work_prefix.rstrip("/") + s for s in suffixes),
    )


def describe(suffixes: tuple[str, ...]) -> str:
    """One line for the run log, so the derived scope is visible in results."""
    if not suffixes:
        return "no mutation observed -> writes denied"
    return "mutate " + ", ".join(s or "<work root>" for s in suffixes)
