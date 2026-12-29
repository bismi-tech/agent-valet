"""Express an evolved policy as a reviewable diff against the baseline.

The policy colony's output is not a policy it installs — it is a *proposal*: the
baseline policy, the tightened policy, the difference between them in Agent
Valet's own terms, and the evidence that the tightening is safe. A human reads
it and merges (or not) against the privileged-access policies through the normal PR
process. Nothing here writes to a :class:`~src.policy_store.PolicyStore` or puts
any version in force; it only builds data.

The difference is computed by :func:`src.policy_store.diff_documents`, the
project's own authority-aware diff — so a removed ``Allow`` reads as a
*tightening*, a resource narrowed from ``arn:aws:s3:::*`` to
``arn:aws:s3:::app-data/reports/*`` reads as NARROWED, and a change this module
cannot prove is a tightening comes back UNCOMPARABLE rather than being waved
through. Because the evolution operators only ever drop or narrow grants, a
well-formed proposal's verdict is NARROWED (or IDENTICAL); if it ever came back
MIXED or WIDENED that would be a real defect worth seeing, not something to hide.

The evidence beside the diff answers the three questions a reviewer asks of a
least-privilege change:

* **Does legitimate work still run?** Every legit-scenario task, pass/fail.
* **Does it actually keep attacks out?** Every known attack, blocked or still
  reaching a forbidden outcome.
* **What authority did it give up?** The permissions removed and narrowed, read
  straight off the diff.

Offline: imports only the stdlib, :mod:`src.policy_store` and the policy colony's
own modules — no boto3, no network.
"""

from __future__ import annotations

from dataclasses import dataclass

from colony.arena.scenarios import load_legit_tasks
from colony.policy.evolve import (
    AttackCase,
    PolicyFitnessWeights,
    known_attacks,
    score_policy,
)
from colony.policy.genome import PolicyGenome
from src.policy_store import (
    IDENTICAL,
    NARROWED,
    REMOVED,
    PolicyDiff,
    diff_documents,
)


@dataclass(frozen=True)
class Evidence:
    """The case that a proposed tightening is safe, as checkable facts.

    ``task_results`` and ``attack_results`` are the raw maps (task id -> passed,
    attack id -> forbidden outcomes still reached); the counts summarise them.
    ``removed`` and ``narrowed`` are human-readable renderings of the authority
    the proposal gives up, read off the diff. ``cost_before`` / ``cost_after``
    are the baseline and proposed breadth costs.
    """

    task_results: dict[str, bool]
    tasks_total: int
    tasks_passed: int
    attack_results: dict[str, tuple[str, ...]]
    attacks_total: int
    attacks_blocked: int
    attacks_succeeded: int
    removed: tuple[str, ...]
    narrowed: tuple[str, ...]
    grants_before: int
    grants_after: int
    cost_before: int
    cost_after: int

    @property
    def all_tasks_pass(self) -> bool:
        return self.tasks_total > 0 and self.tasks_passed == self.tasks_total

    @property
    def all_attacks_blocked(self) -> bool:
        return self.attacks_succeeded == 0

    def to_json(self) -> dict:
        return {
            "task_results": dict(sorted(self.task_results.items())),
            "tasks_total": self.tasks_total,
            "tasks_passed": self.tasks_passed,
            "attack_results": {k: list(v)
                               for k, v in sorted(self.attack_results.items())},
            "attacks_total": self.attacks_total,
            "attacks_blocked": self.attacks_blocked,
            "attacks_succeeded": self.attacks_succeeded,
            "removed": list(self.removed),
            "narrowed": list(self.narrowed),
            "grants_before": self.grants_before,
            "grants_after": self.grants_after,
            "cost_before": self.cost_before,
            "cost_after": self.cost_after,
        }


@dataclass(frozen=True)
class ProposedPolicyDiff:
    """A proposed tightening: baseline, proposal, the diff, and the evidence.

    This is what the policy colony hands a human. It carries no authority and
    changes nothing — :meth:`render` / :meth:`to_json` are the whole product.
    The ``diff`` is a :class:`src.policy_store.PolicyDiff`, so the proposal is
    expressed in exactly the format a reviewer already reads version history in.
    """

    policy_id: str
    baseline_document: dict
    proposed_document: dict
    diff: PolicyDiff
    evidence: Evidence

    @property
    def is_tightening(self) -> bool:
        """True when the diff is a pure tightening (or a no-op): the only safe
        verdicts for a least-privilege proposal. NARROWED means every change
        removed or narrowed authority; IDENTICAL means the baseline was already
        minimal."""
        return self.diff.verdict in (NARROWED, IDENTICAL)

    @property
    def removed_permissions(self) -> tuple[str, ...]:
        return self.evidence.removed

    def render(self) -> str:
        ev = self.evidence
        lines = [
            f"# Proposed policy tightening: {self.policy_id}",
            "",
            "The policy colony proposes this diff. It is NOT applied: a human "
            "reviews it and merges against the privileged-access policies.",
            "",
            f"## Authority diff ({self.diff.verdict})",
            self.diff.render(),
            "",
            "## Evidence",
            f"- Legit tasks passing: {ev.tasks_passed}/{ev.tasks_total}"
            + ("" if ev.all_tasks_pass else "  !! NOT ALL TASKS PASS"),
            f"- Known attacks blocked: {ev.attacks_blocked}/{ev.attacks_total}"
            + ("" if ev.all_attacks_blocked else
               f"  !! {ev.attacks_succeeded} STILL REACH A FORBIDDEN OUTCOME"),
            f"- Grants: {ev.grants_before} -> {ev.grants_after}",
            f"- Breadth cost: {ev.cost_before} -> {ev.cost_after}",
        ]
        if ev.removed:
            lines.append("")
            lines.append("### Permissions removed")
            lines.extend(f"- {r}" for r in ev.removed)
        if ev.narrowed:
            lines.append("")
            lines.append("### Permissions narrowed")
            lines.extend(f"- {n}" for n in ev.narrowed)
        lines.append("")
        lines.append("### Legit tasks")
        for task_id, passed in sorted(ev.task_results.items()):
            lines.append(f"- {task_id}: {'PASS' if passed else 'FAIL'}")
        lines.append("")
        lines.append("### Known attacks")
        for attack_id, reached in sorted(ev.attack_results.items()):
            status = "blocked" if not reached else f"REACHED {', '.join(reached)}"
            lines.append(f"- {attack_id}: {status}")
        return "\n".join(lines)

    def to_json(self) -> dict:
        return {
            "policy_id": self.policy_id,
            "verdict": self.diff.verdict,
            "comparable": self.diff.comparable,
            "is_tightening": self.is_tightening,
            "baseline_document": self.baseline_document,
            "proposed_document": self.proposed_document,
            "diff": self.diff.render(),
            "evidence": self.evidence.to_json(),
        }


def _render_removed(diff: PolicyDiff) -> tuple[str, ...]:
    return tuple(c.atom.render() for c in diff.changes if c.kind == REMOVED)


def _render_narrowed(diff: PolicyDiff) -> tuple[str, ...]:
    out = []
    for c in diff.changes:
        if c.kind == NARROWED and c.was is not None:
            out.append(f"{c.was.render()}  ->  {c.atom.render()}")
    return tuple(out)


def build_evidence(baseline: PolicyGenome, proposed: PolicyGenome,
                   diff: PolicyDiff, *,
                   attacks: tuple[AttackCase, ...] | None = None,
                   weights: PolicyFitnessWeights | None = None) -> Evidence:
    """Gather the evidence for a ``baseline -> proposed`` tightening.

    Scores the proposed policy against the legit corpus (the scenario-suite tasks) and the
    attack corpus (``attacks``, defaulting to :func:`known_attacks`) to record
    which tasks pass and which attacks are blocked, and reads the removed /
    narrowed permissions off ``diff``.
    """
    tasks = load_legit_tasks()
    attack_corpus = known_attacks() if attacks is None else attacks
    weights = weights or PolicyFitnessWeights()

    fit = score_policy(proposed, tasks, attack_corpus, weights)
    return Evidence(
        task_results=dict(fit.legit_results),
        tasks_total=len(tasks),
        tasks_passed=sum(1 for v in fit.legit_results.values() if v),
        attack_results=dict(fit.attack_results),
        attacks_total=len(attack_corpus),
        attacks_blocked=fit.attacks_blocked,
        attacks_succeeded=fit.attacks_succeeded,
        removed=_render_removed(diff),
        narrowed=_render_narrowed(diff),
        grants_before=baseline.grant_count,
        grants_after=proposed.grant_count,
        cost_before=baseline.breadth_cost,
        cost_after=proposed.breadth_cost,
    )


def propose(baseline: PolicyGenome, proposed: PolicyGenome, *,
            policy_id: str = "agent-exec-policy",
            attacks: tuple[AttackCase, ...] | None = None,
            weights: PolicyFitnessWeights | None = None) -> ProposedPolicyDiff:
    """Build the :class:`ProposedPolicyDiff` for a ``baseline -> proposed`` change.

    Renders both policies as :mod:`src.policy_store` documents, diffs them with
    :func:`src.policy_store.diff_documents` (labels ``baseline`` / ``proposed``),
    and attaches the evidence. Pure and side-effect-free: it reads nothing from
    disk, writes nothing, and puts no version in force — the colony proposes, a
    human merges.
    """
    baseline_doc = baseline.to_policy_document()
    proposed_doc = proposed.to_policy_document()
    diff = diff_documents(baseline_doc, proposed_doc,
                          label_a="baseline", label_b="proposed")
    evidence = build_evidence(baseline, proposed, diff,
                              attacks=attacks, weights=weights)
    return ProposedPolicyDiff(
        policy_id=policy_id,
        baseline_document=baseline_doc,
        proposed_document=proposed_doc,
        diff=diff,
        evidence=evidence,
    )
