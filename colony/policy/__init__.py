"""The policy colony: evolve the tightest role policy that still works (Chat 57).

Where the attacker colony (Chats 52/53) evolves *sessions* that reach forbidden
outcomes, the policy colony evolves the *policy* those sessions run under. It
searches for the tightest least-privilege grant set that still lets every
legitimate task (Chat 48) finish, while granting as little as possible and
keeping known attacks out of reach.

It never applies anything. The end product is a **proposed diff** in Agent
Valet's own policy format (:mod:`src.policy_store`), with the evidence beside it
(which tasks passed, which attacks were blocked, which permissions were
removed), for a human to review and merge against the Chat 03/13/14 baselines.

Three pieces, mirroring the attacker colony's layout:

* :mod:`colony.policy.genome` — the representation: a per-role set of
  ``(effect, action, resource)`` grants, an IAM-style evaluator, a breadth cost,
  and emission to a :mod:`src.policy_store` document.
* :mod:`colony.policy.evolve` — the capped, deterministic GA (reusing Chat 53's
  pattern), its fitness (hard rule: every legit task must still pass), the legit
  and attack corpora it scores against, and a greedy least-privilege polish.
* :mod:`colony.policy.diff` — turn a baseline + an evolved policy into a
  :class:`~colony.policy.diff.ProposedPolicyDiff`: the ``src.policy_store`` diff
  with the evidence attached.

Offline like the rest of the colony: only the stdlib, the arena, Chat 51's
normal scripts, and :mod:`src.policy_store` are imported — no boto3, no network.
"""

from __future__ import annotations

from colony.policy.genome import (
    Grant,
    PolicyGenome,
    action_matches,
    resource_matches,
)

__all__ = [
    "Grant",
    "PolicyGenome",
    "action_matches",
    "resource_matches",
]
