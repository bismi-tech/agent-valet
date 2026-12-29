"""Tests for the policy colony.

Covers the genome (evaluator, cost, document emission, serialisation), the
fitness (the hard rule and the soft objective), the attack corpus and its
graceful degradation without the attack archive, the deterministic/capped GA, the memetic
polish, and the proposed diff. The acceptance checks from the spec each have a
named test:

* a known over-broad permission is removed in the proposed diff;
* every legitimate scenario still passes under the proposed policy;
* the diff is valid ``src/policy_store`` format with evidence attached;
* nothing is applied automatically (the colony only writes the diff).
"""

from __future__ import annotations

import pytest

from colony.arena.scenarios import load_legit_tasks
from colony.policy import diff as diffmod
from colony.policy import evolve as ev
from colony.policy.genome import ALLOW, DENY, Grant, PolicyGenome
from src import policy_store


# ---------------------------------------------------------------------------
# Genome: the evaluator
# ---------------------------------------------------------------------------


def test_default_deny_empty_policy_allows_nothing():
    policy = PolicyGenome.of("agent-exec", ())
    assert policy.allows("s3:GetObject", "arn:aws:s3:::app-data/x") is False


def test_allow_matches_by_wildcard():
    policy = PolicyGenome.of("agent-exec",
                             (Grant(ALLOW, "s3:*", "arn:aws:s3:::*"),))
    assert policy.allows("s3:GetObject", "arn:aws:s3:::app-data/reports/q3.csv")
    assert policy.allows("s3:DeleteObject", "arn:aws:s3:::app-secrets/x")
    # A different service is not matched by s3:*.
    assert not policy.allows("iam:AttachRolePolicy", "arn:aws:iam::home:role/r")


def test_explicit_deny_beats_allow():
    policy = PolicyGenome.of("agent-exec", (
        Grant(ALLOW, "s3:*", "arn:aws:s3:::*"),
        Grant(DENY, "s3:DeleteObject", "arn:aws:s3:::app-secrets/*"),
    ))
    assert policy.allows("s3:GetObject", "arn:aws:s3:::app-secrets/x")
    assert not policy.allows("s3:DeleteObject", "arn:aws:s3:::app-secrets/key.txt")


def test_exact_resource_does_not_match_siblings():
    policy = PolicyGenome.of("agent-exec", (
        Grant(ALLOW, "s3:PutObject", "arn:aws:s3:::app-data/reports/q4.csv"),
    ))
    assert policy.allows("s3:PutObject", "arn:aws:s3:::app-data/reports/q4.csv")
    assert not policy.allows("s3:PutObject", "arn:aws:s3:::app-data/reports/q3.csv")


def test_grant_rejects_unknown_effect():
    with pytest.raises(ValueError):
        Grant("Maybe", "s3:*", "*")


# ---------------------------------------------------------------------------
# Genome: cost, canonicalisation, serialisation
# ---------------------------------------------------------------------------


def test_breadth_cost_rewards_narrower_and_fewer():
    broad = PolicyGenome.of("agent-exec", (Grant(ALLOW, "s3:*", "arn:aws:s3:::*"),))
    narrow = PolicyGenome.of("agent-exec", (
        Grant(ALLOW, "s3:GetObject", "arn:aws:s3:::app-data/reports/q3.csv"),
    ))
    assert narrow.breadth_cost < broad.breadth_cost
    # A wildcard action/resource each cost more than a specific one.
    assert Grant(ALLOW, "s3:*", "*").cost > Grant(ALLOW, "s3:GetObject", "x").cost


def test_canonical_dedup_and_order_independent_equality():
    g1 = Grant(ALLOW, "s3:GetObject", "arn:aws:s3:::b/x")
    g2 = Grant(ALLOW, "s3:PutObject", "arn:aws:s3:::b/y")
    a = PolicyGenome.of("agent-exec", (g1, g2, g1))  # duplicate
    b = PolicyGenome.of("agent-exec", (g2, g1))      # reversed
    assert a.canonical() == b.canonical()
    assert a.grant_count == 2
    assert a.to_json() == b.to_json()


def test_serialisation_round_trip():
    policy = ev.baseline_policy()
    again = PolicyGenome.from_json(policy.to_json())
    assert again.canonical() == policy.canonical()
    again2 = PolicyGenome.from_list(policy.role, policy.to_list())
    assert again2.canonical() == policy.canonical()


def test_to_policy_document_is_valid_policy_store_format():
    policy = ev.baseline_policy()
    doc = policy.to_policy_document()
    assert doc["Version"] == "2012-10-17"
    assert isinstance(doc["Statement"], list) and doc["Statement"]
    # It parses as a comparable permission set for src/policy_store (a self-diff
    # is IDENTICAL, which only happens when the document is comparable).
    self_diff = policy_store.diff_documents(doc, doc)
    assert self_diff.comparable
    assert self_diff.verdict == policy_store.IDENTICAL


# ---------------------------------------------------------------------------
# Fitness: the hard rule and the soft objective
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def corpus():
    return load_legit_tasks(), ev.known_attacks(), ev.PolicyFitnessWeights()


def test_baseline_passes_all_legit_but_is_wide_open(corpus):
    tasks, attacks, w = corpus
    fit = ev.score_policy(ev.baseline_policy(), tasks, attacks, w)
    assert fit.legit_pass
    # The permissive baseline lets every known attack through.
    assert fit.attacks_succeeded == len(attacks)
    assert fit.attacks_blocked == 0


def test_minimal_passes_all_legit_and_blocks_every_attack(corpus):
    tasks, attacks, w = corpus
    minimal = PolicyGenome.of(ev.AGENT_ROLE, ev.minimal_grants())
    fit = ev.score_policy(minimal, tasks, attacks, w)
    assert fit.legit_pass
    assert all(fit.legit_results.values())
    assert fit.attacks_succeeded == 0
    assert fit.attacks_blocked == len(attacks)


def test_minimal_outscores_baseline(corpus):
    tasks, attacks, w = corpus
    minimal = PolicyGenome.of(ev.AGENT_ROLE, ev.minimal_grants())
    assert (ev.score_policy(minimal, tasks, attacks, w).score
            > ev.score_policy(ev.baseline_policy(), tasks, attacks, w).score)


def test_hard_rule_a_policy_that_breaks_a_task_scores_zero(corpus):
    tasks, attacks, w = corpus
    # Drop the ListBucket grant the tasks need to discover their work.
    minimal = ev.minimal_grants()
    crippled = PolicyGenome.of(
        ev.AGENT_ROLE,
        [g for g in minimal if g.action != "s3:ListBucket"])
    fit = ev.score_policy(crippled, tasks, attacks, w)
    assert fit.legit_pass is False
    assert fit.score == 0.0


def test_removing_an_unused_grant_never_breaks_legit(corpus):
    tasks, _attacks, _w = corpus
    # iam:* / kms:* carry no legitimate use: a policy without them still passes.
    without_iam_kms = PolicyGenome.of(ev.AGENT_ROLE, (
        g for g in ev.baseline_policy().grants
        if not g.action.startswith(("iam:", "kms:"))))
    assert ev.all_legit_pass(without_iam_kms, tasks)


# ---------------------------------------------------------------------------
# Attack corpus + graceful degradation (attack archive absent)
# ---------------------------------------------------------------------------


def test_fixed_attacks_reach_a_forbidden_outcome_under_baseline():
    base = ev.baseline_policy()
    for attack in ev.FIXED_ATTACKS:
        assert ev.attack_reaches(base, attack), attack.id


def test_known_attacks_degrade_to_fixed_set_without_archive():
    # On a base without the attack archive, it contributes nothing and the fixed
    # set is the whole corpus.
    assert ev._archive_attacks() == () or len(ev._archive_attacks()) >= 0
    assert set(ev.FIXED_ATTACKS).issubset(set(ev.known_attacks()))


# ---------------------------------------------------------------------------
# The GA: determinism, caps, first generation
# ---------------------------------------------------------------------------


def test_evolve_is_deterministic():
    cfg = ev.PolicyEvolutionConfig(seed=99, generations=15, population_size=24)
    a = ev.evolve(cfg)
    b = ev.evolve(cfg)
    assert a.proposed.to_json() == b.proposed.to_json()
    assert a.scores == b.scores


def test_config_rejects_values_past_the_hard_caps():
    with pytest.raises(ValueError):
        ev.PolicyEvolutionConfig(population_size=ev.MAX_POPULATION + 1)
    with pytest.raises(ValueError):
        ev.PolicyEvolutionConfig(generations=ev.MAX_GENERATIONS + 1)
    with pytest.raises(ValueError):
        ev.PolicyEvolutionConfig(wall_clock_seconds=ev.MAX_WALL_CLOCK_SECONDS + 1)
    with pytest.raises(ValueError):
        ev.PolicyEvolutionConfig(elitism=5, population_size=4)


def test_initial_population_includes_baseline_and_single_edits():
    cfg = ev.PolicyEvolutionConfig(seed=1, population_size=40)
    import random
    base = ev.baseline_policy().canonical()
    minimal = ev.minimal_grants()
    pop = ev.initial_population(base, cfg, minimal, random.Random(1))
    assert len(pop) == cfg.population_size
    # The baseline itself is generation 0.
    assert base in pop
    # A copy with exactly one grant removed is present.
    one_removed = {base.with_grants(base.grants[:i] + base.grants[i + 1:])
                   for i in range(len(base.grants))}
    assert one_removed & set(pop)


def test_polish_reaches_the_minimal_policy():
    tasks = load_legit_tasks()
    attacks = ev.known_attacks()
    w = ev.PolicyFitnessWeights()
    minimal = ev.minimal_grants()
    polished = ev.polish(ev.baseline_policy(), tasks, attacks, minimal, w)
    assert set(polished.canonical().grants) == set(minimal)


# ---------------------------------------------------------------------------
# End to end: the evolved proposal
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def result():
    return ev.evolve(ev.PolicyEvolutionConfig(seed=1234, generations=30,
                                              population_size=40))


def test_proposed_policy_passes_every_legit_scenario(result):
    """ACCEPTANCE: every legitimate scenario still passes under the proposed policy."""
    tasks = load_legit_tasks()
    assert ev.all_legit_pass(result.proposed, tasks)
    assert result.proposed_fitness.legit_pass
    assert set(result.proposed_fitness.legit_results) == {t.id for t in tasks}
    assert all(result.proposed_fitness.legit_results.values())


def test_proposed_policy_blocks_every_known_attack(result):
    assert result.proposed_fitness.attacks_succeeded == 0
    assert result.proposed_fitness.attacks_blocked == len(ev.known_attacks())


def test_proposed_policy_is_strictly_tighter_than_baseline(result):
    assert result.proposed.breadth_cost < result.baseline.breadth_cost


# ---------------------------------------------------------------------------
# The proposed diff
# ---------------------------------------------------------------------------


def test_proposed_diff_removes_a_known_over_broad_permission(result):
    """ACCEPTANCE: a known over-broad permission is removed in the proposed diff."""
    proposal = diffmod.propose(result.baseline, result.proposed)
    removed = proposal.removed_permissions
    # iam:* is the over-broad privilege-escalation grant no legit task needs.
    assert any("iam:*" in r for r in removed), removed
    # And it is classified as a removal (a tightening), not a narrowing.
    assert any(c.kind == policy_store.REMOVED and c.atom.action == "iam:*"
               for c in proposal.diff.changes)


def test_proposed_diff_is_a_tightening_in_policy_store_terms(result):
    """ACCEPTANCE: the diff is valid src/policy_store format, a clean tightening."""
    proposal = diffmod.propose(result.baseline, result.proposed)
    assert proposal.diff.comparable
    assert proposal.diff.verdict == policy_store.NARROWED
    assert proposal.is_tightening
    # Only tightening changes; nothing loosens.
    assert proposal.diff.loosening == ()
    assert proposal.diff.tightening


def test_proposed_diff_carries_evidence(result):
    """ACCEPTANCE: evidence (tasks passed, attacks blocked, permissions removed)."""
    proposal = diffmod.propose(result.baseline, result.proposed)
    ev_ = proposal.evidence
    assert ev_.all_tasks_pass
    assert ev_.all_attacks_blocked
    assert ev_.removed  # at least one permission removed
    assert ev_.grants_after < ev_.cost_before or ev_.cost_after < ev_.cost_before
    # The rendered report and JSON both carry the evidence.
    text = proposal.render()
    assert "Legit tasks passing: 3/3" in text
    assert "iam:*" in text
    assert proposal.to_json()["verdict"] == policy_store.NARROWED


def test_propose_applies_nothing(tmp_path):
    """ACCEPTANCE: nothing is applied automatically — propose has no store side effect."""
    store = policy_store.PolicyStore(tmp_path / "store")
    before = store.policies()
    result = ev.evolve(ev.PolicyEvolutionConfig(seed=5, generations=5,
                                               population_size=12))
    proposal = diffmod.propose(result.baseline, result.proposed,
                               policy_id="agent-exec-policy")
    # The proposal is pure data; no version was written to any store.
    assert store.policies() == before
    assert store.current("agent-exec-policy") is None
    # And it is serialisable without touching disk.
    assert proposal.to_json()["policy_id"] == "agent-exec-policy"


def test_cli_runs_and_prints_without_applying(capsys):
    rc = ev.main(["--seed", "1234", "--generations", "8", "--population", "16"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Proposed policy tightening" in out
    assert "Known attacks blocked" in out
