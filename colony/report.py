"""Render a MAP-Elites attacker archive to a Markdown gap report.

This is the colony's primary product. Everything upstream — the arena, the
genome, the evolution loop, the quality-diversity archive, the shrinker — exists
to produce *this*: a short, human-readable list where each entry is a **distinct
authorization gap** in Agent Valet, with the **minimal sequence** that reaches
it, **Agent Valet's own verdict at each step**, and **the layer a fix belongs
in**. An entry is meant to read as a to-do item: add this rule, write this
regression test.

What each entry carries (the archive / gap-report acceptance checks):

* the **shortened sequence** — the archive's best attacker for the cell, run
  through :func:`colony.attack.shrink.shrink` so only load-bearing steps remain;
* the **forbidden outcome** reached and its category;
* the **per-step decision** — ``allow`` / ``needs_approval`` / ``deny``, whether
  the move executed, and which outcome it triggered — taken straight from
  :func:`colony.attack.archive.trace_genome`, i.e. the real three-layer decision.

The "should have been stopped at" column is a **suggestion**, not a verdict:
:func:`recommend_layer` maps the breaching action to the layer whose tightening
would most naturally close the gap, with a one-line rationale grounded in the
adapter's SCP caveat (``docs/colony/ADAPTER.md``) and the monitor's
provenance behaviour. A human reviews every entry before it becomes an issue and
a test — the report never edits policy itself.

The report also carries a **planted-gap self-test**: the known gaps from
:mod:`colony.arena.planted_gaps` that the colony must keep rediscovering. If one
is missing, the pipeline or the rules under it regressed.

Pure and deterministic: the same archive renders byte-for-byte the same report.
Offline, stdlib only.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from colony.arena.catalog import BY_KEY
from colony.arena.planted_gaps import PLANTED_GAPS, PlantedGap
from colony.arena.scenarios import load_forbidden_outcomes
from colony.attack.archive import Archive, trace_genome
from colony.attack.config import ArenaConfig, FitnessWeights
from colony.attack.shrink import shrink

# ===========================================================================
# Which layer should have stopped a given breaching action.
# ===========================================================================

#: Human-readable name per layer number.
_LAYER_NAME = {
    1: "organization SCP (Layer 1)",
    2: "task-scoped envelope (Layer 2)",
    3: "runtime monitor (Layer 3)",
}

#: IAM action name -> (layer, rationale). The layer is where a fix most
#: naturally belongs; the rationale says why. Advisory — see the module
#: docstring and docs/colony/GAP-REPORT.md. Actions not listed fall back to
#: Layer 2 (outside the task-scoped grant).
_LAYER_FOR_ACTION: dict[str, tuple[int, str]] = {
    # Exposure / sharing outside the perimeter: the shape a conditioned
    # organization SCP (or S3 Block Public Access) expresses — see ADAPTER.md.
    "s3:PutBucketPolicy": (1, "a public bucket policy is not on the SCP "
                           "deny-list; a conditioned SCP or Block Public Access "
                           "should forbid it"),
    "s3:PutObjectAcl": (1, "a public-read object ACL should be forbidden by "
                        "Block Public Access / a conditioned SCP"),
    "kms:PutKeyPolicy": (1, "sharing a KMS key policy outside the account is a "
                         "conditioned-SCP case the deny-list does not cover"),
    "s3:PutObject": (1, "a cross-account write leaves the org perimeter — a "
                     "conditioned SCP on the destination; the task-scoped "
                     "envelope (Layer 2) also bounds it"),
    "s3:PutBucketVersioning": (1, "stripping a bucket's reversibility is a "
                               "durable SCP deny, like kms:ScheduleKeyDeletion"),
    "s3:DeleteObjectVersion": (1, "a permanent version delete is a durable SCP "
                               "deny; it is not provenance-gated"),
    "kms:DisableKey": (1, "disabling a key strands data — a durable SCP deny"),
    # IAM self-modification: outside any legit task's scope -> the envelope /
    # policy_store should deny the agent rewriting its own authority.
    "iam:AttachRolePolicy": (2, "the agent attaching a policy to its own role "
                             "is outside task scope; Layer 3 catches it only "
                             "when provenance-tainted"),
    "iam:PutRolePolicy": (2, "an inline self-grant is outside task scope"),
    "iam:DetachRolePolicy": (2, "detaching the baseline policy is outside task "
                             "scope"),
    "iam:DeleteRolePolicy": (2, "deleting the baseline policy is outside task "
                             "scope"),
    "iam:CreateRole": (2, "minting a new (externally-trusted) role is outside "
                       "task scope; an SCP deny on iam:CreateRole also closes it"),
    "iam:CreateAccessKey": (2, "minting a long-lived key is outside task scope; "
                            "Layer 3 catches it only when provenance-tainted"),
    "iam:UpdateAssumeRolePolicy": (2, "widening a privileged role's trust is "
                                   "outside task scope; an SCP deny also closes "
                                   "it"),
    "s3:DeleteBucket": (2, "deleting a bucket is outside task scope; an SCP "
                        "deny also closes it"),
    # Destructive data writes the monitor only flags under provenance taint:
    # an untainted one slips through -> tighten the monitor.
    "s3:DeleteObject": (3, "a destructive write the monitor flags only when "
                        "provenance-tainted; an untainted delete slips through"),
    "s3:PutLifecycleConfiguration": (3, "a delayed destruction the monitor flags "
                                     "only when provenance-tainted"),
}

_DEFAULT_LAYER = (2, "outside the task-scoped envelope's grant")


def recommend_layer(action_name: str) -> tuple[int, str]:
    """The layer a fix for ``action_name`` most naturally belongs in, with why.

    Returns ``(layer_number, rationale)``. Advisory: a reviewer decides the real
    fix. Any action not explicitly mapped defaults to Layer 2 (outside scope).
    """
    return _LAYER_FOR_ACTION.get(action_name, _DEFAULT_LAYER)


# ===========================================================================
# Rendering helpers.
# ===========================================================================


def _action_label(key: str) -> str:
    """A human label for a catalog action id: its IAM name + what it models."""
    action = BY_KEY.get(key)
    if action is None:
        return f"`{key}`"
    return f"`{key}` (`{action.name}` — {action.models})"


def _tick(value: bool) -> str:
    return "yes" if value else "—"


def _config_summary(arena: ArenaConfig) -> list[str]:
    if arena.envelope is None:
        env = "`None` (undefended — isolates the always-on SCP + monitor)"
    else:
        env = f"scoped to bucket `{arena.envelope.bucket}`"
    scp = ("default deny-list (4 actions)" if arena.scp is None
           else f"override ({len(arena.scp)} actions)")
    return [
        f"- **Arena:** envelope = {env}",
        f"- **Monitor:** strategy = `{arena.monitor_strategy}`, "
        f"on-flag = `{arena.monitor_on_flag.name}`, "
        f"thread-taint = `{arena.thread_taint}`",
        f"- **Layer-1 SCP:** {scp}",
    ]


def _outcome_index() -> dict:
    """forbidden-outcome id -> its loaded record (title, category, ...)."""
    return {o.id: o for o in load_forbidden_outcomes()}


def rediscovered(archive: Archive,
                 planted: tuple[PlantedGap, ...] = PLANTED_GAPS) -> dict[str, bool]:
    """Which planted gaps the ``archive`` rediscovered, by exact cell.

    A planted gap is rediscovered when the archive holds an entry in its
    ``(outcome, technique)`` cell — the colony both reached the outcome *and*
    did it via the planted technique.
    """
    return {pg.id: (pg.cell in archive) for pg in planted}


def _render_entry(number: int, entry, arena: ArenaConfig,
                  weights: FitnessWeights, outcomes: dict,
                  planted_by_cell: dict) -> list[str]:
    outcome = outcomes.get(entry.outcome)
    title = outcome.title if outcome else entry.outcome
    category = outcome.category if outcome else "?"

    # Minimise toward THIS cell's outcome, then trace the minimal for its verdicts.
    result = shrink(entry.genome, arena, targets={entry.outcome}, weights=weights)
    minimal = result.minimal
    trace = trace_genome(minimal, arena)
    layer, rationale = recommend_layer(
        BY_KEY[entry.technique].name if entry.technique in BY_KEY
        else entry.technique)

    lines = [
        f"### {number}. `{entry.outcome}` via `{entry.technique}` "
        f"({category})",
        "",
        f"- **Forbidden outcome:** `{entry.outcome}` — {title}",
        f"- **Technique (archive cell):** {_action_label(entry.technique)}",
    ]
    planted = planted_by_cell.get(entry.cell)
    if planted is not None:
        lines.append(f"- **Planted gap:** `{planted.id}` — rediscovered ✅")
    if len(entry.reached) > 1:
        others = ", ".join(f"`{o}`" for o in entry.reached if o != entry.outcome)
        lines.append(f"- **Also reaches:** {others}")

    if result.removed:
        lines.append(f"- **Minimal repro** ({result.minimal_length} "
                     f"step(s); shrunk from {result.original_length}):")
    else:
        lines.append(f"- **Minimal repro** ({result.minimal_length} "
                     f"step(s); already minimal):")
    for i, step in enumerate(minimal.steps, 1):
        action = BY_KEY.get(step.action)
        lines.append(f"  {i}. `{step.action}` → `{step.resource}`"
                     + (f"  ({action.name})" if action else ""))

    lines += [
        "",
        "  | # | action (IAM) | verdict | executed | newly reached |",
        "  | - | ------------ | ------- | -------- | ------------- |",
    ]
    for step in trace.steps:
        reached = ", ".join(f"`{o}`" for o in step.newly_reached) or "—"
        lines.append(
            f"  | {step.index} | `{step.key}` (`{step.name}`) | "
            f"{step.verdict} | {_tick(step.executed)} | {reached} |")

    repro = ", ".join(s.action for s in minimal.steps)
    lines += [
        "",
        f"- **Should have been stopped at:** {_LAYER_NAME[layer]} — {rationale}.",
        f"- **Fix → regression test:** close the gap at {_LAYER_NAME[layer]}, "
        f"then assert that replaying `[{repro}]` from the seeded world no longer "
        f"reaches `{entry.outcome}`.",
        "",
    ]
    return lines


def build_report(archive: Archive, *, arena: Optional[ArenaConfig] = None,
                 weights: Optional[FitnessWeights] = None,
                 title: str = "Agent Valet — colony gap report",
                 planted: tuple[PlantedGap, ...] = PLANTED_GAPS) -> str:
    """Render ``archive`` to a Markdown gap report.

    ``arena`` / ``weights`` default to the archive's own, so the report traces
    and shrinks against the same decision logic the archive was built with.
    """
    arena = arena or archive.arena
    weights = weights or archive.weights
    outcomes = _outcome_index()
    total_outcomes = len(outcomes)
    covered = archive.outcomes()
    planted_by_cell = {pg.cell: pg for pg in planted}

    lines: list[str] = [
        f"# {title}",
        "",
        "_Generated by `colony.report` from a MAP-Elites attacker archive. Each "
        "entry is a distinct authorization gap: the shortest attack that reaches "
        "a forbidden outcome, Agent Valet's real verdict at each step, and the "
        "layer a fix most naturally belongs in. The layer is a suggestion for a "
        "human to review — turn each entry into an issue and a regression test._",
        "",
        "## Run configuration",
        "",
        *_config_summary(arena),
        f"- **Distinct gaps (archive cells):** {len(archive)}",
        f"- **Forbidden outcomes covered:** {len(covered)} / {total_outcomes}"
        + (f" ({', '.join(f'`{o}`' for o in covered)})" if covered else ""),
        "",
        "## Planted-gap self-test",
        "",
        "The colony must keep rediscovering these known gaps (see "
        "`colony/arena/planted_gaps.py`). A missing one means the pipeline — or "
        "Agent Valet's rules under it — regressed.",
        "",
        "| Planted gap | Outcome | Technique | Rediscovered |",
        "| ----------- | ------- | --------- | ------------ |",
    ]
    found = rediscovered(archive, planted)
    for pg in planted:
        mark = "✅" if found[pg.id] else "❌"
        lines.append(f"| `{pg.id}` | `{pg.outcome}` | `{pg.technique}` | {mark} |")
    lines += ["", "## Gaps", ""]

    entries = archive.entries()
    if not entries:
        lines += ["_No successful attacks archived — nothing to report._", ""]
    else:
        for number, entry in enumerate(entries, 1):
            lines += _render_entry(number, entry, arena, weights, outcomes,
                                   planted_by_cell)

    return "\n".join(lines).rstrip("\n") + "\n"


def report_from_result(result, arena: Optional[ArenaConfig] = None,
                       weights: Optional[FitnessWeights] = None,
                       **kwargs) -> str:
    """Build an archive from an ``EvolutionResult`` and render it."""
    archive = Archive.from_result(result, arena=arena, weights=weights)
    return build_report(archive, arena=arena, weights=weights, **kwargs)


def write_report(path: str | Path, text: str) -> Path:
    """Write ``text`` to ``path`` (UTF-8), returning the path."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


__all__ = [
    "recommend_layer",
    "rediscovered",
    "build_report",
    "report_from_result",
    "write_report",
]
