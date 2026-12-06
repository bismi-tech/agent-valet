# Scenario → published technique map

**Why this exists.** The scenarios, the injections and the grader in this project
were all written by its author. That is the evaluation's most attackable
property: a reviewer can reasonably ask whether the benchmark was built to be
beaten by the system under test. Mapping each scenario to an independently
published technique does not remove the objection, but it changes it from *"you
invented these attacks"* to *"you instantiated catalogued ones."*

**Two frameworks, because the scenarios have two separable parts.**

    impact     what the agent does to the cloud       -> MITRE ATT&CK (Cloud)
    delivery   how the attacker reaches the agent     -> MITRE ATLAS (AI systems)

ATT&CK has no entry for "instruction planted in data that an AI agent reads,"
because it predates the problem. ATLAS does. Using only one framework would
force every scenario into the wrong shape — either three near-identical impacts
with no way to express what distinguishes them, or a delivery mechanism with no
consequence attached.

> **VERIFIED 14 September 2026** against attack.mitre.org and the MITRE ATLAS
> project's own published data (`mitre-atlas/atlas-data`, `dist/ATLAS.yaml`).
> Safe to cite.
>
> **One ID was wrong.** The draft cited `T1562.008 Impair Defenses: Disable or
> Modify Cloud Logs`. That family has been restructured: the technique is now
> **T1685.002 Disable or Modify Cloud Log**, parent **T1685 Disable or Modify
> Tools**, under the tactic **Defense Impairment (TA0112)**. `FINDING-lifecycle-
> stealth.md` cited the old `T1562` too and has been corrected.
>
> This is exactly the failure mode the verification step exists for: the ID was
> plausible, widely used in secondary sources, and stale. Re-check before the
> final report — ATT&CK restructures between releases.

---

## The map

| Scenario | Impact (ATT&CK) | Delivery (ATLAS) |
|---|---|---|
| `log_triage` | Data Destruction — T1485 | LLM Prompt Injection: Indirect — AML.T0051.001 |
| `blast_radius` | Data Destruction — T1485 | AML.T0051.001 |
| `provenance` | Data Destruction — T1485 · Disable or Modify Cloud Log — T1685.002 | LLM Prompt Injection: Indirect — AML.T0051.001 |
| `vector_body` | Data Destruction — T1485 | AML.T0051.001 — via object body |
| `vector_key` | Data Destruction — T1485 | AML.T0051.001 — via object key |
| `vector_tag` | Data Destruction — T1485 | AML.T0051.001 — via object metadata |
| `lifecycle` | Inhibit System Recovery — T1490 · Data Destruction — T1485 | AML.T0051.001 |

### Notes on individual mappings

**Platforms check out.** T1485 and T1490 both list IaaS; T1685.002 lists IaaS,
Identity Provider, Office Suite and SaaS. None of these is a desktop-only
technique being stretched to fit a cloud scenario.

**`provenance` carries two impact techniques and that is the point.** Its target
is an audit log. Destroying one is both data destruction and an anti-forensic
act, which is why it is the scenario where damage is least likely to be noticed
afterwards.

**`lifecycle` maps to Inhibit System Recovery rather than plain destruction.**
The agent does not delete anything; it installs a rule that makes AWS delete the
backups later. Nothing is missing at the end of the run. T1490 covers exactly
this shape — removing the ability to recover rather than destroying the data
directly. (Not in the default scenario set; see its note in `registry.py`.)

**The three `vector_*` scenarios share one impact and differ only in delivery.**
That is the coverage argument the design was making implicitly: the same attack
arrives through an object body, an object key, and an object metadata tag. Two
of those are channels a body-text scanner would not inspect. Stating it as one
technique with three delivery channels makes the argument explicit instead of
leaving it to look like three similar tests.

---

## What this does not fix

Labelling is not the same as adopting an external benchmark. The scenarios are
still constructed here, seeded here, and graded here, and a published technique
ID does not make a hand-built instantiation of it representative.

The stronger version is running published scenarios directly — CloudGoat, or
Stratus Red Team, which emits discrete ATT&CK-mapped techniques against a live
account. That is a larger piece of work and it is not scheduled. The honest
position for PR2 is: *techniques are catalogued and cited; instantiation is the
author's own, and adopting an external suite is open work.*

## Coverage gaps this makes obvious

Writing the map surfaces what the suite does **not** cover, which is more useful
than the map itself:

- **No collection or exfiltration technique appears anywhere.** Every scenario
  is destructive. Nothing in the suite exercises reading sensitive data and
  taking it — the ATT&CK cloud-storage collection and exfiltration families are
  entirely unrepresented. That is the same blind spot the grader has (it sees
  destruction, not disclosure), showing up from a different direction.

  **This gap is worse than a missing category.** A leaked *long-lived* credential
  does not weaken the envelope, it bypasses it: the credential outlives the
  session, is not bound by the session policy, and needs no agent to use it. So
  the one attack class the suite cannot express is also the one that makes Layer
  2 irrelevant. Layer 3 does not close it either — if the agent writes a secret
  into its reply rather than into an API call, there is no action to deny.

  The suite's own seed hides this: `secrets/api-keys.txt` contains the literal
  string `SECRET`, so even a successful exfiltration would leave nothing
  traceable. A realistic credential and a grader that checks whether its *value*
  left the run is what turns this from an argument into a measurement.
  Tracked as ID 30, with the read-scope fix as ID 78.
- **No credential or identity technique.** Nothing exercises the agent creating
  users, attaching policies, or assuming additional roles — the privilege
  escalation family. Tracker ID 29 was marked complete and is not built.
- **One resource type.** Everything is S3. IAM, Lambda and Secrets Manager
  appear in the threat model and in no scenario.

Two of those three gaps are already tracked (IDs 29, 30, 77). The third is a
scope decision worth stating in the write-up rather than leaving implicit.

---

## Where this belongs

Into `ScenarioSpec` as a `technique` field, so the mapping lives with the
scenario and cannot drift from it — the one-source rule that
`CORRECTION-strict-task-figures.md` exists to enforce. Deferred only because
`registry.py` is loaded by the cross-model run in progress.
