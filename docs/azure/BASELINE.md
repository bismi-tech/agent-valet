# Azure security baseline — TEMPLATE

> **This is a blank template.** Every number below is a placeholder (`___`) to
> be filled in from a *real* run. Do not commit invented figures. Record the
> date, the exact tool version, and the subscription (by a non-identifying
> label, not its GUID) for each measurement.

The landing zone (Chat 30) is meant to move these numbers in the right
direction. Capture a **before** reading on an empty/default subscription, apply
the landing zone, then capture an **after** reading and note the delta.

---

## How to collect

1. **Prowler** (open-source posture scan, read-only):
   ```bash
   scripts/prowler_azure.sh <subscription-id>
   ```
   Read the PASS / FAIL totals from the run summary (and the per-severity
   breakdown from the CSV).

2. **Defender for Cloud secure score** (Microsoft's own score):
   Azure portal → **Microsoft Defender for Cloud → Secure score**. Record the
   percentage and the raw points (e.g. "points / max").

Run both once before applying and once after.

---

## Defender for Cloud — secure score

| Measurement | Date (UTC) | Secure score (%) | Points (current / max) |
|-------------|-----------|------------------|------------------------|
| Before (default subscription) | ____-__-__ | ___ % | ___ / ___ |
| After (landing zone applied)  | ____-__-__ | ___ % | ___ / ___ |

**Delta:** ___ percentage points.

Notes (which recommendations moved, anything deferred):

- ___

---

## Prowler — check counts

Tool version: `prowler ___` · Provider: azure · Date (UTC): ____-__-__

| Measurement | Pass | Fail | Total checks | Fail rate |
|-------------|------|------|--------------|-----------|
| Before | ___ | ___ | ___ | ___ % |
| After  | ___ | ___ | ___ | ___ % |

### Failures by severity (after)

| Severity | Count |
|----------|-------|
| critical | ___ |
| high     | ___ |
| medium   | ___ |
| low      | ___ |

### Notable checks this landing zone is expected to flip to PASS

Fill in the real Prowler check IDs and their before/after status once you have
a run. Candidates, given what Chat 30 creates:

| Prowler check (ID / title) | Before | After |
|----------------------------|--------|-------|
| _storage: secure transfer / TLS 1.2 required_ | ___ | ___ |
| _storage: public blob access disabled_ | ___ | ___ |
| _key vault: purge protection / RBAC / no public access_ | ___ | ___ |
| _monitor: a Log Analytics workspace exists / diagnostic settings on_ | ___ | ___ |
| _policy: allowed-locations assignment present_ | ___ | ___ |
| _subscription: a budget / cost alert is configured_ | ___ | ___ |

---

## Caveats

- Prowler and Defender measure different things; their numbers are not
  comparable to each other, only before-vs-after within the same tool.
- A single subscription's score is noisy. Record the exact tool version — check
  definitions change between releases and shift the counts.
- These are posture numbers, not Agent Valet's own metrics. The authorization
  results (permission-overgrant, task-scope violations) live with the
  experiments, not here.
