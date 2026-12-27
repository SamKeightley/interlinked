---
name: incident-and-forensics
description: Use during outages or postmortems for mitigate-first triage, forensic capture, and 5-Whys. Skip planned work with no SLO burn.
---

# Incident Triage & Forensic Postmortem

## Trigger & Scope
Run immediately on production/staging SLO burn, outage, data corruption, or severe latency/error spikes, through post-incident closure.

**Skip when:** Work is planned maintenance or a drill with no unexpected SLO burn, and error budget consumption is already accounted for.

## Deterministic Pre-Flight
- Anchor `T0`, last deploy/config/flag SHA, blast radius, active burn rate, and remaining error budget.
- Verify rollback/kill-switch access and read-only telemetry **before** altering live state.

## Protocol
1. **Mitigate First:** Restore user-facing stability via rollback, kill-switch, traffic shift, or load shedding before deep root-causing. If remaining error budget is already `<= 0`, mitigation outranks diagnosis.
2. **Capture Volatile Forensics Before Restart:** Snapshot heap/CPU/thread dumps, active locks/queries, open FDs, tail logs, and WAL/checkpoint state to durable storage.
3. **Bayesian Causal Bisection:** List competing hypotheses with priors; run the cheapest check that eliminates the largest hypothesis space (`git bisect`, canary vs. baseline, timeout/bulkhead saturation, trace critical path).
4. **Verify Mechanism & Blast Radius:** Prove trigger → amplification → user symptom with timestamped telemetry; quantify data/state impact.
5. **Graduate 5-Whys:** Encode every prevention item as a regression test, CI lint, timeout/bulkhead, or `.agents/fitness.json` gate.

## Kill-List
- Restarting a wedged process before capturing volatile forensics.
- Debugging while SLOs burn and a known-good rollback exists.
- Closing with prose-only action items, or treating correlation as causation.

## Oracle / Self-Disproof
- **Causal Repro:** Reproduce the failure in isolation, apply the fix, and confirm the new regression/fitness gate fails before and passes after.
- **Residual Risk:** Post-mitigation error rate, tail latency, saturation, and remaining error budget match the pre-`T0` baseline trajectory.

## Hard Verdict
- Live triage: **`MITIGATED — Forensic Capture Complete`** once SLOs stabilize and evidence is preserved.
- Closure: **`PASS — Root Cause Proven & Guarded`** only after causal repro and a permanent guard land; otherwise **`BLOCKED — Unverified Root Cause`**.
