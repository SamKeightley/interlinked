---
name: operability-and-slo
description: Use before launches or traffic shifts to gate SLOs, error budgets, timeouts, bulkheads, and drain. Skip local-only scripts.
---

# Operability & SLO Production-Readiness Gate

## Trigger & Scope
Run before launching a service/worker, changing critical traffic or persistence paths, or promoting a major release.

**Skip when:** The change is a local-only script, library, or one-shot CLI with no long-running process, SLO, or production traffic.

## Deterministic Pre-Flight
- Inventory entrypoints, downstream dependencies, metrics/traces/logs, alert rules, kill-switches, and backup targets.
- Record declared SLOs, error-budget window, remaining budget, and every outbound timeout + pool/bulkhead limit.
- Check health/readiness endpoints and `terminationGracePeriodSeconds` vs. app drain timeout.

## Protocol
1. **OTel Propagation & Scrubbing:** `traceparent`/`baggage` survives async tasks, queues, and outbound RPCs; logs include `trace_id`/`span_id`; secrets/PII scrubbed at the logger.
2. **Cardinality Audit:** Every metric label is a bounded enum; RED/USE coverage exists for each entrypoint and dependency.
3. **SLO, Budget & Burn Alerts:** SLIs back an SLO and rolling window. Remaining budget = window allowance minus consumed errors. Multi-window burn alerts (e.g., fast 2% budget in 1h + slow 5% in 6h) page a runbook. If remaining budget `<= 0`, block risky feature promotion.
4. **Timeouts & Bulkheads:** Each outbound dependency has a deadline `<` caller remaining budget, a dedicated pool/queue cap, and a fail-fast or shed path. One stalled dependency must not exhaust process threads/connections.
5. **Safe-Modes, Drain & Restore:** Kill-switches exist; `SIGTERM` flips readiness, drains within timeout, flushes telemetry/pools; a recent backup restored cleanly inside RPO/RTO.

## Kill-List
- Missing SLO/error-budget, unbounded waits, or a shared pool that lets one dependency sink the process.
- High-cardinality labels, broken trace context, or PII/token leakage.
- Write-only backups with no restore drill inside the RPO/RTO window.

## Oracle / Self-Disproof
- **Timeout/Bulkhead Proof:** Stall one dependency past its deadline; assert the caller fails/sheds within the deadline and sibling pools still serve traffic.
- **Drain & Restore Proof:** `SIGTERM` under load drops zero in-flight requests; restore a backup to a clean target and verify checksum/row-count parity within RTO.
- **Budget Gate:** Compute remaining error budget from the declared window; if `<= 0`, the release gate must refuse risky feature promotion.

## Hard Verdict
- **`PASS — Production Operability Verified`** when SLOs, budgets, timeouts/bulkheads, cardinality, drain, and restore evidence all hold.
- Otherwise **`BLOCKED — Operability Gap`** listing each missing gate.
