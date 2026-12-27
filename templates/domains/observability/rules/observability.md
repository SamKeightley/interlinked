---
description: Production observability standards covering structured logs, correlation IDs, SLOs and error budgets, Nygard timeouts and bulkheads, PII redaction, health checks, and graceful shutdown.
---

# Observability & Operability Standards

- **Skip:** Local-only scripts, one-shot CLIs, and libraries with no long-running process, SLO, or production telemetry. Still scrub secrets if those tools log.
- **Structured logs, zero debug spam:** Emit structured key-value/JSON logs with consistent severity (`debug`, `info`, `warn`, `error`). Never use ad-hoc `println!`/`console.log`/`print` in services.
- **OpenTelemetry spans, RED/USE metrics & cardinality bounds:** Thread `trace_id`/`span_id` across async boundaries, queues, and outbound RPCs. Cap metric labels to bounded enums; forbid `user_id`, `request_id`, `tx_hash`, raw URLs, or dynamic error strings as dimensions.
- **SLOs & error budgets (SRE):** For every user-facing service, declare SLIs (availability, latency percentile, freshness/correctness), an SLO target, and a rolling window. Error budget = `1 - SLO` over that window. Alert on multi-window burn (fast + slow), not raw CPU. When remaining budget is `<= 0`, freeze risky feature deploys until the budget recovers; reliability work may continue.
- **Timeouts & bulkheads (Nygard):** Every outbound call (RPC, DB, queue, disk) has an explicit deadline shorter than the caller's remaining budget. Isolate dependency pools (threads, connections, queues) so one slow dependency cannot exhaust the process. Fail fast or shed load; never wait unbounded.
- **Separate user errors from internal diagnostics:** Return concise, safe messages externally; log rich diagnostics internally with the correlation ID. Never leak stack traces, SQL, or hostnames.
- **Scrub secrets & PII at the logger boundary.**
- **Health probes & graceful shutdown:** Liveness ≠ readiness. On `SIGTERM`/`SIGINT`, flip readiness unhealthy, drain in-flight work within a bounded timeout, then flush telemetry and pools.

## Kill-List
- Outbound calls with no timeout, or a shared unbounded pool across dependencies.
- Shipping a user-facing service with no SLO, no error-budget window, or threshold-spam alerts that ignore burn rate.
- Unbounded high-cardinality metric labels.
