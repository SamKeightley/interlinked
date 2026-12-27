---
name: concurrency-audit
description: Audits timeouts, bulkheads, isolation, and idempotent consumers. Use when changing concurrent or distributed code. Skip single-thread scripts.
---

# Concurrency & Resilience Audit

Apply `.agents/rules/concurrency-and-resilience.md`. Bound wait, isolate failure, and prove retries stay correct under partition.

## Skip
Skip single-threaded scripts with no shared state, outbound I/O, queue, lock, or crash-persistent file. Pair with `storage-and-query-audit` for SQL isolation plans and `operability-and-slo` for launch SLO gates.

## Steps
1. **Timeouts & cancellation (Nygard):** Attach an explicit timeout and cancellation path to every outbound call, lock wait, and worker. Unbounded waits are defects.
2. **Bulkheads:** Isolate thread/connection pools per dependency so one stall cannot exhaust the process. Add circuit breakers and jittered backoff where retries exist.
3. **Isolation (DDIA):** Name the anomaly on each read-modify-write (lost update, write skew, phantom). Defend with locking, `SERIALIZABLE` retry, or CAS/version tokens—not default `READ COMMITTED`.
4. **Partitions (Jepsen-style):** Inject split, heal, delay, duplicate, and reorder. After heal, assert no split-brain writes and no lost acknowledged updates. Ban wall-clock ordering; use logical clocks plus fencing tokens.
5. **Idempotent consumers:** At-least-once delivery must be safe. Persist consumer progress with the side effect, or key the write so replay is a no-op.
6. **Error budget (if relevant):** When the service has an SLO, check remaining error budget before shipping a risky concurrency change; otherwise record that no SLO applies.
7. **Local crash & races:** Persist via temp-write → fsync → atomic rename → dir fsync (or platform equivalent). Run the race detector / deterministic scheduler with zero `sleep()` sync.

## Verdict
Issue **`PASS — Concurrency & Partition Invariants Verified`** with timeout, isolation, and partition evidence. Otherwise **`BLOCKED`** with the unbounded wait, anomaly, or duplicate side effect.
