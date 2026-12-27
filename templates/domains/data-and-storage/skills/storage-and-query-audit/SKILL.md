---
name: storage-and-query-audit
description: Use when changing SQL, isolation, or storage to audit DDIA anomalies, idempotent consumers, and partitions. Skip docs-only edits.
---

# Storage, Isolation & Query Plan Audit

## Trigger & Scope
Run on new or modified hot SQL, schema/index migrations, isolation or consumer logic, multi-tenant RLS, SQLite configs, or custom page/WAL persistence.

**Skip when:** The diff is docs-only or comment-only with no SQL, schema, isolation, consumer, or storage-engine change.

## Deterministic Pre-Flight
- Target realistic cardinalities and key skew (never 10-row fixtures).
- Enable `EXPLAIN (ANALYZE, BUFFERS)`, statement timeouts, and SQLite pragmas (`WAL`, `busy_timeout`, `foreign_keys=ON`, `synchronous=NORMAL|FULL`, `STRICT`).
- List every read-modify-write invariant, multi-tenant table, queue/CDC consumer, and whether the store is replicated.

## Protocol
1. **DDIA Isolation Audit:** Name the anomaly each invariant must survive (dirty write, lost update, phantom, write skew, read skew). Verify `FOR UPDATE`, `SERIALIZABLE` + retry-on-`40001`, or CAS/version tokens. Default `READ COMMITTED` / Snapshot Isolation alone is a fail.
2. **Query Plan & Index Discipline:** `EXPLAIN (ANALYZE, BUFFERS)` every touched/hot query; eliminate unexpected `Seq Scan`, spills, and N+1 loops; check composite index order and FK indexes.
3. **Idempotent Consumers:** For each at-least-once consumer, confirm the processed-message key is written in the same transaction as the side effect; redelivery is a no-op.
4. **RLS:** `ENABLE` + `FORCE ROW LEVEL SECURITY`; non-bypass roles; `USING` + `WITH CHECK`.
5. **Checksums, SQLite, `mmap`:** CRC32C/XXH3 on read; `write → fsync(WAL) → checkpoint → fsync(dir)`; SQLite pragmas set; `mmap` truncation/`SIGBUS` safe.
6. **Jepsen-style partition (replicated stores only):** Partition or pause replicas, issue overlapping client ops, heal, and check the claimed consistency model against the recorded history. Skip this step for single-node embedded stores.

## Kill-List
- Default isolation guarding cross-row invariants; plans measured only on tiny seeds; unindexed FKs.
- Consumers that mutate before recording the processed-message key.
- Replicated stores with no partition-heal history check.
- Unchecksummed pages/WAL, skipped directory `fsync`, or missing SQLite `busy_timeout`/`WAL`.

## Oracle / Self-Disproof
- **Barrier test:** Two transactions attempt write skew / lost update; one must fail or serialize.
- **Redelivery test:** Deliver the same message twice; assert one side effect and a stored processed key.
- **Partition history (if replicated):** After heal, no acknowledged write is lost and reads satisfy the claimed model.
- **Tenant escape:** Cross-tenant DML as Tenant A targeting Tenant B returns/affects `0` rows.
- **Crash/corruption:** Truncate mid-WAL and flip 1 bit; startup detects the bad checksum and recovers to the last committed barrier.

## Hard Verdict
- **`PASS — Storage & Query Invariants Verified`** with recorded `EXPLAIN` metrics (and partition history when applicable).
- Otherwise **`BLOCKED — Storage or Isolation Risk`**.
