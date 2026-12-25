---
name: storage-and-query-audit
description: >-
  Audits database queries, transaction isolation, composite indexes, PostgreSQL
  RLS tenant boundaries, storage checksums, SQLite defaults, and crash recovery.
  Use when changing SQL queries, schemas, multi-tenant policies, or storage engines.
---

# Storage, Isolation & Query Plan Audit

## Trigger & Scope
Run on new or modified hot SQL queries, schema/index migrations, multi-tenant RLS policies, SQLite configurations, or custom page/WAL persistence code.

## Deterministic Pre-Flight
- Seed or target a staging/synthetic dataset matching realistic production cardinalities and key skew (never dev 10-row fixtures).
- Enable full query diagnostics (`EXPLAIN (ANALYZE, BUFFERS)`), statement timeouts, and strict SQLite pragmas (`journal_mode=WAL`, `busy_timeout`, `foreign_keys=ON`, `synchronous=NORMAL|FULL`, `STRICT` tables).
- Identify all read-modify-write invariants (balances, quotas, reservations, state transitions) and every multi-tenant table.

## Protocol
1. **Isolation Anomaly Audit:** Trace every read-modify-write path under concurrent load; verify explicit defense against **write skew**, **phantom reads**, and **lost updates** via `SELECT ... FOR UPDATE`, `SERIALIZABLE` with retry-on-`40001`, or optimistic CAS/version tokens.
2. **Query Plan & Index Discipline:** Run `EXPLAIN (ANALYZE, BUFFERS)` on every touched/hot query; eliminate unexpected `Seq Scan`, disk spills, and N+1 loops; verify composite index column order (**equality -> selectivity/`GROUP BY` -> range/`ORDER BY`**) and FK join indexes.
3. **Multi-Tenant RLS Enforcement:** Verify `ENABLE` and `FORCE ROW LEVEL SECURITY` on tenant tables, confirm queries run under non-superuser/non-bypass roles, and inspect `USING` + `WITH CHECK` predicates.
4. **Checksum & Durability Integrity:** For custom engines/WALs, verify every page/record carries a fast checksum (**CRC32C** or **XXH3**) validated on read and obeys `write -> fsync(WAL) -> checkpoint -> fsync(dir)`.
5. **SQLite & `mmap` Hardening:** Confirm every SQLite connection sets WAL, `busy_timeout`, `foreign_keys=ON`, and `STRICT` tables; audit any `mmap` path for truncation/`SIGBUS` safety.

## Kill-List
- Relying on default `READ COMMITTED` or `REPEATABLE READ` (Snapshot Isolation) alone to guard cross-row or read-modify-write invariants.
- Approving a query plan measured only on tiny seed data, or leaving unindexed FKs / unbounded `Seq Scan` on large tables.
- Multi-tenant tables relying solely on application `WHERE tenant_id = ?` without RLS negative tests, or running app queries as `BYPASSRLS`.
- Persisting unchecksummed pages/WAL frames, skipping directory `fsync`, or omitting SQLite `busy_timeout` / `WAL`.

## Oracle / Self-Disproof
- **Concurrency & Tenant-Escape Negative Tests:** Run a two-transaction barrier test attempting write skew / lost update and assert one fails or serializes; execute cross-tenant `SELECT`/`UPDATE`/`DELETE` as Tenant A targeting Tenant B rows and assert `0` rows returned/affected.
- **Simulated Crash-Recovery & Corruption Proof:** Truncate mid-WAL record and flip 1 bit in a persisted page; assert startup detects the bad CRC32C/XXH3 checksum and recovers cleanly to the last committed barrier with zero silent corruption.

## Hard Verdict
- If plans, isolation tests, RLS negative tests, checksums, and crash recovery all pass, issue **`PASS — Storage & Query Invariants Verified`** with recorded `EXPLAIN` buffer metrics.
- Otherwise issue **`BLOCKED — Storage or Isolation Risk`** with the offending plan, anomaly reproduction, or unverified recovery path.
