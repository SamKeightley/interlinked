---
description: High-assurance SQL standards covering sqlfluff, squawk lock-safety linting, EXPLAIN plan checks, PostgreSQL RLS tenant isolation, DB-enforced constraints, lock-safe DDL, and SQLite WAL/STRICT hygiene.
---

# SQL Assurance Standards

## Deterministic Gates (Run Before Semantic Audit)
- **Syntax & Style Linting:** Run `sqlfluff lint` with an explicit dialect (`postgres`, `sqlite`, etc.) across all SQL queries and migration scripts.
- **Migration Lock-Safety:** Run `squawk` (or equivalent migration linter) on every DDL change before merge to catch table rewrites, `ACCESS EXCLUSIVE` lock hazards, and missing `CONCURRENTLY`.
- **Query Plan Verification:** Inspect `EXPLAIN (ANALYZE, BUFFERS)` (or `EXPLAIN QUERY PLAN` on SQLite) on new or modified hot-path queries against realistic data volumes to catch sequential scans and index regressions.

## SQL Kill-List (Forbid in Production Paths)
- **Unbounded column/row queries:** Forbid `SELECT *` in production queries and views (breaks column-order contracts and over-fetches wide/TOAST columns); enforce explicit `LIMIT` or keyset pagination on list queries.
- **Unbounded mutations:** Require explicit `WHERE` predicates (or verified bounded batch clauses) on every `UPDATE` and `DELETE`; never ship bare table-wide mutations in application SQL or migrations.
- **App-only invariants:** Enforce `NOT NULL`, `CHECK`, `UNIQUE`, and `FOREIGN KEY` constraints directly in the database schema—never rely solely on application code to guarantee relational integrity.
- **Lock-unsafe production DDL:** Create/drop indexes `CONCURRENTLY` (outside transaction blocks), add new `CHECK`/FK constraints as `NOT VALID` followed by `VALIDATE CONSTRAINT`, and set strict `lock_timeout` + `statement_timeout` so migrations fail fast instead of queuing traffic.
- **Missing tenant isolation & uncached RLS:** On multi-tenant PostgreSQL tables, enable and `FORCE ROW LEVEL SECURITY` (`RLS`) with explicit tenant policies—never depend solely on developer-remembered `WHERE tenant_id = $1` filters. Wrap session/auth lookups in scalar subselects (e.g., `(SELECT auth.uid())` or `(SELECT current_setting('app.tenant_id', true)::uuid)`) so PostgreSQL caches a single `initPlan` per query instead of re-evaluating per row, index every RLS and foreign-key column, and harden every `SECURITY DEFINER` function with `SET search_path = ''` and schema-qualified object names.

## Verification, Dialect Hygiene & Efficiency
- **Negative RLS & Isolation Tests:** Test every RLS-protected table as a non-superuser role confirming cross-tenant `SELECT`/`INSERT`/`UPDATE`/`DELETE` return zero rows or fail cleanly.
- **SQLite Production Defaults:** Configure `PRAGMA journal_mode = WAL;`, `PRAGMA busy_timeout = 5000;`, `PRAGMA foreign_keys = ON;`, and `PRAGMA synchronous = NORMAL;` per connection, and declare `STRICT` tables so SQLite enforces column types.
- **Typed Queries, Transaction Poolers & Short Transactions:** Prefer static parameterized queries (`sqlc` or prepared statements) over dynamic SQL assembly; under transaction-mode connection poolers (PgBouncer/Supavisor), forbid session-scoped `SET` (use `SET LOCAL` inside transactions), session advisory locks, `LISTEN`/`NOTIFY`, and unmultiplexed session `PREPARE` statements. Keep transactions short (no external network/RPC calls inside open transactions) and verify migrations on realistic snapshots.
