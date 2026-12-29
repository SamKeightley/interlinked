---
name: sql-plan-and-lock-audit
description: "Audits SQL lock-safe DDL, EXPLAIN index coverage, RLS initPlan caching, and pooler-safe queries. Use on SQL or schema diffs. Skip ad-hoc read Scratch."
---

# Audit SQL Migration Locks, Query Plans, RLS, and Pooler Safety

Run a Quote-First DDL lock, `EXPLAIN` index, tenant-isolation, and connection-pooler audit aligned with `.agents/rules/sql.md`.

## Ground Rules

- **Quote-First Schema & Query Proof:** Cite exact `file:line` statements for every DDL operation, hot-path predicate, foreign key, RLS policy, and privilege grant.
- **Fail Fast Over Lock Queues:** Production DDL without `lock_timeout` queues behind active readers and blocks every subsequent query on the table.
- **Database-Enforced Multi-Tenancy:** Application `WHERE` clauses and superuser test connections do not prove tenant isolation.

## Steps

1. **Non-Blocking DDL & Constraints:** Quote every `CREATE`/`ALTER`/`DROP` migration statement. Require explicit `lock_timeout` + `statement_timeout`, `CREATE INDEX CONCURRENTLY` outside transaction blocks, two-phase `ADD CONSTRAINT ... NOT VALID` followed by `VALIDATE CONSTRAINT`, and DB-enforced `NOT NULL`/`CHECK`/`UNIQUE`/`FOREIGN KEY` invariants.
2. **`EXPLAIN` Index & FK Coverage:** Verify hot queries project explicit columns (zero `SELECT *`), bound mutations/lists with `WHERE` and keyset pagination, index every foreign-key referencing column (preventing parent `DELETE`/`UPDATE` sequential lock scans), and pass `EXPLAIN (ANALYZE, BUFFERS)`.
3. **RLS `initPlan` Caching & `SECURITY DEFINER`:** Confirm PostgreSQL `ENABLE` + `FORCE ROW LEVEL SECURITY` policies wrap `auth.uid()` / `current_setting(...)` inside `(SELECT ...)` scalar subselects so Postgres caches one `initPlan` per query instead of evaluating per row, index RLS filter columns, and harden every `SECURITY DEFINER` function with `SET search_path = ''` and schema-qualified names.
4. **Transaction Pooler & SQLite Hygiene:** Ensure parameterized queries avoid session-scoped `SET` (use `SET LOCAL`), session advisory locks, `LISTEN`/`NOTIFY`, or unmultiplexed session `PREPARE` under PgBouncer/Supavisor transaction pooling; on SQLite, verify `WAL`, `busy_timeout`, `foreign_keys = ON`, and `STRICT` tables.
5. **Mechanical Gates & Verdict:** Run `sqlfluff lint`, `squawk` on migrations, and non-superuser negative RLS tests. Report `PASS` or `BLOCKED` with quoted `file:line` evidence.
