---
description: Universal database and storage engine standards covering transaction isolation anomaly defense, EXPLAIN-verified indexing, page/WAL checksums, RUM Conjecture tradeoffs, mmap fault safety, and SQLite production defaults.
---

# Databases, Query Plans & Storage Engine Standards

- **Transaction isolation & anomaly defense:** Never rely on default `READ COMMITTED` or `REPEATABLE READ` (Snapshot Isolation) to prevent **write skew**, **phantom reads**, or **lost updates** on read-modify-write invariants (balances, quotas, unique reservations). Guard explicitly with `SELECT ... FOR UPDATE`, `SERIALIZABLE` isolation with serialization-failure retry loops, or optimistic concurrency control (version/CAS tokens).
- **Query plan & cardinality verification:** Inspect every new or hot query using `EXPLAIN (ANALYZE, BUFFERS)` against realistic production-scale cardinalities and data skew—never trust dev-seed query plans. Enforce statement timeouts and eliminate sequential scans on large tables.
- **Composite index & relational hygiene:** Order composite index columns by **equality predicates first**, then **selectivity / `GROUP BY`**, then **range or `ORDER BY` columns** (respecting sort direction). Always index foreign keys used in joins/cascades, and eliminate **N+1 query loops** via batched `IN`/`ANY` lookups or explicit joins.
- **Embedded & custom storage integrity:** Protect every persisted page, block, and WAL record with fast checksums (**CRC32C** or **XXH3**) verified on read, enforce write-ahead durability ordering (`write` → `fsync` WAL → checkpoint → `fsync` directory), and test crash recovery under torn writes.
- **RUM Conjecture & `mmap` fault awareness:** Document explicit **Read / Update / Memory** amplification tradeoffs when choosing or tuning **B+Trees** vs. **LSM-trees** (compaction, Bloom filters, write amplification). Treat `mmap`-backed storage cautiously—handle `SIGBUS` / concurrent file truncation hazards, unaligned access, and OS page-cache writeback unpredictability rather than assuming silent I/O errors.
- **SQLite production defaults:** On every SQLite connection, explicitly configure `PRAGMA journal_mode = WAL;`, `PRAGMA busy_timeout = 5000;` (or tuned ceiling), `PRAGMA foreign_keys = ON;`, and `PRAGMA synchronous = NORMAL;` (or `FULL`), and prefer `STRICT` tables with explicit types.
- **Schema evolution pairing:** Pairs cleanly with the `data-migrations` domain pack for zero-downtime Expand-and-Contract DDL and additive wire/data contracts.
