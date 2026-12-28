---
description: Database and storage standards covering DDIA isolation anomalies, I-confluence, 3-valued NULL/bag SQL equivalence, anti-hotspot row keys, scan-resistant caching, Jepsen partition tests, idempotent consumers, EXPLAIN indexing, and storage integrity.
---

# Databases, Query Plans & Storage Engine Standards

- **Skip:** Read-only documentation or query-comment edits with no SQL, schema, isolation, cache, consumer, or storage-engine change. Single-node embedded stores skip Jepsen-style partition tests; they still need isolation and crash-recovery checks.
- **Isolation anomalies (DDIA) & $I$-confluence — name the anomaly, then the defense:** Never rely on default `READ COMMITTED` or Snapshot Isolation (`REPEATABLE READ`) to prevent:
  - **Dirty read / dirty write**
  - **Non-repeatable read / read skew**
  - **Phantom / predicate anomaly**
  - **Lost update** on read-modify-write
  - **Write skew** across rows that share an invariant (balances, quotas, unique reservations)
  Guard non-$I$-confluent invariants (uniqueness, non-negative quotas, cross-row constraints that fail invariant-confluence under coordination-free merge) with `SELECT ... FOR UPDATE`, `SERIALIZABLE` plus retry-on-serialization-failure, or optimistic CAS/version tokens. Decidable check: a two-transaction barrier test must fail or serialize; silent success of both writers is a defect.
- **Jepsen-style partition tests (replicated / distributed stores):** Inject a network partition (or process pause) between replicas/clients, continue writes on both sides if the system claims availability, then heal and check the claimed consistency model (linearizable read/write, monotonic reads, or documented weaker model). Record the history; a lost acknowledged write or stale successful read that violates the claim is a fail. Single-leader failover must not acknowledge divergent histories.
- **Idempotent consumers:** At-least-once queues and CDC streams will redeliver. Persist a processed-message key (`message_id` / `(topic, partition, offset)` / idempotency key) in the same transaction as the side effect; replay must be a no-op. Never apply a non-idempotent side effect before recording the key.
- **Query plans, cyclic joins & 3-valued `NULL`/bag SQL equivalence:** Run `EXPLAIN (ANALYZE, BUFFERS)` on realistic cardinalities with statement timeouts and zero sequential scans on large tables. Order composite indexes as equality → selectivity/`GROUP BY` → range/`ORDER BY`, and index FKs used in joins/cascades. Check multi-way cyclic joins (triangles/cliques) against intermediate super-linear fan-out bounds (using semi-join pre-filtering or Worst-Case Optimal Join strategies where applicable), and verify every SQL rewrite or view refactor under **multiset (bag) + 3-valued `NULL` logic** (testing duplicate multiplicities, nullable `NOT IN` -> `NOT EXISTS`, and outer-join `ON`-vs-`WHERE` predicates).
- **Lexicographic row-key anti-hotspot:** Never lead wide-column, LSM, or range-partitioned KV keys (Bigtable, Spanner, HBase, RocksDB, DynamoDB partition keys) with raw monotonic timestamps, sequential counters, or low-cardinality status prefixes that funnel writes onto a single hot shard/tablet; prefix with high-cardinality tenant/entity hashes or salted buckets while preserving bounded range scans.
- **Scan-resistant & DAG-aware caching:** Forbid unbounded in-memory cache maps and scan-fragile pure LRU where sequential/batch scans evict the hot working set; enforce byte/entry caps with scan-resistant admission/eviction (`S3-FIFO`, `W-TinyLFU`, or `ARC`), and in multi-stage DAG pipelines reference-count intermediates to eagerly drop buffers as soon as their last downstream consumer completes.
- **`O(1)` round-trip budgets:** 1 batched read wave + 1 batched write wave; hard ceiling (e.g., `<= 20`) independent of `N`; no queries inside item loops; no slow network calls inside open transactions.
- **Storage integrity:** CRC32C/XXH3 on every page/WAL record; `write` → `fsync` WAL → checkpoint → `fsync` directory; crash-test torn writes. Document RUM tradeoffs for B+Tree vs. LSM. Treat `mmap` as `SIGBUS`/truncation-hazardous.
- **SQLite defaults:** `journal_mode=WAL`, `busy_timeout`, `foreign_keys=ON`, `synchronous=NORMAL|FULL`, prefer `STRICT` tables.
- **Schema evolution:** Pair with `data-migrations` for Expand-and-Contract DDL.

## Kill-List
- Default isolation or coordination-free merge guarding non-$I$-confluent cross-row or read-modify-write invariants.
- SQL rewrites verified only on deduplicated non-null rows (ignoring bag multiplicity or nullable `NOT IN` / outer-join semantics), monotonic timestamp row-key prefixes, or unbounded / pure-LRU scan-vulnerable caches.
- Replicated stores shipped without a partition-heal history check against the claimed consistency model, or consumers that apply side effects before recording a processed-message key.
