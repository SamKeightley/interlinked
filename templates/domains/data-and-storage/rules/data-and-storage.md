---
description: Database and storage standards covering DDIA isolation anomalies, Jepsen-style partition tests for replicated stores, idempotent consumers, EXPLAIN-verified indexing, checksums, and SQLite defaults.
---

# Databases, Query Plans & Storage Engine Standards

- **Skip:** Read-only documentation or query-comment edits with no SQL, schema, isolation, consumer, or storage-engine change. Single-node embedded stores skip Jepsen-style partition tests; they still need isolation and crash-recovery checks.
- **Isolation anomalies (DDIA) — name the anomaly, then the defense:** Never rely on default `READ COMMITTED` or Snapshot Isolation (`REPEATABLE READ`) to prevent:
  - **Dirty read / dirty write**
  - **Non-repeatable read / read skew**
  - **Phantom / predicate anomaly**
  - **Lost update** on read-modify-write
  - **Write skew** across rows that share an invariant (balances, quotas, unique reservations)
  Guard with `SELECT ... FOR UPDATE`, `SERIALIZABLE` plus retry-on-serialization-failure, or optimistic CAS/version tokens. Decidable check: a two-transaction barrier test must fail or serialize; silent success of both writers is a defect.
- **Jepsen-style partition tests (replicated / distributed stores):** Inject a network partition (or process pause) between replicas/clients, continue writes on both sides if the system claims availability, then heal and check the claimed consistency model (linearizable read/write, monotonic reads, or documented weaker model). Record the history; a lost acknowledged write or stale successful read that violates the claim is a fail. Single-leader failover must not acknowledge divergent histories.
- **Idempotent consumers:** At-least-once queues and CDC streams will redeliver. Persist a processed-message key (`message_id` / `(topic, partition, offset)` / idempotency key) in the same transaction as the side effect; replay must be a no-op. Never apply a non-idempotent side effect before recording the key.
- **Query plans & indexes:** `EXPLAIN (ANALYZE, BUFFERS)` on realistic cardinalities; statement timeouts; no sequential scans on large tables. Composite indexes: equality → selectivity/`GROUP BY` → range/`ORDER BY`. Index FKs used in joins/cascades.
- **`O(1)` round-trip budgets:** 1 batched read wave + 1 batched write wave; hard ceiling (e.g., `<= 20`) independent of `N`; no queries inside item loops; no slow network calls inside open transactions.
- **Storage integrity:** CRC32C/XXH3 on every page/WAL record; `write` → `fsync` WAL → checkpoint → `fsync` directory; crash-test torn writes. Document RUM tradeoffs for B+Tree vs. LSM. Treat `mmap` as `SIGBUS`/truncation-hazardous.
- **SQLite defaults:** `journal_mode=WAL`, `busy_timeout`, `foreign_keys=ON`, `synchronous=NORMAL|FULL`, prefer `STRICT` tables.
- **Schema evolution:** Pair with `data-migrations` for Expand-and-Contract DDL.

## Kill-List
- Default isolation alone guarding cross-row or read-modify-write invariants.
- Replicated stores shipped without a partition-heal history check against the claimed consistency model.
- Consumers that apply side effects before recording a processed-message key.
