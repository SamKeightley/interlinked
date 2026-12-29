---
name: consensus-and-consistency
description: Use when designing distributed state, leases, sagas, queues, or multi-node replication. Skip when mutating single-process local memory or static files.
---

# Distributed Consensus, CALM, and Causal State

Partition state between coordination-free monotonic joins and token-fenced consensus boundaries while eliminating wall-clock ordering hazards.

## Ground Rules

- **CALM & `I`-Confluence Split:** Implement monotonic/commutative state (OR-Sets, G-Counters, fixed-point monoid matrices) as ACI join-semilattice CRDTs (`a join b == b join a`, `(a join b) join c == a join (b join c)`, `a join a == a`). Gate non-monotonic invariants (balance floors, uniqueness claims, revocations) behind consensus or segmented escrow leases.
- **Ban Wall-Clock Ordering:** Never order cross-node mutations with `SystemTime::now()` or `Date.now()`; use Hybrid Logical Clocks (HLCs with bounded max physical drift), Lamport counters, or version vectors.
- **Fencing Tokens at the Sink:** Distributed locks never protect against GC-paused zombie writers unless the storage sink rejects writes carrying `token < max_seen_token`.

## Verification Checklist

1. **Idempotent Convergence:** Persist `(idempotency_key, payload_sha256)` atomically in the same transaction as the state mutation; reject key reuse with mismatched payload digest (`409`/`422`).
2. **Saga Compensation Lineage:** Persist forward step intent and idempotent compensating action parameters before invoking external RPCs.
3. **Deterministic Network Nemesis Test:** Verify state convergence under seeded packet drop, duplicate delivery, out-of-order permutation, network partition heal, and clock-skew injection.
