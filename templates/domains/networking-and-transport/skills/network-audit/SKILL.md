---
name: network-audit
description: Use when changing sockets, RPC, or P2P to audit partitions, jittered retries, idempotency, and seeded DST. Skip UI-only edits.
---

# Convergent Networking & Transport Audit

Verify that network code withstands hostile peers, partitions, duplicate delivery, and load bursts without OOMs, deadlocks, or un-reproducible races.

## Skip
Skip when the diff is UI-only or docs-only and touches no sockets, RPC, framing, retries, timeouts, or peer tables.

## Ground Rules
- **Zero-Findings Permission:** If framing bounds, DoS quotas, retry/idempotency policy, backpressure, partition-heal tests, and DST checks pass, issue **`PASS — Network & Transport Hardened`**.
- **Quote-First Evidence:** Anchor every finding to exact socket/codec lines and a concrete packet sequence or load scenario.

## Checks
1. **Sans-I/O & Timeouts:** Protocol cores avoid ambient clocks/threads/sockets. Dual-stack works. Connect/handshake/read/write/idle timeouts are explicit. Shutdown releases resources.
2. **Hostile-Wire & DoS:** Max frame length enforced *before* allocation; pre-auth CPU/memory caps; UDP never amplifies. Hostile-codec tests: **0 panics / 0 OOMs**.
3. **Retry, Jitter & Idempotency:** Retries apply only to idempotent ops or keyed mutations. Backoff is capped exponential **with full jitter**; `Retry-After` honored; max attempts and total deadline bounded. Duplicate delivery / reconnect replay does not double-apply side effects.
4. **Partitions & Heal:** A timeout does not mutate remote-success assumptions. Partition detection exists; after heal, state reconciles. DST or impairment tests include asymmetric partition + heal.
5. **Quotas, Backpressure & DST:** Per-peer/subnet quotas hold. Downstream stall triggers bounded queues, backpressure, or deterministic shed. Seeded DST injects loss, reordering, duplication, jitter, partitions, and truncated frames; invariants asserted every tick; failures replay from seed.

## Kill-List
- Retrying non-idempotent mutations without a key, or retrying with fixed sleep / no cap.
- Treating timeout as confirmed peer death.
- Unseeded impairment tests, or DST that never partitions or never duplicates.

## Verdict
Record verified surfaces in `docs/assurance-ledger.md` and report **`PASS`** or **`BLOCKED`**.
