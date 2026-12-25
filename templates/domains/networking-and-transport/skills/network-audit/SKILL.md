---
name: network-audit
description: >-
  Use this skill to run a bounded verification audit on networking, socket,
  RPC, or P2P transport code—checking Sans-I/O isolation, hostile-wire framing
  bounds, UDP amplification/DoS defenses, peer diversity, backpressure,
  partition-heal recovery, and seeded Deterministic Simulation Testing (DST).
---

# Convergent Networking & Transport Audit

Verify that network and transport code withstands hostile peers, partitions, and load bursts without OOMs, deadlocks, or un-reproducible races.

## Ground Rules

- **Zero-Findings Permission:** If framing bounds, DoS quotas, backpressure, partition-heal tests, and DST checks pass cleanly, issue **`PASS — Network & Transport Hardened`**.
- **Quote-First Evidence:** Anchor every finding to exact socket/codec lines and a concrete packet sequence or adversarial load scenario.

## Checks

1. **Sans-I/O & Socket Boundary Hygiene:**
   - Confirm protocol state machines avoid ambient `SystemTime`/threads/sockets and isolate OS socket handling in a thin transport adapter.
   - Verify dual-stack IPv4/IPv6 behavior, explicit handshake/read/write/idle timeouts, and clean shutdown/resource release.
2. **Hostile-Wire & DoS / Amplification Defenses:**
   - Verify max frame/message lengths are enforced *before* buffer allocation.
   - Confirm pre-auth CPU/memory caps exist and UDP handlers never amplify unauthenticated requests.
   - Run hostile-codec / malformed-frame fuzzing or negative corpus tests (**0 panics / 0 OOMs**).
3. **Peer Quotas, Diversity & Backpressure:**
   - Verify per-peer memory/stream/rate quotas and subnet/ASN diversity guards (anti-Eclipse/Sybil) on P2P layers.
   - Trace what happens when the downstream consumer stalls: confirm bounded queues apply backpressure or deterministic load shedding instead of unbounded growth.
4. **Impairment, Partition-Heal & Seeded DST:**
   - Run seeded simulation / network-impairment / partition-heal tests covering packet loss, reordering, duplication, asymmetric partitions, and reconnect backoff—confirming deterministic replay by seed.
5. **Verdict:** Record verified surfaces in `docs/assurance-ledger.md` and report **`PASS`** or **`BLOCKED`**.
