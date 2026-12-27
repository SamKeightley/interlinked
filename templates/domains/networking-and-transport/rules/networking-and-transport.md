---
description: Networking and transport standards covering Sans-I/O cores, hostile-wire DoS bounds, partitions, jittered retries, idempotency, backpressure, N/N-1 wire compatibility, and seeded DST.
---

# Networking & Resilient Transport Standards

- **Skip:** UI-only or docs-only diffs with no socket, RPC, framing, retry, timeout, or peer-table change.
- **Sans-I/O core vs. thin socket shell:** Keep protocol state machines, framing, and peer tables free of sockets, wall-clock reads, and ambient RNG. Return explicit effects (`Send`, `SetTimer`, `Throttle`, `DropPeer`) executed by a thin adapter.
- **Hostile-wire & pre-auth DoS:** Enforce max frame length *before* allocation. Cap pre-auth CPU/memory. On UDP, never emit a response larger than an unauthenticated request.
- **Peer diversity:** Bound connections per IP/subnet/ASN; cap handshakes, in-flight streams, and per-peer memory/RPC rates.
- **Timeouts, partitions & heal:** Set explicit connect, handshake, read, write, and idle timeouts plus keepalives and half-close. A timeout is **not** proof the peer failed—only that this attempt expired. Detect partitions, stop assuming remote state, and reconcile on heal. Dual-stack IPv4/IPv6 required.
- **Retries — decidable policy:** Retry only when the operation is idempotent **or** carries an idempotency key / receipt. Use capped exponential backoff with **full jitter**: `sleep = random(0, min(cap, base * 2^attempt))`. Honor `Retry-After`. Never retry non-idempotent mutations blindly. Bound max attempts and total deadline.
- **Idempotency:** Duplicate packets, retried RPCs, and reconnect replays must not double-apply side effects. Persist receipts or apply-once keys before acknowledging success.
- **Backpressure & load shedding:** Propagate downstream stalls to socket reads (`PAUSE_READ` / bounded per-peer queues + deterministic tail-drop). Burst traffic must not OOM the node.
- **`N`/`N-1` rolling wire & seeded DST:** Keep golden wire corpora; run mixed-version checks. Simulate loss, reordering, duplication, jitter, asymmetric partitions, and truncated frames in a seeded single-threaded event loop. Assert safety invariants **every tick**. Any failure must replay byte-for-byte from its seed. DST must include at least one partition-heal scenario and one duplicate-delivery scenario.

## Kill-List
- Unbounded retries, retries without jitter, or retries of non-idempotent ops without a key.
- Treating timeout as confirmed remote failure, or reconciling nothing after heal.
- Allocating before max-frame checks; UDP amplification; unseeded network tests.
