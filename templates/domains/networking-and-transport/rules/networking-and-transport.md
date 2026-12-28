---
description: Networking and transport standards covering Sans-I/O cores, hostile-wire DoS bounds, BDP windowing, 0-RTT replay guards, NetKAT middleware waypointing, Claim-Check IPC, jittered retries, N/N-1 wire compatibility, and seeded DST.
---

# Networking & Resilient Transport Standards

- **Skip:** UI-only or docs-only diffs with no socket, RPC, router/middleware, framing, retry, timeout, or peer-table change.
- **Sans-I/O core vs. thin socket shell:** Keep protocol state machines, framing, and peer tables free of sockets, wall-clock reads, and ambient RNG. Return explicit effects (`Send`, `SetTimer`, `Throttle`, `DropPeer`) executed by a thin adapter.
- **Hostile-wire, pre-auth DoS & 0-RTT replay guard:** Enforce max frame length *before* allocation and cap pre-auth CPU/memory. On UDP, never emit a response larger than an unauthenticated request. Forbid non-idempotent state mutations on TLS 1.3 / QUIC `0-RTT` early data (reject replay-prone early data with `425 Too Early` or wait for `1-RTT` completion), and provide automated UDP-blackhole fallback from QUIC to TCP/TLS.
- **NetKAT middleware waypointing:** Verify route and proxy tables satisfy the decidable path invariant `(PublicEntry) · (!AuthMiddleware)* · (ProtectedSink) == ∅` so no route registration, method alias, header rewrite, or admin/reflection endpoint can reach a protected sink without traversing authentication, authorization, and rate-limit middleware.
- **Peer diversity:** Bound connections per IP/subnet/ASN; cap handshakes, in-flight streams, and per-peer memory/RPC rates.
- **Timeouts, partitions & heal:** Set explicit connect, handshake, read, write, and idle timeouts plus keepalives and half-close. A timeout is **not** proof the peer failed—only that this attempt expired. Detect partitions, stop assuming remote state, and reconcile on heal. Dual-stack IPv4/IPv6 required.
- **Retries — decidable policy:** Retry only when the operation is idempotent **or** carries an idempotency key / receipt. Use capped exponential backoff with **full jitter**: `sleep = random(0, min(cap, base * 2^attempt))`. Honor `Retry-After`. Never retry non-idempotent mutations blindly. Bound max attempts and total deadline.
- **Idempotency:** Duplicate packets, retried RPCs, and reconnect replays must not double-apply side effects. Persist receipts or apply-once keys before acknowledging success.
- **BDP in-flight windowing, backpressure & Claim-Check IPC:** Size flow-control windows and max in-flight byte/stream credits from the path **Bandwidth-Delay Product ($\text{BDP} = \text{BW} \times \text{RTT}$)**, and propagate downstream stalls to socket reads (`PAUSE_READ` / bounded per-peer queues + deterministic tail-drop) so bursts cannot OOM the node. Never pass `> 64 KB` blobs through coordinator/control-plane deserialization—exchange typed Claim-Check handles (`Ref<T>` with digest, size, and TTL) over object/arena storage, and use shared-memory ring buffers / `memfd` / Unix domain sockets instead of loopback JSON on high-rate co-located streams.
- **`N`/`N-1` rolling wire & seeded DST:** Keep golden wire corpora; run mixed-version checks. Simulate loss, reordering, duplication, jitter, asymmetric partitions, and truncated frames in a seeded single-threaded event loop. Assert safety invariants **every tick**. Any failure must replay byte-for-byte from its seed. DST must include at least one partition-heal scenario and one duplicate-delivery scenario.

## Kill-List
- Unbounded retries, retries without jitter, retries of non-idempotent ops without a key, or mutating state on TLS 1.3 / QUIC `0-RTT` early data.
- Protected handlers reachable around `AuthMiddleware`, coordinator pass-through deserialization of `> 64 KB` blobs, or unbounded in-flight windows ignoring BDP.
- Treating timeout as confirmed remote failure, reconciling nothing after heal, allocating before max-frame checks, UDP amplification, or unseeded network tests.
