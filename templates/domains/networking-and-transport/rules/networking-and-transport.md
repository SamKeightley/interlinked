---
description: Rock-solid networking, P2P, and transport engineering standards enforcing Sans-I/O protocol cores, pre-auth DoS and amplification defenses, peer diversity, backpressure, partition healing, and seeded Deterministic Simulation Testing (DST).
---

# Networking & Resilient Transport Standards

- **Sans-I/O protocol core vs. thin socket shell:** Keep protocol state machines, handshakes, framing, routing/peer tables, and set-reconciliation logic strictly free of direct socket syscalls, wall-clock reads, and ambient RNG. Return explicit effects (`Send`, `SetTimer`, `Throttle`, `DropPeer`) executed by a thin OS transport adapter.
- **Hostile-wire framing & pre-auth DoS defense:** Validate exact maximum frame/packet lengths *before* allocating memory. Enforce strict pre-authentication CPU and memory budgets (rate limits, cookies/puzzles before heavy crypto) so Slowloris and floods cannot exhaust resources. On UDP, strictly forbid amplification (never emit a response larger than an unauthenticated request).
- **Peer diversity & Eclipse/Sybil resistance:** Bound inbound/outbound connections per IP, subnet, and ASN; cap concurrent handshakes and in-flight streams; enforce per-peer memory and RPC rate quotas.
- **Dual-stack, NAT, timeouts & partition healing:** Support dual-stack IPv4/IPv6 cleanly; set explicit connect, handshake, read, write, and idle timeouts plus keepalives and graceful half-close; implement explicit partition detection, state reconciliation, and jittered exponential backoff on reconnect.
- **Application-layer backpressure & load shedding:** Propagate downstream slowness (storage/DB/executor stalls) directly back to socket reads (`PAUSE_READ` / bounded per-peer queues + deterministic tail-drop/load-shedding) so burst traffic never OOMs the node.
- **Multi-version rolling compatibility (`N` / `N-1`) & Seeded DST:** Maintain persisted golden wire corpora from prior releases and run mixed-version (`N` ↔ `N-1`) rolling-upgrade checks. Test network logic inside a seeded, single-threaded event simulator injecting packet loss, reordering, duplication, jitter, asymmetric partitions, and hostile/truncated frames—asserting safety invariants on every tick so any failure reproduces byte-for-byte from its seed.
