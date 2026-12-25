# 04. Systems, Networking & Mechanical Sympathy

> Universal, first-principles engineering standards for high-assurance systems: cryptography, resilient networking, real-time hardware/GPU/audio loops, concurrency, and fail-closed parsers, codecs, compilers, and provers.

← [03. Convergent Assurance & Testing](./03-convergent-assurance-and-testing.md) · [Wiki Home](./Home.md) · Next: [05. Web, UI/UX & Documentation Craft →](./05-web-ui-and-documentation-craft.md)

---

## Selecting Systems Packs by Orthogonal Engineering Traits

Rather than tying rules to narrow application labels, `BOOTSTRAP.md` equips repositories based on **four orthogonal systems traits**:

```mermaid
flowchart TD
    R["Target Repository Traits"] --> T1{"Secrets, Crypto, Wire Codecs, or Deterministic State?"}
    R --> T2{"Sockets, P2P, RPC, Partitions, or Hostile Traffic?"}
    R --> T3{"Real-Time Loops, GPU/DSP, Embedded, Drivers, or FFI?"}
    R --> T4{"Parsers, Codecs, DSLs, Analyzers, Compilers, or Provers?"}
    R --> T5{"Multi-Threaded, Async, Queues, or Crash-Safe Storage?"}

    T1 -- "Yes" --> P1["crypto-and-protocols"]
    T2 -- "Yes" --> P2["networking-and-transport"]
    T3 -- "Yes" --> P3["systems-and-hardware"]
    T4 -- "Yes" --> P4["parsers-compilers-and-provers"]
    T5 -- "Yes" --> P5["concurrency-and-resilience"]
```

---

## 1. Cryptography, Wire Protocols & Deterministic State (`crypto-and-protocols`)

Applies to *any* software handling keys, tokens, encrypted storage, wire codecs, ledgers, consensus, or ZK proofs:

- **Constant-Time & Secret Lifecycle:** Zero secret-dependent branches, table lookups, or early-exit comparisons; volatile zeroization on drop; CSPRNG-only randomness; AEAD with unique nonces and explicit domain-separation tags.
- **Sans-I/O Determinism Firewall:** Isolate pure protocol/consensus state machines from sockets, disk, threads, wall-clock time, ambient RNG, floating-point math, and non-deterministic `HashMap` iteration (`BTreeMap`/sorted slices only)—enforced via automated firewall and crate-DAG tests.
- **Frozen Canonical Encodings & External Vectors:** Never silently alter wire/WAL formats or golden vectors. When implementing primitives clean-room, prove bit-exactness against official **NIST CAVP/ACVP & RFC vectors**, adversarial soundness tests, and checked exact integer (`u128`) arithmetic.

---

## 2. Rock-Solid Networking & Seeded DST (`networking-and-transport`)

Synthesizing **Sans-I/O** and **FoundationDB / TigerBeetle VOPR Deterministic Simulation Testing (DST)**:

- **Sans-I/O Protocol Core:** Protocol handshakes, framing, peer tables, and set reconciliation perform zero direct syscalls—returning explicit effects (`Send`, `SetTimer`, `Throttle`, `DropPeer`) executed by a thin dual-stack socket adapter.
- **Hostile-Wire & Pre-Auth DoS Bounds:** Check exact max frame lengths *before* allocating memory; enforce pre-auth CPU/memory caps; strictly forbid UDP amplification; enforce IP/subnet/ASN peer diversity (anti-Eclipse/Sybil).
- **Backpressure & Partition Healing:** Propagate downstream storage/executor stalls directly back to socket reads (`PAUSE_READ` / bounded per-peer queues + deterministic load shedding); test explicit partition detection, reconciliation, and jittered reconnect backoff.
- **Seeded DST:** Run a single-threaded seeded event simulator injecting packet loss, reordering, duplication, jitter, asymmetric partitions, and truncated frames—asserting invariants on every tick so any failure replays byte-for-byte from its seed.

---

## 3. Mechanical Sympathy: Hardware, Memory & Parallelism (`systems-and-hardware` + `concurrency-and-resilience`)

True ultra-performance comes from cooperating with CPU caches, memory allocators, vector units, and cores—not from code-golfing source lines:

| Hardware Reality | Concrete Engineering Practice | Anti-Pattern Eliminated |
| :--- | :--- | :--- |
| **Memory Ownership Hierarchy** | Stack/inline → **Arena / Bump / Slab / Ring pools** ($O(1)$ bulk reset) → general heap only for variable long-lived objects. | Heap contention, fragmentation, and frame/DSP allocation spikes. |
| **64-Byte Cache Lines** | Use **Struct-of-Arrays (SoA)** for sequential scans, split hot/cold struct fields, and align hot structs (`align(64)`). | Cache-line waste pulling cold metadata during tight scans. |
| **False Sharing (MESI)** | Pad concurrently mutated atomics/counters (`align(64)` / `CachePadded`), chunk parallel slices on cache-line boundaries, prefer **thread-local accumulation + final merge**. | Silent 10× multi-core slowdowns from cache-line ping-pong. |
| **SIMD & Branchless Loops** | Contiguous, branch-free inner loops without loop-carried dependencies for auto-vectorization; explicit `AVX2`/`NEON` only on profiled hotspots with scalar differential tests. | Unvectorizable branches and unverified hand-written intrinsics. |
| **Concurrency & Crash Safety** | **Single-Writer Principle**, explicit lock ordering (never hold locks across I/O or `.await`), bounded queues + backpressure, uncontended mutexes over contended CAS spin loops, and atomic persistence (`write temp → fsync → rename → fsync dir`). | Deadlocks, OOM bursts, torn writes, and non-reproducible races. |
| **Low-Level HAL & ABI Parity** | Isolate `unsafe`/FFI/GPU/driver code in thin audited HAL crates with `// SAFETY:` proofs, compile-time `#[repr(C)]` `size_of`/`offset_of` assertions, and Vulkan/D3D12/Metal/Miri/ASan/TSan validation layers. | Silent CPU↔GPU struct misalignment and undefined behavior. |

---

## 4. Parsers, Codecs, Compilers & Provers (`parsers-compilers-and-provers`)

Applies to any language frontend, binary/media codec, query planner, linter, formatter, policy evaluator, or formal prover:

- **Fail-Closed Soundness:** Any type checker, policy engine, overflow guard, or SMT prover must reject unhandled or unprovable constructs explicitly—never silently return `true`/`Ok`.
- **Algebraic Verification Laws:** Prove lossless round-trip on codecs (`decode(encode(x)) == x`), idempotency on formatters (`fmt(fmt(x)) == fmt(x)`), differential equivalence across backends/oracles, and bit-exact 3-stage fixpoints (`stage2 == stage3`) on self-hosting compilers.
- **Deterministic Artifacts & Zero-ICE Fuzzing:** Zero hash-seed, pointer-address, or timestamp leakage in emitted output; fuzz every untrusted parser/decoder so hostile input yields structured spanned diagnostics—never a panic or OOM.
