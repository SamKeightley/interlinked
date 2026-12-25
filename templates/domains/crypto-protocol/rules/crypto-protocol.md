---
description: High-assurance cryptography, consensus, zero-knowledge, and deterministic protocol standards enforcing no_std determinism firewalls, golden-vector immutability, constant-time execution, secret zeroization, and checked conservation invariants.
---

# Cryptography & Deterministic Protocol Standards

- **Consensus determinism firewall:** Inside protocol/consensus crates, strictly forbid ambient non-determinism: **zero `HashMap`** (use `BTreeMap` or sorted slices), **zero floats** (`f32`/`f64`), zero wall-clock time, zero filesystem/socket/thread I/O, zero mutable `OnceLock` globals, and zero ambient randomness (pass CSPRNG/seeds explicitly). Enforce via automated firewall and crate-DAG tests.
- **Frozen spec & golden-vector immutability:** Never silently alter wire layouts, canonical encodings, WAL record formats, domain separation tags, genesis constants, or golden test vectors—a 1-byte change forks the network. Require explicit Tier 3 approval and versioned activation for any protocol-rule edit.
- **Constant-time execution & secret hygiene:** Eliminate secret-dependent branches, table lookups, and early-exit comparisons in cryptographic code; use volatile zeroization on drop for keys, seeds, and nonces; isolate OS CSPRNG/zeroize `unsafe` strictly inside a single audited crate (`#![forbid(unsafe_code)]` everywhere else).
- **External vector & clean-room verification:** Whenever primitives are implemented clean-room (e.g., SHA-2/3, BLAKE2b, ChaCha20-Poly1305, Argon2id, Curve25519, ML-KEM, ML-DSA, SLH-DSA, Bulletproofs, STARKs), never add unauthorized third-party deps—verify every primitive against official **NIST CAVP/ACVP & RFC test vectors**, differential oracles, and fuzzers.
- **ZK soundness & strict value conservation:** Test both completeness *and* adversarial soundness (reject forged proofs, non-canonical field elements, identity/small-order points, replayed nullifiers, range overflows). Enforce supply/turnstile conservation with checked integer arithmetic (`u128` `checked_add`/`checked_sub`).
- **Sans-I/O core vs. runtime & contract shell:** Keep deterministic `#![no_std]` state machines strictly separated from crash-safe WAL (`fsync` ordering, torn-write recovery), bounded P2P framing/DoS limits, and smart-contract invariants (reentrancy guards, HTLC timelock ordering, exact integer math).
