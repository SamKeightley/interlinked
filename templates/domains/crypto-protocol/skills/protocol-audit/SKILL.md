---
name: protocol-audit
description: >-
  Use this skill to run a bounded cryptographic, consensus, or zero-knowledge
  protocol verification pass—checking determinism firewalls, golden vectors,
  NIST CAVP/ACVP compliance, constant-time/zeroization hygiene, ZK soundness,
  and conservation invariants.
---

# Convergent Cryptographic & Protocol Audit

Verify deterministic consensus and cryptographic invariants with zero ungrounded speculation.

## Ground Rules

- **Zero-Findings Permission:** If all determinism, vector, soundness, and boundary checks pass cleanly, issue **`PASS — Protocol Invariants Verified`**.
- **Never Edit Frozen Vectors Silently:** If a golden vector fails, treat it as a **regression in code** unless an explicit approved protocol-version bump is underway.

## Checks

1. **Determinism Firewall & Dependency Gate:**
   - Run `#![no_std]` builds (`--no-default-features`), crate-DAG layer tests, firewall tests, and zero-dependency checks (`cargo deny` / lockfile inspection).
   - Scan protocol crates for forbidden imports/constructs (`HashMap`, `f32`/`f64`, `SystemTime`, `Instant`, `std::fs`, `std::net`, `OnceLock`, `unsafe` outside the audited CSPRNG crate).
2. **Official Test Vectors & Golden Pinning:**
   - Run NIST CAVP/ACVP, RFC, domain-separation inventory, wire-codec, and WAL golden vector suites; verify 100% bit-exact match.
3. **Adversarial Soundness & Boundary Parsing:**
   - Verify negative tests exist and pass for: tampered proofs/signatures, non-canonical encodings/field elements, trailing bytes, zero/identity curve points, double-spend nullifiers, integer overflow/underflow in `Amount` conservation, and malformed P2P frames/truncated WAL tails.
4. **Side-Channel & Secret Lifecycle Review:**
   - Inspect secret-handling paths for secret-dependent branches/indexing, missing constant-time equality, missing volatile zeroization on drop, and accidental `Debug`/`Display` secret logging.
5. **Verdict:** Record verified surfaces and commit SHA in `docs/assurance-ledger.md` and report **`PASS`** or **`BLOCKED`**.
