---
name: compiler-verify
description: >-
  Use this skill after modifying a compiler frontend, type/effect checker, SMT
  prover, formatter, or codegen backend—verifying 3-stage bootstrap fixpoints,
  stage parity, fail-closed soundness tests, differential backend outputs,
  deterministic builds, and formatter idempotency.
---

# Compiler & Language Verification Suite

Prove soundness, bootstrap convergence, and backend equivalence before shipping compiler changes.

## Ground Rules

- **Soundness First:** A single false-positive proof (`prove` passing an invalid obligation) or silent miscompilation is a **Blocker**.
- **Honest Status Reporting:** Explicitly distinguish what passes in Stage 0 vs. Stage 1 vs. native backends—never extrapolate Stage 0 tests to Stage 1 or Tier 1 codegen.

## Checks

1. **Frontend & Soundness Negative Tests:**
   - Run full workspace unit/integration tests and verify **negative (must-reject) tests** for ill-typed programs, effect/region violations, integer overflow traps, and unprovable SMT assertions (proving fail-closed behavior).
   - Run parser/lexer fuzz or malformed-input corpus tests to confirm **0 ICEs / panics**.
2. **Formatter & Tooling Idempotency:**
   - Verify `fmt --check` and confirm `fmt(fmt(x)) == fmt(x)` across example and self-hosting `.dk`/source modules.
3. **Differential Backend & Execution Parity:**
   - Compile and run the conformance suite across every supported backend (e.g., C23 backend vs. native x86-64 ELF64/PE32+) and compare exact exit codes and `stdout`/`stderr` outputs.
   - Verify deterministic codegen: compile the same input twice and confirm bit-identical hashes.
4. **3-Stage Self-Hosting Fixpoint (when self-hosting exists):**
   - Run Stage 0 → Stage 1 → Stage 2 → Stage 3 and confirm `cmp` / `sha256(stage2) == sha256(stage3)` holds bit-identically.
5. **Verdict:** Summarize exact commands, stage coverage, any open parity gaps, and issue **`PASS`** or **`BLOCKED`**.
