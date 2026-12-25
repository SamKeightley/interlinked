---
description: Compiler, programming language, and formal verification standards enforcing fail-closed type/effect/SMT provers, bit-exact multi-stage self-hosting fixpoints, differential backend verification, deterministic codegen, and zero-ICE parser fuzzing.
---

# Compiler, Language & Formal Verification Standards

- **Fail-closed soundness (non-negotiable):** Every type checker, effect/region checker, overflow check, and embedded SMT prover (`prove`) must **fail closed**. Any unimplemented, undecidable, or unsupported construct must return a hard rejection/error—never silently return `true`/`Ok` or emit unchecked code.
- **Self-hosting fixpoint & honest stage parity:** On multi-stage bootstrapping compilers, verify the **bit-exact 3-stage fixpoint** (`sha256(stage2) == sha256(stage3)`) after compiler changes, and explicitly verify feature parity between Stage 0 and Stage 1 (never claim a milestone complete while Stage 1 lacks parity).
- **Differential backend & ABI verification:** Differentially test every backend (e.g., C23 codegen vs. direct native x86-64/ARM64 PE32+/ELF64) and optimization pass against a reference interpreter/oracle across edge cases: signed/unsigned overflow traps, shift widths, optional/nullability lowering, struct/SoA region layout, guard-page bounds, and OS calling-convention stack alignment.
- **100% deterministic compilation:** Generated IR, C output, object files, and binaries must be bit-identical across runs—forbid hash-map iteration order, pointer addresses, or timestamps in emitted symbols, tables, or codegen.
- **Zero-ICE diagnostics & formatter idempotency:** Malformed source input must always produce clean, spanned diagnostic errors with stable error codes—never a compiler panic/ICE (fuzz the lexer/parser/typechecker). Enforce formatter idempotency (`fmt(fmt(src)) == fmt(src)`).
- **Spec-to-compiler parity:** Keep normative grammar, type-rule, diagnostic-index, and CLI docs synchronized with the compiler in the same PR (`sync-docs`).
