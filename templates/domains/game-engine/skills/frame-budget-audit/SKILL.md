---
name: frame-budget-audit
description: >-
  Use this skill to verify real-time game engine health against hard
  quantitative budgets—checking steady-state heap allocations, release binary
  size, CPU frame microseconds, GPU tier timings, shader ABI parity,
  validation-layer cleanliness, and simulation rollback determinism.
---

# Frame Budget & Engine Determinism Audit

Prove that engine changes preserve hard real-time budgets, safety boundaries, and deterministic simulation.

## Ground Rules

- **Measure, Never Estimate:** Every claim about frame time, allocation count, or binary size must cite an observed benchmark or measurement output.
- **Zero-Findings Permission:** If all budgets, validation layers, ABI assertions, and determinism tests pass, issue **`PASS — Within Engine Budgets`**.

## Checks

1. **Steady-State Allocation Check:**
   - Run allocation-counting tests/benchmarks across `fixed_update`, `FrameGraph` execute, physics, and AI ticks; confirm **`0` steady-state heap allocations** on hot paths.
2. **Quantitative Budget Gates:**
   - Measure release binary size against the repo's size ceiling.
   - Run CPU microbenchmarks (empty scene, FrameGraph compile, AI/scripting tick) and GPU render-tier benchmarks (when hardware is available) and report **Before vs. After** deltas.
3. **Simulation & Rollback Determinism:**
   - Run deterministic replay / rollback parity tests (identical seed + inputs → bit-identical state hash) and scan simulation crates for unsorted hash iteration or ambient wall-clock/RNG leaks.
4. **GPU HAL, `unsafe` & Shader ABI Check:**
   - Verify `#![forbid(unsafe_code)]` remains intact on all non-HAL crates and every HAL `unsafe` block carries a verified `// SAFETY:` comment.
   - Verify host/shader struct size & alignment assertions pass and graphics validation layers report **0 errors**.
5. **Verdict:** Report concrete measurements and issue **`PASS`** or **`BLOCKED`**.
