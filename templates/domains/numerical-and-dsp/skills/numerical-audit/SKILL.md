---
name: numerical-audit
description: Use when modifying solvers, shaders, or DSP kernels to audit IEEE traps, cancellation, and stability. Skip string-only edits.
---

# Convergent Numerical & DSP Audit

Verify floating-point soundness, conditioning, cross-ISA reproducibility, kernel locality, and DSP stability with Quote-First evidence (`file:line` + verbatim snippet).

## Skip
Skip when the diff is string-only, docs-only, or UI copy and does not touch numeric kernels, shaders, solvers, or DSP graphs.

## Ground Rules
- **Zero-Findings Permission:** If edge cases, conditioning, determinism, locality/budgets, and DSP stability pass, issue **`PASS — Numerical & DSP Invariants Verified`**.
- **Quote-First Evidence Only:** Cite `file:line`, verbatim code, triggering input, and observable failure.

## Checks
1. **IEEE 754 Edges & Subnormals:** `NaN`, `±Inf`, `-0.0`, subnormal threshold, `±FLT_MAX`. Inspect `clamp`, `min`/`max`, `==`, hashing. Realtime DSP: `FTZ`/`DAZ` or denormal flush.
2. **Conditioning:** No uncompensated long sums, naive variance, unshifted softmax, or unpivoted inversions.
3. **Cross-ISA Determinism (when required):** Flag unpinned `libm` transcendentals and unconstrained FMA; verify fixed-point or pinned LUTs.
4. **DOD, Mechanical Sympathy, Roofline & Realtime Budget:** Inner loops stream contiguous packed buffers (SoA), not object graphs. Classify compute-bound vs bandwidth-bound; measure Before vs After against the declared sample/frame budget. Pointer-chasing or per-sample allocs on the callback path fail.
5. **DSP Stability:** Poles `|z| < 1` across sample rates and modulation; anti-aliasing; finite output guards; STFT COLA tests.

## Kill-List
- Raw float equality, unguarded non-finite paths, or realtime kernels that miss the measured budget.
- Bandwidth-bound kernels "optimized" with extra arithmetic while still streaming poorly.

## Verdict
Record tested inputs, tolerances, Roofline class, budget numbers, and commands in `docs/assurance-ledger.md`; issue **`PASS`** or **`BLOCKED`**.
