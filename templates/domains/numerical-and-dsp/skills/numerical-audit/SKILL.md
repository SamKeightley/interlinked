---
name: numerical-audit
description: Audits solvers, AD gradients, shaders, and DSP kernels for IEEE traps, conditioning, MMS order, and aliasing. Use on numeric diffs. Skip string-only edits.
---

# Convergent Numerical & DSP Audit

Verify floating-point soundness, AD gradient safety, conditioning, solver convergence order, cross-ISA reproducibility, kernel locality, and DSP/A/V timing stability with Quote-First evidence (`file:line` + verbatim snippet).

## Skip
Skip when the diff is string-only, docs-only, or UI copy and does not touch numeric kernels, AD graphs, shaders, solvers, or DSP/media pipelines.

## Ground Rules
- **Zero-Findings Permission:** If edge cases, AD gradients, conditioning, MMS order, determinism, locality/budgets, and DSP/PTS invariants pass, issue **`PASS — Numerical & DSP Invariants Verified`**.
- **Quote-First Evidence Only:** Cite `file:line`, verbatim code, triggering input, and observable failure.

## Checks
1. **IEEE 754 Edges & Subnormals:** `NaN`, `±Inf`, `-0.0`, subnormal threshold, `±FLT_MAX`. Inspect `clamp`, `min`/`max`, `==`, hashing. Realtime DSP: `FTZ`/`DAZ` or denormal flush.
2. **AD `Double-Where` & Implicit Adjoints:** Flag single-`where` around singular ops (`sqrt`, `log`, `div`, `norm`, `acos`, `eigh`) where `0 * NaN = NaN` poisons backward passes; require `double-where` or custom VJPs, 2nd-order Taylor remainder `gradcheck` *at* singularities, and implicit adjoints or binomial checkpointing over unrolled iterative solver tapes.
3. **Conditioning & Low-Precision Accumulation:** Flag naive variance, unshifted softmax, explicit `inv(A) * b`, normal-equation squaring `A^T A x = A^T b` (require Householder QR / SVD or pivoted solves), and `> 256`-term `FP16`/`BF16` reductions lacking `FP32` master accumulators or compensated/stochastic rounding.
4. **MMS Convergence Order (PDE/ODE/SDE Solvers):** Require 3-grid refinement (`h, h/2, h/4`) asserting $|\hat{p} - p_{\text{theory}}| < 0.1$ plus discrete conservation checks.
5. **Cross-ISA Determinism (when required):** Flag unpinned `libm` transcendentals and unconstrained FMA; verify fixed-point or pinned LUTs.
6. **DOD, Mechanical Sympathy, Roofline & Realtime Budget:** Inner loops stream contiguous packed buffers (SoA), not object graphs. Classify compute-bound vs bandwidth-bound; measure Before vs After against the declared sample/frame budget. Pointer-chasing or per-sample allocs on the callback path fail.
7. **DSP Stability, Aliasing, True-Peak & A/V PTS Sync:** Poles `|z| < 1` across sample rates and modulation; nonlinear waveshapers/oscillators oversampled or PolyBLEP/ADAA-guarded (`< -72 dBFS` swept-sine alias floor); 4× ITU-R BS.1770 True-Peak limiting (`<= -1.0 dBTP`); STFT COLA tests; and A/V streams slaved to one master PTS clock within ITU-R BT.1359 `[-15 ms, +45 ms]` bounds under `±200 ppm` drift.

## Kill-List
- Raw float equality, single-`where` singular AD branches, `inv(A) * b` / `A^T A` squaring, unguarded non-finite paths, or realtime kernels that miss the measured budget.
- Bandwidth-bound kernels "optimized" with extra arithmetic while still streaming poorly, sample-peak-only limiters missing inter-sample overs, or dual wall-clock A/V sync.

## Verdict
Record tested inputs, tolerances, MMS rates, Roofline class, budget numbers, and commands in `docs/assurance-ledger.md`; issue **`PASS`** or **`BLOCKED`**.
