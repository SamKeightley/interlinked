---
description: Numerical, scientific solver, and audio/video DSP standards covering IEEE 754 traps, AD double-where gradients, linear-solve conditioning, MMS convergence order, Roofline locality, nonlinear aliasing, True-Peak, and A/V PTS sync.
---

# Numerical Computing & Audio DSP Standards

- **Skip:** String-only, docs-only, or UI-copy diffs that do not touch numeric kernels, shaders, solvers, or DSP graphs. Realtime sample/frame budgets still apply to any kernel that runs in an audio or simulation callback.
- **IEEE 754 hygiene:** Never assume associativity or use raw `==` on computed floats—use ULP distance or `atol + rtol`. Normalize `-0.0` before hashing or serialization. Sanitize `NaN`/`±Inf` at boundaries; remember `clamp`/`min`/`max` can propagate or drop `NaN`.
- **Subnormal stall prevention:** In realtime DSP threads, enable `FTZ`/`DAZ` or flush denormals; silent IIR tails must not take 10x–100x assists.
- **Conditioning, linear solves & low-precision stagnation:** No naive `E[X^2] - E[X]^2`; use Kahan/Neumaier, Welford, and `log-sum-exp`. Forbid explicit `inv(A) * b` and normal-equation squaring `A^T A x = A^T b` ($\kappa(A)^2$ conditioning blowup)—solve via pivoted LU/Cholesky or Householder QR / SVD. When summing `> 256` `FP16`/`BF16` terms, prevent $1 \oplus \epsilon = 1$ stagnation with `FP32` master accumulators, compensated summation, or stochastic rounding.
- **Automatic differentiation `double-where` & implicit adjoints:** Never guard singular functions with a single `where(x > 0, sqrt(x), 0.0)` in AD graphs (reverse-mode evaluates both branches and propagates IEEE-754 `0 * NaN = NaN` at `x = 0`); sanitize the inner operand via `double-where` (`where(x > 0, sqrt(where(x > 0, x, 1.0)), 0.0)`) or a custom VJP. Verify gradients with a 2nd-order Taylor remainder `gradcheck` ($O(\epsilon^2)$ decay) *at* singular inputs (`0`, collinear vectors, repeated eigenvalues), and differentiate iterative/ODE solvers via implicit differentiation or binomial checkpointing rather than unrolled solver tapes.
- **Method of Manufactured Solutions (`MMS`) convergence order:** Validate PDE/ODE/SDE discretizations across a 3-grid refinement (`h, h/2, h/4`) against an analytic or manufactured source, asserting observed order $\hat{p} = \log_2(\|e_h\| / \|e_{h/2}\|)$ satisfies $|\hat{p} - p_{\text{theory}}| < 0.1$ alongside discrete conservation invariants (mass, energy, or symplectic structure).
- **Cross-ISA determinism:** For lockstep/replay, disable implicit FMA contraction and pin transcendentals or use fixed-point (`Q16.16`/`Q32.32`).
- **Data-oriented kernels, mechanical sympathy & Roofline (Acton):** Keep numeric inner loops on contiguous buffers (SoA / packed arrays), not object graphs. Sequential packed loads beat pointer chasing; split hot/cold fields when a kernel streams only a subset. Classify each kernel compute-bound vs bandwidth-bound from ops per byte moved; bandwidth-bound kernels need fewer loads/stores and better locality before extra arithmetic. Measure Before vs After against the declared sample/frame budget.
- **DSP stability, nonlinear anti-aliasing, True-Peak & A/V PTS sync:** Enforce Nyquist anti-aliasing, IIR poles strictly inside `|z| < 1` (prefer Direct Form II Transposed or Cytomic SVF under modulation), and non-finite clamps before DAC handoff. Suppress nonlinear waveshaper/oscillator harmonic folding via oversampling or PolyBLEP/ADAA (`< -72 dBFS` swept-sine alias floor); gate master limiters on 4×-oversampled ITU-R BS.1770 True-Peak (`<= -1.0 dBTP` to catch `+3..+6 dB` inter-sample overshoots); and slave A/V streams to one monotonic master PTS clock within ITU-R BT.1359 asymmetric lip-sync bounds `[-15 ms, +45 ms]` under `±200 ppm` clock drift.
- **STFT COLA & latency:** Analysis/synthesis windows satisfy COLA within target error; report exact group delay.

## Kill-List
- Realtime numeric kernels that allocate per sample/entity or chase pointers.
- Single-`where` AD guards around singular ops, explicit `inv(A) * b` or `A^T A` normal equations, or uncompensated `> 256`-term `FP16`/`BF16` reductions.
- Shipping a solver or DSP kernel without measured error/MMS order vs. budget, poles on/outside `|z| = 1`, `> -1.0 dBTP` inter-sample clips, or unslaved dual-clock A/V drift.
- Raw float `==`, unguarded `NaN` paths, or unpinned lockstep transcendentals.
