---
description: Numerical and audio DSP standards covering IEEE 754 traps, conditioning, cross-ISA determinism, Roofline-aware kernel layout, filter stability, and realtime sample-budget hygiene.
---

# Numerical Computing & Audio DSP Standards

- **Skip:** String-only, docs-only, or UI-copy diffs that do not touch numeric kernels, shaders, solvers, or DSP graphs. Realtime sample/frame budgets still apply to any kernel that runs in an audio or simulation callback.
- **IEEE 754 hygiene:** Never assume associativity or use raw `==` on computed floats—use ULP distance or `atol + rtol`. Normalize `-0.0` before hashing or serialization. Sanitize `NaN`/`±Inf` at boundaries; remember `clamp`/`min`/`max` can propagate or drop `NaN`.
- **Subnormal stall prevention:** In realtime DSP threads, enable `FTZ`/`DAZ` or flush denormals; silent IIR tails must not take 10x–100x assists.
- **Conditioning:** No naive `E[X^2] - E[X]^2`; use Kahan/Neumaier, Welford, `log-sum-exp`, and pivoted solvers.
- **Cross-ISA determinism:** For lockstep/replay, disable implicit FMA contraction and pin transcendentals or use fixed-point (`Q16.16`/`Q32.32`).
- **Data-oriented kernels, mechanical sympathy & Roofline (Acton):** Keep numeric inner loops on contiguous buffers (SoA / packed arrays), not object graphs. Sequential packed loads beat pointer chasing; split hot/cold fields when a kernel streams only a subset. Classify each kernel compute-bound vs bandwidth-bound from ops per byte moved; bandwidth-bound kernels need fewer loads/stores and better locality before extra arithmetic. Measure Before vs After against the declared sample/frame budget.
- **DSP stability:** Nyquist anti-aliasing; IIR poles strictly inside `|z| < 1`; prefer Direct Form II Transposed or Cytomic SVF under modulation; clamp non-finite outputs before DAC handoff.
- **STFT COLA & latency:** Analysis/synthesis windows satisfy COLA within target error; report exact group delay.

## Kill-List
- Realtime numeric kernels that allocate per sample/entity or chase pointers.
- Shipping a kernel with no measured error vs a declared budget, or poles on/outside the unit circle.
- Raw float `==`, unguarded `NaN` paths, or unpinned lockstep transcendentals.
