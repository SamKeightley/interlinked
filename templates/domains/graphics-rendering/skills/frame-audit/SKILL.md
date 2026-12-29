---
name: frame-audit
description: Audits renderer frames for graph lifetimes, BSDF furnace energy, color, SoA, and GPU capture. Use on draw or lighting diffs. Skip shader-compiler-only work.
---

# Frame Graph & Renderer Audit

Verify a renderer change with a captured frame and radiometric invariants, not a screenshot alone.

Read [references/frame-checklist.md](references/frame-checklist.md) for the full pass/fail list.

## Ground Rules

- **Capture or it did not happen:** Frame time, barriers, overdraw, and resource lifetimes cite a GPU capture.
- **Shader gates stay in `gpu-shaders`:** Run `shader-validate` for naga/spirv-val/dxc/slangc, ABI, and dispatch bounds. This skill covers the frame and radiometric shading contracts around those kernels.
- **Zero-Findings Permission:** If capture, lifetimes, color, BSDF/MIS energy, culling, and budgets pass, issue `PASS — Frame Within Renderer Budgets`.

## Checks

1. **Frame graph & lifetimes:** List passes and resources. Confirm transient lifetimes, aliasing, and barriers match producer/consumer edges. Flag sampled targets still bound as attachments, and on TBDR GPUs confirm transient MSAA/depth/stencil targets use `.memoryless` / lazily allocated storage with `dontCare` store actions.
2. **Color path & dithering:** Confirm linear working space, decode-on-read, encode-on-present, and a single linear HDR composite -> single view tonemap -> post-tonemap triangular-PDF/IGN dithering (zero 8-bit sky/gradient banding, zero double-tonemap), plus clamped `pow(max(x, 1e-6), y)` shader bases. Flag gamma-space blend or mip generation.
3. **Radiometric BSDF, PBR separation, Nyquist & physical camera (when touching materials/lighting/post):** Confirm automated White Furnace conservation ($\int_\Omega f_r(\omega_i,\omega_o)(\omega_i\cdot\mathbf{n})\,d\omega_i = 1.0 \pm 10^{-3}$ at albedo `1` across roughness $\alpha \in [0, 1]$, never `> 1.0`, compensating multi-scatter GGX loss), Helmholtz reciprocity, and normalized PDFs with full Veach MIS support coverage (zero `1/p` firefly holes). Verify conductor (`metalness = 1.0`, zero diffuse albedo, measured linear $F_0$, structured emitter-card PMREM) vs. dielectric (`metalness = 0.0`, $F_0 \approx 0.02\text{–}0.08$) separation, procedural shader Nyquist `fwidth` attenuation (`0.5px`/frame camera-pan shimmer audit), and sensor-gate-consistent thin-lens FOV + $+Z_{\text{cam}}$ signed-CoC Depth-of-Field without foreground halo bleeding.
4. **Cull, LOD, DPR/VRAM budgets & idle gating:** Confirm frustum/occlusion/LOD before shading, compacted SoA (or packed) draw lists, zero steady-state per-frame GPU allocations, single-application HiDPI DPR across renderer and post-FX composer (no $r^4 = 16\times$ `DPR=2` target allocation), decoded GPU VRAM + `1.33x` mip + attachment budget accounting, and `0` rendered frames when idle, tab-hidden, or offscreen.
5. **Roofline, capture & beauty-pass ablation:** Capture a representative frame. Record CPU submit time, GPU frame time, whether the hot pass is bandwidth- or compute-bound, and per-layer beauty-pass ablation results (toggling each lighting/post pass to verify visual payoff per GPU ms). Optimize the bound that the capture shows.
6. **Verdict:** Report capture tool, frame times, VRAM/DPR and BSDF/furnace evidence (if applicable), and issue `PASS` or `BLOCKED`.
