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

1. **Frame graph & lifetimes:** List passes and resources. Confirm transient lifetimes, aliasing, and barriers match producer/consumer edges. Flag sampled targets still bound as attachments.
2. **Color path:** Confirm linear working space, decode-on-read, encode-on-present, and HDR until tonemap. Flag gamma-space blend or mip generation.
3. **Radiometric BSDF & MIS invariants (when touching materials/lighting):** Confirm automated White Furnace conservation ($\int_\Omega f_r(\omega_i,\omega_o)(\omega_i\cdot\mathbf{n})\,d\omega_i = 1.0 \pm 10^{-3}$ at albedo `1` across roughness $\alpha \in [0, 1]$, never `> 1.0`, compensating multi-scatter GGX loss), Helmholtz reciprocity, and normalized PDFs with full Veach MIS support coverage (zero `1/p` firefly holes).
4. **Cull, LOD, and submit:** Confirm frustum/occlusion/LOD before shading. Confirm compacted SoA (or packed) draw lists and zero steady-state per-frame GPU allocations.
5. **Roofline & capture:** Capture a representative frame. Record CPU submit time, GPU frame time, and whether the hot pass is bandwidth- or compute-bound. Optimize the bound that the capture shows.
6. **Verdict:** Report capture tool, frame times, BSDF/furnace evidence (if applicable), and issue `PASS` or `BLOCKED`.
