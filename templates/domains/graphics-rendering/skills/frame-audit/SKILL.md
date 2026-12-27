---
name: frame-audit
description: Audits renderer frames for graph lifetimes, color, culling, SoA, and GPU capture. Applies when changing draw or present paths. Skip shader-compiler-only work.
---

# Frame Graph & Renderer Audit

Verify a renderer change with a captured frame, not a screenshot alone.

Read [references/frame-checklist.md](references/frame-checklist.md) for the full pass/fail list.

## Ground Rules

- **Capture or it did not happen:** Frame time, barriers, overdraw, and resource lifetimes cite a GPU capture.
- **Shader gates stay in `gpu-shaders`:** Run `shader-validate` for naga/spirv-val/dxc/slangc, ABI, and dispatch bounds. This skill covers the frame around those kernels.
- **Zero-Findings Permission:** If capture, lifetimes, color, culling, and budgets pass, issue `PASS — Frame Within Renderer Budgets`.

## Checks

1. **Frame graph & lifetimes:** List passes and resources. Confirm transient lifetimes, aliasing, and barriers match producer/consumer edges. Flag sampled targets still bound as attachments.
2. **Color path:** Confirm linear working space, decode-on-read, encode-on-present, and HDR until tonemap. Flag gamma-space blend or mip generation.
3. **Cull, LOD, and submit:** Confirm frustum/occlusion/LOD before shading. Confirm compacted SoA (or packed) draw lists and zero steady-state per-frame GPU allocations.
4. **Roofline & capture:** Capture a representative frame. Record CPU submit time, GPU frame time, and whether the hot pass is bandwidth- or compute-bound. Optimize the bound that the capture shows.
5. **Verdict:** Report capture tool, frame times, and issue `PASS` or `BLOCKED`.
