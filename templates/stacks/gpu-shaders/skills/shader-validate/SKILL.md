---
name: shader-validate
description: "Validates WGSL, Slang, HLSL, GLSL, CUDA, and Metal shaders for static gates, ABI, TBDR/FP16, and loop caps. Use on GPU diffs. Skip CPU-only code."
---

# Validate GPU Shaders

Run a Quote-First static-compiler, ABI, register/TBDR, feedback-hazard, and differential audit before a shader change lands.

Read [references/shader-gates.md](references/shader-gates.md) for per-language commands and the kill-list.

## Ground Rules

- **Quote-First & Zero Warnings:** Cite exact `file:line` sites for every entry point, binding struct, loop bound, barrier, and texture sample; warnings fail validation.
- **CPU Reference & Bounded Watchdogs:** Compute kernels match a scalar CPU reference within ULP tolerances, and every loop enforces an explicit `<= 1000` iteration ceiling against headless GPU/TDR hangs.
- Renderer frame-graph and color issues belong to `frame-audit`; this skill owns shader gates.

## Steps

1. **Inventory Entry Points & Specialization:** Quote changed WGSL, GLSL, HLSL, Slang, CUDA, Metal, or SPIR-V entry points, bindings, and specialization constants (`[[function_constant]]`/`override`/`constant_id` over runtime uber-shader branches).
2. **Run Static Compiler Gates:** Execute `naga`, `glslangValidator` + `spirv-val`, `dxc -WX`, `slangc -warnings-as-errors all`, `nvcc --ptxas-options=-v`, or `xcrun -sdk macosx metal -c -Wall -Wextra -Werror` with zero warnings.
3. **Verify Host-Shader ABI:** Confirm `std140`/`std430`/16-byte alignment, explicit named padding, host `size_of`/`offset_of` static asserts, and zero unaligned `vec3` elements in uniform or storage arrays.
4. **Audit Occupancy, Feedback & Temporal Math:** Check `global_id < extent` guards, uniform barriers, coalesced SoA loads, zero `lmem` spills, Metal/TBDR `half` (`FP16`) temporaries where range permits, ping-pong double buffering with `texelFetch`/`textureLod(..., 0.0)` in divergent branches, YCoCg variance-clipped TAA history clamping + NaN guards, and `<= 1000` loop step caps.
5. **Run Validation Layers & Differentials:** Pass Vulkan/D3D12/wgpu/Metal validation or `compute-sanitizer` with `0` errors and CPU reference differentials across zero dispatches, workgroup tails, and NaN/Inf.
6. **Report:** Commands, quoted `file:line` findings, entry points, and `PASS` or `BLOCKED`.
