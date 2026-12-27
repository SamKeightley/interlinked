---
name: shader-validate
description: Validates shaders with naga, spirv-val, dxc, or slangc plus ABI and dispatch checks. Applies when changing GPU kernels. Skip CPU-only rendering code.
---

# Validate GPU Shaders

Run static validation, ABI checks, and differential tests before a shader change is done.

Read [references/shader-gates.md](references/shader-gates.md) for per-language commands and the kill-list.

## Ground Rules

- **Warnings are errors:** A shader that compiles with warnings is not validated.
- **CPU reference for compute:** Kernels match a scalar reference within documented ULP tolerances.
- Renderer frame-graph and color issues belong to `frame-audit`; this skill owns shader gates.

## Steps

1. **Identify the language and entry points:** WGSL, GLSL, HLSL, Slang, CUDA, or SPIR-V. List every changed entry point and host binding.
2. **Run the static gate:** `naga` (WGSL), `glslangValidator` + `spirv-val` (GLSL/SPIR-V), `dxc -WX` (HLSL), `slangc -warnings-as-errors all` (Slang), or `nvcc --ptxas-options=-v` (CUDA). Zero warnings.
3. **Check host↔shader ABI:** `std140`/`std430`/16-byte alignment, named padding, and host `size_of`/`offset_of` asserts. No unaligned `vec3` in uniform or storage arrays.
4. **Check dispatch and memory:** `global_id < extent` guards, uniform barriers, coalesced SoA access, and zero unintended local-memory spills on hot kernels.
5. **Run layers and differentials:** Validation layers or `compute-sanitizer` with 0 errors. Compute kernels match the CPU reference on tails, NaN/Inf, and zero dispatches.
6. **Report:** Commands, entry points, and `PASS` or `BLOCKED`.
