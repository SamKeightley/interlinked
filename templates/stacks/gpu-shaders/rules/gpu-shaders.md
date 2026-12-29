---
description: High-assurance GPU and shader standards covering deterministic validation (naga, spirv-val, dxc, slangc, nvcc), warp/memory/barrier kill-list, host-shader ABI parity, and differential tests.
---

# GPU & Shader Assurance Standards

## Deterministic Gates (Run Before Semantic Audit)
- **Static Validation & Warnings-as-Errors:** Validate every shader before runtime with `naga` (WGSL), `glslangValidator` + `spirv-val` (GLSL/SPIR-V), `dxc -WX` (HLSL), `slangc -warnings-as-errors all` (Slang), or `xcrun -sdk macosx metal -c -Wall -Wextra -Werror` (Metal).
- **Register & Spill Inspection:** Compile CUDA/compute kernels with `nvcc --ptxas-options=-v` (or vendor ISA analyzers) and verify zero unintended local-memory (`lmem`) register spills on hot kernels.
- **Validation Layers & Sanitizers:** Execute integration tests under Vulkan Validation Layers, D3D12 Debug Layer, wgpu/WebGPU validation, or `compute-sanitizer` (`memcheck`, `racecheck`, `initcheck`, `synccheck`) requiring `0` errors.

## GPU Execution Kill-List (Forbid in Hot Kernels)
- **Warp/wavefront divergence:** Avoid data-dependent branches or early returns inside inner loops that split warps/wavefronts; prefer predication, branchless math, or warp-uniform control flow.
- **Uncoalesced global memory accesses:** Lay out hot buffers as SoA (or aligned vectorized loads) so contiguous lanes read contiguous cache lines; never stride blindly across wide AoS structs.
- **Shared/LDS bank conflicts:** Pad shared/workgroup memory tiles (e.g., `+1` stride on power-of-two dimensions) to eliminate bank serialization during transposes, scans, and reductions.
- **Register spills & TBDR `FP16` pressure killing occupancy:** Bound per-thread register usage, forbid large dynamically indexed thread-local arrays that spill into slow local memory, use `half` (`FP16` / `f16` / `min16float`) on Metal/mobile TBDR interpolants, color math, and bandwidth-bound temporaries where FP32 precision is unnecessary, and compile feature variants via pipeline specialization constants (`[[function_constant]]`, WGSL `override`, SPIR-V `constant_id`) instead of runtime uber-shader branches.
- **Ping-pong feedback hazards, divergent derivatives & unbounded loops:** Never sample and write the same texture subresource in one pass (double-buffer ping-pong history targets); inside non-uniform control flow use `texelFetch`/`.Load()` or explicit `textureLod(..., 0.0)`/`SampleLevel(..., 0)` (never implicit quad derivatives); clamp TAA/temporal history in **YCoCg** space with variance-clipped AABB bounds and `isnan`/`isinf` guards; and cap every raymarch/solver loop with an explicit `<= 1000` step ceiling to prevent GPU TDR/headless CI hangs.
- **Missing or divergent barriers:** Pair every cross-lane shared/device memory handoff with explicit barriers (`workgroupBarrier()`, `GroupMemoryBarrierWithGroupSync()`, `__syncthreads()`) placed exclusively in uniform control flow.
- **Host↔shader ABI layout traps:** Enforce `std140`/`std430`/16-byte alignment with explicit named padding fields and compile-time host size/offset assertions; never pack unaligned `vec3` fields in uniform or storage arrays.

## Verification, Differential Testing & Profiling
- **CPU Reference Differential Tests:** Validate every compute kernel against a scalar CPU reference over edge cases (zero dispatches, non-multiple workgroup tails, NaN/Inf, denormals) within documented ULP tolerances.
- **Dispatch Bounds Hygiene:** Guard every kernel entry with explicit `global_id < extent` checks so non-divisible grid dimensions never read or write out-of-bounds memory.
- **Measure Before Micro-Tuning:** Profile occupancy, cache hit rates, and stall reasons in Nsight Compute, RenderDoc, RGP, or Metal System Trace before replacing readable shaders with hardware-specific intrinsics.
