---
description: High-assurance GPU and shader standards covering deterministic validation (naga, spirv-val, dxc, slangc, nvcc), warp/memory/barrier kill-list, host-shader ABI parity, and differential tests.
---

# GPU & Shader Assurance Standards

## Deterministic Gates (Run Before Semantic Audit)
- **Static Validation & Warnings-as-Errors:** Validate every shader before runtime with `naga` (WGSL), `glslangValidator` + `spirv-val` (GLSL/SPIR-V), `dxc -WX` (HLSL), or `slangc -warnings-as-errors all` (Slang).
- **Register & Spill Inspection:** Compile CUDA/compute kernels with `nvcc --ptxas-options=-v` (or vendor ISA analyzers) and verify zero unintended local-memory (`lmem`) register spills on hot kernels.
- **Validation Layers & Sanitizers:** Execute integration tests under Vulkan Validation Layers, D3D12 Debug Layer, wgpu/WebGPU validation, or `compute-sanitizer` (`memcheck`, `racecheck`, `initcheck`, `synccheck`) requiring `0` errors.

## GPU Execution Kill-List (Forbid in Hot Kernels)
- **Warp/wavefront divergence:** Avoid data-dependent branches or early returns inside inner loops that split warps/wavefronts; prefer predication, branchless math, or warp-uniform control flow.
- **Uncoalesced global memory accesses:** Lay out hot buffers as SoA (or aligned vectorized loads) so contiguous lanes read contiguous cache lines; never stride blindly across wide AoS structs.
- **Shared/LDS bank conflicts:** Pad shared/workgroup memory tiles (e.g., `+1` stride on power-of-two dimensions) to eliminate bank serialization during transposes, scans, and reductions.
- **Register spills killing occupancy:** Bound per-thread register usage and forbid large dynamically indexed thread-local arrays that spill into slow local memory.
- **Missing or divergent barriers:** Pair every cross-lane shared/device memory handoff with explicit barriers (`workgroupBarrier()`, `GroupMemoryBarrierWithGroupSync()`, `__syncthreads()`) placed exclusively in uniform control flow.
- **Host↔shader ABI layout traps:** Enforce `std140`/`std430`/16-byte alignment with explicit named padding fields and compile-time host size/offset assertions; never pack unaligned `vec3` fields in uniform or storage arrays.

## Verification, Differential Testing & Profiling
- **CPU Reference Differential Tests:** Validate every compute kernel against a scalar CPU reference over edge cases (zero dispatches, non-multiple workgroup tails, NaN/Inf, denormals) within documented ULP tolerances.
- **Dispatch Bounds Hygiene:** Guard every kernel entry with explicit `global_id < extent` checks so non-divisible grid dimensions never read or write out-of-bounds memory.
- **Measure Before Micro-Tuning:** Profile occupancy, cache hit rates, and stall reasons in Nsight Compute, RenderDoc, RGP, or Metal System Trace before replacing readable shaders with hardware-specific intrinsics.
