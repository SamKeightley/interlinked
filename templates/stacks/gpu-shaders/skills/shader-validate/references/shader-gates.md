# Shader Validation Gates

Use with `shader-validate`. Commands match `templates/stacks/gpu-shaders/pack.json` `recommendedCommands`.

## Static validation

| Language | Gate |
| :--- | :--- |
| WGSL | `naga <shader.wgsl>` |
| GLSL | `glslangValidator -V <shader.glsl>` then `spirv-val <shader.spv>` |
| SPIR-V | `spirv-val <shader.spv>` |
| HLSL | `dxc -T <profile> -E <entry> -WX <shader.hlsl>` |
| Slang | `slangc -warnings-as-errors all -target spirv <shader.slang> -o <out.spv>` then `spirv-val` |
| CUDA | `nvcc --ptxas-options=-v -Xcompiler -Wall,-Werror <kernel.cu>` |

- [ ] Every changed shader passes its gate with zero warnings.
- [ ] SPIR-V outputs pass `spirv-val` after compile.

## Host ABI

- [ ] Uniform and storage layouts use `std140`/`std430` or the API's documented packing.
- [ ] 16-byte alignment holds; `vec3` in arrays is padded.
- [ ] Host structs carry named padding fields.
- [ ] Compile-time `size_of` / `offset_of` asserts match the shader layout.

## Kernel kill-list

- [ ] Inner loops avoid data-dependent branches that split warps; prefer predication.
- [ ] Hot buffers are SoA or vectorized so lanes read contiguous addresses.
- [ ] Shared/workgroup tiles pad power-of-two strides to avoid bank conflicts.
- [ ] Hot kernels show zero unintended local-memory spills.
- [ ] Cross-lane handoff uses barriers in uniform control flow.
- [ ] Every entry guards `global_id < extent` for non-divisible grids.

## Runtime and differential

- [ ] Integration tests run under Vulkan Validation Layers, D3D12 Debug Layer, wgpu validation, or `compute-sanitizer` with 0 errors.
- [ ] Compute kernels match a scalar CPU reference within documented ULP tolerances.
- [ ] Edge cases include zero dispatch, non-multiple workgroup tails, NaN/Inf, and denormals.
- [ ] Occupancy or stall claims cite Nsight, RenderDoc, RGP, or Metal System Trace.
