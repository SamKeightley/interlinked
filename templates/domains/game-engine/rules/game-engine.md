---
description: Real-time game engine and GPU rendering standards covering zero steady-state frame allocations, quantitative binary/CPU/GPU budgets, fixed-timestep and rollback determinism, GPU HAL/shader ABI quarantine, and scripting VM sandboxing.
---

# Game Engine & Real-Time Rendering Standards

- **Zero steady-state heap allocations in hot loops:** Never allocate (`Vec` growth, `String`, `Box`, `format!`) inside `fixed_update`, ECS iteration, physics, AI pathing, audio DSP, or `FrameGraph` execution. Use pre-allocated arenas, slab pools, frame bump allocators, Struct-of-Arrays (SoA) storage, and generational handles (`Entity`, `Handle<T>`).
- **Hard quantitative budgets:** Treat release binary size ceilings, CPU frame overhead (`µs`), render-graph compile time, and per-tier GPU frame times (`ms`) as non-negotiable engineering budgets—measure before and after any subsystem change.
- **Fixed-timestep & rollback determinism:** Separate deterministic fixed-timestep simulation (`fixed_update(dt)`) cleanly from variable-rate rendering/interpolation. Forbid unsorted hash-map iteration in simulation logic, preserve deterministic entity/system ordering, and verify full state snapshot/rollback parity.
- **Strict GPU HAL & `unsafe` quarantine:** Keep `#![forbid(unsafe_code)]` across high-level engine crates; isolate Vulkan/DX12/Metal/OS FFI strictly inside thin audited HAL crates with explicit `// SAFETY:` proofs, resource lifetime/barrier tracking, and graphics validation layers enabled during testing.
- **Host-to-shader ABI parity:** Enforce `#[repr(C)]` and compile-time size/offset assertions (`const _: () = assert!(size_of::<T>() == ...)` / `offset_of!`) for every uniform, push-constant, and storage buffer shared between CPU structs and `.slang`/WGSL/HLSL/GLSL shaders.
- **Embedded scripting VM sandboxing:** Bound instruction fuel/steps, heap memory caps, and host-API capabilities on embedded scripting runtimes (Luau, C#, WASM) so untrusted scripts cannot freeze or escape the engine.
