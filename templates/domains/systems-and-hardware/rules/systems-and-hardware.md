---
description: Universal standards for real-time software, GPU/graphics/compute, audio DSP, game engines, embedded firmware, OS drivers, and low-level FFI/unsafe code—enforcing zero-alloc hot paths, hard budgets, HAL quarantine, and ABI parity.
---

# Real-Time Systems, Hardware & Low-Level Standards

- **Zero steady-state allocations & blocking in real-time paths:** Never allocate on the heap, acquire unbounded locks, or invoke blocking I/O inside real-time hot paths (frame loops, audio DSP callbacks, packet loops, interrupt/driver handlers). Use pre-allocated arenas, ring buffers, slab pools, Struct-of-Arrays (SoA) layouts, and generational handles.
- **Hard quantitative resource budgets:** Enforce explicit measured budgets for binary/flash footprint, peak RAM, CPU tick overhead (`µs`), GPU/DSP frame time (`ms`), and cache/memory traffic—measure Before vs. After on any hot-path change.
- **Strict `unsafe` / FFI / HAL quarantine:** Keep high-level logic in safe code (`#![forbid(unsafe_code)]` where supported); isolate OS, driver, SIMD, and GPU API FFI (Vulkan/DX12/Metal/wgpu/CUDA/C ABI) inside minimal audited HAL modules where every `unsafe` block carries an explicit `// SAFETY:` proof and resource lifetimes/barriers are strictly validated.
- **Compile-time ABI & memory-layout parity:** Enforce explicit `#[repr(C)]` / alignment layouts and compile-time `size_of` / `offset_of` assertions on every struct shared across CPU↔GPU shaders, host↔FFI C interfaces, DMA buffers, or memory-mapped hardware registers.
- **Deterministic simulation & sandboxed extensions:** Decouple fixed-timestep deterministic state updates from variable-rate presentation/output; forbid unsorted hash iteration in deterministic loops; enforce instruction fuel, memory caps, and audited host bindings on embedded script/plugin VMs.
- **Hardware & sanitizer verification:** Run platform validation layers (Vulkan/D3D12/Metal validation, Miri, ASan/UBSan/TSan, hardware-in-the-loop tests) as mandatory gates—never ship warnings or validation errors.
