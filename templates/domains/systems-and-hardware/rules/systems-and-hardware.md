---
description: Real-time, GPU, DSP, embedded, and FFI standards covering zero-alloc hot paths, Acton data-oriented layout, mechanical sympathy, Roofline classification, hard budgets, HAL quarantine, and ABI parity.
---

# Real-Time Systems, Hardware & Low-Level Standards

- **Skip:** Non-hot UI copy, docs, or tooling diffs that do not touch frame/audio/packet loops, allocators, SIMD/GPU, FFI, or ABI layouts. Realtime budgets still apply to any change that can run on those paths.
- **Zero steady-state allocations:** Stack/inline first → pre-allocated arenas/pools → heap only for long-lived variable objects. No heap, unbounded locks, or blocking I/O on frame, audio, packet, or ISR/driver hot paths.
- **Data-oriented layout (Acton):** Transform data; do not model hot loops as pointer-chasing object graphs. Prefer Struct-of-Arrays, generational `u32` handles, and sequential iteration over the fields the loop actually reads. Decidable check: a hot loop that follows more than one pointer per entity, or allocates per entity, fails DOD.
- **Mechanical sympathy, proof-guided SIMD & Tuned-Kernel Parity Triad:** Lay hot sequential data on 64-byte cache lines; split hot/cold fields; pad contended atomics/slots to **128 bytes**. Frame hot loops (`while pos + W <= data.len()`, or SVE/SVE2 `svwhilelt` zero-tail predication remembering `FFR` is caller-saved) so compilers elide bounds checks without `unsafe`. Every hand-tuned SIMD/bit-parallel kernel must satisfy the **Tuned-Kernel Parity Triad**: (1) named technique, (2) simple scalar reference oracle, and (3) differential/property test run **immediately** after every edit. Never compile shared libraries with `-ffast-math`/`-Ofast` (`crtfastmath.o` poisons process-wide `FPCR.FZ` subnormals for all userspace callers).
- **Roofline before optimizing:** Classify each hotspot as **compute-bound** or **bandwidth-bound** using measured arithmetic intensity (flops or useful ops per byte moved) against the machine ridge point. Bandwidth-bound work needs fewer bytes / better locality; compute-bound work needs fewer instructions / SIMD. Do not SIMD a bandwidth-bound loop that still streams poorly.
- **Hard quantitative budgets:** Measure binary/flash, peak RAM, CPU tick (`µs`), GPU/DSP frame (`ms`), and cache/memory traffic Before vs. After on any hot-path change. A change that misses a declared budget is blocked.
- **CoW reuse, off-thread drops, append-only frame buffers.**
- **`unsafe` / FFI / HAL quarantine:** Safe high-level code; audited HAL modules with `// SAFETY:` proofs. Defer re-entrant OS callbacks; validate FFI pointers and lifetimes.
- **ABI parity:** `#[repr(C)]` plus compile-time `size_of` / `offset_of` on every CPU↔GPU, FFI, DMA, or MMIO struct.
- **Deterministic simulation & sanitizers:** Fixed-timestep updates vs. variable presentation; no unsorted hash iteration in deterministic loops; fuel/memory caps on plugin VMs. Validation layers, Miri, ASan/UBSan/TSan are mandatory gates.

## Kill-List
- Per-entity heap allocation or pointer chasing on a declared hot path.
- Optimizing without a Roofline classification and Before/After budget numbers.
- Shipping validation-layer or sanitizer warnings.
