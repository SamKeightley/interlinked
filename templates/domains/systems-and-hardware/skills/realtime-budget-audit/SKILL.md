---
name: realtime-budget-audit
description: Use on real-time, GPU, DSP, or FFI code to audit zero-alloc paths, Roofline budgets, HAL safety, and ABI. Skip non-hot copy edits.
---

# Real-Time Budget & Hardware Safety Audit

Verify that low-level and real-time changes meet latency, footprint, ABI, and safety guarantees using measured data.

## Skip
Skip when the diff is non-hot UI copy, docs, or tooling and cannot run on frame, audio, packet, ISR, GPU, or FFI paths.

## Ground Rules
- **Measure, Never Estimate:** Every latency, allocation, and binary/RAM claim cites observed benchmark, profiler, or harness output.
- **Zero-Findings Permission:** If budgets, ABI assertions, validation layers, and determinism checks pass, issue **`PASS — Within Hardware & Real-Time Budgets`**.

## Checks
1. **Hot-Path Allocation & DOD:** Allocation-counting benches on real-time callbacks confirm **`0` steady-state heap allocations** and zero blocking syscalls/locks. Hot loops iterate SoA/contiguous fields; pointer-chasing object graphs on the hot path fail.
2. **Mechanical Sympathy & Roofline:** Confirm cache-line/SoA layout and 128-byte padding on contended atomics. Classify each hotspot compute-bound vs bandwidth-bound from measured ops/byte; reject SIMD-only "fixes" on bandwidth-bound streams that still miss locality.
3. **Quantitative Budgets:** Measure binary/flash, peak RAM, CPU `µs`, GPU/DSP `ms` (when hardware exists). Report **Before vs. After**. Size breaches: profile contributors (`cargo bloat`, `nm --size-sort`) before invasive rewrites.
4. **`unsafe`, FFI & ABI:** `#![forbid(unsafe_code)]` on non-HAL modules; every HAL `unsafe` has a `// SAFETY:` proof; `size_of`/`offset_of` assertions hold; sanitizers/validation layers report **0 errors**.
5. **Determinism:** Identical seed + inputs → identical state; plugin VMs enforce fuel/memory caps.

## Kill-List
- Unmeasured budget claims, per-entity hot-path allocs, or Roofline-blind SIMD work.
- Validation/sanitizer warnings treated as acceptable.

## Verdict
Report concrete measurements and issue **`PASS`** or **`BLOCKED`**.
