---
name: zig-alloc-and-abi-audit
description: "Audits Zig explicit allocator lifecycles, errdefer cleanup, sentinel/slice bounds, and C ABI layout. Use on Zig diffs. Skip doc-only edits."
---

# Audit Zig Allocator Lifecycles, Safety Bounds, and C ABI

Run a Quote-First allocator, `errdefer`, numeric-cast, and ABI layout audit aligned with `.agents/rules/zig.md`.

## Ground Rules

- **Quote-First Ownership Proof:** Cite exact `file:line` sites for every `Allocator` call, `defer`/`errdefer`, numeric cast, pointer cast, and `extern`/`packed` type.
- **Dual-Mode Execution:** Tests must pass in both `Debug` and `-Doptimize=ReleaseSafe` under `std.testing.allocator`.
- **Zero Silent Traps on Untrusted Data:** Never turn fallible external input or allocation failures into `catch unreachable` UB.

## Steps

1. **Explicit Allocators & `errdefer` Rollback:** Quote every allocation and resource acquisition. Require explicit `allocator: std.mem.Allocator` parameters (zero hidden global allocators) and reverse-order `errdefer` cleanup on multi-step initialization so partial failures never leak.
2. **Slices, Sentinels & C-ABI Layout:** Prefer bounded slices (`[]T`, `[]const T`) and sentinel slices (`[:0]const u8`) over raw `[*]T` pointer arithmetic or `@ptrCast`/`@alignCast`. Require `extern struct` and `export fn` across C FFI (never auto-layout `struct`) locked by `comptime` `@sizeOf`/`@offsetOf` assertions.
3. **Checked Casts & Comptime Bounds:** Guard every runtime `@intCast` and `@truncate` with `std.math.cast` or dominating bounds checks, compute external buffer sizes via `std.math.add`/`mul`, bound comptime loops/branch quotas explicitly, and reject `catch unreachable` on fallible paths.
4. **Deterministic OOM & `undefined` Hygiene:** Exercise allocating functions under `std.testing.checkAllAllocationFailures(std.testing.allocator, ...)` and verify `undefined` stack/heap buffers cannot be read along short-read or early-error branches.
5. **Mechanical Gates & Verdict:** Run `zig fmt --check .`, `zig build test`, and `zig build test -Doptimize=ReleaseSafe`. Report `PASS` or `BLOCKED` with quoted `file:line` evidence and command outputs.
