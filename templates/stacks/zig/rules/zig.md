---
description: High-assurance Zig standards covering zig build test and fmt gates, explicit allocator injection, errdefer leak safety, deterministic OOM tests, checked conversions, and comptime layout checks.
---

# Zig Assurance Standards

## Deterministic Gates (Run Immediately After Every Edit — Never Break Userspace)
- **Immediate Post-Edit & ABI Non-Regression Gate:** Run `zig test <edited_file.zig>` **immediately** after every code edit before stacking further changes, and test affected downstream callers, CLI outputs, and `extern struct` / `export fn` C-ABI contracts so userspace consumers never break.
- **Build & Test Safety Matrix:** Run `zig build test` in both `Debug` and `ReleaseSafe` modes so integer overflow, slice bounds, null dereference, pointer alignment, and active-union-tag checks execute against optimized codegen.
- **Formatting:** Enforce `zig fmt --check .` across all `.zig` and `.zon` files with zero drift.
- **Allocator Leak Detection:** Run unit tests with `std.testing.allocator` (fails automatically on leaks or double-frees) and verify integration workloads with `DebugAllocator` / `GeneralPurposeAllocator`.

## Zig Kill-List (Forbid in Production Paths)
- **Hidden global allocators:** Inject `allocator: std.mem.Allocator` explicitly into every allocating API and data structure; never hide global mutable allocator state inside library modules.
- **Leaky error paths:** Pair every multi-step allocation or handle acquisition with `errdefer` cleanup so partial initialization never leaks on error return; use `defer` for deterministic scope-exit release.
- **Unchecked numeric casts:** Never apply `@intCast` or `@truncate` directly to untrusted or runtime-derived lengths/indices without explicit bounds guards (`std.math.cast`); use checked arithmetic (`std.math.add`/`mul`) on external sizes.
- **Raw pointer arithmetic over slices:** Prefer bounded slices (`[]T`, `[]const T`) and sentinel-terminated slices (`[:0]const u8`) over raw `[*]T` pointer arithmetic and `@ptrCast`/`@alignCast`; document alignment and lifetime invariants at C FFI boundaries.
- **Silent error & undefined traps:** Never suppress fallible I/O or external input errors with `catch unreachable`, and never leave buffers `undefined` across branches that can read uninitialized bytes.

## Verification, Comptime Fitness Functions & Efficiency
- **Deterministic OOM Testing:** Exercise fallible allocation paths with `std.testing.checkAllAllocationFailures` to prove every `errdefer` path stays leak-free and state-consistent under arbitrary allocation failures.
- **Comptime ABI, Linker Retention & Float Discipline:** Lock binary formats, `packed struct` bitfields, and C `extern struct`s (never normal auto-layout `struct`!) across FFI with `comptime { std.debug.assert(@sizeOf(T) == N); std.debug.assert(@offsetOf(T, "field") == K); }`, verify `export` / custom linker sections survive `--gc-sections` (`KEEP`), avoid `@setFloatMode(.optimized)` in shared libraries where NaN/subnormal contracts matter, and audit inline `asm` for `volatile`, `"memory"`, `"cc"`, and `"=&r"` earlyclobbers.
- **Allocator & Optimization Discipline:** Use `ArenaAllocator` or `FixedBufferAllocator` for bounded request lifetimes, and benchmark before dropping runtime safety checks from `ReleaseSafe` to `ReleaseFast`.
