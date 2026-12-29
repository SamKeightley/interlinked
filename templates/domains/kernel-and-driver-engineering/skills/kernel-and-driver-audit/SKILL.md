---
name: kernel-and-driver-audit
description: Audits kernel, driver, DMA, RCU/LKMM, Arm barrier, eBPF, and uapi changes for safety and ABI permanence. Use on OS/driver code. Skip user-space CRUD.
---

# OS Kernel, Driver, eBPF & Hardware Barrier Audit

Verify execution-context safety, address-space provenance, weak-memory ordering, DMA coherency, LIFO error unwinding, eBPF verifier soundness, and `uapi` permanence against `.agents/rules/kernel-and-driver-engineering.md`.

Read [references/lkmm-arm-and-driver-checklist.md](references/lkmm-arm-and-driver-checklist.md) for the LKMM × C11 × AArch64 barrier lowering matrix, `herd7` litmus workflow, and sanitizer gates.

## Skip
Skip pure user-space business/CRUD/UI code with no kernel module, driver, MMIO/DMA, lockless ring, eBPF program, Arm exception-level transition, or `uapi`/syscall boundary.

## Ground Rules
- **Immediate Post-Edit Testing ("Never Break Userspace"):** Immediately build and execute the affected `kselftest` / userspace syscall-`ioctl` harness / driver test after **every** code change—never batch untested edits across kernel-userspace boundaries. Existing compiled userspace binaries, `uapi` layouts, `errno` contracts, and `sysfs`/`procfs`/netlink outputs must remain 100% backward-compatible.

## Audit Steps

1. **Context, Locking & Lifetime Invariants:**
   - Trace every modified function's callers across process, softirq, hardirq, and `rcu_read_lock()` contexts. Block any sleeping allocator (`GFP_KERNEL`), `mutex`, or page-faulting `copy_from_user` reachable from atomic/RCU context, and require `spin_lock_irqsave()` on IRQ-shared locks.
   - Confirm RCU readers never leak `rcu_dereference()` pointers past `rcu_read_unlock()` without `refcount_inc_not_zero_acquire()`, and object lifetimes use saturating `refcount_t` (not `atomic_t`).
2. **Sparse Address Spaces, TOCTOU & LIFO `ERR_PTR` Unwinds:**
   - Verify `__user` inputs are copied once (`copy_from_user`), validated on the kernel copy, and never double-fetched.
   - Walk every error exit in `probe`/init/ioctl functions: confirm strict reverse-order `goto err_<step>` unwinding, zero `kfree(ERR_PTR(...))` paths, and zero `IS_ERR_OR_NULL(opt)` -> `PTR_ERR(NULL) == 0` fake-success bugs.
3. **Weak-Memory Ordering, Hardware Barriers & DMA Coherency:**
   - Check lockless shared state for `READ_ONCE`/`WRITE_ONCE`, proper `smp_load_acquire`/`smp_store_release`, and explicit `smp_mb()` (`DMB ISH`) on `Store -> Load` wakeup rings (`io_uring`/Dekker).
   - On Arm64/Armv8-M paths, verify `DMB` vs. `DSB` vs. `ISB` selection (`MSR`/`TLBI -> DSB -> ISB`), pure register-only LL/SC windows, non-`XZR` destinations on LSE acquire atomics, `CSDB`/`SB` speculation guards, DMA-able allocations (`kmalloc`/`dma_alloc_coherent`), `ARCH_DMA_MINALIGN` isolation on `DMA_FROM_DEVICE` buffers, and `dma_wmb()` before relaxed MMIO doorbells.
4. **eBPF & `uapi` Permanence:**
   - On eBPF diffs: verify `u32`/`u64` bounds clamping before map/packet pointer math, `data`/`data_end` reloads after packet helpers, and balanced `KF_ACQUIRE`/`KF_RELEASE` paths.
   - On `uapi`/syscall/`ioctl` diffs: confirm backward binary compatibility, explicit 64-bit-aligned struct padding checked for `== 0`, and `flags & ~KNOWN_FLAGS` returning `-EINVAL`.
5. **Run Deterministic Gates:**
   - Execute applicable static/dynamic gates (`make C=2 CF="-D__CHECK_ENDIAN__"`, `smatch`, `coccicheck`, `herd7` `.litmus` model check, `bpftool prog loadall` / `veristat`, or kernel test boot under `lockdep` + `KASAN`/`HW_TAGS` + `KCSAN` + `UBSAN` + `CONFIG_DMA_API_DEBUG`).

## Verdict
Issue **`PASS — Kernel/Driver/Hardware Invariants Verified`** with executed tool outputs and checked contexts, or **`BLOCKED`** citing the exact race, barrier mismatch, unwind leak, DMA hazard, or `uapi` break (`file:line`).
