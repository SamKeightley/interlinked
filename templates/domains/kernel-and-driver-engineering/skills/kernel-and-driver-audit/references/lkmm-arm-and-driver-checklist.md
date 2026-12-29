# LKMM, Armv8/v9 Barriers, DMA & Kernel Driver Audit Reference

Use with `kernel-and-driver-audit`.

## 1. Linux Kernel (LKMM) × C11 × AArch64 Lowering Matrix

| Semantic Intent | Linux Kernel Primitive | C11 / C++20 Primitive | AArch64 Lowering | Ordering & Hardware Trap Notes |
| :--- | :--- | :--- | :--- | :--- |
| Non-tearing single-copy access | `READ_ONCE(x)` / `WRITE_ONCE(x, v)` | `load/store(relaxed)` | Aligned `LDR` / `STR` | Stops compiler reload/fusing/tearing; **zero** cross-address CPU ordering. |
| Subscribe / Acquire load | `smp_load_acquire(&x)` | `load(acquire)` | `LDAR` (v8.0) / `LDAPR` (`FEAT_RCPC`) | Po-later R/W stay after load. **Trap:** `LDAPR` (`RCpc`) can float ahead of an earlier `STLR`! |
| Publish / Release store | `smp_store_release(&x, v)` | `store(release)` | `STLR` | Po-earlier R/W complete before store. **Trap:** Po-later `LDR` or `LDAPR` can float ahead of `STLR`! |
| `Store -> Load` / `seq_cst` | `smp_store_mb(x, v)` / `WRITE_ONCE` + `smp_mb()` | `store(seq_cst)` + `load(seq_cst)` | `STLR` + `LDAR`, or `DMB ISH` | `STLR ->po LDAR` is ordered (`RCsc`); `STLR ->po LDR/LDAPR` requires `DMB ISH` (`smp_mb()`). |
| SMP Read / Write / Full fence | `smp_rmb()` / `smp_wmb()` / `smp_mb()` | `atomic_thread_fence` (`acquire` / `release`* / `seq_cst`) | `DMB ISHLD` / `DMB ISHST` / `DMB ISH` | `smp_wmb()` (`DMB ISHST`) orders **Store->Store only** (C11 `fence(release)` also orders `Load->Store`). |
| Coherent DMA $\leftrightarrow$ CPU | `dma_rmb()` / `dma_wmb()` / `dma_mb()` | — | `DMB OSHLD` / `DMB OSHST` / `DMB OSH` | Orders Outer-Shareable bus masters before `writel_relaxed()` MMIO doorbell. |
| Physical completion / sleep | `rmb()` / `wmb()` / `mb()` | — | `DSB LD` / `DSB ST` / `DSB SY` | Stalls until bus/cache/`TLBI` ops physically finish (mandatory before `WFI`/`WFE`). |
| Spectre-v1 bounds mask | `array_index_nospec(i, sz)` | — | `CMP` + `SBC` + `CSDB` + `AND` | `CSDB` blocks data-value speculation (does *not* block branch speculation; avoid branches!). |
| Trust-boundary speculation stop | `spec_bar()` | — | `SB` (or `DSB NSH; ISB`) | Halts all instruction speculation across `EL0`–`EL3` / `ERET` / `SMC` boundaries. |

## 2. High-Severity Hardware & Kernel Bug Checklist

- [ ] **No `IS_ERR_OR_NULL` fake-success:** Optional subsystems returning `NULL` when absent use `if (IS_ERR(p)) return PTR_ERR(p);` (or `PTR_ERR(p) ?: -ENODEV` when `NULL` is fatal).
- [ ] **Strict LIFO unwind:** Each allocation/mapping step `k` jumps to `err_k` unwinding `k-1 .. 0`; `kfree()` / `iounmap()` is never called on `ERR_PTR(...)` or uninitialized locals.
- [ ] **No broken address dependencies:** `rcu_dereference(gp)` pointers are never compared against a known singleton address before dereferencing (`if (p == &global_obj) use(p->f)` lets the compiler substitute `global_obj.f`, breaking hardware `addr` ordering on Arm/Power), nor read across system-register reads (`MRS CNTVCT_EL0`) without dependency/ISB enforcement.
- [ ] **LSE `WZR`/`XZR` & `.rodata` 128-bit traps:** No inline/generated AArch64 LSE `LD*A*`/`SWPA*` instruction discards its result into `WZR`/`XZR` (architecturally aliases to `ST*`, dropping Acquire semantics!). No `const _Atomic __int128` resides in read-only `.rodata` (`LDXP`/`CASP` RMW faults on read without `FEAT_LSE2`).
- [ ] **SPSC / `io_uring` `SQPOLL` 4-barrier ring contract:** Producer executes `smp_load_acquire(&head)` -> write descriptor -> `smp_store_release(&tail)` -> **`smp_mb()`** -> read `READ_ONCE(flags) & NEED_WAKEUP`; consumer executes `smp_load_acquire(&tail)` -> read descriptor -> `smp_store_release(&head)`.
- [ ] **DMA buffer & cacheline safety:** Buffers come from `kmalloc`/pages/`dma_alloc_coherent` (never stack or `vmalloc`); `DMA_FROM_DEVICE` fields never share an `ARCH_DMA_MINALIGN` cacheline with locks/counters; `dma_mapping_error(dev, addr)` is checked after every `dma_map_*`.
- [ ] **eBPF verifier invariants:** Scalar bounds stay synced across `wN`/`rN` (`idx &= MASK` immediately before pointer add); `data`/`data_end` reload after `bpf_xdp_adjust_*` / `bpf_skb_pull_data`; every `KF_ACQUIRE` `kfunc` reaches `KF_RELEASE` on all branches.
- [ ] **Sacred `uapi` extensibility:** Structs in `include/uapi/` use explicit `__u8`/`__u16`/`__u32`/`__u64`/`__aligned_u64` types (no raw `long` or pointers), explicit zero-verified padding (`if (req.pad) return -EINVAL;`), and strict flag validation (`if (flags & ~VALID_MASK) return -EINVAL;`).

## 3. Deterministic Verification Commands

```bash
# Formal LKMM / AArch64 litmus memory-model check (0 "Sometimes" witnesses allowed on forbidden states)
herd7 -conf tools/memory-model/linux-kernel.cfg protocol.litmus

# Kernel static analysis: Sparse (__user/__iomem/__rcu/__bitwise), Smatch, and Coccinelle
make C=2 CF="-D__CHECK_ENDIAN__" M=drivers/subsys/
make coccicheck MODE=report M=drivers/subsys/

# eBPF verifier register-state proof check
bpftool prog loadall bpf_prog.o /sys/fs/bpf/verify_tmp -d

# Recommended test-kernel Kconfig sanitizer matrix
# CONFIG_PROVE_LOCKING=y CONFIG_PROVE_RCU=y CONFIG_KCSAN=y CONFIG_KASAN=y
# CONFIG_UBSAN=y CONFIG_KFENCE=y CONFIG_DEBUG_KMEMLEAK=y CONFIG_DMA_API_DEBUG=y
```
