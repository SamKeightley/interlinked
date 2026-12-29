---
name: sandbox-and-vmm-audit
description: "Audits guest-RAM single-fetch, VirtIO rings, Stage-2/EPT TLB shootdowns, and container/OS sandboxes. Use on VMM, VirtIO, or sandbox diffs. Skip apps."
---

# Hypervisor, VirtIO, MicroVM & OS Sandbox Escape Audit

Verify hostile guest-RAM single-fetch discipline, VirtIO ring bounds and memory barriers, Stage-2/EPT/NPT TLB shootdown ordering, VFIO/snapshot safety, and OS container/process sandbox confinement against `.agents/rules/virtualization-and-sandboxing.md`.

## Skip
Skip standard unprivileged application logic, UI, or CRUD services that do not implement VMM/hypervisor loops, VirtIO/emulated devices, guest memory mappings, container runtimes, or OS process sandboxes (`seccomp`/Landlock/namespaces/AppContainer/Job Objects/Seatbelt).

## Ground Rules
- **Assume Concurrent Hostile Guest / Sandboxed Threads:** Every shared guest page, VirtIO descriptor ring, snapshot blob, and `CLONE_VM` syscall argument buffer is actively raced by an adversary aiming for host RCE or container breakout.
- **Quote-First & Zero-Findings Permission:** Cite exact `file:line` reachability from guest/sandboxed input to host memory or syscall execution; issue `PASS` directly when all confinement and barrier invariants hold.

## Audit Steps

1. **Guest-RAM Single-Fetch, MMIO Disjointness & VirtIO Ring Barriers:**
   - Flag any `&T`/`&[u8]` borrow directly into guest RAM or double-fetched descriptor field; require volatile/atomic single-fetch of `(addr, len, flags, next)` into host stack locals followed by checked `GPA -> HVA` bounds translation that **rejects emulated MMIO/PIO/BAR overlaps**.
   - Confirm chained/indirect descriptor loops terminate at `steps <= queue_size` (no nested indirects), honor `VIRTIO_DESC_F_WRITE`, and pair `avail.idx` / `used.idx` / `EVENT_IDX` accesses with `smp_rmb()`, `smp_wmb()`, and `smp_mb()`.
2. **Stage-2/EPT Shootdowns, CPUID/MSRs, VFIO & Snapshot Restore:**
   - Trace guest page unmap/balloon/madvise paths: block any host page free/unpin occurring *before* Stage-2 PTE clear + barrier + remote vCPU `INVEPT` / `INVLPGA` / `TLBI IPAS2E1IS` completion.
   - Verify `CPUID`/MSR allowlist masking, IOMMU DMA + interrupt remapping on `vfio-pci` groups, and untrusted bounds validation on every deserialized snapshot/migration state field (`idx < queue_size`, enum tags, allocation caps).
3. **Container & OS Process Sandbox Lockdown:**
   - Block any `seccomp-bpf` filter attempting pointer inspection or missing `seccomp_data.arch` verification, any bare `chroot()` without `pivot_root` + `umount2(MNT_DETACH)`, and any host-side rootfs open lacking `openat2` `RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS`.
   - Confirm `close_range` FD scrubbing, `setsid()` `TIOCSTI` isolation, `PR_SET_NO_NEW_PRIVS`, capability/group drop, and `cgroup v2` / Windows AppContainer + `KILL_ON_JOB_CLOSE` / macOS `(deny default)` Seatbelt enforcement.
4. **Run Deterministic Escape & Fuzz Gates:**
   - Execute cyclic/MMIO-overlapping VirtIO ring fuzzers, concurrent vCPU unmap-vs-DMA stress tests, and sandbox breakout regression suites (`chroot("..")`, `/proc/self/fd` symlink races, leaked FDs, `x32` syscall numbers, fork-bomb/OOM quota probes).

## Verdict
Issue **`PASS — VMM & Sandbox Isolation Verified`** with Quote-First escape-test evidence, or **`BLOCKED`** citing the exact TOCTOU double-fetch, DMA-to-MMIO re-entrancy, stale Stage-2 TLB window, or sandbox breakout vector (`file:line`).
