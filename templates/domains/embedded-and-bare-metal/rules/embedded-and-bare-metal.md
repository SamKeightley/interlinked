---
description: Embedded firmware and bare-metal standards covering ISR reentrancy, volatile MMIO and DMA barriers, static allocation and WCET budgets, stack/MPU guards, watchdog/brownout recovery, and flash endurance.
---

# Embedded & Bare-Metal Standards

- **ISR safety, reentrancy & lock-free handoff:** Keep interrupt service routines minimal and strictly `O(1)`—forbid heap allocations, mutexes/blocking calls, heavy formatting/logging, and non-reentrant state mutation inside ISRs; hand off payloads to the main loop or RTOS tasks via lock-free SPSC ring buffers or atomic notifications.
- **MMIO `volatile` registers & memory/DMA barriers:** Perform every memory-mapped peripheral access through typed `volatile` register APIs (never plain dereferences the compiler can elide or reorder), issue explicit hardware barriers (`DMB`/`DSB`/`ISB` or architecture equivalents) around DMA descriptor handoffs, and clean/invalidate caches on non-coherent DMA buffers.
- **Static allocation & Worst-Case Execution Time (WCET):** Eliminate dynamic heap allocation (`malloc`/`free`) in firmware runtime paths (use static pools and fixed compile-time capacities); prove upper bounds on every loop and measure WCET against hard interrupt and RTOS task deadlines.
- **Stack high-watermark & MPU guard checks:** Size every ISR and task stack from static call-graph analysis plus safety margin, enable hardware MPU/stack-guard regions where available, and verify peak stack high-watermarks under worst-case nesting.
- **Watchdog, brownout & fail-safe power recovery:** Service hardware watchdogs only after genuine subsystem liveness checks (never unconditionally inside a periodic timer ISR), inspect reset/brownout cause registers on startup, and ensure GPIO/actuator outputs boot into a hardware-enforced safe state.
- **Flash wear-leveling & CRC-protected calibration:** Respect NOR/NAND erase-block endurance via wear-leveling or double-buffered atomic page swaps, guard calibration and configuration sectors with CRC32 + monotonic sequence numbers, and verify firmware image integrity before boot handoff.
