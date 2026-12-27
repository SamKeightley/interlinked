---
name: firmware-audit
description: Audits ISR safety, MMIO barriers, and WCET bounds. Use when changing firmware or bare-metal drivers. Skip host-only apps.
---

# Firmware Audit

Apply `.agents/rules/embedded-and-bare-metal.md`. Measure interrupt, register, and deadline behavior. Pair with `realtime-budget-audit` for host real-time or GPU budgets.

## Skip
Skip host-only applications with no ISR, MMIO, DMA, RTOS task, watchdog, or flash driver.

## Steps
1. **ISR inventory:** List every ISR and its handoff. Keep ISRs `O(1)`: no heap, mutex, blocking call, heavy format/log, or non-reentrant mutation. Pass payloads via lock-free SPSC or atomic notify.
2. **MMIO & DMA:** Access peripherals only through typed `volatile` register APIs. Issue `DMB`/`DSB`/`ISB` (or arch equivalent) around DMA descriptor handoff. Clean/invalidate caches on non-coherent buffers.
3. **Static memory & WCET:** Ban `malloc`/`free` on runtime paths. Bound every loop. Measure WCET against interrupt and task deadlines; record the method and worst observed time.
4. **Stack, MPU, watchdog:** Size stacks from the call graph plus margin; check high-water marks under worst nesting. Service the watchdog only after liveness checks. On boot, read reset/brownout cause and drive actuators to a safe state.
5. **Flash:** Wear-level or double-buffer config pages. Guard calibration with CRC32 + monotonic sequence. Verify image integrity before boot handoff.

## Verdict
Issue **`PASS — Firmware ISR/MMIO/WCET Verified`** with measured WCET and stack evidence. Otherwise **`BLOCKED`** with the unbounded ISR, missing barrier, or missed deadline.
