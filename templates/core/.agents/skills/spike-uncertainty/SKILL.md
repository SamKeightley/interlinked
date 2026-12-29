---
name: spike-uncertainty
description: Use when tackling multi-step tasks with unproven external APIs, tricky invariants, or unknown performance bounds. Skip when all mechanisms are proven.
---

# Spike Uncertainty (EVPI First)

Order execution by Expected Value of Perfect Information (EVPI) so high-variance technical unknowns fail or prove out before scaffolding boilerplate.

## Ground Rules

- **No Boilerplate Ahead of Risk:** Never write DTOs, CLI flags, config wiring, or mock suites while a critical-path syscall, external API behavior, codec invariant, or latency bound remains unverified.
- **Strict `<50`-Line Probe Ceiling:** Keep the exploratory probe under `<50` lines of isolated test or scratch harness code (`<5%` session token spend).
- **Never Ship Raw Spike Code:** Probes test feasibility; production code still lands via clean tests and repository contracts.

## Steps

1. **Rank Unknowns by Variance x Blast Radius (EVPI):**
   - List candidate uncertainties (OS sandbox FFI behavior, external wire quirk, borrow/typestate constraint, Roofline throughput).
   - Select the single bottleneck whose failure would invalidate the surrounding architecture.
2. **Execute a `<50`-Line Falsifiable Probe:**
   - State the exact quantitative pass/fail predicate upfront (e.g., `round-trip byte parity holds`, `syscall succeeds inside sandbox`, `10^4 items complete < 5ms`).
   - Run the minimal isolated unit test or scratch binary against real inputs (zero handwritten mocks for the unknown boundary).
3. **Branch on Evidence:**
   - **Proven:** Delete throwaway scaffolding, retain the minimal reproducible assertion as a regression test, and build the vertical slice.
   - **Falsified:** Revert the probe cleanly to green, record the ruled-out approach and observed failure evidence in `docs/decisions/TOMBSTONES.md`, and pivot to the next candidate before writing surrounding glue.
