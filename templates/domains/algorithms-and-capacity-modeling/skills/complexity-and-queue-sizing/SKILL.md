---
name: complexity-and-queue-sizing
description: Use when sizing queues, caches, batch pipelines, or attacker-controlled collection loops. Skip when iterating fixed tiny arrays with no I/O waits.
---

# Asymptotic Complexity and Queue Capacity Modeling

Prevent algorithmic DoS cliffs and tail-latency collapse using amortized bounds, RUM access physics, Little's Law, and Kingman's queue knee.

## Ground Rules

- **Adversarial `N` Bounds:** Prove worst-case (or seeded high-probability) `O(N log N)` ceilings on all untrusted input collections; forbid nested linear scans, quadratic string building, backtracking regexes, and unseeded hash maps on external keys.
- **Little's Law & Kingman Knee (`rho <= 0.80`):** Size bounded queues from `L = lambda * W`. Because mean queue wait explodes as `(rho / (1 - rho)) * ((ca^2 + cs^2) / 2)`, cap steady-state worker utilization at `rho <= 0.80` and pair every queue with explicit load shedding or backpressure.
- **Small-`N` Hardware Sympathy:** Use flat contiguous `Vec` / SoA scans for `N <= 32` before introducing pointer-heavy trees or hash tables; tune larger storage via the Read-Update-Memory (RUM) triangle.

## Verification Checklist

1. **Bounded Channels & Retries:** Replace every unbounded channel with a finite capacity bound, deadline-aware LIFO/CoDel drop or `429` backpressure, and full-jitter token-budgeted retries.
2. **Empirical Scaling Ratio Test:** Measure execution cost at `N = 10^2, 10^3, 10^4` and assert observed growth stays within `< 1.5x` of the theoretical asymptotic curve.
