---
name: temporal-and-monetary-exactness
description: Audits Instant/UTC/IANA time domains and ISO-4217 minor units. Use when changing clocks, schedules, or money. Skip UI copy edits.
---

# Temporal and Monetary Exactness

Keep clocks and money in the correct domain so DST and rounding cannot corrupt state.

## Steps

1. Classify each clock use as elapsed timeout, historical fact, or future human schedule. Confirm monotonic, UTC, and IANA+local storage respectively.
2. Confirm future recurring events are not pre-converted to UTC. Add DST gap and fold tests for the affected zone.
3. Confirm money uses integer minor units plus an ISO-4217 code. Reject float amounts.
4. Confirm splits conserve the total after remainder allocation. Report `PASS` or `BLOCKED` with the failing invariant.
