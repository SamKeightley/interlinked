---
name: doom-loop-breaker
description: Use when three or more consecutive attempts fail on the same test or gate, or edits oscillate without progress. Skip when first-pass tests progress cleanly.
---

# Doom-Loop Breaker

Halt ungrounded retry drift after `>= 3` consecutive gate/test strikes or `S_t == S_{t-2}` edit oscillation, restore a clean baseline, and bisect root causes deterministically.

## Ground Rules

- **Shannon DPI Stop Law:** Re-running or guessing without fresh external observation (`I(E; Obs | H) > 0`) cannot increase truth warrant and compounds collateral damage.
- **Production Lock on Strike 3:** Freeze `src/**` / `crates/**` edits immediately on Strike 3 until unverified band-aids are reverted and the bisection table below is completed.
- **Immutable Test Integrity:** Never weaken, delete, or `#[ignore]` a failing test assertion to escape a loop.

## Steps

1. **Revert Speculative Band-Aids:**
   - Diff against the last verified green state and strip accumulated symptom patches back to a minimal clean reproducer.
   - Inspect `docs/decisions/TOMBSTONES.md` to confirm the attempted fix is not a known dead end.
2. **Emit the 3-Strike Kalman Hypothesis Bisection Table:**

| Strike | Falsified Hypothesis | Discriminating Probe (`Obs`) | Remaining Suspect Domain |
| - | - | - | - |
| `1..3` | Exact assumption disproved by error digest | File/line read, `ddmin` slice, or state dump | Narrowed half-space of live root causes |

3. **Minimize via Delta Debugging (`ddmin`):**
   - Shrink the failing input or call path by binary partition (`O(log N)` steps) to a 1-minimal counterexample and verify suspect callers with `interlinked impact --target . --files <csv>`.
4. **Clean-Room Escalation at Strike 5:**
   - If `>= 5` total attempts fail, stop editing, write the reproducer and falsified table to `.agents/handoff.md`, and escalate to the user or a fresh clean-room verifier context.
