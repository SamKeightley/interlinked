---
name: rollout-and-blast-radius
description: Use when modifying stateful paths, external integrations, auth boundaries, or hot-path traffic. Skip when editing pure offline docs or isolated unit tests.
---

# Rollout and Blast-Radius Control

Compartmentalize failure domains and prove zero-data-loss rollback symmetry before shipping stateful, auth, integration, or hot-path changes.

## Ground Rules

- **Decouple Deploy from Release:** High-blast-radius changes ship dark behind a runtime feature seam, config gate, or capability toggle so mitigation takes seconds rather than a full rebuild.
- **Single-Commit Rollback Symmetry:** Reverting the code commit (`git revert`) must never crash on newly persisted rows, break `N-1` wire readers, or require emergency manual SQL surgery.
- **Test Both Flag Branches:** CI must exercise both `flag = off` (baseline fallback) and `flag = on` (new path).

## Steps

1. **Bound the Fault Domain:**
   - Run `interlinked impact --target . --files <csv>` to enumerate transitive callers, shared storage tables, queues, and auth trust boundaries.
   - Isolate external calls inside timeouts, bulkheads, and bounded queues so downstream failure degrades locally.
2. **Declare the Kill-Switch & Rollback Contract:**

| Contract Axis | Required Verification Proof |
| - | - |
| **Kill-Switch Seam** | Named config toggle, feature flag, or adapter route restoring baseline behavior without redeploy. |
| **`N / N-1` State Safety** | Expand-contract schema/wire compatibility ensuring `N-1` binaries read records written while `N` was live. |
| **Abort / Tripwire** | Quantitative error-rate, p99-latency, or shadow-parity divergence threshold triggering instant rollback. |

3. **Record Debt & Retirement Triggers:**
   - Log any temporary dual-write shim, kill-switch flag, or accepted residual risk in `docs/assurance-ledger.md` with explicit `Debt Principal` and `Retire-When Trigger` conditions.
