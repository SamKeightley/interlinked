---
name: architecture-review
description: Audits churn hotspots, complexity, clones, dead code, 4-tier seams, and runtime cycles. Use on new or brownfield repos. Skip typo-only diffs.
---

# Objective Architecture & Health Review

Replace vague "is the code clean?" impressions with measured structural evidence and actionable ratchet thresholds.

## Skip
Skip when the diff is typo-only, comment-only, or formatting-only and does not change module boundaries, state, control flow, or public interfaces.

## Ground Rules
- **Zero-Findings Permission:** If structural metrics pass and boundaries are clean, report **`PASS — Healthy Architecture`** without inventing stylistic churn.
- **No Unjustified Abstractions:** Never recommend splitting cohesive code into shallow wrappers or forcing DRY across <3 unrelated sites.

## Steps
1. **Run Objective Health Scanners:**
   - Churn × fan-in hotspot scoping: cross-reference recent `git log --format=format: --name-only` file churn with static inbound dependency fan-in (`interlinked map` / import graph) before proposing modularization—never churn stable, low-fan-in files.
   - Cognitive Complexity: list functions exceeding `15`.
   - Clones: `npx jscpd .` (or a local sliding-window fallback if scanners are unavailable).
   - Dead code / unused deps: `knip`, `cargo-udeps`, `vulture`, or `deadcode`.
   - Boundary fitness: import/layer checks or `cargo tree` / `nx graph` / `go list -deps` for cycles or inverted deps. Exclude erased type-only imports (`import type`, `if TYPE_CHECKING:`) so type-only annotations are never false-flagged as runtime cycles, and flag catch-all `utils`/`helpers` or barrel `index` re-export cycle magnets.
2. **Essential vs Accidental & Complecting Sample:**
   - On hotspots, list mutable state and control flags. If deleting one leaves the domain invariant intact, flag it as **accidental**.
   - Flag complecting: one construct that braids two independent change axes (state+control, policy+mechanism, identity+value). Prefer simple (uncomplected) over easy (familiar/nearby).
   - Also flag mixed I/O in pure logic, shallow pass-through wrappers, flag-heavy abstractions, and duplicated business rules.
   - **4-Tier Seam & Deletion-Test Audit:** Classify module boundaries across **Tiers 1–4** (1: in-memory pure domain, 2: local module/process boundary, 3: owned cross-service/DB contract, 4: unowned third-party SDK/wire boundary). Flag 1-implementation traits/interfaces lacking `>= 2` concrete implementations or a Tier 3/4 I/O test seam (**Two-Adapter Rule**), unshielded Tier 4 SDK types leaking inward without a narrow port, and modules failing the **Deletion Test** (swapping a backing leaf adapter forces caller diffs).
   - **Token-economy (`agent-legibility.md`):** buried public contracts, dynamic symbol lookups, junk-drawer `utils`, commented-out dead code.
3. **Deliver Ratchet Action Plan:** Group findings into **Structural Blockers**, **Ratchet Cleanup**, and **CI Ratchet Config**.
