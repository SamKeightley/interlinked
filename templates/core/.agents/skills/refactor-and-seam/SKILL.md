---
name: refactor-and-seam
description: Use when refactoring legacy or high-churn modules via seams and differential parity checks. Skip when shipping new features or editing zero-churn files.
---

# Observational Bisimulation Refactoring and Seams

Restructure high-churn hotspots behind explicit Feathers seams under Milner observational bisimulation (`Obs(f_old(x)) == Obs(f_new(x))`).

## Ground Rules

- **Hotspot ROI Gate:** Target modules with active `Churn_90d x BugFixWeight x Complexity`. Never cosmetically refactor stable zero-churn legacy files (`Churn == 0` pays zero debt interest).
- **`RefactorPure` Two-Hats Lock:** Never mix behavioral changes, public wire/CLI/route `ContractHash` drift, or test-assertion weakening into a `refactor:` commit. Existing test assertions remain SHA-256/FNV-1a pinned; only additive parity tests are permitted.
- **Cost Ceiling:** Hot-path latency and allocations must satisfy `Cost(f_new(x)) <= 1.05 * Cost(f_old(x))` (`<= 5%` delta).

## Steps

1. **Map Callers & Pin Characterization Baseline:**
   - Run `interlinked impact --target . --files <csv>` to map reverse callers and co-change twins.
   - Verify green characterization tests on unmodified code before touching implementation files.
2. **Cut a Narrow Feathers Seam:**
   - Extract a minimal Adapter, Trait, or pure function boundary isolating the tangled unit from ambient I/O and global state.
   - If diff size exceeds `250` net LOC across `>= 3` modules, switch to `stacked-change-and-monorepo` (`[1/4 seam]..[4/4 gc]`).
3. **Prove Differential Bisimulation (`f_old(x)==f_new(x)`):**
   - Keep `f_old` in `#[cfg(test)]` / test scope alongside `f_new`.
   - Run structured property or seeded differential fuzz inputs (`10^4` edge cases including empty/max bounds, UTF-8/grapheme edges, signed zero/`NaN`, error branches) asserting `f_old(x)==f_new(x)`.
4. **Cut Over & Excise Dead Paths:**
   - Route production callers through `f_new`, re-verify pinned characterization suites and microbenchmarks, then remove `f_old` cleanly.
