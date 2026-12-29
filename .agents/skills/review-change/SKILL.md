---
name: review-change
description: Use when reviewing a diff or PR for spec fit, risk, tests, and docs. Skip when implementing the change.
---

# Review Change

Review a finished diff against the spec. Report findings. Do not rewrite the change unless asked to implement a fix.

## Steps

1. **Context-projected blind input:** Evaluate `git diff` and `git diff --stat` against the spec, `AGENTS.md`, and acceptance criteria *independently* of builder PR prose or commit rationale first, so persuasive narrative cannot mask defects.
   - **Zero-Hindsight Diff-First Projection:** Inspect the raw code diff and contracts *before* reading builder PR narratives, commit rationales, or justification prose so hindsight shortcuts cannot suppress independent defect reflection ($\Delta\rho > 0$).
   - **Non-empty diff anchor & untracked check:** Confirm a non-empty diff anchor (`git merge-base <base> HEAD`) *and* list untracked files (`git ls-files --others --exclude-standard`) upfront so new unstaged files or wrong base refs never produce a vacuous pass.

2. **Dual-side slicing:** Inspect deleted or altered `old`-side exports, invariants, and repo-wide callers alongside `new`-side hunks, and open untouched companion test, header, interface, or schema files that bind the modified code.

3. **Spec fit (binary):** Check every requirement, edge case, and non-goal. If any requirement is missing, partial, or silently altered, stop and list those gaps before style or architecture notes.
   - **Scope-Inflation & Complexity-Rent Check:** Flag speculative single-implementation traits/registries, unrequested config knobs, or unrelated refactors outside the stated goal that add ongoing complexity rent without serving an acceptance criterion.

4. **Risk, tests, docs & Protected-Subject Veto ("Never Break Userspace"):** Inspect modularity, security boundaries, test oracle strength, stray debug logs, unintended files, and docs parity. Apply a **Protected-Subject Veto** to candidate defects in **userspace/CLI/wire compatibility, memory/bounds/provenance, weak-memory concurrency, linkage/`uapi`/target C-ABI, or authZ**: never filter away such a candidate heuristically without a **1-step literal code contradiction** (`file:line` guard directly dominating the path), and require immediate post-edit test evidence covering affected external consumers.
   - **Risk-over-LOC sizing & reachable `source -> sink` security paths:** Weight review rigor by hazard domain rather than diff line count (a 3-line auth, crypto, concurrency, parser-bound, or `unsafe`/FFI change carries full Tier-3 risk), and require a concrete reachable `source -> sink` threat path (`Entry -> bypassed/missing guard at file:line -> Sink`) before raising a blocking security finding.

5. **Attribution & `Reproduced` vs. `Uncertain` routing:** Separate **Introduced by this change** from **Pre-existing issues**, cite `file:line`, label proof state (`Reproduced` via deterministic trace/test vs. `Uncertain`), and classify each item as:
   - **`Required Fix`** (blocking): Reproduced spec gap, regression, or unrefuted Protected-Subject defect introduced by the diff.
   - **`Acceptance Check`** (blocking until answered): Uncertain boundary or Protected-Subject risk needing a targeted check or test before sign-off.
   - **`Maintainer Choice`** (non-blocking): Design trade-off, optional polish, or pre-existing follow-up.

6. **Ran vs Not Run & no drive-by rewrites:** List executed checks with observed results vs. unrun checks with reason (never treat unrun as passed). Do not expand scope or rewrite working code outside the review request.

## Verdict

- **`PASS`:** Spec fit holds, zero open `Required Fix` or unresolved `Acceptance Check` findings, evidence listed.
- **`FAIL`:** Spec gaps or open `Required Fix` / `Acceptance Check` findings, each attributed to the diff.
