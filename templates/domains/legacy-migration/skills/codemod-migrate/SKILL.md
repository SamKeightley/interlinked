---
name: codemod-migrate
description: Use for repo-wide mechanical refactors, AST codemods, or fleet migrations across many files. Skip small edits or single-module refactors.
---

# Repo-Wide AST Codemod & Parallel Migration

Execute large mechanical refactors, API migrations, and cross-module modernizations safely using AST tooling, dependency-ordered waves, and deterministic verification.

## Skip
Skip for single-file edits, localized single-module refactors (`safe-refactor`), or tasks with fewer than ~10 call sites where manual/LSP edits suffice.

## Steps

1. **Map the Dependency DAG & Decompose into Disjoint Waves:**
   - Run `interlinked map --target .` and `interlinked impact` (or workspace dep tools) to build a bottom-up dependency graph.
   - Partition targets into independent leaf-first waves so no two parallel tasks touch the same file or shared interface simultaneously.
   - State the exact **Fixer specification** (before/after AST or idiom contract) and an executable **Verifier script** (build + zero deprecation warnings + targeted tests + static analysis).
2. **Choose AST / Semantic Tooling Over Regex:**
   - Never run raw regex search-and-replace across codebases (it corrupts comments, string literals, and shadowed bindings).
   - Prefer language-aware tools: `ast-grep` (`sg`), `comby`, `jscodeshift` / `ts-morph` (TS/JS), `libcst` / `ruff` (Python), `Rector` (PHP), `gofmt -r` / `go fix` (Go), `cargo fix` / rust-analyzer assists (Rust).
   - If a mechanical change cascades into unexpected breakages, apply the **Mikado Method**: record missing prerequisites, revert to green, and migrate prerequisites first.
3. **Stage on a Rolling Integration Branch (Expand -> Migrate -> Contract):**
   - For multi-wave or multi-agent fleets, create a rolling branch (`refactor/<scope>`) seeded with shared adapters, compatibility shims, and migration rules.
   - Run each wave on its own short-lived branch (`refactor/<scope>/<wave>`) or worktree, merging verified slices back into the rolling branch rather than directly into `main`.
   - Keep external/shared contracts backward-compatible during migration (**Expand** adapters -> **Migrate** waves -> **Contract** legacy shims in a separate final PR).
4. **Verify Every Wave & Run Refiner-Critique:**
   - Every slice must pass the deterministic Verifier script before merge into the rolling branch.
   - For semantic or cross-language translations (where AST codemods alone are insufficient), pair each worker slice with an independent **Refiner-Critique** pass scoring semantic equivalence, edge-case fidelity, and target idioms until the quality threshold passes.
5. **Stack PRs & Preserve Git Blame:**
   - Split final delivery into clean stacked PRs: **PR 1** (adapters + characterization tests) -> **PR 2** (pure mechanical codemod; list its commit SHA in `.git-blame-ignore-revs`) -> **PR 3** (Contract cleanup removing deprecated shims).
   - Hand off for **Two-Tier Review** (agent invoker verifies Draft PR first, then peer/`CODEOWNERS` review).
