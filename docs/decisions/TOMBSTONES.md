# Tombstone Ledger — Ruled-Out Designs & Optimizations

> Counterfactual failure memory for `interlinked`. Record failed designs, rejected architectures, and rolled-back approaches with concrete evidence so future sessions never repeat dead ends.

## Entry Rules

- Record any design, optimization, or refactor that was tried, failed against measurable evidence, and rolled back.
- Keep each entry to **1 concise row** with observed failure evidence and a falsifiable **Revisit Only If** trigger.
- Consult this file during `orient-codebase` and `systematic-debug` before proposing alternatives in the same subsystem.

## Ruled-Out Approaches

| Date | Ruled-Out Design / Optimization | Context / Constraint | Observed Failure Evidence | Revisit Only If |
| :--- | :--- | :--- | :--- | :--- |
| 2025-11-12 | OS symlinks for cross-agent shims (e.g., `CLAUDE.md -> AGENTS.md`) | Cross-platform bootstrap (`apply`) targeting Windows, macOS, and Linux | Failed on standard Windows checkouts without Developer Mode or Administrator elevation (`OSError: [WinError 1314]`), and Git checked out literal path-text stubs on misconfigured `core.symlinks=false` hosts. Replaced with `<= 15`-line thin pointer files (`@AGENTS.md`). | Windows drops symlink privilege requirements by default across consumer/enterprise editions and Git enables `core.symlinks=true` universally. |
| 2026-03-19 | Installing Cline native hooks into `.clinerules/hooks/` | 9-runtime native hook installer (`install-hooks`) | Root `.clinerules` is already a file shim in target repos; creating `.clinerules/hooks/` collides with the regular file (`NotADirectoryError` / `FileExistsError`). Cline stays a file shim while the 8 CLI hook runtimes write to non-colliding paths. | Cline adopts a hook config path outside `.clinerules` (e.g., `.cline/hooks.json`). |
| 2026-03-28 | Silent fallback to `L2` (`standard`) on malformed `.agents/autonomy.json` | Hook policy enforcement (`_load_autonomy_config`) | Corrupted JSON or partial edits silently downgraded strict `L0`/`L1` repos to permissive `L2` execution instead of halting, violating fail-closed security invariants. Replaced with hard deny + diagnostic error on any parse/schema failure. | Never — fail-closed policy parsing is a permanent security invariant. |
| 2026-04-17 | Vendoring a multi-file Python package tree into target repos' `.agents/` | Distributing modular `interlinked` code to downstream repositories | Multi-file vendoring littered target repos with package directories and `__pycache__` clutter, broke single-file `python .agents/interlinked.py` invocation, and complicated SHA-256 upgrade checks. Replaced with modular `src/interlinked/` compiled via `scripts/build_bundle.py` into a single-file `interlinked.py`. | Target runtimes adopt a universal zero-install binary or package distribution mechanism that eliminates single-file vendoring. |
