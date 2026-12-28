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
| 2026-03-28 | Silent fallback to `L2` (`standard`) on malformed `.agents/autonomy.json` | Hook policy enforcement (`interlinked-policy`) | Corrupted JSON or partial edits silently downgraded strict `L0`/`L1` repos to permissive `L2` execution instead of halting, violating fail-closed security invariants. Replaced with hard deny + diagnostic error on any parse/schema failure. | Never — fail-closed policy parsing is a permanent security invariant. |
| 2026-04-17 | Vendoring multi-file or bundled scripts into target repos' `.agents/` | Distributing `interlinked` tooling to downstream repositories | Multi-file vendoring littered repos with package clutter, and single-file script vendoring added 13k+ lines of churn per clone. Retired completely in `v21.0.0` once the 5-target zero-dependency `interlinked` Rust binary + SHA-256 installers (`scripts/install.sh`, `scripts/install.ps1`) landed (`ADR 0001`). | Never — the engine lives on `PATH` (or remote Streamable HTTP MCP) while target repos store only declarative Markdown and JSON/TOML config. |
| 2026-12-28 | Maintaining dual Rust + Python CLI/MCP engines in parallel | `v20.0.0` transitional dual-runtime architecture | Duplicating parsers, policy classifiers, MCP tools, and CI matrices across Rust and Python doubled maintenance surface and created subtle behavior drift once the zero-dependency Rust workspace reached 100% feature parity. Retired all Python code in `v21.0.0`. | Never — `interlinked` is permanently a 100% pure-Rust zero-dependency workspace. |
