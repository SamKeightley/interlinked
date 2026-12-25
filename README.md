# Agent Tool Boilerplate

A pure agent-driven starter kit engineered for both greenfield projects and large, complex brownfield codebases. Point any coding agent (Antigravity, Claude Code, Codex, Cursor, GitHub Copilot, etc.) at this repository and it will inspect your target repo, install a razor-thin `AGENTS.md` + `.agents/` harness tailored to your stack, and add Windows-safe thin shims for the tools you use.

## How to Use (Copy-Paste Prompt)

From inside your **new or existing target repository**, give your coding agent:

> Read `BOOTSTRAP.md` and `manifest.json` from `https://github.com/SamKeightley/agent-tool-boilerplate` (or local path `d:\-agent-tool-boilerplate`) and bootstrap this repository. Follow the non-destructive workflow, ask me only what you cannot infer from the repo, and wait for my approval on the file plan before writing files.

## What Makes This Boilerplate Different

Built around empirical context-engineering, critical-software assurance, and large-monorepo harness research:

- **Non-Discoverable Filter (<100-Line Root):** `AGENTS.md` stays strictly under 100 lines and records only what agents cannot infer in 2 seconds—exact commands (**Single → Affected → Full** test progression), hard boundaries, canonical examples vs. legacy quarantine, and known landmines.
- **Brownfield & Large-Codebase Mastery:**
  - **Legacy Quarantine (Do Not Imitate):** Stops agents from acting as "mirrors with momentum" that copy adjacent legacy debt.
  - **Safe Refactoring (`safe-refactor`):** Enforces characterization tests on *unmodified* code, structural blast-radius mapping, Strangler Fig vertical slices, and an immutable test gate.
  - **Structural-First Navigation:** Prefers LSP (`find-references`, call hierarchy), workspace dependency graphs (`cargo tree`, `nx graph`, `go list`), and AST/code-graph MCP tools over blind text grep.
  - **Fresh-Context Builder / Verifier Split:** Separates code authoring from read-only diff verification and retraction passes to eliminate confirmation bias.
  - **Brownfield Onboarding Mode:** Detects monorepos/workspaces in `BOOTSTRAP.md`, recommends sharded local `AGENTS.md` files, and suggests context-exclusion rules for generated/vendored directories.
- **Adaptive Task-Tier Routing:** Scales rigor proportionally (*Tier 1* localized fixes run directly with zero ceremony; *Tier 2* features get blast-radius planning + affected suite; *Tier 3* schema/auth/architecture changes require approval + ADR).
- **Convergent Security & Fault Assurance:** Kills the "Infinite Audit Paradox" via `convergent-audit` + `docs/assurance-ledger.md`—deterministic gates first, quote-first reachability with explicit zero-findings permission, adversarial **defense-attorney retraction pass**, and an objective `PASS — Release-Ready` / `BLOCKED` verdict.
- **Measure-First Performance Auditing:** `performance-audit` requires baseline benchmarks/profiles before optimizing and forbids speculative micro-optimizations.
- **Git & GitHub PR Hygiene:** `git-workflow.md`, `git-pr-workflow`, and `.github/pull_request_template.md` enforce protected `main`, short-lived branches / worktree isolation, atomic Conventional Commits (separating refactors from behavior), <=400-line PRs (or stacked PRs), and reviewer-first Draft PRs with explicit Reviewer Focus Areas.
- **Professional Documentation & Code-to-Docs Parity:** `documentation.md` and `sync-docs` combine Diátaxis lane separation, Google Developer Style Guide tone (warm-neutral, active voice, zero friction words), cognitive ergonomics (F-pattern scanning, 2–4 line paragraphs, Dual Coding diagrams/tables, Expected Output), and mandatory same-PR code-to-docs parity with doctests and link checks.
- **Compound, Graduate & Prune Lifecycle:** `compound-and-prune` graduates recurring failures into deterministic linters or **Architectural Fitness Functions** and deletes superseded prose so context stays lean over time.
- **Self-Auditing Context & Clean Session Handoffs:** Includes `audit-context`, `systematic-debug` (2-hypothesis stop rule), and `session-handoff` (gitignored `.agents/handoff.md`).
- **Language Assurance Stack Packs:** Auto-detected packs for **Rust**, **TypeScript/Node**, **Python**, **Go**, and **C/C++** with deterministic gates, kill-lists, fitness functions, affected-test commands, and fuzz/PBT guidance.
- **Single Source of Truth + Windows-Safe Shims:** `AGENTS.md` and `.agents/` are canonical; `CLAUDE.md`, `GEMINI.md`, Cursor `.mdc`, and Copilot files are tiny pointers (no fragile cross-platform symlinks).

## Repository Layout

```text
.
├── README.md              # Human overview & usage prompt
├── AGENTS.md              # Dual-mode router for agents landing in this repo
├── BOOTSTRAP.md           # Step-by-step agent onboarding protocol (Greenfield + Brownfield)
├── manifest.json          # Machine-readable catalog of templates, shims, & packs
└── templates/
    ├── core/              # Installed into every target repo (AGENTS.md, 5 rules, 12 skills, docs, PR template)
    ├── shims/             # Optional thin tool-specific pointer files
    └── stacks/            # Language assurance packs (rust, typescript-node, python, go, c-cpp)
```

## Included Language Stack Packs

- [`rust`](templates/stacks/rust/pack.json) — Clippy, Miri, `cargo-audit`/`cargo-deny`, crate DAG fitness functions, unsafe/panic kill-list, `proptest`/`cargo-fuzz`.
- [`typescript-node`](templates/stacks/typescript-node/pack.json) — Strict `tsc`, runtime boundary schemas, `dependency-cruiser`/boundary fitness functions, prototype/XSS/ReDoS kill-list, `fast-check`.
- [`python`](templates/stacks/python/pack.json) — Ruff (`S`/Bandit), Pyright/Mypy, `pip-audit`, `import-linter`/`tach` fitness functions, deserialization/shell/SSRF kill-list, `hypothesis`.
- [`go`](templates/stacks/go/pack.json) — `go vet`, `staticcheck`, `-race`, `govulncheck`, `internal/` + `depguard` fitness functions, goroutine/timeout kill-list, native `go test -fuzz`.
- [`c-cpp`](templates/stacks/c-cpp/pack.json) — `-Wall -Wextra -Werror`, `clang-tidy`, ASan/UBSan/TSan, CMake `PRIVATE`/`PUBLIC` fitness functions, MISRA/CERT kill-list, hardening flags, `libFuzzer`.

See [templates/stacks/README.md](templates/stacks/README.md) to add additional stack packs.
