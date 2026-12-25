# Agent Tool Boilerplate

A pure agent-driven starter kit designed around empirical context-engineering research and high-assurance software engineering. Point any coding agent (Antigravity, Claude Code, Codex, Cursor, GitHub Copilot, etc.) at this repository and it will inspect your target repo, install a razor-thin `AGENTS.md` + `.agents/` architecture tailored to your stack, and add Windows-safe thin shims for the tools you use.

## How to Use (Copy-Paste Prompt)

From inside your **new or existing target repository**, give your coding agent:

> Read `BOOTSTRAP.md` and `manifest.json` from `https://github.com/SamKeightley/agent-tool-boilerplate` (or local path `d:\-agent-tool-boilerplate`) and bootstrap this repository. Follow the non-destructive workflow, ask me only what you cannot infer from the repo, and wait for my approval on the file plan before writing files.

## What Makes This Boilerplate Different

Built to eliminate the common failure modes of AI coding workflows (context rot, bloated `/init` dumps, infinite speculative audits, coercive ceremonies, and stale docs):

- **Non-Discoverable Filter:** Root `AGENTS.md` stays strictly under **100 lines** and records only what agents cannot infer in 2 seconds from configs or directory trees—exact commands (including **single-test** commands), hard boundaries, canonical example files, and known landmines.
- **Adaptive Task-Tier Routing:** Scales rigor proportionally (*Tier 1* localized fixes run directly with zero ceremony; *Tier 2* features get a brief plan; *Tier 3* schema/auth/architecture changes require approval + ADR).
- **Convergent Security & Fault Assurance:** Kills the "Infinite Audit Paradox" via `convergent-audit` + `docs/assurance-ledger.md`—separating security and fault lanes, running deterministic gates first, enforcing quote-first reachability with explicit zero-findings permission, running an adversarial **defense-attorney retraction pass**, and issuing an objective `PASS — Release-Ready` / `BLOCKED` verdict.
- **Measure-First Performance Auditing:** `performance-audit` requires baseline benchmarks/profiles before optimizing and forbids speculative micro-optimizations.
- **Golden-Example Pointers Over Style Prose:** Points agents to 1 real exemplary file per pattern instead of 40 lines of style rules that drift.
- **Compound, Graduate & Prune Lifecycle:** Captures hard-won lessons (`compound-and-prune`), graduates recurring failures into deterministic linters/tests, and deletes prose rules so context stays lean over time.
- **Self-Auditing Context & Clean Session Handoffs:** Includes `audit-context` (context health check), `systematic-debug` (2-hypothesis stop rule), and `session-handoff` (gitignored `.agents/handoff.md`) for zero-rot continuity across sessions or tools.
- **Language Assurance Stack Packs:** Auto-detected modular packs for **Rust**, **TypeScript/Node**, **Python**, **Go**, and **C/C++** providing deterministic gates, language kill-lists, and fuzz/PBT standards.
- **Single Source of Truth + Windows-Safe Shims:** `AGENTS.md` and `.agents/` are canonical; `CLAUDE.md`, `GEMINI.md`, Cursor `.mdc`, and Copilot files are tiny pointers (no fragile cross-platform symlinks).

## Repository Layout

```text
.
├── README.md              # Human overview & usage prompt
├── AGENTS.md              # Dual-mode router for agents landing in this repo
├── BOOTSTRAP.md           # Step-by-step agent onboarding protocol
├── manifest.json          # Machine-readable catalog of templates, shims, & packs
└── templates/
    ├── core/              # Installed into every target repo (AGENTS.md, 3 rules, 9 skills, docs)
    ├── shims/             # Optional thin tool-specific pointer files
    └── stacks/            # Language assurance packs (rust, typescript-node, python, go, c-cpp)
```

## Included Language Stack Packs

- [`rust`](templates/stacks/rust/pack.json) — Clippy, Miri, `cargo-audit`/`cargo-deny`, unsafe/panic kill-list, `proptest`/`cargo-fuzz`.
- [`typescript-node`](templates/stacks/typescript-node/pack.json) — Strict `tsc`, runtime boundary schemas, prototype/XSS/ReDoS/injection kill-list, `fast-check`.
- [`python`](templates/stacks/python/pack.json) — Ruff (`S`/Bandit), Pyright/Mypy, `pip-audit`, deserialization/shell/SSRF kill-list, `hypothesis`.
- [`go`](templates/stacks/go/pack.json) — `go vet`, `staticcheck`, `-race`, `govulncheck`, goroutine/timeout/error kill-list, native `go test -fuzz`.
- [`c-cpp`](templates/stacks/c-cpp/pack.json) — `-Wall -Wextra -Werror`, `clang-tidy`, ASan/UBSan/TSan, MISRA/CERT memory-safety kill-list, hardening flags, `libFuzzer`.

See [templates/stacks/README.md](templates/stacks/README.md) to add additional stack packs.
