![interlinked — Within cells interlinked · Universal Agent Baseline](./assets/interlinked-header.jpg)

# interlinked

> *Within cells interlinked* — a universal engineering baseline for coding agents.

A hybrid agent-driven engineering harness that equips any repository—greenfield, large brownfield monorepo, web platform, AI/MCP service, or high-assurance systems codebase—with a permanently lean **`AGENTS.md` hub** (**52-line template**, ~60–75 lines populated, strictly `< 100` lines), zero-dependency deterministic assembly (`interlinked.py`), non-destructive Mode 3 upgrades, modular rules, on-demand skills, and Windows-safe cross-agent shims.

---

## Architecture at a Glance

![Hub-and-Spoke Agent Context Architecture](./wiki/assets/hub-and-spoke-architecture.svg)

---

## 60-Second Quickstart

**Prerequisites:** Any coding agent (Antigravity, Claude Code, Codex, Cursor, GitHub Copilot) opened inside your target repository, with access to GitHub.

### Option A — Full Bootstrap (One-Word Confirm)

Paste this prompt into your coding agent from inside your **target repository**:

> Shallow-clone `https://github.com/SamKeightley/interlinked.git` into a temporary directory, read `BOOTSTRAP.md` and `manifest.json`, and bootstrap this repository. Present the pre-selected Setup Card and wait for my `yes` (or overrides) before writing files.

> [!TIP]
> **Skip repetitive setup across multiple repos:** Save your preferred shims and Git policy once in `~/.interlinked.json` (see [`defaults.example.json`](./defaults.example.json)), or name a preset directly in your prompt—e.g., *"bootstrap with preset `systems-cleanroom` in express mode"*. Available presets (9): `systems-cleanroom`, `distributed-node`, `realtime-engine`, `compiler-toolchain`, `web-fullstack`, `backend-service`, `ai-agent-platform`, `numerical-dsp`, `legacy-onboard`.

### Option B — Incremental Day-N Expansion or Mode 3 Non-Destructive Upgrade

> Follow Mode 2 (Add Pack) in `BOOTSTRAP.md` from `https://github.com/SamKeightley/interlinked` to install the `numerical-and-dsp` and `formal-methods` packs into this repository.

> Follow Mode 3 (Upgrade) in `BOOTSTRAP.md` from `https://github.com/SamKeightley/interlinked` to upgrade unmodified rules and skills cleanly via `interlinked.py upgrade` without overwriting our customized `AGENTS.md` or `docs/`.

**Verify Expected Output:** Before writing any file (unless Express Mode has zero overwrites), the agent prints a compact 5-line Setup Card + grouped file plan and waits for `yes` or overrides. After applying, confirm:
- Root `AGENTS.md` is `< 100` lines with zero leftover `{{PLACEHOLDERS}}`.
- `.agents/INDEX.md` lists every installed core rule, skill, language pack, and domain pack.
- `.agents/handoff.md` is ignored in `.gitignore` and zero application source files were modified.

---

## Engineering Wiki & Core Theories

Every rule and skill in this toolkit is grounded in empirical research and production systems engineering. Explore the full [**Engineering Wiki**](./wiki/Home.md):

| Pillar & Wiki Page | Key Theories, Research & Practices Canvassed |
| :--- | :--- |
| **[01. Context Engineering & Hub-and-Spoke](./wiki/01-context-engineering-and-hub-and-spoke.md)** | ETH Zurich *Evaluating AGENTS.md* findings, context rot, Non-Discoverable Filter, 52-line root Hub + `.agents/INDEX.md`, sharded subdirectory `AGENTS.md`, Adaptive Task-Tier Routing (1/2/3), Rule Graduation (`compound-and-prune`), `audit-context`, and ephemeral `session-handoff`. |
| **[02. Dual-Sympathy Code & Architecture](./wiki/02-dual-sympathy-and-software-architecture.md)** | **The 7 Laws of Dual-Sympathy (Human + Agent) Code** (LoB, literal grep-ability, inline type contracts, Inverted-Pyramid file anatomy, token density, explicit effects, zero junk drawers), Ousterhout *Deep Modules*, Parnas *Information Hiding* & *Connascence* file splitting, Functional Core / Imperative Shell, Knowledge-DRY vs. Rule of Three (AHA), 3-Zone Build-vs-Buy (with Clean-Room Exception), Day-1 Quality Ratchets, Token-Economy Auditing, and the **Software Pattern Selection Matrix**. |
| **[03. Convergent Assurance, Testing & Orchestration](./wiki/03-convergent-assurance-and-testing.md)** | Ending the **Infinite Audit Paradox** (`convergent-audit` + `docs/assurance-ledger.md`: separate lanes, deterministic gates, Quote-First reachability, Zero-Findings Permission, Fresh-Context Defense-Attorney Retraction, hard exit criteria), OWASP ASVS 5.0 / NIST SSDF / CWE Top 25, Killing Test Quality Theater (**Mutation Testing** via `cargo-mutants`/`Stryker`/`mutmut`, Red-Green TDD, PBT/oracles, adversarial attack suites), and **Scale-Invariant Agentic Orchestration** (Contract-First Fan-Out/Fan-In + Clean-Room Blind Test/Impl, Differential Reference Oracles, Mutation Convergence, Seeded DST). |
| **[04. Systems, Networking & Mechanical Sympathy](./wiki/04-systems-networking-and-mechanical-sympathy.md)** | Cryptography & Sans-I/O determinism firewalls (constant-time, volatile zeroization, NIST CAVP/ACVP vectors, ZK soundness), rock-solid networking & **Seeded DST** (pre-auth DoS/amplification bounds, Eclipse/Sybil diversity, backpressure, partition healing), **Mechanical Sympathy** (64-byte cache lines, SoA, false-sharing padding, stack→arena→heap hierarchy, branchless SIMD, Single-Writer Principle, crash-safe atomic persistence), and fail-closed parsers/codecs/compilers/provers (round-trip, idempotency, 3-stage fixpoints). |
| **[05. Web, UI/UX & Documentation Craft](./wiki/05-web-ui-and-documentation-craft.md)** | Full-stack Web Platform (Progressive Enhancement, rendering modes, CSP/HSTS/CORS/SRI, caching/assets, technical SEO), UI Engineering (3-tier design tokens, view/logic separation, 5 mandatory UI states, WCAG 2.2 AA `axe-core` + Keyboard Tab Test, CWV/frame budgets), and **Documentation & Visual Craft** (Diátaxis 4 lanes, Google Developer Style Guide voice, F-pattern scanning, Cognitive Load, Dual Coding + Tufte publication-grade SVGs/Mermaid charts, and mandatory same-PR `sync-docs` parity). |
| **[06. Git/PR Hygiene & Legacy Migration](./wiki/06-git-pr-hygiene-and-legacy-migration.md)** | Trunk-Based Development, Git Worktrees & parallel disjoint file ownership, Atomic Conventional Commits (the "And" test), **Zero AI `Co-Authored-By:` policy** (copyright/DCO/Linux kernel), Reviewer-First Draft PRs (`<= 400` LOC + Reviewer Focus Areas), **Risk-Stratified Git History Alignment Matrix** (Controlled Rewrite + `git bundle` vs. `.git-blame-ignore-revs` Forward Epoch vs. Secret Purge), and 4-phase legacy modernization (Churn × Complexity Hotspots + Characterization Tests + Strangler Fig). |

![Scale-Invariant Delivery and Convergent Assurance Loop](./wiki/assets/convergent-assurance-loop.svg)

---

## Modular Pack Catalog

Install *only* the packs matching your repository's languages and orthogonal engineering traits (`manifest.json` `v12.0.0`):

### Language & Compute Assurance Packs (`templates/stacks/` — 10 Packs)
- **Core Systems & Apps:** [`rust`](./templates/stacks/rust/pack.json) · [`typescript-node`](./templates/stacks/typescript-node/pack.json) · [`python`](./templates/stacks/python/pack.json) · [`go`](./templates/stacks/go/pack.json) · [`c-cpp`](./templates/stacks/c-cpp/pack.json)
- **Compute, Native, Enterprise & Data:** [`gpu-shaders`](./templates/stacks/gpu-shaders/pack.json) · [`zig`](./templates/stacks/zig/pack.json) · [`csharp-dotnet`](./templates/stacks/csharp-dotnet/pack.json) · [`java-kotlin-jvm`](./templates/stacks/java-kotlin-jvm/pack.json) · [`sql`](./templates/stacks/sql/pack.json)

### Orthogonal Domain Packs (`templates/domains/` — 18 Packs)

| Category | Pack | Key Capabilities |
| :--- | :--- | :--- |
| **Testing & Design** | [`testing-architecture`](./templates/domains/testing-architecture/pack.json) | Red-Green TDD, `mutation-tdd` (+ zero-tool isolated fallback), PBT/oracles, adversarial attack suites |
| **Testing & Design** | [`architecture-health`](./templates/domains/architecture-health/pack.json) | Delta-only Parnas/Connascence splitting, `design-and-modularize`, `architecture-review` (complexity, clones, dead code, suppression ratchet) |
| **Web, UI & APIs** | [`ui-engineering`](./templates/domains/ui-engineering/pack.json) | HCI craft, 3-tier tokens, 5 UI states, WCAG 2.2 AA (`axe-core` + Tab Test), `ui-audit` |
| **Web, UI & APIs** | [`web-engineering`](./templates/domains/web-engineering/pack.json) | Progressive enhancement, rendering modes, CSP/HSTS/CORS/SRI, caching, SEO, `web-audit` |
| **Web, UI & APIs** | [`api-design`](./templates/domains/api-design/pack.json) | RFC 9457 errors, idempotency keys, cursor pagination, `N`/`N-1` schema diff gates, Unix-friendly CLIs |
| **AI & Agent Systems** | [`ai-and-agent-systems`](./templates/domains/ai-and-agent-systems/pack.json) | Eval-Driven Dev, SHA-256 weight pinning, quantization drift, `safetensors`/GGUF safety, Lethal Trifecta & token-frugal MCP tools, `eval-and-tool-audit` |
| **Data, Ops & Legacy** | [`legacy-migration`](./templates/domains/legacy-migration/pack.json) | Risk-stratified Git history alignment, CI ratchets, churn × complexity hotspots, `legacy-modernize` |
| **Data, Ops & Legacy** | [`data-migrations`](./templates/domains/data-migrations/pack.json) | Expand-and-Contract zero-downtime schemas, lock-safe DDL, additive wire contracts |
| **Data, Ops & Legacy** | [`data-and-storage`](./templates/domains/data-and-storage/pack.json) | Transaction isolation anomalies, `EXPLAIN (ANALYZE, BUFFERS)` plan gates, CRC32C/XXH3 WAL checksums, SQLite WAL/`STRICT` |
| **Data, Ops & Legacy** | [`observability`](./templates/domains/observability/pack.json) | OpenTelemetry spans, strict metric cardinality caps, RED/USE saturation, PII redaction, graceful shutdown |
| **Data, Ops & Legacy** | [`devops-release`](./templates/domains/devops-release/pack.json) | Hardened containers, SHA-pinned CI actions, `SOURCE_DATE_EPOCH` reproducible builds, SBOM/SLSA provenance, signed auto-rollback self-updates |
| **High-Assurance Systems** | [`crypto-and-protocols`](./templates/domains/crypto-and-protocols/pack.json) | Constant-time + LLVM compiler barriers (`subtle`/`dudect`), zeroization, NIST/RFC vectors, Sans-I/O determinism, `protocol-audit` |
| **High-Assurance Systems** | [`networking-and-transport`](./templates/domains/networking-and-transport/pack.json) | Sans-I/O networking, pre-auth DoS/amplification bounds, Eclipse/Sybil diversity, `N`/`N-1` wire tests, Seeded DST, `network-audit` |
| **High-Assurance Systems** | [`systems-and-hardware`](./templates/domains/systems-and-hardware/pack.json) | Zero-alloc hot paths, 64B/128B cache/SoA/SIMD Mechanical Sympathy, flat arenas, HAL/ABI parity, `realtime-budget-audit` |
| **High-Assurance Systems** | [`numerical-and-dsp`](./templates/domains/numerical-and-dsp/pack.json) | IEEE 754 traps, FTZ/DAZ subnormals, Kahan/Welford conditioning, cross-ISA FMA/fixed-point determinism, DSP filter stability, `numerical-audit` |
| **High-Assurance Systems** | [`parsers-compilers-and-provers`](./templates/domains/parsers-compilers-and-provers/pack.json) | Fail-closed soundness, solver/directive injection guards, safe binary cursors/decompression ceilings, differential/fixpoint laws, `translator-verify` |
| **High-Assurance Systems** | [`formal-methods`](./templates/domains/formal-methods/pack.json) | Executable Hoare DbC (`check_rep()`), Bounded Model Checking (Kani/CBMC/CrossHair), TLA+/Quint/Stateright protocol specs, `model-check` |
| **High-Assurance Systems** | [`concurrency-and-resilience`](./templates/domains/concurrency-and-resilience/pack.json) | Single-Writer, 128B padding, `Acquire`/`Release` ordering, Little's Law/CoDel queues, CALM/HLC/CRDTs, POSIX & Windows NTFS atomic persistence |

---

## Repository Layout

```text
.
├── .github/workflows/validate.yml  # SHA-pinned CI validator: JSON, schema, links, version parity, tests & evals
├── README.md                       # Quickstart, wiki map, & pack catalog
├── AGENTS.md                       # Dual-mode router for agents landing in this repo
├── BOOTSTRAP.md                    # Full bootstrap (Mode 1), Add Pack (Mode 2), & Non-Destructive Upgrade (Mode 3)
├── interlinked.py                  # Zero-dep Python stdlib assembler (apply, check, upgrade + lockfile + glob shims)
├── manifest.json                   # Authoritative catalog (26 core, 7 shims, 10 stacks, 18 domains, 9 presets)
├── defaults.example.json           # Reference schema for personal ~/.interlinked.json defaults
├── tests/                          # Unit tests for interlinked.py (apply, check, upgrade, stale-ledger detection)
├── evals/                          # Empirical A/B/C benchmark harness (bare vs /init vs interlinked)
├── assets/                         # Brand artwork (interlinked-header.jpg & interlinked-logo.jpg)
├── wiki/                           # 7-page Diátaxis engineering wiki + vector SVG diagrams
└── templates/
    ├── core/                       # Universal bedrock (52-line AGENTS.md template, INDEX.md, 6 rules, 14 skills, docs, PR template)
    ├── shims/                      # Optional Windows-safe pointers (Claude, Cursor, Copilot, Gemini, Windsurf, Cline, Aider)
    ├── stacks/                     # 10 Language & compute assurance packs
    └── domains/                    # 18 Orthogonal opt-in domain packs
```

## When NOT to Use This

- **Throwaway one-off scripts (<100 lines, no Git repo):** A full `.agents/` harness adds unnecessary setup overhead for ephemeral scratch scripts.
- **Blindly installing every pack at once:** Always select *only* the packs matching your repository's active languages and traits—unused rules dilute focus without adding value.

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
