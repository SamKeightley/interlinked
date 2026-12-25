![interlinked — Within cells interlinked · Universal Agent Baseline](./assets/interlinked-header.jpg)

# interlinked

> *Within cells interlinked* — a universal engineering baseline for coding agents.

A pure agent-driven engineering harness that equips any repository—greenfield, large brownfield monorepo, web platform, or high-assurance systems codebase—with a permanently lean **52-line `AGENTS.md`** hub, modular rules, on-demand skills, and Windows-safe cross-agent shims.

---

## Architecture at a Glance

![Hub-and-Spoke Agent Context Architecture](./wiki/assets/hub-and-spoke-architecture.svg)

---

## 60-Second Quickstart

**Prerequisites:** Any coding agent (Antigravity, Claude Code, Codex, Cursor, GitHub Copilot) opened inside your target repository, with read access to this repo via GitHub URL or local path.

### Option A — Full Bootstrap (One-Word Confirm)

Paste this prompt into your coding agent from inside your **target repository**:

> Read `BOOTSTRAP.md` and `manifest.json` from `https://github.com/SamKeightley/interlinked` (or local path `d:\-agent-tool-boilerplate`) and bootstrap this repository. Present the pre-selected Setup Card and wait for my `yes` (or overrides) before writing files.

> [!TIP]
> **Skip repetitive setup across multiple repos:** Save your preferred shims and Git policy once in `~/.interlinked.json` (see [`defaults.example.json`](./defaults.example.json)), or name a preset directly in your prompt—e.g., *"bootstrap with preset `systems-cleanroom` in express mode"*. Available presets: `systems-cleanroom`, `distributed-node`, `realtime-engine`, `compiler-toolchain`, `web-fullstack`, `backend-service`, `legacy-onboard`.

### Option B — Incremental Day-N Expansion (Already Bootstrapped)

> Follow Mode 2 (Add Pack) in `BOOTSTRAP.md` from `https://github.com/SamKeightley/interlinked` to install the `systems-and-hardware` and `concurrency-and-resilience` packs into this repository.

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

Install *only* the packs matching your repository's languages and orthogonal engineering traits (`manifest.json` `v11.2.0`):

### Language Assurance Packs (`templates/stacks/` — 5 Packs)
- [`rust`](./templates/stacks/rust/pack.json) · [`typescript-node`](./templates/stacks/typescript-node/pack.json) · [`python`](./templates/stacks/python/pack.json) · [`go`](./templates/stacks/go/pack.json) · [`c-cpp`](./templates/stacks/c-cpp/pack.json)

### Orthogonal Domain Packs (`templates/domains/` — 14 Packs)

| Category | Pack | Key Capabilities |
| :--- | :--- | :--- |
| **Testing & Design** | [`testing-architecture`](./templates/domains/testing-architecture/pack.json) | Red-Green TDD, `mutation-tdd`, PBT/oracles, adversarial attack suites, deterministic fakes |
| **Testing & Design** | [`architecture-health`](./templates/domains/architecture-health/pack.json) | Deep modules, `design-and-modularize` (Parnas splitting + Pattern Matrix), `architecture-review` (complexity, `jscpd`, dead code, Token-Economy Audit) |
| **Web, UI & APIs** | [`ui-engineering`](./templates/domains/ui-engineering/pack.json) | HCI craft, 3-tier tokens, 5 UI states, WCAG 2.2 AA (`axe-core` + Tab Test), `ui-audit` |
| **Web, UI & APIs** | [`web-engineering`](./templates/domains/web-engineering/pack.json) | Progressive enhancement, rendering modes, CSP/HSTS/CORS/SRI, caching, SEO, `web-audit` |
| **Web, UI & APIs** | [`api-design`](./templates/domains/api-design/pack.json) | RFC 9457 errors, idempotency keys, cursor pagination, bounds, Unix-friendly CLIs |
| **Data, Ops & Legacy** | [`legacy-migration`](./templates/domains/legacy-migration/pack.json) | Risk-stratified Git history alignment, CI ratchets, churn × complexity hotspots, `legacy-modernize` |
| **Data, Ops & Legacy** | [`data-migrations`](./templates/domains/data-migrations/pack.json) | Expand-and-Contract zero-downtime schemas, lock-safe DDL, additive wire contracts |
| **Data, Ops & Legacy** | [`observability`](./templates/domains/observability/pack.json) | Structured logging, correlation IDs, safe error separation, PII redaction, graceful shutdown |
| **Data, Ops & Legacy** | [`devops-release`](./templates/domains/devops-release/pack.json) | Hardened containers, SHA-pinned CI actions, dependency vetting, signed auto-rollback self-updates |
| **High-Assurance Systems** | [`crypto-and-protocols`](./templates/domains/crypto-and-protocols/pack.json) | Constant-time/zeroization, NIST/RFC vectors, Sans-I/O determinism, ZK/ledger soundness, `protocol-audit` |
| **High-Assurance Systems** | [`networking-and-transport`](./templates/domains/networking-and-transport/pack.json) | Sans-I/O networking, pre-auth DoS/amplification bounds, peer diversity, backpressure, Seeded DST, `network-audit` |
| **High-Assurance Systems** | [`systems-and-hardware`](./templates/domains/systems-and-hardware/pack.json) | Zero-alloc hot paths, 64-byte cache/SoA/SIMD Mechanical Sympathy, arena hierarchy, HAL/ABI parity, `realtime-budget-audit` |
| **High-Assurance Systems** | [`parsers-compilers-and-provers`](./templates/domains/parsers-compilers-and-provers/pack.json) | Fail-closed soundness, differential oracles, round-trip/idempotency/fixpoint laws, zero-ICE fuzzing, `translator-verify` |
| **High-Assurance Systems** | [`concurrency-and-resilience`](./templates/domains/concurrency-and-resilience/pack.json) | Single-Writer Principle, false-sharing prevention, lock ordering, bounded queues, atomic crash-safe writes |

---

## Repository Layout

```text
.
├── .github/workflows/validate.yml  # CI validator: JSON, pack index parity, <100L budget, frontmatter, & links
├── README.md                       # Quickstart, wiki map, & pack catalog
├── AGENTS.md                       # Dual-mode router for agents landing in this repo
├── BOOTSTRAP.md                    # Full bootstrap + incremental Day-N Add Pack runbook
├── manifest.json                   # Authoritative catalog (26 core, 4 shims, 5 stacks, 14 domains, 7 presets)
├── defaults.example.json           # Reference schema for personal ~/.interlinked.json defaults
├── assets/                         # Brand artwork (interlinked-header.jpg & interlinked-logo.jpg)
├── wiki/                           # 7-page Diátaxis engineering wiki + vector SVG diagrams
└── templates/
    ├── core/                       # Universal bedrock (52-line AGENTS.md, INDEX.md, 6 rules, 14 skills, docs, PR template)
    ├── shims/                      # Optional Windows-safe pointers (Claude, Cursor, Copilot, Gemini)
    ├── stacks/                     # 5 Language assurance packs
    └── domains/                    # 14 Orthogonal opt-in domain packs
```

## When NOT to Use This

- **Throwaway one-off scripts (<100 lines, no Git repo):** A full `.agents/` harness adds unnecessary setup overhead for ephemeral scratch scripts.
- **Blindly installing every pack at once:** Always select *only* the packs matching your repository's active languages and traits—unused rules dilute focus without adding value.

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
