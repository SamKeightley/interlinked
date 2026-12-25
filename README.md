# Agent Tool Boilerplate

A pure agent-driven starter kit engineered across the full software spectrum—from web platforms and APIs to real-time hardware/GPU/audio systems, cryptographic protocols, codecs, compilers, and large legacy monorepos—built on a **Hub-and-Spoke** architecture that keeps root `AGENTS.md` permanently razor-thin (**52 lines**) while supporting unlimited modular packs.

## How to Use (Copy-Paste Prompt)

**Full Bootstrap** (from inside any new or existing target repository):

> Read `BOOTSTRAP.md` and `manifest.json` from `https://github.com/SamKeightley/agent-tool-boilerplate` (or local path `d:\-agent-tool-boilerplate`) and bootstrap this repository. Follow the non-destructive workflow, ask me only what you cannot infer from the repo, and wait for my approval on the file plan before writing files.

**Add a Pack Later** (Day-N expansion on an already-bootstrapped repo):

> Follow Mode 2 (Add Pack) in `BOOTSTRAP.md` from `https://github.com/SamKeightley/agent-tool-boilerplate` to install the `systems-and-hardware` and `concurrency-and-resilience` packs into this repository.

## What Makes This Boilerplate Different

- **Permanently Lean Hub-and-Spoke Core (52-Line Root):** Root `AGENTS.md` stays strictly under 100 lines forever by routing all rules, skills, and installed packs through on-demand `.agents/INDEX.md`.
- **Dual-Sympathy Code (7 Laws for Humans + AI Agents):** `agent-legibility.md` optimizes source code for both human clarity and minimal LLM token waste—Locality of Behavior, literal grep-ability, explicit inline type contracts, Inverted-Pyramid file anatomy (lines 1–60 tell the story), high signal-to-token density, explicit effects, and zero junk-drawer `utils` files.
- **Deep Software Design, Modularization & Mechanical Sympathy:** Encodes Ousterhout's *Deep Modules*, Parnas's *Information Hiding* & *Connascence* file-splitting criteria, an explicit *Software Pattern Selection Matrix*, *Functional Core / Imperative Shell*, *Knowledge-DRY vs. Rule of Three*, *Build-vs-Buy 3-Zone Minimalism* (with **Zero-Dependency / Clean-Room Exception**), *Day-1 Quality Ratchets*, and hardware-level **Mechanical Sympathy** (64-byte cache lines, false-sharing prevention, arena/slab allocators, branchless SIMD, Single-Writer parallelism).
- **Scale-Invariant Agentic Orchestration & Brownfield Mastery:** `agent-orchestration` (Contract-First Fan-Out/Fan-In for 1 or N parallel agents + Clean-Room Blind Test/Impl, Differential Reference Oracles, Mutation Hardening, and Seeded DST loops), Legacy Quarantine, `spec-feature`, `safe-refactor`, structural-first navigation (LSP/code-graph/dep-graph), and sharded subdirectory `AGENTS.md`.
- **Convergent Security, Fault & Performance Assurance:** Kills the "Infinite Audit Paradox" via `convergent-audit` + `docs/assurance-ledger.md` (deterministic gates, quote-first reachability, zero-findings permission, fresh-context retraction pass, objective verdict) plus measure-first `performance-audit`.
- **Risk-Stratified Git/GitHub Hygiene & Code-to-Docs Parity:** Protected `main`, worktrees + parallel agent disjoint ownership, atomic Conventional Commits, **zero AI `Co-Authored-By` trailers**, context-aware history alignment (controlled rewrite with `git bundle` backup for solo/private repos vs. `.git-blame-ignore-revs` forward epoch for shared/public repos), <=400-line Draft PRs with Reviewer Focus Areas, Diátaxis + Google Style Guide docs, and same-PR `sync-docs`.
- **Trait-Based Modular Expansion (`stacks/` + `domains/`):** Select packs by orthogonal engineering traits rather than narrow app labels—verified automatically by `.github/workflows/validate.yml` on every commit and PR.

## Repository Layout

```text
.
├── .github/workflows/validate.yml  # CI validator enforcing budget, schemas, index parity, frontmatter, & links
├── README.md                       # Human overview & usage prompts
├── AGENTS.md                       # Dual-mode router for agents landing in this repo
├── BOOTSTRAP.md                    # Full bootstrap + incremental Day-N Add Pack protocol
├── manifest.json                   # Machine-readable catalog of core, shims, stacks, & domains
└── templates/
    ├── core/                       # Universal bedrock (52-line AGENTS.md, INDEX.md, 6 rules, 14 skills, docs, PR template)
    ├── shims/                      # Optional Windows-safe thin pointers (Claude, Cursor, Copilot, Gemini)
    ├── stacks/                     # 5 Language assurance packs (rust, typescript-node, python, go, c-cpp)
    └── domains/                    # 14 Orthogonal opt-in domain packs (application/web + high-assurance systems)
```

## Included Packs

### Language Packs (`templates/stacks/`)
- [`rust`](templates/stacks/rust/pack.json) · [`typescript-node`](templates/stacks/typescript-node/pack.json) · [`python`](templates/stacks/python/pack.json) · [`go`](templates/stacks/go/pack.json) · [`c-cpp`](templates/stacks/c-cpp/pack.json)

### Orthogonal Opt-In Domain Packs (`templates/domains/`)

**Application, Web & Delivery Engineering**
- [`testing-architecture`](templates/domains/testing-architecture/pack.json) — Spec-first Red-Green TDD, `mutation-tdd` (`cargo-mutants`/`Stryker`/`mutmut`), PBT/oracles, deterministic fakes.
- [`architecture-health`](templates/domains/architecture-health/pack.json) — Deep modules, Parnas/Connascence file splitting, Pattern Selection Matrix (`design-and-modularize`), & `architecture-review` (cognitive complexity, `jscpd` clones, dead-code gates, Token-Economy Audit, CI ratchets).
- [`ui-engineering`](templates/domains/ui-engineering/pack.json) — HCI craft + 3-tier design tokens, view/logic separation, 5 UI states, WCAG 2.2 AA (`axe-core` + Keyboard Tab Test), CWV/frame budgets (`ui-audit`).
- [`web-engineering`](templates/domains/web-engineering/pack.json) — Progressive enhancement, rendering modes (SSG/SSR/Islands/SPA), CSP/HSTS/CORS/SRI headers, caching/asset budgets, technical SEO (`web-audit`).
- [`api-design`](templates/domains/api-design/pack.json) — RFC 9457 error envelopes, idempotency keys, cursor pagination + bounds, rate limits, additive versioning, Unix-friendly CLIs.
- [`legacy-migration`](templates/domains/legacy-migration/pack.json) — Risk-stratified Git history alignment, Day-1 CI ratchets, Git churn × complexity hotspots, Strangler Fig slices (`legacy-modernize`).
- [`data-migrations`](templates/domains/data-migrations/pack.json) — Expand-and-Contract zero-downtime schemas, additive contracts, rollback safety.
- [`observability`](templates/domains/observability/pack.json) — Structured logging, correlation IDs, safe error separation, PII redaction, graceful shutdown.
- [`devops-release`](templates/domains/devops-release/pack.json) — Multi-stage non-root containers, SHA-pinned CI actions, dependency vetting, SemVer releases.

**High-Assurance Systems & Foundations**
- [`crypto-and-protocols`](templates/domains/crypto-and-protocols/pack.json) — Constant-time & zeroization, CSPRNG/AEAD, NIST/RFC vectors, Sans-I/O determinism firewalls, canonical wire formats, ZK/ledger soundness (`protocol-audit`).
- [`systems-and-hardware`](templates/domains/systems-and-hardware/pack.json) — Zero-alloc real-time loops (GPU, audio DSP, game engines, embedded, drivers), 64-byte cache-line/SoA/SIMD Mechanical Sympathy, arena/slab hierarchy, binary/RAM/CPU/GPU budgets, `unsafe`/FFI HAL quarantine, compile-time ABI parity (`realtime-budget-audit`).
- [`parsers-compilers-and-provers`](templates/domains/parsers-compilers-and-provers/pack.json) — Fail-closed soundness for checkers/validators/provers, differential oracles, round-trip/idempotency/fixpoint laws, deterministic output, zero-crash parser fuzzing (`translator-verify`).
- [`concurrency-and-resilience`](templates/domains/concurrency-and-resilience/pack.json) — Single-Writer Principle, false-sharing prevention (`align(64)`), lock-ordering hierarchies, bounded queues/backpressure, crash-safe atomic persistence, fault isolation, deterministic concurrency testing.
- [`networking-and-transport`](templates/domains/networking-and-transport/pack.json) — Sans-I/O protocol cores, hostile-wire framing bounds, pre-auth DoS & UDP amplification defenses, Eclipse/Sybil peer diversity, dual-stack/NAT/partition-heal hygiene, backpressure, & seeded DST (`network-audit`).
