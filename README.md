# Agent Tool Boilerplate

A pure agent-driven starter kit engineered for greenfield apps, large brownfield monorepos, full-stack web platforms, and high-assurance systems (cryptographic protocols, game engines, and compilers)—built on a **Hub-and-Spoke** architecture that keeps root `AGENTS.md` permanently razor-thin (**52 lines**) while supporting unlimited modular language and domain packs.

## How to Use (Copy-Paste Prompt)

**Full Bootstrap** (from inside any new or existing target repository):

> Read `BOOTSTRAP.md` and `manifest.json` from `https://github.com/SamKeightley/agent-tool-boilerplate` (or local path `d:\-agent-tool-boilerplate`) and bootstrap this repository. Follow the non-destructive workflow, ask me only what you cannot infer from the repo, and wait for my approval on the file plan before writing files.

**Add a Pack Later** (Day-N expansion on an already-bootstrapped repo):

> Follow Mode 2 (Add Pack) in `BOOTSTRAP.md` from `https://github.com/SamKeightley/agent-tool-boilerplate` to install the `crypto-protocol` and `testing-architecture` packs into this repository.

## What Makes This Boilerplate Different

- **Permanently Lean Hub-and-Spoke Core (52-Line Root):** Root `AGENTS.md` stays strictly under 100 lines forever by routing all rules, skills, and installed packs through on-demand `.agents/INDEX.md`.
- **Deep Software Design & Supply-Chain Minimalism:** Encodes Ousterhout's *Deep Modules*, *Functional Core / Imperative Shell*, *Knowledge-DRY vs. Rule of Three*, *Build-vs-Buy 3-Zone Minimalism* (with an explicit **Zero-Dependency / Clean-Room Exception**), *Illegal States Unrepresentable*, and *Day-1 Quality Ratchets*.
- **Brownfield & Large-Codebase Mastery:** Legacy Quarantine (stops "mirrors with momentum"), `spec-feature` (lean 1-page Given/When/Then spec discovery), `safe-refactor` (characterization tests + Strangler Fig), structural-first navigation (LSP/code-graph/dep-graph), fresh-context Builder/Verifier split, and sharded subdirectory `AGENTS.md`.
- **Convergent Security, Fault & Performance Assurance:** Kills the "Infinite Audit Paradox" via `convergent-audit` + `docs/assurance-ledger.md` (deterministic gates, quote-first reachability, zero-findings permission, fresh-context retraction pass, objective verdict) plus measure-first `performance-audit`.
- **Git/GitHub Hygiene & Code-to-Docs Parity:** Enforces protected `main`, worktrees + parallel agent disjoint ownership, atomic Conventional Commits, **zero AI `Co-Authored-By` trailers**, `.git-blame-ignore-revs` history epochs, <=400-line Draft PRs with Reviewer Focus Areas, Diátaxis + Google Style Guide docs, and same-PR `sync-docs`.
- **Infinite Modular Expansion (`stacks/` + `domains/`):** Install only the language and domain packs each project genuinely uses—verified automatically by `.github/workflows/validate.yml` on every commit and PR.

## Repository Layout

```text
.
├── .github/workflows/validate.yml  # CI validator enforcing budget, schemas, frontmatter, & links
├── README.md                       # Human overview & usage prompts
├── AGENTS.md                       # Dual-mode router for agents landing in this repo
├── BOOTSTRAP.md                    # Full bootstrap + incremental Day-N Add Pack protocol
├── manifest.json                   # Machine-readable catalog of core, shims, stacks, & domains
└── templates/
    ├── core/                       # Universal bedrock (52-line AGENTS.md, INDEX.md, 5 rules, 13 skills, docs, PR template)
    ├── shims/                      # Optional Windows-safe thin pointers (Claude, Cursor, Copilot, Gemini)
    ├── stacks/                     # 5 Language assurance packs (rust, typescript-node, python, go, c-cpp)
    └── domains/                    # 12 Opt-in domain packs (general engineering + high-assurance systems)
```

## Included Packs

### Language Packs (`templates/stacks/`)
- [`rust`](templates/stacks/rust/pack.json) · [`typescript-node`](templates/stacks/typescript-node/pack.json) · [`python`](templates/stacks/python/pack.json) · [`go`](templates/stacks/go/pack.json) · [`c-cpp`](templates/stacks/c-cpp/pack.json)

### Opt-In Domain Packs (`templates/domains/`)

**General Software & Web Engineering**
- [`testing-architecture`](templates/domains/testing-architecture/pack.json) — Spec-first Red-Green TDD, `mutation-tdd` (`cargo-mutants`/`Stryker`/`mutmut`), PBT/oracles, deterministic fakes.
- [`architecture-health`](templates/domains/architecture-health/pack.json) — Deep modules, Functional Core/Imperative Shell, `architecture-review` (cognitive complexity, `jscpd` clones, dead-code gates, CI ratchets).
- [`ui-engineering`](templates/domains/ui-engineering/pack.json) — HCI craft + 3-tier design tokens, view/logic separation, 5 UI states, WCAG 2.2 AA (`axe-core` + Keyboard Tab Test), CWV/frame budgets (`ui-audit`).
- [`web-engineering`](templates/domains/web-engineering/pack.json) — Progressive enhancement, rendering modes (SSG/SSR/Islands/SPA), CSP/HSTS/CORS/SRI headers, caching/asset budgets, technical SEO (`web-audit`).
- [`api-design`](templates/domains/api-design/pack.json) — RFC 9457 error envelopes, idempotency keys, cursor pagination + bounds, rate limits, additive versioning, Unix-friendly CLIs.
- [`legacy-migration`](templates/domains/legacy-migration/pack.json) — Day-1 CI ratchets, Git churn × complexity hotspot triage, Strangler Fig slices, `.git-blame-ignore-revs` epoch lines (`legacy-modernize`).
- [`data-migrations`](templates/domains/data-migrations/pack.json) — Expand-and-Contract zero-downtime schemas, additive contracts, rollback safety.
- [`observability`](templates/domains/observability/pack.json) — Structured logging, correlation IDs, safe error separation, PII redaction, graceful shutdown.
- [`devops-release`](templates/domains/devops-release/pack.json) — Multi-stage non-root containers, SHA-pinned CI actions, dependency vetting, SemVer releases.

**High-Assurance Systems Engineering**
- [`crypto-protocol`](templates/domains/crypto-protocol/pack.json) — Consensus determinism firewall (`no_std`, no `HashMap`/floats/clocks/ambient RNG), frozen vectors, constant-time/zeroization, NIST CAVP/ACVP, ZK soundness & conservation (`protocol-audit`).
- [`game-engine`](templates/domains/game-engine/pack.json) — Zero steady-state frame allocations, binary/CPU-µs/GPU-ms budgets, fixed-timestep & rollback determinism, GPU HAL/shader ABI parity, VM sandboxing (`frame-budget-audit`).
- [`compiler-lang`](templates/domains/compiler-lang/pack.json) — Fail-closed type/effect/SMT provers, 3-stage bit-exact self-hosting fixpoints, stage parity, differential backends (C/x86-64), deterministic codegen, zero-ICE parsing (`compiler-verify`).
