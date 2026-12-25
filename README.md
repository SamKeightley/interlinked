# Agent Tool Boilerplate

A pure agent-driven starter kit engineered for both greenfield projects and large, complex brownfield codebases—built on a **Hub-and-Spoke** architecture that keeps root `AGENTS.md` permanently razor-thin (~50 lines) while supporting unlimited modular language and domain packs.

## How to Use (Copy-Paste Prompt)

**Full Bootstrap** (from inside any new or existing target repository):

> Read `BOOTSTRAP.md` and `manifest.json` from `https://github.com/SamKeightley/agent-tool-boilerplate` (or local path `d:\-agent-tool-boilerplate`) and bootstrap this repository. Follow the non-destructive workflow, ask me only what you cannot infer from the repo, and wait for my approval on the file plan before writing files.

**Add a Pack Later** (Day-N expansion on an already-bootstrapped repo):

> Follow Mode 2 (Add Pack) in `BOOTSTRAP.md` from `https://github.com/SamKeightley/agent-tool-boilerplate` to install the `ui-engineering` and `testing-architecture` packs into this repository.

## What Makes This Boilerplate Different

- **Permanently Lean Hub-and-Spoke Core (~50-Line Root):** Root `AGENTS.md` stays strictly under 100 lines forever by offloading the full rules/skills catalog and installed packs to on-demand `.agents/INDEX.md`.
- **Deep Software Design Built In:** Encodes Ousterhout's *Deep Modules*, *Functional Core / Imperative Shell*, *Knowledge-DRY vs. Rule of Three*, *Illegal States Unrepresentable*, and *Day-1 Quality Ratchets*.
- **Brownfield & Large-Codebase Mastery:** Legacy Quarantine (stops "mirrors with momentum"), `safe-refactor` (characterization tests on unmodified code + Strangler Fig slices), structural-first navigation (LSP/code-graph/dep-graph), fresh-context Builder/Verifier split, and monorepo sharded `AGENTS.md` support.
- **Convergent Security, Fault & Performance Assurance:** Kills the "Infinite Audit Paradox" via `convergent-audit` + `docs/assurance-ledger.md` (deterministic gates, quote-first reachability, zero-findings permission, fresh-context retraction pass, objective verdict) plus measure-first `performance-audit`.
- **Git/GitHub PR Hygiene & Code-to-Docs Parity:** Enforces protected `main`, worktree isolation, atomic Conventional Commits, <=400-line Draft PRs with Reviewer Focus Areas, Diátaxis + Google Style Guide documentation, cognitive ergonomics, and same-PR `sync-docs`.
- **Infinite Modular Expansion (`stacks/` + `domains/`):** Install only the language and domain packs each project genuinely uses—plus automated CI self-validation (`.github/workflows/validate.yml`) on this repo itself.

## Repository Layout

```text
.
├── .github/workflows/validate.yml  # CI validator enforcing budget, schemas, frontmatter, & links
├── README.md                       # Human overview & usage prompts
├── AGENTS.md                       # Dual-mode router for agents landing in this repo
├── BOOTSTRAP.md                    # Full bootstrap + incremental Day-N Add Pack protocol
├── manifest.json                   # Machine-readable catalog of core, shims, stacks, & domains
└── templates/
    ├── core/                       # Universal bedrock (~50-line AGENTS.md, INDEX.md, 5 rules, 12 skills, docs, PR template)
    ├── shims/                      # Optional Windows-safe thin pointers (Claude, Cursor, Copilot, Gemini)
    ├── stacks/                     # Language assurance packs (rust, typescript-node, python, go, c-cpp)
    └── domains/                    # Opt-in domain packs (testing, architecture, UI, data, observability, DevOps)
```

## Included Packs

### Language Packs (`templates/stacks/`)
- [`rust`](templates/stacks/rust/pack.json) · [`typescript-node`](templates/stacks/typescript-node/pack.json) · [`python`](templates/stacks/python/pack.json) · [`go`](templates/stacks/go/pack.json) · [`c-cpp`](templates/stacks/c-cpp/pack.json)

### Opt-In Domain Packs (`templates/domains/`)
- [`testing-architecture`](templates/domains/testing-architecture/pack.json) — Spec-first Red-Green TDD, `mutation-tdd` (`cargo-mutants`/`Stryker`/`mutmut`), PBT/oracles, deterministic fakes.
- [`architecture-health`](templates/domains/architecture-health/pack.json) — Deep modules, Functional Core/Imperative Shell, `architecture-review` (cognitive complexity, `jscpd` clones, dead-code gates, CI ratchets).
- [`ui-engineering`](templates/domains/ui-engineering/pack.json) — HCI craft + 3-tier design tokens, view/logic separation, 5 UI states, WCAG 2.2 AA (`axe-core` + Keyboard Tab Test), CWV/frame budgets (`ui-audit`).
- [`data-migrations`](templates/domains/data-migrations/pack.json) — Expand-and-Contract zero-downtime schemas, additive contracts, rollback safety.
- [`observability`](templates/domains/observability/pack.json) — Structured logging, correlation IDs, safe error separation, PII redaction, graceful shutdown.
- [`devops-release`](templates/domains/devops-release/pack.json) — Multi-stage non-root containers, SHA-pinned CI actions, dependency vetting, SemVer releases.
