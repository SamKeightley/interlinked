![interlinked — Within cells interlinked · Universal Agent Baseline](./assets/interlinked-header.jpg)

# interlinked

> *Within cells interlinked* — a universal engineering baseline for coding agents.

**`interlinked` (`v20.0.0`)** is a 3-Ring Hub-and-Spoke engineering harness. The Day-2 engine is a **zero-dependency 7-crate Rust binary on `PATH`**. Target repositories keep the hub and catalog (`AGENTS.md` + `.agents/` rules and skills) so agents can Read and auto-discover skills. Native hooks, 13 JIT micro-cards, deterministic `compile-gates`, an OS-level sandbox HAL, IPOG $t$-way `matrix` covering arrays, topological `map` analysis (Tarjan SCC, coupling hubs, treewidth), and MCP + `distill` run through that binary. When the binary is missing, the zero-dependency Python fallback (`interlinked.py`, 30 CLI commands, TUI, localhost UI, 18-tool MCP) remains available. Vendoring `.agents/interlinked.py` is optional (`--vendor-fallback`).

---

## v20 Native Rust Engine (`interlinked`)

Build locally with Cargo (zero third-party crates). Tagged GitHub Releases are produced by `.github/workflows/release.yml` when a `v*` tag is pushed:

```bash
cargo install --path crates/interlinked-cli   # Or download a prebuilt binary from GitHub Releases
interlinked setup-global                      # Wire global hooks once across supported agent runtimes
interlinked init --compile-gates              # Write AGENTS.md, .agents catalog, interlinked.toml, and deterministic gates
interlinked sync                              # Keep compiled gates, shims, and receipts in sync on Day N
```

- **Hub + Catalog Repo Layout:** Root `AGENTS.md` stays `< 100` lines. Rules and skills live under `.agents/` so agents can Read and auto-discover them. Native policy lives in `.agents/interlinked.toml`.
- **Native Hooks & 13 JIT Micro-Cards:** Dispatches `PreToolUse`, `PostToolUse`, `SessionStart`, and `Stop` hooks and injects matching 2–3 line JIT micro-cards (including `floor-guard-ratchet` anti-Goodhart suppression/skip guards) for the file or command in flight.
- **OS-Level Sandbox HAL (`interlinked-sandbox`):** Timeouts, pipe draining, and secret env scrubbing on all platforms. Windows uses Job Objects for process-tree kill. macOS Seatbelt confines writes and denies network in `strict-no-net`. Linux uses `NO_NEW_PRIVS` + Landlock for filesystem rules and unprivileged Landlock ABI v4+ TCP rules (with `CLONE_NEWUSER | CLONE_NEWNET` fallback) for `strict-no-net`.
- **Native MCP, Topological `map` & IPOG `matrix`:** Serves repo maps (with Tarjan SCC cycles, coupling hubs vs. shared kernels, and min-fill dependency treewidth), $t$-way combinatorial covering arrays (`interlinked matrix`), verification, and `distill` telemetry over 11 read-only stdio JSON-RPC 2.0 MCP tools.
- **Python Fallback (`interlinked.py`):** When you cannot install a native binary, `interlinked.py` remains supported with all 30 CLI commands, arrow-key TUI, and localhost `ui`. Use `--vendor-fallback` only for airgap or stealth.

---

## Architecture at a Glance

![Hub-and-Spoke Agent Context Architecture](./wiki/assets/hub-and-spoke-architecture.svg)

---

## 60-Second Quickstart

**Prerequisites:** Any coding agent (Antigravity, Claude Code, Codex, Cursor, GitHub Copilot) opened inside your target repository, with access to GitHub.

### Option A — 1-Click Agent Bootstrap (Zero Typing) or Terminal TUI / Browser UI

Paste this short prompt into your coding agent (Antigravity, Claude Code, Codex, Cursor, Copilot) inside your **target repository**—the agent auto-inspects your repo and presents **clickable multiple-choice buttons** (`Multi-Agent OFF` by default):

> Bootstrap this repo from `https://github.com/SamKeightley/interlinked.git` (`BOOTSTRAP.md`).

Or run **zero-typing** directly from your terminal (once bootstrapped, `.agents/interlinked.py` lives locally in your repo):

```bash
python interlinked.py                            # 0-arg interactive Arrow-Key TUI wizard
python interlinked.py init -y --save-defaults    # 1-command zero-JSON bootstrap + save global profile
python .agents/interlinked.py ui                 # Local 127.0.0.1 Visual Control Center in your browser
```

> [!TIP]
> **Skip repetitive setup across multiple repos:** Save your preferred shims and Git policy once in `~/.interlinked.json` (see [`defaults.example.json`](./defaults.example.json)), or name a preset directly in your prompt—e.g., *"bootstrap with preset `systems-cleanroom` in express mode"*. Available presets (18): `systems-cleanroom`, `distributed-node`, `realtime-engine`, `compiler-toolchain`, `web-fullstack`, `backend-service`, `ai-agent-platform`, `numerical-dsp`, `cloud-infra-platform`, `mobile-app`, `embedded-firmware`, `legacy-onboard`, `game-dev`, `graphics-engine`, `high-assurance-fintech`, `wasm-plugin-runtime`, `scientific-lab`, `robotics-control`.

### Option B — Day-N Expansion (Mode 2), Upgrade (Mode 3), Stealth (Mode 4) & Read-Only MCP

> Follow Mode 2 (Add Pack) in `BOOTSTRAP.md` from `https://github.com/SamKeightley/interlinked` to install the `numerical-and-dsp` and `formal-methods` packs into this repository.

> Follow Mode 3 (Upgrade) in `BOOTSTRAP.md` from `https://github.com/SamKeightley/interlinked` to upgrade unmodified rules and skills cleanly via `interlinked upgrade` (Python fallback: `interlinked.py upgrade`) without overwriting our customized `AGENTS.md` or `docs/`.

> Follow Mode 4 (Stealth) in `BOOTSTRAP.md` from `https://github.com/SamKeightley/interlinked` to install locally via `.git/info/exclude` with zero `git status` diff (or expose rules read-only via `python interlinked.py mcp`).

**Verify Expected Output:** Before writing any file (unless Express Mode has zero overwrites), the agent prints a compact 5-line Setup Card + grouped file plan and waits for `yes` or overrides. After applying, confirm:
- Root `AGENTS.md` is `< 100` lines with zero leftover `{{PLACEHOLDERS}}`.
- `.agents/INDEX.md` lists every installed core rule, skill, language pack, and domain pack.
- `.agents/handoff.md` is ignored in `.gitignore` and zero application source files were modified.

---

## Native Lifecycle Hooks, Autonomy & Proof-of-Use Telemetry

Install deterministic lifecycle hooks non-destructively across **9 runtimes** (`python .agents/interlinked.py install-hooks --target . --agent <name|agents|all>`):

| Runtime (`--agent`) | Installed Hook Target | Events / Enforcement |
| :--- | :--- | :--- |
| **`antigravity`** | `.agents/hooks.json` | `SessionStart`, `PreToolUse`, `PostToolUse`, `Stop` (`--runtime antigravity`) |
| **`claude`** | `.claude/settings.json` | Native Claude Code lifecycle hooks (`--runtime claude`) |
| **`cursor`** | `.cursor/hooks.json` | Native Cursor lifecycle hooks (`--runtime cursor`) |
| **`opencode`** | `.opencode/plugins/interlinked/index.js` | Native OpenCode plugin hooks (`--runtime opencode`) |
| **`gemini`** | `.gemini/settings.json` | Native Gemini CLI lifecycle hooks (`--runtime gemini`) |
| **`codex`** | `.codex/hooks.json` | Native Codex CLI lifecycle hooks (`--runtime codex`) |
| **`copilot`** | `.github/hooks/interlinked.json` | Native GitHub Copilot hooks (`--runtime copilot`) |
| **`windsurf`** | `.windsurf/hooks.json` | Native Windsurf lifecycle hooks (`--runtime windsurf`) |
| **`git`** | `.git/hooks/{pre-commit,commit-msg}` | Managed Git commit/diff gates (`agents` installs all 8 CLIs; `all` installs all 9) |

### Per-Repo Autonomy (`L0`–`L4`), Hardened Guards & `.agents/.receipt.json` Telemetry

Configure per-repo command-family policy in `.agents/autonomy.json` (`L0` `supervised`, `L1` `readonly-verify`, `L2` `standard`, `L3` `branch-autonomous`, `L4` `full-autonomous`) with **fail-closed malformed-config denial**, **Unicode homograph/BiDi blocking even at `L4`**, **control-plane mutation protection** (`.git/hooks`, `.git/config`, shell RC/profile files at `L0`–`L3`), and inspect Proof-of-Use telemetry receipts in `.agents/.receipt.json`:

```bash
python .agents/interlinked.py install-hooks --target . --agent all       # Install all 9 runtime hooks (or --agent agents / CSV / --uninstall)
python .agents/interlinked.py autonomy show --target .                   # Inspect active L0-L4 level, allow/deny families & hook status
python .agents/interlinked.py autonomy set 3 --stop-gate enforce         # Set repo autonomy (0-4 or profile name) and Stop gate mode
python .agents/interlinked.py autonomy simulate "git pull" --json        # Pure dry-run policy evaluation (zero state mutation or receipts)
python .agents/interlinked.py autonomy allow "git pull"                  # Allow a command family (also: deny, remove, test "<cmd>", export --write)
python .agents/interlinked.py schema --command doctor                    # Emit JSON Schema Draft 2020-12 for structured CLI --json outputs
python .agents/interlinked.py tasks claim --id T-1 --owner w1 --owner-pid 12345 --files "src/**"  # Liveness-coupled lease auto-reclaimed on dead PID
python .agents/interlinked.py receipt --target .                         # Inspect Proof-of-Use telemetry (.agents/.receipt.json; --reset to clear)
```

---

## Engineering Wiki & Core Theories

Every rule and skill in this toolkit is grounded in empirical research and production systems engineering. Explore the full [**Engineering Wiki**](./wiki/Home.md) and the [**12 Frontier CS & Agentic Engineering Theories**](./docs/frontier-theories.md):

| Pillar & Wiki Page | Key Theories, Research & Practices Canvassed |
| :--- | :--- |
| **[00. The 12 First-Principles Laws](./wiki/00-first-principles-laws.md)** | Shannon Rate-Distortion (Token-Rent Accounting), Ashby Requisite Variety, Curry-Howard/Typestate, Rice's Theorem, Metamorphic Oracles, Lehman Subtractive Engineering, Kalman Closed Loops, Gunther USL, Little's Law/Kingman, Promise Theory Idempotency, Parnas Volatility Hiding, & Bayesian Fault Bisection. |
| **[01. Context Engineering & Hub-and-Spoke](./wiki/01-context-engineering-and-hub-and-spoke.md)** | ETH Zurich *Evaluating AGENTS.md* findings, context rot, Non-Discoverable Filter, 52-line root Hub + `.agents/INDEX.md`, Adaptive Task-Tier Routing (1/2/3), Rule Graduation (`compound-and-prune`), `audit-context`, `session-handoff`, and **Zero-Typing HCI** (KLM-GOMS, Recognition over Recall, Hick's Law TUI, Shneiderman Direct Manipulation `ui`, `/` slash palette, Calm `~/.interlinked.json`). |
| **[02. Dual-Sympathy Code & Architecture](./wiki/02-dual-sympathy-and-software-architecture.md)** | **The 7 Laws of Dual-Sympathy (Human + Agent) Code** (LoB, literal grep-ability, inline type contracts, Inverted-Pyramid file anatomy, token density, explicit effects, zero junk drawers), Ousterhout *Deep Modules*, Parnas *Information Hiding* & *Connascence* file splitting, Functional Core / Imperative Shell, Knowledge-DRY vs. Rule of Three (AHA), 3-Zone Build-vs-Buy (with Clean-Room Exception), Day-1 Quality Ratchets, Token-Economy Auditing, and the **Software Pattern Selection Matrix**. |
| **[03. Convergent Assurance, Testing & Orchestration](./wiki/03-convergent-assurance-and-testing.md)** | Ending the **Infinite Audit Paradox** (`convergent-audit` + `docs/assurance-ledger.md`), OWASP ASVS 5.0 / NIST SSDF / CWE Top 25, **Mutation Testing** (`cargo-mutants`/`Stryker`/`mutmut`, PBT/oracles), and **Default-On Conductor → Disjoint Workers → Two-Stage Gatekeeper Orchestration** (`orchestrate plan` co-change-aware sharding, leased Workers, deterministic `orchestrate verify` fan-in, Clean-Room Chinese-Wall Specifier/Builder, Seeded DST). |
| **[04. Systems, Networking & Mechanical Sympathy](./wiki/04-systems-networking-and-mechanical-sympathy.md)** | Cryptography & Sans-I/O determinism firewalls (constant-time, volatile zeroization, NIST CAVP/ACVP vectors, ZK soundness), rock-solid networking & **Seeded DST** (pre-auth DoS/amplification bounds, Eclipse/Sybil diversity, backpressure, partition healing), **Mechanical Sympathy** (64-byte cache lines, SoA, false-sharing padding, stack→arena→heap hierarchy, branchless SIMD, Single-Writer Principle, crash-safe atomic persistence), and fail-closed parsers/codecs/compilers/provers (round-trip, idempotency, 3-stage fixpoints). |
| **[05. Web, UI/UX & Documentation Craft](./wiki/05-web-ui-and-documentation-craft.md)** | Full-stack Web Platform (Progressive Enhancement, rendering modes, CSP/HSTS/CORS/SRI, caching/assets, technical SEO), UI Engineering (3-tier design tokens, view/logic separation, 5 mandatory UI states, WCAG 2.2 AA `axe-core` + Keyboard Tab Test, CWV/frame budgets), and **Documentation & Visual Craft** (Diátaxis 4 lanes, Google Developer Style Guide voice, F-pattern scanning, Cognitive Load, Dual Coding + Tufte publication-grade SVGs/Mermaid charts, and mandatory same-PR `sync-docs` parity). |
| **[06. Git/PR Hygiene & Legacy Migration](./wiki/06-git-pr-hygiene-and-legacy-migration.md)** | Trunk-Based Development, Git Worktrees & parallel disjoint file ownership, Atomic Conventional Commits (the "And" test), **Zero AI `Co-Authored-By:` policy** (copyright/DCO/Linux kernel), Reviewer-First Draft PRs (`<= 400` LOC + Reviewer Focus Areas), **Risk-Stratified Git History Alignment Matrix** (Controlled Rewrite + `git bundle` vs. `.git-blame-ignore-revs` Forward Epoch vs. Secret Purge), and 4-phase legacy modernization (Churn × Complexity Hotspots + Characterization Tests + Strangler Fig). |

![Scale-Invariant Delivery and Convergent Assurance Loop](./wiki/assets/convergent-assurance-loop.svg)

---

## 3-Ring Modular Pack Catalog

- **Ring 0 (Frozen Core):** `AGENTS.md` (52-line template), `.agents/INDEX.md`, `.agents/fitness.json`, 6 universal rules, 17 core lifecycle skills (including `review-change` and `garbage-collect`), living docs + `TOMBSTONES.md`.
- **Ring 1 (Signal-Triggered Official Matrix — `manifest.json` `v20.0.0`):** Install *only* the packs matching your repository's active stacks and traits (seeding conservative stack/domain `fitnessDefaults` into `.agents/fitness.json`, per-repo `L0`–`L4` autonomy into `.agents/autonomy.json`, and deterministic lifecycle hooks into `.agents/hooks.json` automatically).
- **Ring 2 (Open Community Packs & Org Overlays):** Author `agentskills.io`-compliant packs (`SKILL.md` + optional `scripts/`, `references/`, `assets/`) conforming to [`pack.schema.json`](./pack.schema.json), validate schema + supply-chain safety mechanically with `python interlinked.py validate-pack`, and layer via `--overlay` / `extends`.

### Language, Runtime & Compute Assurance Packs (`templates/stacks/` — 17 Packs)
- **Core Systems & Apps:** [`rust`](./templates/stacks/rust/pack.json) · [`typescript-node`](./templates/stacks/typescript-node/pack.json) · [`python`](./templates/stacks/python/pack.json) · [`go`](./templates/stacks/go/pack.json) · [`c-cpp`](./templates/stacks/c-cpp/pack.json)
- **Compute, Native, Enterprise & Data:** [`gpu-shaders`](./templates/stacks/gpu-shaders/pack.json) · [`zig`](./templates/stacks/zig/pack.json) · [`csharp-dotnet`](./templates/stacks/csharp-dotnet/pack.json) · [`java-kotlin-jvm`](./templates/stacks/java-kotlin-jvm/pack.json) · [`sql`](./templates/stacks/sql/pack.json)
- **Automation, Mobile, Wasm, Hermetic & Functional:** [`shell-and-automation`](./templates/stacks/shell-and-automation/pack.json) · [`swift-apple`](./templates/stacks/swift-apple/pack.json) · [`dart-flutter`](./templates/stacks/dart-flutter/pack.json) · [`elixir-beam`](./templates/stacks/elixir-beam/pack.json) · [`wasm-wasi`](./templates/stacks/wasm-wasi/pack.json) · [`functional-typed`](./templates/stacks/functional-typed/pack.json) · [`nix-and-hermetic-builds`](./templates/stacks/nix-and-hermetic-builds/pack.json)

### Orthogonal Domain Packs (`templates/domains/` — 31 Packs)

| Category | Pack | Key Capabilities |
| :--- | :--- | :--- |
| **Testing & Design** | [`testing-architecture`](./templates/domains/testing-architecture/pack.json) | Red-Green TDD, `mutation-tdd` (+ zero-tool fallback & Metamorphic Oracles), PBT/oracles, adversarial suites |
| **Testing & Design** | [`architecture-health`](./templates/domains/architecture-health/pack.json) | Delta-only Parnas/Connascence splitting, `design-and-modularize`, `architecture-review` (complexity, clones, dead code, suppression ratchet) |
| **Testing & Design** | [`domain-driven-design`](./templates/domains/domain-driven-design/pack.json) | Ubiquitous Language, Bounded Contexts, Aggregates, Anti-Corruption Layers, `domain-model` skill |
| **Web, Mobile, APIs & SDKs** | [`ui-engineering`](./templates/domains/ui-engineering/pack.json) | HCI craft, 3-tier tokens, 5 UI states, WCAG 2.2 AA (`axe-core` + Tab Test), `ui-audit`, `ui-implement` |
| **Web, Mobile, APIs & SDKs** | [`web-engineering`](./templates/domains/web-engineering/pack.json) | Progressive enhancement, rendering modes, CSP/HSTS/CORS/SRI, caching, SEO, `web-audit`, `web-implement` |
| **Web, Mobile, APIs & SDKs** | [`mobile-and-client`](./templates/domains/mobile-and-client/pack.json) | Process-death restoration, offline-first sync, desktop/rich clients, `client-implement` |
| **Web, Mobile, APIs & SDKs** | [`api-design`](./templates/domains/api-design/pack.json) | RFC 9457 errors, idempotency keys, cursor pagination, `N`/`N-1` schema diff gates, `contract-and-compat` |
| **Web, Mobile, APIs & SDKs** | [`library-and-sdk-craft`](./templates/domains/library-and-sdk-craft/pack.json) | SemVer, Hyrum's Law, additive feature flags, MSRV, C-ABI/SONAME stability, SPDX, `sdk-compat` |
| **Data, Storage & AI** | [`ai-and-agent-systems`](./templates/domains/ai-and-agent-systems/pack.json) | Eval-Driven Dev, SHA-256 weight pinning, quantization drift, `safetensors`/GGUF safety, Lethal Trifecta & MCP UX, `eval-and-tool-audit` |
| **Data, Storage & AI** | [`data-migrations`](./templates/domains/data-migrations/pack.json) | Expand-and-Contract zero-downtime schemas, lock-safe DDL, additive wire contracts, `migration-plan` |
| **Data, Storage & AI** | [`data-and-storage`](./templates/domains/data-and-storage/pack.json) | Transaction isolation anomalies, `EXPLAIN (ANALYZE, BUFFERS)` gates, RLS proofs, WAL checksums, `storage-and-query-audit` |
| **Data, Storage & AI** | [`data-pipelines-and-analytics`](./templates/domains/data-pipelines-and-analytics/pack.json) | Idempotent partition ETL, event-time watermarks, Write-Audit-Publish gates, Arrow/Parquet evolution, `pipeline-audit` |
| **DevOps, Cloud, SRE & Compliance** | [`observability`](./templates/domains/observability/pack.json) | OTel spans, cardinality caps, multi-burn SLOs, `operability-and-slo` & Mitigate-First `incident-and-forensics` |
| **DevOps, Cloud, SRE & Compliance** | [`devops-release`](./templates/domains/devops-release/pack.json) | Hardened containers, SHA-pinned CI, SBOM/SLSA, `cicd-and-build-hardening`, `release-and-supply-chain`, `dependency-upgrade` |
| **DevOps, Cloud, SRE & Compliance** | [`cloud-iac-and-finops`](./templates/domains/cloud-iac-and-finops/pack.json) | Terraform/OpenTofu/Pulumi/K8s `.tfstate` safety, least-privilege IAM, FinOps circuit breakers, `iac-and-finops-audit` |
| **DevOps, Cloud, SRE & Compliance** | [`privacy-and-compliance`](./templates/domains/privacy-and-compliance/pack.json) | PII minimization/classification, GDPR crypto-shredding, tamper-evident audit trails, `privacy-audit` |
| **DevOps, Cloud, SRE & Compliance** | [`legacy-migration`](./templates/domains/legacy-migration/pack.json) | Risk-stratified Git history alignment, CI ratchets, Parallel Change, AST codemods, `legacy-modernize`, `codemod-migrate` |
| **High-Assurance Systems & CS** | [`crypto-and-protocols`](./templates/domains/crypto-and-protocols/pack.json) | Constant-time + LLVM compiler barriers (`subtle`/`dudect`), zeroization, NIST/RFC vectors, Sans-I/O determinism, `protocol-audit` |
| **High-Assurance Systems & CS** | [`networking-and-transport`](./templates/domains/networking-and-transport/pack.json) | Sans-I/O networking, pre-auth DoS/amplification bounds, Eclipse/Sybil diversity, `N`/`N-1` wire tests, Seeded DST, `network-audit` |
| **High-Assurance Systems & CS** | [`systems-and-hardware`](./templates/domains/systems-and-hardware/pack.json) | Zero-alloc hot paths, 64B/128B cache/SoA/SIMD Mechanical Sympathy, flat arenas, HAL/ABI parity, `realtime-budget-audit` |
| **High-Assurance Systems & CS** | [`embedded-and-bare-metal`](./templates/domains/embedded-and-bare-metal/pack.json) | ISR reentrancy, MMIO `volatile`, WCET bounds, stack high-watermarks, watchdog/brownout, `firmware-audit` |
| **High-Assurance Systems & CS** | [`numerical-and-dsp`](./templates/domains/numerical-and-dsp/pack.json) | IEEE 754 traps, FTZ/DAZ subnormals, Kahan/Welford conditioning, cross-ISA fixed-point determinism, DSP filter stability, `numerical-audit` |
| **High-Assurance Systems & CS** | [`units-and-spatial`](./templates/domains/units-and-spatial/pack.json) | Dimensional unit newtypes, coordinate frames/handedness, GIS/SRID projections, geometric tolerances, `spatial-audit` |
| **High-Assurance Systems & CS** | [`parsers-compilers-and-provers`](./templates/domains/parsers-compilers-and-provers/pack.json) | Fail-closed soundness, solver/directive injection guards, safe binary cursors/decompression ceilings, differential/fixpoint laws, `translator-verify` |
| **High-Assurance Systems & CS** | [`formal-methods`](./templates/domains/formal-methods/pack.json) | Executable Hoare DbC (`check_rep()`), Bounded Model Checking (Kani/CBMC/CrossHair), TLA+/Quint/Stateright, `model-check` |
| **High-Assurance Systems & CS** | [`concurrency-and-resilience`](./templates/domains/concurrency-and-resilience/pack.json) | Single-Writer, 128B padding, bounded queues, crash-safe persistence, `concurrency-audit` |
| **High-Assurance Systems & CS** | [`game-engineering`](./templates/domains/game-engineering/pack.json) | Fixed-timestep sim, variable present, pools, spatial queries, deterministic replay, `game-loop` |
| **High-Assurance Systems & CS** | [`graphics-rendering`](./templates/domains/graphics-rendering/pack.json) | Frame graphs, resource lifetimes, color, culling/LOD, White Furnace/MIS BSDF gates, GPU capture, `frame-audit` |
| **High-Assurance Systems & CS** | [`scientific-and-research`](./templates/domains/scientific-and-research/pack.json) | Pre-registered statistics/FDR, anti-pseudoreplication, GUM metrology, unit traps, PRISMA/DOI verification, `scientific-rigor-audit` |
| **High-Assurance Systems & CS** | [`control-and-robotics`](./templates/domains/control-and-robotics/pack.json) | Control Barrier Functions (CBFs), Simplex runtime assurance, ZOH phase margins, anti-windup, damped IK, `control-safety-audit` |
| **Application & Client** | [`i18n-time-and-text`](./templates/domains/i18n-time-and-text/pack.json) | Grapheme clusters, NFC identifiers, Instant/UTC/IANA clocks, ISO-4217 money, `unicode-and-locale-safety`, `temporal-and-monetary-exactness` |

---

## Repository Layout

```text
.
├── .github/workflows/validate.yml  # SHA-pinned CI: manifest/pack/link validation, bundle check, 3-OS Python & Rust workspace matrices, ruff lint
├── .github/workflows/release.yml   # Tagged release pipeline building cross-OS interlinked binaries + SHA256SUMS
├── .github/pull_request_template.md# Reviewer-first 5-section Pull Request template
├── Cargo.toml                      # Zero-dependency 7-crate Rust 2024 workspace (unsafe_code = "forbid" across 6/7 crates)
├── clippy.toml                     # Strict workspace Clippy configuration
├── rustfmt.toml                    # Workspace Rust formatting rules
├── crates/                         # 7-crate native engine (core, policy, jit, gates, sandbox, mcp, cli)
├── README.md                       # Quickstart, v20 native engine guide, wiki map, & 3-Ring pack catalog
├── RELEASE_NOTES.md                # Release history rolled up from conflict-free release_notes/ fragments
├── AGENTS.md                       # Dual-mode router for agents landing in this repo
├── BOOTSTRAP.md                    # Option 0 native binary + Mode 1 Bootstrap, Mode 2 Add Pack, Mode 3 Upgrade, & Mode 4 Stealth runbook
├── pyproject.toml                  # Ruff lint and mypy typecheck configuration for repository maintainers
├── interlinked.py                  # Legacy built single-file zero-dep Python fallback (30 CLI commands + 18-tool MCP)
├── src/interlinked/                # Modular Python source modules compiled into interlinked.py
├── scripts/build_bundle.py         # Deterministic bundler compiling src/interlinked/ -> interlinked.py (--check in CI)
├── manifest.json                   # Authoritative catalog (34 core, 10 shims, 17 stacks, 31 domains, 18 presets)
├── pack.schema.json                # JSON Schema Draft 2020-12 for agentskills.io + fitnessDefaults Ring 1 & Ring 2 packs
├── defaults.example.json           # Reference schema for personal ~/.interlinked.json defaults
├── docs/                           # Living architecture, frontier CS theories, assurance ledger, ADRs, and Tombstone failure memory
├── release_notes/                  # Conflict-free append-only release-note fragments
├── tests/                          # Modular stdlib unittest suite (subsystem modules, test_evals.py, and seeded test_security_fuzz.py)
├── evals/                          # Automated 3-arm git-worktree benchmark harness with beyond-pass-rate metrics (--execute, --validate, --export-matrix, --score)
├── assets/                         # Brand artwork (interlinked-header.jpg & interlinked-logo.jpg)
├── wiki/                           # 8-page Diátaxis engineering wiki (incl. 12 First-Principles Laws) + vector SVG diagrams
└── templates/
    ├── core/                       # Ring 0 Frozen Core (52-line AGENTS.md, INDEX.md, fitness.json, 6 rules, 17 skills, docs, TOMBSTONES.md)
    ├── shims/                      # 10 Optional Windows-safe pointers (Claude, Cursor, Copilot, Gemini, Windsurf, Cline, Aider, Roo Code, Continue, JetBrains Junie)
    ├── stacks/                     # 17 Language, runtime & compute assurance packs
    └── domains/                    # 31 Orthogonal opt-in domain packs
```

## When NOT to Use This

- **Throwaway one-off scripts (<100 lines, no Git repo):** A full `.agents/` harness adds unnecessary setup overhead for ephemeral scratch scripts.
- **Blindly installing every pack at once:** Always select *only* the packs matching your repository's active languages and traits—unused rules dilute focus without adding value.

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
