![interlinked — Within cells interlinked · Universal Agent Baseline](./assets/interlinked-header.jpg)

# interlinked

> *Within cells interlinked* — a universal engineering baseline for coding agents.

**`interlinked` (`v21.3.0`)** is a **100% pure-Rust, zero-dependency** 3-Ring Hub-and-Spoke engineering harness and Sovereign Forge. The entire engine ships from a **22-crate Rust 2024 workspace** (`interlinked-*`, `drongo-*`, `mia-gpu`, `mia-ui`, and optional `--features mia-gui` workstation shell `mia-gui`) into a single unified binary (`interlinked` + CLI shorthand `il`—zero Python runtime, zero third-party `crates.io` crates, `#![forbid(unsafe_code)]` across **19/22 crates** with OS/GPU FFI strictly quarantined to 3 HAL crates: `interlinked-sandbox`, `drongo-fs`, and `mia-gpu`) with embedded catalog assets on `PATH`. Target repositories stay clean—holding only the lean `<100`-line `AGENTS.md` hub and `.agents/` catalog (`INDEX.md`, rules, skills, `interlinked.toml`, `fitness.json`, `hooks.json`) so local and cloud agents can Read and auto-discover skills. Native lifecycle hooks across 9 runtimes, 13 JIT micro-cards + DFA semantic hazard scanning, a 26-family Latent Primitives DAG ([`templates/primitives.json`](./templates/primitives.json) `v1.4`) & 12 Specialization Pillars ([`templates/specializations.json`](./templates/specializations.json) `v1.2`), the `quotient` compiler, the `drongo` Concrete-Syntax/Git/Mesh VCS, headless `lsp` + `acp-proxy` + `bridge` protocol spines, repo-confined `compile-gates`, an OS-level sandbox HAL, IPOG $t$-way `matrix` covering arrays, topological `map` analysis, a pure-Rust 3-arm `eval` harness, and **stdio + Streamable HTTP MCP (`interlinked mcp --http`)** for **Google Gemini Custom MCP Connectors** and cloud agents all run from one binary.

---

## Pure-Rust 22-Crate Engine & Zero-Dependency Install (`v21.3.0`)

Install a SHA-256-verified prebuilt binary (`linux-x86_64`, `linux-arm64`, `macos-arm64`, `macos-x86_64`, `windows-x86_64`) to `~/.interlinked/bin/interlinked` with automatic `cargo install` source fallback—or build locally with Cargo (headless or with `--features mia-gui`):

```bash
# Linux & macOS (2-step download + SHA-256 verification; pass --from-source to compile via Cargo)
curl -fsSL -o install.sh https://raw.githubusercontent.com/SamKeightley/interlinked/main/scripts/install.sh
sh install.sh && rm -f install.sh
```

```powershell
# Windows PowerShell (2-step download + SHA-256 verification; pass -FromSource to compile via Cargo)
Invoke-WebRequest -Uri https://raw.githubusercontent.com/SamKeightley/interlinked/main/scripts/install.ps1 -OutFile install.ps1
.\install.ps1; Remove-Item install.ps1
```

```bash
# Or build directly from a local checkout (0 external crates in both headless and GUI builds)
cargo install --path crates/interlinked-cli                     # Headless Ring-1 binary (interlinked + il)
cargo install --path crates/interlinked-cli --features mia-gui  # Include zero-dep mia-gpu / mia-ui / mia-gui shell

interlinked setup-global                      # Wire global hooks & MCP once across supported agent runtimes
interlinked inspect --target . --json         # Auto-detect stacks, domains, and recommended preset
interlinked init --compile-gates              # Write AGENTS.md, .agents catalog, interlinked.toml, and deterministic gates
interlinked doctor --target .                 # Score harness health (0-100 / A-F) and verify invariants
```

- **Hub + Catalog Repo Layout:** Root `AGENTS.md` stays `< 100` lines. Rules and skills live under `.agents/` so agents can Read and auto-discover them. Policy lives in `.agents/interlinked.toml` and `.agents/fitness.json` (legacy `.agents/autonomy.json` is auto-migrated read-only)—with zero vendored scripts inside your repo.
- **Latent Primitives (`v1.4`), Specializations (`v1.2`) & `quotient` Compiler (`interlinked-cortex`):** Projects rules and skills onto 26 hex-addressed CS primitive families ([`templates/primitives.json`](./templates/primitives.json) `v1.4`) and 12 composite specialization pillars ([`templates/specializations.json`](./templates/specializations.json) `v1.2`), auditing BPE token ROI via `interlinked quotient` and storing commutative `i128` `LinUCB` bandit priors + SZZ replay state in `b"ILCX"` `cortex.bin`.
- **Native Hooks, 13 JIT Micro-Cards & Headless Protocol Spine (`lsp`, `acp-proxy`, `bridge`):** Dispatches `PreToolUse`, `PostToolUse`, `SessionStart`, and `Stop` hooks in ~1–2 ms, injects `Top-2` JIT micro-cards (including `floor-guard-ratchet` anti-Goodhart guards), and serves zero-dependency stdio JSON-RPC 2.0 via `interlinked lsp` (Horizon-1/2 live security & CST diagnostics), `interlinked acp-proxy` (sandboxed Agent Client Protocol wrapper), and `interlinked bridge` (compute broker & MCP bridge backed by `interlinked-broker` and post-quantum hybrid `interlinked-crypto` / `interlinked-identity` / `interlinked-mesh-auth`).
- **`Drongo` Symbiotic CST, Monorepo Git & Mesh VCS (`drongo-*` & `interlinked drongo`):** Unifies lossless Red/Green `SymbolId(u128)` polyglot CSTs (`drongo-syntax`), BLAKE3/GitOid FastCDC + RAID-6 ECC WAL + LSM CAS (`drongo-cas`), SoA CSR Lane DAGs + DAW Layer mixing + `unbraid` + compilable `SuperpositionFork`s (`drongo-graph`), 4-mode CoW `WorkspaceOpener` (`drongo-fs`), pure-Rust `OdbReader`/`reftable` (`drongo-git`), and 3-tier QUIC/STUN/LAN P2P sync (`drongo-mesh`).
- **Optional Zero-Dep Native Workstation (`--features mia-gui`):** Compiles `interlinked-base` (`SumTree`, 128B `TextCord`, CRDT `CausalBuffer`, `ProjectionBuffer`, `DisplayPipeline`), `mia-gpu` (`LoadLibraryW`/`dlopen` DX12/Vulkan 1.3/Metal 3 HAL + `#![forbid(unsafe_code)]` RHI), `mia-ui` (`8,192`-node SoA immediate builder, 6-pass `O(N)` layout, Slug `PathTile`, Tier-C CPU strip rasterizer), and `mia-gui` (Blender planar `ScrVert`/`ScrEdge`/`ScrArea` shell hosting zero-cross-dependency `SpaceEditor` + `SpaceTerminal`, `SpaceVcs`, and `SpaceAgent`) with zero external crates; see [`docs/SPECIFICATION.md`](./docs/SPECIFICATION.md) and [`docs/architecture.md`](./docs/architecture.md).
- **OS-Level Sandbox HAL (`interlinked-sandbox`), Topological `map`, IPOG `matrix` & `eval`:** Enforces timeouts, env scrubbing, Windows Job Objects/ZeroNetAppContainer, macOS Seatbelt, and Linux `NO_NEW_PRIVS` + Landlock v4 + seccomp-bpf (`interlinked exec -- <cmd>`), alongside PageRank/Tarjan-SCC/treewidth `map`, $t$-way `matrix` covering arrays, `scan-skills`, `validate-kit`, `validate-pack`, and 3-arm `interlinked eval`.

---

## Google Gemini & Cloud Custom MCP Connector (`interlinked mcp --http`)

`interlinked` ships a zero-dependency **MCP Streamable HTTP** server (`2025-06-18` / `2025-03-26` / `2024-11-05`) alongside local stdio MCP (`interlinked mcp`), allowing **Google Gemini Custom MCP Connectors** (Gemini Enterprise / Gemini Web & API) and remote cloud agents to query your engineering catalog, run stateless diff & skill audits, and generate combinatorial test matrices over HTTPS:

```bash
# 1. Start the read-only Streamable HTTP MCP server with Bearer auth & Gemini Origin allowlist
export INTERLINKED_MCP_TOKEN="$(openssl rand -hex 32)"
interlinked mcp \
  --http 127.0.0.1:8787 \
  --endpoint /mcp \
  --allow-origin https://gemini.google.com

# 2. Expose over HTTPS via Google Cloud Run, Cloudflare Tunnel, or Caddy automatic TLS:
#    - Google Cloud Run: deploy a minimal scratch/distroless container running
#      `interlinked mcp --http 0.0.0.0:8080` with `INTERLINKED_MCP_TOKEN` from Secret Manager
#    - Cloudflare Tunnel: `cloudflared tunnel --url http://127.0.0.1:8787`
#    - Caddy TLS proxy:   `caddy reverse-proxy --from mcp.example.com --to 127.0.0.1:8787`
```

Register `https://<your-https-host>/mcp` with `Authorization: Bearer <INTERLINKED_MCP_TOKEN>` as a **Custom MCP Connector** in Google Gemini or any Streamable HTTP MCP client:

- **Fail-Closed Transport Hardening:** Non-loopback binds (`0.0.0.0` / public interfaces) require `--auth-token` or `INTERLINKED_MCP_TOKEN` verified in fixed time via SHA-256 digest comparison (unauthenticated HTTP is rejected unless `--no-auth` / `--allow-unauthenticated-loopback` is explicitly set on `127.0.0.1` / `[::1]`), reject HTTP header control bytes and untrusted `Origin` headers against DNS rebinding, issue `Mcp-Session-Id` headers on `POST /mcp` (`GET /mcp` returns stateless `405 Method Not Allowed`, `DELETE /mcp` evicts sessions), and bound request body size and JSON nesting depth.
- **14 Read-Only MCP Tools (Local Repo + Stateless Cloud Mode):** `interlinked_status`, `interlinked_verify`, `interlinked_doctor`, `interlinked_map`, `interlinked_impact`, `interlinked_autonomy_simulate`, `interlinked_get_rule`, `interlinked_list_packs`, `interlinked_receipt`, `interlinked_distill`, `interlinked_matrix`, **`interlinked_check_diff`** (stateless cloud diff/snippet oracle running all 13 JIT security & floor-guard cards, unresolved `{{PLACEHOLDER}}` checks, and secret scans), **`interlinked_scan_skills`** (accepts inline `content` or local path), and **`interlinked_catalog`** (browses and filters all 19 stacks, 44 domains, and 23 presets).
- **`interlinked://*` Resources & `interlinked_*` Workflow Prompts:** Browse `interlinked://manifest`, `interlinked://theories/frontier-theories` (alias `interlinked://frontier-theories`), `interlinked://evals/tasks`, `interlinked://core/AGENTS.md`, `interlinked://core/INDEX.md`, `interlinked://rules/<id>`, `interlinked://skills/<id>`, `interlinked://stacks/<id>`, and `interlinked://domains/<id>` directly via `resources/list` & `resources/read`, and trigger structured `prompts/get` workflows (`interlinked_review`, `interlinked_audit`, `interlinked_spec`, `interlinked_architect`).

---

## Architecture at a Glance

![Hub-and-Spoke Agent Context Architecture](./wiki/assets/hub-and-spoke-architecture.svg)

---

## 60-Second Quickstart

**Prerequisites:** Any coding agent (Antigravity, Claude Code, Codex, Cursor, GitHub Copilot, Gemini) opened inside your target repository, or the `interlinked` (`il`) binary on `PATH`.

### Option A — 1-Click Agent Bootstrap or 1-Command Native CLI

Paste this short prompt into your coding agent inside your **target repository**—the agent auto-inspects your repo and presents **clickable multiple-choice buttons** (`Multi-Agent OFF` by default):

> Bootstrap this repo from `https://github.com/SamKeightley/interlinked.git` (`BOOTSTRAP.md`).

Or run directly from your terminal with the native `interlinked` binary:

```bash
interlinked inspect --target . --json            # Detect stacks, domains, and preset
interlinked init --target . --compile-gates      # 1-command bootstrap + compile deterministic gates
interlinked budget --target .                    # Verify always-loaded token rent (< 100 lines)
```

> [!TIP]
> **Skip repetitive setup across multiple repos:** Save your preferred shims and Git policy once in `~/.interlinked.json` (see [`defaults.example.json`](./defaults.example.json)), or pass `--preset <name>` directly—e.g., `interlinked apply --preset systems-cleanroom`. Available presets (23): `systems-cleanroom`, `distributed-node`, `realtime-engine`, `compiler-toolchain`, `kernel-and-drivers`, `web-fullstack`, `backend-service`, `ai-agent-platform`, `numerical-dsp`, `cloud-infra-platform`, `mobile-app`, `embedded-firmware`, `legacy-onboard`, `game-dev`, `graphics-engine`, `high-assurance-fintech`, `wasm-plugin-runtime`, `scientific-lab`, `robotics-control`, `media-pipeline`, `document-and-publishing`, `cad-and-vector-studio`, `virtualization-and-sandbox`.

### Option B — Day-N Expansion (Mode 2), Upgrade (Mode 3), Stealth (Mode 4) & Read-Only MCP

> Follow Mode 2 (Add Pack) in `BOOTSTRAP.md` from `https://github.com/SamKeightley/interlinked` to install the `numerical-and-dsp` and `formal-methods` packs into this repository.

> Follow Mode 3 (Upgrade) in `BOOTSTRAP.md` from `https://github.com/SamKeightley/interlinked` to upgrade unmodified rules and skills cleanly via `interlinked upgrade` without overwriting our customized `AGENTS.md` or `docs/`.

> Follow Mode 4 (Stealth) in `BOOTSTRAP.md` from `https://github.com/SamKeightley/interlinked` to install locally via `.git/info/exclude` with zero `git status` diff (or expose rules read-only via `interlinked mcp` / `interlinked mcp --http`).

**Verify Expected Output:** Before writing any file (unless Express Mode has zero overwrites), the agent prints a compact 5-line Setup Card + grouped file plan and waits for `yes` or overrides. After applying, confirm:
- Root `AGENTS.md` is `< 100` lines with zero leftover `{{PLACEHOLDERS}}`.
- `.agents/INDEX.md` lists every installed core rule, skill, language pack, and domain pack.
- `.agents/handoff.md` and `.agents/.receipt.json` are ignored in `.gitignore` and zero application source files were modified.

---

## Native Lifecycle Hooks, Autonomy & Proof-of-Use Telemetry

Install deterministic lifecycle hooks non-destructively across **9 runtimes** (`interlinked install-hooks --target . --agent <name|agents|all>` or globally via `interlinked setup-global`):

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

Configure per-repo command-family policy in `.agents/interlinked.toml` (legacy `.agents/autonomy.json` is auto-migrated read-only; `L0` `supervised`, `L1` `readonly-verify`, `L2` `standard`, `L3` `branch-autonomous`, `L4` `full-autonomous`) with **fail-closed malformed-config denial**, **Unicode homograph/BiDi blocking even at `L4`**, **control-plane mutation protection** (`.git/hooks`, `.git/config`, shell RC/profile files at `L0`–`L3`), and inspect Proof-of-Use telemetry receipts in `.agents/.receipt.json`:

```bash
interlinked install-hooks --target . --agent all                # Install all 9 runtime hooks (or --agent agents / CSV / --uninstall)
interlinked autonomy show --target .                            # Inspect active L0-L4 level, allow/deny families & stop-gate status
interlinked autonomy set 3 --target .                           # Set repo autonomy (0-4 or profile name)
interlinked autonomy simulate "git pull" --target . --json      # Pure dry-run policy evaluation (zero state mutation or receipts)
interlinked autonomy allow "git pull" --target .                # Allow a command family (also: deny, remove)
interlinked schema --command doctor                             # Emit JSON Schema Draft 2020-12 for structured CLI --json outputs
interlinked tasks claim --id T-1 --owner w1 --pid 12345 --files "src/**"  # Liveness-coupled lease auto-reclaimed on dead PID
interlinked receipt --target .                                  # Inspect Proof-of-Use telemetry (.agents/.receipt.json; --reset to clear)
interlinked eval --validate                                     # Validate 3-arm empirical benchmark suite (also: --check-fixtures, --export-matrix)
```

---

## Engineering Wiki & Core Theories

Every rule and skill in this toolkit is grounded in empirical research and production systems engineering. Explore the full [**Engineering Wiki**](./wiki/Home.md), the [**Official Master Specification**](./docs/SPECIFICATION.md), and the [**17 Frontier CS & Systems Engineering Theories**](./docs/frontier-theories.md):

| Pillar & Wiki Page | Key Theories, Research & Practices Canvassed |
| :--- | :--- |
| **[00. The 12 First-Principles Laws](./wiki/00-first-principles-laws.md)** | Shannon Rate-Distortion (Token-Rent Accounting), Ashby Requisite Variety, Curry-Howard/Typestate, Rice's Theorem, Metamorphic Oracles, Lehman Subtractive Engineering, Kalman Closed Loops, Gunther USL, Little's Law/Kingman, Promise Theory Idempotency, Parnas Volatility Hiding, & Bayesian Fault Bisection. |
| **[01. Context Engineering & Hub-and-Spoke](./wiki/01-context-engineering-and-hub-and-spoke.md)** | ETH Zurich *Evaluating AGENTS.md* findings, context rot, Non-Discoverable Filter, 52-line root Hub + `.agents/INDEX.md`, Adaptive Task-Tier Routing (1/2/3), Rule Graduation (`compound-and-prune`), `audit-context`, `session-handoff`, and **Zero-Typing HCI** (KLM-GOMS, Recognition over Recall, Hick's Law, Calm `~/.interlinked.json`, Local & Remote MCP). |
| **[02. Dual-Sympathy Code & Architecture](./wiki/02-dual-sympathy-and-software-architecture.md)** | **The 7 Laws of Dual-Sympathy (Human + Agent) Code** (LoB, literal grep-ability, inline type contracts, Inverted-Pyramid file anatomy, token density, explicit effects, zero junk drawers), Ousterhout *Deep Modules*, Parnas *Information Hiding* & *Connascence* file splitting, Functional Core / Imperative Shell, Knowledge-DRY vs. Rule of Three (AHA), 3-Zone Build-vs-Buy (with Clean-Room Exception), Day-1 Quality Ratchets, Token-Economy Auditing, and the **Software Pattern Selection Matrix**. |
| **[03. Convergent Assurance, Testing & Orchestration](./wiki/03-convergent-assurance-and-testing.md)** | Ending the **Infinite Audit Paradox** (`convergent-audit` + `docs/assurance-ledger.md`), OWASP ASVS 5.0 / NIST SSDF / CWE Top 25, **Mutation Testing** (`cargo-mutants`/`Stryker`/`mutmut`, PBT/oracles), Beyond-Pass-Rate `interlinked eval` metrics, and **Opt-In Conductor → Disjoint Workers → Fan-In Orchestration** (leased Workers, Clean-Room Specifier/Builder, Differential Oracles, Seeded DST). |
| **[04. Systems, Networking & Mechanical Sympathy](./wiki/04-systems-networking-and-mechanical-sympathy.md)** | Cryptography & Sans-I/O determinism firewalls (constant-time, volatile zeroization, NIST CAVP/ACVP vectors, ZK soundness), rock-solid networking & **Seeded DST** (pre-auth DoS/amplification bounds, Eclipse/Sybil diversity, backpressure, partition healing), **Mechanical Sympathy** (64-byte cache lines, SoA, false-sharing padding, stack→arena→heap hierarchy, branchless SIMD, Single-Writer Principle, crash-safe atomic persistence), and fail-closed parsers/codecs/compilers/provers (round-trip, idempotency, 3-stage fixpoints). |
| **[05. Web, UI/UX & Documentation Craft](./wiki/05-web-ui-and-documentation-craft.md)** | Full-stack Web Platform (Progressive Enhancement, rendering modes, CSP/HSTS/CORS/SRI, caching/assets, technical SEO), UI Engineering (3-tier design tokens, view/logic separation, 5 mandatory UI states, WCAG 2.2 AA `axe-core` + Keyboard Tab Test, CWV/frame budgets), and **Documentation & Visual Craft** (Diátaxis 4 lanes, Google Developer Style Guide voice, F-pattern scanning, Cognitive Load, Dual Coding + Tufte publication-grade SVGs/Mermaid charts, and mandatory same-PR `sync-docs` parity). |
| **[06. Git/PR Hygiene & Legacy Migration](./wiki/06-git-pr-hygiene-and-legacy-migration.md)** | Trunk-Based Development, Git Worktrees & parallel disjoint file ownership, Atomic Conventional Commits (the "And" test), **Zero AI `Co-Authored-By:` policy** (copyright/DCO/Linux kernel), Reviewer-First Draft PRs (`<= 400` LOC + Reviewer Focus Areas), **Risk-Stratified Git History Alignment Matrix** (Controlled Rewrite + `git bundle` vs. `.git-blame-ignore-revs` Forward Epoch vs. Secret Purge), and 4-phase legacy modernization (Churn × Complexity Hotspots + Characterization Tests + Strangler Fig). |

![Scale-Invariant Delivery and Convergent Assurance Loop](./wiki/assets/convergent-assurance-loop.svg)

---

## 3-Ring Modular Pack Catalog

- **Ring 0 (Frozen Core — 40 Core Items):** `AGENTS.md` (52-line template), `.agents/INDEX.md`, `.agents/fitness.json`, `.agents/hooks.json`, **6 universal rules**, **24 core lifecycle skills** (including `challenge-and-frame`, `spike-uncertainty`, `doom-loop-breaker`, `rollout-and-blast-radius`, `refactor-and-seam`, `stacked-change-and-monorepo`, `pr-feedback-and-ci-resolve`, `review-change`, and `garbage-collect`) + `frontier-patterns.md` reference, living docs + `TOMBSTONES.md`, and PR template—backed by [`templates/primitives.json`](./templates/primitives.json) (`v1.4`) and [`templates/specializations.json`](./templates/specializations.json) (`v1.2`).
- **Ring 1 (Signal-Triggered Official Matrix — `manifest.json` `v21.3.0`):** **19 stacks**, **44 domains**, **23 presets**, and **10 thin shims**. Install *only* the packs matching your repository's active stacks and traits (seeding conservative stack/domain `fitnessDefaults` into `.agents/fitness.json`, per-repo `L0`–`L4` autonomy into `.agents/interlinked.toml`, and deterministic lifecycle hooks into `.agents/hooks.json` automatically).
- **Ring 2 (Open Community & Org Packs):** Author `agentskills.io`-compliant packs (`SKILL.md` + optional `scripts/`, `references/`, `assets/`) conforming to [`pack.schema.json`](./pack.schema.json) and validate schema, BPE token ROI, and supply-chain safety mechanically with `interlinked validate-pack --pack <path/to/pack.json>`, `interlinked quotient`, and `interlinked scan-skills`.

### Language, Runtime & Compute Assurance Packs (`templates/stacks/` — 19 Packs)
- **Core Systems & Apps:** [`rust`](./templates/stacks/rust/pack.json) · [`blood`](./templates/stacks/blood/pack.json) · [`typescript-node`](./templates/stacks/typescript-node/pack.json) · [`python`](./templates/stacks/python/pack.json) · [`go`](./templates/stacks/go/pack.json) · [`c-cpp`](./templates/stacks/c-cpp/pack.json)
- **Compute, Native, Enterprise & Data:** [`gpu-shaders`](./templates/stacks/gpu-shaders/pack.json) · [`zig`](./templates/stacks/zig/pack.json) · [`csharp-dotnet`](./templates/stacks/csharp-dotnet/pack.json) · [`java-kotlin-jvm`](./templates/stacks/java-kotlin-jvm/pack.json) · [`sql`](./templates/stacks/sql/pack.json)
- **Automation, Mobile, Wasm, Hermetic & Functional:** [`shell-and-automation`](./templates/stacks/shell-and-automation/pack.json) · [`swift-apple`](./templates/stacks/swift-apple/pack.json) · [`dart-flutter`](./templates/stacks/dart-flutter/pack.json) · [`react-native-modern`](./templates/stacks/react-native-modern/pack.json) · [`elixir-beam`](./templates/stacks/elixir-beam/pack.json) · [`wasm-wasi`](./templates/stacks/wasm-wasi/pack.json) · [`functional-typed`](./templates/stacks/functional-typed/pack.json) · [`nix-and-hermetic-builds`](./templates/stacks/nix-and-hermetic-builds/pack.json)

### Orthogonal Domain Packs (`templates/domains/` — 44 Packs)

| Category | Pack | Key Capabilities |
| :--- | :--- | :--- |
| **Testing, Design & Governance** | [`testing-architecture`](./templates/domains/testing-architecture/pack.json) | Red-Green TDD, `mutation-tdd` (+ zero-tool fallback & Metamorphic Oracles), PBT/oracles, adversarial suites |
| **Testing, Design & Governance** | [`architecture-health`](./templates/domains/architecture-health/pack.json) | Delta-only Parnas/Connascence splitting, `design-and-modularize`, `architecture-review` (complexity, clones, dead code, suppression ratchet) |
| **Testing, Design & Governance** | [`domain-driven-design`](./templates/domains/domain-driven-design/pack.json) | Ubiquitous Language, Bounded Contexts, Aggregates, Anti-Corruption Layers, `domain-model` skill |
| **Testing, Design & Governance** | [`engineering-governance-and-risk`](./templates/domains/engineering-governance-and-risk/pack.json) | 90-day Churn × Complexity hotspot ROI, falsifiable ADRs, debt retirement triggers, blameless COE synthesis, `hotspot-and-adr-governance` |
| **Testing, Design & Governance** | [`algorithms-and-capacity-modeling`](./templates/domains/algorithms-and-capacity-modeling/pack.json) | Worst-case asymptotics, Little's Law concurrency bounds, Kingman utilization knees, RUM storage trade-offs, `complexity-and-queue-sizing` |
| **Web, Mobile, APIs & SDKs** | [`ui-engineering`](./templates/domains/ui-engineering/pack.json) | HCI craft, 3-tier tokens, 5 UI states, WCAG 2.2 AA (`axe-core` + Tab Test), `ui-audit`, `ui-implement` |
| **Web, Mobile, APIs & SDKs** | [`web-engineering`](./templates/domains/web-engineering/pack.json) | Progressive enhancement, rendering modes, CSP/HSTS/CORS/SRI, caching, SEO, `web-audit`, `web-implement` |
| **Web, Mobile, APIs & SDKs** | [`browser-extensions-and-sandboxes`](./templates/domains/browser-extensions-and-sandboxes/pack.json) | Ephemeral Manifest V3 service workers, hostile DOM/`postMessage` cross-world isolation, narrow host grants, `mv3-ephemeral-and-ipc-security` |
| **Web, Mobile, APIs & SDKs** | [`mobile-and-client`](./templates/domains/mobile-and-client/pack.json) | Process-death restoration, offline-first sync, desktop/rich clients, `client-implement` |
| **Web, Mobile, APIs & SDKs** | [`api-design`](./templates/domains/api-design/pack.json) | RFC 9457 errors, idempotency keys, cursor pagination, `N`/`N-1` schema diff gates, `contract-and-compat` |
| **Web, Mobile, APIs & SDKs** | [`saas-integrations-and-nhi`](./templates/domains/saas-integrations-and-nhi/pack.json) | Single-writer field authority, causal ID echo-loop prevention, HMAC webhook dedup, least-privilege NHI key TTLs, `webhook-sync-and-authority` |
| **Web, Mobile, APIs & SDKs** | [`library-and-sdk-craft`](./templates/domains/library-and-sdk-craft/pack.json) | SemVer, Hyrum's Law, additive feature flags, MSRV, C-ABI/SONAME stability, SPDX, `sdk-compat` |
| **Data, Storage & AI** | [`ai-and-agent-systems`](./templates/domains/ai-and-agent-systems/pack.json) | Eval-Driven Dev, Epistemic Contrast & RLVR, SHA-256 weight pinning, quantization drift, Lethal Trifecta & MCP UX, `eval-and-tool-audit`, `distill-skill` |
| **Data, Storage & AI** | [`product-metrics-and-ai-evals`](./templates/domains/product-metrics-and-ai-evals/pack.json) | Single-source semantic KPI layer, stock-flow cohort conservation, Goodhart guardrail pairs, 4-layer AI/RAG eval funnels, `semantic-kpi-and-eval-funnel` |
| **Data, Storage & AI** | [`data-migrations`](./templates/domains/data-migrations/pack.json) | Expand-and-Contract zero-downtime schemas, lock-safe DDL, additive wire contracts, `migration-plan` |
| **Data, Storage & AI** | [`data-and-storage`](./templates/domains/data-and-storage/pack.json) | Transaction isolation anomalies, `EXPLAIN (ANALYZE, BUFFERS)` gates, RLS proofs, WAL checksums, `storage-and-query-audit` |
| **Data, Storage & AI** | [`data-pipelines-and-analytics`](./templates/domains/data-pipelines-and-analytics/pack.json) | Idempotent partition ETL, event-time watermarks, Write-Audit-Publish gates, Arrow/Parquet evolution, `pipeline-audit` |
| **DevOps, Cloud, Security & SRE** | [`security-threat-modeling`](./templates/domains/security-threat-modeling/pack.json) | STRIDE trust boundaries, deny-by-default storage authz, principal `tenant_id` binding, capability-pinned TOCTOU defense, `stride-trust-boundaries` |
| **DevOps, Cloud, Security & SRE** | [`observability`](./templates/domains/observability/pack.json) | OTel spans, cardinality caps, multi-burn SLOs, `operability-and-slo` & Mitigate-First `incident-and-forensics` |
| **DevOps, Cloud, Security & SRE** | [`devops-release`](./templates/domains/devops-release/pack.json) | Hardened containers, SHA-pinned CI, SBOM/SLSA, `cicd-and-build-hardening`, `release-and-supply-chain`, `dependency-upgrade` |
| **DevOps, Cloud, Security & SRE** | [`cloud-iac-and-finops`](./templates/domains/cloud-iac-and-finops/pack.json) | Terraform/OpenTofu/Pulumi/K8s `.tfstate` safety, least-privilege IAM, FinOps circuit breakers, `iac-and-finops-audit` |
| **DevOps, Cloud, Security & SRE** | [`privacy-and-compliance`](./templates/domains/privacy-and-compliance/pack.json) | PII minimization/classification, GDPR crypto-shredding, tamper-evident audit trails, `privacy-audit` |
| **DevOps, Cloud, Security & SRE** | [`legacy-migration`](./templates/domains/legacy-migration/pack.json) | Risk-stratified Git history alignment, CI ratchets, Parallel Change, AST codemods, `legacy-modernize`, `codemod-migrate` |
| **High-Assurance Systems & CS** | [`distributed-consensus-and-state`](./templates/domains/distributed-consensus-and-state/pack.json) | CALM coordination avoidance, $I$-confluent CRDTs, monotonic fencing tokens, Hybrid Logical Clocks (never wall-clock ordering), `consensus-and-consistency` |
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
| **High-Assurance Systems & CS** | [`kernel-and-driver-engineering`](./templates/domains/kernel-and-driver-engineering/pack.json) | IRQ/sleepability rules, Sparse `__user`/`__iomem`/`__rcu`, LKMM/RCU & Armv8/v9 barriers, DMA cacheline isolation, LIFO `ERR_PTR`, eBPF, sacred `uapi`, `kernel-and-driver-audit` |
| **High-Assurance Systems & CS** | [`compiler-and-toolchain-internals`](./templates/domains/compiler-and-toolchain-internals/pack.json) | IR `poison`/`freeze` & provenance, cross-OS target C-ABI coercion, LLVM/MLIR/GCC passes, inline `asm` & Arm64 JIT cache sync, LTO/`SHF_GNU_RETAIN`, DWARF CFI, `compiler-and-abi-audit` |
| **High-Assurance Systems & CS** | [`virtualization-and-sandboxing`](./templates/domains/virtualization-and-sandboxing/pack.json) | Hostile guest-RAM single-fetch, VirtIO ring bounds & barriers, Stage-2/EPT TLB shootdowns, IOMMU VFIO, Linux/Windows/macOS sandboxes, `sandbox-and-vmm-audit` |
| **Creative, Media, Docs & CAD** | [`media-audio-video`](./templates/domains/media-audio-video/pack.json) | Frame-indexed procedural media, integer `Flicks`/PPQ clocks, lock-free DAW audio & topological PDC, GOP seeking, premultiplied linear color/alpha, `.otio` stems, EBU R128, `media-pipeline-audit` |
| **Creative, Media, Docs & CAD** | [`document-typography-and-layout`](./templates/domains/document-typography-and-layout/pack.json) | UAX #14/#29/#24/#9 OpenType shaping & BiDi, font/PDF `ToUnicode` & incremental `xref`, $O(\log N)$ Rope/Piece-Table layout & undo, schema + raster OOXML/calc-DAGs, `document-and-layout-audit` |
| **Creative, Media, Docs & CAD** | [`cad-geometry-and-procedural`](./templates/domains/cad-geometry-and-procedural/pack.json) | Euler-Poincaré B-Rep topology & TNP provenance, QR/SVD sketch Jacobians, exact `STEP AP242` & glTF/USD, cusp-safe Bézier booleans, toroidal PBR mip roughness, `geometry-and-cad-audit` |
| **Application & Client** | [`i18n-time-and-text`](./templates/domains/i18n-time-and-text/pack.json) | Grapheme clusters, NFC identifiers, Instant/UTC/IANA clocks, ISO-4217 money, `unicode-and-locale-safety`, `temporal-and-monetary-exactness` |

---

## Repository Layout

```text
.
├── .github/workflows/validate.yml  # Pure-Rust SHA-pinned CI: zero-Python gate, fmt, clippy, validate-kit, scan-skills, eval, & 3-OS workspace matrix
├── .github/workflows/release.yml   # 5-target prebuilt release pipeline (Linux x64/arm64, macOS arm64/x64, Windows x64) + SHA256SUMS.txt
├── .github/pull_request_template.md# Reviewer-first 5-section Pull Request template
├── Cargo.toml                      # Zero-dependency 22-crate Rust 2024 workspace (unsafe_code = "forbid" across 19/22 crates; 3 HAL crates)
├── clippy.toml                     # Strict workspace Clippy configuration (cognitive-complexity-threshold = 20)
├── deny.toml                       # Zero-dependency Cargo supply-chain, license & source policy
├── rustfmt.toml                    # Workspace Rust formatting rules
├── crates/                         # 22-crate pure-Rust engine: interlinked-* (13), drongo-* (6), mia-gpu, mia-ui, & optional mia-gui (--features mia-gui)
├── scripts/install.sh              # SHA-256-verified Linux/macOS binary installer (with Cargo source fallback)
├── scripts/install.ps1             # SHA-256-verified Windows PowerShell binary installer (with Cargo source fallback)
├── README.md                       # Quickstart, 22-crate pure-Rust engine guide, Gemini MCP connector setup, wiki map, & 3-Ring catalog
├── RELEASE_NOTES.md                # Release history rolled up from conflict-free release_notes/ fragments
├── AGENTS.md                       # Dual-mode router for agents landing in this repo
├── BOOTSTRAP.md                    # Option 0 native binary + Mode 1 Bootstrap, Mode 2 Add Pack, Mode 3 Upgrade, & Mode 4 Stealth runbook
├── manifest.json                   # Authoritative catalog (40 core, 10 shims, 19 stacks, 44 domains, 23 presets)
├── pack.schema.json                # JSON Schema Draft 2020-12 for agentskills.io + fitnessDefaults Ring 1 & Ring 2 packs
├── defaults.example.json           # Reference schema for personal ~/.interlinked.json defaults
├── docs/                           # Master specification (SPECIFICATION.md), living architecture, frontier theories, assurance ledger, ADRs, & TOMBSTONES.md
├── release_notes/                  # Conflict-free append-only release-note fragments
├── evals/                          # 3-arm empirical benchmark suite (tasks.json + fixtures) driven by `interlinked eval`
├── assets/                         # Brand artwork (interlinked-header.jpg & interlinked-logo.jpg)
├── wiki/                           # 8-page Diátaxis engineering wiki (incl. 12 First-Principles Laws) + vector SVG diagrams
└── templates/
    ├── primitives.json             # v1.4 26-family Latent Primitives prerequisite DAG
    ├── specializations.json        # v1.2 12-pillar Composite CS Craft Specializations catalog
    ├── core/                       # Ring 0 Frozen Core (40 items: 52-line AGENTS.md, INDEX.md, fitness.json, hooks.json, 6 rules, 24 skills + frontier ref, docs, TOMBSTONES.md)
    ├── shims/                      # 10 Optional Windows-safe pointers (Claude, Cursor, Copilot, Gemini, Windsurf, Cline, Aider, Roo Code, Continue, JetBrains Junie)
    ├── stacks/                     # 19 Language, runtime & compute assurance packs
    └── domains/                    # 44 Orthogonal opt-in domain packs
```

## When NOT to Use This

- **Throwaway one-off scripts (<100 lines, no Git repo):** A full `.agents/` harness adds unnecessary setup overhead for ephemeral scratch scripts.
- **Blindly installing every pack at once:** Always select *only* the packs matching your repository's active languages and traits—unused rules dilute focus without adding value.

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).
