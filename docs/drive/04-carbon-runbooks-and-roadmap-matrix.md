# Local Carbon Agent Integration Runbooks & v21 Roadmap Matrix

- **Source Artifacts (Drive Folder `04 — Implementation Bundles, Trackers & Agent Handoffs`):**
  - Google Doc: [Local Carbon Agent Integration Runbooks & Handoff Prompts](https://docs.google.com/document/d/1l19L3QQcFdtNkIr1aRfCiS3apY_0B6I0BBNOg-egq6k/edit)
  - Excel Workbook (All 5 Tabs): [Interlinked_v21_Catalog_and_Roadmap_Matrix.xlsx](https://drive.google.com/file/d/1BbRY68jnVNiftRxBkVws8FOZrkXKNYjy/view) (`19 KB` canonical workbook)
- **Companion Plan & Baseline References:** [`06-site-implementation-plan.md`](./06-site-implementation-plan.md) and [`01-git-native-shared-cortex-architecture.md`](./01-git-native-shared-cortex-architecture.md)

> [!IMPORTANT]
> **`v21.0+` / `v21.3.0` Pure-Rust Consolidation Supersession Rule:**
> Runbooks A and B were originally authored against the `v20.0.0` dual-engine (Rust + Python) tree. Live `main` (`v21.3.0`, commit `dccc0c0`) has **completely retired Python**, enforces a zero-`*.py` gate in `.github/workflows/validate.yml`, locates Ring-0 core skills at `templates/core/.agents/skills/<name>/SKILL.md` (rather than `templates/core/skills/`), and already ships `34` core items, `37` domains, `18` stacks, and `23` presets. When executing Runbooks A and B against `v21.3.0+`, **skip all legacy Python helper/test steps** (`apply_v21.py`, `apply_v21_1_skills_and_gates.py`, `scripts/build_bundle.py`, `scripts/sync_catalog_docs.py`, `interlinked.py`, and `python3 -m unittest`) and enforce their pure-Rust replacements documented in Section 1.3 and [`06-site-implementation-plan.md`](./06-site-implementation-plan.md) (Phase 0 Conflict #1, #4, #5).

---

# Part I — Local Carbon Agent Integration Runbooks & Handoff Prompts

This runbook provides exact copy-paste handoff prompts, live Rust call-site wiring checklists, and CI validation sequences for integrating the three canonical `.zip` implementation archives located in Drive Folder `04 — Implementation Bundles, Trackers & Agent Handoffs`.

## 1. Bundle Inventory Overview

### 1.1 Canonical ZIP Archives Matrix

Pull **exclusively** from the three canonical ZIP archives below (verified by exact byte/KB size and Drive file ID; ignore smaller duplicate Drive stubs `23 KB` `14hE3pUxXvisP1hITTO0bGyMT-OkCI894`, `44 KB` pre-cortex `1BMUCHlbJvwNUaE543vRQNpWAHD_NnQFm`, `14 KB` `1a8QL2LJwChbGryilu48nrgB7RFCK3Tey`, `9 KB` `1HPor147ddnCjJ5T1eP2iItPpkAPHBAuC`, and archived `36 KB` `1I_5VvFpJaHSFYbHnJDXxSB306N9dIFeC`):

| Canonical Archive Bundle | Canonical Size & Drive ID | Core Crates & Zero-Dep Rust Modules | Catalog Expansions & Presets | Packaged Tooling & Integration Specs |
| :--- | :--- | :--- | :--- | :--- |
| **`interlinked-v21-complete.zip`** | `48.0 KB` (`37` files) — `1ApF1iXR0UbbGcsav0urKK_UFNBvGwrAX` | **7 Zero-Dep Rust Modules:** `net_isolation.rs`, `command_guard.rs`, `typestate.rs`, `semantic_scanner.rs`, `orchestration_calculus.rs`, `distill_roi.rs`, `shared_cortex.rs` | `4` Ring-0 Core Skills, `5` Ring-1 Domain Packs, `3` Ring-2 Stack Packs, `2` Presets | `apply_v21.py` *(legacy)*, `scripts/sync_catalog_docs.py` *(legacy)*, `manifest.v21.patch.json`, `docs/V21_ARCHITECTURE_UPGRADE.md`, `release_notes/v21.0.0-frontier-overhaul.md` |
| **`interlinked-v21.1-research-skills-and-gates.zip`** | `22.2 KB` (`20` files) — `1oTUrdY_sn0WzPs6UtgZ4YF0zDDfpRbne` | **3 Zero-Dep Rust Modules:** `hotspot_scanner.rs`, `refactor_bisimulation.rs`, `stale_epoch_and_domain_cards.rs` | `3` Ring-0 Skills (incl. 4-cell Anti-Vibe-Coding gate upgrade), `3` Ring-1 Domain Packs, `1` Ring-2 Stack Pack | `apply_v21_1_skills_and_gates.py` *(legacy)*, `manifest.v21_1.research_expansion.json`, `docs/V21_1_RESEARCH_PACK_INTEGRATION.md`, `release_notes/v21.1.0-refactoring-saas-evals-expansion.md` |
| **`stria-phase1-workspace.zip`** | `35.8 KB` (`22` files) — `1lrbpfZCGgQIM-GzUxBKYcTblkj93fCpu` | **Standalone 6-Crate Zero-Dep Rust 2024 Workspace (`#![forbid(unsafe_code)]`):** `stria-cas`, `stria-syntax`, `stria-graph`, `stria-fs`, `stria-git`, `stria-cli` | Dual VCS Support: Git Symbiotic (`.git/stria/`) or Standalone Native (`.stria/`) | `Cargo.toml`, `README.md`, end-to-end unit & lifecycle test harnesses |

### 1.2 Module Breakdown & Exact Crate Allocation

- **`interlinked-v21-complete.zip` (`48.0 KB`):**
  - **7 Zero-Dep Rust Modules:**
    - `crates/interlinked-sandbox/src/net_isolation.rs`
    - `crates/interlinked-policy/src/command_guard.rs`
    - `crates/interlinked-gates/src/typestate.rs`
    - `crates/interlinked-jit/src/semantic_scanner.rs`
    - `crates/interlinked-mcp/src/orchestration_calculus.rs`
    - `crates/interlinked-core/src/distill_roi.rs`
    - `crates/interlinked-core/src/shared_cortex.rs`
  - **Catalog Expansion:**
    - `4` Ring-0 core skills: `challenge-and-frame`, `spike-uncertainty`, `doom-loop-breaker`, `rollout-and-blast-radius` *(remap bundle `templates/core/skills/<id>/SKILL.md` -> `templates/core/.agents/skills/<id>/SKILL.md`)*.
    - `5` Ring-1 domain packs: `distributed-consensus-and-state`, `security-threat-modeling`, `algorithms-and-capacity-modeling`, `i18n-time-and-text`, `engineering-governance-and-risk`.
    - `3` Ring-2 stack packs: `wasm-wasi`, `nix-and-hermetic-builds`, `functional-typed`.
    - `2` presets:
      - `high-assurance-fintech`: `["rust", "sql", "crypto-and-protocols", "security-threat-modeling", "distributed-consensus-and-state", "i18n-time-and-text"]`
      - `wasm-plugin-runtime`: `["rust", "wasm-wasi", "parsers-compilers-and-provers", "security-threat-modeling", "systems-and-hardware"]`
  - **Tooling & Docs:** `apply_v21.py`, `scripts/sync_catalog_docs.py`, `manifest.v21.patch.json`, `docs/V21_ARCHITECTURE_UPGRADE.md`, and `release_notes/v21.0.0-frontier-overhaul.md`.
- **`interlinked-v21.1-research-skills-and-gates.zip` (`22.2 KB`):**
  - **3 Zero-Dep Rust Modules:**
    - `crates/interlinked-core/src/hotspot_scanner.rs` (`score = churn_commits * (1.0 + bugfix_commits * 1.5) * ln(1 + branch_tokens)`)
    - `crates/interlinked-gates/src/refactor_bisimulation.rs` (`RefactorLease` 64-bit FNV-1a test assertion line pinning + `verify_stop_gate` pure `refactor:` contract check & `> 250` LOC / `>= 3` module 4-slice warning)
    - `crates/interlinked-jit/src/stale_epoch_and_domain_cards.rs` (`scan_domain_and_epoch_hazards`)
  - **Catalog Expansion:**
    - `3` Ring-0 skills: `refactor-and-seam`, `stacked-change-and-monorepo`, and upgraded `challenge-and-frame` (with 4-cell Anti-Vibe-Coding Data/Residency/RLS/Store-Compliance matrix).
    - `3` Ring-1 domain packs: `saas-integrations-and-nhi`, `product-metrics-and-ai-evals`, `browser-extensions-and-sandboxes`.
    - `1` Ring-2 stack pack: `react-native-modern`.
  - **Tooling & Docs:** `apply_v21_1_skills_and_gates.py`, `manifest.v21_1.research_expansion.json`, `docs/V21_1_RESEARCH_PACK_INTEGRATION.md`, and `release_notes/v21.1.0-refactoring-saas-evals-expansion.md`.
- **`stria-phase1-workspace.zip` (`35.8 KB`):**
  - **Standalone 6-Crate Zero-Dep Rust 2024 Workspace (`#![forbid(unsafe_code)]`):** `Cargo.toml`, `README.md`, `crates/stria-cas`, `crates/stria-syntax`, `crates/stria-graph`, `crates/stria-fs`, `crates/stria-git`, and `crates/stria-cli`.

### 1.3 Legacy Python vs. `v21.0+` / `v21.3.0` Pure-Rust Supersession Map

| Legacy Runbook Step (`v20.0` Dual-Engine Assumption) | Status on `v21.3.0` `main` | Authoritative `v21.3.0+` Pure-Rust Replacement |
| :--- | :--- | :--- |
| `python3 apply_v21.py` / `apply_v21_1_skills_and_gates.py` | **Superseded** (CI forbids tracked `*.py`) | Stage files directly via Rust/shell file copy out-of-tree; remap `templates/core/skills/` -> `templates/core/.agents/skills/`. |
| `python3 scripts/build_bundle.py [--check]` (`interlinked.py`, `src/interlinked/`) | **Retired** (`interlinked.py` removed) | Pure-Rust workspace build: `cargo build --workspace --locked` + `wasm32-wasip1` micro-core build. |
| `python3 scripts/sync_catalog_docs.py --check / --write` | **Superseded** | `interlinked sync --self --check` (and `--write`) + `cargo run --locked -p interlinked-cli -- validate-kit --target .`. |
| `python3 -m unittest discover -s tests` (`test_evals.py`, `test_security_fuzz.py`) | **Superseded** | `cargo test --workspace` + Rust security/command-guard fuzz & witness-failure test suites (`--features formal-ci`). |
| Patching `manifest.json` directly with v21.0 counts | **Reconcile Additively** | Merge net-new entries into live `v21.3.0` `manifest.json` (`34` core, `37` domains, `18` stacks, `23` presets) without overwriting `v21.3.0` packs (`blood`, `kernel-and-driver-engineering`, etc.). |

---

## 2. Runbook A — Interlinked v21.0 Complete Overhaul Prompt

Place `interlinked-v21-complete.zip` in a temporary staging path outside `.git` tracking and pass this prompt to your local Carbon agent inside your `interlinked` repository clone *(apply the Section 1.3 pure-Rust substitutions on `v21.3.0+`)*:

```text
Unpack interlinked-v21-complete.zip into a temporary staging folder (do not commit the zip or staging folder) and integrate the v21 overhaul end-to-end into this repository:

1. Inspect `docs/V21_ARCHITECTURE_UPGRADE.md` and `apply_v21.py` in the archive first, then merge the 7 new zero-dep Rust modules into the workspace crates and wire them into the actual live call sites (not just `pub mod` exports):
   - `crates/interlinked-sandbox`: wire `net_isolation` (`linux::enforce_strict_no_net` in `pre_exec` and `windows::ZeroNetAppContainer`) into `strict-no-net` execution.
   - `crates/interlinked-policy`: run `command_guard::parse_and_guard_command` ahead of command-family allowlist matching so pipeline nodes and dangerous flags (`git -c`, `--upload-pack`, subshells, BiDi) are checked independently.
   - `crates/interlinked-gates`: wire `typestate::SessionTypestate` into `PreToolUse`, `PostToolUse`, and `Stop` state persistence, including SHA-256 test pinning in `AwaitingGreen` and the 3-strike `DOOM_LOOP_BREAKER`.
   - `crates/interlinked-jit`: wire `semantic_scanner::select_jit_cards` into `PreToolUse` on file/patch content alongside path-based micro-cards.
   - `crates/interlinked-mcp` & `interlinked-core`: wire `orchestration_calculus` (USL beta coupling gate + Bayesian Ochiai fault localizer MCP tool), `distill_roi`, and `shared_cortex` (`$GIT_COMMON_DIR/interlinked/` + `refs/notes/interlinked/peers/*` OR-Set sync) into `orchestrate`, `distill`, and `mcp`.

2. Reconcile the 4 new Ring-0 core skills, 5 new domain packs, 3 new stack packs, and 2 presets with our exact `pack.schema.json` and `manifest.json` structure:
   - Either extend `pack.schema.json` cleanly to allow v21's `jitMicroCard` / `detectSignals` fields or adapt the new `pack.json` files so `validate-pack` passes cleanly.
   - Respect the `INDEX.md` line/character budget and skill-description length gates (`src/interlinked/` + `crates/`), re-bundle `interlinked.py` via `scripts/build_bundle.py`, and re-dogfood `.agents/`.

3. Wire `scripts/sync_catalog_docs.py --check` into `.github/workflows/validate.yml`, update `README.md`, `BOOTSTRAP.md`, and `wiki/` counts via `--write`, and make sure `cargo test --workspace`, `cargo clippy --workspace`, and the Python unittest + `test_security_fuzz.py` suites pass before committing.
```

### 2.1 Call-Site Verification Checklist (v21.0)

- [ ] `crates/interlinked-sandbox/src/net_isolation.rs` invoked during child/container spawn when `strict-no-net` (`NetworkMode::None` / `NetworkMode::LoopbackOnly`) policy is active *(Phase 2 hardening: also block Linux `io_uring` & `clone3` syscalls and handle Windows `NUL` redirection & `.cmd` wrappers)*.
- [ ] `crates/interlinked-policy/src/command_guard.rs` executed prior to pipeline node authorization to detect nested subshells, command substitution, Unicode BiDi overrides, and dangerous Git flags (`git -c`, `--upload-pack`, `CVE-2026-49959`).
- [ ] `crates/interlinked-gates/src/typestate.rs` tracking session phase transitions (`Framing -> AwaitingRed -> AwaitingGreen -> MutationVerify -> Verified`), enforcing SHA-256 test pinning upon entering `AwaitingGreen`, and engaging the 3-strike `DOOM_LOOP_BREAKER`.
- [ ] `crates/interlinked-jit/src/semantic_scanner.rs` integrated with the `PreToolUse` pipeline alongside path-matched micro-cards under the Top-2 entropy cap and 8-turn watermark cooldown.
- [ ] `crates/interlinked-mcp/src/orchestration_calculus.rs` exposed via `orchestrate plan` and MCP (`interlinked_fault_localize`) for Gunther USL `beta <= 0.22` sharding evaluation and Bayesian Ochiai fault localization.
- [ ] `crates/interlinked-core/src/distill_roi.rs` calculating counterfactual token-delta / Shapley lift improvements during `interlinked distill` runs.
- [ ] `crates/interlinked-core/src/shared_cortex.rs` (or `crates/interlinked-cortex` in Phase 3B with `i128` fixed-point bandit merges) establishing read/write OR-Set synchronization targeting `$GIT_COMMON_DIR/interlinked/` and `refs/notes/interlinked/peers/*`.

---

## 3. Runbook B — Interlinked v21.1 Research Skills & Gates Prompt

After v21.0 is green (or landed first as Phase 1 pure-safe modules per [`06-site-implementation-plan.md`](./06-site-implementation-plan.md)), unpack `interlinked-v21.1-research-skills-and-gates.zip` into a temporary staging folder and pass this prompt to your local Carbon agent *(omitting legacy Python steps per Section 1.3)*:

```text
Unpack `interlinked-v21.1-research-skills-and-gates.zip` into a temporary staging directory (do not commit the zip or staging folder) and integrate the v21.1 Research Expansion Pack end-to-end into this repository:

1. Run `python3 <staging>/apply_v21_1_skills_and_gates.py --self-check` and `--target .` to copy the files and verify line/description budgets, then inspect `docs/V21_1_RESEARCH_PACK_INTEGRATION.md` and `manifest.v21_1.research_expansion.json`.
2. Wire all 3 zero-dependency Rust modules into live execution call sites (not just `pub mod` exports):
   - `crates/interlinked-core/src/hotspot_scanner.rs`: expose `interlinked hotspots [--days 90] [--limit 10] [--json]` in `interlinked-cli` and `interlinked_hotspots` (read-only) in `interlinked-mcp`.
   - `crates/interlinked-gates/src/refactor_bisimulation.rs`: wire `RefactorLease` (`refactor-pure` typestate mode) into `PreToolUse` (requiring green characterization/parity tests first and blocking edits to pinned existing test assertions), `PostToolUse` (`record_test_run`), and `Stop` / `pre-commit` (`verify_stop_gate` wire-contract check + 4-slice Stacked-PR warning above 250 net LOC across >=3 modules).
   - `crates/interlinked-jit/src/stale_epoch_and_domain_cards.rs`: invoke `scan_domain_and_epoch_hazards` in `PreToolUse` alongside the semantic scanner under the existing 8-turn watermark cooldown and Top-2 card cap.
3. Reconcile the new Ring-0 skills (`refactor-and-seam`, `stacked-change-and-monorepo`, upgraded `challenge-and-frame`), 3 domain packs (`saas-integrations-and-nhi`, `product-metrics-and-ai-evals`, `browser-extensions-and-sandboxes`), and 1 stack pack (`react-native-modern`) with `manifest.json`, `pack.schema.json`, and `templates/core/INDEX.md`:
   - Respect all `INDEX.md` line/character budgets, re-bundle `interlinked.py` via `scripts/build_bundle.py`, re-dogfood `.agents/`, and refresh catalog doc counts.
   - Verify `cargo test --workspace`, `cargo clippy --workspace --all-targets`, `validate-pack`, and the Python unittest + `test_security_fuzz.py` suites all pass green before committing.
```

### 3.1 Call-Site Verification Checklist (v21.1)

- [ ] `crates/interlinked-core/src/hotspot_scanner.rs` surfaced via `interlinked hotspots [--days 90] [--limit 10] [--json]` CLI subcommands and `interlinked_hotspots` read-only MCP endpoint in `< 15 ms`.
- [ ] `crates/interlinked-gates/src/refactor_bisimulation.rs` enforcing `RefactorLease` contracts (`characterization_green` pre-condition + 64-bit FNV-1a `hash_assertion_lines` immutability pin) during `PreToolUse` and `PostToolUse`, plus `verify_stop_gate` blocking public wire/CLI/route contract changes on `refactor:` commits.
- [ ] `crates/interlinked-jit/src/stale_epoch_and_domain_cards.rs` (`scan_domain_and_epoch_hazards`) hooked into `PreToolUse` tool execution loops with 8-turn cooldown watermarks and Top-2 entropy cap intact.
- [ ] Anti-Vibe-Coding 4-cell gate (`Data/PII Class | Storage Region | Row/Tenant Authz & RLS | Store/Compliance Gate`) enforced within `challenge-and-frame` execution checks before schema or route writes.
- [ ] 4-slice Stacked-PR warning (`[1/4 seam] -> [2/4 dual-verify] -> [3/4 cutover] -> [4/4 gc]`) triggered whenever proposed modifications exceed `250` net non-mechanical LOC across `>= 3` modules.

---

## 4. Runbook C — Stria Phase 1 -> Phase 2 Standalone Workspace Prompt

Unzip `stria-phase1-workspace.zip` into a fresh `stria/` project folder (or integrate directly into `crates/stria-*` in Phase 3A with `--locked` workspace registration) and pass this prompt to your local Carbon agent:

```text
This workspace (`stria`) is our Phase-1 zero-dependency Rust 2024 prototype (`#![forbid(unsafe_code)]`) for a Concrete-Syntax & Causal-Layer VCS that operates either invisibly inside `.git/stria/` or standalone in `.stria/`.

1. Run `cargo test --workspace` and `cargo clippy --workspace --all-targets`, fixing any compiler/lint warnings under Rust 2024.
2. Add an end-to-end integration test in `crates/stria-git` / `crates/stria-cli` that runs `git init` in a temp directory, executes `stria init` and `stria save`, and shells out to real `git fsck --full` and `git log -p` + `git log refs/notes/stria/peers/local` to verify binary compatibility with standard Git tooling.
3. Build Phase 2 on top of the existing crates:
   - Live working-tree materialization when toggling layers (`stria layer on/off/solo <name>`), projecting `stria_graph::compose_striations` directly onto disk via `stria_fs::atomic_write_preserving_cache`.
   - Reading existing deflate-compressed Git loose objects & packfiles in `stria-git` (implementing full RFC 1951 inflate in zero-dep Rust) so `stria init` can ingest pre-existing Git commit history without shelling out to `git`.
   - OS Copy-on-Write workspace snapshots (`clonefile` on macOS / `FICLONE` on Linux with safe fallback) isolated in a dedicated FFI module if needed.
```

### 4.1 Implementation Milestones (Stria Phase 1 to Phase 2)

- [ ] Complete workspace-wide pass of `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings` with zero external crate dependencies under Rust 2024.
- [ ] Verified Git binary tree/commit/notes interop test via real `git fsck --full`, `git log -p`, and `git log refs/notes/stria/peers/local` passing on synthesized Stria structures.
- [ ] Pure-Rust RFC 1951 DEFLATE decompressor functional in `stria-git` for pre-existing loose object and packfile ingestion without shelling out to `git`.
- [ ] Live projection engine rendering active striations (`stria layer on/off/solo <name>`) onto the working disk safely through `stria_fs::atomic_write_preserving_cache` (preserving `(SymbolID, ContractHash)` deterministic `mtime`s) with scoped CoW FFI (`clonefile` / `FICLONE`) isolated strictly to `stria-fs`.

---

## 5. Pre-Commit & CI Gate Verification Checklist

1. **`cargo fmt --all -- --check` & `cargo test --workspace`** — All zero-dep Rust unit and integration suites pass across `interlinked` and `stria`.
2. **`cargo clippy --workspace --all-targets -- -D warnings`** — Zero lint warnings under strict workspace `clippy.toml` (`unwrap_used = "deny"`, `expect_used = "deny"`, `panic = "deny"`, `cognitive_complexity = "deny"` at threshold `20`) and `#![forbid(unsafe_code)]` across all logic crates (confining audited OS FFI strictly to `interlinked-sandbox` and `stria-fs`).
3. **`interlinked sync --self --check` & `interlinked validate-pack` & `cargo run --locked -p interlinked-cli -- validate-kit --target .`** — Zero catalog count drift across `manifest.json`, `README.md`, `BOOTSTRAP.md`, and `wiki/`; zero broken relative Markdown links (`interlinked verify`); all budgets pass *(supersedes legacy `python3 scripts/sync_catalog_docs.py --check` and `python3 scripts/build_bundle.py --check`)*.
4. **Rust Security & Fuzz Suites (`cargo test --workspace` / `--features formal-ci`)** — All shell/flag escape vectors (`CVE-2026-49959`, subshells, BiDi), sandbox `NetworkMode` gates, and Stateright/Kani/Alloy state-machine invariants pass green *(supersedes legacy `python3 -m unittest discover -s tests` / `test_evals.py` / `test_security_fuzz.py`)*.

---

# Part II — `Interlinked_v21_Catalog_and_Roadmap_Matrix.xlsx` (Complete 5-Tab Reconstruction)

Reconstructed verbatim from the canonical 5-tab engineering workbook (`1BbRY68jnVNiftRxBkVws8FOZrkXKNYjy`).

## Tab 1: `Executive Dashboard`

**Header:** *Interlinked v21 & Stria — Engineering Workspace Executive Dashboard: Live summary across roadmap milestones, 3-Ring catalog expansion, JIT hazard coverage, and Stria crates.*

### 1A. Top-Level KPI Summary

| Total Roadmap PRs | Total Packaged Modules | New / Upgraded Catalog Items | Budget Compliance Pass |
| :---: | :---: | :---: | :---: |
| **`9`** (`PR-01`..`PR-09`) | **`85`** | **`18`** (`6` Ring-0 + `8` Ring-1 + `4` Ring-2) | **`18/18` (`100%`)** |

### 1B. Catalog Tier & Subsystem Artifact Breakdown

| Catalog Tier / Subsystem | Artifact Count | Scope & Budget Constraint |
| :--- | :---: | :--- |
| **Ring 0 — Core Skills** | `6` | `challenge-and-frame` (v21.0 + v21.1), `spike-uncertainty`, `doom-loop-breaker`, `rollout-and-blast-radius`, `refactor-and-seam`, `stacked-change-and-monorepo` (`<= 110`-char `INDEX.md`, `<= 120`-line `SKILL.md`) |
| **Ring 1 — Domain Packs** | `8` | `5` v21.0 domains + `3` v21.1 research domains (`<= 45`-token `jitMicroCard`, `<= 110`-char trigger) |
| **Ring 2 — Stack Packs** | `4` | `wasm-wasi`, `nix-and-hermetic-builds`, `functional-typed`, `react-native-modern` |
| **JIT Hazard Micro-Cards** | `9` | `4` AST/lexical cards (`semantic_scanner.rs`) + `5` stale-epoch/domain cards (`stale_epoch_and_domain_cards.rs`) |
| **Stria Rust Crates** | `6` | `stria-cas`, `stria-syntax`, `stria-graph`, `stria-fs`, `stria-git`, `stria-cli` |

### 1C. `v20.0 -> v21.1` Architectural Lift Summary (Reconciled with `v21.3.0`)

- **Ambient Prompt Budget Preserved:** Keeps root `AGENTS.md` strictly `< 100` lines (`52`-line canonical template) with zero ambient bloat while adding `+10` zero-dependency Rust control modules (`7` in v21.0 + `3` in v21.1).
- **Deterministic Control-Loop Upgrades:** Closes Linux/Windows `strict-no-net` OS sandbox asymmetries, replaces prefix shell matching with structural POSIX AST + binary flag guarding, enforces Curry-Howard `AwaitingRed` / `AwaitingGreen` / `RefactorPure` test-assertion pinning, routes sub-millisecond DFA + Stale-Epoch JIT micro-cards, adds Gunther USL `beta <= 0.22` sharding gates + Bayesian Ochiai fault localization, introduces invisible `$GIT_COMMON_DIR/interlinked/` + `refs/notes/interlinked/peers/*` OR-Set swarm memory, and ships the 6-crate Stria concrete-syntax VCS prototype.
- **Live `v21.3.0` Baseline Note:** Live `main` already incorporates `34` core items, `37` domains, `18` stacks, and `23` presets in pure Rust; the net-new skills/packs below merge additively per [`06-site-implementation-plan.md`](./06-site-implementation-plan.md).

---

## Tab 2: `PR Execution Roadmap` (`PR-01` to `PR-09`, 85 Modules)

**Header:** *Interlinked v21.0 / v21.1 & Stria — Master Execution Roadmap: Dependency-ordered pull request sequence, crate targets, verification oracles, and effort estimates.*

| PR ID | Release | Milestone Title | Target Crates / Paths | Priority | Status | Est. Modules | Verification Oracle & Exit Gate |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: | :--- |
| **`PR-01`** | `v21.0` | Single-Source Truth & Catalog Count Lock | `crates/interlinked-cli`, `scripts/sync_catalog_docs.py` *(Rust `sync --self` on v21.3+)* | `P0 - Critical` | `Ready to Wire` | `3` | `interlinked sync --self --check` passes in `<10ms` with zero `README`/`manifest` drift |
| **`PR-02`** | `v21.0` | Cross-OS `strict-no-net` Sandbox & POSIX Command Guard | `crates/interlinked-sandbox`, `crates/interlinked-policy` | `P0 - Critical` | `Ready to Wire` | `4` | Linux `seccomp-bpf` + Windows AppContainer block `AF_INET`/`AF_INET6`; `command_guard` blocks `git -c` |
| **`PR-03`** | `v21.0` | Session Typestate Automata & DFA Semantic JIT | `crates/interlinked-gates`, `crates/interlinked-jit` | `P0 - Critical` | `Ready to Wire` | `4` | SHA-256 test pinning in `AwaitingGreen`; 3-strike `DOOM_LOOP_BREAKER`; `<300us` DFA hazard scan |
| **`PR-04`** | `v21.0` | USL Orchestration Gate, Shared Cortex & Fault Localizer | `crates/interlinked-mcp`, `crates/interlinked-core` | `P1 - High` | `Ready to Wire` | `4` | USL `beta <= 0.22` gate; `READ_ONLY_BOUNDARY` stubs; Ochiai localizer; `refs/notes/interlinked` OR-Set |
| **`PR-05`** | `v21.0` | Counterfactual Token-ROI Distill Compiler | `crates/interlinked-core`, `evals/` | `P1 - High` | `Ready to Wire` | `3` | Causal turn-triples in `.receipt.json`; zero-lift ablation flags; late-discovery JIT promotion |
| **`PR-06`** | `v21.0` | Ring-0, Ring-1 & Ring-2 v21.0 Catalog Expansion | `templates/{core,domains,stacks}`, `pack.schema.json` | `P1 - High` | `Packaged in ZIP` | `19` | `validate-pack` passes `<=110`-char `INDEX.md` & `<=45`-token `jitMicroCard` gates |
| **`PR-07`** | `v21.1` | Hotspot Engine, `RefactorPure` Bisimulation & Stale-Epoch JIT | `crates/interlinked-{core,gates,jit}`, `templates/` | `P1 - High` | `Packaged in ZIP` | `20` | `interlinked hotspots` `<15ms`; `RefactorPure` pins assertions & wire contracts; 7 new packs pass |
| **`PR-08`** | `Stria 0.1` | Stria Phase-1 Concrete-Syntax & `.git/stria` Bridge | `stria/crates/stria-{cas,syntax,graph,fs,git,cli}` | `P1 - High` | `Packaged in ZIP` | `22` | `cargo test --workspace`, `clippy` (`#![forbid(unsafe_code)]`), and `git fsck --full` parity pass |
| **`PR-09`** | `Stria 0.2` | Live CoW Layer Materialization & Pure-Rust Inflate | `stria/crates/stria-{fs,git,cli}` | `P2 - Planned` | `Specified` | `6` | `stria layer on/off/solo` preserves compiler `mtime`s; RFC 1951 packfile ingestion passes |
| **`TOTAL`** | — | **All Packaged & Specified Milestones** | — | — | — | **`85`** | **100% deterministic exit-oracle coverage across all 9 PR slices** |

---

## Tab 3: `Skill & Pack Catalog` (All 18 Items with Exact Character Budgets)

**Header:** *Interlinked v21.0 + v21.1 — Expanded 3-Ring Skill & Pack Catalog: Progressive-disclosure budget compliance: `INDEX.md` trigger `<= 110` chars, 3-line JIT Micro-Card `<= 45` tokens, `SKILL.md` `<= 120` lines.*

| Artifact Name | Ring / Category | Release | Primary Source / First-Principles Basis | `INDEX.md` Trigger Description (`<= 110` chars) | Char Count | Budget Check | Deterministic Gate / Oracle |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| `challenge-and-frame` | Ring 0 - Core Skill | `v21.0 + v21.1` | Bezos Type-1/2 Doors + Fively Anti-Vibe-Coding Audit | `Trigger on ambiguous, architectural (Tier-3), or greenfield prompts BEFORE editing code.` | `88` | `PASS` | 4-Cell PII/Residency/RLS/Store matrix before schema or route writes |
| `spike-uncertainty` | Ring 0 - Core Skill | `v21.0` | Theory of Constraints + Bayesian EVPI Variance Reduction | `Trigger on multi-step tasks with unproven external APIs, perf bounds, or tricky invariants.` | `91` | `PASS` | `<50`-line falsifiable probe before scaffolding CLI/DTO boilerplate |
| `doom-loop-breaker` | Ring 0 - Core Skill | `v21.0` | Kalman Filter Divergence + Bayesian Fault Bisection | `Auto-triggered by PostToolUse after >=3 consecutive failures on the same gate/test, or manual.` | `94` | `PASS` | 3-strike `src/**` lock until 4-line hypothesis bisection table emitted |
| `rollout-and-blast-radius` | Ring 0 - Core Skill | `v21.0` | Promise Theory + Strangler-Fig Compartmentalization | `Trigger before modifying stateful paths, external integrations, auth, or hot-path code.` | `87` | `PASS` | Feature kill-switch + single-commit rollback + `assurance-ledger` debt trigger |
| `refactor-and-seam` | Ring 0 - Core Skill | `v21.1` | OpenHands 4-Stage Loop + Feathers Seams + Bisimulation | `Trigger before refactoring legacy/complex code: enforce hotspots, seams, differential parity, pure diffs.` | `105` | `PASS` | `RefactorPure` SHA-256 test assertion lock + differential `f_old==f_new` fuzzing |
| `stacked-change-and-monorepo` | Ring 0 - Core Skill | `v21.1` | Graphite Stacked PRs + Single-Version Policy (SVP) | `Trigger when changes exceed ~250 LOC, span >=3 modules, or modify shared monorepo packages/dependencies.` | `104` | `PASS` | 4-slice DAG warning (`>250` LOC / `>=3` modules) + `workspace:*` SVP check |
| `distributed-consensus-and-state` | Ring 1 - Domain Pack | `v21.0` | CALM Theorem, CRDTs, Monotonic Fencing, HLCs | `Use when building distributed state, leases, sagas, queues, or multi-node replication.` | `86` | `PASS` | Simulated network nemesis test; ban `SystemTime::now()` in ordering code |
| `security-threat-modeling` | Ring 1 - Domain Pack | `v21.0` | STRIDE Trust Boundaries + Capability Tenant Isolation | `Use when designing authz, multi-tenant queries, public endpoints, or untrusted parsers.` | `87` | `PASS` | Negative cross-tenant isolation test + trust-boundary deserializer fuzzing |
| `algorithms-and-capacity-modeling` | Ring 1 - Domain Pack | `v21.0` | Asymptotic Bounds + Little's Law + Kingman Queue Knee | `Use when sizing queues, caches, batch jobs, or attacker-controlled collection loops.` | `84` | `PASS` | Empirical `N=10^2..10^4` scaling ratio `<1.5x` curve; ban unbounded queues |
| `i18n-time-and-text` | Ring 1 - Domain Pack | `v21.0` | UAX #29 Graphemes, NFC/NFKC, tzdb & ISO-4217 Minor Units | `Use when handling user text truncation, identifiers, timezones, schedules, or money.` | `84` | `PASS` | Ban `f32`/`f64` on money; BiDi/ZWJ/Turkish-I/DST fold-gap test vectors |
| `engineering-governance-and-risk` | Ring 1 - Domain Pack | `v21.0` | CodeScene Hotspot Economics + ADR Falsification | `Use when adding dependencies, changing public schemas, triaging debt, or writing ADRs.` | `86` | `PASS` | Require ADR on workspace dep/schema diffs; 90d churn x complexity ratchet |
| `saas-integrations-and-nhi` | Ring 1 - Domain Pack | `v21.1` | Fively Single-Writer SaaS Sync + Zero-Trust NHI | `Use when integrating webhooks, OAuth/API clients, CRM/ERP syncs, or service tokens.` | `83` | `PASS` | 3x webhook replay + echo-loop convergence test; ban unscoped root keys |
| `product-metrics-and-ai-evals` | Ring 1 - Domain Pack | `v21.1` | Fively Semantic KPI Layer + 4-Layer AI Guardrail Funnel | `Use when building analytics, billing KPIs, dashboards, RAG pipelines, or AI assistants.` | `87` | `PASS` | Ban inline UI KPI SQL; require 4-layer AI eval + Goodhart guardrail pair |
| `browser-extensions-and-sandboxes` | Ring 1 - Domain Pack | `v21.1` | Fively Manifest V3 Ephemeral Workers + Isolated Worlds | `Use when building Chrome/Safari/Edge WebExtensions, content scripts, or MV3 workers.` | `84` | `PASS` | Ban MV3 top-level mutable globals & `unsafe-eval`; spoofed-origin RPC test |
| `wasm-wasi` | Ring 2 - Stack Pack | `v21.0` | WIT Component Model + WASI Capability Sandboxing | `Use when targeting wasm32-wasip1/p2, WIT interfaces, Wasmtime, or plugin sandboxes.` | `83` | `PASS` | Guest pointer bounds check + fuel/epoch interruption budget enforcement |
| `nix-and-hermetic-builds` | Ring 2 - Stack Pack | `v21.0` | Hermetic Derivations + Fixed-Output Reproducibility | `Use when authoring Nix flakes, derivations, Bazel modules, or reproducible CI builds.` | `85` | `PASS` | Pure derivation check + `buildInputs` vs `nativeBuildInputs` cross-check |
| `functional-typed` | Ring 2 - Stack Pack | `v21.0` | Total Functions + Tail-Mod-Cons + Algebraic Effects | `Use when writing OCaml, Haskell, F#, Gleam, or functional Scala modules.` | `72` | `PASS` | Exhaustive pattern-match gate; ban partial `head`/`fromJust`; thunk strictness |
| `react-native-modern` | Ring 2 - Stack Pack | `v21.1` | Fively React Native 0.76-0.84+ JSI/Fabric/TurboModules | `Use when building React Native/Expo apps: target JSI, Fabric, TurboModules, Hermes V1.` | `86` | `PASS` | AST ban on legacy Async Bridge `NativeModules` & `findNodeHandle`; `<8ms` JSI |

---

## Tab 4: `JIT Micro-Cards & Triggers` (All 9 Hazard Cards)

**Header:** *Sub-Millisecond `PreToolUse` Semantic & Stale-Epoch JIT Micro-Card Registry: Top-2 entropy cap per tool turn + 8-turn session watermark cooldown in `crates/interlinked-jit`.*

| Card Tag | Scanner Module | Lexical / AST Trigger Signals | Severity Weight | Cooldown Turns | 3-Line Invariant Payload (`<= 45` tokens) |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `[JIT:MEMORY-CONCURRENCY]` | `semantic_scanner.rs` | `unsafe`, `transmute`, `MaybeUninit`, `Ordering::Relaxed`, `Atomic`, `mmap`, `repr(packed)` | `10` | `8` | Require `// SAFETY:` invariant proof on every `unsafe` block; forbid `Ordering::Relaxed` sync without `Acquire`/`Release` fence; pad cross-thread atomics to 64B/128B. |
| `[JIT:CRYPTO-SOUNDNESS]` | `semantic_scanner.rs` | `subtle::`, `hmac`, `aes`, `chacha`, `ed25519`, `argon2`, `Math.random`, `zeroize`, `jwt` | `10` | `8` | Never branch or index memory on secret bytes (use `subtle::ConstantTimeEq`); zeroize secret buffers on drop; reject non-CSPRNG generators. |
| `[JIT:NUMERICS-UNITS]` | `semantic_scanner.rs` | `f32`, `f64`, `NaN`, `EPSILON`, `atan2`, `fft`, `srid`, `lat`, `lon`, `currency`, `price_cents` | `8` | `8` | Never use `==` on floats, float types for money, or naive `sum+=x` over `>10^3` items (use Kahan/Welford); wrap physical units & SRIDs in newtypes. |
| `[JIT:PARSER-STORAGE]` | `semantic_scanner.rs` | `SELECT`, `execute(`, `IsolationLevel`, `serde_json::from_`, `nom::`, `flate2`, `zstd`, `eval(` | `9` | `8` | Enforce byte/recursion/decompression ceilings BEFORE allocation; parameterize queries; declare transaction isolation & check `EXPLAIN BUFFERS`. |
| `[JIT:RN-NEW-ARCH]` | `stale_epoch_and_domain_cards.rs` | `NativeModules`, `BatchedBridge`, `findNodeHandle`, `TurboModule`, `Fabric`, `react-native` | `9` | `8` | Target React Native JSI + Fabric + Codegen TurboModules + Hermes V1 ONLY; ban legacy Async Bridge APIs; keep UI worklets `<8ms`. |
| `[JIT:VIBE-AUTHZ-RLS]` | `stale_epoch_and_domain_cards.rs` | `CREATE TABLE`, `supabase`, `prisma`, `firebase`, `app.post(`, `router.get(` | `10` | `8` | Enforce deny-by-default Row-Level Security (RLS) & verified principal `tenant_id` binding on every table/query; classify PII residency upfront. |
| `[JIT:SAAS-NHI]` | `stale_epoch_and_domain_cards.rs` | `stripe`, `hubspot`, `salesforce`, `webhook`, `idempotency_key`, `service_account`, `api_key` | `8` | `8` | Assign ONE canonical Source-of-Truth owner per field + causal event IDs; scope NHI tokens to least-privilege with rotation; verify HMAC + replay dedup. |
| `[JIT:METRICS-EVALS]` | `stale_epoch_and_domain_cards.rs` | `mrr`, `churn`, `csat`, `containment`, `dashboard`, `kpi`, `rag`, `eval` | `7` | `8` | Read business & AI KPIs from ONE canonical semantic layer; pair every target metric with an opposing Goodhart guardrail (abandonment/reopen/CSAT). |
| `[JIT:BROWSER-EXT]` | `stale_epoch_and_domain_cards.rs` | `manifest_version: 3`, `chrome.runtime`, `browser.tabs`, `content_scripts`, `postMessage` | `8` | `8` | Treat MV3 service workers as ephemeral (persist via `storage.session`/`local`); validate hostile DOM/`postMessage` across worlds; minimize `host_permissions`. |

---

## Tab 5: `Stria VCS Architecture` (6-Crate Symbiotic VCS Matrix)

**Header:** *Stria — Post-Jujutsu Symbiotic Concrete-Syntax & Causal-Layer VCS Matrix: 6-crate zero-dependency Rust 2024 architecture operating inside `.git/stria/` or standalone `.stria/` (see [`03-stria-vcs-specification.md`](./03-stria-vcs-specification.md)).*

| Crate Name | Unsafe Policy | Core Responsibility | Frontier Algorithms & Data Structures | Primary CLI / MCP Capability Unlocked |
| :--- | :--- | :--- | :--- | :--- |
| **`stria-cas`** | `forbid(unsafe_code)` | Content-Addressed Chunk & Object Store | Gear-hash FastCDC (4–64 KB rolling chunks), SHA-256/BLAKE3 CAS, Rateless IBLT 1-RTT set sync | `stria sync` (8 KB delta on 4 GB binary assets; serverless S3/QUIC sync) |
| **`stria-syntax`** | `forbid(unsafe_code)` | Lossless Concrete-Syntax & Symbol Graph | Two-stage lexical block splitter, De Bruijn `$SELF`-normalized `BodyHash`, `ContractHash`, `TriviaLayoutSidecar` | Zero-conflict move+edit merges & zero-churn personal editor lenses |
| **`stria-graph`** | `forbid(unsafe_code)` | Commutative Layer Algebra & Diagnostics | Connected-component Call-DAG unbraider, Contract-Cone drift detector, Superposition Forks, Shadow Capsules | `stria unbraid`, `stria test --forks`, `stria shadows`, `stria why-broke` |
| **`stria-fs`** | `Scoped CoW FFI fallback` | Workspace Materializer & Build-Cache Guard | APFS `clonefile` / Linux `FICLONE` CoW reflinks, deterministic `(SymbolID, ContractHash)` `mtime` preserver | `stria layer on/off/solo` in `<5ms` while keeping `cargo`/`tsc` caches hot |
| **`stria-git`** | `forbid(unsafe_code)` | Bidirectional Pure-Rust `.git/stria` Bridge | Loose object + RFC 1951 packfile codec, `.git/index` v2 writer, `refs/notes/stria/*` DAG replication | `stria init / save / detach-git` (100% GitHub PR & `git fsck` compatible) |
| **`stria-cli`** | `forbid(unsafe_code)` | Human CLI, TUI Layer Mixer, LSP & MCP | 6-verb CLI, raw-mode layer mixer, LSP hover server, MCP per-`SymbolID` multi-agent lease server | 4 parallel agents editing distinct functions in 1 file concurrently |
