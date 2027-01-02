# Interlinked & Stria Implementation Plan

Phased rollout originally grounded in `stkeights/interlinked` `main` (`dccc0c0`, v21.3.0) and the three canonical Drive archives.

> **Status note (`4afbb8a`):** Historical baseline snapshot — superseded by `main` commit `4afbb8a`, which implements Phases 1–6 across 22 zero-dependency crates (with Stria renamed to Drongo in `57eab0e` / `4afbb8a`). Live catalog counts are 40 core items, 19 stacks, 44 domains, and 23 presets. Phase 7 Command Centre remains deferred.

| Phases | Domains shipped | Stacks shipped | Canonical ZIPs |
| --- | --- | --- | --- |
| 4 (0–3) | 37 | 18 | 3 |

## Verified baseline and canonical archives

Live `main` at commit `dccc0c0` (v21.3.0) has already retired Python, runs a 7-crate Rust 2024 workspace, and keeps `docs/drive/` (7 Google Docs plus README), `wiki/`, and `docs/frontier-theories.md` committed. Ignore all smaller duplicate archive stubs in Drive subfolder `04`; pull exclusively from the three canonical bundles below.

| Canonical archive | Size | Target phase | Primary payload |
| --- | --- | --- | --- |
| `interlinked-v21-complete.zip` | 48.0 KB | Phase 1 & 2 | 7 Rust modules, 4 core skills, 5 domain packs, 3 stack packs, `manifest.v21.patch.json` |
| `interlinked-v21.1-research-skills-and-gates.zip` | 22.2 KB | Phase 1 | 3 Rust modules, 3 core skills, 3 domain packs, 1 stack pack, `manifest.v21_1.research_expansion.json` |
| `stria-phase1-workspace.zip` | 35.8 KB | Phase 3 | Standalone 6-crate Rust 2024 workspace (`stria-cas`, `syntax`, `graph`, `fs`, `git`, `cli`) |

## Phase 0: Lock specs and resolve conflicts

> **Blocking gate before Phase 3 crates:** Resolve the 8 cross-doc conflicts before writing `interlinked-cortex` or `acp-proxy`, starting with zero-Python CI vs. `interlinked.py`, `i128`/fixed-point bandit merges to fix out-of-order γ-decay, and `NetworkMode` loopback profiles inside the sandbox HAL.

Standardize packages `SP-01`–`SP-06` on an 8-part spec template: EARS requirements, invariants, closed Rust state machines (verified with Stateright, Kani, and Alloy in dev-only CI), wire/schema contracts, failure modes, negative memory/tombstones, deterministic gates, and witness-failure evals.

### Six specification packages (SP-01 to SP-06)

- **SP-01 Engine Consolidation:** 3-tier Rust/WASM/launcher boundary and single-root `.agents/interlinked.toml`.
- **SP-02 Sandbox HAL:** `NetworkMode` profiles (including loopback allowance for local test runners) across Linux, Windows, and macOS.
- **SP-03 Structural Shell Policy:** POSIX AST splitter, per-binary flag guards, and Rice’s Theorem boundary notes.
- **SP-04 Skill Quotient & DAG:** 3-stage graduation (prose → 45-token JIT card → zero-token gate) mapped to `primitives.json`.
- **SP-05 Shared Cortex & Bandits:** Deterministic `i128` fixed-point CRDT merges ensuring commutativity under out-of-order γ-decay.
- **SP-06 Witness-Failure Evals:** Closed-loop counterexample suites pinning regressions and tombstones in CI.

### Eight cross-doc conflicts to lock first

- **Zero-Python CI vs. `interlinked.py`:** Retire Python installers from CI gates; keep Rust CLI authoritative.
- **Out-of-order γ-decay:** Replace floating-point bandit decay with commutative `i128`/fixed-point merges.
- **Sandbox loopback:** Define explicit `NetworkMode` loopback profiles rather than blanket `strict-no-net` failures.
- **Skill template paths:** Remap bundle `templates/core/skills/` to repo `templates/core/.agents/skills/`.
- **Catalog counts:** Reconcile v21 bundle patch counts against live totals (44 domains, 19 stacks).
- **Single-source policy:** Fold legacy split JSON configs into canonical `.agents/interlinked.toml`.
- **`unsafe` boundary:** Enforce `#![forbid(unsafe_code)]` in logic crates; isolate OS FFI strictly to `interlinked-sandbox` / `stria-fs`.
- **Doc hub links:** Fix relative links inside `docs/drive/02-master-skills-and-frontier-research-hub.md` (resolved in commit `5e13828`).

## Phase 1: Land Bundle 1 with zero risk

Merge the low-risk, pure-safe additions from `v21-complete` and `v21.1` directly on top of `main`, remapping core skill paths and updating `manifest.json` in the same commit batch.

**3 pure-safe `.rs` modules**

`interlinked-core/src/hotspot_scanner.rs`, `interlinked-gates/src/refactor_bisimulation.rs`, and `interlinked-jit/src/stale_epoch_and_domain_cards.rs`. (`Safe`)

**6 net-new core skills (remapped)**

Move to `templates/core/.agents/skills/`: `challenge-and-frame`, `doom-loop-breaker`, `rollout-and-blast-radius`, `spike-uncertainty`, `refactor-and-seam`, `stacked-change-and-monorepo`. (`Ring 0`)

**8 net-new pack directories**

`algorithms-and-capacity-modeling`, `distributed-consensus-and-state`, `engineering-governance-and-risk`, `i18n-time-and-text`, `security-threat-modeling`, `browser-extensions-and-sandboxes`, `product-metrics-and-ai-evals`, `saas-integrations-and-nhi`. (`Ring 1`)

**`manifest.json` count lock**

Update catalog entries atomically alongside the new skills and packs; verify live parity without overwriting existing v21.3.0 domains or stacks. (`Atomic`)

## Phase 2: Harden sandbox, policy, and WASM

Wire the remaining security-critical modules from `interlinked-v21-complete.zip` (`net_isolation.rs`, `command_guard.rs`, `typestate.rs`, `semantic_scanner.rs`, `distill_roi.rs`, `orchestration_calculus.rs`) with platform-specific bypass closures.

1. **Linux `seccomp-bpf`:** Block `io_uring` and `clone3` alongside `AF_INET`/`AF_INET6` socket restrictions under `NetworkMode::None`.
2. **Windows AppContainer:** Explicitly allow/handle `NUL` device redirection and `.cmd` batch script execution inside isolated containers.
3. **Git flag hardening (CVE-2026-49959):** Extend `command_guard.rs` to block unsafe Git flags (`-c core.sshCommand`, `--upload-pack`, and CVE-2026-49959 vectors).
4. **AST/structural shell policy:** Replace prefix matching with structural POSIX command splitting that rejects subshells, command substitution, and Unicode BiDi spoofing.
5. **Portable `wasm32-wasip1` core:** Compile pure-logic crates (`core`, `policy`, `jit`, `gates`) to a deterministic WASM artifact (~180 KB).
6. **Memory safety floor:** Enforce `#![forbid(unsafe_code)]` across all logic crates; confine audited OS FFI strictly to `interlinked-sandbox`.

## Phase 3: Integrate Stria, Cortex, and ACP proxy

Once Phase 0 locks and Phase 2 hardening pass CI, layer the distributed VCS, shared memory, and editor proxy subsystems on top of the hardened engine.

- **Step 3A — `stria-*` workspace integration:** Land the 6-crate Rust 2024 engine (`stria-cas`, `stria-syntax`, `stria-graph`, `stria-fs`, `stria-git`, `stria-cli`) from `stria-phase1-workspace.zip` supporting dual `.git/stria/` symbiotic and standalone `.stria/` modes.

- **Step 3B — `interlinked-cortex`:** Wire `shared_cortex.rs` inside `$GIT_COMMON_DIR/interlinked/` with OR-Set CRDT sync over `refs/notes/interlinked/peers/*` and commutative `i128` bandit merges.

- **Step 3C — `acp-proxy` over ACP:** Add the Agent Client Protocol proxy exposing surgical symbol RPCs and session hooks to compatible editors without duplicating policy logic.

- **Step 3D — NeoGit mesh alignment & doc fix:** Align transport abstractions with DHT/LAN rendezvous, sketch reconciliation, multiplexed wire framing, post-quantum keys, LSM/WAL state, and partition-resilient bundles; fix relative links in `docs/drive/02-master-skills-and-frontier-research-hub.md`.

## Verification commands and exit criteria

| Phase | Exact verification command | Exit criterion |
| --- | --- | --- |
| Phase 0 | `cargo test --workspace --features formal-ci` | `SP-01`–`SP-06` locked; Stateright/Kani/Alloy checks pass in dev-only CI |
| Phase 1 | `interlinked sync --self --check && interlinked validate-pack` | Zero manifest/doc drift; all 6 remapped skills and 8 packs pass budget checks |
| Phase 2 | `cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` | Zero warnings; `#![forbid(unsafe_code)]` holds across logic crates; CVE-2026-49959 vectors blocked |
| Phase 2 (WASM) | `cargo build --target wasm32-wasip1 --release -p interlinked-core -p interlinked-policy -p interlinked-jit -p interlinked-gates` | Clean build with zero external runtime dependencies |
| Phase 3 | `cargo test --manifest-path stria/Cargo.toml --workspace && git fsck --full` | Bijective Git bridge parity, clean cortex CRDT merges, zero broken relative links in `docs/drive/02-*` |

## Risk register

| Risk | Level | Failure mode | Mitigation |
| --- | --- | --- | --- |
| Out-of-order γ-decay | `High` | Floating-point merges diverge across peers | Lock `i128` fixed-point CRDT merges in `SP-05` before wiring `interlinked-cortex` |
| `io_uring` / `clone3` escape | `High` | Linux sandbox bypasses socket filter | Explicitly deny both syscalls in `seccomp-bpf` policy and fuzz in CI |
| AppContainer `NUL` / `.cmd` breakage | `Medium` | Windows dev/build hooks fail unexpectedly | Add dedicated Windows handle/wrapper rules and test matrix in Phase 2 |
| CVE-2026-49959 Git flags | `High` | Command execution via allowed Git binaries | Enforce structural AST flag deny-list in `command_guard.rs` |
| Stale Drive archive stubs | `Medium` | Overwriting v21.3.0 domains/stacks or docs | Restrict ingestion strictly to the 3 canonical ZIP sizes (48.0, 22.2, 35.8 KB) |

## Sources

1. [GitHub Snapshot — stkeigh-interlinked (v21.3.0)](https://docs.google.com/document/d/17Xu3oobhkiw-JDWKOqdVZ2S5XlbxE5uaC_wNyjsHLIk/edit)
2. [Interlinked v20 Audit & v21 6-Stage Architecture Blueprint](https://docs.google.com/document/d/1RXqqr5KpJQbUA5K2YZa5kOSfMmEfM3xha2vhwI9SLiY/edit)
3. [Interlinked v22 — Latent Primitives, Skill Quotient, Simplex Repo Cortex & Editor Architecture](https://docs.google.com/document/d/1suFDcFFWcPUWzY98cSvZYYjd7TA0ADX-tWIqRUk7fSY/edit)
4. [Interlinked — Master Skills & Frontier Research Hub](https://docs.google.com/document/d/1uQOqXuJ5EcVf3uqDMHVOis2P5tU3jeNZL_Z4SqFGmcU/edit)
5. [Stria — Post-Jujutsu Concrete-Syntax & Causal-Layer VCS Specification](https://docs.google.com/document/d/1uqIqXJwoV04_yLtIuChBSVAd4GGaaoidL6yYGcyhV6s/edit)
6. [NeoGit — Mesh-Native Version Control Notes](https://docs.google.com/document/d/1_IajCd4PLic275j_0a7ABAUZrjNPOXPL_jUhuvaYwTY/edit)
7. Canonical ZIP bundles: [interlinked-v21-complete.zip](https://drive.google.com/file/d/1ApF1iXR0UbbGcsav0urKK_UFNBvGwrAX/view), [interlinked-v21.1-research-skills-and-gates.zip](https://drive.google.com/file/d/1oTUrdY_sn0WzPs6UtgZ4YF0zDDfpRbne/view), and [stria-phase1-workspace.zip](https://drive.google.com/file/d/1lrbpfZCGgQIM-GzUxBKYcTblkj93fCpu/view)
