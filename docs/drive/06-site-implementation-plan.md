# Interlinked & Stria Implementation Plan

- **Source Artifact:** Google Site — `Interlinked & Stria Implementation Plan` (`https://sites.google.com/d/1FvYEOUIMKN939Z_x7ZFVjnf_LbOy2vhX/p/1CueO9U8JXGjJ7ZB0_jK_6-aciD9IYG6l/edit`, single home page `"Full Page Embed"` with all expandable disclosure panels extracted)
- **Baseline Grounding:** [SamKeightley/interlinked](https://github.com/SamKeightley/interlinked) `main` at commit `dccc0c0` (`v21.3.0`) and the three canonical Drive implementation archives.

| Plan Scope Metric | Value | Scope Details |
| :--- | :---: | :--- |
| **Rollout Phases** | `4` (`Phase 0` – `Phase 3`) | Formal Spec Lock -> Zero-Risk Pure-Safe Bundle -> Sandbox/Policy/WASM Hardening -> Stria, Cortex, ACP & Mesh |
| **Domains Shipped (`v21.3.0` Baseline)** | `37` | Live Ring-1 domain packs preserved additively (`+8` net-new v21/v21.1 packs) |
| **Stacks Shipped (`v21.3.0` Baseline)** | `18` | Live Ring-2 stack packs incl. `blood` + 18/18 active audit & `NfaRegex` fitness parity |
| **Canonical Drive ZIP Bundles** | `3` | `48.0 KB` (`v21-complete`), `22.2 KB` (`v21.1`), `35.8 KB` (`stria-phase1-workspace`) |

---

## 1. Verified Baseline (`v21.3.0`) and Canonical ZIP Selection Rule

Live `main` at commit `dccc0c0` (`v21.3.0`) has **already retired Python**, runs a 100% pure-Rust 2024 7-crate workspace (`interlinked-core`, `interlinked-policy`, `interlinked-jit`, `interlinked-gates`, `interlinked-sandbox`, `interlinked-mcp`, `interlinked-cli`), enforces a zero-`*.py` check in `.github/workflows/validate.yml`, and keeps `docs/drive/`, `wiki/`, and `docs/frontier-theories.md` committed on `main` (see Appendix A of [`01-git-native-shared-cortex-architecture.md`](./01-git-native-shared-cortex-architecture.md)).

> [!WARNING]
> **Canonical ZIP Selection Rule (Stale-Stub Guard):**
> Ignore **all** smaller or older duplicate archive stubs in Drive subfolder `04 — Implementation Bundles, Trackers & Agent Handoffs` (specifically ignoring `23 KB` stub `14hE3pUxXvisP1hITTO0bGyMT-OkCI894`, `44 KB` pre-cortex `interlinked-v21-frontier-overhaul.zip` `1BMUCHlbJvwNUaE543vRQNpWAHD_NnQFm`, `14 KB` stub `1a8QL2LJwChbGryilu48nrgB7RFCK3Tey`, `9 KB` stub `1HPor147ddnCjJ5T1eP2iItPpkAPHBAuC`, and legacy `36 KB` archive `1I_5VvFpJaHSFYbHnJDXxSB306N9dIFeC` in subfolder `02/Archive/03`). Ingest **exclusively** from the three canonical archives verified below:

| Canonical Archive | Exact Size | Drive File ID | Target Phase | Primary Payload |
| :--- | :---: | :--- | :---: | :--- |
| **`interlinked-v21-complete.zip`** | `48.0 KB` | `1ApF1iXR0UbbGcsav0urKK_UFNBvGwrAX` | **Phase 1 & Phase 2** | `7` zero-dep Rust modules, `4` Ring-0 core skills, `5` Ring-1 domain packs, `3` Ring-2 stack packs, `2` presets, `manifest.v21.patch.json` |
| **`interlinked-v21.1-research-skills-and-gates.zip`** | `22.2 KB` | `1oTUrdY_sn0WzPs6UtgZ4YF0zDDfpRbne` | **Phase 1** | `3` zero-dep Rust modules, `3` Ring-0 core skills (incl. Anti-Vibe-Coding 4-cell gate), `3` Ring-1 domain packs, `1` Ring-2 stack pack, `manifest.v21_1.research_expansion.json` |
| **`stria-phase1-workspace.zip`** | `35.8 KB` | `1lrbpfZCGgQIM-GzUxBKYcTblkj93fCpu` | **Phase 3** | Standalone `6`-crate zero-dep Rust 2024 workspace (`stria-cas`, `stria-syntax`, `stria-graph`, `stria-fs`, `stria-git`, `stria-cli`) |

---

## 2. Phase 0 — Lock Formal Specifications and Resolve Cross-Doc Conflicts

**Gate Type:** *Mandatory blocking gate before authoring `crates/interlinked-cortex`, `acp-proxy`, or Phase 3 distributed crates.*

Phase 0 resolves all eight cross-document architectural conflicts across the v20/v21/v22/Stria/NeoGit specifications and locks six formal specification packages (`SP-01` through `SP-06`) onto a standardized 8-part formal engineering template.

### 2.1 Standardized 8-Part Formal Specification Template

Every `SP-*` specification package must contain all eight sections before implementation merges:

1. **EARS Requirements:** Unambiguous *Easy Approach to Requirements Syntax* clauses (`UBIQUITOUS`, `WHEN <trigger> THE SYSTEM SHALL <response>`, `WHILE <state> THE SYSTEM SHALL <constraint>`, `IF <fault> THEN THE SYSTEM SHALL <mitigation>`).
2. **System & Algebraic Invariants:** Safety, liveness, budget, and semilattice laws (commutativity, associativity, idempotence, memory-safety bounds).
3. **Closed Rust State Machines & Formal Verification:** Exhaustive enum/typestate transition systems verified via **Stateright** (distributed message-reordering & partition model checking), **Kani** (bit-precise bounded Rust model checking), and **Alloy** (relational graph/DAG invariant checking) gated behind dev-only `--features formal-ci` (preserving zero third-party runtime dependencies in release builds).
4. **Wire & Schema Contracts:** Canonical TOML (`.agents/interlinked.toml`), JSON (`manifest.json`, `pack.schema.json`, `primitives.json`), and binary (`ILCX` 64-byte header `cortex.bin`, `bridge.map`) layouts.
5. **Failure Modes & Degraded Fallbacks:** Explicit error surfaces, timeout/OOM behavior, and fail-closed vs. fail-recoverable boundaries.
6. **Negative Memory & Tombstones:** Known dead-ends (`docs/TOMBSTONES.md`, `FactKind::DeadEnd`, Stria `ShadowCapsule`s) pinned against regression.
7. **Deterministic Mechanical Gates:** Sub-millisecond AST, syscall, typestate, or schema checks enforcing the package at zero prompt-token cost.
8. **Witness-Failure Evals:** Closed-loop counterexample test pairs (`witness_fail` -> `witness_pass`) proving every gate catches its target defect class with `0%` false positives on clean history.

### 2.2 Six Formal Specification Packages (`SP-01` to `SP-06`)

| Package ID | Subsystem Title | Scope, Formal Models & Verification Targets |
| :--- | :--- | :--- |
| **`SP-01`** | **Engine Consolidation** | Defines the 3-tier execution boundary — native static Rust binary (`interlinked`), deterministic `wasm32-wasip1` portable micro-core (~180 KB), and zero-Python CI enforcement — unified under single-root `.agents/interlinked.toml` configuration projection. |
| **`SP-02`** | **Sandbox HAL** | Formalizes `NetworkMode` (`None`, `LoopbackOnly`, `Full`) capability profiles across Linux (`unshare` + `seccomp-bpf` + Landlock), Windows (`ZeroNetAppContainer` + Job Objects), and macOS (Seatbelt), explicitly permitting isolated `127.0.0.1`/`::1` loopback binds under `LoopbackOnly` so local test runners succeed without external network egress. |
| **`SP-03`** | **Structural Shell Policy** | Specifies the zero-shell POSIX AST lexer/pipeline splitter, per-binary capability flag guards (`git`, interpreters, package runners), Unicode BiDi spoofing rejection, and formal Rice's Theorem decidability boundary notes (where static AST refusal hands off to `SP-02` kernel syscall containment). |
| **`SP-04`** | **Skill Quotient & DAG** | Locks the 3-stage skill graduation calculus (`Stage A` prose `SKILL.md <= 120` lines -> `Stage B` `<= 45`-token `PreToolUse` JIT micro-card -> `Stage C` `0`-token deterministic Rust gate with prose deletion) mapped onto the Knowledge Space Theory Prerequisite DAG (`templates/primitives.json`). |
| **`SP-05`** | **Shared Cortex & Bandits** | Proves convergence of the `$GIT_COMMON_DIR/interlinked/` + `refs/notes/interlinked/peers/*` OR-Set and LinUCB contextual bandit using deterministic **`i128` fixed-point** sufficient-statistic CRDT merges `(ΔA, Δb)`, guaranteeing exact bit-for-bit commutativity and associativity under out-of-order `γ`-decay (verified in Stateright & Kani). |
| **`SP-06`** | **Witness-Failure Evals** | Establishes closed-loop counterexample suites in `evals/` and Rust integration tests pinning every security bypass, typestate violation, stale-epoch hallucination, and tombstone regression in CI. |

### 2.3 Eight Cross-Document Conflicts and Authoritative Resolutions

| # | Conflict Area | Competing Draft Assumptions | Locked Phase-0 Resolution (`v21.3.0+` Authoritative) |
| :---: | :--- | :--- | :--- |
| **1** | **Zero-Python CI vs. `interlinked.py`** | v21.0/v21.1 ZIP bundles and Carbon runbooks include `apply_v21.py`, `scripts/sync_catalog_docs.py`, `scripts/build_bundle.py`, and Python `unittest` suites, whereas `v21.3.0` `validate.yml` bans tracked `*.py` files. | **Retire all Python installers and scripts from CI gates;** keep the pure-Rust `interlinked` CLI (`sync --self --check`, `validate-pack`, `validate-kit`) 100% authoritative. |
| **2** | **Out-of-Order `γ`-Decay in Bandit Merges** | Early v22 Cortex drafts represented LinUCB `(A, b)` matrices in `f64` with multiplicative floating-point `γ`-decay on merge, which diverges when peers sync commits/notes in different orders. | **Replace floating-point bandit decay with commutative `i128` fixed-point merges** (epoch-indexed integer scaling locked in `SP-05`) so all peer sync permutations converge identically. |
| **3** | **Sandbox Loopback vs. Blanket `strict-no-net`** | Blanket `AF_INET`/`AF_INET6` rejection breaks local HTTP/RPC integration test suites running inside sandboxed `PostToolUse` / `Stop` hooks. | **Define explicit `NetworkMode` (`None` vs. `LoopbackOnly`) profiles** in `SP-02` / `interlinked-sandbox` rather than suffering opaque `strict-no-net` test failures. |
| **4** | **Core Skill Template Directory Paths** | `interlinked-v21-complete.zip` and `v21.1` stage Ring-0 skills under `templates/core/skills/<name>/SKILL.md`, whereas live `main` nests them under `templates/core/.agents/skills/<name>/SKILL.md`. | **Remap all bundle Ring-0 skill paths** from `templates/core/skills/` to `templates/core/.agents/skills/` during Phase 1 ingestion. |
| **5** | **Catalog Count Drift vs. `v21.3.0` Totals** | `manifest.v21.patch.json` was computed against `v20.0.0` (`17` core, `28` domains, `14` stacks), whereas live `v21.3.0` already ships `34` core items, `37` domains, `18` stacks, and `23` presets. | **Reconcile bundle patches additively against live `v21.3.0` totals**, preserving all `v21.3.0` packs (`blood`, `kernel-and-driver-engineering`, `compiler-and-toolchain-internals`, etc.) untouched. |
| **6** | **Single-Source Policy Configuration** | Legacy docs reference split `.agents/autonomy.json`, `.agents/fitness.json`, and `.agents/hooks.json` files alongside `.agents/interlinked.toml`. | **Fold all legacy split JSON policy configs into canonical `.agents/interlinked.toml`** (maintaining read-upgrade migration recovery from commit `34b362a`). |
| **7** | **Workspace `unsafe` Boundary** | `stria-phase1-workspace.zip` sets `#![forbid(unsafe_code)]` across all 6 Stria crates, while Phase 2 CoW reflinks (`clonefile` / `FICLONE`) and OS sandboxing require kernel FFI. | **Enforce `#![forbid(unsafe_code)]` across all pure-logic crates;** isolate audited OS FFI strictly to `crates/interlinked-sandbox` and `crates/stria-fs`. |
| **8** | **Drive Doc Hub Relative Links** | Imported research hub Markdown contained broken relative links failing `interlinked verify` / `validate-kit`. | **Repair and verify all relative links** inside [`02-master-skills-and-frontier-research-hub.md`](./02-master-skills-and-frontier-research-hub.md) and `docs/drive/02-*` (completed by Phase 3D). |

---

## 3. Phase 1 — Land Bundle 1 With Zero Risk

Merge the pure-safe (`#![forbid(unsafe_code)]`), platform-independent Rust modules and catalog additions from `interlinked-v21-complete.zip` and `interlinked-v21.1-research-skills-and-gates.zip` directly on top of `main`, remapping Ring-0 paths and locking `manifest.json` counts in a single atomic commit batch:

| Deliverable Group | Exact Target Paths & Artifacts | Safety / Ring Class | Operational Role |
| :--- | :--- | :---: | :--- |
| **1. Three Pure-Safe `.rs` Modules** | `crates/interlinked-core/src/hotspot_scanner.rs`, `crates/interlinked-gates/src/refactor_bisimulation.rs`, `crates/interlinked-jit/src/stale_epoch_and_domain_cards.rs` | `Safe` (`#![forbid(unsafe_code)]`) | `<15ms` 90-day churn x bugfix x branch-density `interlinked hotspots`; `RefactorLease` (`RefactorPure`) assertion-hash pinning & 4-slice `>250` LOC warning; 5 stale-epoch/RLS/MV3/NHI/KPI `PreToolUse` JIT cards. |
| **2. Six Net-New Core Skills (Remapped)** | `templates/core/.agents/skills/{challenge-and-frame, doom-loop-breaker, rollout-and-blast-radius, spike-uncertainty, refactor-and-seam, stacked-change-and-monorepo}/SKILL.md` | `Ring 0` | Pre-code framing + 4-cell Anti-Vibe-Coding gate, EVPI risk-first spiking, 3-strike Kalman bisection reset, kill-switch blast-radius control, observational bisimulation refactoring, and 4-slice stacked monorepo PRs. |
| **3. Eight Net-New Domain Pack Directories** | `templates/domains/{algorithms-and-capacity-modeling, distributed-consensus-and-state, engineering-governance-and-risk, i18n-time-and-text, security-threat-modeling, browser-extensions-and-sandboxes, product-metrics-and-ai-evals, saas-integrations-and-nhi}/` | `Ring 1` | Full `pack.json` + `skills/*/SKILL.md` + `<=45`-token `jitMicroCard` coverage across distributed CALM/CRDT state, STRIDE/tenant isolation, Little/Kingman sizing, UAX #29/ISO-4217, hotspot governance, MV3 workers, semantic KPIs/AI evals, and single-writer SaaS/NHI *(reconciling Ring-2 stacks `wasm-wasi`, `nix-and-hermetic-builds`, `functional-typed`, `react-native-modern` & presets additively)*. |
| **4. `manifest.json` Count Lock** | `manifest.json`, `templates/core/INDEX.md`, `README.md`, `BOOTSTRAP.md`, `wiki/` | `Atomic` | Update catalog entries atomically alongside new skills and packs; verify live parity via `interlinked sync --self --check` and `interlinked validate-pack` without overwriting existing `v21.3.0` domains or stacks. |

---

## 4. Phase 2 — Harden Sandbox, Policy, and WASM Micro-Core

Wire the remaining six security- and control-critical modules from `interlinked-v21-complete.zip` (`net_isolation.rs`, `command_guard.rs`, `typestate.rs`, `semantic_scanner.rs`, `distill_roi.rs`, `orchestration_calculus.rs`) alongside mandatory OS kernel and Git flag bypass closures:

1. **Linux `seccomp-bpf` Syscall Escape Closure (`crates/interlinked-sandbox/src/net_isolation.rs`):**
   - Under `NetworkMode::None`, combine `unshare(CLONE_NEWUSER | CLONE_NEWNET)` (plus `PR_SET_NO_NEW_PRIVS`) with an audited cBPF `seccomp-bpf` filter that **explicitly blocks `io_uring` (`io_uring_setup`, `io_uring_enter`, `io_uring_register`) and `clone3`** alongside `socket()` domain restrictions (`AF_INET`, `AF_INET6`, `AF_PACKET`, `AF_VSOCK` returning `EACCES`), closing asynchronous ring-buffer socket escapes that bypass naive `socket(2)` syscall filters.
   - Under `NetworkMode::LoopbackOnly`, bring up `lo` (`127.0.0.1`/`::1`) inside the isolated network namespace while keeping external egress physically unreachable.
2. **Windows `ZeroNetAppContainer` Handle & Script Compatibility (`crates/interlinked-sandbox/src/net_isolation.rs`):**
   - Spawn isolated child processes inside a zero-capability `ZeroNetAppContainer` SID (omitting `INTERNET_CLIENT`, `INTERNET_CLIENT_SERVER`, and `PRIVATE_NETWORK_CLIENT_SERVER`) bound to kill-on-close Job Objects.
   - Explicitly allow and handle **`NUL` device redirection** (`\\.\NUL` handle access inside low-box tokens) and **`.cmd` / `.bat` batch script wrapper execution** (`npm.cmd`, `npx.cmd`, `cargo`/toolchain wrappers via `cmd.exe /d /s /c`) so Windows dev/build hooks execute cleanly without false sandbox crashes.
3. **Git Flag Hardening — `CVE-2026-49959` Closure (`crates/interlinked-policy/src/command_guard.rs`):**
   - Extend `command_guard.rs` with a structural per-binary Git flag deny-list blocking arbitrary command execution vectors routed through allowlisted `git` invocations, including `-c core.sshCommand=...`, `-c core.fsmonitor=...`, `-c core.pager=...`, `-c credential.helper=...`, `-c protocol.ext.allow=...`, `--upload-pack`, `--receive-pack`, `--exec`, `ext::` transport URLs, and **`CVE-2026-49959`** flag-injection vectors.
4. **AST / Structural POSIX Shell Policy (`crates/interlinked-policy/src/command_guard.rs`):**
   - Replace naive command-prefix string matching with structural POSIX command tokenization and AST splitting (`|`, `&&`, `||`, `;`, background `&`, redirections) ahead of family allowlists.
   - Mechanically reject nested subshells `( ... )`, command/process substitution `$(...)`, backticks, `eval`, inline interpreter execution (`sh -c`, `python -c`, `node -e`, `pwsh -Command`), and Unicode Bidirectional (`BiDi`: `U+202A..U+202E`, `U+2066..U+2069`) visual spoofing characters.
5. **Control-Loop Wiring (`typestate.rs`, `semantic_scanner.rs`, `orchestration_calculus.rs`, `distill_roi.rs`):**
   - Activate `SessionTypestate` (`AwaitingRed -> AwaitingGreen` SHA-256 test pinning + 3-strike `DOOM_LOOP_BREAKER`), `< 300 µs` comment-stripping DFA hazard scanning (`[JIT:MEMORY-CONCURRENCY]`, `[JIT:CRYPTO-SOUNDNESS]`, `[JIT:NUMERICS-UNITS]`, `[JIT:PARSER-STORAGE]`), Gunther USL `beta <= 0.22` sharding downshift + Ochiai Bayesian fault localizer MCP tool, and counterfactual Token-ROI distillation.
6. **Portable `wasm32-wasip1` Micro-Core & Memory Safety Floor:**
   - Compile pure-logic crates (`interlinked-core`, `interlinked-policy`, `interlinked-jit`, `interlinked-gates`) to a deterministic `wasm32-wasip1` release artifact (~`180 KB`) with zero external runtime dependencies for cloud sandboxes, browser IDEs, and cross-architecture CI.
   - Enforce `#![forbid(unsafe_code)]` across every logic crate, confining audited OS FFI strictly to `crates/interlinked-sandbox` (and `crates/stria-fs` in Phase 3).

---

## 5. Phase 3 — Integrate Stria, Shared Cortex, ACP Proxy, and Stria Mesh Alignment

Once Phase 0 formal locks and Phase 2 sandbox/policy hardening pass CI, layer the Concrete-Syntax VCS, shared CRDT memory, Agent Client Protocol editor proxy, and mesh transport abstractions onto the hardened engine in four ordered steps:

### Step 3A — `stria-*` 6-Crate Workspace Integration
- Land the 6-crate zero-dependency Rust 2024 engine (`stria-cas`, `stria-syntax`, `stria-graph`, `stria-fs`, `stria-git`, `stria-cli`) from `stria-phase1-workspace.zip` (detailed in [`03-stria-vcs-specification.md`](./03-stria-vcs-specification.md) and Tab 5 of [`04-carbon-runbooks-and-roadmap-matrix.md`](./04-carbon-runbooks-and-roadmap-matrix.md)).
- Support dual **`.git/stria/` Git-Symbiotic mode** (bijective `Digest32 <-> GitSha1` `bridge.map` + `refs/notes/stria/peers/*` DAG sync, passing `git fsck --full`) and **`.stria/` Standalone Native mode**, wired into `--locked` workspace builds and `interlinked stria` CLI dispatch.

### Step 3B — `interlinked-cortex` (`i128` Fixed-Point + OR-Set Shared Cortex)
- Land `crates/interlinked-cortex` (evolving `shared_cortex.rs`; see [`01-git-native-shared-cortex-architecture.md`](./01-git-native-shared-cortex-architecture.md) and [`01-interlinked-v22-architecture.md`](./01-interlinked-v22-architecture.md)) rooted in `$GIT_COMMON_DIR/interlinked/` (`index.bin` / `ILCX` 64-byte header `cortex.bin`).
- Wire zero-checkout Git plumbing replication over `refs/notes/interlinked/peers/*` combining Single-Writer `AgentLeaseRecord` registers, monotonic OR-Set `FactRecord` entries, and **commutative `i128` fixed-point** `(ΔA, Δb)` LinUCB bandit merges locked in `SP-05`.

### Step 3C — `acp-proxy` over Agent Client Protocol (ACP)
- Add `interlinked acp-proxy -- <agent-cmd>` inside the CLI/MCP spine, implementing a zero-dependency stdio JSON-RPC 2.0 interceptor over the **Agent Client Protocol** (`session/new`, `session/prompt`, `session/request_permission`).
- Exposes surgical AST symbol RPCs, Simplex Cortex Top-2 JIT micro-card injection, `NetworkMode` sandboxing, and `AwaitingGreen` / `RefactorPure` permission vetoes directly to ACP-compatible editors (Zed, JetBrains, Neovim, VS Code) alongside `interlinked lsp` without duplicating policy logic.

### Step 3D — Stria Mesh (NeoGit) Transport Alignment & Doc Hub Verification
- Align Stria and Cortex replication traits with the mesh-native **NeoGit** primitives derived from `xcr-core` / `xcr-protocol` (see [`05-neogit-mesh-native-vcs-notes.md`](./05-neogit-mesh-native-vcs-notes.md)):
  1. **DHT & LAN Rendezvous:** Local UDP multicast (`lan_multicast`) + BitTorrent Mainline DHT (BEP-5/BEP-32 keyed by `repo_id`) + Kademlia (`alpha = 3, K = 20`) hardened by `/24` IPv4 & `/56` IPv6 `SubnetBucket` Eclipse guards and simultaneous UDP hole punching.
  2. **1–2 RTT Sketch Reconciliation:** `GossipSketchTracker` (`siphash24` paged 256-ID sketches gated by homomorphic fingerprints) paired with Stria's Rateless IBLT (`stria-cas`) for sub-second delta discovery.
  3. **Multiplexed Wire Framing:** Priority `WireFrame` (`ChannelTag` + `ReceivePriority`) separating real-time *Live Shadow Streams* and expiring *Semantic Intent Leases* (`90s` TTL) from LZ77-compressed *Verified Merkle Checkpoint* backfill.
  4. **Post-Quantum Agile Identity:** `AgilePeerIdentity` supporting hybrid post-quantum signatures and KEMs (`HybridSchnorr25519MlDsa65`, `ML-KEM`, `SLH-DSA-256s`) with `RetryCookie` + `HandshakePacketV4` session framing.
  5. **Durable LSM / RAID-6 ECC WAL State:** Crash-atomic write-ahead logging with RAID-6 ECC parity (`wal_raid6_ecc`), `LedgerUndoLog`, and 7-level LSM `DiskStateStore` / Merkle Mountain Range indexing.
  6. **Partition-Resilient Bundles:** Delay-Tolerant Networking (`dtn://`) offline signed delta bundles for air-gapped or intermittent mesh nodes.
- Verify and repair all relative Markdown links inside [`02-master-skills-and-frontier-research-hub.md`](./02-master-skills-and-frontier-research-hub.md) and `docs/drive/02-*` so `interlinked verify` and `validate-kit` pass with zero broken links.

---

## 6. Verification Commands and Exit Criteria

| Phase | Exact Verification Command | Deterministic Exit Criterion |
| :--- | :--- | :--- |
| **Phase 0** | `cargo test --workspace --features formal-ci` | `SP-01`–`SP-06` locked; all 8 cross-doc conflicts resolved; Stateright, Kani, and Alloy checks pass in dev-only CI. |
| **Phase 1** | `interlinked sync --self --check && interlinked validate-pack` | Zero `manifest.json` / doc drift; all `3` pure-safe modules, `6` remapped Ring-0 skills, and `8` Ring-1 packs pass budget & schema gates. |
| **Phase 2** | `cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` | Zero warnings; `#![forbid(unsafe_code)]` holds across all logic crates; Linux `io_uring`/`clone3`, Windows `NUL`/`.cmd`, and `CVE-2026-49959` vectors verified. |
| **Phase 2 (WASM)** | `cargo build --target wasm32-wasip1 --release -p interlinked-core -p interlinked-policy -p interlinked-jit -p interlinked-gates` | Clean deterministic WASM build (~`180 KB`) with zero external runtime dependencies. |
| **Phase 3** | `cargo test --manifest-path stria/Cargo.toml --workspace && git fsck --full` *(or workspace `cargo test --workspace` once merged)* | Bijective `.git/stria` bridge parity (`git fsck --full`), commutative `i128` Cortex CRDT merges, `acp-proxy` RPC parity, and zero broken relative links in `docs/drive/02-*`. |

---

## 7. Risk Register

| Risk | Severity Level | Failure Mode | Deterministic Mitigation |
| :--- | :---: | :--- | :--- |
| **Out-of-order `γ`-decay** | `High` | Floating-point (`f64`) LinUCB bandit merges diverge across peers syncing notes in different orders. | Lock commutative **`i128` fixed-point** CRDT merges in `SP-05` (verified with Stateright/Kani) before wiring `crates/interlinked-cortex`. |
| **`io_uring` / `clone3` escape** | `High` | Compromised tool child on Linux bypasses `socket(2)` `AF_INET`/`AF_INET6` filter via async ring submission or namespace clone flags. | Explicitly deny `io_uring_*` and `clone3` syscalls in the `seccomp-bpf` program under `NetworkMode::None` and fuzz in CI. |
| **AppContainer `NUL` / `.cmd` breakage** | `Medium` | Standard Windows dev, test, and package-manager build hooks fail unexpectedly inside zero-capability AppContainers. | Add explicit Windows `\\.\NUL` handle rules and `.cmd` batch wrapper resolution with a dedicated Windows CI test matrix in Phase 2. |
| **`CVE-2026-49959` Git flags** | `High` | Arbitrary command execution smuggled through allowlisted `git` read/sync binaries via config or transport flags. | Enforce structural AST binary flag deny-list (`-c`, `--upload-pack`, `--exec`, `ext::`, `CVE-2026-49959` vectors) in `command_guard.rs`. |
| **Stale Drive archive stubs** | `Medium` | Ingesting truncated/older duplicate `.zip` drafts overwrites `v21.3.0` domains, stacks (`blood`), or `docs/drive/` exports. | Restrict ingestion strictly to the 3 canonical ZIP sizes (`48.0 KB`, `22.2 KB`, `35.8 KB`) and merge `manifest.json` additively. |

---

## 8. Sources & Cross-References

- **Repository Baseline (`v21.3.0`):** [SamKeightley/interlinked](https://github.com/SamKeightley/interlinked) and Appendix A of [`01-git-native-shared-cortex-architecture.md`](./01-git-native-shared-cortex-architecture.md)
- **v20 Audit & v21 6-Stage Architecture Blueprint:** [`01-interlinked-v20-audit-and-v21-blueprint.md`](./01-interlinked-v20-audit-and-v21-blueprint.md)
- **v22 Latent Primitives, Skill Quotient, Simplex Repo Cortex & Editor Architecture:** [`01-interlinked-v22-architecture.md`](./01-interlinked-v22-architecture.md)
- **Master Skills & Frontier Research Hub:** [`02-master-skills-and-frontier-research-hub.md`](./02-master-skills-and-frontier-research-hub.md) and [`02-frontier-skill-synthesis.md`](./02-frontier-skill-synthesis.md)
- **Stria Concrete-Syntax & Causal-Layer VCS Specification:** [`03-stria-vcs-specification.md`](./03-stria-vcs-specification.md)
- **Carbon Runbooks & 5-Tab Roadmap Matrix:** [`04-carbon-runbooks-and-roadmap-matrix.md`](./04-carbon-runbooks-and-roadmap-matrix.md)
- **NeoGit Mesh-Native Version Control Notes:** [`05-neogit-mesh-native-vcs-notes.md`](./05-neogit-mesh-native-vcs-notes.md)
- **Canonical Drive ZIP Bundles:** [interlinked-v21-complete.zip (`48.0 KB`)](https://drive.google.com/file/d/1ApF1iXR0UbbGcsav0urKK_UFNBvGwrAX/view), [interlinked-v21.1-research-skills-and-gates.zip (`22.2 KB`)](https://drive.google.com/file/d/1oTUrdY_sn0WzPs6UtgZ4YF0zDDfpRbne/view), and [stria-phase1-workspace.zip (`35.8 KB`)](https://drive.google.com/file/d/1lrbpfZCGgQIM-GzUxBKYcTblkj93fCpu/view)
