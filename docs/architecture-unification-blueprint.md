# Interlinked Unified Architecture & Tool Integration Blueprint

> **Status:** Living Architectural Synthesis (`2027-01-02`) · **Companion Specs:** [`docs/architecture.md`](./architecture.md) · [`docs/SPECIFICATION.md`](./SPECIFICATION.md) · [`docs/decisions/TOMBSTONES.md`](./decisions/TOMBSTONES.md) · [`docs/drive/README.md`](./drive/README.md)

## 1. Purpose & Two-Ring Unification Strategy

This document captures the comparative technical evaluation, verified SPDX license firewall, Rust crate reorganization plan, existing 22-crate wiring audit, standalone dual-licensed (`MIT OR Apache-2.0`) clean-root repository paradigm, and Type-1 decision gates for unifying Interlinked into a cohesive workstation and agent harness.

- **Ring 1 (Headless Core & Protocol Spine):** Preserves the lean, auditable, fast-compiling pure-Rust core (`interlinked` / `il` CLI, policy, JIT, Curry-Howard gates, OS sandbox, Drongo CST/CAS/Graph/Git/Mesh Sans-I/O kernel, Cortex L1 `< 5 ms` `cortex.bin` + L2 Ring-C local SLM sidecar, headless PM domain crates, and daemon/LSP/MCP/ACP).
- **Ring 2 (Native `AGPL-3.0` Desktop Workstation):** Mounts Interlinked's differentiating **Blender `PlanarScreenMesh` + `DNA/RNA` + `NotifierMask`** shell (`crates/mia-workspace`) directly onto **`zed-industries/gpui` (`Apache-2.0`: Metal / Direct3D 11 / `wgpu`) + `longbridge/gpui-kit` (`Apache-2.0`)**, uniting `SpaceEditor`, `SpaceVcs`, `SpaceAgent`, `SpaceCommandCentre`, and `SpaceTerminal` (`alacritty_terminal`) alongside quarantined outer P2P transport/CRDT crates (`XCR PQ` + `Iroh QUIC/443-Relay` + `Loro`).
- **Standalone Clean-Root Repo Paradigm (`MIT OR Apache-2.0`):** Proposed open standard **`stkeights/agentdir`** enforcing the **One-File Root Law** (only `AGENTS.md <= 100` lines tracked at project root; all other agent config, skills, rules, gates, and cortex caches stored off-root across `$GIT_COMMON_DIR`, `refs/agents/*` orphan refs, and OS/XDG stores).

---

## 2. Verified SPDX License & Legal Firewall

| Upstream Source | Verified SPDX License | Compatibility with `AGPL-3.0` | Adoption Rule |
| :--- | :--- | :--- | :--- |
| `zed-industries/gpui`, `gpui_sum_tree`, `longbridge/gpui-kit` (code), `alacritty_terminal`, `GitoxideLabs/gitoxide`, `jj-vcs/jj`, `aaif-goose/goose`, `openai/codex`, `anomalyco/opencode`, `bytedance/deer-flow`, `OpenHands`, `Aider`, `Cline`/`Roo-Code`, `XCR (stkeights/credits*)`, `n0-computer/iroh`, `libp2p/rust-libp2p`, `loro-dev/loro`, `y-octo`, `llama.cpp`, `mistral.rs`, `tantivy` | `Apache-2.0`, `MIT`, or `MIT OR Apache-2.0` | **100% One-Way Compatible** | Safe for direct Rust reuse/reorganization or clean Rust ports. Preserve copyright notices, `NOTICE` files, Apache §4(b) modification headers; strip OpenCode branding. |
| `helix-editor/helix`, `nucleo`, `tree-house` | `MPL-2.0` (no Exhibit B) | **Compatible** (MPL-2.0 §3.3 Larger Work) | Safe for direct Rust dependency/reuse; modified MPL files keep file-level MPL-2.0 notices. |
| `zed-industries/zed` (`git*`, `lsp`, `language*`, `rope`, `text`, `editor`, `multi_buffer`, `collab`) | `GPL-3.0-or-later` *(note: Zed abolished `LICENSE-AGPL`)* | **Compatible via GPLv3 / AGPLv3 §13** | Combined binary governed by `AGPL-3.0`; extracted Zed crates keep `LICENSE-GPL` + Zed copyright + §5(a) notices in an isolated namespace (never relicensed). |
| `Auto-Explore/GitComet` (skip `OFL-1.1` fonts), `HuggingMath/theorem-os-harness`, `makeplane/plane` (`preview`), `AppFlowy-IO/AppFlowy` (31 Rust `flowy-*` crates), `3xpyth0n/ideon`, `Leantime/leantime` (core only) | `AGPL-3.0-only` / `AGPL-3.0` | **Directly Compatible** *(verbatim copy from `AGPL-3.0-only` locks outbound to `AGPL-3.0-only`)* | Preserve upstream copyright notices, AGPLv3 §5(a) modification dates, and §13 network source offers. Avoid GitComet `OFL-1.1` fonts & Leantime `/app/Plugins`. |
| `gitbutlerapp/gitbutler` (`FSL-1.1-MIT`), `hcengineering/platform` / Huly (`EPL-2.0`, no Exhibit A), `toeverything/AFFiNE` (`packages/backend` EE), `Picrew/awesome-agent-harness` (`license: null`) | Incompatible / Proprietary / Unlicensed | **STRICTLY FORBIDDEN FOR CODE REUSE** | Zero source code copied or translated. High-level conceptual/benchmark study only. |

---

## 3. Domain-by-Domain Synthesis & Crate Reorganization Map

### 3.1 Git & VCS (`Drongo` + `GitComet` + `Zed Git` + `gitoxide` + `Jujutsu`)
- **Keep & Extend:** [`crates/drongo-cas`](../crates/drongo-cas/Cargo.toml), [`crates/drongo-syntax`](../crates/drongo-syntax/Cargo.toml), [`crates/drongo-graph`](../crates/drongo-graph/Cargo.toml), [`crates/drongo-fs`](../crates/drongo-fs/Cargo.toml), [`crates/drongo-git`](../crates/drongo-git/Cargo.toml) (add optional `--features gix-interop` for `gix-{ref,config,attributes,ignore,commitgraph,status,transport}` while preserving non-`mmap` ODB & PQ sigs; add Jujutsu-derived persistent immutable DAG `oplog_dag`, auto-descendant `evolution`, and `revset` with `symbol(...)`/`green()`).
- **New Reorganized VCS Modules (`AGPL-3.0`):** `drongo-merge` (Drongo marker-free `SuperpositionFork` + Jujutsu `Merge<T>` + GitComet streamed 3-way resolver & autosolve), `drongo-diff` (Histogram/subhunk + `MovePortal` + Difftastic + Zed live-editable multi-diff over `ProjectionBuffer`), `drongo-forge` (12 Zed forge providers + open zero-paywall PR/MR review + PQ `refs/drongo/sessions/*`), `drongo-runtime` (GitComet compiler-pure MVU reducer, priority worker queue, epoch coalescer, `AutoFetchCoordinator`, windowed `DiffStream`, remote RPC proxy).

### 3.2 Graphics & Editor (`GPUI` + `gpui-kit` + `Zed` + `Helix` + `interlinked-base` + `mia-workspace`)
- **Carve Out Ring-1 Pure Domain Shell:** Extract `PlanarScreenMesh`, `DataCoreHistory`/RNA/`NotifierMask`, `OperatorRegistry`, and Space state models from [`crates/mia-gui`](../crates/mia-gui/Cargo.toml) into zero-dep `crates/mia-workspace`, paired with [`crates/interlinked-base`](../crates/interlinked-base/Cargo.toml).
- **Ring-2 Native Desktop (`desktop/interlinked-desktop`):** Built on `zed-industries/gpui` (`Apache-2.0`: Metal, D3D11, `wgpu 31`, AccessKit, OS IME, CoreText/DirectWrite/`cosmic-text`) + `longbridge/gpui-kit` (`Apache-2.0`: 60+ components + visual automation `driver`) + `alacritty_terminal` (`Apache-2.0` real ConPTY/PTY) + `nucleo` & `tree-house` (`MPL-2.0`) + extracted `third_party/zed-lsp` (`GPL-3.0-or-later` §13), preserving Blender's non-overlapping `PlanarScreenMesh` as GPUI's root `Element` and Drongo's `@cone` / Multi-Skin / Agent code lenses.

### 3.3 Agent Harness (`Theorem-OS` + `Goose` + `DeerFlow` + `OpenCode` + `Codex` + `OpenHands`)
- **Extract 6 Focused Headless Harness Crates:**
  1. `interlinked-pty`: Threaded PTY + VT actor with bounded raw replay, single-controller promotion, and agent `read_rows` (OpenCode `process-daemon` architecture).
  2. `interlinked-agent`: Decoupled from `mia-gui`; fuses `SpaceAgent` (`WorkSpec <= 150` tok, `OverlayGreenTree`, `[ASSUMPTION]` pills, 0-API-call compaction) + Goose `oi-kit` `StateMachine` + DeerFlow typed middleware pipeline (`DanglingToolCall`, `ReadBeforeWrite`, `DeferredToolFilter`, `DelegationLedger`, `LoopDetection`) + OpenCode background async compaction.
  3. `interlinked-verifier`: Theorem-OS `S3` zero-trust writer-frozen independent host verifier + `evaluatorExecutionFailure` infra-vs-logic separation + polyglot oracles (Cargo, Lean 4, Mutation, LSP) + zero-API-key `M1` deterministic replay.
  4. `interlinked-orchestrator`: Gunther USL `beta_hat` topology router + DeerFlow DAG batch subagents (`values|<ns>`) + Goose YAML/TOML Recipes + Theorem-OS `--plan-approval`.
  5. `interlinked-protocol`: Unified 8-runtime hooks + bidirectional ACP + LSP client multiplexer & CST LSP server.
  6. `interlinked-daemon`: OpenCode `opencode-service` contender/handoff + Codex `app-server` multi-client RPC/SSE daemon hosting `interlinked-agent`, `interlinked-pty`, and `interlinked-cortex`.
- **Harden Existing Crates:** Upgrade [`crates/interlinked-sandbox`](../crates/interlinked-sandbox/Cargo.toml) with Codex `windows-sandbox-rs` ACL/`no_reparse_dir`/WFP isolation; add 85+ declarative providers & `LocalInferenceBackend` to [`crates/interlinked-broker`](../crates/interlinked-broker/Cargo.toml); add policy-gated MCP Client Pool to [`crates/interlinked-mcp`](../crates/interlinked-mcp/Cargo.toml).

### 3.4 Long-Term Project Management & Idea Collation (`AppFlowy` + `Ideon` + `Plane` + `Leantime`)
- **5 Headless Rust Crates + GPUI View:**
  1. `interlinked-pm-core`: Canonical `PmEntity` UUID graph + Plane `StateGroup` (`TRIAGE`..`COMPLETED`), Cycles (`progress_snapshot`), Modules, Intake firewall, `IssueBlocker` DAG, fractional `sort_order`, backed by PQ-signed `CollabNode` Merkle ops.
  2. `interlinked-pm-docdb`: Harvested & de-Fluttered AppFlowy Rust crates (`flowy-document`, `flowy-database2`, `flowy-folder`, 15 typed fields) backed by `drongo-cas` + `loro`/`y-octo`, adding native `SymbolRef`, `DrongoCommit`, and `WorkSpec` field types.
  3. `interlinked-pm-canvas`: 10k-node GPU R-tree spatial graph, fractal `SubCanvas`, 16 Leantime YAML/TOML Strategic Blueprints (`lean`, `swot`, `minempathy`, `retros`, `risks`, `value`, ...), Ideon deterministic SHA-256 Git canvas bundles, and spatial MCP `PlacementEngine`.
  4. `interlinked-pm-query`: Reactive Grid/Board/Calendar/Gantt views, Leantime bidirectional `GoalMath` OKRs, clean-room Gantt critical-path cascade, and local `tantivy` search.
  5. `interlinked-pm-bridge`: Live `drongo-syntax` `@symbol(path::Symbol#contract_hash)` Living Specs, auto-progression on Drongo commits/gates, `<= 150`-tok `WorkSpec` + `AgentGrant` compiler, and GPUI `NeuroFocusProfile` (ADHD/Autism/dyslexia Calm mode, Atkinson Hyperlegible, `1.8x` line-height, `65ch` clamp, WCAG AAA contrast).

### 3.5 Small LLM Cortex, Unlimited Skill Distillation & Continuous Repo Learning
- **L1 (`< 5 ms`, Always On, 0 External Deps):** Extend `cortex.bin` (`b"ILCX"` v2) with BM25 postings, 512-dim Binary-Quantized Matryoshka vectors (`[u64; 8]` = 64 B/item), Merkle-incremental `Symbol->File->Module->Repo` summaries keyed by `(SymbolId, BodyHash)`, bi-temporal `KnowledgeAtom`s (`superseded_by`, auto-quarantined on `ContractHash` drift), dynamic `SkillCapsuleTable`, and a ~50-line `Model2Vec` `int8` static embedding fallback.
- **L2 (`< 50 ms` Rerank / `< 250 ms` Briefing, Ring-C Out-of-Process Sidecar):** Managed `llama.cpp` (`llama-server` GGUF + GBNF + `--cache-reuse` KV prefix caching) primary runtime with optional `mistral.rs` swarm GPU backend (PagedAttention + LoRA hot-swap). Powers `interlinked_ask_cortex` (93–98% frontier token reduction) and `interlinked_find_skill` (unlimited skills at 0 ambient tokens), silently falling back to L1 on a `150 ms` circuit breaker.
- **L3 (`0 ms` Foreground Impact):** Background `CortexWorker` inside `interlinked daemon` continuously distills CST diffs, `scratch.wal`, human post-agent edits, and scrubbed conversation turns -> Stage 0→1→2 (`0.0%` replay FP)→3 (`0`-token `.ast` gate) graduation + `DreamConsolidationLease` + `refs/notes/interlinked/peers/*` CRDT sync.

### 3.6 P2P Collaborative Dev, File Sharing & E2EE Chat (`XCR` + `Iroh` + `Loro`)
- **Ring-1 Sans-I/O Kernel:** Port XCR (`stkeights/credits-protocol`, `Apache-2.0`) full-wire PQ `HybridKeyBundle` + constant-time Barrett `ML-KEM-768` + FIPS 205 `SLH-DSA-256s` into [`crates/interlinked-crypto`](../crates/interlinked-crypto/Cargo.toml) (eliminating process-local `BoundedCas` and KyberSlash divisions); upgrade [`crates/interlinked-mesh-auth`](../crates/interlinked-mesh-auth/Cargo.toml) & [`crates/drongo-mesh`](../crates/drongo-mesh/Cargo.toml) with XCR's 4-flight encrypted-identity handshake, 1,024-pkt replay + 5s overlap rekey, 3-tier DoS-isolated `XQF2`/`XQF3`, `/24`+`/56` Eclipse-guarded Kademlia + 16-subnet anchors, quorum `NatDetector`, Dandelion++, and Cauchy RS `Shred`s.
- **Outer Quarantined Network/Collab Shell:** `drongo-net-udp` (zero-dep OS dual-stack UDP for CLI/air-gap), `drongo-transport-quic` (`iroh`/`noq` multipath QUIC + HTTPS/443 relay fallback carrying XCR PQ `HandshakePacketV4` + `OpenPubkey` + `AgentGrant` on ALPN `/interlinked/pq/1`), `drongo-crdt` (`loro` Fugue+Eg-walker+Moveable Tree), `drongo-fileshare` (FastCDC + `bao-tree` verified range streaming + Cauchy RS + 1-RTT RIBLT), and `drongo-chat` (PQ-TreeKEM E2EE channels + `CollabDag` + `@symbol` drift watches + `P0` encrypted voice).

---

## 4. Standalone Clean-Root Repository Paradigm (`stkeights/agentdir`, `MIT OR Apache-2.0`)

- **Tracked Root Contract:** Only `AGENTS.md` (`<= 100` lines, standard AAIF Markdown, optional invisible `<!-- agentdir:v1 ... -->` comment). Zero `.agents/`, `.claude/`, `.cursor/`, `.cursorrules`, `.clinerules`, or `CLAUDE.md` clutter in consumer repos.
- **5-Tier Off-Root Resolution:** (1) `$AGENTDIR_HOME` / `--agent-dir` → (2) `$GIT_COMMON_DIR/agentdir/` → (3) Team-syncable Git orphan refs (`refs/agents/{config,skills,gates}` + `refs/notes/agents/peers/*`) → (4) OS/XDG store (`$XDG_DATA_HOME/agentdir/repos/<repo-id>/` or `%LOCALAPPDATA%\agentdir\repos\<repo-id>\`, keyed by 32-hex BLAKE3 over sorted Git root commits) → (5) Global `$XDG_CONFIG_HOME/agentdir/`.
- **Deliverable:** Dedicated `MIT OR Apache-2.0` repository (`RFC-0001..0003`, JSON Schemas, conformance test vectors, zero-dep `agentdir-core` + `agentdir-cli` `wasm32-wasip1` crates) adopted natively by Interlinked.

---

## 5. Existing 22-Crate Wiring Audit & Open Type-1 Gates

### Verified Wiring Gaps (Prioritized)
1. **`interlinked-broker` (6,096 LOC) unwired** from `SpaceAgent`, `interlinked agent`, and `daemon`.
2. **Cross-process PQ wire failure** (`interlinked-crypto/src/pq_hybrid/mod.rs` process-local `BoundedCas`) + KyberSlash division path (`ml_kem768.rs`).
3. **`interlinked daemon` isolated & volatile** (zero CLI/MCP/LSP/GUI callers; RAM-only leases & `CollabDag`).
4. **Open-loop Cortex** (historical blob replay, Git Notes sync, Stage-3 anchor quarantine, and LSP hover wired on `feat/unify-core-seams`; hook `PostTool`/`Stop` bandit feedback and `cortex.bin` v2 BM25/vector tables remain next).
5. **`drongo-mesh` transport is loopback-only** (`loopback_mesh_roundtrip`).
6. **`mia-gpu` CPU-only Win32 GDI** (`NullRhiBackend`; Linux/macOS return `Err`) & `SpaceTerminal` raw pipes.
7. **`drongo-git` (5,212 LOC) bypassed by `git` CLI subprocesses** across `gui_cmd`, `hotspot_scanner`, `fs_walk`.
8. **`SpaceCommandCentre` static rects** (`living_spec.rs` upgraded to real `drongo-syntax` `ContractHash` on `feat/unify-core-seams`).
9. **`AgentGrant` enforcement & `bridge serve` `/token` + SSE delta stream** unwired.
10. **Blocked GitHub Actions CI** (remote `origin` and 15 hardcoded slugs migrated from legacy `stkeigh` owner slug to `stkeights/interlinked`).

### Pending Type-1 One-Way Door Approvals (Before Wave 2 Execution)
1. **License:** `AGPL-3.0-only` workstation + permissive Ring-1/`agentdir` vs. `AGPL-3.0-or-later` clean-room only.
2. **Dependency Topology:** Ring-1 zero-dep + Ring-2 GPUI (`desktop/`) split vs. workspace-wide external crates.
3. **Standalone Repo Creation:** Create public `stkeights/agentdir` (`MIT OR Apache-2.0`) now vs. incubate in-tree first.
4. **Remote Slug Migration (Completed):** Repointed `origin` and 15 hardcoded slugs from legacy `stkeigh` owner slug to `stkeights/interlinked`.
5. **PQ Wire Format Upgrade:** Port XCR full-wire `HybridKeyBundle` + constant-time Barrett `ML-KEM-768` + `SLH-DSA-256s` into `interlinked-crypto`.
