# Interlinked & Sovereign Forge — Official Master Specification

- **Status:** Canonical Normative Master Specification (`v22.1-master`, grounded on live `v21.3.0` baseline)
- **Repository & Binary:** `stkeights/interlinked` · unified binary `interlinked` (CLI shorthand alias `il`, background workspace daemon `interlinked daemon`)
- **Companion References:** [`docs/architecture.md`](./architecture.md) · [`docs/frontier-theories.md`](./frontier-theories.md) · [`docs/assurance-ledger.md`](./assurance-ledger.md) · [`docs/decisions/0001-cli-engine-catalog-in-repo.md`](./decisions/0001-cli-engine-catalog-in-repo.md) · [`docs/decisions/TOMBSTONES.md`](./decisions/TOMBSTONES.md) · [`docs/drive/README.md`](./drive/README.md) · [`docs/drive/01-interlinked-v20-audit-and-v21-blueprint.md`](./drive/01-interlinked-v20-audit-and-v21-blueprint.md) · [`docs/drive/01-interlinked-v22-architecture.md`](./drive/01-interlinked-v22-architecture.md) · [`docs/drive/02-frontier-skill-synthesis.md`](./drive/02-frontier-skill-synthesis.md) · [`docs/drive/03-stria-vcs-specification.md`](./drive/03-stria-vcs-specification.md) · [`docs/drive/05-neogit-mesh-native-vcs-notes.md`](./drive/05-neogit-mesh-native-vcs-notes.md) · [`docs/drive/10-custom-ui-blender-shell-and-three-spaces-audit.md`](./drive/10-custom-ui-blender-shell-and-three-spaces-audit.md)

---

## 1. Scope, Normative Architectural Locks & 22-Crate Zero-Dependency Topology

This specification unifies the **Interlinked Cybernetic Engineering Baseline**, the **Drongo Concrete-Syntax, Monorepo Git & Mesh VCS**, the **Post-Quantum Sovereign Identity & Compute Broker Plane**, the **100% Pure-Rust Zero-External-Dependency `mia-gpu` / `mia-ui` Graphics & UI Engine**, and the **`mia-gui` Blender-Inspired Common Base Workstation Shell** into one repository and one compiled executable. Where earlier drafts referenced external UI/GPU frameworks (`wgpu`, `egui`, `gpui`) or simultaneous Phase-6 Command Centre delivery, the six normative locks below supersede all prior documents.

### 1.1 Six Normative Architectural Locks (`ND-01`..`ND-06`)

1. **`ND-01` — One Unified Binary & 100% Zero External Crates Across the Entire Workspace (`0` `crates.io` Packages):**
   - All subsystems ship from `stkeights/interlinked` ([`Cargo.toml`](../Cargo.toml)) as one executable (`interlinked` with alias `il`). A single per-user multiplexed daemon (`interlinked daemon`) hosts 15–50+ repositories simultaneously via memory-mapped (`mmap`) state over `\\.\pipe\interlinked` on Windows and `$XDG_RUNTIME_DIR/interlinked.sock` on Unix.
   - **Zero Third-Party Dependencies in Both Rings:** Neither Ring 1 (Headless Core) nor Ring 2 (Native 120–240 FPS Desktop Workstation, `--features mia-gui`) permits **any** `crates.io` dependency (`0` `wgpu`, `0` `egui`, `0` `gpui`, `0` `winit`, `0` `accesskit`, `0` `taffy`, `0` `libgit2`, `0` `gix`, `0` `tokio`, `0` `axum`). Every crate compiles strictly on Rust `std`.
   - **3-Crate `unsafe` TCB Quarantine:** `unsafe_code = "warn"` (paired with `#![deny(unsafe_op_in_unsafe_fn)]` and documented safety invariants) is strictly quarantined to **three** OS/GPU HAL crates: `crates/interlinked-sandbox`, `crates/drongo-fs`, and `crates/mia-gpu` (`mia_gpu::hal` runtime `LoadLibraryW` / `dlopen` dynamic binding, while `mia_gpu::rhi` enforces `#[forbid(unsafe_code)]`). All other **19 workspace crates** enforce `#![forbid(unsafe_code)]`.
2. **`ND-02` — Headless Protocol Spine First & First-Principles `mia-gpu` / `mia-ui` Engine:**
   - Ring 1 ships zero-dependency `interlinked lsp` and `interlinked acp-proxy` over stdio JSON-RPC 2.0 first so external editors integrate autonomously. Zero first-party engineering effort is spent on third-party IDE extension marketplaces.
   - Ring 2 carries forward our **MIA** (*Memory-Invariant Analytic*) lineage—synthesizing Dekker's `miagui` (`vellum` pre-reserved SoA slabs, iterative 6-pass layout, `0.0%` idle CPU/GPU, Tier-C deterministic CPU strip rasterizer) and `Monorok` (`LoadLibraryW`/`dlopen` runtime HAL for D3D12 COM vtables, Vulkan 1.3 fn tables, Metal 3 `objc_msgSend`, Win32/Wayland/X11/Cocoa, DirectWrite/CoreText/Linux fonts, UIA/NSAccessibility/AT-SPI2, physical-caret IME) with `egui`-grade immediate builder ergonomics (FNV `PathHash` reconciliation) and `gpui`-grade batching math (8-lane R-tree `BoundsTree`, Front-to-Back Opaque Early-Z, Slug `PathTile` analytic GPU winding, 4x subpixel Dual-Source ClearType) inside **`crates/mia-gpu`** and **`crates/mia-ui`** (`< 1.2 MiB` combined binary footprint, `~0.42 ms` active frame time).
3. **`ND-03` — `mia-gui` Blender Shell Philosophy, 7 Shared Common Base Primitives & Final-Phase `SpaceCommandCentre`:**
   - **`crates/mia-gui`** enforces Blender's Three Iron GUI Paradigms (**Non-Overlapping** planar `ScrVert`/`ScrEdge`/`ScrArea` mesh, **Non-Modal** `Select -> Operate` with non-blocking `F9` Redo `HudOverlay`, and **Non-Blocking** `wmJob` workers over immutable snapshots), `< 40 us` `spacedata` MRU `SpaceType` hot-swap, 7 standardized `ARegion` slots, Data-First `DNA/RNA` (`DataCoreSnapshot` + `RnaStructDesc` + 64-bit `NotifierMask` `0.0%` idle redraws), and 5-tier context-routed `Operator` dispatch.
   - **Common Base Reduction (`crates/interlinked-base` + `crates/mia-ui` + `crates/mia-gui`):** ~85% of workstation runtime boils down into **7 Shared Common Base Primitives** (`SumTree` + 128B 4-bitplane `TextCord` + CRDT `CausalBuffer` + `ProjectionBuffer`/`MultiBuffer` + 6-stage `BiMeasure` `DisplayPipeline` + `VirtualTrack`/Lane-DAG + `Operator`/`RNA` engine).
   - **Strict Space Sequencing:** The three core zero-cross-dependency GUI Spaces—**`SpaceEditor`** (with `SpaceTerminal`), **`SpaceVcs`**, and **`SpaceAgent`**—are completed and battle-tested first (`Phase 6`). **`SpaceKind::CommandCentre`** (`ND_COMMAND_CENTRE`, reserved `RNA` and `Operator` seams) is explicitly deferred to the **final phase (`Phase 7`)** as a clean-slate first-party creation built atop those proven primitives.
4. **`ND-04` — Unified Symbiotic VCS Named `Drongo` (4-Mode `WorkspaceOpener`, Monorepo `OdbReader` & Option A CST):**
   - **`Drongo`** (`drongo` / `interlinked drongo`) unifies 128-bit `SymbolId` Concrete-Syntax Graphs, Gear-table FastCDC (`4–64 KB`), the 5-noun mental model (`Timeline`, `Layers`, `Milestones`, `Shadows`, `Forks`), DAW Layer Mixing, `unbraid`, Contract-Cone drift traps, compilable Superposition Forks, `rewind --green` `ShadowCapsule`s, 4-mode `WorkspaceOpener` (Pure `.git` external sidecar, Symbiotic `.git/drongo`, Bare `.git`/`.drongo` with journaled conversion, Standalone `.drongo`), pure-Rust 2M-commit `OdbReader`/SoA CSR topology (`<= 60 MiB`, `0.22 s`), and decentralized **Drongo Mesh** P2P live sync.
   - **Option A Parser Lock:** `drongo-syntax` uses a 100% zero-dep pure-Rust lossless Red/Green relative-width splitter (`reconstruct(&parse_source(src)) == src` byte-for-byte) with `$SELF` De Bruijn `BodyHash`, `ContractHash`, and `TriviaSidecar`, plus optional out-of-process `wasm32-wasip1` / LSP semantic enrichment (zero C Tree-sitter dependencies).
5. **`ND-05` — Post-Quantum Hybrid Cryptography & Decoupled `xcr` Primitive Porting:**
   - Zero-dep cryptographic, P2P discovery/transport, homomorphic sketch reconciliation, and RAID-6 ECC WAL / 7-level LSM primitives from `xcr-core` and `xcr-protocol` are ported directly into `interlinked-*` and `drongo-*` crates with **zero coupling, modification, or operational impact on `xcr-credits`**.
   - Every root identity, hardware-sealed `DeviceKey`, 20–30 min `AgentGrant` AST patch signature, 3-of-5 Shamir share wrapper, `OpenPubkey` OIDC attestation, CRDT object, and Drongo Mesh Noise/QUIC session standardizes on Post-Quantum Hybrid **`AgilePeerIdentity`** (`HybridSchnorr25519MlDsa65`, `ML-KEM-768/1024 + X25519` dual-PRF combiner, `SLH-DSA-256s`).
6. **`ND-06` — Single Tracked Consumer Config, Four Progressive Postures & Clean-Room Isolation:**
   - `.agents/interlinked.toml` (paired with a `< 100`-line `AGENTS.md` in `guided`, `team`, and `foundry`) is the **only** tracked policy file in consumer repositories; `--posture stealth` leaves zero tracked files via `.git/info/exclude`. Module shards, graduated `.ast` gates, Living Specs, and CRDT Discussions reside inside Drongo / `refs/notes/interlinked/*` and materialize into `$GIT_COMMON_DIR/interlinked/cortex.bin`.
   - Zero source code, type layouts, or identifier hierarchies from copyleft editors/VCSs/DCCs (`Zed` GPL-3.0, `GitComet` AGPL-3.0, `Blender` GPL C/C++) enter this repository; all designs are clean-room Safe-Rust syntheses of computer-science fundamentals and first-party/permissive (`miagui`, `Monorok`, Apache-2.0, MIT) math.

### 1.2 Unified Sovereign Forge System Topology

```mermaid
flowchart TD
    subgraph Spaces["Ring 2C: Polymorphic Blender GUI Spaces (crates/mia-gui, Zero Cross-Space Deps)"]
        SE["SpaceEditor + SpaceTerminal (Phase 6: @cone Slices, Multi-Skin Lenses, VT500 FairMutex Grid)"]
        SV["SpaceVcs (Phase 6: 2M-Commit 0.84ms Lane DAG, DAW Layer Mixer, Unbraid, Superposition Forks)"]
        SA["SpaceAgent (Phase 6: Two-Pass Architect, <=150-tok WorkSpec, Zero-History Swimlanes, [ASSUMPTION] Pills)"]
        SC["SpaceCommandCentre (Phase 7 Final-Phase Seam: <1ms 50-Repo mmap Rail, @symbol Living Specs, CollabNode DAG)"]
    end

    subgraph BaseShell["Ring 2B: mia-gui Planar Shell & 7 Common Base Primitives (crates/mia-gui + crates/interlinked-base)"]
        WM["mia-gui 6-Layer Blender Shell (bScreen ScrVert/ScrEdge/ScrArea Mesh + <40us SpaceType MRU + 7 ARegions + DNA/RNA + 64b Notifier)"]
        CB["7 Common Base Primitives (SumTree + 128B 4-Bitplane TextCord + CRDT CausalBuffer + ProjectionBuffer + 6-Stage DisplayPipeline + f64 VirtualTrack + Operator/RNA)"]
    end

    subgraph UiGpu["Ring 2A: First-Principles Zero-Dep Graphics & UI Engine (crates/mia-gpu + crates/mia-ui, < 1.2 MiB, 0 crates.io Deps)"]
        UI["mia-ui (3.15 MiB 8,192-Node SoA + FNV PathHash Builder + 6-Pass O(N) Layout + BoundsTree + VirtualTrack + Tier-C CPU Strip Raster)"]
        HAL["mia-gpu::hal (LoadLibraryW/dlopen: DX12 COM / VK 1.3 / Metal 3 + Win32/Wayland/X11/Cocoa + DWrite/CoreText + UIA/NSAccess/AT-SPI2)"]
        GPU["mia-gpu::rhi (2-Frame 4 MiB UploadRing + Bindless Table + 80B UberPrimitiveInstance + 2 AOT DXIL/SPIR-V/Metallib PSOs & .miapso Cache)"]
    end

    subgraph Ring1["Ring 1: Headless Cybernetic, Drongo VCS, Mesh, PQ Identity & Compute Broker Core (0 crates.io Deps)"]
        Cyber["interlinked-core/policy/jit/gates/sandbox/cortex/mcp/cli (26-Family Primitives v1.4, ILCX i128 Bandit, Curry-Howard, Kernel Sandbox, daemon/lsp/acp-proxy)"]
        Drongo["drongo-cas/syntax/graph/fs/git/mesh (SymbolId(u128) Red/Green CST, 4-Mode WorkspaceOpener, OdbReader, CoW Layers, 3-Tier QUIC Mesh, RAID-6 LSM)"]
        Sov["interlinked-crypto/identity/mesh-auth/broker (PQ AgilePeerIdentity, 20-30m AgentGrant, 3-of-5 Shamir, OpenPubkey, 5h Quota Failover, interlinked bridge)"]
    end

    SE & SV & SA & SC --> WM & CB
    WM & CB --> UI
    UI --> GPU & HAL
    HAL --> GPU
    CB --> Cyber & Drongo & Sov
    Cyber <--> Drongo
    Drongo <--> Sov
```

### 1.3 Two-Ring Zero-External-Dependency Cargo Workspace Topology (22 Crates)

| Ring | Crate Path | 3rd-Party Deps | `unsafe_code` Policy | `wasm32-wasip1` | Primary Responsibility |
| :---: | :--- | :---: | :---: | :---: | :--- |
| **1** | `crates/interlinked-core` | `0` (`std`) | `forbid` | Yes | RFC 8259 JSON, TOML parser, [`manifest.json`](../manifest.json) `build.rs` registry, SHA-256/BLAKE3, `hotspot_scanner`, `distill_roi`, receipts. |
| **1** | `crates/interlinked-policy` | `0` (`std`) | `forbid` | Yes | `L0..L4` autonomy lattice, zero-shell POSIX AST `command_guard` (`CVE-2026-49959`), Unicode BiDi/homograph & canonical path confinement. |
| **1** | `crates/interlinked-jit` | `0` (`std`) | `forbid` | Yes | `< 300 us` comment-stripping DFA `semantic_scanner` + `stale_epoch_and_domain_cards` (`Top-2` cap, `8`-turn watermark cooldown). |
| **1** | `crates/interlinked-gates` | `0` (`std`) | `forbid` | Yes | Curry-Howard `SessionTypestate`, `RefactorPure` bisimulation lock, `Diverge -> Converge` lease, Stage-3 `.ast` bytecode VM, PQC/audio/haptic gates. |
| **1** | `crates/interlinked-sandbox` | `0` (`std`) | `warn` (OS FFI HAL #1) | No | Linux `CLONE_NEWNET` + cBPF `seccomp` (`io_uring`/`clone3` block) + Landlock v4, Windows `ZeroNetAppContainer` + Job Objects, macOS Seatbelt. |
| **1** | `crates/interlinked-cortex` | `0` (`std`) | `forbid` | Partial | `primitives.json` v1.4, `specializations.json` v1.2, `quotient`, `token_budget`, `i128` `LinUCB` bandit, `cortex.bin` (`b"ILCX"`), SZZ `replay`, Horizon-1/2 security & `cbom`. |
| **1** | `crates/interlinked-crypto` | `0` (`std`) | `forbid` | Yes | Decoupled PQ-Hybrid `AgilePeerIdentity` (`HybridSchnorr25519MlDsa65`, `ML-KEM-768/1024 + X25519` dual-PRF, `SLH-DSA-256s`), `ChaCha20-Poly1305`, `Argon2id`, 3-of-5 Shamir, `Zeroize`. |
| **1** | `crates/interlinked-identity` | `0` (`std`) | `forbid` | Yes | Genesis `IdentityNode`, OS hardware-key `DeviceDelegation` envelope, 20–30 min scoped `AgentGrant` & `PatchAttestation` verifier, `CollabNode` CRDT signature DAG. |
| **1** | `crates/interlinked-mesh-auth` | `0` (`std`) | `forbid` | No | Serverless `OpenPubkey` OAuth 2.1 `S256` PKCE loopback binder, offline RSA/ECDSA/PQ JWKS JWT verifier, salted `(iss, sub)` commitments, PQ Noise/QUIC auth. |
| **1** | `crates/interlinked-broker` | `0` (`std`) | `forbid` | No | Local DPAPI/Keyring `ComputeProvider` mux, byte-ring SSE decoder, `CacheKeyFingerprint` & TTL-aware pruning, `CacheReadEphemeral` forks, mid-stream read pre-dispatch, Tier-A `Advisor` gate, `<= 3`-hop `max_output_tokens` continuation, 5h `QuotaLedger` failover. |
| **1** | `crates/interlinked-mcp` | `0` (`std`) | `forbid` | No | 32-worker stdio & Streamable HTTP `/mcp`, surgical CST RPCs (`get_shard`, `query_symbol_contract`, `submit_ast_patch`), USL `orchestration_calculus`, Ochiai localizer, `interlinked bridge`. |
| **1** | `crates/drongo-cas` | `0` (`std`) | `forbid` | Yes | Dual-keyed BLAKE3/GitOid CAS, 2-stage Gear-table FastCDC (`4–64 KB`), LZ77 delta codec, RAID-6 ECC WAL, `LedgerUndoLog`, 7-level LSM `DiskStateStore`, RIBLT. |
| **1** | `crates/drongo-syntax` | `0` (`std`) | `forbid` | Yes | Option A lossless Red/Green relative-width CST (`SymbolId(u128)`, `$SELF` De Bruijn `BodyHash`, `ContractHash`, `TriviaSidecar`, `SymbolCaps`, multi-language injections, Jaccard `>= 0.75` mover). |
| **1** | `crates/drongo-graph` | `0` (`std`) | `forbid` | Yes | 2M-commit SoA CSR topology (`16-bit` fanout, `5B/col` lane checkpoints), transactional `OpLog`, DAW Layer algebra, SCC `unbraid`, Contract-Cone drift, Superposition Forks, `ShadowCapsule`s. |
| **1** | `crates/drongo-fs` | `0` (`std`) | `warn` (CoW FFI HAL #2) | No | 4-mode `WorkspaceOpener` (Pure `.git` sidecar, `.git/drongo`, Bare journaled convert, `.drongo`), APFS `clonefile`, Linux `FICLONE`, NTFS hardlink/ProjFS, `SipHash24` `mtime` guard, ALICE 4-step `fsync`. |
| **1** | `crates/drongo-git` | `0` (`std`) | `forbid` | Yes | Pure-Rust `OdbReader` (RFC 1951 header short-circuit, `MIDX`/`.idx` v2, era-rotated `.pack` `mmap` `< 900 MiB`, Murmur3 `BIDX`/`BDAT` Bloom, `reftable`, hardened `DIRC` cache, pure-Rust SSH sigs, `GitCliSandbox`). |
| **1** | `crates/drongo-mesh` | `0` (`std`) | `forbid` | No | 3-tier P2P (LAN multicast -> `stun.cloudflare.com:3478` + Mainline DHT `/24` & `/56` Eclipse-guarded simultaneous QUIC hole-punch -> `cloudflared`/`dtn://`), `WireFrame` priority mux, `GossipSketchTracker`. |
| **1** | `crates/interlinked-cli` | `0` (`std`) | `forbid` | No | Unified binary (`interlinked` / `il`), `interlinked daemon` IPC host, `interlinked lsp`, `interlinked acp-proxy`, `interlinked drongo`, hooks, `eval`, `validate-kit`, `quotient`, `cbom`. |
| **2** | `crates/mia-gpu` | `0` (`std`) | `warn` (Dyn-Load HAL #3; `#[forbid]` in `rhi`) | No | `mia_gpu::rhi` (`RhiBackend`, `Handle<T>`, `2 x 4 MiB` `UploadRing`, bindless table, `80 B` `UberPrimitiveInstance`, AOT DXIL/SPIR-V/Metallib blobs, `.miapso` cache, `CustomCanvasPass`) + `mia_gpu::hal` (`LoadLibraryW`/`dlopen` DX12 COM, VK 1.3 fn tables, Metal 3 `objc_msgSend`, Win32/Wayland/X11/Cocoa, DWrite/CoreText/Linux fonts, UIA/NSAccess/AT-SPI2 D-Bus, IME, `ConPTY`/`openpty`). |
| **2** | `crates/mia-ui` | `0` (`std`) | `forbid` | Yes | `3.15 MiB` `UiSoaSlabs` (`8,192` nodes), split `DirtyMask`, `SignalSlab`, FNV `PathHash` immediate builder, iterative 6-pass `O(N)` layout, 8-lane `BoundsTree`, Slug `PathTile` binner, pure-Rust TTF shaper/raster, `f64` `VirtualTrack` & `LaneLayoutEngine`, `GizmoMap`, `RnaForm`, `DamageRects[64]`, Tier-C CPU strip rasterizer. |
| **2** | `crates/interlinked-base` | `0` (`std`) | `forbid` | Yes | Headless Common Base substrate: CoW `SumTree` (`B=6`), 128B 4-bitplane `TextCord` & `TextMeasure`, CRDT `CausalBuffer` (`PositionId`, `CausalPin`, `UndoCounterTree`), `ProjectionBuffer`, 6-stage `DisplayPipeline` (`CompanionBalancer`), CST/Histogram `PatchSet`, Smith-Waterman fuzzy core. |
| **2** | `crates/mia-gui` | `0` (`std`) | `forbid` | No | Optional `--features mia-gui` Blender 6-layer GUI shell (`ScrVert`/`ScrEdge`/`ScrArea` mesh, `< 40 us` `SpaceType` MRU, 7 `ARegion`s, `DNA/RNA`, 64-bit `NotifierMask`, 5-tier `Operator` calculus) hosting `SpaceEditor`+`SpaceTerminal`, `SpaceVcs`, `SpaceAgent` (`Phase 6`), and final-phase `SpaceCommandCentre` (`Phase 7`). |

### 1.4 Build Envelope, Concentric Packaging Rings & Progressive Postures

- **Compiler & Lint Envelope ([`Cargo.toml`](../Cargo.toml), [`clippy.toml`](../clippy.toml)):** `edition = "2024"`, `style_edition = "2024"`, `max_width = 100`, `< 1,800` LOC per `.rs` file, `cognitive-complexity-threshold = 20`, `overflow-checks = true`, `lto = "fat"`, `codegen-units = 1`, zero tracked `.py` files, and `unwrap_used`, `expect_used`, `panic`, `todo`, `dbg_macro`, `redundant_clone` set to `deny` across all non-test targets.
- **Concentric Binary Targets:**
  - **Ring A — Native Static Binary (`interlinked`, ~4–8 MB headless / ~5.5–9.5 MB with `mia-gui`):** Replacing `wgpu`/`naga`/`egui` with our zero-dep `< 1.2 MiB` `mia-gpu` / `mia-ui` / `mia-gui` stack cuts full workstation binary weight by >60%. Prebuilt across `linux-x86_64`, `linux-arm64`, `macos-arm64`, `macos-x86_64`, and `windows-x86_64` with SLSA Build Level 3 attestations (`npx @interlinked/cli`, `uvx interlinked`, WinGet, Scoop, Homebrew, `cargo-binstall`, `flake.nix`).
  - **Ring B — Universal Portable Micro-Core (`interlinked-wasi.wasm`, ~180–380 KB):** Pure-logic crates (`core`, `policy`, `jit`, `gates`, `drongo-syntax`, `drongo-graph`, `mia-ui` Tier-C, `interlinked-base`) compiled to `wasm32-wasip1` for browser sandboxes and hermetic CI.
  - **Ring C — Optional Neural Sidecar (`interlinked-brain`, ~0.5–2 GB):** Opt-in local 0.6B–3B quantized GGUF/ONNX SLM downloaded only upon `interlinked brain enable`, queried via constrained JSON-enum action grammar over `CoordinatorProvider` IPC (trained offline via Null-Space Orthogonal LoRA on un-reverted gate-verified trajectories; never authors code or plans directly).
- **Four Progressive Adoption Postures (`interlinked init --posture <tier>`):**

| Posture | Tracked Files in Working Tree | Cortex & Drongo Replication | Default Enforcement Envelope |
| :---: | :--- | :--- | :--- |
| **`stealth`** | **Zero** (local hooks + `.git/info/exclude` masks) | Local `$GIT_COMMON_DIR/interlinked/cortex.bin` & external/local Drongo sidecar | Advisory `PreToolUse` Top-2 JIT cards, `command_guard`, local `rewind --green`. |
| **`guided`** | `AGENTS.md` (`< 100` lines) + `.agents/interlinked.toml` | Local `cortex.bin` + Day-1 `cortex replay` | Adaptive typestates, Horizon-1 live security lints, friction staging. |
| **`team`** | `AGENTS.md` + `.agents/interlinked.toml` | `refs/notes/{interlinked,drongo}/peers/*` CRDT sync + optional Drongo Mesh | Horizon-2 `SectionScrutiny`, Living-Spec `@symbol` drift checks, `validate-kit` CI. |
| **`foundry`** | `AGENTS.md` + `.agents/interlinked.toml` (+ signed org `--overlay`) | Full Notes CRDT + PQ-signed `AgentGrant` & Mesh attestations | Mandatory `tdd-strict`, `RefactorPure` lock, `NetworkMode::None`/`LoopbackOnly` kernel sandbox, `drongo unbraid` `<= 250` LOC stacks, CycloneDX `cbom`. |

- **Canonical Single-Root Consumer Configuration (`.agents/interlinked.toml`):**

```toml
schema_version = 1

[project]
posture = "team"                      # stealth | guided | team | foundry
stacks = ["rust"]
domains = ["security-threat-modeling", "distributed-consensus-and-state"]

[autonomy]
default_tier = "L2"                   # L0 (read-only) .. L4 (trusted release)
forbid_ai_coauthored_trailers = true

[sandbox]
default_network = "none"              # none | loopback_only | full
test_runner_network = "loopback_only" # Permits 127.0.0.1 / ::1 test harnesses; blocks WAN + io_uring

[gates.typestate]
default_mode = "tdd-strict"           # stateless | adaptive | red-green | tdd-strict | refactor-pure
test_globs = ["tests/**", "**/*_test.*", "**/*.spec.*"]
impl_globs = ["src/**", "crates/**"]
doom_loop_strike_limit = 3

[orchestration]
usl_chinese_wall_beta = 0.15
usl_single_agent_beta = 0.22
max_stacked_slice_loc = 250

[drongo.mesh]
enable_lan_multicast = true
stun_endpoints = ["stun.cloudflare.com:3478"]
```

#### Formal System Invariants (EARS)
- **`SYS-01`:** **FOR ALL** build profiles (both headless Ring 1 and `--features mia-gui` Ring 2), **THE SYSTEM SHALL** resolve **zero** external third-party crates in `Cargo.lock` outside internal workspace members and Rust `std`.
- **`SYS-02`:** **WHEN** any crate outside the three audited OS/GPU HAL crates (`interlinked-sandbox`, `drongo-fs`, and `mia-gpu`) contains an `unsafe` block, **THE SYSTEM SHALL** fail compilation via `#![forbid(unsafe_code)]`; inside those three HAL crates, `#![deny(unsafe_op_in_unsafe_fn)]` and documented safety invariants are mandatory (and `mia_gpu::rhi` itself enforces `#[forbid(unsafe_code)]`).
- **`SYS-03`:** **WHERE** `--posture stealth` is active, **THE SYSTEM SHALL** create zero tracked files and modify zero tracked paths in `git status --porcelain`.
- **`SYS-04`:** **WHEN** `interlinked validate-kit --target .` or `interlinked sync --self --check` executes, **THE SYSTEM SHALL** verify bijective version and catalog-count parity across [`Cargo.toml`](../Cargo.toml), [`manifest.json`](../manifest.json), `README.md`, `BOOTSTRAP.md`, and `wiki/Home.md` in `< 10 ms`, and fail closed if any tracked `*.py` file exists.

---

## 2. Subsystem I — Cybernetic Engine, Latent Primitives DAG & Simplex Repo Cortex

### 2.1 26-Family Latent Primitives DAG (`v1.4`), 12 Specialization Pillars (`v1.2`) & Quotient Compiler

To defeat the `Invariant x Domain x Framework x Task` (`10^8`) skill combinatorial explosion and Goodhart surface gaming, Interlinked models engineering capability as a Knowledge Space Theory prerequisite DAG (`templates/primitives.json` v1.4) paired with molecular CS craft compositions (`templates/specializations.json` v1.2) validated against [`pack.schema.json`](../pack.schema.json):

```rust
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrimitiveCode(pub u16); // High byte: family 0x01..=0x1A; Low byte: node index 0x00..=0xFF

#[repr(C, align(8))]
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct PrimitiveSet(pub [u64; 4]); // 256-bit bitmask (~225 active nodes, ~31 reserved spare bits)

pub enum EnforcementModality {
    HardGate,        // Stage-C / Stage-3 zero-token deterministic Rust or .ast check
    JitCard,         // <= 45-token 3-line PreToolUse micro-card (Top-2 cap, 8-turn cooldown)
    DivergeScaffold, // Family 0x0E exploration lease requiring >= 3 orthogonal candidates
    EvalRubric,      // Multi-arm Witness Failure / adversarial perturbation oracle
}
```

- **26 Hex-Addressed Primitive Families (`0x01..0x1A`, Six Super-Tiers, ~225 Nodes):**
  - *Super-Tier I — Computational & Systems Physics:* `0x01` State & Causality (`monotonicity-calm`, `hlc-causal-ordering`, `i-confluence-coordination-avoidance`, `relaxed-memory-acquire-release`, `fsync-directory-crash-atomicity`), `0x02` Boundaries & Trust (`parse-dont-validate`, `tenant-principal-binding`, `langsec-full-grammar-recognition`, `parser-differential-canonicalization`), `0x03` Morphisms & Compatibility (`observational-bisimulation`, `n-minus-1-wire-compat`, `egraph-nondestructive-equivalence`, `red-green-incremental-cst`), `0x04` Resource & Queuing Physics (`kingman-utilization-knee`, `zero-alloc-hotpath`, `rum-access-overhead-triangle`, `roofline-operational-intensity`, `wcoj-agm-hypergraph-bound`), `0x05` Representation Exactness (`fixed-scale-monetary`, `uax29-grapheme-boundaries`, `unicode-canonical-nfc`, `learning-augmented-consistency-robustness`), `0x06` Epistemic & Framing (`xy-premise-falsification`, `evpi-uncertainty-spiking`, `underapproximate-incorrectness-witness`, `higher-order-contract-blame-polarity`), `0x07` Fault & Convergence (`kalman-doom-loop-reset`, `bayesian-fault-bisection`, `zeller-ddmin-fault-minimization`), `0x08` Multi-Agent & Change Algebra (`usl-coherency-gating`, `orthogonal-commit-stacking`, `structured-concurrency-nursery-lifetime`).
  - *Super-Tier II — Product, Socio-Technical & Creative:* `0x09` Design & Visual Perception (`five-ui-states`, `wcag-assistive-parity`), `0x0A` Learning & Pedagogy (`diataxis-lane-separation`), `0x0B` Management & Socio-Tech (`conway-inverse-alignment`, `debt-interest-accounting`), `0x0C` Legal, IP & Compliance (`ai-authorship-provenance`, `copyleft-license-contagion`, `age-and-pii-minimization`), `0x0D` Game Dev & Interactive Feel (`fixed-timestep-sim-decoupling`, `deterministic-replay-lockstep`), `0x0E` Creativity & Abstraction (`first-principles-constraint-inversion`, `bisociative-concept-blending`).
  - *Super-Tier III — Psychophysics & Multisensory:* `0x0F` Quantitative HCI (`fitts-target-ergonomics`, `doherty-causal-immediacy`, `stdout-stderr-tty-purity`), `0x10` Cognitive & Perceptual Psychology (`working-memory-chunk-ceiling`, `weber-fechner-perceptual-scaling`), `0x11` Ethical Behavioral Design (`sdt-autonomy-competence-loop`, `dark-pattern-monetization-guard`), `0x12` Audio & Psychoacoustics (`realtime-audio-callback-purity`, `bs1770-lufs-true-peak-headroom`), `0x13` Haptics & Synchrony (`lra-transient-duration-envelope` `<= 20 ms`, render-loop ban).
  - *Super-Tier IV — Media/Accelerators, Cyber-Physical & Ledgers:* `0x14` Media, IR & Kernels (`premultiplied-linear-color-pipeline`, `warp-coalescing-quantization-guard`), `0x15` Cyber-Physical & Energy (`pid-anti-windup-clamp`, `estop-heartbeat-failsafe`, `dvfs-thermal-headroom`), `0x16` Ledger & Causal Stats (`double-entry-zero-sum-conservation`, `srm-chisquare-pregate`, `sequential-msprt-peeking-guard`).
  - *Super-Tier V — PL Theory & Software Construction:* `0x17` PL Theory & Type Algebra (`adt-cardinality-minimization`, `parametricity-and-variance`, `thompson-linear-automata`, `modal-locality-uniqueness-axes`, `type-derivative-zipper-contexts`, `algebraic-effect-handler-decoupling`), `0x18` Abstraction, Encapsulation & Naming (`ousterhout-deep-module-ratio`, `parnas-volatility-secret-hiding`, `connascence-rank-demotion`, `separation-logic-frame-isolation`, `wysiwid-concept-sync-decoupling`).
  - *Super-Tier VI — Quantum-Safe Crypto & Compositional Security:* `0x19` Cryptographic Assurance & PQC (`pqc-hybrid-kem-combiner`, `fips203-implicit-rejection-preservation`, `constant-time-secret-independence`, `dmp-pointer-secret-blinding`, `grover-256bit-symmetric-floor`, `crypto-agility-cbom-inventory`), `0x1A` Network Protocol Soundness & Compositional Security (`sans-io-bounded-state-automaton`, `quic-udp-3x-anti-amplification`, `ifc-taint-noninterference-lattice`, `capability-pinned-toctou-immunity`, `uniform-error-oracle-masking`, `cross-section-parser-canonical-parity`, `cancel-safe-async-frame-boundary`, `biabductive-relational-contract-check`).
- **12 Composite Specialization Pillars (`templates/specializations.json` v1.2):** Each specialization composes a `PrimitiveSet` bitmask with `theoreticalBasis`, `causalWhy`, `antiDogmaBoundary`, `astSmellSignals`, `jitTriggerId`, and `compiledGateIds` across: (1) *Data Types, Modal Ownership & Memory Topology*, (2) *Algorithmic Paradigms & Learning-Augmented Bounds*, (3) *Encapsulation, Separation Logic & WYSIWID Concept Modularity*, (4) *Algebraic Design Patterns & Modal Effect Handlers*, (5) *Naming, Neuro-Cognitive Load & Dual-Sympathy Physics*, (6) *Multi-Scale Refactoring, Bisimulation & Equality Saturation*, (7) *Machine, Roofline, ALICE Crash-Consistency & Red-Green Automata*, (8) *Higher-Order Blame Calculus, Midori Error Algebra & `ddmin`*, (9) *Concurrency, Promising Relaxed Memory & `I`-Confluence*, (10) *Access Physics (RUM/WCOJ), Incorrectness Logic & LangSec*, (11) *Post-Quantum Hybrid Cryptography & Constant-Time Hardware Sympathy*, and (12) *Sans-I/O Protocol Automata & Bi-Abductive Compositional Security*.
- **Ingestion Quotient Compiler (`interlinked quotient --audit | --ingest <path>`) & 4-Vector Pareto Ratchet:**
  - Subtracts pre-training textbook prose (`TokenROI == 0`), projects surviving clauses onto `PrimitiveSet`, enforces conservative zero-dep BPE token budgets via `T_hat(s) = max(SubwordTransitions(s), ceil(UTF8Bytes(s) / 3.5))` (`AGENTS.md <= 750` tok / `< 100` lines; `INDEX.md <= 110` chars/line; `SKILL.md <= 120` lines / `<= 600` tok; JIT micro-card `<= 45` tok x `Top-2`; compiled gates `= 0` ambient tokens).
  - Every Ring-0/Ring-1 addition requires a reproducible **Witness Failure** (`interlinked validate-pack --empirical`) and strict Pareto non-degradation across: (1) First-Pass `k = 0` Gate Satisfaction, (2) Cross-Domain Transfer Lift on held-out stacks sharing the target `PrimitiveCode`, (3) Collateral Entropy (`ΔDebt`: hotspot complexity, clone density, connascence), and (4) Information Compression Ratio (`FirstPassLift / ActivePromptTokens`).

### 2.2 Friction-Triggered 4-Stage Rule Graduation, Positive-Choice Capture & Deterministic `.ast` Gates

Distillation fires asynchronously **on friction or validated non-obvious `Diverge` merges** (zero prompt overhead on routine `k = 0` passes, while preventing failure-only conservative drift):

| Stage | Artifact Location (`refs/notes/interlinked/*` / Drongo) | Prompt Cost | Promotion Trigger & Staleness Guard |
| :---: | :--- | :---: | :--- |
| **Stage 0: Observation** | `$GIT_COMMON_DIR/interlinked/staging.jsonl` (local ephemeral) | `0` tokens | Single compile/test failure, single human post-agent edit, **or** zero-edit human merge of a `Diverge` architectural choice (`r_t = 1` bandit reward + `ValidatedPattern` candidate; strictly excludes code/git-derivable facts and normalizes relative dates to explicit UTC timestamps). |
| **Stage 1: Active Shard Rule** | `shards/<module>.toml` (mounted lazily per active Call-Cone; `<= 500` tok/shard) | `25–45` tokens | `>= 2x` Retry Collapse (`diff(Failed_AST_0, Passing_AST_k)`), **Human Taste Override** (`diff(Agent_AST, Human_AST)` post-pass), or `>= 2x` confirmed `ValidatedPattern`. Anchored to BLAKE3 `(SymbolId, ContractHash)` and verified against live CST existence before injection; signature mutation marks rule `STALE_SYMBOL` and quarantines it immediately. |
| **Stage 2: Gate Candidate** | `candidates/<rule_id>.ast` | `0` tokens | `>= 3x` recurrence or `Severity::High` + static AST expressibility. Must catch historical failing commits and achieve **`0.0%` false-positive rate** across clean commit replay through `HEAD`. |
| **Stage 3: Graduated Gate** | `gates/<rule_id>.ast` compiled into `cortex.bin` | **`0` tokens** | Enforced mechanically in `< 1 ms` on `PreToolUse` / `submit_ast_patch` emitting a `<= 20`-token span diagnostic; **Stage-1 prose rule is automatically deleted from `shards/<module>.toml`**. |

Stage-3 `.ast` rules execute inside a closed, non-Turing-complete bytecode matcher guaranteeing `< 1 ms` bounded termination without arbitrary code execution:

```rust
pub struct AstGateRule {
    pub rule_id: [u8; 16],                   // e.g., *b"GATE-NW-0001\0\0\0\0"
    pub primitive: PrimitiveCode,            // Linked u16 family/node (e.g., 0x1200)
    pub scope_path_glob: String,             // Module shard scope (e.g., "crates/drongo-mesh/**")
    pub target_kinds: u16,                   // Bitmask over SymbolKind
    pub anchor_contracts: Vec<(SymbolId, [u8; 32])>, // Auto-quarantines rule on ContractHash drift
    pub predicates: Vec<AstPredicate>,       // Bounded DAG (max 16 predicates, zero loops)
    pub diagnostic_template: String,         // <= 20 BPE-estimated tokens with remediation hint
}

pub enum AstPredicate {
    ForbidCallIdent(u64),                    // e.g., bans Vec::new / Mutex::lock in RT/hotpath symbols
    ForbidSyntaxFlag(u32),                   // e.g., bans `unsafe`, secret `/` division, float `==`
    RequireCallerCapability(SymbolCaps),
    MaxPositionalParams(u8),
    RequireTaintSanitizer { source_tag: u16, sink_tag: u16, sanitizer_ident: u64 },
}
```

### 2.3 Five-Table `cortex.bin` (`b"ILCX"`), `i128` Commutative Bandit & SZZ Commit Replay

`$GIT_COMMON_DIR/interlinked/cortex.bin` provides zero-deserialization `mmap` lookups across all local worktrees:

```rust
#[repr(C)]
pub struct CortexHeader {
    pub magic: [u8; 4],            // *b"ILCX"
    pub version: u16,              // 1
    pub flags: u16,                // Bit 0: little-endian, Bit 1: PQC-signed peer merge
    pub head_oid: [u8; 32],        // BLAKE3/SHA-256 of indexed HEAD tree
    pub commit_epoch: u64,         // Monotonic topological commit counter
    pub table_offsets: [u32; 5],   // Byte offsets of the 5 64B-aligned tables
    pub reserved: [u8; 4],         // Pads header to exact 64 bytes
} // Trailing 32-byte SHA-256 digest over [0..file_len - 32] verified on mmap open
```

1. **`PrimitiveBanditTable`:** Per-module `d = 32` hashed-feature `LinUCB` sufficient statistics stored in exact **`i128` Q64.64 fixed-point** (`A: [[i128; 32]; 32]`, `b: [i128; 32]`, avoiding IEEE-754 non-associativity) keyed by `PrimitiveCode(u16)` and `PrimitiveSet([u64; 4])`. Peers push independent `(ΔA_peer, Δb_peer, epoch)` notes to `refs/notes/interlinked/peers/<peer-id>` using zero-checkout Git plumbing (`hash-object -> mktree -> commit-tree -> update-ref`). Because integer fixed-point matrix addition with quantized commit-epoch decay (`γ = 64225 / 65536 ≈ 0.98` per clean module touch) forms a commutative abelian monoid, `A_merged = λI + Σ ΔA_peer` and `b_merged = Σ Δb_peer` converge identically across out-of-order `git fetch` and Drongo Mesh syncs.
2. **`ConnascenceEdgeTable`:** Sorted `(src_path_hash: u64, dst_path_hash: u64, directed_weight_q16: u16, survival_half_life: u16)` edges damped by hyperbolic Newman mega-commit weighting `w_commit = 1 / (N_files - 1)` (hard-capped at `N_files <= 30`).
3. **`SymbolShadowTable`:** Sorted `(SymbolId, ContractHash, BodyHash, shadow_arena_off: u32)` OR-Set tombstones (`FactKind`: `Invariant | DeadEnd | ValidatedPattern | PerfBaseline | ContractDrift`).
4. **`RelationalSecurityTable`:** Per-`SymbolId` 6-axis bi-abductive security summaries (IFC taint level, canonical parser grammar tag, capability-handle preconditions, error-timing class, async cancel-safety bit, CBOM algorithm OIDs).
5. **`StringArena`:** Deduplicated UTF-8 slices + trailing 32-byte SHA-256 file integrity footer.

- **Day-1 Hippocampal Commit Replay & Lock-Gated Idle Consolidation (`interlinked cortex replay [--window 16] [--dream]`):** Streams `.git/objects` (or `.drongo/cas`) topologically from root to `HEAD` in memory without disk checkouts or LLM tokens. At each commit `C_t`, predicts co-change twins and primitive risk using `t - 1` weights, inspects causal hindsight window `C_{t+1..t+W}` for SZZ symbol-level `fix:`/`hotfix:`/`revert:` fault attribution (`r_t = 0`) and forgotten twin follow-ups, skips pure `TriviaSidecar` formatting sweeps, intersects final priors with live `HEAD` `SymbolId`s, logs **Prequential (Test-Then-Train) Lift**, and (`--dream`, also triggered automatically under a cross-process consolidation lock after `>= 24 h` and `>= 5` sessions) distills the top 25–50 live high-regret episodes into 2-line `ShadowCapsule`s while garbage-collecting expired `expires_at_ms` `CollabNode` pins and orphaned `staging.jsonl` observations.

### 2.4 Curry-Howard Typestates, Horizon-1/2 Security & Phase-2 OS Sandbox Closures

- **Closed `SessionTypestate` Automaton (`.agents/.state.json` keyed by `(session_id, task_lease_id)`):**
  - `Framing` (`docs/**` only; enforces 4-Cell Anti-Vibe-Coding Matrix: PII Class, Residency, Deny-by-Default RLS/Tenant Binding, Store/IP Gate) -> `AwaitingRed` (`tests/**` writable, `src/**` locked; requires non-zero assertion failure exit) -> `AwaitingGreen` (`src/**` writable, `tests/**` locked & SHA-256 pinned; test edits require receipted MCP `interlinked_transition(action = "reset_to_red")`) -> `MutationVerify` (`0` surviving mutants on changed diff).
  - `RefactorPure`: Hashes `assert`/`expect(` lines via SHA-256 + 64-bit FNV-1a, requires green characterization baseline before non-test edits, enforces observational bisimulation (`f_old(arb_x) == f_new(arb_x)` over `10^4` inputs, `<= 5%` hot-path cost delta), blocks public `ContractHash` mutations on `refactor:` commits, and enforces 4-slice Stacked-PR decomposition (`[1/4 seam] -> [2/4 dual-verify] -> [3/4 cutover] -> [4/4 gc]`) when `net_non_mechanical_loc > 250 && touched_modules >= 3`.
  - `Diverge { min_candidates: 3 } -> Converge`: Suspends `RefactorPure`/LOC caps during ideation while injecting Family `0x0E` bisociative pairs; rewards retained structural novelty before locking `Converge`.
  - `DOOM_LOOP_BREAKER` & USL Conductance: `>= 3` consecutive identical gate/test error hashes (or oscillating `GreenSnapshotId` cycle `S_t == S_{t-2}`) lock `src/**` until a 4-line hypothesis bisection (`ddmin` / Ochiai `interlinked_fault_localize`) is logged. `orchestrate plan` computes Gunther USL partition conductance `beta_hat`; when `beta_hat > 0.15` it downshifts to a 2-agent Chinese-Wall pair, and when `beta_hat > 0.22` it enforces `SingleAgent` execution.
- **Two-Horizon Security & Content-Addressed Proof Memoization (`live_sec_analyzer` & `compositional_sec`):**
  - *Horizon 1 (`PreToolUse` / keystroke `< 300 us`):* Family `0x19` AST gates ban classical-only RSA/ECDSA/ECDH, incompatible draft Kyber (`0x6399`), KyberSlash secret-dependent division (`/` or `%` by `q`), branches breaking FIPS 203 ML-KEM implicit rejection, `< 256`-bit symmetric keys under Grover HNDL policy, software stateful LMS/XMSS, and Apple/ARM DMP (`GoFetch`) secret-pointer co-location.
  - *Horizon 2 (`didSave` / `PostSection` / `Stop` `< 2 ms`):* Solves 6-axis bi-abductive `SectionScrutiny` across Drongo Call/Connascence cones (caller taint vs. callee sanitizer preconditions, proxy-vs-handler parser canonical parity, capability-pinned `openat2` TOCTOU immunity, constant-time/uniform error-oracle masking, `select!` async frame cancel-safety, and QUIC 3x anti-amplification / PQC MTU fragmentation) and emits CycloneDX 1.6 Cryptographic Bills of Materials (`interlinked cbom`).
  - *Proof Cache Invariance:* Horizon-2 obligations for symbol `f` are memoized under `ProofCacheKey(f) = BLAKE3(BodyHash(f) || XOR_{g in Callees(f)} ContractHash(g))` so editing `TriviaSidecar` comments, personal syntax skins, or private callee bodies never invalidates verified Horizon-2 proofs.
- **Phase-2 Cross-Platform OS Sandbox & Structural Shell Closures:**
  - `NetworkMode`: Explicit `{ None, LoopbackOnly, Full }` per tool profile so localhost test runners succeed under `LoopbackOnly` without opening WAN egress.
  - *Linux (`net_isolation.rs`):* `prctl(PR_SET_NO_NEW_PRIVS)` + `unshare(CLONE_NEWUSER | CLONE_NEWNET)` (bringing `lo` up only in `LoopbackOnly`) + architecture-checked cBPF `seccomp-bpf` blocking `SYS_socket` (`AF_INET`, `AF_INET6`, `AF_PACKET`, `AF_VSOCK` in `None`) **and unconditionally blocking `SYS_io_uring_setup`, `SYS_io_uring_enter`, `SYS_io_uring_register`, and `SYS_clone3`** to defeat async ring socket escapes, layered with Landlock ABI v4+ TCP rules, `openat2(RESOLVE_BENEATH)` capability handles, and read-only `.agents/` & `.git/hooks` bind masks.
  - *Windows (`win_appcontainer.rs`):* Zero-capability `ZeroNetAppContainer` SID (`interlinked.sandbox.<repo-hash>`, omitting `internetClient` `S-1-15-3-1`) + Job Object kill-on-close, explicitly granting DACL/handle inheritance for `\\.\NUL` redirection and resolving `.cmd`/`.bat` tool shims via `cmd.exe /d /s /c` inside workspace-jailed ACLs.
  - *macOS:* Seatbelt `(deny network-outbound)` (or `(allow network-outbound (remote ip "localhost:*"))` in `LoopbackOnly`) + control-plane write deny.
  - *POSIX AST `command_guard.rs`:* Direct `argv` execution (no `sh -c` unless tokenized); splits unquoted `;`, `|`, `&`, `` ` ``, `$(`, `<(`, `>(`; enforces Unicode BiDi/homograph bans and per-binary flag guards blocking `git -c` (`core.sshCommand`, `core.fsmonitor`), `--upload-pack`, `--receive-pack`, `--config-env`, `ext::` remotes, and `CVE-2026-49959` argument-smuggling vectors.

### 2.5 Headless Protocol Spine (`interlinked lsp` & `interlinked acp-proxy`)

- **`interlinked lsp` (stdio JSON-RPC 2.0):** Handles `initialize`, `textDocument/didOpen`, `textDocument/didChange` (Horizon-1 `live_sec_analyzer` + `< 200 us` incremental `drongo-syntax` re-lex), `textDocument/didSave` (Horizon-2 `SectionScrutiny`), `textDocument/hover` (`< 1 ms` `cortex.bin` lookup rendering `SymbolId` `ShadowCapsule`s, SZZ fault history, hotspot score, active `PrimitiveCode`s, and `specializations.json` `causalWhy`), and `textDocument/publishDiagnostics` (forgotten co-change twin warnings & peer `SemanticIntentLease` collision badges).
- **`interlinked acp-proxy -- <agent-cmd>` (line-delimited stdio JSON-RPC 2.0):** Transparently wraps any Agent Client Protocol subprocess (`session/new` injects `interlinked mcp`; `session/prompt` prepends Top-2 LinUCB-ranked JIT cards or `Diverge` scaffolds; `session/request_permission` mechanically vetoes `AwaitingGreen`/`RefactorPure`/`AgentGrant` violations; child process executes inside `interlinked-sandbox`).

| Spine Endpoint | Transport & Framing | Intercepted / Served JSON-RPC 2.0 Methods | Latency & Security SLA |
| :--- | :--- | :--- | :--- |
| **`interlinked daemon`** | `\\.\pipe\interlinked` (Win) / `$XDG_RUNTIME_DIR/interlinked.sock` (Unix) | `workspace/mount`, `cortex/query_symbol`, `drongo/claim_lease`, `drongo/submit_ast_patch`, `collab/append` | `< 1 ms` `mmap` dispatch; peer UID / Windows ACL pipe owner check. |
| **`interlinked lsp`** | `stdio` (`Content-Length` framed JSON-RPC 2.0) | `initialize`, `textDocument/{didOpen,didChange,didSave,hover}`, `textDocument/publishDiagnostics` | `< 300 us` Horizon-1 on `didChange`; `< 2 ms` Horizon-2 on `didSave`. |
| **`interlinked acp-proxy`** | `stdio` (newline-delimited JSON-RPC 2.0) | `session/new`, `session/prompt`, `session/request_permission`, `session/cancel` | Enforces `NetworkMode`, `SessionTypestate`, & `Top-2` JIT injection on child agent. |

#### Formal Cybernetic Invariants (EARS)
- **`CYB-01`:** **WHEN** two peers merge `refs/notes/interlinked/peers/*` in arbitrary order, **THE SYSTEM SHALL** compute bit-identical `i128` `(A, b)` bandit matrices in `cortex.bin`.
- **`CYB-02`:** **WHILE** `SessionTypestate` is `AwaitingGreen` or `RefactorPure`, **IF** a tool attempts to modify any path or assertion digest pinned under `test_globs`, **THEN THE SYSTEM SHALL** veto the write before filesystem mutation.
- **`CYB-03`:** **WHEN** a Stage-2 `.ast` gate candidate produces `> 0` false positives during counterfactual historical replay of clean commits, **THE SYSTEM SHALL** block graduation to Stage 3.
- **`CYB-04`:** **WHILE** `NetworkMode::None` is active on Linux, **IF** a child process invokes `socket(AF_INET*)`, `io_uring_setup`, or `clone3`, **THEN THE SYSTEM SHALL** deny the syscall in kernel space via `seccomp-bpf` (`EACCES`).
- **`CYB-05`:** **WHEN** `PreToolUse` injects reflexive guidance, **THE SYSTEM SHALL** emit at most `2` JIT micro-cards (`<= 45` BPE-estimated tokens each) subject to an `8`-turn per-card cooldown unless its paired `PostToolUse` gate just failed.

---

## 3. Subsystem II — `Drongo` Symbiotic Concrete-Syntax, Monorepo Git & Mesh VCS

### 3.1 Option A Pure-Rust Red/Green CST, 128-Bit `SymbolId` & FastCDC CAS

`drongo-syntax` decomposes source files across Rust, TypeScript, JavaScript, Python, Go, C/C++, Zig, SQL, and Blood in `< 1 ms/MB` into immutable content-addressed **Green** trees (storing strictly relative `text_len: u32`, `utf16_len: u32`, `line_delta: GridPoint`, and structural arena handles with `O(1)` drop and zero C `free()` storms) wrapped by ephemeral parent-pointer **Red** zippers, falling back to 2-stage normalized Gear-table **FastCDC** (`min = 4,096 B`, `avg = 16,384 B`, `max = 65,536 B`) for prose and multi-GB binaries:

```rust
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SymbolId(pub u128); // Persistent lineage UUID/BLAKE3-128 across renames & file moves

bitflags_u32! {
    pub struct SymbolCaps: u32 {
        const FROZEN_WIRE   = 1 << 0; // Rejects ContractHash or wire-layout edits without Root/Device sig
        const FORBID_UNSAFE = 1 << 1; // Rejects `unsafe` tokens inside symbol body
        const PUBLIC_ABI    = 1 << 2; // Triggers cross-layer & cross-repo Contract-Cone drift checks
    }
}

pub struct SymbolNode {
    pub id: SymbolId,
    pub kind: SymbolKind,          // Fn | Struct | Enum | Trait | Impl | Interface | Class | SqlDdl | Const
    pub contract_hash: [u8; 32],   // BLAKE3(visibility + signature + generics + capability flags; trivia-stripped)
    pub body_hash: [u8; 32],       // BLAKE3($SELF De Bruijn alpha-normalized token stream; immune to rename/fmt)
    pub trivia_sidecar: [u8; 32],  // BLAKE3 CAS digest of exact inter-token whitespace & comments
    pub caps: SymbolCaps,
    pub outgoing_calls: Vec<u64>,  // 64-bit lexical identifier hashes for O(1) Call-Cone / unbraid edges
}
```

- **Byte-Exact Bijection, Multi-Language Injections & 3-Pass Move Reconciler:** `reconstruct(&parse_source(bytes)) == bytes` holds unconditionally for valid and mid-keystroke syntax-error buffers alike. Nested language injections (Rust macros, SQL/HTML strings, Markdown fenced blocks) layer via `SumTree<SyntaxLayer>` (`16 KiB` query chunks, `50`-row `RowChunk` cache) with synchronous `EditPatch` token interpolation (`0` color flicker). Across edits, `SymbolId` continuity resolves via: (Pass 1) exact `(ParentScope, Ident)`, (Pass 2) exact `$SELF` De Bruijn `BodyHash` (100% immune to function renames and file moves), and (Pass 3) Jaccard/Dice-Sorensen similarity `>= 0.75` over `(ParentScope, ContractHash, OutgoingCallSet)`.

### 3.2 Four-Mode `WorkspaceOpener`, Pure-Rust `OdbReader` & Monorepo Git Engine (`drongo-fs`, `drongo-git`)

Drongo eliminates `libgit2` and `gix` while supporting **5 Nouns** (**Timeline**, **Layers**, **Milestones**, **Shadows**, **Forks**) driven via `drongo <verb>` (`init [--native]`, `status`, `layer <new|on|off|solo|mix|list>`, `unbraid`, `rewind <--green|duration>`, `test --forks`, `shadows <sym>`, `save <msg>`, `sync`, `detach-git`, `attach-git`). `WorkspaceOpener::discover(path)` resolves symlinks, `.git` gitfiles (`gitdir:` + `commondir`), `.git/drongo/`, and `.drongo/` roots in one pass across four seamless modes:

| Mode | On-Disk Layout | Object & Ref Authority | Drongo Capabilities (`Layers`, `ShadowCapsule`, `Superposition`, `OpLog`) |
| :--- | :--- | :--- | :--- |
| **1. Pure `.git`** | Standard `.git/` worktree or linked worktree | `.git/objects` + `.git/refs` (SHA-1 or SHA-256) | **100% active immediately** via external sidecar in `$XDG_CACHE_HOME/interlinked/drongo-sidecar/<common-dir-id>/` (`%LOCALAPPDATA%` on Win) writing **zero** foreign files into `.git/`. 1-click upgrade to Symbiotic. |
| **2. Symbiotic `.git/drongo`** | Colocated `.git/` + `.git/drongo/` | Dual-indexed `BLAKE3 <-> GitOid` `bridge.map` | Native persistence in `.git/drongo/cas`; unmaterialized Layer/Capsule trees pinned under hidden `refs/drongo/keep/*` (`git gc` & `git fsck --full` safe); CRDT notes under `refs/notes/{drongo,interlinked}/peers/*`. |
| **3. Bare Repo** | Bare `.git` (`core.bare = true`) or bare `.drongo` | Object & ref store (`WorkspaceMode::GraphOnly`) | Full 2M-commit DAG, `SymbolId` AST diffs, ref/layer surgery, `unbraid`, mesh sync, plus cross-process-locked journaled atomic **Bare <-> Worktree conversion**. |
| **4. Standalone `.drongo`** | Pure `.drongo/` workspace | 256-bit BLAKE3 `drongo-cas` + FastCDC + Merkle-AST | Zero legacy Git bottlenecks, native PQ signatures, direct P2P `drongo-mesh` sync, and deterministic on-demand Git pack v2 synthesis for GitHub/GitLab push. |

- **Pure-Rust Monorepo `OdbReader` & Hardened `DIRC` Cache (`drongo-git`):**
  - *Loose & Unified Pack Lookup:* Pure-Rust RFC 1950/1951 DEFLATE streaming with a **header-only short-circuit** (extracting `<kind> <size>\0` and commit `tree`/`parent`/`committer` without inflating message bodies); `objects/pack/multi-pack-index` (`MIDX` v1 `PNAM`/`OIDF`/`OIDL`/`OOFF`/`LOFF`) single `O(log N)` search falling back to `.idx` v2 (`\xfftOc`) and leading-commit prefix sampling (`2,048` entries on packs `>= 8,192` objects for `1.48 s` parallel cold read-ahead when no `commit-graph` exists).
  - *Iterative Delta Arena & Era-Rotated `.pack` `mmap` Handles:* Resolves `OBJ_OFS_DELTA` and `OBJ_REF_DELTA` chains iteratively (`8 MiB`/worker base LRU) and rotates `.pack` `mmap` range readers every `B_rot = 64 + floor(TotalIdxBytes / 1 MiB)` 256-row history blocks, bounding peak RSS **under `900 MiB`** across 66 GB packfiles alongside a `32 MiB` process-wide decoded commit-block LRU.
  - *Changed-Path Murmur3 Bloom History (`--follow`):* Evaluates `commit-graph` chain `BIDX`/`BDAT` v1/v2 32-bit Murmur3 double-hashed filters (seeds `0x293ae76f` and `0x7e646e2c`, checking both signed and unsigned byte widening for non-ASCII v1 paths) with memoized per-depth `(TreeOid -> Entry)` caches (`4,096`-root reset) and a **`100 ms` interactive rename cursor cutoff** (first 200 history rows in `<= 200 ms` at Linux-kernel scale).
  - *Refs, `reftable` & Read-Only `DIRC` Stamp Cache:* Lazy k-way merge across loose refs, stamp-checked `packed-refs`, and binary `reftable` (`REFT`) stacks, excluding hidden tool/agent namespaces (`refs/{drongo,interlinked,jj,claude,t3,wip,prefetch,notes,pull,changes}/*`) prior to tip seeding. `.git/index` (`DIRC` v2/v3/v4) caches `HEAD^{tree} <-> Index` diffs keyed by `(head_oid, trailer_hash_20_or_32B, inode, ctime_nanos)` (plus monotonic `uncacheable_nonce` on `skipHash`) and keeps stat refreshes in an in-memory overlay so status checks stay 100% read-only.
  - *Bounded `GitCliSandbox` & Two-Stage PQ/SSH/GPG Signature Pipeline:* Subprocess `git` is quarantined strictly to user hooks, credential helpers / SSH & HTTPS smart transport, user-consented `.gitattributes` filters, `git-lfs`, and external `gpg`/`gpgsm` web-of-trust queries (Process Group / Job Object, `RLIMIT_NOFILE` raised toward `8,192`, `300 s` Trace2/LFS inactivity watchdog, `command_guard` sanitization). Commit signatures pre-filter through a `4,096`-entry immutable format LRU (never caching trust verdicts): **SSH** (parsing the `SSHSIG` PEM armor block against `gpg.ssh.allowedSignersFile` in namespace `"git"`) and **Drongo Hybrid PQ** (`drongosig-pq`: `Ed25519 + ML-DSA-65`) verify **in-process in pure Rust in `< 200 us`**, while legacy OpenPGP/X.509 runs in `16`-commit / `10 s` batches resolving verifier binaries strictly from `system`/`global` config (blocking untrusted `.git/config` RCE).
  - *Compiler-Cache-Safe OS Copy-on-Write Projection (`drongo-fs`):* Toggling layers touches only changed files via macOS APFS `clonefile(2)`, Linux `ioctl(FICLONE)`, and Windows NTFS hardlink-staged `ReplaceFileW` (or `ProjFS`), stamped with deterministic `SipHash24(FileSymbolManifestHash)` `mtime` and ALICE 4-step `fsync` barriers so `cargo` and `.next/` incremental caches never invalidate spuriously.

### 3.3 2M-Commit SoA CSR Topology, DAW Layers, `unbraid`, Superposition & `ShadowCapsule`s (`drongo-graph`)

1. **2M-Commit SoA CSR Topology & `5-Byte/Col` Lane Checkpoints:**
   - Retains only a compact Structure-of-Arrays topology (`<= 60 MiB` for 1.92M commits, `0.22 s` sequential `commit-graph` build; wide tip-generation spread heuristic `> 4,096` & `> 1/8` max-gen bypasses lazy child pre-counting): contiguous OID buffer, CSR `parent_offsets: [u32; N + 1]` + `parents: [u32; E]`, and `sorted_rows: [u32; N]` accelerated by a **16-bit big-endian prefix fanout table** (`[u32; 65_537]`).
   - **Incremental Tip Prepending (`19–76 ms`):** When new tips add `<= 20,000` monotonic commits above cached tips, shifts existing CSR row/edge ranks in `O(N)` without full rebuild.
   - **DAG-Shape Stash Pruning & Sparse `hidden: Arc<[u32]>` Projection:** Prunes stash helper commits purely by parent graph shape before reading commit messages, mapping `visible -> raw` via a single `O(log |hidden|)` partition point on monotonic displacement `d(k) = hidden[k] - k`.
   - **Stable-Column Frontier & Checkpoints:** Terminated lanes leave `HOLE` slots (zero diagonal neighbor shifting); `plain_step` processes ~90% linear rows in place (`50–88 ms` for 1.92M rows); every `1,024` rows snapshots `5 bytes/col` (`targets: Box<[u32]>` + `colors: Box<[u8]>` = `51.3 MiB` even at `2M rows x 5,261 lanes`, `1.13 ms p95` random seek).
2. **Transactional `OpLog` & DAW Layer Layer Mixer:** Every mutation appends an atomic `OpEntry` to `.git/drongo/oplog` (instant undo/redo across rebases). Parallel Layer tracks `{S_1..S_K}` compose algebraically over base `T_0` (`T_effective = T_0 (+) Sum_{active(S_i)} Delta(S_i)`) with `Mute` and `Solo` toggles (`Track 0 = Git Index` and `Track 1 = Working Tree` in pure `.git` isomorphism). Relocating a `SymbolId` commutes conflict-free with concurrent `BodyHash` edits.
3. **Call-DAG `unbraid` & Contract-Cone Drift Trap:** `drongo unbraid` condenses `SymbolId` call/type cycles into Strongly Connected Components (`SCC`), topologically sorts the condensation DAG, and clusters changes into independently compilable `<= 250–400` LOC stacked PR slices. Concurrent `ContractHash(S)` vs. caller `C` edits immediately raise `SemanticWarning::ContractDrift { symbol: S, caller: C }`.
4. **Compilable Superposition Forks & `rewind --green` `ShadowCapsule`s:** Conflicting mutations to `SymbolId` materialize as `TreeEntry::Superposition` (`SuperpositionFork(SymbolId, [VariantId; 2])`) projecting valid marker-free source on disk (zero `<<<<<<<` corruption; testable across variants via `drongo test --forks`). Clean builds/tests record 128-byte `ShadowCapsule` anchors (`< 2 MiB` per 1,000 capsules); `drongo rewind --green` restores the last green tree in `< 1 us` `O(1)` pointer switch while parking divergent edits onto a muted recovery Layer.

### 3.4 Drongo Mesh & RAID-6 LSM Durable Engine (`drongo-mesh`, `drongo-cas`)

- **Zero-Fee 3-Tier Connectivity Ladder:** (Tier 1) LAN authenticated UDP multicast (`239.255.73.76` / IPv6 site-local, `< 1 ms`); (Tier 2) Direct WAN `1-RTT` QUIC via Cloudflare STUN (`stun.cloudflare.com:3478`) + Mainline DHT (`Kademlia` `alpha = 3, K = 20`) guarded by `/24` IPv4 and `/56` IPv6 `SubnetBucket` **Eclipse Guards**, simultaneous UDP hole-punching, stateless `RetryCookie`, and PQ-Hybrid Noise/QUIC `HandshakePacketV4` (`3x` anti-amplification); (Tier 3) Self-owned `cloudflared` Tunnels + `dtn://` partition bundles.
- **Priority-Multiplexed `WireFrame` Channels & RAID-6 Storage:**

| `ChannelTag` | `ReceivePriority` | Payload Type | Transport Semantics |
| :---: | :---: | :--- | :--- |
| `0x01 IntentLease` | `P0` (Highest) | Signed `SemanticIntentLease { actor, symbols, ttl_s: 90, goal }` | Preempts bulk I/O; routes parallel human/AI workers around active refactors. |
| `0x02 ShadowStream` | `P1` (Real-Time) | Ephemeral delta-CRDT AST keystroke/save & `SymbolTouchSet` beacons | Powers live editor gutter presence & pre-commit semantic collision radar. |
| `0x03 SketchSync` | `P1` (Control) | Homomorphic `ops_fp` + 256-ID `siphash24` sketches & RIBLT coded symbols | Reconciles missing `OpLog`/AST/CAS/CRDT digests in `1–2 RTT` without pack negotiation. |
| `0x04 BulkCas` | `P2` (Background) | LZ77-compressed FastCDC & verified Merkle checkpoint blocks | Quota-bounded background transfer verified per-chunk by BLAKE3 before disk commit. |

Timeline ops, leases, and CAS index entries commit through an append-only `WalRecord` protected by **RAID-6 Reed-Solomon dual-parity ECC** (`wal_raid6_ecc`), `LedgerUndoLog`, `O(1)`-RAM Merkle Mountain Ranges, and a RUM-tuned 7-level LSM `DiskStateStore` hardened against symlink/reparse-point traversal.

#### Formal Drongo Invariants (EARS)
- **`DRG-01`:** **FOR ALL** arbitrary byte slices `src`, **THE SYSTEM SHALL** satisfy `reconstruct(&parse_source(src)) == src` byte-for-byte.
- **`DRG-02`:** **WHEN** a `SymbolNode` carries `SymbolCaps::FROZEN_WIRE` or `SymbolCaps::FORBID_UNSAFE`, **IF** an `AgentGrant`-signed patch alters `contract_hash` or introduces an `unsafe` token respectively, **THEN THE SYSTEM SHALL** reject the patch before working-tree projection or mesh gossip.
- **`DRG-03`:** **WHEN** opening a Pure `.git` repository without Symbiotic opt-in, **THE SYSTEM SHALL** write zero foreign files inside `.git/`; **WHEN** `drongo save` completes in `.git/drongo` mode, **THE SYSTEM SHALL** pass `git fsck --full` with `0` warnings.
- **`DRG-04`:** **WHEN** two layers or branches conflict on the same `SymbolId`, **THE SYSTEM SHALL** materialize a marker-free `SuperpositionFork` on disk so active language servers and `--forks` test targets remain parseable and compilable.
- **`DRG-05`:** **WHILE** scrubbing multi-gigabyte packfile histories or syncing over Drongo Mesh, **THE SYSTEM SHALL** bound pack-reader RSS below `950 MiB` via era-rotated `mmap` handles, schedule `P0`/`P1` frames ahead of `P2 BulkCas`, and enforce `/24` IPv4 and `/56` IPv6 DHT Eclipse caps.

---

## 4. First-Principles Zero-Dep Pure-Rust Graphics & UI Engine (`mia-gpu`, `mia-ui`)

Eliminating `wgpu` (~250 transitive crates, runtime `naga` compiler, per-draw lock validation), `egui` (`request_discard` 2-pass double execution, 2–5 KiB/card CPU feathering meshes, per-scissor draw breaks), and `gpui` (~120 crates, per-frame `Box<dyn>`/`Taffy` indirection, 9 PSO state switches), Interlinked implements a 3-layer Kahn-DAG engine across `crates/mia-gpu` (`mia_gpu::rhi` + `mia_gpu::hal`) and `crates/mia-ui` (`< 1.2 MiB` binary size, `~0.42 ms` active frame = `< 5.1%` of `8.33 ms` 120 Hz budget).

### 4.1 `mia-gpu` — Explicit GPU RHI & Dynamic-Loader Display, Font, A11y & IME HAL

1. **Zero-SDK Runtime Dynamic Binding (`crates/mia-gpu` `mia_gpu::hal`, `LoadLibraryW` / `dlopen`):**
   - **DirectX 12 + Win32:** Links only `kernel32`, `user32`, `gdi32`; dynamically loads `dxgi.dll`, `d3d12.dll`, `dcomp.dll`, `dwmapi.dll`, `dwrite.dll`, `imm32.dll`, and `UIAutomationCore.dll`, dispatching frozen Microsoft COM vtable slots (`ComPtr<I>`), `DXGI_SWAP_EFFECT_FLIP_DISCARD` + VRR `ALLOW_TEARING`, `DWMWA_EXTENDED_FRAME_BOUNDS` (defeating Windows 11's 7 px invisible resize shadow margin), Per-Monitor-V2 DPI, raw HID `WM_INPUT`, and `DeviceBreadcrumbLog`.
   - **Vulkan 1.3 + Wayland/X11:** Dynamically `dlopen`s `libvulkan.so.1` (`vkGetInstanceProcAddr` -> struct fn tables `VkEntryFns`/`VkInstanceFns`/`VkDeviceFns`, timeline semaphores, dynamic rendering `vkCmdBeginRendering`, `VK_EXT_descriptor_indexing`, `VK_KHR_incremental_present`) and speaks Wayland directly over `AF_UNIX` `$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY` / `libwayland-client.so.0` (`xdg_wm_base`, `wp_fractional_scale_v1`, `wp_viewporter`, `zwp_text_input_v3`) with automatic `libX11.so.6` + `libXrandr.so.2` fallback.
   - **Metal 3 + Cocoa:** Dynamically `dlopen`s `libobjc.A.dylib`, `Metal.framework`, `AppKit.framework`, `QuartzCore.framework` (`CAMetalLayer` `presentsWithTransaction = YES` tear-free live resize), and `CoreText.framework` via typed `extern "C"` `objc_msgSend` trampolines.
2. **2-Frame `UploadRing`, Bindless Table & Partial-Damage Present (`crates/mia-gpu` `mia_gpu::rhi`):**
   - Two persistent CPU-mapped upload slabs (`2 x 4 MiB`) synchronized by one monotonic 64-bit timeline fence/semaphore/shared-event; all glyph atlases, images, and custom viewports live in a single **bindless descriptor table** (switching textures never breaks instanced draws).
   - Consumes `DamageRects[64]` via `IDXGISwapChain1::Present1` dirty rects (2-frame buffer-age union), `VkPresentRegionsKHR`, and tile scissors, cutting GPU fill-rate by **>95%** on blinking-caret or hover frames.
3. **Two-Tier Typography, Dormant-Until-Queried A11y & Physical-Caret IME:**
   - *Typography:* Tier-1 native OS shaping (`IDWriteFactory5` `DWRITE_TEXTURE_CLEARTYPE_3x1` + `TranslateColorGlyphRun`, macOS `CoreText`, Linux `fontconfig`/system `mmap` + optional `harfbuzz`) backed by Tier-2 `#![forbid(unsafe_code)]` pure-Rust `.ttf`/`.otf` parser & 3x-oversampled 5-tap FIR ClearType analytic quadratic rasterizer (`cmap` 4/12, `glyf`, `CFF`, `GPOS`/`GSUB`, `COLR`v0/`CPAL`, UAX #9 BiDi) packing into a Skyline/Guillotine LRU `2048x2048` atlas (`R8` mono, `RGBA8` ClearType, `RGBA8` emoji) + `5x7` panic-proof bitmap fallback.
   - *Accessibility & IME:* `A11ySlab` stays `0`-cost dormant until queried by OS assistive APIs, then streams `A11yDirtyBatch` deltas and inbound `A11yActionQueue` actions via raw `UIAutomation` COM vtables, dynamic `NSAccessibilityElement`, and a ~600-LOC pure-Rust little-endian D-Bus wire framer over Linux's `AT-SPI2` `AF_UNIX` socket. Focused text nodes publish exact wrapped physical caret rects (`imm32` `CFS_EXCLUDE`, `NSTextInputClient`, `zwp_text_input_v3`/XIM).

### 4.2 `mia-ui` — Pre-Reserved SoA Slabs, 6-Pass `O(N)` Layout & 2-PSO `80 B` Uber-Shader

```rust
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct NodeId(std::num::NonZeroU32); // Bits [19:0] slot 0..1_048_575; Bits [31:20] gen 1..=4095

#[repr(transparent)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct DirtyMask(pub u16); // Bits [0..5] local REQ_*; Bits [8..13] subtree NEEDS_*; Bit [14] BoundaryLayout

#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct UberPrimitiveInstance {
    pub bounds_px: [f32; 4],      // Edge-snapped physical [x, y, w, h]
    pub clip_px: [f32; 4],        // Analytic rounded physical clip rect (zero hardware scissor breaks!)
    pub param_a: [f32; 4],        // Quad radii[4] | Shadow [r, sigma, spread, 0] | Atlas UV | SlugTile [u, v, ofs, cnt]
    pub param_b: [f32; 4],        // Border widths[4] | Gradient [p0, p1] | ClearType [gamma_idx, contrast, 0, 0]
    pub color_fill: u32,          // Premultiplied linear RGBA8
    pub color_alt: u32,           // Border / gradient-end premultiplied linear RGBA8
    pub kind_tex_flags: u32,      // [3:0] PrimKind, [19:4] bindless_tex_id, [31:20] clip_radius_q8_4
    pub z_order: u32,             // Monotonic hardware depth key from 8-lane SIMD R-tree BoundsTree
} // Exactly 80 bytes (5 x 16B); unit quad synthesized in registers from SV_VertexID / vertex_index 0..5 (0 VBOs)
```

1. **Zero-Churn SoA Memory & `0.0%` Idle Reactive Builder:** `UiSoaSlabs` pre-reserves `8,192` cache-line-aligned (`64 B`) node slots in **`~3.15 MiB`** (`generations`, `dirty`, `tree_links`, `interaction`, `box_spec`, `scroll: [f64; 2]`, `logical_rect`, `physical_rect`, `visual`, `payload`, `SignalSlab`, `ReconcileTable`, `FocusGraphSlab`, `A11ySlab`) + 2-frame `MultiFrameArena` (`0` steady-state heap allocations/frame). Immediate declarative closures (`ui.row`, `ui.spacer()`, `if ui.button(...).clicked()`, `ui.memo_view`) fold `(parent_hash ^ FNV_PRIME) * key` in `O(1)`, setting `DirtyMask` bits *only* on mutated columns. Dirty bubbling halts in `O(1)` at already-marked ancestors and `RelayoutBoundaryIdx`; when root `DirtyMask == 0` (or FNV-1a `FrameFingerprint` matches), `0` layout, `0` paint, and `0` GPU submits occur (**`0.0%` idle CPU & GPU**).
2. **Iterative 6-Pass `O(N)` Layout & Drift-Free Edge Snapping (`< 0.25 ms` / `8,192` nodes):** Zero-recursion flat scratch executes: `(1) BuildTopologicalOrder -> (2) PassFitX (bottom-up intrinsic widths) -> (3) PassDistributeX (top-down Clay water-filling Grow/Shrink) -> (4) PassFitY (multi-line text wrap against final LogicalW) -> (5) PassDistributeY (water-fill + uniform Grid) -> (6) Flutter 4-Condition RelayoutBoundary + Independent Absolute Edge HiDPI Pixel Snapping`:
   $$px_0 = \lfloor x \cdot s + 0.5 \rfloor, \quad px_1 = \lfloor (x + w) \cdot s + 0.5 \rfloor, \quad w_{\text{phys}} = px_1 - px_0$$
   resolving `spacer()`, centered rows, and grids on **Frame 1** with zero 1 px fractional-DPI seams and zero `request_discard` retries.
3. **2-PSO AOT Uber-Shader, Slug `PathTile`s & Tier-C CPU Strip Rasterizer:**
   - Offline AOT-compiled embedded DXIL, SPIR-V, and Metallib blobs (+ PCI-keyed `.miapso` disk cache, `0` runtime shader compiler) drive **at most 2 PSOs** (broken only by embedded `CustomCanvasPass` viewports): **PSO 1** draws opaque unclipped interiors **front-to-back** with hardware Early-Z depth rejection; **PSO 2** draws **back-to-front** with **Dual-Source Color Blending** (`ONE` / `ONE_MINUS_SRC1_COLOR`), unifying analytic 4-corner SDF rounded rects/borders/rounded clips, Evan Wallace `erf` x 6-tap Gaussian shadows, **Slug-style CPU-binned `16x16` monotone-quadratic `PathTile` analytical GPU fractional winding vector paths**, and **4x X-subpixel ClearType + Mono + Emoji glyphs** in one batch!
   - **Tier-C Pure-Rust SIMD Software Strip Rasterizer:** Evaluates identical `UberPrimitiveInstance` equations inside `DamageRects` on CPU (solid interior span fast-paths) for 100% bit-exact SHA-256/FNV-1a golden-frame CI tests.

---

## 5. `mia-gui` Blender Shell Philosophy & 7 Shared Common Base Primitives (`mia-gui`, `interlinked-base`, `mia-ui`)

### 5.1 Six-Layer Planar `ScrArea` Mesh, `< 40 us` `SpaceType` Hot-Swap, `DNA/RNA` & `Operator` Calculus

1. **Planar Rectangular `ScrVert`/`ScrEdge`/`ScrArea` Mesh (Why Mesh > Binary Split Tree):**
   - Unlike rigid binary split trees, Blender's 2D axis-aligned planar mesh (`ScrVert { norm_x: f64, norm_y: f64, px_x: i32, px_y: i32 }`, `ScrEdge { v1, v2 }`, `ScrArea { v_bl, v_tl, v_tr, v_br, spaces, regions, action_zones }`) snaps `px_x = round(norm_x * canvas_w)` **once per shared `VertId`** (guaranteeing `left.right == right.left` to the exact physical pixel), slides 4-way `+` collinear junctions smoothly, splits via corner `ActionZone` inward drag (`active_space.duplicate_view_state()` in `< 20 us`), and joins *any* two adjacent panes across cousin subtrees via outward corner chevron drag (auto-subdividing wider targets and welding degree-2 collinear T-junctions).
   - Global `TopBar` (Workspace Preset Tabs: `Code`, `Review & VCS`, `Agent Pair`, `Debug & Term`, plus Phase-7 `Command Centre`) and global `StatusBar` (live modal key-hint strip, Cortex & frame telemetry) sit outside `bScreen`; `Ctrl+Space` (`Maximized`) and `Ctrl+Alt+Space` (`DistractionFree`) override `area.rect_px` non-destructively in `O(1)`.
2. **`< 40 us` Polymorphic `SpaceType` Hot-Swap & 7 Standardized `ARegion` Slots:**
   - Every `ScrArea` maintains a `spacedata` MRU stack (`spaces: Vec<Box<dyn SpaceInstance>>`) over `SpaceKind` (`Editor = 0` `Shift+F5`, `Vcs = 1` `Shift+F6`, `Agent = 2` `Shift+F7`, `Terminal = 3` `Shift+F8`, and reserved Phase-7 `CommandCentre = 4` `Shift+F9`). Switching spaces snapshots active `ARegion` `View2D` offsets and `T`/`N` widths into `spaces[0]` and rotates an existing `SpaceInstance` to index `0` with **`0` heap allocations** (`~15–40 us`).
   - **Only `ARegion`s draw pixels and own `f64` `View2D` scroll/zoom + `GizmoMap` overlays**, decomposing every Space into the same 7 canonical slots: `Header`, `ToolHeader`, `Navigation` (`T` left panel), `Main` (flex-grow canvas), `Inspector` (`N` right `RNA` property sheet), `Footer`, and transient non-blocking **`HudOverlay`** (`F9` Adjust Last Operation / Inline Gate).
3. **Data-First `DNA / RNA` Separation, 64-Bit `NotifierMask` & 5-Tier `Operator` Engine:**

```rust
bitflags_u64! {
    pub struct NotifierMask: u64 {
        const ND_BUFFER         = 1 << 0; // CausalBuffer edit, save, selection, diagnostic
        const ND_VCS            = 1 << 1; // HEAD, DIRC index, Layer mix, DAG, OpLog, capsule
        const ND_AGENT          = 1 << 2; // Turn/Part stream delta, tool gate, assumption pill, WorkSpec
        const ND_CORTEX         = 1 << 3; // CST/SymbolId update, H1/H2 diagnostics, bandit prior
        const ND_TERMINAL       = 1 << 4; // PTY grid damage, task exit receipt
        const ND_COMMAND_CENTRE = 1 << 5; // Phase-7 seam: multi-project rail, @symbol spec drift, CollabNode
        const ND_WORKSPACE      = 1 << 6; // Planar mesh split/join, Space hot-swap, theme/keymap
    }
}

pub struct RnaStructDesc {
    pub identifier: &'static str,
    pub label: &'static str,
    pub properties: &'static [RnaPropertyDesc], // Typed bounds, UNDOABLE/READ_ONLY flags & auto emits_notifier!
}

pub trait Operator: Send {
    fn descriptor(&self) -> &'static OperatorDescriptor; // id ("vcs.stage_hunk"), flags (UNDO | REGISTER)
    fn rna_schema(&self) -> &'static RnaStructDesc;
    fn poll(&self, ctx: &EvalContext) -> PollResult;     // Ready | Disabled(&'static str) in < 1 us
    fn invoke(&mut self, ctx: &EvalContext, ev: &InputEvent, props: &mut RnaPropBag, tx: &mut DataCoreTx) -> OpStatus;
    fn execute(&mut self, ctx: &EvalContext, props: &RnaPropBag, tx: &mut DataCoreTx) -> OpStatus;
    fn modal(&mut self, ctx: &EvalContext, ev: &InputEvent, props: &mut RnaPropBag, tx: &mut DataCoreTx) -> OpStatus;
}
```

- `ARegion::draw(&DataCoreSnapshot)` is strictly read-only (`O(1)` `Arc`-shared snapshots over `DrongoStore`, `SimplexCortex`, and `SessionGraph`; deleting all `ScrArea`s destroys zero domain state). Mutations commit exclusively via `DataCoreTx`, emitting `(NotifierMask, NotifierAction, Option<EntityUid>)` so non-matching regions return `DirtyFlags::NONE` in `O(1)`.
- Events route deterministically through 5 tiers: `[1] Modal Operator Stack (LIFO) -> [2] Corner ActionZones & GizmoMap -> [3] Focused Widget / IME -> [4] Localized Keymaps (ARegion -> SpaceType/Mode, gated by Operator::poll) -> [5] Global Screen/Window Keymaps`. Menu clicks, keychords, `F3` search, `F9` non-blocking Redo `HudOverlay` (popping 1 `DataCore` snapshot and re-running `execute()`), headless CI tests, and AI agent UI automation share **one** codepath.

### 5.2 The 7 Shared Common Base Primitives (`crates/interlinked-base`, `crates/mia-ui`, `crates/mia-gui`)

Rather than writing three separate applications, ~85% of all workstation functionality is factored into **7 Shared Common Base Primitives**:

1. **P1 — Persistent Counted Monoid `SumTree<T>` (`B = 6`, Fanout `6..=12`) & 128B 4-Bitplane `TextCord`:**
   - Cache-inline `child_summaries: [S; <=12]` enable `O(1)` `Arc::clone` snapshots, single-descent product-dimension translation `find::<(D_in, D_out)>` with `Bias::{Left, Right}`, `O(log N)` splice, and monotonic `FilterCursor` subtree pruning.
   - Each leaf `TextChunk` stores `[64, 128]` UTF-8 bytes paired with **four `u128` bitplanes** (`char_starts`, `utf16_units = char_starts | (four_byte_starts << 1)`, `newlines`, `tabs`): UTF-8 byte `k -> Utf16Pos` executes in **3 CPU instructions** (`SHL`, `AND`, `POPCNT`), `k -> GridPoint(row, col)` uses `POPCNT`/`LZCNT` on `newlines`, and sub-slicing shifts bitplanes in `O(1)`. Non-commutative associative **`TextMeasure`** tracks `{ bytes, chars, utf16_len, eof_point, first_line_chars, trailing_line_chars, trailing_line_utf16, widest_row, widest_row_chars }` for `O(1)` max-line horizontal scrollbar sizing.
2. **P2 — Operation-Based CRDT `CausalBuffer`, Biased-Radix `PositionId`, 20B `CausalPin` & Parity `UndoCounterTree`:**
   - Maintains four synchronized trees: `live_cord: TextCord` (zero-tombstone full-speed read/lex/render path), `tombstone_cord: TextCord` (historical snapshot & undo resurrection), `span_tree: SumTree<CausalSpan>`, and `origin_index: SumTree<OriginSplit>`.
   - **Biased-Radix `PositionId` (`SmallVec<[u64; 2]>`):** Forward step `gap >> 48` and backward bias `right[d] - 1` keep `100,000+` forward keystrokes and `10,000+` backspaces within depth `<= 2` (`16 B` inline, zero heap allocs), ordered deterministically across concurrent peers/agents by `LamportStamp = (seq: u32, replica_id: u16)` (Strong Eventual Consistency).
   - **Lazy `20 B` `CausalPin` (`Anchor`):** `{ buffer_id: NonZeroU64, origin_seq: u32, origin_offset: u32, origin_replica: u16, bias: Bias }` resolves via `origin_index` + `span_tree` in `O(log F)` (`< 2 us`), updating **zero** structs when editing a 10 MB file with 50,000 diagnostics.
   - **Commutative Parity `UndoCounterTree` & Speculative `branch()`:** Models undo as CRDT `UndoOp` where `is_undone(edit_ts) <=> max_count(edit_ts) mod 2 == 1` (idempotent under concurrent undo), with `300 ms` local keystroke transaction coalescing and `O(1)` `buffer.branch()` previews.
3. **P3 — Multi-Excerpt `ProjectionBuffer` (`MultiBuffer`), `DeletedBaseHunk` & Cross-File Atomic Undo:**
   - Unifies single-file editing (`is_singleton == true` fast-path) and multi-file composition (`SumTree<ExcerptNode>` across `M` `CausalBuffer`s) with `diff_transforms: SumTree<DiffSpan>` injecting read-only `DiffSpan::DeletedBaseHunk` (`domain = 0` live bytes, slicing `base_snapshot.live_cord` directly).
   - `ProjectedPin::Slice { slot, buffer_pin, diff_base_pin: Option<CausalPin> }` disambiguates exact row/column coordinates inside collapsed multi-line deleted hunks (enabling selection, copy, comments, and single-line restore inside deleted blocks), while `CompositeTransaction` provides single-step `Ctrl+Z` atomic undo across dozens of files simultaneously.
4. **P4 — 6-Stage Monoidal `BiMeasure<InM, OutM>` `DisplayPipeline` & `CompanionBalancer`:**
   - Compresses untransformed spans of any length into single `Isomorphic(measure)` nodes (`O(T_k)` size independent of file length `N`), propagating composed `EditPatch<C>` intervals through six strongly-typed coordinate newtypes:
     `0. SkinLensStage (ProjectedPos <-> SkinnedPos)` -> `1. InlayStage (type/proof hints & ghost text)` -> `2. FoldStage (pin-bounded folds)` -> `3. TabStage (stateless tabs: u128 TZCNT expansion)` -> `4. WrapStage (< 0.1 ms synchronous 1:1 unwrapped interpolation + async 100-row background glyph shaper)` -> `5. BlockStage (multi-row sticky headers, ShadowCapsules, diagnostics & agent cards)`.
   - **`CompanionBalancer`:** Synthesizes bijective hatched `SpacerBlock`s across paired `LHS`/`RHS` split-diff pipelines whenever hunk lengths, soft wraps, or custom widget blocks differ, keeping unchanged lines pixel-aligned horizontally.
5. **P5 — Incremental CST Highlighting, Histogram/CST Patch Algebra & Symbol Lens:** Two-tier highlighting (synchronous `< 200 us` `drongo-syntax` green spine reparse + `EditPatch` token interpolation, overlaid by async `ND_CORTEX` semantic tokens), Tier-1 `O(S)` `SymbolId`/`BodyHash` structural alignment + Tier-2 Histogram/intraline Myers diff, exact forward/reverse sub-hunk unified patch synthesis (preserving raw encodings, CRLF, rename index paths, and `\ No newline at end of file` splits), and clickable `CodeLensStrip` eyebrows.
6. **P6 — `f64` `VirtualTrack` (`SumTree` Uniform & Variable-Height Virtualizer) & Subway-Lane DAG Engine:** `O(1)` uniform row division (`5M`-line logs, `2M`-commit tables) + `O(log N)` variable-height measurement splice with top-item scroll-anchor pinning, stabilized scrollbar thumb interpolation, clip-intersecting `FlowUniformList` (`∞` Continuous Diff Stream), 20 px `sqrt(N)` marker minimap, and `5-byte/col` checkpointed GPU-quad lane rendering.
7. **P7 — Universal `Operator` Registry, Zero-Alloc Fuzzy Matcher & `RNA` Form Engine:** Bit-parallel Smith-Waterman affine-gap matcher (`< 3 ms` over `100,000+` items) powering `F3` (`Operator`s with `PollResult::Disabled` reasons), `Ctrl+P` (files/commits/sessions), and `@`/`/` pickers, paired with automatic 2-column `RnaPointer` property sheets and interactive JSON-to-`RNA` tool-argument editors.

| Common Base Primitive (`interlinked-base` + `mia-ui` + `mia-gui`) | `SpaceEditor` (+ `SpaceTerminal`) | `SpaceVcs` | `SpaceAgent` | Phase-7 `SpaceCommandCentre` |
| :--- | :--- | :--- | :--- | :--- |
| **P1–P3 (`SumTree`, `TextCord`, `CausalBuffer`, `ProjectionBuffer`)** | Single-file, project search & `@cone` Call-Cone multi-file buffers + atomic `Ctrl+Z` | Live editable `∞` Diff Stream, `DeletedBaseHunk`s, zero-marker Superposition Fork cards & commit drafts | Zero-copy live `GreenSnapshotId` code/diff excerpts, streaming `Turn`/`Part` tail rope & `@` composer | Editable `@symbol` Living Specs, ADR excerpts & Causal Review Capsule diffs |
| **P4–P5 (`DisplayPipeline`, `CompanionBalancer`, CST/Diff)** | `SkinLens` personal syntax, inlays, folds, soft-wrap, H1/H2 proof traces | Split-diff horizontal alignment, `SymbolId` **Move Portals**, exact sub-hunk staging & Layer drag chips | Collapsible `Reasoning` folds, `ToolRank` cards, `[ASSUMPTION]` pills & side-by-side CST patch review | Inline `CONTRACT_DRIFT` signature diffs & cross-repo boundary drift lenses |
| **P6–P7 (`VirtualTrack`, Lane-DAG, `Operator`, `RNA` Forms)** | `T`-panel file/symbol outline, `N`-panel Cortex/LSP `RNA` props, `F9` Refactor Redo HUD | `2M`-commit `0.84 ms` GPU-quad Lane DAG, DAW Layer Mixer, `unbraid` DAG & PQ/SSH sig inspector | Variable-height `10k`-turn stream, Zero-History Worker swimlanes & `HudOverlay` `RNA` tool-approval gate | `15–50+` `mmap` project rail, `CollabNode` CRDT board, USL/Hotspot `CustomCanvas` & Swarm matrix |

---

## 6. Clean-Room Synthesis of the Three Core Workstation GUI Spaces (`Phase 6`)

`SpaceEditor` (+ `SpaceTerminal`), `SpaceVcs`, and `SpaceAgent` live in `crates/mia-gui` with **zero dependencies on one another**, communicating exclusively via `DataCoreTx` mutations, `RnaPointer` handles, `NotifierMask` events, and context-routed `Operator`s. Splitting a screen 3 ways (`[SpaceVcs | SpaceEditor | SpaceAgent]`) updates all three panes in the **exact same `<= 8.33 ms` frame** on any edit or agent patch.

### 6.1 `SpaceEditor` & `SpaceTerminal` — 120–240 FPS Collaborative CST Editor

1. **Multi-Skin Personal Formatting Lenses (`SkinLensStage` + `TriviaSidecar`):**
   - `Canonicalize(CST) -> (SemanticTokenStream, TriviaSidecar)`. Stage-0 `SkinLensStage` projects canonical tokens through the developer's local `SkinProfile` (2-space vs. 4-space indent, K&R vs. Allman braces, comment wrap width, notation aliases) via `SumTree<SkinTransform>` (`PassThrough` vs. `Reskinned`).
   - Edits on code tokens map bijectively (`SkinnedPos -> ProjectedPos`) in `O(log S_skin)` onto `CausalBuffer`; edits on comments or blank-line groups route via `SkinEditPolicy::Sidecar` into `TriviaSidecar` without mutating `BodyHash` or `ContractHash`, guaranteeing **zero formatting-war diffs** on `drongo save`.
2. **`@cone` Call-Cone Virtual Buffers (`@cone(SymbolId, depth = 1..2)`):**
   - Projects the transitive caller/callee cone of target `SymbolId` across `K` files into one contiguous editable `ProjectionBuffer` ordered topologically by `ProjectionSlotKey::CallCone { depth, scc_id, symbol_id }`.
   - `BlockStage` renders interactive `ShadowCapsule` headers (`ContractHash`, `BodyHash`, callers count, `ExpandUp`/`ExpandDown`), allowing signature + 18 cross-file call-site refactors in one scrollable surface with single-step `CompositeTransaction` `Ctrl+Z`.
3. **Multi-Cursor & `ColumnarProjector` Algebra, `ScrollPin` & `< 1.5 ms` `O(V)` Viewport Paint:**
   - `SelectionSet` stores pairwise-disjoint `Arc<[Selection<ProjectedPin>]>` coalesced via `O(C)` sweep-line merge on edit collisions, tracking `CursorGoal::{PixelX, WrappedSubRow, PixelSpan}`. `ColumnarProjector` maps rectangular `[c_min, c_max] x [r_min..=r_max]` selections over `TabStage` with UAX #29 grapheme snapping into standard `Selection<ProjectedPin>` carets so every edit operator works identically on block selections.
   - Edit-immune `ScrollPin { top_pin: ProjectedPin, sub_offset: [f64; 2] }` (and `SharedScrollPin` across split panes) keeps visible code **pixel-stationary** when agents or peers insert 200 lines above the viewport.
   - Painting touches strictly visible rows `V ≈ 50–120` (`O(log N + V)`): contrast-preserving background run splitting (`ensure_minimum_contrast` foreground lightness nudge) + a **1D sweep-line wavy diagnostic underline painter** (`BTreeSet<(SeverityRank, IsPoint, Index)>` so `Error` cleanly interrupts `Warning` with zero double-wave alpha mud) + Horizon-2 interactive counterexample variable traces (`InlayStage` + `BlockStage`) + live `P0 IntentLease` / `P1 ShadowStream` gutter presence badges.
4. **Causal-Versioned `O(log N)` UTF-16 External LSP Multiplexer:**
   - Async stdio JSON-RPC 2.0 mux (`rust-analyzer`, `clangd`, `tsgo`, `pyright`) serializes outbound payloads on background writer threads, auto-emits `$/cancelRequest` on superseded requests, translates `GridPoint <-> Utf16Point` in `O(log N)` via `TextCord` `u128` `POPCNT`, anchors outbound requests to `req_snapshot` (`V_req`), and resolves arriving `Range<Utf16Point>` responses into `Range<CausalPin>` before projecting onto `V_now`—eliminating stale-offset diagnostic/inlay drift during fast typing. Multi-file `WorkspaceEdit`s commit as one atomic `ProjectTransaction`.
5. **`SpaceTerminal` (`FairMutex` `ConPTY`/`openpty` VT500 Ring-Grid):**
   - Dedicated PTY I/O thread (`ConPTY` on Windows, `openpty`/`epoll`/`kqueue` on Unix, plus `ENOTTY` **Headless Piped Mode** fallback for sandboxed CI/agents) feeds a zero-allocation Paul Williams VT500/xterm state machine into a `10,000+`-row circular `TerminalGrid` (active + alternate TUI screen, compact fixed-size `GridCell` + rare `Box<CellExtra>` for zero-width combining sequences and OSC-8 hyperlinks), wrapped inside `interlinked-sandbox` + `command_guard`.
   - Under `500 MB/s` `stdout` floods, a **`FairMutex`** prevents UI starvation: the render wakeup acquires the lock for **`< 0.2 ms`**, snapshots only the visible `R x C` viewport into `RenderableGridSnapshot`, and shapes GPU glyphs lock-free (with Vi-mode navigation, soft-wrapped path/URL span jumps, and ring-buffer regex search).

### 6.2 `SpaceVcs` — Monorepo Git & Post-Jujutsu Drongo Workstation

1. **Ambient-Free Deterministic MVU `VcsStore` & Warm-3 Resource Self-Healing:**
   - Pre-lock fact preparation resolves filesystem/config stamps (`~32 us` stamp validation vs. `~149 us` re-parse) under short read locks; pure reducers `(State, Msg, PreparedFacts) -> (Arc<State>, Vec<Effect>)` forbid ambient syscalls or wall-clock reads; interactive user messages bypass background completions up to causal ordering barriers in a statically classified worker queue; hierarchical atomic cancellation tokens isolate viewport cancels from repo-wide jobs.
   - **3-Tier Handle Registry & Warm-3 Parking:** Level-1 Common-Dir registry shares immutable 2M-commit SoA topologies across worktrees; Level-2 Worktree registry caches parsed configs; Level-3 holds per-area `View2D` state. Keeps `1` active + `2` MRU repo tabs warm per window (parking unpinned inactive object stores outside write locks; dropping warm budget to `0` for `30 s` on `EMFILE`/`ENFILE`), watches active worktrees with dual-timer save/lock debounce, and coordinates same-host background fetches (`>= 2 s` pacing, `5m -> 15m -> 60m` `5xx` host backoff).
2. **Cohesive Common Base `MultiBuffer` Fusion of Classic Git & Drongo:**
   - **`Navigation (T)` Outliner:** Prefix-sum `VirtualTrack` tree hosting **DAW Layer Tracks** (`Track 0: Git Staged Index`, `Track 1..K: Named Layers` with Mute, Solo, and dependency-lock toggles), Branches, Linked Worktrees, Stashes, Tags/Submodules/LFS, Hidden Refs, and live `drongo-mesh` peer `SymbolTouchSet` collision badges.
   - **`Main` Upper/Left Context-Switched Graph Canvas:**
     1. *`0.84 ms` GPU-Quad Topological Lane DAG:* Renders straight vertical lanes as single hardware SDF quads (repeating dashed quads for unpublished local lanes, sampled cubic Béziers with `6 dp` crossing cutouts strictly on merge turns, and right-edge overflow rail coalescing so `5,261` concurrent lanes cost the exact same `0.84 ms p50` frame time as `64` lanes).
     2. *DAW Layer Layer Mixer & Timeline Matrix:* 1-click Mute/Solo CoW working-tree projection.
     3. *Interactive `unbraid` Call-DAG PR Partitioner:* Displays condensed-SCC `SymbolId` stacks (`PR 1..M`); dragging a `SymbolId` node or hunk to an earlier PR automatically highlights transitive callee/type dependencies required to keep every slice green-compilable.
   - **`Main` Lower/Right Common Base `MultiBuffer` (`∞` Continuous Diff Stream):**
     - Streams 1 to 500+ changed files via clip-intersecting `FlowUniformList` with pinned file/symbol headers, stabilized scrollbar thumb interpolation, sticky block blame gutter, image swipe/blend/grid inspector, and a 20 px `sqrt(N)` marker minimap—where **the RHS is a live editable `SpaceEditor` with full CST highlighting and LSP completions**.
     - *One Gesture for Git Staging & Layer Mixing:* Clicking `+ Stage` on a line, hunk, or `SymbolId` synthesizes an exact byte/CRLF/EOF-newline-safe forward/reverse unified patch into Track 0 (`.git/index`), or drags/routes that `SymbolId` delta directly onto Layer Track `S_k`.
     - *`SymbolId` AST **Move Portals**:* Toggling `SymbolId AST` alignment matches relocated/renamed items in `O(S)` (`< 2 ms` typical, `4 MiB`-stack panic-contained `1 MB/side` ceiling), collapsing moved functions into clickable `Moved from auth.rs:42 -> session.rs:118` portals showing only interior body edits.
     - *Zero-Marker Superposition Fork Cards & KDiff3-Grade 3-Way Merge:* Enforces a quadratic trace guard (`<= 2,000` lines or `<= 100,000` lines with `>= 25%` seeded-hash shared lines), `B <-> C` contributor alignment (preventing duplicate shared insertions), collision-free internal marker projection (`max(7, longest_run + 1)`), and Pass-1 algebraic + Pass-2 `<= 500`-line Myers subchunk autosolve. Because on-disk files remain marker-free active-fork projections, **live compiler/LSP diagnostics render inline on each Superposition variant card** (`Alt+[` / `Alt+]`).
   - **`Footer` & `Inspector (N)`:** Transactional `OpLog` undo/redo scrubber with clickable green `ShadowCapsule` ticks (`rewind --green` re-anchors `MultiBuffer` base `B_0` instantaneously), pure-Rust SSH/PQ/GPG signature receipts, 64-entry rename-surviving `(File, Side, SymbolId, Line, PixelOffset)` `Back`/`Forward` history, and 4-stage close guard (`deletes -> unsaved drafts -> terminals -> transfers`).

### 6.3 `SpaceAgent`, Compute Broker & Post-Quantum Sovereign Identity

1. **Boiling Down 14 Standalone Agent Crates onto Common Base + Drongo (`13` Production Bug-Immunity Laws):**
   - Eliminates standalone `grep`, `lsp` (`200 ms` sleeps), `watcher`, `tui` (`ratatui` HTTP loopback refetch storms), `plugin` (Node/Bun subprocesses leaking 100+ MiB & 300s RPC stalls), `.opencode/snapshot` (`git add -A` subprocesses), 9-stage fuzzy Levenshtein `CompositeReplacer`, and blind-offset `apply_patch`—sustaining **100 concurrent active sessions in bounded memory** with zero sidecar runtimes.
   - **Canonical Monotonic `(TurnSeq(u64), PartSeq(u32))` `SpacePart` `SumTree`:** One internal/wire schema (`Prose`, `Reasoning`, `SymbolAttachment`, `Assumption`, `WorkSpecBatch`, `SwimlaneCard`, `ToolCall`, `SignedPatch`, `StepMetrics`, `CompactionBoundary`) persisted via **append-only WAL event upserts** (zero whole-session clones, zero SQLite delete-reinsert storms, zero random-UUID lexicographical chronology corruption, unified `TurnActor` across UI/CLI/`bridge`, and strict type-separated MCP NDJSON vs. LSP `Content-Length` framers).
   - **Commutative `ToolRank` Folding, Non-Lossy CAS Spill & Cache-TTL-Aware 2-Tier Compaction:** Tool cards fold out-of-order events idempotently via `ToolRank` (`Pending < Running < Terminal(Option<ToolAbortReason>)` distinguishing `UserRejected | SiblingFailed | StreamFallback | SandboxDenied` so interrupted turns synthesize exact `tool_result` provenance with zero orphan `400`s); `@SymbolId` attachments and `PatchSymbol` diffs mount **zero-copy live `MultiBuffer` `GreenSnapshotId` excerpts** (with collapsible `O(log N)` `Reasoning` folds and side-by-side CST move/rename diffs). Oversized terminal/test outputs commit once (`CasOid` keyed by `tool_call_id`, exempting `QuerySymbol` CST reads to prevent circular re-spilling) into ephemeral `drongo-cas` scratch and project a `<= 500`-token head/tail diagnostic + `CasOid` range handle. **Cache-TTL-aware Tier-1 backward pruning** preserves mid-prefix tool outputs while the provider's prompt-cache TTL (`5m`/`1h`) remains warm (unless approaching `ContextOverflow`), and eagerly clears old tool outputs above `20k` tok *before* dispatch whenever `now - last_turn_ts > provider_cache_ttl` (retaining the recent 2 user turns + `40k`-tok `PRUNE_PROTECT` window so expired prefixes rewrite minimal cold tokens), followed by **Tier-2 `temp = 0.0` `CompactionBoundary`** summary tail-slicing and >200K/reasoning/cache-deduped billing accounting.
2. **Direct In-Process `SymbolId` CST Tools, Mid-Stream Pre-Execution, Two-Pass Architect & `[ASSUMPTION]` Pills:**
   - **In-Process `DrongoAgentTool` (`QuerySymbol`, `PatchSymbol`, `SemanticGraph`) & Mid-Stream Pre-Execution:** Replaces full-file reads (cutting prompt tokens **60–85%**) and fuzzy text edits with CAS-verified `SymbolId` mutations on per-worker CoW `OverlayGreenTree`s (parallel workers edit disjoint `SymbolId`s in the *same* file conflict-free) paired with `< 1 us` `O(1)` per-step `GreenSnapshotId` `drongo rewind --green`. Concurrency-safe read-only tools (`QuerySymbol`, `SemanticGraph`, `cortex/query_symbol`) launch **immediately on SSE `content_block_stop`** while downstream blocks are still streaming (hiding lookup latency behind token generation), whereas mutating tools act as sequential barriers and a child cancellation token aborts/discards sibling tasks on error or stream fallback. `PatchSymbol` enforces a **Partial-View & `BodyHash` Optimistic Concurrency Guard**: symbols hydrated only as interface skeletons in `read_set` cannot be mutated without a full `BodyHash` observation, and concurrent human edits in `SpaceEditor` trigger clean CAS retry rather than silent overwrite.
   - **Two-Pass Architect -> Zero-History Scoped Worker Swimlanes:** Pass 1 (`Diverge`, read-only `L0` graph probe, `>= 3` candidates on architectural tasks) converges in Pass 2 (`Converge`) into a DAG of tokenizer-gated **`<= 150`-token `WorkSpec`s**. Each `WorkSpec` spawns an ephemeral **Zero-History Scoped Worker** receiving strictly `[System Kernel + Hydrated Drongo CSTs(write_set, read_set, verify_tests) + Mounted Shards + Pinned Decisions + WorkSpec]` (`0` chat history!), bounded by `WORKER_MAX_STEPS = 16`, dual handshake+chunk `timeout_at` deadlines, structural doom-loop breaker, and **Curry-Howard `AwaitingRed -> AwaitingGreen -> RefactorPure` locks** (`verify_tests` frozen read-only once `RedWitness` lands, preventing reward-hacking test deletion).
   - **Non-Blocking `[ASSUMPTION]` Clarification Pills (`AssumptionPill`):** Never blocks worker threads on `stdin`; emits clickable inline `MultiBuffer` pills (`chosen_default` + `alternatives`) and executes speculatively on a rewindable Green-Tree branch. Clicking an alternative selectively rewinds *only* `dependent_specs` to `checkpoint_green` via `drongo rewind --green` and re-dispatches those Zero-History Workers!

```rust
pub struct SymbolWritePrecondition {
    pub symbol: SymbolId,
    pub expected_contract_hash: [u8; 32],          // Enforced by PQ AgentGrant; blocks unauthorized ABI drift
    pub observed_body_hash: Option<[u8; 32]>,      // None => partial/skeleton view only (PatchSymbol denied until observed)
}

pub struct WorkSpec {
    pub spec_id: [u8; 16],                         // Hard tokenizer gate: serialized WorkSpec <= 150 BPE tokens
    pub base_green: [u8; 32],                      // Verified Drongo GreenSnapshotId Merkle root
    pub target_layer: [u8; 32],
    pub write_set: Vec<SymbolWritePrecondition>,   // Dual ContractHash + BodyHash CAS preconditions
    pub read_set: Vec<SymbolId>,                   // Hydrated deterministically as interface skeletons
    pub verify_tests: Vec<SymbolId>,               // Frozen read-only on AwaitingRed -> AwaitingGreen transition
    pub mounted_shards: Vec<u64>,                  // Lazy module shard IDs (<= 500 tok each)
    pub pinned_decisions: Vec<[u8; 32]>,           // CollabNode DecisionPin digests
    pub required_primitives: PrimitiveSet,
    pub policy_tier: AutonomyTier,                 // L1..L4 inside interlinked-sandbox (NetworkMode::LoopbackOnly/None)
    pub assumption_deps: Vec<[u8; 16]>,            // Upstream AssumptionPill IDs for selective rewind --green
    pub contract: String,                          // Imperative post-condition predicate
}

pub struct AgilePeerIdentity {
    pub did: [u8; 64],                             // W3C did:key / did:il multicodec PQ-Hybrid fingerprint
    pub sign_pub: HybridSchnorr25519MlDsa65Pk,     // Ed25519/Schnorr25519 + FIPS 204 ML-DSA-65 dual signature
    pub kem_pub: HybridX25519MlKem768Pk,           // X25519 + FIPS 203 ML-KEM-768/1024 HKDF dual-PRF combiner
    pub cold_root_anchor: SlhDsa256sPk,            // FIPS 205 stateless hash-based cold revocation anchor
}

pub struct AgentGrant {
    pub grant_id: [u8; 16],
    pub issuer_device_key: [u8; 32],               // Hardware-sealed DeviceDelegation (TPM 2.0/CNG, Secure Enclave, Keyring)
    pub agent_ephemeral_pk: HybridSchnorr25519MlDsa65Pk,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,                        // Hard ceiling: TTL <= 30 minutes (1,800,000 ms)
    pub base_green: [u8; 32],
    pub allowed_layer: [u8; 32],
    pub allowed_shards: Vec<u64>,
    pub write_set: Vec<SymbolId>,                  // Every mutated SymbolId MUST be in write_set; gates/*.ast read-only
    pub denied_caps: SymbolCaps,                   // Always includes FROZEN_WIRE
    pub device_sig: HybridSchnorrMlDsa65Sig,
}
```

3. **Post-Quantum Sovereign Identity, `interlinked-broker` 5h Failover & `interlinked bridge`:**
   - **3-Tier PQ Identity, 3-of-5 Shamir & `OpenPubkey`:** Genesis `AgilePeerIdentity` -> per-machine hardware-sealed `DeviceDelegation` -> `<= 30 min` `AgentGrant` signing every `PatchAttestation` (`grant`, `RedWitness`, `GreenWitness`, `base_green -> new_green`). Root recovery splits into **3-of-5 Shamir shares** reconstructed strictly in `mlock`/`VirtualLock` `ZeroizeOnDrop` RAM (Share 1: OS TPM/DPAPI; Share 2: Mobile WebAuthn `prf` Passkey; Share 3: `HybridX25519MlKem768`-sealed LAN peer; Shares 4–5: `Argon2id(64 MiB, t=3, p=4, PIN || iss || sub)` + 256-bit AEAD Swarm DHT blocks). `interlinked-mesh-auth` binds `127.0.0.1:0` OAuth 2.1 `S256` PKCE `id_token` nonces (`SHA3_256(device_pq_pk || alg || salt)`) verified **100% offline** against cached JWKS keys off immutable `(iss, sub)` (`OidcPkAttestation`).
   - **`interlinked-broker` (Framed SSE, `CacheKeyFingerprint` Physics, `CacheReadEphemeral` Forks, Tier-A `Advisor` Gate & 5h Failover):** Seals OAuth/BYOK secrets in OS DPAPI/Keyring (never in CAS/notes/gossip); shares one **byte-ring SSE frame decoder** across all drivers (fixing TCP packet-split drops, indexing OpenAI tool deltas by `u32` slot and Responses encrypted reasoning by `output_index`, and withholding intermediate `max_output_tokens` stop frames across up to **`3` automatic continuation hops**); freezes tool schemas, header sets, and `thinking` budgets per session (routing dynamic shard/skill mounts strictly into `[dynamic_tail]`) verified pre-flight by a 4-tuple **`CacheKeyFingerprint { system_hash, per_tool_hash, thinking_cfg_hash, headers_hash }`** so `max_tokens` clamping or dynamic descriptions never cause silent KV-cache breaks; snapshots post-turn prefixes for **`BrokerForkMode::CacheReadEphemeral`** (`skip_cache_write = true`), powering a zero-WAL-pollution **`SpaceAgent` Quick-Ask `HudOverlay`** (`Alt+/`) and post-turn distillation at ~90%-discounted cache-read cost; supports two-boundary **Tier-B -> Tier-A `Advisor` review checkpoints** (forwarding the exact cached trajectory prefix pre-edit on `foundry` slices, post-durable-write pre-completion, or on `DOOM_LOOP_BREAKER` strike 2, with a 1-turn empirical reconcile if AST/test facts conflict); routes 13 `ContextOverflow` patterns directly to compaction; and tracks rolling **5-hour quota headers** (`QuotaLedger`: `anthropic-ratelimit-unified-5h-*`, `x-ratelimit-remaining-*`, `retry-after-ms`) across OAuth PKCE / BYOK / ACP CLI harnesses / `interlinked-brain` SLM (`Tier A / B / C`)—preserving warm prompt caches while `remaining > 5%` and failing over Zero-History Workers + subsequent turns with automatic cross-model history sanitization (stripping foreign thinking signatures & normalizing tool IDs).
   - **`interlinked bridge` (Cloud-to-Machine `/mcp` & E2EE `@` Delta Stream):** Ring-1 pure-Rust 32-worker Streamable HTTP `/mcp` server on `127.0.0.1:8787` + auto-bootstrapped `cloudflared` Named/Quick Tunnel + single-user **Pin-on-First-Success OAuth 2.0** callback lock (`https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-*`) for **Google Gemini Web & Mobile (`@` Custom MCP Connectors)**, paired with E2EE (`ML-KEM-768 + X25519`) sequence-cursored `(TurnSeq, PartSeq, PartDelta)` replay supporting remote `@architect`, `@worker`, `@SymbolId`, `@file`, 1-tap `[ASSUMPTION]` overrides, and WebAuthn-signed `L3`/`L4` `AgentGrant` approvals (`readOnlyHint` vs. `destructiveHint`, canonical root-jail enforced).

#### Formal `mia-gpu` / `mia-ui` / `mia-gui`, Common Base & Three-Spaces Invariants (EARS)
- **`UIG-01`:** **WHILE** no `Notifier` or OS input has set any `DirtyMask` bit, **THE SYSTEM SHALL** block inside `mia-gpu` event wait with `0.0%` CPU wakeups and `0` GPU swapchain submissions; **WHILE** rendering active 120 Hz frames, **THE SYSTEM SHALL** allocate `0` heap blocks on the render thread, complete within `<= 8.33 ms` p99 (`< 1.0 ms` `mia-ui` layout+SDF), and match `mia-ui` Tier-C CPU golden-frame checksums deterministically.
- **`SHL-01`:** **WHEN** a user hot-swaps a `ScrArea`'s `SpaceKind` or toggles `Ctrl+Space` maximize, **THE SYSTEM SHALL** complete the `spacedata` MRU rotation and `ARegion` `View2D` hydration in `< 100 us` (`0` heap allocations on cache hit) with zero pixel seam gaps across shared `ScrVert` edges and zero domain data loss if all `ScrArea`s close.
- **`EDT-01`:** **WHEN** editing a 100,000-line `CausalBuffer` or multi-file `@cone` `ProjectionBuffer` under any `SkinProfile`, **THE SYSTEM SHALL** complete CRDT mutation, dirty `GreenNode` re-lex, 6-stage `DisplayPipeline` sync, and Horizon-1 security scan in `< 500 us` (`< 200 us` CST re-lex), update `0` untouched `CausalPin`s eagerly, preserve canonical `TriviaSidecar` on unedited symbols, and keep `SpaceTerminal` UI lock hold `< 0.2 ms` under `500 MB/s` PTY output.
- **`VCS-01`:** **WHILE** scrolling a 2,000,000-commit / 5,000-lane repository in `SpaceVcs`, **THE SYSTEM SHALL** retain `<= 60 MiB` SoA topology, complete initial `commit-graph` indexing in `<= 250 ms` (incremental tip shift `<= 80 ms`), and paint visible lane rows in `<= 1.0 ms` p50 via `5-byte/col` checkpoints and GPU quads.
- **`AGT-01`:** **WHEN** `SpaceAgent` dispatches work, **THE SYSTEM SHALL** enforce `WorkSpec <= 150` BPE tokens, order transcripts strictly by monotonic `(TurnSeq, PartSeq)` via append-only WAL events (leaving the WAL untouched during `CacheReadEphemeral` `HudOverlay` side queries), pre-execute only concurrency-safe read-only CST/Cortex tools prior to `message_stop`, reject `PatchSymbol` on un-observed (`observed_body_hash == None`) or concurrently mutated `BodyHash` targets, freeze `verify_tests` read-only upon `AwaitingRed -> AwaitingGreen`, and verify a non-expired (`TTL <= 30 min`) PQ `AgentGrant` covering every mutated `SymbolId` before merging any `OverlayGreenTree`.
- **`IDB-01`:** **THE SYSTEM SHALL NEVER** serialize or gossip `interlinked-broker` OAuth/BYOK credentials into CAS, Git notes, or Mesh frames, **SHALL** hold `CacheKeyFingerprint` invariant across non-failover turns within a session (deferring non-overflow mid-prefix Tier-1 pruning until `now - last_turn_ts > provider_cache_ttl`), **SHALL** zeroize 3-of-5 Shamir reconstruction buffers in non-swappable RAM on scope exit, and **SHALL** reject any `interlinked bridge` `/authorize` callback diverging from the PIN-pinned `redirect_uri`.

---

## 7. Deferred First-Party `SpaceCommandCentre` (`Phase 7` Final-Phase Architecture)

> **Normative Sequencing Mandate:** `SpaceKind::CommandCentre` (`Shift+F9`, `NotifierMask::ND_COMMAND_CENTRE`, `RnaDomain::CommandCentre`, `EvalContext::custom_entities`, `SpacePlugin` registration seam) is **our own clean-slate first-party creation built in the final phase (`Phase 7`) AFTER** the Pure-Rust Graphics, UI & GUI Stack (`mia-gpu`, `mia-ui`, `mia-gui`), 7 Common Base Primitives (`interlinked-base`), Headless Protocol Spine, and the 3 Core GUI Spaces (`SpaceEditor`, `SpaceVcs`, `SpaceAgent`) are complete and battle-tested. Because every `mia-gui` shell contract is polymorphic, `Phase 7` requires **zero refactoring** of Phases 0–6 and introduces **zero new UI rendering engines**—it composes 100% over Common Base Primitives `P1..P7` and `mia-ui`.

### 7.1 `< 1 ms` Multi-Project `mmap` Switcher, Shadow Contract Radar & `@symbol` Living Specs

1. **`< 1 ms` Multi-Project Workspace Rail (`P6` `VirtualTrack` + `interlinked daemon` `mmap`):**
   - Mounts 15–50+ repositories simultaneously (`Vec<WorkspaceHandle>`, `< 2 MB` resident RAM per background project via `mmap` descriptors to `cortex.bin` and `.drongo/graph.idx`), swapping active `DataCoreSnapshot` workspace views in **`< 1 ms`** without spawning OS processes.
2. **Cross-Project Shadow Contract Radar:**
   - Portfolio manifests link upstream/downstream `PUBLIC_ABI` `SymbolId`s across local or Drongo Mesh repos. When an uncommitted edit in `repo_A` mutates `ContractHash` on `P1 LiveShadowStream`, dependent `repo_B` rail badges and `SpaceCommandCentre` dependency wires light up **before** a commit is created.
3. **Executable Living Documentation (`@symbol(...)` Bindings over `P3` `ProjectionBuffer`):**
   - Specs, RFCs, and ADRs embed `@symbol(crates/interlinked-cortex::bandit::LinUcbBandit)` bound to `(SymbolId, expected_contract_hash: [u8; 32])`. Any `ContractHash` mutation transitions the spec block to `CONTRACT_DRIFT` with an inline `ProjectionBuffer` semantic signature diff, and `interlinked verify` blocks merge in `team`/`foundry` postures until reconciled.

### 7.2 PQ-Signed `CollabNode` CRDT DAG, USL/Hotspot Heatmaps & Causal Review Capsules

```rust
pub struct CollabNode {
    pub node_id: [u8; 32],                        // BLAKE3 canonical content digest
    pub parents: Vec<[u8; 32]>,                   // Causal Merkle DAG parent links
    pub hlc: HlcTimestamp,                        // 48-bit physical ms + 16-bit logical counter
    pub expires_at_ms: Option<u64>,               // Normalized absolute UTC expiry for temporal freeze/incident pins
    pub author_did: AgileKeyId,                   // Root or DeviceDelegation PQ-Hybrid key ID
    pub kind: CollabKind,                         // Discussion | Issue | DecisionPin | Adr | WorkSpec | ReviewVerdict
    pub bound_symbols: Vec<(SymbolId, [u8; 32])>, // (SymbolId, ContractHash at authoring time)
    pub body_cbor_or_toml: Vec<u8>,               // Deterministic canonical payload
    pub signature: HybridSchnorrMlDsa65Sig,       // Verified offline before CRDT DAG insertion
}
```

1. **Decentralized `CollabNode` CRDT Graph (\$0 Hosting):** Replicates issues, discussions, ADRs, `DecisionPin`s, `WorkSpec`s, and review attestations via `drongo-mesh` and `refs/notes/interlinked/collab/*` (with optional GitHub Issue/PR projection in `.git/drongo` mode), merging deterministically via causal DAG sort + `(hlc, node_id)` tie-breaking (`I`-confluent semilattice).
2. **Telemetry Heatmaps & 4-Part Causal Review Capsules (`CustomCanvasPass` + `GizmoMap` + `P1..P5`):**
   - Renders interactive Architecture/Task DAGs, Hotspot Debt heatmaps (`score = churn_commits * (1.0 + 1.5 * bugfix_commits) * ln(1 + branch_tokens)` scanned in `< 15 ms`), Gunther USL `beta_hat <= 0.22` parallel-safe cut-lines, 26-family `PrimitiveSet` coverage, and cross-repo Swarm/Layer boards. Clicking any node dispatches `screen.open_in_adjacent_area(SpaceKind::Editor | Vcs | Agent, rna_ptr)`.
   - Replaces raw chronological PR file lists with cryptographically linked **4-Part Causal Review Capsules**: `[1. WorkSpec (<=150 tok)] -> [2. Pinned CollabNode Decision & ADR] -> [3. Trivia-Free SymbolId AST Diff] -> [4. Deterministic Gate, SectionScrutiny & Bisimulation Proof Receipt]`.

#### Formal Command-Centre Invariants (EARS — Enforced Upon `Phase 7` Activation)
- **`OPS-01`:** **WHEN** switching active projects in the 50-project rail, **THE SYSTEM SHALL** swap active `mmap` `DataCoreSnapshot` pointers and repaint within `< 1 ms` CPU dispatch time.
- **`OPS-02`:** **WHEN** any `SymbolId` bound by `@symbol(...)` mutates its `ContractHash`, **THE SYSTEM SHALL** flag `CONTRACT_DRIFT` immediately and fail `interlinked verify` in `team` and `foundry` postures until updated.
- **`OPS-03`:** **IF** an incoming `CollabNode` fails offline `HybridSchnorr25519MlDsa65` verification against authorized `IdentityNode` contributors, **THEN THE SYSTEM SHALL** drop the frame before CRDT insertion.

---

## 8. Clean-Room Ledger, Verification Oracles (`SP-01`..`SP-07`) & Execution Roadmap (`Phase 0` – `Phase 7`)

### 8.1 Clean-Room Provenance & Formal Verification Matrix (`SP-01`..`SP-07`)

- **Clean-Room Provenance:** `mia-gpu` and `mia-ui` directly adapt our own first-party `miagui` (`vellum`) and `Monorok` architectures alongside Apache-2.0 (`gpui`/`sum_tree`) monoid/batching/Slug math and `egui` MIT/Apache-2.0 immediate-builder concepts; `mia-gui` independently implements Blender's public C/C++ GUI architectural specifications in Safe Rust; `SpaceAgent` incorporates lessons from MIT-licensed `vakandi/opencode-rust`; `SpaceEditor` and `SpaceVcs` synthesize strictly uncopyrightable computer-science algorithms (counted B+ monoids, RGA/Fugue CRDTs, Myers/Histogram LCS, Git pack/`MIDX`/`commit-graph`/Murmur3 Bloom binary specs, interval lane coloring) with **zero** GPL (`Zed`/`Blender`) or AGPL (`GitComet`) code or identifier copying.
- **Dual-Tier Verification:** (1) Zero-dep workspace CI (`cargo test --workspace --locked`, `cargo clippy --workspace --all-targets -- -D warnings`, `interlinked validate-kit --target .`, `interlinked sync --self --check`, `interlinked guard`, `interlinked verify`), and (2) isolated dev-only `formal-ci` (**Stateright**, **Kani**, **Alloy**) + 3-arm (`bare` / `init-auto` / `interlinked`) Witness Failure suites (`interlinked eval --adversarial`):

| Spec ID | Subsystem Scope | Formal Proof / Model-Checking Oracle (`formal-ci`) | Runtime / Empirical CI Gate |
| :---: | :--- | :--- | :--- |
| **`SP-01`** | Engine Consolidation, Postures & Typestates | **Alloy** relational check over `SessionTypestate` & 4-posture file-visibility (`stealth` = 0 tracked files). | `validate-kit --target .` + `sync --self --check` (`< 10 ms`, `0` `.py`, `0` external crates). |
| **`SP-02`** | Cross-OS Sandbox HAL & `NetworkMode` | **Kani** bit-precise verification of Linux cBPF `sock_filter` bytecode (`AF_INET*`, `io_uring*`, `clone3` block). | Live 3-OS escape test suite (`None` vs. `LoopbackOnly`, `RESOLVE_BENEATH`, Win `NUL`/`.cmd`). |
| **`SP-03`** | Structural POSIX AST `command_guard` | **Kani** panic-freedom & metacharacter split completeness over arbitrary byte inputs + `CVE-2026-49959` corpus. | Adversarial shell/Unicode BiDi/git-flag smuggling fuzz corpus (`0` bypasses). |
| **`SP-04`** | Latent Primitives v1.4, Specializations v1.2 & Quotient | **Alloy** DAG acyclicity, `PrimitiveSet` bit uniqueness (`0..255`), and Stage-3 `.ast` VM termination proof. | `quotient --audit` (`< 50 ms`) + `validate-pack --empirical` Witness Failure lift. |
| **`SP-05`** | `cortex.bin` (`b"ILCX"`), `i128` Bandit & SZZ Replay | **Stateright** multi-peer out-of-order network partition/merge proving exact `i128` `(A, b)` commutativity. | `cortex replay` benchmark proving positive Prequential Lift & `< 1 ms` `mmap` query. |
| **`SP-06`** | Drongo 4-Mode VCS/Mesh & PQ `AgilePeerIdentity` | **Kani** CST `reconstruct(parse(x)) == x`, FIPS 203 implicit-rejection dual-PRF, Shamir zeroization; **Stateright** RIBLT convergence. | `git fsck --full` parity, 2M-commit `<= 250 ms` CSR build / `< 950 MiB` RSS, pure-Rust SSH/PQ sigs. |
| **`SP-07`** | Zero-Dep `mia-gpu`/`mia-ui`/`mia-gui`, Common Base & Spaces | **Kani** 6-pass HiDPI edge-snap zero-seam invariant & `TextChunk` 4-bitplane `POPCNT` bijection; **Stateright** `CausalBuffer` CRDT + `UndoCounterTree` convergence. | `mia-ui` Tier-C CPU SHA-256 golden-frame parity, `0.0%` idle CPU/GPU, `<= 8.33 ms` p99 (`0` frame allocs), `< 40 us` `SpaceType` swap, `100`-session `SpaceAgent` & `< 1 ms` Phase-7 rail switch. |

### 8.2 Dependency-Ordered Execution Roadmap (`Phase 0` through `Phase 7`)

| Phase | Target Crates & Paths | Normative Deliverables | Deterministic Exit Gate |
| :---: | :--- | :--- | :--- |
| **`Phase 0`** (*Spec, Clean-Room & Conflict Lock*) | `docs/SPECIFICATION.md`, `formal-ci/` (`SP-01..SP-07`) | Lock `ND-01..ND-06`: **0 `crates.io` packages across Ring 1 & Ring 2** (`NO wgpu/egui/gpui`; all graphics/UI/GUI crates standardized on `mia-gpu`, `mia-ui`, `mia-gui`), 3-HAL `unsafe` quarantine (`interlinked-sandbox`, `drongo-fs`, `mia-gpu`), zero `.py` files, `templates/core/.agents/skills/` path lock, preserve the live catalog of 44 domains and 19 stacks (`blood`, `react-native-modern`, `kernel`, `compiler`, creative/VMM), `i128` bandit math, and single `.agents/interlinked.toml`. | `interlinked validate-kit --target .`, `interlinked verify`, and `interlinked guard` exit `0`. |
| **`Phase 1`** (*Primitives DAG, Quotient & Seams*) | `templates/primitives.json` (v1.4), `templates/specializations.json` (v1.2), `crates/interlinked-{core,jit,gates,cortex}` | Seed 26-family (`0x01..0x1A`, ~225-node) `primitives.json` v1.4 & 12-pillar `specializations.json` v1.2; land `token_budget.rs`, `quotient.rs` (`interlinked quotient`), `hotspot_scanner.rs` (`< 15 ms`), `refactor_bisimulation.rs` (`RefactorPure`), `stale_epoch_and_domain_cards.rs`, and 4-cell Anti-Vibe-Coding framing gate. | `quotient --audit` exits `0` in `< 50 ms`; `sync --self --check` & `validate-pack` pass with `0` budget regressions. |
| **`Phase 2`** (*Sandbox, PQC Horizon-1/2 & WASM*) | `crates/interlinked-{sandbox,policy,gates,cortex}` | Land `NetworkMode::{None,LoopbackOnly}`, Linux cBPF `io_uring`/`clone3` block + `RESOLVE_BENEATH`, Windows `ZeroNetAppContainer` `NUL`/`.cmd`, POSIX AST `command_guard` (`CVE-2026-49959`), full `SessionTypestate` + `Diverge -> Converge` + USL `beta <= 0.22` gate, Horizon-1 `live_sec_analyzer` (`0x19` PQC), Horizon-2 6-axis `SectionScrutiny` (`0x1A`, `ProofCacheKey` memoization) + `interlinked cbom`, and Ring-B `wasm32-wasip1` build. | 3-OS kernel sandbox escape suite + PQC/TOCTOU/parser-differential fixtures + `cargo build --target wasm32-wasip1 --release` pass. |
| **`Phase 3`** (*Drongo 4-Mode VCS, Cortex & Protocol Spine*) | `crates/drongo-{cas,syntax,graph,fs,git}`, `crates/interlinked-{cortex,mcp,cli}` | Land Option A relative-width `drongo-syntax` (`SymbolId(u128)`), FastCDC `drongo-cas`, 4-mode `WorkspaceOpener` (Pure `.git` external sidecar, `.git/drongo`, Bare journaled convert, `.drongo`), pure-Rust `OdbReader` (`MIDX`/`.idx` v2/header short-circuit/era-rotated `mmap`/Murmur3 Bloom/hardened `DIRC`/pure-Rust SSH sigs/`GitCliSandbox`), 2M-commit SoA CSR `drongo-graph` (`5B/col` lane checkpoints, `OpLog`, DAW layers, SCC `unbraid`, Contract-Cone, `SuperpositionFork`, `rewind --green`, `ShadowCapsule`), CoW/`mtime` `drongo-fs`, 5-table `cortex.bin` (`b"ILCX"`) + `i128` `LinUCB` + SZZ `replay` + 4-stage `.ast` graduation, and `daemon`/`lsp`/`acp-proxy`. | Pure `.git` zero-footprint check, `drongo save <-> git fsck --full` parity, 2M-commit `<= 250 ms` CSR & `< 950 MiB` RSS benchmark, Stateright `i128` proof, positive Prequential Lift, and `lsp`/`acp-proxy` framing tests pass. |
| **`Phase 4`** (*Drongo Mesh & PQ Sovereign Identity*) | `crates/drongo-mesh`, `crates/interlinked-{crypto,identity,mesh-auth}` | Port decoupled `xcr` primitives (`0` impact on `xcr-credits`): RAID-6 ECC WAL + 7-level LSM in `drongo-cas`; 3-tier `drongo-mesh` (LAN multicast -> `stun.cloudflare.com:3478` + `/24` & `/56` Eclipse-guarded Mainline DHT QUIC hole-punch -> `cloudflared`/`dtn://`), `WireFrame` `P0..P2` mux, 1–2 RTT RIBLT/`GossipSketchTracker`; PQ-Hybrid `AgilePeerIdentity`, hardware `DeviceDelegation`, `<= 30 min` `AgentGrant` & `PatchAttestation`, 3-of-5 Shamir recovery, and offline `OpenPubkey` OIDC binding. | Multi-node simulated NAT/partition mesh convergence in `<= 2 RTT`, Kani PQC dual-PRF & Shamir zeroization proofs, and forged/expired `AgentGrant` rejection tests pass. |
| **`Phase 5`** (*Broker, Bridge, Zero-Dep `mia-gpu`/`mia-ui`/`mia-gui` & Common Base*) | `crates/interlinked-{broker,mcp,base}`, `crates/mia-{gpu,ui,gui}` (shell kernel) | Land `interlinked-broker` (shared byte-ring SSE decoder, `CacheKeyFingerprint` guard & TTL-aware pruning, `CacheReadEphemeral` prefix forking, Tier-A `Advisor` checkpoint, `<= 3`-hop `max_output_tokens` continuation, cross-model history sanitizer, 5h `QuotaLedger` failover) & `interlinked bridge` (`127.0.0.1:8787` `/mcp` + `cloudflared` + Pin-on-First-Success OAuth 2.0 + E2EE `@` delta stream); land zero-dep `mia-gpu` & `mia-ui` (`LoadLibraryW`/`dlopen` DX12/VK1.3/Metal3, Win32/Wayland/X11/Cocoa, DWrite/CoreText/pure-Rust TTF, UIA/NSAccess/AT-SPI2 D-Bus, IME, `3.15 MiB` SoA, 6-pass layout, `80 B` 2-PSO SDF/Slug/ClearType uber-shader & `.miapso` cache, Tier-C CPU rasterizer); land `interlinked-base` (`P1..P7`) & `mia-gui` Blender `ScrArea`/`ARegion`/`DNA-RNA`/`Notifier`/`Operator` shell reserving `SpaceKind::CommandCentre` seams. | `0` external crates in `Cargo.lock` with `--features mia-gui`, `0.0%` idle CPU/GPU, `< 0.5 ms` active 8,192-node `mia-ui` frame, Tier-C CPU SHA-256 golden-frame parity, Stateright `CausalBuffer` CRDT proof, and `CacheKeyFingerprint` + 5h failover + OAuth pin tests pass. |
| **`Phase 6`** (*Three Core Workstation GUI Spaces*) | `crates/mia-gui` (`space_editor`, `space_terminal`, `space_vcs`, `space_agent`) | Complete and battle-test the 3 zero-cross-dependency Core GUI Spaces in `mia-gui` over `interlinked-base` and `mia-ui`: (1) `SpaceEditor` (`SkinLensStage`, `@cone` Call-Cone slices, `ColumnarProjector`, `ScrollPin`, 1D sweep-line diagnostics, H1/H2 proof traces, causal UTF-16 LSP mux) + `SpaceTerminal` (`FairMutex` `ConPTY`/`openpty` VT500 grid); (2) `SpaceVcs` (MVU `VcsStore`, Warm-3 parking, `0.84 ms` GPU-quad Lane DAG, DAW Layer Mixer, `unbraid` splitter, editable `∞` `MultiBuffer` Diff Stream, `SymbolId` Move Portals, zero-marker Superposition Fork cards); (3) `SpaceAgent` (monotonic `(TurnSeq, PartSeq)` WAL lattice, typed `ToolAbortReason` & `drongo-cas` output spill, mid-stream `content_block_stop` `QuerySymbol` pre-execution, `observed_body_hash` partial-view guard, `Alt+/` `CacheReadEphemeral` Quick-Ask HUD, Two-Pass Architect `<= 150`-tok `WorkSpec` -> Zero-History Curry-Howard Worker Swimlanes, `[ASSUMPTION]` pills). | `<= 8.33 ms` p99 120 Hz frame budget (`0` steady-state render allocs, `< 50 ms` cold start, `< 40 us` `SpaceType` hot-swap), `0.84 ms` 2M-commit/5,261-lane scroll, `< 0.2 ms` PTY flood lock, and `100`-session `SpaceAgent` swarm + mid-stream pre-exec & CAS conflict suite pass on Windows, macOS, and Linux. |
| **`Phase 7`** (*Final Phase — Clean-Slate First-Party `SpaceCommandCentre`*) | `crates/mia-gui` (`space_command_centre`), `crates/drongo-graph` (`collab`) | Activate our clean-slate first-party `SpaceKind::CommandCentre` (`Shift+F9`, `ND_COMMAND_CENTRE`) inside `mia-gui` atop the battle-tested Common Base and 3 Core Spaces: `< 1 ms` 15–50+ project `mmap` Workspace Rail, Cross-Project Shadow Contract Radar, executable `@symbol(...)` `CONTRACT_DRIFT` Living Specs, PQ-signed `CollabNode` CRDT DAG (`refs/notes/interlinked/collab/*` & `drongo-mesh`), USL/Hotspot/Primitive `CustomCanvasPass` heatmaps, and 4-Part Causal Review Capsules. | `< 1 ms` 50-project `mmap` rail switch benchmark, `@symbol` `CONTRACT_DRIFT` CI merge gate, offline `CollabNode` PQ signature/CRDT convergence suite, and end-to-end 4-Space (`Editor + VCS + Agent + CommandCentre`) golden workflow pass. |
