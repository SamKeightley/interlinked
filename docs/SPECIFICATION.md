# Interlinked & Sovereign Forge — Official Master Specification

- **Status:** Canonical Normative Master Specification (`v22.0-master`, grounded on live `v21.3.0` baseline)
- **Repository & Binary:** `SamKeightley/interlinked` · unified binary `interlinked` (CLI shorthand alias `il`, background workspace daemon `interlinked daemon`)
- **Companion References:** [`docs/architecture.md`](./architecture.md) · [`docs/frontier-theories.md`](./frontier-theories.md) · [`docs/assurance-ledger.md`](./assurance-ledger.md) · [`docs/decisions/0001-cli-engine-catalog-in-repo.md`](./decisions/0001-cli-engine-catalog-in-repo.md) · [`docs/decisions/TOMBSTONES.md`](./decisions/TOMBSTONES.md) · [`docs/drive/01-interlinked-v20-audit-and-v21-blueprint.md`](./drive/01-interlinked-v20-audit-and-v21-blueprint.md) · [`docs/drive/01-interlinked-v22-architecture.md`](./drive/01-interlinked-v22-architecture.md) · [`docs/drive/02-frontier-skill-synthesis.md`](./drive/02-frontier-skill-synthesis.md) · [`docs/drive/03-stria-vcs-specification.md`](./drive/03-stria-vcs-specification.md) · [`docs/drive/05-neogit-mesh-native-vcs-notes.md`](./drive/05-neogit-mesh-native-vcs-notes.md)

---

## 1. Scope, Normative Decisions & Two-Ring Crate Topology

This specification unifies the **Interlinked Cybernetic Engineering Baseline**, the **Stria Concrete-Syntax & Mesh VCS**, the **Post-Quantum Sovereign Identity & Compute Broker Plane**, and the **First-Party 120 FPS `wgpu` + `egui` 4-in-1 Sovereign Forge** into a single repository and a single compiled executable. Where earlier design drafts diverge, the five normative decisions below supersede all prior documents.

### 1.1 Five Normative Architectural Locks (`ND-01`..`ND-05`)

1. **`ND-01` — One Unified Binary in One Repository + Two-Ring Dependency Rule:**
   - All subsystems ship from `SamKeightley/interlinked` ([`Cargo.toml`](../Cargo.toml)) as one executable (`interlinked` with alias `il`). A single per-user multiplexed daemon (`interlinked daemon`) hosts 15–50+ repositories simultaneously via memory-mapped (`mmap`) state over `\\.\pipe\interlinked` on Windows and `$XDG_RUNTIME_DIR/interlinked.sock` on Unix.
   - **Ring 1 — Headless Cybernetic, VCS, Mesh & Identity Core (100% Zero External Crates):** Every headless crate (`interlinked-core`, `interlinked-policy`, `interlinked-jit`, `interlinked-gates`, `interlinked-sandbox`, `interlinked-mcp`, `interlinked-cortex`, `interlinked-crypto`, `interlinked-identity`, `interlinked-mesh-auth`, `interlinked-broker`, `stria-cas`, `stria-syntax`, `stria-graph`, `stria-fs`, `stria-git`, `stria-mesh`, and headless `interlinked-cli` verbs) compiles strictly on Rust `std` with **zero third-party dependencies**. `#![forbid(unsafe_code)]` holds across every logic crate; audited OS FFI is quarantined solely to `interlinked-sandbox` and `stria-fs`.
   - **Ring 2 — Native 120 FPS Workstation Shell (`crates/interlinked-forge`, Cargo feature `forge-ui`):** Built exclusively with **`wgpu` + `egui`** (`<= 8.33 ms` frame budget at 120 Hz, `< 50 ms` cold start, `< 1 ms` `mmap` workspace pointer swap), linking Ring 1 directly in-process.
2. **`ND-02` — Headless Protocol Spine First, 100% First-Party UI Focus:**
   - Ring 1 ships zero-dependency `interlinked lsp` and `interlinked acp-proxy` over stdio JSON-RPC 2.0 first so external editors and communities can integrate autonomously. Zero first-party engineering effort is spent maintaining third-party IDE extension marketplaces; 100% of UI engineering targets `crates/interlinked-forge`.
3. **`ND-03` — Unified VCS Named `Stria` (Absorbing `NeoGit` Mesh) + Option A Pure-Rust CST:**
   - The VCS is named **`Stria`** (`stria` alias / `interlinked stria` subcommands), combining local 128-bit `SymbolId` Concrete-Syntax Graphs, Gear-table FastCDC (`4–64 KB`), the 5-noun mental model (`Timeline`, `Striations`, `Milestones`, `Shadows`, `Forks`), DAW-like Layer Mixing, `unbraid`, Contract-Cone drift traps, compilable Superposition Forks, `rewind --green` `ShadowCapsule`s, and the lossless `.git/stria` GitHub bridge with decentralized P2P live sync (**Stria Mesh**).
   - **Option A Parser Lock:** `stria-syntax` uses a 100% zero-dep pure-Rust lossless Red/Green lexical/brace/indent splitter (`reconstruct(&parse_source(src)) == src` byte-for-byte) with `$SELF` De Bruijn `BodyHash`, `ContractHash`, and `TriviaSidecar`, plus optional out-of-process `wasm32-wasip1` / LSP semantic enrichment (zero C Tree-sitter dependencies).
4. **`ND-04` — Post-Quantum Hybrid Cryptography & Decoupled `xcr` Primitive Porting:**
   - Zero-dep cryptographic, P2P discovery/transport, homomorphic sketch reconciliation, and RAID-6 ECC WAL / 7-level LSM primitives from `xcr-core` and `xcr-protocol` are ported/vendored directly into `interlinked-*` and `stria-*` crates with **zero coupling, modification, or operational impact on `xcr-credits`**.
   - Every root identity, hardware-sealed `DeviceKey`, 20–30 min `AgentGrant` AST patch signature, 3-of-5 Shamir share wrapper, `OpenPubkey` OIDC attestation, CRDT object, and Stria Mesh Noise/QUIC session standardizes on Post-Quantum Hybrid **`AgilePeerIdentity`** (`HybridSchnorr25519MlDsa65`, `ML-KEM-768/1024 + X25519` dual-PRF combiner, `SLH-DSA-256s`).
5. **`ND-05` — Single Tracked Consumer Config & Four Progressive Postures:**
   - `.agents/interlinked.toml` (paired with a `< 100`-line `AGENTS.md` in `guided`, `team`, and `foundry`) is the **only** tracked policy file in consumer repositories; `--posture stealth` leaves zero tracked files via `.git/info/exclude`. Module shards, graduated `.ast` gates, Living Specs, and CRDT Discussions reside inside Stria / `refs/notes/interlinked/*` and materialize into `$GIT_COMMON_DIR/interlinked/cortex.bin`.

### 1.2 Unified Sovereign Forge System Topology

```mermaid
flowchart TD
    subgraph Ring2["Ring 2: First-Party 120 FPS Desktop Shell (crates/interlinked-forge: wgpu + egui, feature forge-ui)"]
        Ed["Subsystem III: 120 FPS Text Editor (Sum-Tree TextRope + Multi-Skin Lenses + Call-Cone Virtual Buffers)"]
        CC["Subsystem IV: Multi-Project Command Centre (15-50+ mmap Rail + Living @symbol Specs + CRDT DAG + Striation Mixer)"]
        Portal["Subsystem V: Agent Chat Portal (Architect Thread + Diverge/Converge Canvas + Scoped Worker Swimlanes)"]
    end

    subgraph IdentityCompute["Ring 1B: PQ Sovereign Identity, Compute Broker & Web Bridge (Zero External Crates)"]
        Crypto["interlinked-crypto + interlinked-identity (PQ AgilePeerIdentity -> Hardware DeviceKey -> 20-30m AgentGrant + 3-of-5 Shamir)"]
        MeshAuth["interlinked-mesh-auth (Serverless OpenPubkey OIDC (iss,sub) Offline JWKS Binding)"]
        Broker["interlinked-broker (DPAPI OAuth 2.1 PKCE / BYOK / ACP CLI / interlinked-brain SLM + 5h Quota Failover)"]
        WebBridge["interlinked bridge (127.0.0.1:8787 Streamable HTTP /mcp + cloudflared Tunnel + PIN-on-First-Success OAuth 2.0)"]
    end

    subgraph Cybernetic["Ring 1A: Cybernetic Engine, Simplex Cortex & Protocol Spine (Zero External Crates)"]
        Cortex["interlinked-cortex (26-Family 0x01..0x1A Primitives v1.4 + 12-Pillar Specializations v1.2 + i128 LinUCB + SZZ Replay)"]
        Gates["interlinked-gates + policy + jit (Curry-Howard Typestates, 4-Stage .ast Graduation, Horizon 1/2 PQC & SectionScrutiny)"]
        Sandbox["interlinked-sandbox (Linux cBPF seccomp + io_uring/clone3 block, Windows ZeroNetAppContainer, macOS Seatbelt)"]
        Spine["interlinked-cli + interlinked-mcp (interlinked daemon IPC + interlinked lsp + interlinked acp-proxy + 32-Worker MCP)"]
    end

    subgraph StriaVCS["Ring 1C: Stria Concrete-Syntax & Mesh VCS (Zero External Crates)"]
        LocalVCS["stria-cas + stria-syntax + stria-graph + stria-fs (128-bit SymbolId Red/Green CST + FastCDC + CoW Layers + Unbraid + Forks)"]
        GitBridge["stria-git (.git/stria bridge.map + RFC 1951 Packfiles + refs/notes/* Bijective GitHub Interop)"]
        MeshVCS["stria-mesh (LAN Multicast -> Cloudflare STUN + Mainline DHT QUIC Hole-Punch -> Tunnel/DTN + RIBLT/Sketch + RAID-6 LSM)"]
    end

    Ed --> LocalVCS
    Ed --> Cortex
    CC --> LocalVCS
    CC --> Portal
    Portal --> Broker
    Portal --> Crypto
    WebBridge --> Spine
    Crypto --> MeshAuth
    Broker --> Spine
    Spine --> Cortex
    Spine --> Gates
    Spine --> Sandbox
    Cortex --> LocalVCS
    LocalVCS --> GitBridge
    LocalVCS --> MeshVCS
    MeshVCS --> Crypto
```

### 1.3 Two-Ring Cargo Workspace Topology (19 Crates)

| Ring | Crate Path | 3rd-Party Deps | `unsafe_code` Policy | `wasm32-wasip1` | Primary Responsibility |
| :---: | :--- | :---: | :---: | :---: | :--- |
| **1** | `crates/interlinked-core` | `0` (`std`) | `forbid` | Yes | RFC 8259 JSON, TOML parser, [`manifest.json`](../manifest.json) `build.rs` registry, SHA-256/BLAKE3, `hotspot_scanner`, `distill_roi`, receipts. |
| **1** | `crates/interlinked-policy` | `0` (`std`) | `forbid` | Yes | `L0..L4` autonomy lattice, zero-shell POSIX AST `command_guard` (`CVE-2026-49959`), Unicode BiDi/homograph & path confinement. |
| **1** | `crates/interlinked-jit` | `0` (`std`) | `forbid` | Yes | `< 300 us` comment-stripping DFA `semantic_scanner` + `stale_epoch_and_domain_cards` (`Top-2` cap, `8`-turn watermark cooldown). |
| **1** | `crates/interlinked-gates` | `0` (`std`) | `forbid` | Yes | Curry-Howard `SessionTypestate`, `RefactorPure` bisimulation lock, `Diverge -> Converge` lease, Stage-3 `.ast` bytecode VM, PQC/audio/haptic gates. |
| **1** | `crates/interlinked-sandbox` | `0` (`std`) | `warn` (OS FFI HAL) | No | Linux `CLONE_NEWNET` + cBPF `seccomp` (`io_uring`/`clone3` block) + Landlock v4, Windows `ZeroNetAppContainer` + Job Objects, macOS Seatbelt. |
| **1** | `crates/interlinked-cortex` | `0` (`std`) | `forbid` | Partial | `primitives.json` v1.4, `specializations.json` v1.2, `quotient`, `token_budget`, `i128` `LinUCB` bandit, `cortex.bin` (`b"ILCX"`), SZZ `replay`, Horizon-1/2 security & `cbom`. |
| **1** | `crates/interlinked-crypto` | `0` (`std`) | `forbid` | Yes | Decoupled PQ-Hybrid `AgilePeerIdentity` (`HybridSchnorr25519MlDsa65`, `ML-KEM-768/1024 + X25519` dual-PRF, `SLH-DSA-256s`), `ChaCha20-Poly1305`, `Argon2id`, 3-of-5 Shamir, `Zeroize`. |
| **1** | `crates/interlinked-identity` | `0` (`std`) | `forbid` | Yes | Genesis `IdentityNode`, OS hardware-key `DeviceDelegation` envelope, 20–30 min scoped `AgentGrant` verifier, `CollabNode` CRDT signature DAG. |
| **1** | `crates/interlinked-mesh-auth` | `0` (`std`) | `forbid` | No | Serverless `OpenPubkey` OAuth 2.1 `S256` PKCE loopback binder, offline RSA/ECDSA/PQ JWKS JWT verifier, salted `(iss, sub)` commitments, PQ Noise/QUIC auth. |
| **1** | `crates/interlinked-broker` | `0` (`std`) | `forbid` | No | Local DPAPI/Keyring `ComputeProvider` mux (OAuth PKCE / BYOK / ACP CLI harnesses / `interlinked-brain` sidecar) + rolling 5h quota-header failover. |
| **1** | `crates/interlinked-mcp` | `0` (`std`) | `forbid` | No | 32-worker stdio & Streamable HTTP `/mcp`, surgical AST RPCs (`get_shard`, `query_symbol_contract`, `submit_ast_patch`), USL `orchestration_calculus`, Ochiai localizer, `interlinked bridge`. |
| **1** | `crates/stria-cas` | `0` (`std`) | `forbid` | Yes | BLAKE3/SHA-256/Git-SHA1 CAS, 2-stage Gear-table FastCDC (`4–64 KB`), LZ77 delta codec, RAID-6 ECC WAL, `LedgerUndoLog`, 7-level LSM `DiskStateStore`, RIBLT. |
| **1** | `crates/stria-syntax` | `0` (`std`) | `forbid` | Yes | Option A lossless Red/Green CST (`SymbolId(u128)`, `$SELF` De Bruijn `BodyHash`, `ContractHash`, `TriviaSidecar`, `SymbolCaps`, call edges, Jaccard `>= 0.75` mover). |
| **1** | `crates/stria-graph` | `0` (`std`) | `forbid` | Yes | Commutative Striation patch algebra, Call-DAG `unbraid`, Contract-Cone drift solver, compilable Superposition Forks, `rewind --green`, `ShadowCapsule` & Living-Spec CRDT index. |
| **1** | `crates/stria-fs` | `0` (`std`) | `warn` (CoW FFI HAL) | No | Dual `.git/stria` & `.stria` layout, APFS `clonefile`, Linux `FICLONE`, Windows NTFS hardlink/ProjFS atomic projection, deterministic `(SymbolId, ContractHash)` `mtime` guard, ALICE 4-step `fsync`. |
| **1** | `crates/stria-git` | `0` (`std`) | `forbid` | Yes | Pure-Rust RFC 1950/1951 DEFLATE loose + packfile codec, `.git/index` v2 sync, `bridge.map` `Digest32 <-> GitOid` bijection, `refs/notes/{stria,interlinked}/peers/*` plumbing. |
| **1** | `crates/stria-mesh` | `0` (`std`) | `forbid` | No | 3-tier P2P (LAN multicast -> `stun.cloudflare.com:3478` + Mainline DHT `/24` & `/56` Eclipse-guarded simultaneous QUIC hole-punch -> `cloudflared`/`dtn://`), `WireFrame` priority mux, `GossipSketchTracker`. |
| **1** | `crates/interlinked-cli` | `0` (`std`) | `forbid` | No | Unified binary (`interlinked` / `il`), `interlinked daemon` IPC host, `interlinked lsp`, `interlinked acp-proxy`, `interlinked stria`, hooks, `eval`, `validate-kit`, `quotient`, `cbom`. |
| **2** | `crates/interlinked-forge` | `wgpu`, `egui` (+ window/a11y) | GPU HAL scoped | No | Optional `--features forge-ui` 120 FPS 4-in-1 Desktop Workstation (`editor`, `command_centre`, `striation_mixer`, `portal`) linking Ring 1 in-process. |

### 1.4 Build Envelope, Concentric Packaging Rings & Progressive Postures

- **Compiler & Lint Envelope ([`Cargo.toml`](../Cargo.toml), [`clippy.toml`](../clippy.toml)):** `edition = "2024"`, `style_edition = "2024"`, `max_width = 100`, `< 1,800` LOC per `.rs` file, `cognitive-complexity-threshold = 20`, `overflow-checks = true`, `lto = "fat"`, `codegen-units = 1`, zero tracked `.py` files, and `unwrap_used`, `expect_used`, `panic`, `todo`, `dbg_macro`, `redundant_clone` set to `deny` across all non-test targets.
- **Concentric Binary Targets:**
  - **Ring A — Native Static Binary (`interlinked`, ~4–8 MB headless / ~18–26 MB with `forge-ui`):** Prebuilt across `linux-x86_64`, `linux-arm64`, `macos-arm64`, `macos-x86_64`, and `windows-x86_64` with SLSA Build Level 3 attestations (`npx @interlinked/cli`, `uvx interlinked`, WinGet, Scoop, Homebrew, `cargo-binstall`, `flake.nix`).
  - **Ring B — Universal Portable Micro-Core (`interlinked-wasi.wasm`, ~180–350 KB):** Pure-logic Ring-1 crates (`core`, `policy`, `jit`, `gates`, `stria-syntax`, `stria-graph`) compiled to `wasm32-wasip1` for browser sandboxes and hermetic CI.
  - **Ring C — Optional Neural Sidecar (`interlinked-brain`, ~0.5–2 GB):** Opt-in local 0.6B–3B quantized GGUF/ONNX SLM downloaded only upon `interlinked brain enable`, queried via constrained JSON-enum action grammar over `CoordinatorProvider` IPC (trained offline via Null-Space Orthogonal LoRA on un-reverted gate-verified trajectories; never authors code or plans directly).
- **Four Progressive Adoption Postures (`interlinked init --posture <tier>`):**

| Posture | Tracked Files in Working Tree | Cortex & Stria Replication | Default Enforcement Envelope |
| :---: | :--- | :--- | :--- |
| **`stealth`** | **Zero** (local hooks + `.git/info/exclude` masks) | Local `$GIT_COMMON_DIR/interlinked/cortex.bin` & `.git/stria/` only | Advisory `PreToolUse` Top-2 JIT cards, `command_guard`, local `rewind --green`. |
| **`guided`** | `AGENTS.md` (`< 100` lines) + `.agents/interlinked.toml` | Local `cortex.bin` + Day-1 `cortex replay` | Adaptive typestates, Horizon-1 live security lints, friction staging. |
| **`team`** | `AGENTS.md` + `.agents/interlinked.toml` | `refs/notes/{interlinked,stria}/peers/*` CRDT sync + optional Stria Mesh | Horizon-2 `SectionScrutiny`, Living-Spec `@symbol` drift checks, `validate-kit` CI. |
| **`foundry`** | `AGENTS.md` + `.agents/interlinked.toml` (+ signed org `--overlay`) | Full Notes CRDT + PQ-signed `AgentGrant` & Mesh attestations | Mandatory `tdd-strict`, `RefactorPure` lock, `NetworkMode::None`/`LoopbackOnly` kernel sandbox, `stria unbraid` `<= 250` LOC stacks, CycloneDX `cbom`. |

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

[stria.mesh]
enable_lan_multicast = true
stun_endpoints = ["stun.cloudflare.com:3478"]
```

#### Formal System Invariants (EARS)
- **`SYS-01`:** **WHILE** building without `--features forge-ui`, **THE SYSTEM SHALL** resolve zero external crates in `Cargo.lock` outside workspace members and Rust `std`.
- **`SYS-02`:** **WHEN** any crate outside `interlinked-sandbox`, `stria-fs`, or GPU windowing bindings in `interlinked-forge` contains an `unsafe` block, **THE SYSTEM SHALL** fail compilation via `#![forbid(unsafe_code)]`.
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

### 2.2 Friction-Triggered 4-Stage Rule Graduation & Deterministic `.ast` Gates

Distillation fires asynchronously **only on friction** (zero overhead on `k = 0` first-pass successes):

| Stage | Artifact Location (`refs/notes/interlinked/*` / Stria) | Prompt Cost | Promotion Trigger & Staleness Guard |
| :---: | :--- | :---: | :--- |
| **Stage 0: Observation** | `$GIT_COMMON_DIR/interlinked/staging.jsonl` (local ephemeral) | `0` tokens | Single compile/test failure or single human post-agent edit. |
| **Stage 1: Active Shard Rule** | `shards/<module>.toml` (mounted lazily per active Call-Cone; `<= 500` tok/shard) | `25–45` tokens | `>= 2x` Retry Collapse (`diff(Failed_AST_0, Passing_AST_k)`) **or** **Human Taste Override** (`diff(Agent_AST, Human_AST)` post-pass). Anchored to BLAKE3 `(SymbolId, ContractHash)`; signature mutation marks rule `STALE_SYMBOL` and quarantines it immediately. |
| **Stage 2: Gate Candidate** | `candidates/<rule_id>.ast` | `0` tokens | `>= 3x` recurrence or `Severity::High` + static AST expressibility. Must catch historical failing commits and achieve **`0.0%` false-positive rate** across clean commit replay through `HEAD`. |
| **Stage 3: Graduated Gate** | `gates/<rule_id>.ast` compiled into `cortex.bin` | **`0` tokens** | Enforced mechanically in `< 1 ms` on `PreToolUse` / `submit_ast_patch` emitting a `<= 20`-token span diagnostic; **Stage-1 prose rule is automatically deleted from `shards/<module>.toml`**. |

Stage-3 `.ast` rules execute inside a closed, non-Turing-complete bytecode matcher guaranteeing `< 1 ms` bounded termination without arbitrary code execution:

```rust
pub struct AstGateRule {
    pub rule_id: [u8; 16],                   // e.g., *b"GATE-NW-0001\0\0\0\0"
    pub primitive: PrimitiveCode,            // Linked u16 family/node (e.g., 0x1200)
    pub scope_path_glob: String,             // Module shard scope (e.g., "crates/stria-mesh/**")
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

1. **`PrimitiveBanditTable`:** Per-module `d = 32` hashed-feature `LinUCB` sufficient statistics stored in exact **`i128` Q64.64 fixed-point** (`A: [[i128; 32]; 32]`, `b: [i128; 32]`, avoiding IEEE-754 non-associativity) keyed by `PrimitiveCode(u16)` and `PrimitiveSet([u64; 4])`. Peers push independent `(ΔA_peer, Δb_peer, epoch)` notes to `refs/notes/interlinked/peers/<peer-id>` using zero-checkout Git plumbing (`hash-object -> mktree -> commit-tree -> update-ref`). Because integer fixed-point matrix addition with quantized commit-epoch decay (`γ = 64225 / 65536 ≈ 0.98` per clean module touch) forms a commutative abelian monoid, `A_merged = λI + Σ ΔA_peer` and `b_merged = Σ Δb_peer` converge identically across out-of-order `git fetch` and Stria Mesh syncs.
2. **`ConnascenceEdgeTable`:** Sorted `(src_path_hash: u64, dst_path_hash: u64, directed_weight_q16: u16, survival_half_life: u16)` edges damped by hyperbolic Newman mega-commit weighting `w_commit = 1 / (N_files - 1)` (hard-capped at `N_files <= 30`).
3. **`SymbolShadowTable`:** Sorted `(SymbolId, ContractHash, BodyHash, shadow_arena_off: u32)` OR-Set tombstones (`FactKind`: `Invariant | DeadEnd | PerfBaseline | ContractDrift`).
4. **`RelationalSecurityTable`:** Per-`SymbolId` 6-axis bi-abductive security summaries (IFC taint level, canonical parser grammar tag, capability-handle preconditions, error-timing class, async cancel-safety bit, CBOM algorithm OIDs).
5. **`StringArena`:** Deduplicated UTF-8 slices + trailing 32-byte SHA-256 file integrity footer.

- **Day-1 Hippocampal Commit Replay (`interlinked cortex replay [--window 16] [--dream]`):** Streams `.git/objects` (or `.stria/cas`) topologically from root to `HEAD` in memory without disk checkouts or LLM tokens. At each commit `C_t`, predicts co-change twins and primitive risk using `t - 1` weights, inspects causal hindsight window `C_{t+1..t+W}` for SZZ symbol-level `fix:`/`hotfix:`/`revert:` fault attribution (`r_t = 0`) and forgotten twin follow-ups, skips pure `TriviaSidecar` formatting sweeps, intersects final priors with live `HEAD` `SymbolId`s, logs **Prequential (Test-Then-Train) Lift**, and (`--dream`) distills the top 25–50 live high-regret episodes into 2-line `ShadowCapsule`s.

### 2.4 Curry-Howard Typestates, Horizon-1/2 Security & Phase-2 OS Sandbox Closures

- **Closed `SessionTypestate` Automaton (`.agents/.state.json` keyed by `(session_id, task_lease_id)`):**
  - `Framing` (`docs/**` only; enforces 4-Cell Anti-Vibe-Coding Matrix: PII Class, Residency, Deny-by-Default RLS/Tenant Binding, Store/IP Gate) -> `AwaitingRed` (`tests/**` writable, `src/**` locked; requires non-zero assertion failure exit) -> `AwaitingGreen` (`src/**` writable, `tests/**` locked & SHA-256 pinned; test edits require receipted MCP `interlinked_transition(action = "reset_to_red")`) -> `MutationVerify` (`0` surviving mutants on changed diff).
  - `RefactorPure`: Hashes `assert`/`expect(` lines via SHA-256 + 64-bit FNV-1a, requires green characterization baseline before non-test edits, enforces observational bisimulation (`f_old(arb_x) == f_new(arb_x)` over `10^4` inputs, `<= 5%` hot-path cost delta), blocks public `ContractHash` mutations on `refactor:` commits, and enforces 4-slice Stacked-PR decomposition (`[1/4 seam] -> [2/4 dual-verify] -> [3/4 cutover] -> [4/4 gc]`) when `net_non_mechanical_loc > 250 && touched_modules >= 3`.
  - `Diverge { min_candidates: 3 } -> Converge`: Suspends `RefactorPure`/LOC caps during ideation while injecting Family `0x0E` bisociative pairs; rewards retained structural novelty before locking `Converge`.
  - `DOOM_LOOP_BREAKER` & USL Conductance: `>= 3` consecutive identical gate/test error hashes lock `src/**` until a 4-line hypothesis bisection (`ddmin` / Ochiai `interlinked_fault_localize`) is logged. `orchestrate plan` computes Gunther USL partition conductance `beta_hat`; when `beta_hat > 0.15` it downshifts to a 2-agent Chinese-Wall pair, and when `beta_hat > 0.22` it enforces `SingleAgent` execution.
- **Two-Horizon Security & Quantum-Safe Assurance (`live_sec_analyzer` & `compositional_sec`):**
  - *Horizon 1 (`PreToolUse` / keystroke `< 300 us`):* Family `0x19` AST gates ban classical-only RSA/ECDSA/ECDH, incompatible draft Kyber (`0x6399`), KyberSlash secret-dependent division (`/` or `%` by `q`), branches breaking FIPS 203 ML-KEM implicit rejection, `< 256`-bit symmetric keys under Grover HNDL policy, software stateful LMS/XMSS, and Apple/ARM DMP (`GoFetch`) secret-pointer co-location.
  - *Horizon 2 (`didSave` / `PostSection` / `Stop` `< 2 ms`):* Solves 6-axis bi-abductive `SectionScrutiny` across Stria Call/Connascence cones (caller taint vs. callee sanitizer preconditions, proxy-vs-handler parser canonical parity, capability-pinned `openat2` TOCTOU immunity, constant-time/uniform error-oracle masking, `select!` async frame cancel-safety, and QUIC 3x anti-amplification / PQC MTU fragmentation) and emits CycloneDX 1.6 Cryptographic Bills of Materials (`interlinked cbom`).
- **Phase-2 Cross-Platform OS Sandbox & Structural Shell Closures:**
  - `NetworkMode`: Explicit `{ None, LoopbackOnly, Full }` per tool profile so localhost test runners succeed under `LoopbackOnly` without opening WAN egress.
  - *Linux (`net_isolation.rs`):* `prctl(PR_SET_NO_NEW_PRIVS)` + `unshare(CLONE_NEWUSER | CLONE_NEWNET)` (bringing `lo` up only in `LoopbackOnly`) + architecture-checked cBPF `seccomp-bpf` blocking `SYS_socket` (`AF_INET`, `AF_INET6`, `AF_PACKET`, `AF_VSOCK` in `None`) **and unconditionally blocking `SYS_io_uring_setup`, `SYS_io_uring_enter`, `SYS_io_uring_register`, and `SYS_clone3`** to defeat async ring socket escapes, layered with Landlock ABI v4+ TCP rules and read-only `.agents/` & `.git/hooks` bind masks.
  - *Windows (`win_appcontainer.rs`):* Zero-capability `ZeroNetAppContainer` SID (`interlinked.sandbox.<repo-hash>`, omitting `internetClient` `S-1-15-3-1`) + Job Object kill-on-close, explicitly granting DACL/handle inheritance for `\\.\NUL` redirection and resolving `.cmd`/`.bat` tool shims via `cmd.exe /d /s /c` inside workspace-jailed ACLs.
  - *macOS:* Seatbelt `(deny network-outbound)` (or `(allow network-outbound (remote ip "localhost:*"))` in `LoopbackOnly`) + control-plane write deny.
  - *POSIX AST `command_guard.rs`:* Direct `argv` execution (no `sh -c` unless tokenized); splits unquoted `;`, `|`, `&`, `` ` ``, `$(`, `<(`, `>(`; enforces Unicode BiDi/homograph bans and per-binary flag guards blocking `git -c` (`core.sshCommand`, `core.fsmonitor`), `--upload-pack`, `--receive-pack`, `--config-env`, `ext::` remotes, and `CVE-2026-49959` argument-smuggling vectors.

### 2.5 Headless Protocol Spine (`interlinked lsp` & `interlinked acp-proxy`)

- **`interlinked lsp` (stdio JSON-RPC 2.0):** Handles `initialize`, `textDocument/didOpen`, `textDocument/didChange` (Horizon-1 `live_sec_analyzer` + `< 200 us` incremental `stria-syntax` re-lex), `textDocument/didSave` (Horizon-2 `SectionScrutiny`), `textDocument/hover` (`< 1 ms` `cortex.bin` lookup rendering `SymbolId` `ShadowCapsule`s, SZZ fault history, hotspot score, active `PrimitiveCode`s, and `specializations.json` `causalWhy`), and `textDocument/publishDiagnostics` (forgotten co-change twin warnings & peer `SemanticIntentLease` collision badges).
- **`interlinked acp-proxy -- <agent-cmd>` (line-delimited stdio JSON-RPC 2.0):** Transparently wraps any Agent Client Protocol subprocess (`session/new` injects `interlinked mcp`; `session/prompt` prepends Top-2 LinUCB-ranked JIT cards or `Diverge` scaffolds; `session/request_permission` mechanically vetoes `AwaitingGreen`/`RefactorPure`/`AgentGrant` violations; child process executes inside `interlinked-sandbox`).

| Spine Endpoint | Transport & Framing | Intercepted / Served JSON-RPC 2.0 Methods | Latency & Security SLA |
| :--- | :--- | :--- | :--- |
| **`interlinked daemon`** | `\\.\pipe\interlinked` (Win) / `$XDG_RUNTIME_DIR/interlinked.sock` (Unix) | `workspace/mount`, `cortex/query_symbol`, `stria/claim_lease`, `stria/submit_ast_patch`, `collab/append` | `< 1 ms` `mmap` dispatch; peer UID / Windows ACL pipe owner check. |
| **`interlinked lsp`** | `stdio` (`Content-Length` framed JSON-RPC 2.0) | `initialize`, `textDocument/{didOpen,didChange,didSave,hover}`, `textDocument/publishDiagnostics` | `< 300 us` Horizon-1 on `didChange`; `< 2 ms` Horizon-2 on `didSave`. |
| **`interlinked acp-proxy`** | `stdio` (newline-delimited JSON-RPC 2.0) | `session/new`, `session/prompt`, `session/request_permission`, `session/cancel` | Enforces `NetworkMode`, `SessionTypestate`, & `Top-2` JIT injection on child agent. |

#### Formal Cybernetic Invariants (EARS)
- **`CYB-01`:** **WHEN** two peers merge `refs/notes/interlinked/peers/*` in arbitrary order, **THE SYSTEM SHALL** compute bit-identical `i128` `(A, b)` bandit matrices in `cortex.bin`.
- **`CYB-02`:** **WHILE** `SessionTypestate` is `AwaitingGreen` or `RefactorPure`, **IF** a tool attempts to modify any path or assertion digest pinned under `test_globs`, **THEN THE SYSTEM SHALL** veto the write before filesystem mutation.
- **`CYB-03`:** **WHEN** a Stage-2 `.ast` gate candidate produces `> 0` false positives during counterfactual historical replay of clean commits, **THE SYSTEM SHALL** block graduation to Stage 3.
- **`CYB-04`:** **WHILE** `NetworkMode::None` is active on Linux, **IF** a child process invokes `socket(AF_INET*)`, `io_uring_setup`, or `clone3`, **THEN THE SYSTEM SHALL** deny the syscall in kernel space via `seccomp-bpf` (`EACCES`).
- **`CYB-05`:** **WHEN** `PreToolUse` injects reflexive guidance, **THE SYSTEM SHALL** emit at most `2` JIT micro-cards (`<= 45` BPE-estimated tokens each) subject to an `8`-turn per-card cooldown unless its paired `PostToolUse` gate just failed.

---

## 3. Subsystem II — `Stria` Symbiotic Concrete-Syntax & Mesh VCS

### 3.1 Option A Pure-Rust Red/Green CST, 128-Bit `SymbolId` & FastCDC CAS

`stria-syntax` decomposes source files across Rust, TypeScript, JavaScript, Python, Go, C/C++, Zig, SQL, and Blood in `< 1 ms/MB` into immutable content-addressed **Green** trees wrapped by ephemeral parent-pointer **Red** cursors, falling back to 2-stage normalized Gear-table **FastCDC** (`min = 4,096 B`, `avg = 16,384 B`, `max = 65,536 B`) for prose and multi-GB binaries:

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

- **Byte-Exact Bijection & 3-Pass Move Reconciler:** `reconstruct(&parse_source(bytes)) == bytes` holds unconditionally for valid and mid-keystroke syntax-error buffers alike. Across edits, `SymbolId` continuity resolves via: (Pass 1) exact `(ParentScope, Ident)`, (Pass 2) exact `$SELF` De Bruijn `BodyHash` (100% immune to function renames and file moves), and (Pass 3) Jaccard similarity `>= 0.75` over `(ParentScope, ContractHash, OutgoingCallSet)`. Optional `wasm32-wasip1` or LSP enrichers attach type-resolved call edges asynchronously without altering canonical CST hashes.

### 3.2 Dual-Mode Storage (`.git/stria` & `.stria`), 5 Nouns & OS CoW Projection

Stria eliminates the Git staging index, stashes, detached `HEAD`, rebase deadlocks, and `<<<<<<<` conflict markers in favor of **5 Nouns** (**Timeline**, **Striations**, **Milestones**, **Shadows**, **Forks**) driven via `stria <verb>` (or `interlinked stria <verb>`): `init [--native]`, `status`, `layer <new|on|off|solo|mix|list>`, `unbraid`, `rewind <--green|duration>`, `test --forks`, `shadows <sym>`, `save <msg>`, `sync`, `detach-git`, and `attach-git`.

- **Lossless `.git/stria` Bijective GitHub Bridge (`stria-git`):**
  - `stria save` / `stria sync` materializes canonical `(SymbolNode + ProjectTriviaSidecar)` bytes into Git `blob`, `tree`, and `commit` objects, updates `.git/index` v2 and `refs/heads/<layer>`, records `Digest32 <-> GitOid` pairs in `.git/stria/bridge.map`, and writes native CST manifests, `ShadowCapsule`s, and gate receipts to `refs/notes/stria/peers/<peer-id>` (passing `git fsck --full` with zero warnings).
  - External `git commit` or `git pull` mutations not in `bridge.map` are detected in `< 2 ms`, decompressed via pure-Rust RFC 1950/1951 DEFLATE packfile readers, parsed into `SymbolNode`s, and appended to `timeline/`.
- **Compiler-Cache-Safe OS Copy-on-Write Layer Projection (`stria-fs`):**
  - Toggling striations (`layer on|off|solo`) touches **only** files whose active composed `SymbolNode` set changed, using macOS APFS `clonefile(2)`, Linux Btrfs/XFS `ioctl(FICLONE)`, and Windows NTFS hardlink-staged atomic `ReplaceFileW` (or optional `ProjFS` virtualized working trees for 100k+ file mega-repos), followed by the 4-step ALICE crash-consistency barrier (`write_all -> sync_all -> rename -> parent_dir.sync_all`).
  - File `mtime` is stamped deterministically from `SipHash24(FileSymbolManifestHash)` so toggling a layer off and back on preserves `cargo` (`target/`) and `.next/` incremental build caches without spurious recompilation.

### 3.3 `unbraid`, Contract-Cone Drift, Superposition Forks & `ShadowCapsule`s (`stria-graph`)

1. **Commutative Striation Algebra:** Relocating a `SymbolId` across files (`Location + TriviaSidecar` delta) commutes conflict-free with a concurrent striation modifying that `SymbolId`'s `BodyHash`.
2. **Call-DAG Atomic Unbraiding (`stria unbraid`):** Computes weakly connected components over dirty `SymbolId` nodes weighted by `outgoing_calls` and type-reference edges, automatically partitioning tangled working edits into minimal, independently compiling stacked striations ready for 4-slice PR review.
3. **Contract-Cone Semantic Drift Trap:** Whenever Striation `A` mutates `ContractHash(S)` while concurrent Striation `B` (or a mesh peer's shadow stream) adds or modifies a caller `C` referencing `S`, Stria raises `SemanticWarning::ContractDrift { symbol: S, caller: C }` immediately—catching non-compiling semantic merges that have zero line overlap.
4. **Compilable Superposition Forks (`stria test --forks`):** Concurrent conflicting mutations to the same `SymbolId` body never emit syntax-breaking `<<<<<<<` text markers. Stria stores both `BodyHash` branches as a `SuperpositionFork(SymbolId, [VariantId; 2])` and runs test matrices across all fork combinations concurrently via isolated CoW layer projections (or language-level `#[cfg(stria_fork = "...")]` / dispatch shims), reporting per-variant pass/fail latency receipts.
5. **Sub-Millisecond Causal Rewind & Negative-Space `ShadowCapsule`s (`stria rewind --green`):** Intersects failing test call cones with the microsecond `timeline/` oplog to restore the last passing state in `O(1)`, binding the discarded AST delta, error code, and hypothesis note as an immutable `ShadowCapsule` on the offending `SymbolId`.

### 3.4 Stria Mesh & RAID-6 LSM Durable Engine (`stria-mesh`, `stria-cas`)

Porting decoupled zero-dep primitives from `xcr-core` and `xcr-protocol` upgrades Stria into a living, zero-hosting-fee P2P swarm:

- **Zero-Fee 3-Tier Connectivity Ladder:**
  - *Tier 1 — LAN (`< 1 ms`):* Authenticated UDP multicast peer discovery (`239.255.73.76` / IPv6 site-local) keyed by salted `BLAKE3("stria-repo-id" || genesis_oid)`.
  - *Tier 2 — Direct WAN QUIC (`1-RTT`, 85–90% of NATs):* Public endpoint discovery via Cloudflare's free anycast STUN (`stun.cloudflare.com:3478`) + BitTorrent Mainline DHT (BEP-5/BEP-32 `Kademlia` `alpha = 3, K = 20`) protected by `/24` IPv4 and `/56` IPv6 `SubnetBucket` **Eclipse Guards**, executing simultaneous UDP hole-punching into stateless `RetryCookie` + PQ-Hybrid Noise/QUIC `HandshakePacketV4` AEAD sessions (respecting QUIC `3x` anti-amplification & PQC MTU budgets).
  - *Tier 3 — Symmetric NAT & Airgap Fallback:* Self-owned outbound `cloudflared` Quick/Named Tunnels (avoiding Cloudflare Zero Trust's 50-seat centralized Access ceiling and paid TURN relays) + store-and-forward `dtn://` encrypted partition bundles.
- **Priority-Multiplexed `WireFrame` Channels:**

| `ChannelTag` | `ReceivePriority` | Payload Type | Transport Semantics |
| :---: | :---: | :--- | :--- |
| `0x01 IntentLease` | `P0` (Highest) | Signed `SemanticIntentLease { actor, symbols, ttl_s: 90, goal }` | Preempts bulk I/O; routes parallel human/AI workers around active refactors. |
| `0x02 ShadowStream` | `P1` (Real-Time) | Ephemeral delta-CRDT AST keystroke/save overlays | Powers live editor gutter presence & cross-repo typechecks without touching peer working trees. |
| `0x03 SketchSync` | `P1` (Control) | Homomorphic `ops_fp` + 256-ID `siphash24` sketches & RIBLT coded symbols | Reconciles missing AST/CAS/CRDT digests in `1–2 RTT` without Git packfile negotiation. |
| `0x04 BulkCas` | `P2` (Background) | LZ77-compressed FastCDC & verified Merkle checkpoint blocks | Quota-bounded background transfer verified per-chunk by BLAKE3 before disk commit. |

- **RAID-6 ECC WAL & 7-Level LSM Storage (`stria-cas`):** Timeline ops, leases, and CAS index entries commit through an append-only `WalRecord` protected by **RAID-6 Reed-Solomon dual-parity ECC** (`wal_raid6_ecc`, surviving dual NVMe sector bit-rot), paired with a deterministic `LedgerUndoLog`, `O(1)`-RAM Merkle Mountain Ranges, and a RUM-tuned 7-level LSM `DiskStateStore` hardened against symlink/reparse-point traversal.

#### Formal Stria Invariants (EARS)
- **`STR-01`:** **FOR ALL** arbitrary byte slices `src`, **THE SYSTEM SHALL** satisfy `reconstruct(&parse_source(src)) == src` byte-for-byte.
- **`STR-02`:** **WHEN** a `SymbolNode` carries `SymbolCaps::FROZEN_WIRE` or `SymbolCaps::FORBID_UNSAFE`, **IF** an `AgentGrant`-signed patch alters `contract_hash` or introduces an `unsafe` token respectively, **THEN THE SYSTEM SHALL** reject the patch before working-tree projection or mesh gossip.
- **`STR-03`:** **WHEN** `stria save` completes in `.git/stria` mode, **THE SYSTEM SHALL** produce a Git repository state passing `git fsck --full` with `0` dangling or corrupt objects and an unmodified `git status --porcelain`.
- **`STR-04`:** **WHEN** two striations conflict on the same `SymbolId`, **THE SYSTEM SHALL** materialize a `SuperpositionFork` with zero inline `<<<<<<<` markers so all unaffected compilation units and `--forks` test targets remain parseable.
- **`STR-05`:** **WHILE** syncing over Stria Mesh, **THE SYSTEM SHALL** schedule `P0 IntentLease` and `P1 ShadowStream` frames ahead of `P2 BulkCas` frames and enforce `/24` IPv4 and `/56` IPv6 DHT bucket caps against Eclipse attacks.

---

## 4. Subsystem III — First-Party 120 FPS `wgpu` + `egui` Text Editor

`crates/interlinked-forge/src/editor/` provides a native GPU code editor built directly over Ring 1's in-memory `stria-syntax` CST and `interlinked-cortex` `mmap` tables, eliminating LSP JSON serialization tax for first-party intelligence while hosting external language servers seamlessly.

### 4.1 Render Pipeline & 120 Hz Frame Budget (`<= 8.33 ms`)

- **GPU Pipeline:** `wgpu` (DX12 on Windows, Metal on macOS, Vulkan on Linux) driving a single-pass instanced quad/glyph-atlas batcher inside custom-themed `egui` Docking panels, with subpixel-positioned pre-rasterized SDF/grayscale glyph atlases, `AccessKit` OS accessibility trees, and native IME composition.
- **Deterministic Latency Envelopes:** Cold process start to interactive first frame `< 50 ms`; steady-state frame time `<= 8.33 ms` at 120 Hz (`<= 1.0 ms` input + `TextRope` edit + CST re-lex, `<= 1.2 ms` `egui` layout & tessellation, `<= 1.5 ms` `wgpu` submission, **zero per-frame heap allocations** during steady-state cursor blink, smooth scroll, or gutter pulse).

### 4.2 Sum-Tree `TextRope` & `< 200 us` Incremental CST Binding

```rust
#[derive(Clone, Copy, Default)]
pub struct TextSummary {
    pub bytes: u32,
    pub chars: u32,
    pub utf16_cu: u32,        // O(log N) external LSP UTF-16 position mapping
    pub lines: u32,
    pub last_line_bytes: u32,
}

pub struct EditorBuffer {
    pub rope: SumTree<Chunk512B, TextSummary>, // Immutable CoW B-tree rope ( O(1) snapshot clone )
    pub green_root: Arc<GreenNode>,            // Shared zero-copy with stria-syntax
    pub symbol_spans: SumTree<SymbolSpan, ByteSummary>,
    pub active_skin: SkinProfileId,
}
```

- Every keystroke produces an `O(log N)` CoW `TextRope` snapshot, re-lexes only the intersecting `GreenNode` block in **`< 200 us`**, updates `SymbolId` `(ContractHash, BodyHash, TriviaSidecar)` incrementally, appends a coalesced micro-delta to Stria's `timeline/`, runs Horizon-1 `live_sec_analyzer` checks inline, and broadcasts a throttled `P1 ShadowStream` delta to subscribed mesh peers.

### 4.3 Multi-Skin Formatting Lenses & Call-Cone Symbol Virtual Buffers

1. **Zero-Churn Personal Formatting Skins (`SkinProfile`):** Because `stria-syntax` decouples `TriviaSidecar` from `BodyHash` and `ContractHash`, the editor projects canonical AST tokens through the developer's local `SkinProfile` (custom indent width, K&R vs. Allman brace placement, visual column alignment, ligature/notation aliases) and translates edits back into the repository's canonical `TriviaSidecar` on save—eliminating formatting wars and whitespace diff noise permanently.
2. **Call-Cone Symbol Virtual Buffers (`@cone(SymbolId, depth = 1..2)`):** Instead of opening 6 file tabs to trace a cross-module call chain, invoking *Open Call-Cone Buffer* composes a single contiguous editable GPU buffer containing target `fn A` followed inline by its direct cross-file callees and boundary types separated by 1-line virtual file headers. Edits inside any virtual slice mutate the underlying `SymbolId` and project atomically back to its owning file and Stria layer.
3. **Live Shadow Gutter, Cortex Hover Cards, External LSP Mux & Sandboxed PTY:**
   - Gutter renders live peer/agent presence badges (`alice.did` or `worker-02 [AgentGrant: 18m]`) from `P0 IntentLease` and `P1 ShadowStream` channels, graying out symbols locked under `FROZEN_WIRE` or `AwaitingGreen` test pins.
   - Hovering any symbol or diagnostic renders a `< 1 ms` native card combining external LSP type info (`rust-analyzer`, `clangd`, `tsgo`, `pyright` multiplexed over background stdio workers) with `cortex.bin` `ShadowCapsule`s, SZZ revert history, hotspot rank, and `specializations.json` `causalWhy` + `antiDogmaBoundary`.
   - Integrated bottom/split terminal pane spawns interactive shells or build runners wrapped inside `interlinked-sandbox` + `command_guard` with clickable diagnostic span jumps.

#### Formal Editor Invariants (EARS)
- **`EDT-01`:** **WHILE** rendering a steady-state 120 Hz viewport (scroll, cursor movement, or selection), **THE SYSTEM SHALL** perform zero heap allocations on the UI render thread and complete frame submission within `8.33 ms` (p99).
- **`EDT-02`:** **WHEN** a user edits text under a non-default `SkinProfile`, **THE SYSTEM SHALL** preserve the repository's canonical `TriviaSidecar` on unmodified `SymbolId`s so `stria save` produces zero formatting churn outside edited symbols.
- **`EDT-03`:** **WHEN** a keystroke mutates a 100,000-line buffer, **THE SYSTEM SHALL** complete `TextRope` update, dirty `GreenNode` re-lexing, and Horizon-1 security scanning in `< 500 us` total (`< 200 us` CST re-lex).

---

## 5. Subsystem IV — Multi-Project Operations & Living Documentation Command Centre

`crates/interlinked-forge/src/command_centre/` replaces external SaaS issue trackers, stale wikis, and blind line-diff PR pages with a decentralized, \$0-hosting multi-project flight deck stored inside each project's Stria + Cortex Merkle DAG.

### 5.1 `< 1 ms` Multi-Project Left-Rail Switcher & Cross-Project Shadow Radar

- **Instant `mmap` Workspace Rail:** A single Forge instance mounts 15–50+ projects in a persistent left rail (`Vec<WorkspaceHandle>`), holding lightweight `mmap` descriptors to each project's `cortex.bin` and `.stria/graph.idx` (`< 2 MB` resident RAM per background project). Clicking another project swaps active graph pointers and repaints the 120 FPS viewport in **`< 1 ms`** without spawning separate OS processes.
- **Cross-Project Shadow Contract Radar:** Umbrella portfolios declare upstream/downstream symbol dependencies across local or mesh repos. When an edit in `repo_A` (e.g., a wire protocol crate) alters a `PUBLIC_ABI` `ContractHash` on its `LiveShadowStream`, dependent `repo_B` badges light up in the left rail immediately—catching cross-repository breaking changes **before** a commit is even created.

### 5.2 Executable Living Specs (`@symbol` Bindings) & PQ-Signed CRDT Object DAG

- **Executable Living Documentation:** Specs, RFCs, and ADRs stored in `docs/` or Stria `Spec` nodes embed live symbol anchors: `@symbol(crates/interlinked-cortex::bandit::LinUcbBandit)`. Each anchor binds to `(SymbolId, expected_contract_hash: [u8; 32])`. Whenever an edit or incoming checkpoint alters `SymbolId`'s `ContractHash`, the Command Centre flags the exact spec paragraph as `CONTRACT_DRIFT` with an inline semantic signature diff, and `interlinked verify` blocks merge in `team`/`foundry` postures until the spec or contract is reconciled.
- **PQ-Signed Collaborative CRDT DAG (`CollabNode`):** Discussions, issues, ADRs, pinned decisions, `WorkSpec`s, and review attestations replicate via `stria-mesh` and `refs/notes/interlinked/collab/*` (with optional bidirectional GitHub Issue/PR projection in `.git/stria` mode):

```rust
pub struct CollabNode {
    pub node_id: [u8; 32],                  // BLAKE3 canonical content digest
    pub parents: Vec<[u8; 32]>,             // Causal Merkle DAG parent links
    pub hlc: HlcTimestamp,                  // 48-bit physical ms + 16-bit logical counter
    pub author_did: AgileKeyId,             // Root or DeviceDelegation PQ-Hybrid key ID
    pub kind: CollabKind,                   // Discussion | Issue | DecisionPin | Adr | WorkSpec | ReviewVerdict
    pub bound_symbols: Vec<(SymbolId, [u8; 32])>, // (SymbolId, ContractHash at authoring time)
    pub body_cbor_or_toml: Vec<u8>,         // Deterministic canonical payload
    pub signature: HybridSchnorrMlDsa65Sig, // Verified offline before CRDT DAG insertion
}
```

Concurrent edits merge deterministically by causal DAG topological sort with `(hlc, node_id)` total-order tie-breaking (`I`-confluent semilattice; zero central Postgres server).

### 5.3 DAW-Like Striation Mixer, USL/Hotspot Heatmaps & Causal Review Capsules

1. **DAW-Like Striation Mixer:** Visual horizontal track mixer where each active Striation (`feat/pqc-handshake`, `refactor/rope-cursor`, `agent/worker-03`) has `On`, `Mute`, `Solo`, `Unbraid`, and `Test Forks` toggles, live Contract-Cone collision wires, and `mtime`-safe working-tree projection in one click.
2. **Telemetry & Coupling Overlays:** Live interactive heatmaps rendering Hotspot Debt (`score = churn_commits * (1.0 + 1.5 * bugfix_commits) * ln(1 + branch_tokens)` scanned in `< 15 ms`), Gunther USL `beta_hat` module coupling cut-lines (`beta_hat <= 0.22` green parallel-safe shards vs. red serialization bottlenecks), and 26-family `PrimitiveSet` coverage gaps.
3. **4-Part Causal Review Capsules:** Replaces raw chronological file diffs with one cryptographically linked review card:
   `[1. WorkSpec (<=150 tok)] -> [2. Pinned Discussion Decision & ADR] -> [3. Semantic AST Diff (Trivia-free)] -> [4. Deterministic Gate, SectionScrutiny & Bisimulation Proof Receipt]`.

#### Formal Command-Centre Invariants (EARS)
- **`OPS-01`:** **WHEN** a user switches active projects in the multi-project rail, **THE SYSTEM SHALL** swap active `mmap` workspace views and render the target project within `1 ms` CPU dispatch time.
- **`OPS-02`:** **WHEN** any `SymbolId` referenced by an `@symbol(...)` binding undergoes a `ContractHash` mutation, **THE SYSTEM SHALL** transition the referencing Living Spec block to `CONTRACT_DRIFT` immediately and fail `interlinked verify` in `team` and `foundry` postures until acknowledged or updated.
- **`OPS-03`:** **IF** an incoming `CollabNode` fails offline `HybridSchnorr25519MlDsa65` signature verification against the repository's authorized `IdentityNode` / contributor graph, **THEN THE SYSTEM SHALL** drop the frame before CRDT insertion.

---

## 6. Subsystem V — Agent Chat Portal, Compute Broker & Post-Quantum Sovereign Identity

### 6.1 Architect Chat, `Diverge -> Converge` Canvas & Zero-History Scoped Workers

`crates/interlinked-forge/src/portal/` eliminates append-only quadratic chat token burn by physically splitting planning from execution in the UI and wire protocol:

1. **Pass 1 — Architect Thread & `Diverge -> Converge` Ideation Canvas (Tier-A Frontier Reasoning):**
   - Operates over the ~250-token workspace map, `cortex.bin` architectural summaries, and surgical symbol signatures (never full-file dumps).
   - On greenfield or architectural prompts, activates a **`Diverge` Lease** rendering `>= 3` side-by-side structural candidate cards (including at least one orthogonal `Family 0x0E` bisociative blend) with trade-off metrics. Selecting a candidate transitions to **`Converge`** and emits a signed **`WorkSpec` (`<= 150` tokens)**: `(work_id, target_symbols: Vec<SymbolId>, shard_ids, contract_invariants, verify_cmd, max_budget_tokens)`.
2. **Pass 2 — Zero-History Scoped Worker Swimlanes (Tier-B High-Throughput Parallel Models):**
   - Each worker spawns with **zero conversational transcript**, receiving strictly `(Target SymbolNode AST + Direct Callee Signatures + Mounted Module Shard + Pinned CollabNode Decisions + WorkSpec)` plus inline `// AGENT:` anchor directives and typed `todo!()` holes.
   - Workers interact **exclusively** over the Zero-UI local binary/MCP socket (`get_shard`, `query_symbol_contract`, `claim_symbol_lease`, `submit_ast_patch`); full-file text overwrites and line-counted unified diffs are rejected at the protocol boundary.
   - **Human-in-the-Loop Controls:** Worker swimlanes stream live AST diffs per `SymbolId`, surface non-blocking **`[ASSUMPTION]`** clarification pills (allowing humans to steer an assumption mid-flight without halting sibling workers), and provide 1-click **`Solo Layer`**, **`Rewind --green`**, and **`Approve Causal Capsule`** actions.

```rust
pub struct WorkSpec {
    pub work_id: [u8; 16],
    pub target_striation: [u8; 32],
    pub target_symbols: Vec<(SymbolId, [u8; 32])>, // (SymbolId, expected pre-edit ContractHash)
    pub mounted_shards: Vec<u64>,                  // Lazy shard IDs (<= 500 tok each)
    pub pinned_decisions: Vec<[u8; 32]>,           // CollabNode DecisionPin digests
    pub required_primitives: PrimitiveSet,
    pub verify_argv: Vec<String>,                  // Direct argv run inside NetworkMode::LoopbackOnly
    pub max_output_tokens: u32,
}

pub struct AstPatchSubmission {
    pub work_id: [u8; 16],
    pub symbol_id: SymbolId,
    pub base_body_hash: [u8; 32],                  // CAS compare-and-swap precondition
    pub new_symbol_source: String,                 // Parsed & validated by stria-syntax + Stage-3 .ast gates
    pub assumptions: Vec<String>,                  // Rendered as non-blocking [ASSUMPTION] UI pills
    pub grant_id: [u8; 16],
    pub agent_sig: HybridSchnorrMlDsa65Sig,        // Signed by ephemeral AgentGrant private key
}
```

### 6.2 Post-Quantum Sovereign Identity, `AgentGrant`, 3-of-5 Shamir & `OpenPubkey`

`interlinked-crypto`, `interlinked-identity`, and `interlinked-mesh-auth` implement `"Post-Quantum Crypto Core, Frontier OAuth Ergonomics"` with zero central user database and zero stored passwords:

```rust
pub struct AgilePeerIdentity {
    pub did: [u8; 64],                         // W3C did:key / did:il multicodec PQ-Hybrid fingerprint
    pub sign_pub: HybridSchnorr25519MlDsa65Pk, // Ed25519/Schnorr25519 + FIPS 204 ML-DSA-65 dual signature
    pub kem_pub: HybridX25519MlKem768Pk,       // X25519 + FIPS 203 ML-KEM-768/1024 HKDF dual-PRF combiner
    pub cold_root_anchor: SlhDsa256sPk,        // FIPS 205 stateless hash-based cold revocation anchor
}

pub struct AgentGrant {
    pub grant_id: [u8; 16],
    pub issuer_device_key: [u8; 32],           // Hardware-bound DeviceDelegation fingerprint
    pub agent_ephemeral_pk: HybridSchnorr25519MlDsa65Pk,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,                    // Hard ceiling: TTL <= 30 minutes (1,800,000 ms)
    pub allowed_striation: [u8; 32],
    pub allowed_shards: Vec<u64>,
    pub allowed_symbols: Vec<SymbolId>,        // Empty = shard-scoped; non-empty = exact SymbolId pin
    pub denied_caps: SymbolCaps,               // Always includes FROZEN_WIRE; gates/*.ast always read-only
    pub device_sig: HybridSchnorrMlDsa65Sig,
}
```

- **3-Tier Capability Chain:** Genesis `IdentityNode` (`AgilePeerIdentity`) -> per-machine hardware-sealed **`DeviceDelegation`** (Windows TPM 2.0 / CNG + DPAPI, macOS Secure Enclave, Linux Kernel Keyring; individually revocable without root rotation) -> short-lived **20–30 min `AgentGrant`** signing every `submit_ast_patch` call.
- **Zero-Server 3-of-5 Shamir Key Recovery:** Root recovery seed splits into `5` threshold shares (`k = 3` required), reconstructed strictly inside `mlock`/`VirtualLock`-pinned `ZeroizeOnDrop` RAM:
  - *Share 1:* Local OS TPM 2.0 / DPAPI hardware slot.
  - *Share 2:* Mobile Passkey via WebAuthn `prf` deterministic extension.
  - *Share 3:* Trusted personal/teammate LAN peer sealed under `HybridX25519MlKem768` + `ChaCha20-Poly1305` (256-bit key).
  - *Shares 4 & 5:* Encrypted Stria CAS blocks replicated across the Swarm DHT, double-wrapped under `Argon2id(mem = 64 MiB, t = 3, p = 4, ikm = RecoveryPIN || OIDC_iss || OIDC_sub)` + 256-bit AEAD.
- **Serverless `OpenPubkey` OIDC Binding (`interlinked-mesh-auth`):** Ephemeral `127.0.0.1:0` RFC 8252 OAuth 2.1 `S256` PKCE listener against Google, Apple, Microsoft, GitHub, OpenAI, or Anthropic embeds `nonce = SHA3_256(device_pq_pubkey || alg || random_salt)` into the provider's signed `id_token`. Peers verify the JWT against cached provider JWKS keys **100% offline**, keyed strictly off immutable `(iss, sub)` and published on public swarms only as a salted BLAKE3 `subject_commitment` (`OidcPkAttestation`).

### 6.3 Local Compute Broker (`interlinked-broker`) & Web/Mobile Bridge (`interlinked bridge`)

- **Unified `ComputeProvider` Trait & 5-Hour Quota Failover:**
  - All OAuth bearer/refresh tokens and API keys are sealed locally via OS DPAPI/Keyring and **never** enter Stria CAS, Git notes, or P2P gossip.
  - Abstracts three interchangeable execution backends behind one `ComputeProvider` trait so third-party subscription OAuth scope changes never strand users: (1) Direct OAuth 2.1 PKCE / ADC / BYOK HTTPS providers, (2) Local ACP / CLI subprocess harnesses (Claude Code, Gemini CLI, Codex CLI, OpenCode), and (3) Local `interlinked-brain` SLM sidecar.
  - Tracks rolling 5-hour rate-limit headers (`x-ratelimit-remaining-*`, `retry-after`) to route and automatically fail over across **Tier A** (Frontier Architect & Horizon-2 review), **Tier B** (High-throughput parallel `WorkSpec` workers), and **Tier C** (0-token local Rust gates, Stria `unbraid`, and `LinUCB` routing).

```rust
pub enum ComputeTier {
    TierAArchitect, // High-reasoning frontier models: Diverge/Converge, WorkSpec, SectionScrutiny escalation
    TierBWorker,    // High-throughput zero-history symbol synthesis & hole-filling
    TierCLocalRust, // 0-token deterministic execution (Stage-3 .ast gates, stria unbraid, LinUCB, SLM sidecar)
}

pub struct QuotaWindowState {
    pub remaining_requests: Option<u32>,
    pub remaining_tokens: Option<u64>,
    pub reset_epoch_ms: u64, // Rolling 5-hour subscription or per-minute token bucket reset timestamp
}

pub trait ComputeProvider: Send + Sync {
    fn provider_id(&self) -> &'static str;
    fn supported_tiers(&self) -> &[ComputeTier];
    fn quota_state(&self) -> QuotaWindowState;
    fn dispatch_turn(&self, req: &ScopedModelRequest) -> Result<ScopedModelResponse, BrokerError>;
}
```

- **Zero-Dep Cloud-to-Machine Portal Bridge (`interlinked bridge init | run`):**
  - Built directly into Ring 1's pure-Rust 32-worker Streamable HTTP `/mcp` server bound strictly to `127.0.0.1:8787` (zero `axum`/`tokio` dependency bloat; zero deprecated SSE transport).
  - Auto-bootstraps `cloudflared` into the user's local app-data binary cache, provisions either a free Named Cloudflare Tunnel (`CNAME` on user domain) or `--quick` `*.trycloudflare.com` ephemeral tunnel, and prints a 1-screen connection card for **Google Gemini Web & Mobile (`@` Custom MCP Connectors)** and remote agents.
  - Serves embedded single-user OAuth 2.0 endpoints (`GET /.well-known/oauth-authorization-server`, local-PIN-gated `GET /authorize`, `POST /token` issuing 256-bit constant-time-verified Bearer tokens) with **Pin-on-First-Success** redirect-URI locking (accepting `https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-*` on the first PIN-approved handshake and permanently pinning that exact callback URI thereafter).
  - Enforces `std::fs::canonicalize` workspace root-jail confinement and annotates tools cleanly into `readOnlyHint: true` (`get_shard`, `query_symbol_contract`, `stria_status`, `hotspots`) vs. `destructiveHint: true` (`submit_ast_patch`, `sandbox_exec`) for 1-click mobile approval.

#### Formal Identity & Broker Invariants (EARS)
- **`IDB-01`:** **IF** an `submit_ast_patch` request lacks a valid `AgentGrant` signature, has `now_ms > expires_at_ms`, exceeds `TTL > 30 min`, or targets a `SymbolId` outside `allowed_shards`/`allowed_symbols` or inside `gates/*.ast`, **THEN THE SYSTEM SHALL** reject the mutation cryptographically before touching disk.
- **`IDB-02`:** **THE SYSTEM SHALL NEVER** serialize, log, or gossip `interlinked-broker` OAuth bearer tokens, refresh tokens, or BYOK credentials into Stria CAS, `refs/notes/*`, or `stria-mesh` frames.
- **`IDB-03`:** **WHEN** reconstructing a root key via 3-of-5 Shamir interpolation, **THE SYSTEM SHALL** lock reconstruction buffers in non-swappable RAM and overwrite all intermediate scalars via `volatile` zeroization on scope exit.
- **`IDB-04`:** **WHEN** `interlinked bridge` completes its initial PIN-approved OAuth 2.0 handshake, **THE SYSTEM SHALL** pin the exact `redirect_uri` and reject any subsequent `/authorize` request presenting a divergent callback URI or disallowed `Origin` header.

---

## 7. Verification Oracles & Phased Execution Roadmap (`Phase 0` – `Phase 6`)

### 7.1 Formal & Empirical Verification Matrix (`SP-01`..`SP-06`)

Every subsystem is gated by two verification tiers: (1) workspace-wide zero-dep CI (`cargo test --workspace --locked`, `cargo clippy --workspace --all-targets -- -D warnings`, `interlinked validate-kit --target .`, `interlinked sync --self --check`, `interlinked guard`, `interlinked verify`), and (2) an isolated dev-only `formal-ci` verification harness (excluded from Ring-1 `Cargo.lock`) running **Stateright**, **Kani**, and **Alloy** alongside 3-arm (`bare` / `init-auto` / `interlinked`) adversarial Witness Failure suites (`interlinked eval --adversarial`):

| Spec ID | Subsystem Scope | Formal Proof / Model-Checking Oracle (`formal-ci`) | Runtime / Empirical CI Gate |
| :---: | :--- | :--- | :--- |
| **`SP-01`** | Engine Consolidation, Postures & Typestates | **Alloy** relational check over `SessionTypestate` & 4-posture file-visibility invariants (`stealth` = 0 tracked files). | `validate-kit --target .` + `sync --self --check` (`< 10 ms`, `0` `.py` files). |
| **`SP-02`** | Cross-OS Sandbox HAL & `NetworkMode` | **Kani** bit-precise verification of Linux cBPF `sock_filter` bytecode (`AF_INET*`, `io_uring*`, `clone3` rejection). | Live 3-OS escape test suite (`None` vs. `LoopbackOnly`, Windows `NUL`/`.cmd`). |
| **`SP-03`** | Structural POSIX AST `command_guard` | **Kani** panic-freedom & metacharacter split completeness over arbitrary byte inputs + `CVE-2026-49959` corpus. | Adversarial shell/Unicode BiDi/git-flag smuggling fuzz corpus (`0` bypasses). |
| **`SP-04`** | Latent Primitives v1.4, Specializations v1.2 & Quotient | **Alloy** DAG acyclicity, `PrimitiveSet` bit-index uniqueness (`0..255`), and Stage-3 `.ast` termination proof. | `quotient --audit` (`< 50 ms`) + `validate-pack --empirical` Witness Failure lift. |
| **`SP-05`** | `cortex.bin` (`b"ILCX"`), `i128` Bandit & SZZ Replay | **Stateright** multi-peer out-of-order network partition/merge check proving exact `i128` `(A, b)` commutativity. | `cortex replay` benchmark proving positive Prequential Lift & `< 1 ms` `mmap` query. |
| **`SP-06`** | Stria CST/Mesh, PQ `AgilePeerIdentity` & Forge Shell | **Kani** CST `reconstruct(parse(x)) == x`, FIPS 203 implicit-rejection constant-time dual-PRF, Shamir zeroization; **Stateright** RIBLT/sketch convergence. | `git fsck --full` `.git/stria` parity, `--forks` superposition build, `<= 8.33 ms` 120 Hz frame benchmark. |

### 7.2 Dependency-Ordered Execution Roadmap (`Phase 0` through `Phase 6`)

| Phase | Target Crates & Paths | Normative Deliverables | Deterministic Exit Gate |
| :---: | :--- | :--- | :--- |
| **`Phase 0`** (*Spec & Conflict Lock*) | `docs/SPECIFICATION.md`, `formal-ci/` (`SP-01..SP-06`) | Lock all 5 Normative Decisions (`ND-01..ND-05`) and 8 baseline conflict guards: zero `.py` files, `templates/core/.agents/skills/` path lock, preserve `v21.3.0`'s 37 domains & 18 stacks (`blood`, `kernel`, `compiler`, creative/VMM), `i128` fixed-point bandit math, single `.agents/interlinked.toml`, and `unsafe` quarantine to `interlinked-sandbox` + `stria-fs`. | `interlinked validate-kit --target .`, `interlinked verify`, and `interlinked guard` exit `0`. |
| **`Phase 1`** (*Primitives DAG, Quotient & Seams*) | `templates/primitives.json` (v1.4), `templates/specializations.json` (v1.2), `crates/interlinked-{core,jit,gates,cortex}` | Seed 26-family (`0x01..0x1A`, ~225-node) `primitives.json` v1.4 & 12-pillar `specializations.json` v1.2; land `token_budget.rs`, `quotient.rs` (`interlinked quotient`), `hotspot_scanner.rs` (`< 15 ms`), `refactor_bisimulation.rs` (`RefactorPure`), `stale_epoch_and_domain_cards.rs`, and 4-cell Anti-Vibe-Coding framing gate. | `quotient --audit` exits `0` in `< 50 ms`; `sync --self --check` & `validate-pack` pass with `0` budget regressions. |
| **`Phase 2`** (*Sandbox, PQC Horizon-1/2 & WASM*) | `crates/interlinked-{sandbox,policy,gates,cortex}` | Land `NetworkMode::{None,LoopbackOnly}`, Linux cBPF `io_uring`/`clone3` block, Windows `ZeroNetAppContainer` `NUL`/`.cmd` handling, POSIX AST `command_guard` (`CVE-2026-49959`), full `SessionTypestate` + `Diverge -> Converge` + USL `beta <= 0.22` gate, Horizon-1 `live_sec_analyzer` (`0x19` PQC), Horizon-2 6-axis `SectionScrutiny` (`0x1A`) + `interlinked cbom`, and Ring-B `wasm32-wasip1` (`~180 KB`) build. | 3-OS kernel sandbox escape suite + PQC/TOCTOU/parser-differential fixtures + `cargo build --target wasm32-wasip1 --release` pass. |
| **`Phase 3`** (*Stria Local VCS, Cortex & Protocol Spine*) | `crates/stria-{cas,syntax,graph,fs,git}`, `crates/interlinked-{cortex,mcp,cli}` | Land Option A Red/Green `stria-syntax` (`SymbolId(u128)`), FastCDC `stria-cas`, `stria-graph` (`layer`, `unbraid`, Contract-Cone, `SuperpositionFork`, `rewind --green`, `ShadowCapsule`), `stria-fs` CoW/`mtime` projection (APFS/Linux/NTFS), `stria-git` RFC 1951 packfiles + `bridge.map`, 5-table `cortex.bin` (`b"ILCX"`) + `i128` `LinUCB` + SZZ `cortex replay` + 4-stage `.ast` graduation, multiplexed `interlinked daemon`, `interlinked lsp`, and `interlinked acp-proxy`. | Round-trip `stria save <-> git fsck --full` parity, Stateright `i128` commutativity proof, positive Prequential Lift on self-history, and stdio `lsp`/`acp-proxy` framing tests pass. |
| **`Phase 4`** (*Stria Mesh & PQ Sovereign Identity*) | `crates/stria-mesh`, `crates/interlinked-{crypto,identity,mesh-auth}` | Port decoupled `xcr` primitives: RAID-6 ECC WAL + 7-level LSM in `stria-cas`; 3-tier `stria-mesh` (LAN multicast -> `stun.cloudflare.com:3478` + Eclipse-guarded Mainline DHT QUIC hole-punch -> `cloudflared`/`dtn://`), `WireFrame` P0 `SemanticIntentLease` & P1 `LiveShadowStream`, 1–2 RTT RIBLT/`GossipSketchTracker`; PQ-Hybrid `AgilePeerIdentity`, hardware `DeviceDelegation`, 20–30 min `AgentGrant` AST patch signing, 3-of-5 Shamir recovery, and offline `OpenPubkey` OIDC binding. | Multi-node simulated NAT/partition mesh convergence in `<= 2 RTT`, Kani PQC dual-PRF & Shamir zeroization proofs, and forged/expired `AgentGrant` rejection tests pass (`0` impact on `xcr-credits`). |
| **`Phase 5`** (*Compute Broker, Web Bridge & Living CRDTs*) | `crates/interlinked-{broker,mcp}`, `crates/stria-graph` | Land DPAPI/Keyring `ComputeProvider` broker (OAuth 2.1 PKCE / BYOK / ACP CLI harnesses / `interlinked-brain` sidecar + 5h quota-header failover), zero-dep `interlinked bridge` (`127.0.0.1:8787` Streamable HTTP `/mcp` + `cloudflared` + PIN-on-First-Success OAuth 2.0 for Gemini Web/Mobile), `@symbol(...)` Living-Spec `CONTRACT_DRIFT` verifier, and PQ-signed `CollabNode` CRDT DAG. | 5h quota-failover simulation, Pin-on-First-Success OAuth callback lock test, and `@symbol` `ContractHash` drift gate tests pass with `0` external crates in Ring 1. |
| **`Phase 6`** (*120 FPS `wgpu` + `egui` Sovereign Forge*) | `crates/interlinked-forge` (`--features forge-ui`) | Land Ring-2 native 120 FPS 4-in-1 Desktop Workstation linking Ring 1 in-process: Sum-Tree `TextRope` + `< 200 us` incremental CST Editor with Multi-Skin lenses & `@cone` Symbol Virtual Buffers; `< 1 ms` 15–50+ project `mmap` Left-Rail Command Centre, Cross-Project Shadow Radar & DAW Striation Mixer; Architect `Diverge -> Converge` Canvas, Zero-History Worker Swimlanes (`[ASSUMPTION]` pills), and 4-Part Causal Review Capsules. | Automated GPU frame-time harness proves `<= 8.33 ms` p99 (120 Hz) with `0` steady-state render allocations, `< 50 ms` cold start, and `< 1 ms` 50-project `mmap` rail switching across Windows, macOS, and Linux. |
