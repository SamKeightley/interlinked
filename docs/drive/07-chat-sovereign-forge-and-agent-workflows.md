# Notebook Conversation 1 — Streamlining Agent Workflows & The Sovereign Forge

- **Source Conversation:** [Streamlining Agent Workflows](https://gemini.google.com/app/b78157846c722449) (7 Turns, 2026-12-29)
- **Notebook Container:** `Interlinked` Gemini Notebook (`d83b5169-3432-441a-9ca9-4373f2383068`)
- **Primary Repository:** [SamKeightley/interlinked](https://github.com/SamKeightley/interlinked)
- **Companion Workspace Specifications:** [00-workspace-overview-and-roadmap.md](./00-workspace-overview-and-roadmap.md) | [01-interlinked-v22-architecture.md](./01-interlinked-v22-architecture.md) | [01-git-native-shared-cortex-architecture.md](./01-git-native-shared-cortex-architecture.md) | [03-stria-vcs-specification.md](./03-stria-vcs-specification.md) | [05-neogit-mesh-native-vcs-notes.md](./05-neogit-mesh-native-vcs-notes.md) | [06-site-implementation-plan.md](./06-site-implementation-plan.md) | [08-chat-deployment-postures-and-local-bridge.md](./08-chat-deployment-postures-and-local-bridge.md) | [09-chat-specializations-and-stria-mesh-deep-dives.md](./09-chat-specializations-and-stria-mesh-deep-dives.md)

---

## 1. Executive Summary & 7-Turn Architectural Trajectory

Conversation 1 (`Streamlining Agent Workflows`) captures the foundational systems progression from eliminating quadratic conversational token waste to unifying the entire developer toolchain into a **decentralized, zero-hosting-fee, 4-in-1 Local-First Sovereign Forge & Agentic Workstation** compiled into a single native Rust executable.

| Turn | Core Problem / Prompt Pivot | Architectural Mechanism Introduced | Quantitative Budget / Invariant |
| :--- | :--- | :--- | :--- |
| **Turn 1** | Append-only chat pays a quadratic communication tax, double-spends discovery tokens, and suffers context rot as repos scale. | **Stateful Context Architecture:** AST/LSP symbol retrieval, Two-Pass Execution Split (`Architect` -> `Scoped Worker`), inline `// AGENT:` directives, typed `todo!()` hole-filling, and deterministic output wrappers. | `~150`-token `Work Spec`; `0` chat history tokens passed to workers; `8,000` -> `80` token compiler diagnostics; `O(\|delta\|)` AST patch output. |
| **Turn 2** | Static external skill packs fail to capture repo-specific ground truth; naive repo-wide rule files bloat with project age. | **Repo-as-a-Living-Skill:** Commit-driven skill distillation bound to branch-aware version graphs (`Stria`), constrained by hierarchical crate/module scoping, gate graduation, and AST staleness pruning. | `O(1)` active prompt footprint relative to total repository LOC; branch-isolated experimental invariants. |
| **Turn 3** | Translating theoretical Cortex + Distillation + Gate Graduation into an Agentic Build & Context System (`il-*` / `interlinked`). | **Hierarchical Lazy Shards & 4-Stage Graduation:** `.interlinked/cortex.toml` + `.interlinked/shards/*.toml` anchored to BLAKE3 AST symbol hashes (`STALE_SYMBOL` quarantine), friction-only `il-distill`, Counterfactual Historical Replay in `il-gate`, and `mmap` workspace-multiplexed IPC daemon. | `~250`-token root manifest; `300–500`-token shard ceiling; `0%` false-positive historical replay gate; `0` prompt tokens post-graduation (`< 1 ms` native check). |
| **Turn 4** | Collapsing fragmented silos (IDE + GitHub + Notion/Docs + Slack/Linear/PRs) into one decentralized multi-project native tool. | **4-in-1 Local-First Sovereign Forge:** 120 FPS native Rust GPU Code Editor (Multi-Skin lenses) + `Stria` Repo Management + Executable Living Specs (`@symbol(...)` drift detection) + Signed CRDT Discussions, Zero-UI Agent Socket, and 4-Part Causal Review Capsules. | `~8.33 ms` (120 FPS) GPU frame budget; `< 50 ms` cold start; `< 1 ms` `mmap` pointer swap across `15–50+` hosted projects; `$0` cloud SaaS fees. |
| **Turn 5** | Serverless P2P connectivity + Big Tech identity (`Google`, `Microsoft`, `Apple`) with zero stored user credentials and zero hosting bills. | **Zero-Fee 3-Tier Connectivity Ladder & `OpenPubkey`:** Bypasses Cloudflare's 50-seat Zero Trust Access ceiling and `$0.05/GB` TURN egress via LAN multicast -> `stun.cloudflare.com:3478` QUIC hole punching -> self-owned `cloudflared` tunnel fallback + offline swarm seeding & 1-RTT RIBLT catch-up. | `0` stored server credentials; `< 1 ms` LAN / `1-RTT` WAN QUIC sync; immutable `(iss, sub)` ACL binding; salted BLAKE3 public identity privacy. |
| **Turn 6** | Decoupling sovereign repo ownership from consumer Frontier Model subscriptions (*"Sign in with ChatGPT / Claude / Google"*). | **"Crypto Core, Frontier Ergonomics" 3-Layer Split:** W3C `did:key` root ownership + network-resident `k`-of-`n` Shamir threshold recovery shards + local-only Frontier OAuth subscription sessions. | Zero vendor lock-in: provider outage, client-ID revocation, or model switch has `0` impact on Stria repository ownership or P2P sync. |
| **Turn 7** | Formal `#![forbid(unsafe_code)]` Rust specification for Sovereign Identity, Threshold Recovery, and Compute Routing. | **4-Crate Security & Compute Core (`il-crypto`, `il-identity`, `il-broker`, `il-mesh-auth`):** `RootKey` -> hardware TPM/DPAPI `DeviceKey` -> 20–30 min `AgentGrant`; 3-of-5 Curve25519 Shamir recovery (`zeroize` RAM); `OpenPubkey` `SHA3-256` nonce binding; DPAPI-sealed `il-broker` 5-hour quota-header failover router. | `3-of-5` threshold recovery; `20–30 min` shard/branch-locked `AgentGrant`; `0` API keys in repo files; Tier A/B/C routing down to `0`-token local Rust. |

---

## 2. Turn 1 — Stateful Context Architecture: Defeating the Quadratic Chat Tax

Append-only chat transcripts impose a quadratic input-token penalty: for a `T`-turn debugging or implementation session where each turn appends `m` tokens of prose, file dumps, and compiler stdout, cumulative input token consumption scales as `O(T^2 * m)`. Empirical multi-agent telemetry demonstrates that re-feeding historical context accounts for more than 50% of total token spend while inducing **context rot** (attention dilution over stale intermediate states and failed trajectories).

Turn 1 replaces conversational prompting with **stateful context architecture**—treating the frontier LLM as a stateless execution core whose L1 cache (context window) is strictly scheduled by deterministic local tooling.

### 2.1 AST & Symbol-Addressed Retrieval vs. Raw File Ingestion

1. **Surgical Symbol Queries Over Whole-File Dumps:** Agents are barred from sequentially reading 2,000-line files to inspect one type or function contract. An AST/LSP-backed Model Context Protocol (MCP) server exposes exact public signatures, trait/interface definitions, call-graph neighborhoods (`context_depth = 1`), and span-addressed symbol bodies.
2. **Persistent Repository State Ledger:** Architectural invariants, module ownership boundaries, memory-safety rules, and active ADRs live inside a machine-readable repository cortex alongside bounded operational skills (`AGENTS.md` / `SKILL.md`). Any convention explained twice in chat is immediately compiled into the persistent ledger so zero future tokens are spent re-explaining it.
3. **Hard Checkpoint Reset Over Poisoned Trajectory Repair:** When an agent takes an invalid architectural branch, appending corrective prose atop the failed reasoning trace pollutes self-attention weights. The runtime hard-resets (`stria rewind --green` or branch checkpoint revert) to the last clean state, sharpens the declarative constraint at the divergence boundary, and re-executes cleanly.

### 2.2 Pushing Determinism Downward (Chat-First vs. Tool-First Execution)

Probabilistic LLM tokens must never be spent on operations that local deterministic compilers, typecheckers, AST rewriters, and structured log parsers execute orders of magnitude faster and with 100% precision:

| Workflow Task | Token-Wasteful Pattern (Chat-First) | Token-Efficient Pattern (Tool-First) | Token / Latency Reduction |
| :--- | :--- | :--- | :--- |
| **Codebase Discovery** | Agent reads 15 source files sequentially (`15,000–30,000` tokens) to trace a type across modules. | MCP symbol tool queries compiler/LSP index and returns exact type definition + direct callers (`~200–350` tokens). | `~98%` fewer discovery input tokens; sub-millisecond lookup. |
| **Refactoring / Renaming** | Agent regenerates entire unchanged source files line-by-line (high typo and truncation risk). | Agent emits an AST node patch, structural codemod, or span-targeted symbol replacement. | Output scales with `O(\|delta\|)` instead of `O(\|file\|)`. |
| **Build & Lint Feedback** | Dumping `5,000` lines (`~8,000` tokens) of raw `cargo test` / compiler stdout into chat history. | Deterministic output wrapper strips build noise and emits deduplicated error codes + exact spans (`~80` tokens). | `100x` diagnostic compression (`8,000` -> `80` tokens). |
| **Verification** | Spawning a second prose "reviewer LLM" to eyeball unified text diffs for bugs. | Strict compiler flags, pedantic lints, property-based bisimulation tests, and compiled `.ast` invariants gate patches first. | `< 5 ms` native verification at `0` LLM tokens. |

### 2.3 Two-Pass Hierarchical Execution Split (`Architect` -> `Zero-History Worker`)

Combining wide-horizon architectural exploration and line-by-line code synthesis inside a single session guarantees context bloat. Execution splits strictly into two isolated passes:

```text
[ User Intent / Feature Goal ]
              │
              ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ PASS 1: ARCHITECT / SPEC PASS (High-Reasoning Frontier Model, Read-Only)│
│ - Reads ~250-token root cortex index + public symbol signatures only    │
│ - Resolves cross-module design trade-offs & selects relevant shards     │
│ - Emits deterministic ~150-token `Work Spec`                            │
└───────────────────────────────────┬─────────────────────────────────────┘
                                    │ (Zero brainstorming history crosses boundary)
                                    ▼
┌─────────────────────────────────────────────────────────────────────────┐
│ PASS 2: SCOPED WORKER PASS (Fast Model, Zero Conversational History)    │
│ - Input payload = Work Spec (~150 tok)                                  │
│                 + Active Module Shard (300–500 tok)                     │
│                 + Target Symbol AST & Direct Callee Signatures          │
│ - Synthesizes surgical AST body / resolves `// AGENT:` or `todo!()`     │
│ - Gated locally by `il-gate` + compiler in < 5 ms                       │
└─────────────────────────────────────────────────────────────────────────┘
```

- **Deterministic `Work Spec` Payload (`~150` tokens):** Enumerates (1) exact target `SymbolId`s / module paths to mutate, (2) required input/output data structures and lifetime/error contracts, (3) mounted shard IDs, and (4) deterministic verification commands.
- **Model Tiering:** Reserves frontier reasoning budgets exclusively for Pass-1 cross-module architecture, `SectionScrutiny` security proofs, and subtle fault diagnosis, while routing Pass-2 constrained symbol synthesis, boilerplate, and test scaffolding to fast high-throughput models or local coding SLMs.

### 2.4 Code-Native High-Signal Protocols (`// AGENT:` & Typed `todo!()` Hole-Filling)

1. **Inline Anchor Directives (`// AGENT:`):** Rather than writing multi-paragraph prose prompts explaining *where* and *what* to edit, the human drops an exact directive at the target AST call site:
   ```rust
   pub fn push_frame(&mut self, payload: &[u8]) -> Result<(), RingError> {
       // AGENT: implement non-allocating ring buffer push here; maintain strict bounds check
       todo!()
   }
   ```
2. **Signature-Driven Development (Typed AST Hole-Filling):** Humans define module boundaries—exact `struct` layouts, `trait` signatures, error enums, and doc-comment invariants—leaving `todo!()` interiors. Because the surrounding type boundary is frozen before the worker runs, architectural drift becomes unrepresentable and `rustc` / the target language typechecker acts as an immediate soundness oracle.
3. **Compounding Memory Flywheel & Semantic Diff Caching:** Every hard-won debugging session distills its root cause and structural invariant into a reusable skill shard, while semantic graph checkpointing ensures resuming agents ingest only the **symbol-graph delta** since their last verified state ID rather than re-auditing the repository.

---

## 3. Turns 2 & 3 — Repo-as-a-Living-Skill, Friction Distillation, 4-Stage Graduation & Unified Daemon

### 3.1 Economics of "Repo-as-a-Living-Skill" (Turn 2)

Most agent frameworks treat skills as generic external prompt libraries brought *to* a codebase. Turn 2 inverts this model: **the repository itself compiles and versions its own living operational skill cortex alongside its source graph**.

1. **Universal Primitives vs. Repo-Local Ground-Truth Bindings:** Universal computer science invariants (e.g., lock-free message passing, arena zero-copy lifetimes, idempotent state transitions) remain abstract basis primitives (see `templates/primitives.json` in [01-interlinked-v22-architecture.md](./01-interlinked-v22-architecture.md)), while the per-repo cortex stores only the **thin local instantiation delta**: exact crate boundaries, project error enums, `#![forbid(unsafe_code)]` scopes, and hot-path allocation budgets.
2. **Versioned, Branch-Aware Agent Memory:** Because cortex shards live inside the repository's semantic version DAG (`Stria`), agent memory branches, merges, and rolls back atomically with source code. Spinning up an experimental branch to test a new wire framing or LSM storage layout evolves branch-local cortex rules without polluting `main`.

### 3.2 Unified Workspace-Multiplexed Daemon & `il-*` Subsystem Topology (Turn 3)

To operate across any terminal, editor, or autonomous swarm without forcing immediate IDE migration—and without spawning redundant background daemons per repository—Interlinked consolidates four logical subsystems into **one single-process, workspace-multiplexed daemon** (`interlinkedd` / unified `il` / `interlinked` binary):

| Logical Subsystem | Role in the Agentic Build & Context System | IPC / Protocol Surface |
| :--- | :--- | :--- |
| **`il-cortex`** | Resident state & AST index engine maintaining root manifest, lazy module shards, BLAKE3 normalized symbol hashes, and `Stria` state transitions. | Memory-mapped (`mmap`) per-project graph tables (`cortex.bin`); `< 1 ms` pointer switching across dozens of repos with near-zero idle RAM. |
| **`il-mcp`** | Token-minimal surgical MCP server (`get_shard`, `query_symbol_contract`, `submit_ast_patch`); rejects whole-file dumps and unanchored line-counted unified diffs. | Local binary/JSON-RPC over Unix domain sockets (`$XDG_RUNTIME_DIR/interlinked.sock`) and Windows Named Pipes (`\\.\pipe\interlinked`). |
| **`il-distill`** | Asynchronous friction-triggered commit and build-failure compiler compressing resolved compiler errors and human AST overrides into shard deltas. | Hooks into `Stria` state commits, compiler JSON diagnostics, and `(Agent_AST, Human_AST)` pre-commit diffs. |
| **`il-gate`** | Deterministic rule graduation synthesizer, counterfactual historical replay verifier, and `< 1 ms` native AST invariant enforcer. | Intercepts `submit_ast_patch` and `Stop`/commit boundaries; emits `~20`-token structured diagnostics on violation. |

```text
   [ Editor / CLI / Coordinator ]          [ Scoped AI Workers ]
                 │                                   │
                 ▼                                   ▼
   Unix: $XDG_RUNTIME_DIR/interlinked.sock  |  Win32: \\.\pipe\interlinked
  ┌───────────────────────────────────────────────────────────────────────┐
  │            Unified Workspace-Multiplexed Daemon (`il` / `interlinked`)│
  │  ┌─────────────┐   ┌─────────────┐   ┌─────────────┐   ┌───────────┐  │
  │  │  il-mcp     │──▶│  il-cortex  │◀──│ il-distill  │──▶│  il-gate  │  │
  │  └─────────────┘   └──────┬──────┘   └─────────────┘   └───────────┘  │
  │                           │ (Zero-copy `mmap` project table)          │
  │        ┌──────────────────┼──────────────────┐                        │
  │        ▼                  ▼                  ▼                        │
  │  [Repo A Graph]     [Repo B Graph]     [Repo N Graph] (15–50+ repos)  │
  └───────────────────────────────────────────────────────────────────────┘
```

### 3.3 Hierarchical Lazy Shards & BLAKE3 Symbol-Hash Anchoring

To hold active prompt overhead `O(1)` regardless of whether a repository contains `10^3` or `10^7` lines of code, the cortex partitions rules into a **`~250`-token Root Manifest** (`150–350` token target) and **Lazy Module Shards** (`300–500` token hard ceiling each) mounted *only* when a `Work Spec`'s active call graph enters that scope:

```toml
# .interlinked/cortex.toml (Root Cortex Manifest — ~250 tokens)
schema_version = 2
repo_id = "rlinux-or-xcr-core"
vcs_backend = "stria" # Tracks semantic AST graph state rather than raw line diffs

[global_invariants]
safety = "forbid(unsafe_code); deterministic execution; zero external net deps"
error_model = "typed domain enums; no panics or unwrap() on non-test paths"

# Routing table: workers mount ONLY shards intersecting their Work Spec scope
[[shards]]
id = "net_wire"
scope = "crates/p2p/src/wire/**"
shard_path = ".interlinked/shards/net_wire.toml"
ast_merkle_root = "blake3:9f84a2c1..."
token_cost = 185
```

Each lazy module shard binds behavioral directives to explicit normalized AST symbol paths and BLAKE3 hashes, tracking empirical trigger frequency and graduation maturity:

```toml
# .interlinked/shards/net_wire.toml (Lazy Module Shard — 300–500 token ceiling)
shard_id = "net_wire"
inherits = ["global_invariants"]
upstream_skills = ["systems/zero_copy_framing@v3"]

[[rules]]
id = "NW-01"
directive = "All frame decoders borrow from ArenaSlice<'a>; avoid Vec heap allocs in parse_frame."
bound_symbols = ["wire::FrameDecoder::parse_frame", "wire::ArenaSlice"]
symbol_hashes = ["blake3:4b12...", "blake3:7e09..."]
maturity = "probabilistic" # probabilistic | candidate_gate | graduated
times_triggered = 4
last_verified_state = "stria:state_0194b2..."
```

#### Automatic `STALE_SYMBOL` Quarantine State Machine
1. On every `Stria` state transition or Git commit, `il-cortex` recomputes the **normalized AST hash** (`BLAKE3` over canonical token/AST structure with whitespace, formatting trivia, and non-doc comments stripped so formatting-only edits never false-trigger).
2. If any entry in `bound_symbols` has its `ContractHash` / signature mutated or is deleted from the symbol table, the rule transitions atomically from `Active` to `STALE_SYMBOL`.
3. `STALE_SYMBOL` rules are **immediately quarantined from agent prompts**—preventing obsolete prose rules from hallucinating deleted APIs—and queued for `il-distill` re-verification or garbage collection.

### 3.4 Friction-Triggered Commit-to-Skill Distillation (`il-distill`)

Routine commits where an agent passes compilation and tests on `k = 0` (first attempt) with zero human edits **emit zero distillation events**—proving existing shards and gates were sufficient. `il-distill` fires asynchronously *only* on three high-signal friction events:

1. **Event 1 — Multi-Turn Retry Collapse (`>= 2` Consecutive Build/Test Failures):**
   - *Condition:* Worker fails `rustc` / typecheck / property tests `k >= 2` consecutive turns before landing a green AST patch.
   - *Extraction:* `il-distill` computes the structural AST diff `(AST_failed_0, AST_passing_k, Compiler_Diagnostic_Code)` and extracts a minimal 1-sentence causal invariant (e.g., `"Borrow from ArenaSlice<'a> instead of allocating Vec<u8> when frame lifetime 'a outlives decoder cursor"`).
2. **Event 2 — Human Post-Agent Taste Override (`(Agent_AST, Human_AST)` Diffing):**
   - *Condition:* A human developer modifies an agent's already-compiling, test-passing code prior to sealing the milestone/commit.
   - *Extraction:* Because the agent's patch already satisfied existing mechanical checks, the human delta `(Agent_AST -> Human_AST)` isolates pure **architectural taste and idiom preference** (e.g., replacing `Arc<Mutex<State>>` with a bounded lock-free MPSC actor channel, or demoting connascence of position to a typed config struct). `il-distill` classifies one-off domain logic vs. recurring structural taste and emits a candidate rule.
3. **Event 3 — Shard Token-Budget Overflow (`> 300–500` Tokens):**
   - *Condition:* Appending a newly promoted rule causes `T_hat(shard) > shard_ceiling` (typically `300–500` tokens).
   - *Compaction Pass:* Runs a semantic merge pass generalizing overlapping directives into a tighter single invariant and evicting any prose rule whose `maturity == "graduated"`.

### 3.5 The 4-Stage Rule Graduation Pipeline (`il-gate`)

Leaving stabilized rules inside prompt shards burns input tokens on every turn and relies on probabilistic LLM compliance. `il-gate` drives every static invariant downward from `~25–45` prompt tokens to **`0` prompt tokens** via a strict 4-stage pipeline:

| Stage | Lifecycle State | Promotion Trigger | Canonical Storage Location | Ongoing Prompt Token Cost |
| :--- | :--- | :--- | :--- | :--- |
| **Stage 0** | **Observation** | Single retry-collapse event or single human post-agent AST edit. | `.interlinked/staging.jsonl` (local ephemeral log) | **`0` tokens** (awaits recurrence) |
| **Stage 1** | **Active Shard Rule** | Pattern recurs `>= 2` times across episodes OR explicitly pinned by human maintainer. | `.interlinked/shards/<module>.toml` (`maturity = "probabilistic"`) | **`25–45` tokens** (mounted *only* when shard is active) |
| **Stage 2** | **Gate Candidate & Counterfactual Replay** | Applied or violated `>= 3` times (or marked high-severity) AND passes the 3 static eligibility predicates below. | `.interlinked/shards/<module>.toml` (`maturity = "candidate_gate"`) | **`25–45` tokens** (during replay synthesis verification) |
| **Stage 3** | **Graduated Mechanical Gate** | Synthesized `.ast` matcher catches `100%` of historical fail diffs AND passes `HEAD` + clean commit history with **`0%` false positives**. | `.interlinked/gates/<rule_id>.ast` (**prose deleted from shard TOML**) | **`0` tokens** (surfaces `~20`-token diagnostic *only* when violated) |

#### Three Structural Predicates for Stage-2 -> Stage-3 Graduation
1. **Syntactic / Type Expressibility:** The constraint maps deterministically to an AST/HIR structural predicate—forbidden allocation calls (`Vec::new`, `Box::new`, `.to_owned()`) inside zero-alloc spans, visibility/module import boundaries, missing error-context wrapping, `#![forbid(unsafe_code)]`, or required trait bounds.
2. **Scoped Span Determinism:** Any violation resolves to an exact `(SymbolId, ByteSpan)` with a single deterministic remediation directive.
3. **Counterfactual Historical Replay (`0%` False-Positive Gate):** Before deleting the prose directive from `net_wire.toml`, `il-gate` synthesizes the declarative `.ast` matcher and replays it across `Stria` / Git commit history:
   - **Sensitivity Requirement:** Must reject the exact historical failed AST patches recorded in `staging.jsonl` / shadow capsules.
   - **Specificity Requirement:** Must pass current `HEAD` and historical verified commits with **`0%` false positives**.
   - Upon passing both oracles, `il-gate` commits `.interlinked/gates/NW-01.ast`, **deletes the prose rule from `net_wire.toml`**, and intercepts future offending `submit_ast_patch` calls in `< 1 ms` with:
     ```text
     [GATE NW-01] Heap alloc in wire::parse_frame (line 42). Borrow from ArenaSlice<'a> instead.
     ```

**Scaling Inversion Law:** Because solved failure modes continuously compile into `0`-token `< 1 ms` `.ast` gates while root/shard budgets stay capped (`~250` + `300–500` tokens), **the repository becomes cheaper in tokens and faster per feature turn as it matures and grows in LOC**.

---

## 4. Turn 4 — The 4-in-1 Local-First Sovereign Forge & Multi-Project Workstation

Traditional software engineering splits one project's state across four disconnected silos—an Electron IDE (VS Code), a remote Git host (GitHub/GitLab), an external documentation wiki (Notion/Confluence), and SaaS issue/chat trackers (Linear/Slack/PR threads)—solely because legacy Git versions flat text files and offloads social, architectural, and review graphs to centralized Postgres SaaS databases. Bridging those four silos burns LLM tokens, context-switching latency, and monthly per-seat fees.

Turn 4 collapses all four silos into **one single-binary native Rust Sovereign Forge & Agentic Workstation** where every artifact—code symbols, formatting lenses, VCS layers, skill shards, mechanical gates, living specs, discussion threads, and agent runs—is a **typed, content-addressed Merkle DAG node with typed causal edges** stored on local NVMe and replicated peer-to-peer.

### 4.1 The Unified 4-Surface Semantic Graph Matrix

| Forge Surface | Legacy Fragmented Cloud Silo | Sovereign Forge Native Equivalence | Underlying Stria Graph Node Types |
| :--- | :--- | :--- | :--- |
| **1. Native GPU Code Editor** | Electron DOM IDE + separate LSP + bolted-on chat webview | **120 FPS (`~8.33 ms`) pure-Rust GPU Editor** (`wgpu` / standalone Apache-2.0 `gpui` + `Taffy` layout + pre-rasterized glyph atlases) with **Multi-Skin Personal Code Lenses** and `< 1 ms` `mmap` multi-project switching. | `CodeSymbol`, `TriviaLayout`, `SkillShard`, `MechanicalGate` |
| **2. Repo Management** | Git CLI + staging index + paid GitHub/GitLab origin servers | **`Stria` Semantic Version Graph** storing AST symbol nodes, FastCDC binary chunks, cortex shards, and `.ast` gates with DAW-like toggleable **Striations/Layers**. | `StriationLayer`, `MilestoneNode`, `ShadowCapsule`, `SuperpositionFork` |
| **3. Project Ops & Living Docs** | External wikis / stale untracked Markdown RFCs & ADRs | **Executable Living Specs Command Centre** binding prose paragraphs directly to `@symbol(...)` BLAKE3 `ContractHash` anchors with instant `CONTRACT_DRIFT` alerts. | `LivingSpec`, `AdrNode`, `SymbolBindingEdge`, `ContractDriftFlag` |
| **4. Discussion, Tasks & Agent Portal** | GitHub Issues/PRs, Linear boards, Slack/Discord threads | **Signed CRDT Collaborative Object Graphs** anchored to `SymbolId` & `WorkSpec`, paired with a **Zero-UI Binary/MCP Agent Socket** and **4-Part Causal Review Capsules**. | `DiscussionThread`, `WorkSpecNode`, `AgentRunReceipt`, `CausalReviewCapsule` |

### 4.2 Surface 1 — 120 FPS Native Rust GPU Code Editor & Multi-Project Left Rail

1. **Game-Engine Rendering Discipline (`~8.33 ms` Frame Budget, `< 50 ms` Cold Start):**
   - Eliminates Chromium/Electron DOM layout, V8 garbage-collection pauses, and IPC JSON serialization by rendering directly on the GPU via custom `wgpu` scene batching (or standalone Apache-2.0 `gpui`) paired with pure-Rust `Taffy` flexbox layout and pre-rasterized GPU subpixel glyph atlases.
2. **Multi-Skin / Personal Code Lens Projection (`TriviaLayout` Decoupled from `BodyHash`):**
   - Because `Stria` separates canonical AST semantics (`SymbolId`, `$SELF` De Bruijn normalized `BodyHash`, `ContractHash`) from concrete formatting trivia (`TriviaSidecar` / syntax skin—aligning directly with the `ULSC` Multi-Skin compiler architecture), each developer views and edits code in their preferred visual skin, indentation, brace layout, or notation lens while mutating canonical AST nodes underneath—producing **zero formatting-diff churn** across the swarm.
3. **Instant `15–50+` Project Left-Rail Switcher (`< 1 ms` `mmap` Swap):**
   - A single running Forge `.exe` hosts `15–50+` decentralized repositories simultaneously in its left workspace rail. Clicking another project swaps memory-mapped local NVMe graph pointers (`mmap`) and active GPU scene descriptors in `< 1 ms`, rather than spawning hundreds of megabytes of per-window Electron processes.

### 4.3 Surface 2 — Decentralized `Stria` Repo Management (Zero Staging / Zero Stash)

- Replaces Git's mutable index and destructive `git stash` / `<<<<<<<` conflict markers with `Stria`'s content-addressed Concrete-Syntax DAG (detailed in [03-stria-vcs-specification.md](./03-stria-vcs-specification.md)):
  - **DAW-Like Striation Mixer:** Features, refactors, and parallel agent experiments live on independent commutative **Striations/Layers** (`layer new|on|off|solo`) composed in sub-millisecond working-tree projections while preserving `(SymbolId, ContractHash)` deterministic `mtime` stamps so incremental `cargo` / compiler caches never falsely rebuild untouched modules.
  - **Unified Artifact Replication:** Code symbols, FastCDC binary assets (4–64 KB Gear-hash chunks), `.interlinked/shards/*.toml`, and `.interlinked/gates/*.ast` replicate identically as content-addressed Merkle blocks.

### 4.4 Surface 3 — Project Operations & Executable Living Specs Command Centre

1. **Inline `@symbol(...)` BLAKE3 `ContractHash` Bindings:**
   - Architecture documents, RFCs, and ADRs live natively inside the project graph and bind directly to live code contracts via `@symbol(wire::FrameDecoder::parse_frame)` references.
   - Each binding pins the target symbol's BLAKE3 `ContractHash` (public signature, parameter types, return/error contract, and visibility). The instant a commit or active Striation mutates `parse_frame`'s `ContractHash`, the Command Centre flags the exact referencing spec paragraph as `CONTRACT_DRIFT`—making silent documentation rot structurally impossible.
2. **Operations Flight Deck:**
   - Displays a unified real-time cockpit per project: queued and active `Work Spec`s, live local/swarm agent workers with active symbol leases, `il-gate` pass/fail telemetry, hotspot scores, and discussion decisions pinned directly alongside the functions they govern.

### 4.5 Surface 4 — Signed CRDT Discussions, Zero-UI Agent Socket & 4-Part Causal Review Capsules

1. **Collaborative Object Graphs (Signed CRDT DAGs):**
   - Issues, architectural debates, task DAGs, and inline design decisions are stored as append-only, cryptographically signed causal CRDT nodes inside the repository's `Stria` store and synced peer-to-peer—eliminating centralized issue trackers and chat SaaS fees.
2. **Zero-UI Binary / MCP Agent Socket:**
   - Agents **never scrape GUI pixels, parse free-form chat threads, or read full source files**. Connecting directly to the workstation daemon's local binary/MCP socket and querying `wire::FrameDecoder` returns one deterministic, pre-assembled context packet in a few hundred tokens:
     ```text
     SymbolContextPacket(wire::FrameDecoder) = {
         1. Exact AST Type & Function Signatures + Direct Callee Contracts,
         2. Active `il-cortex` Shard Invariants (e.g., NW-01 ArenaSlice<'a> rule),
         3. Pinned Human Discussion Decisions & Living Spec Constraints bound to SymbolId,
         4. Negative-Space ShadowCapsules (prior reverted/failed trajectories to avoid)
     }
     ```
   - Neither human nor agent ever double-spends tokens asking *"where did we decide how framing works?"* because the architectural decision is cryptographically attached to the symbol node itself.
3. **4-Part Causal Review Capsules (Replacing Disconnected Line-Diff PRs):**
   - Reviewing an agent run or teammate patch presents a single linked **Causal Review Capsule** rather than scattered line comments:
     ```text
     ┌────────────────────┐    ┌─────────────────────────┐    ┌───────────────────┐    ┌──────────────────────────┐
     │ 1. Work Spec       │───▶│ 2. Linked Discussion    │───▶│ 3. Semantic AST   │───▶│ 4. Deterministic Proof   │
     │ (~150-tok intent & │    │    Decision / ADR Node  │    │    Diff (Trivia-  │    │    Receipt (`il-gate` +  │
     │  target symbols)   │    │    (Signed rationale)   │    │    independent)   │    │    compiler + AgentGrant)│
     └────────────────────┘    └─────────────────────────┘    └───────────────────┘    └──────────────────────────┘
     ```

---

## 5. Turn 5 — Decentralization Without Hosting Bills: Zero-Fee 3-Tier Connectivity Ladder

Peer-to-peer developer forges (such as Radicle) prove that storing issues and patches inside the repository eliminates central Postgres servers, yet frequently re-introduce monthly cloud bills by requiring paid "always-on seed VPSs" or metered relay servers when contributors behind NATs close their laptops.

Turn 5 combines `xcr`-style authenticated mesh routing (see [05-neogit-mesh-native-vcs-notes.md](./05-neogit-mesh-native-vcs-notes.md)) with Cloudflare's zero-cost stateless edge primitives while explicitly avoiding two subtle Cloudflare traps.

### 5.1 Avoiding the Two Cloudflare Traps

| Cloudflare Trap | Why It Breaks a Sovereign Multi-Project Forge | Sovereign Forge Avoidance Rule |
| :--- | :--- | :--- |
| **Trap 1: Centralizing on One Cloudflare Zero Trust Access Org** | While Cloudflare Zero Trust Free ($0) supports Google/Microsoft/Apple OIDC and up to `1,000` `cloudflared` tunnels, a single Zero Trust organization enforces a **hard 50-user seat cap** (`$7/user/month` above 50) and routes all swarm syncs through a single account's central MITM choke point. | **Never route peer swarms through a central Zero Trust Access org.** Identity verification runs peer-to-peer offline via `OpenPubkey` JWT/JWKS proofs; Cloudflare is used strictly for stateless NAT discovery or self-owned per-workstation fallback tunnels. |
| **Trap 2: Metered Cloudflare Realtime TURN Data Relays** | Relaying bulk repository/binary sync payloads through standalone managed TURN allocations bills egress above small free allowances (`~$0.05/GB` outside Realtime SFU). | **Never stream Stria block sync over metered third-party TURN.** Use direct UDP QUIC hole punching first (`$0` un-metered line speed) and self-owned outbound `cloudflared` tunnels strictly for symmetric-NAT fallback. |

### 5.2 The Zero-Fee 3-Tier P2P Connectivity Ladder

Every Forge daemon negotiates peer transport deterministically from lowest latency and zero infrastructure dependency upward:

```text
┌────────────────────────────────────────────────────────────────────────────┐
│ TIER 1: Local LAN Multicast / mDNS (`< 1 ms` RTT, Line-Rate NVMe-to-NVMe)  │
│ - Same-office / home-LAN workstations & personal secondary boxes discover  │
│   peers via UDP multicast (`lan_multicast`), establishing direct Noise/TLS │
│   QUIC streams with zero external internet dependency.                     │
└─────────────────────────────────────┬──────────────────────────────────────┘
                                      │ (If peers are on separate WANs)
                                      ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ TIER 2: Direct WAN QUIC Hole Punching (`1-RTT`, ~85–90% of NAT Topologies) │
│ - Workstations resolve public reflexive `(IP, UDP_Port)` mappings via free │
│   anycast Cloudflare STUN (`stun.cloudflare.com:3478`).                    │
│ - Peers exchange endpoints via BitTorrent Mainline DHT (`repo_id` topic)   │
│   or a stateless zero-storage Cloudflare Worker rendezvous (`100k req/day` │
│   free tier), executing simultaneous UDP QUIC hole punching.               │
│ - Bulk Stria blocks flow machine-to-machine with E2E sovereign encryption. │
└─────────────────────────────────────┬──────────────────────────────────────┘
                                      │ (Only if strict Enterprise Symmetric NAT / CGNAT blocks UDP)
                                      ▼
┌────────────────────────────────────────────────────────────────────────────┐
│ TIER 3: Self-Owned `cloudflared` Tunnel Fallback + Swarm Encrypted Seeding │
│ - Blocked workstation spawns an outbound-only Cloudflare Quick Tunnel      │
│   (`*.trycloudflare.com`, zero account) or free Named Tunnel on its own    │
│   domain, exposing an E2E-encrypted WebSocket/HTTP3 rendezvous socket with │
│   zero inbound firewall ports and zero `$0.05/GB` TURN relay fees.         │
└────────────────────────────────────────────────────────────────────────────┘
```

#### Asynchronous Swarm Persistence & 1-RTT RIBLT Catch-Up (Solving the "Sleeping Laptop" Problem)
1. **Multi-Project Encrypted Swarm Seeding:** Because a single Forge daemon hosts `15–50+` projects with negligible `mmap` memory overhead, every contributor's workstation (and any idle home desktop or office mini-PC on the mesh) automatically pins and seeds **AEAD-encrypted content-addressed Stria blocks** for its authorized project swarms. Even on untrusted swarm seeds, blocks remain encrypted under project capability keys so seeders hold opaque ciphertext.
2. **1-RTT RIBLT / Homomorphic Sketch Reconciliation:** When an offline laptop wakes up, it does not replay slow multi-round HTTP commit negotiations. Peers exchange compact **Rateless Invertible Bloom Lookup Table (RIBLT) / `siphash24` homomorphic fingerprint sketches** in `1 RTT`, computing the exact set difference `Delta_Blocks = Blocks(Peer_B) \ Blocks(Peer_A)` (typically a few kilobytes of AST/CRDT node deltas) and streaming missing blocks concurrently.

---

## 6. Turns 6 & 7 — Sovereign Cryptographic Identity, 3-of-5 Shamir Recovery, `OpenPubkey` OIDC & `il-broker` Compute Multiplexer

### 6.1 The 3-Layer Separation Principle ("Crypto Core, Frontier Ergonomics")

Decentralized developer tools historically fail either by forcing mainstream developers to manage raw 24-word seed phrases (catastrophic key-loss UX) or by delegating account ownership to a third-party OAuth `sub` claim (catastrophic vendor lock-in if an AI lab revokes an OAuth client ID, changes ToS, or suffers an outage).

Turns 6 and 7 decouple **repository ownership**, **human identity attestation**, and **frontier AI compute billing** into three orthogonal layers:

| Layer | Cryptographic / Protocol Mechanism | What Replicates Over the P2P Swarm | Resilience Under Vendor Ban, Client-ID Revocation, or Cloud Outage |
| :--- | :--- | :--- | :--- |
| **Layer 1: Sovereign Root Identity** | Self-certifying W3C `did:key:z6Mk...` (`0xed01` Ed25519 / PQ-hybrid root) + hardware-bound `DeviceKey` + scoped `AgentGrant`, backed up via `3-of-5` Shamir mesh shares. | Root public key, `IdentityNode`, `DeviceDelegation` certs, `AgentGrant` certs, and signed `Stria` Merkle DAG nodes. | **Zero impact.** Repo ownership, commit/discussion signing, `il-gate` verification, and P2P sync operate 100% offline. |
| **Layer 2: Human Identity & Recovery Proofs** | Serverless **`OpenPubkey`** OIDC PK-Tokens (`nonce = SHA3-256(device_pubkey \|\| alg \|\| rz)`) from Google, Microsoft, Apple, GitHub, ChatGPT, or Claude. | Compact JWS `OidcPkAttestation` with salted BLAKE3 `subject_commitment` (verifiable offline against cached provider JWKS). | **Zero lock-in.** Authenticate via any other linked OIDC provider or use Passkey + LAN/DHT Shamir shares; root `did:key` never changes. |
| **Layer 3: Local Agent Compute Session** | **`il-broker`** RFC 8252 loopback OAuth 2.1 `S256` PKCE vault + BYOK + ACP CLI + local `interlinked-brain` SLM router. | **Nothing.** Access/refresh tokens stay sealed inside local OS hardware keyring / Windows DPAPI and **never** touch `Stria` or P2P gossip. | **2-click hot-swap.** Fail over from ChatGPT Plus/Pro to Claude, Gemini, or local SLM mid-session without touching repo ACLs. |

---

### 6.2 Layer 1 — Sovereign Key Hierarchy & Scoped `AgentGrant` Certificates (`il-crypto`, `il-identity`)

Every actor in a hosted repository operates along an explicit, time-bounded **3-tier cryptographic delegation chain**:

1. **Root Identity Key (`RootKey` — W3C `did:key` / PQ-Hybrid Root):**
   - Encoded as self-certifying W3C `did:key:z6Mk...` (`0xed01` Ed25519 multicodec prefix + base58-btc; extensible to `NeoGit` / `v22` Family `0x19` post-quantum hybrid `AgilePeerIdentity` `HybridSchnorr25519MlDsa65`).
   - Generated once on initial setup, immediately split into `k`-of-`n` Shamir threshold shares, and wiped from hot RAM via `zeroize`. Used **exclusively** to sign `IdentityNode` updates (`DeviceDelegation` additions/revocations and `OidcPkAttestation` bindings).
2. **Hardware-Bound Workstation Key (`DeviceKey` via `DeviceDelegation`):**
   - Per-workstation signing and X25519/ML-KEM keypair generated and sealed inside OS hardware security boundaries (**Windows TPM 2.0 / CNG + DPAPI**, **macOS Secure Enclave**, **Linux Kernel Keyring**).
   - Authorized by a `RootKey`-signed `DeviceDelegation` certificate carrying an explicit expiration window (e.g., silent `24–72h` or `30d` rolling renewal) and optional repo/shard scope limits. Compromising or losing one laptop requires revoking only that `device_id` in `IdentityNode` (`monotonic_seq + 1`).
3. **Scoped Ephemeral AI Worker Key (`AgentKey` via `AgentGrant`):**
   - Whenever `il-broker` spawns a Pass-2 Scoped Worker to execute a `Work Spec`, the local `DeviceKey` mints an in-memory ephemeral `AgentKey` and signs a short-lived **`AgentGrant` (`20–30 min` TTL)** pinning:
     - `allowed_shards` (e.g., `["net_wire"]`),
     - `allowed_branch_or_striation` (e.g., `"work/nw-framing"` — never `main`),
     - `allowed_symbols` (optional exact `SymbolId` whitelist from the `Work Spec`), and
     - explicit exclusion from `FROZEN_WIRE`, `IdentityNode`, and `.interlinked/gates/*.ast`.
   - Every AST patch submitted via `submit_ast_patch` is signed by `AgentKey`. Even if a frontier model hallucinates an unauthorized cross-module edit, `il-gate` and `Stria` reject the block cryptographically before it touches disk or P2P gossip.

#### Canonical `#![forbid(unsafe_code)]` Rust Identity & Capability Schema

```rust
#![forbid(unsafe_code)]

/// Stored as a content-addressed genesis/head node in Stria's identity subgraph.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityNode {
    /// Self-certifying W3C DID: "did:key:z6Mk..." (Ed25519 multicodec 0xed01 or PQ-hybrid)
    pub root_did: String,
    pub root_pubkey: [u8; 32],
    /// Active workstation/device keys authorized by `root_pubkey`
    pub active_devices: Vec<DeviceDelegation>,
    /// Multi-provider serverless OIDC PK-Token proofs (Google, Apple, MS, OpenAI, Anthropic)
    pub attestations: Vec<OidcPkAttestation>,
    /// Strict anti-rollback sequence number for device revocations
    pub monotonic_seq: u64,
    pub root_sig: [u8; 64],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceDelegation {
    pub device_id: [u8; 16],
    pub device_pubkey: [u8; 32],
    pub expires_unix_s: u64,
    /// Optional repo/shard scope restrictions (empty = full maintainer authority)
    pub allowed_scopes: Vec<String>,
    pub signed_by_root: [u8; 64],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcPkAttestation {
    /// Immutable OIDC issuer URL, e.g. "https://accounts.google.com", "https://auth.openai.com"
    pub issuer: String,
    /// Salted BLAKE3 commitment: BLAKE3(swarm_salt || issuer || "::" || sub)
    /// Prevents raw email harvesting on public open-source Merkle DAGs
    pub subject_commitment: [u8; 32],
    /// Compact JWS header + provider signature proving `nonce == SHA3-256(device_pubkey || alg || rz)`
    pub pk_token_proof: Vec<u8>,
    pub nonce_salt_rz: [u8; 32],
    pub bound_device_pubkey: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentGrant {
    pub grant_id: [u8; 16],
    pub agent_ephemeral_pubkey: [u8; 32],
    pub delegating_device_id: [u8; 16],
    pub work_spec_hash: [u8; 32],
    pub allowed_shards: Vec<String>,
    pub target_striation: String,
    /// Short-lived capability window (typically now + 1200..1800 seconds)
    pub expires_unix_s: u64,
    pub signed_by_device: [u8; 64],
}
```

**End-to-End Unforgeable Audit Chain:** Every code mutation, living-spec edit, discussion comment, and AI patch carries a verifiable provenance tuple:
> `AgentKey (0x8f2a) -> AgentGrant (shard="net_wire", TTL=20m) -> DeviceKey (TPM workstation) -> RootDID (did:key:z6Mk...) <-> OIDC PK-Token (verified offline via Google/Claude/OpenAI JWKS) -> Passed il-gate [NW-01] at Stria state 0194b2.`

---

### 6.3 Zero-Server 3-of-5 Shamir Threshold Key Recovery Over the P2P Mesh

To guarantee that a dead NVMe SSD, fried motherboard TPM, or stolen laptop never costs a maintainer ownership of decentralized repositories—while running **zero central key-escrow servers**—`il-crypto` splits the `RootKey` scalar over the **Curve25519/Ed25519 prime-order scalar field `GF(l)`** (`l = 2^252 + 27742317777372353535851937790883648493`) using Shamir Secret Sharing:

$$f(x) = s_0 + a_1 x + a_2 x^2 \pmod{\ell}, \quad s_0 = \text{RootScalar}, \quad (k, n) = (3, 5)$$

*(Using the Curve25519 scalar field `GF(l)` makes the threshold shares algebraically compatible with two-round **FROST** `(k, n)` threshold EdDSA quorum signing for protected release branches such as `rlinux-nrp` without reconstructing `s_0` on a single host.)*

| Share Index | Physical / Network Location | Cryptographic Envelope & Unlock Gate | Failure Domain Survived |
| :--- | :--- | :--- | :--- |
| **Share 1** (`x = 1`) | **Local Hardware Enclave** (Primary Workstation) | Sealed directly to hardware **TPM 2.0 / Windows CNG + DPAPI** (or macOS Secure Enclave / Linux Kernel Keyring). | Zero-prompt local device delegation updates on primary workstation. |
| **Share 2** (`x = 2`) | **Mobile Passkey** (Phone / Hardware Security Key) | Wrapped under symmetric key derived deterministically via the **WebAuthn `prf` (Pseudo-Random Function)** extension. | Survives primary PC motherboard/TPM destruction. |
| **Share 3** (`x = 3`) | **Trusted Personal / LAN Peer** (Laptop / Home Box) | `XChaCha20-Poly1305` AEAD-encrypted under the owner's direct P2P Mesh Pairing Key (Signal/Syncthing-style QR/PAKE pairing). | Enables 100% offline local LAN recovery with zero internet access. |
| **Shares 4 & 5** (`x = 4, 5`) | **Swarm DHT Encrypted Stria Blocks** (Pinned across project peers) | **Double-wrapped AEAD ciphertext** locked under `K_wrap = HKDF-SHA256(salt, Argon2id(Recovery_PIN, domain_salt) \|\| OIDC_iss \|\| OIDC_sub)`. | Survives simultaneous loss of all local hardware (house fire / total device loss). |

#### Why Colluding Swarm Peers Cannot Reconstruct `RootKey`
Even if `>= 3` untrusted peers on the P2P swarm collude and pool Shares 4 and 5, they possess only `2 < 3` shares—information-theoretically zero bits of `s_0`—and even those 2 shares are AEAD-encrypted under a memory-hard `Argon2id` key mixing the owner's high-entropy Recovery PIN/Passkey PRF with their immutable OIDC `(iss, sub)` identifier. During recovery on a fresh machine, Lagrange interpolation at `x = 0` executes strictly inside `zeroize`-guarded volatile RAM, signs a fresh `DeviceDelegation` for the new workstation's TPM `DeviceKey` (incrementing `monotonic_seq` to revoke lost hardware), and immediately zeroes the reconstructed scalar buffer on drop.

---

### 6.4 Layer 2 — Serverless `OpenPubkey` OIDC PK-Token Binding (`il-mesh-auth`)

`il-mesh-auth` binds familiar *"Sign in with Google / Microsoft / Apple / ChatGPT / Claude"* logins directly to the workstation's `DeviceKey` with **zero Interlinked backend servers and zero stored client secrets**:

1. **Cryptographic Nonce Commitment:** The local daemon generates a 32-byte CSPRNG salt `rz` and computes:
   ```text
   nonce = SHA3_256(device_pubkey || alg || rz)
   ```
2. **RFC 8252 Ephemeral Loopback OAuth 2.1 + `S256` PKCE:** The daemon binds an ephemeral loopback listener on `http://127.0.0.1:0/callback` and opens the system browser to the chosen OIDC provider's authorization endpoint with `code_challenge_method=S256` and `nonce`.
3. **Provider-Signed PK-Token (`id_token`):** Upon user approval, the OIDC provider signs a standard JWT `id_token` under its globally published RSA/ECDSA root keys containing `{ iss, sub, aud, exp, nonce }`.
4. **100% Offline P2P JWKS Verification:** Peers exchange `OidcPkAttestation` proofs over Noise/TLS 1.3 QUIC streams and verify the provider's JWS signature offline against cached public JWKS keysets plus `nonce == SHA3_256(bound_device_pubkey || alg || nonce_salt_rz)`.
5. **Two Mandatory Edge-Case Defenses:**
   - **Immutable `(iss, sub)` Keying (Apple *Hide My Email* & Enterprise Alias Resilience):** Display `email` claims are mutable across Apple private relays and corporate Microsoft Entra renames. All capability invites and recovery derivations key strictly off the permanent `(iss, sub)` account UUID tuple; email serves solely as an ephemeral UX lookup hint.
   - **Public Swarm Email-Scraping Immunity:** Raw OIDC JWT payloads carry plaintext base64 email claims. On private swarms, PK-Tokens are exchanged *only* inside post-handshake encrypted Noise/TLS 1.3 tunnels. On public open-source Merkle DAGs, commits record only the salted commitment `BLAKE3(swarm_salt || iss || "::" || sub)` (or an optional pseudonymous handle certificate), preventing public DAG scrapers from harvesting contributor emails.

---

### 6.5 Layer 3 — Local Frontier Model OAuth & Subscription Compute Multiplexer (`il-broker`)

Developers routinely pay `$20–$200/month` for frontier AI subscriptions (ChatGPT Plus/Pro, Claude Pro/Max, Gemini Advanced/Ultra). `il-broker` runs locally inside the Interlinked daemon to unify **1-click OIDC identity onboarding** with **zero-API-key multi-model compute routing** while keeping every bearer token strictly sealed inside local OS hardware storage:

```text
                [ System Browser: OAuth 2.1 + S256 PKCE ]
                                    │
                                    ▼ (http://127.0.0.1:<ephemeral>/callback)
┌───────────────────────────────────────────────────────────────────────────┐
│                         il-broker (Local Daemon)                          │
│  ┌────────────────────────────────┐    ┌────────────────────────────────┐ │
│  │ 1. OpenPubkey Identity Binder  │    │ 2. Local Compute Token Vault   │ │
│  │ Extracts JWS id_token + nonce  │    │ Seals OAuth access/refresh &   │ │
│  │ -> Publishes OidcPkAttestation │    │ BYOK tokens via Windows DPAPI  │ │
│  │    into Stria IdentityNode     │    │ / OS Keyring (NEVER gossiped)  │ │
│  └────────────────────────────────┘    └───────────────┬────────────────┘ │
│                                                        ▼                  │
│  ┌──────────────────────────────────────────────────────────────────────┐ │
│  │ 3. Rolling 5-Hour Quota-Header Tracker & 3-Tier Compute Multiplexer  │ │
│  └──────────┬───────────────────────────────┬──────────────────────────┬┘ │
└─────────────┼───────────────────────────────┼──────────────────────────┼──┘
              ▼                               ▼                          ▼
  ┌────────────────────────┐     ┌─────────────────────────┐   ┌────────────────────┐
  │ TIER A: Architect Pass │     │ TIER B: Scoped Workers  │   │ TIER C: Local Rust │
  │ Claude Opus/Sonnet,    │     │ Gemini Flash, Haiku,    │   │ `il-gate`, `Stria` │
  │ GPT Pro, Gemini Pro    │     │ Secondary OAuth Failover│   │ AST, LinUCB Cortex │
  │ (~150-tok Work Specs)  │     │ (Zero-history AST holes)│   │ (0 tokens, < 5 ms) │
  └────────────────────────┘     └─────────────────────────┘   └────────────────────┘
```

#### Provider-Specific Mechanics & Quota-Header Failover
1. **Subscription OAuth, ACP CLI Delegation & BYOK Abstraction (`ComputeProvider` Trait):**
   - *OpenAI ("Sign in with ChatGPT"):* Supports OIDC scopes (`openid profile email`) paired with direct subscription plan-usage PKCE scopes (`offline_access resource.invoke chatgpt.tokens.use.direct`) drawing against the user's Plus/Pro subscription up to their weekly app cap.
   - *Anthropic ("Sign in with Claude") & Google Gemini:* Supports `S256` PKCE OIDC identity proofs alongside local CLI/ACP profile delegation (wrapping authenticated Claude Code, Gemini CLI, and Codex CLI sessions over stdio ACP) and DPAPI-sealed BYOK credentials so compute routing remains resilient across provider OAuth policy changes.
   - *Local Zero-API-Cost Sidecar:* Connects seamlessly to `interlinked-brain` (`0.6B–3B` quantized GGUF/ONNX SLM) or local Ollama/vLLM endpoints.
2. **Proactive 5-Hour Rolling Window Failover:**
   - `il-broker` inspects response quota headers (`x-ratelimit-remaining-requests`, `x-ratelimit-remaining-tokens`, rolling 5-hour subscription window counters, and `retry-after`) on every completion.
   - Before a primary subscription hits a hard 429 lockout mid-orchestration, `il-broker` transparently drains Pass-2 Scoped Worker tasks onto secondary authenticated providers or fast models while preserving the primary frontier quota for Pass-1 `Work Spec` architecture and Horizon-2 security scrutiny.

---

## 7. Modular Crate Architecture & Reconciliation with Live `Interlinked v21.3` / `v22`

Conversation 1 Turn 7 factors the sovereign identity and compute stack into four modular `#![forbid(unsafe_code)]` crates (with OS DPAPI/TPM FFI isolated to a thin platform keyring boundary), which map cleanly onto the live `SamKeightley/interlinked` `v21.3.0` / `v22` workspace and [06-site-implementation-plan.md](./06-site-implementation-plan.md):

| Chat 1 Logical Crate / Artifact | Core Responsibility | Canonical Workspace Alignment (`v21.3+` / `v22` / `Stria`) |
| :--- | :--- | :--- |
| **`crates/il-crypto`** | `#![forbid(unsafe_code)]` Ed25519 / PQ-hybrid signing, `did:key` (`0xed01` multicodec + base58-btc), Curve25519 `GF(l)` Shamir splitting & Lagrange interpolation with `zeroize` on drop, BLAKE3 & SHA3-256 commitments. | Integrates as `crates/interlinked-crypto` aligned with `v22` Family `0x19` post-quantum hybrid rules (`AgilePeerIdentity`: `ML-KEM` + `X25519` dual-PRF & `HybridSchnorr25519MlDsa65`). |
| **`crates/il-identity`** | `OpenPubkey` `SHA3-256` nonce builder, offline JWS/JWKS verifier, `IdentityNode` / `DeviceDelegation` / `AgentGrant` serialization and capability enforcement. | Integrates as `crates/interlinked-identity` verifying signed mutations inside `stria-graph` and `interlinked-gates`. |
| **`crates/il-broker`** | Ephemeral `127.0.0.1:0` RFC 8252 OAuth 2.1 `S256` PKCE listener, DPAPI/OS keyring token vault, 5-hour quota-header tracker, and Tier A/B/C model router. | Integrates as `crates/interlinked-broker` backing `CoordinatorProvider` alongside `interlinked acp-proxy` and `interlinked-brain`. |
| **`crates/il-mesh-auth`** | Noise/TLS 1.3 QUIC P2P handshake exchanging `IdentityNode` + `DeviceDelegation` over LAN multicast, `stun.cloudflare.com:3478` hole punching, and `cloudflared` fallback. | Aligns directly with Phase 3 Step 3D (`NeoGit` `xcr-p2p` discovery, `WireFrame` priority channels, and 1-RTT RIBLT/sketch sync). |
| **`.interlinked/{cortex.toml, shards, gates}`** | Root ~250-token index, lazy 300–500 token symbol-anchored shards, and graduated `0`-token `.ast` gates. | Reconciles with `.agents/interlinked.toml` (single tracked human config) while persisting shards, `staging.jsonl`, and `.ast` gates inside `Stria` / `refs/notes/interlinked/*` materialized into `$GIT_COMMON_DIR/interlinked/cortex.bin` (`ILCX`) so both `--posture stealth` and `--posture team` keep the working tree clutter-free. |
| **120 FPS Native GPU Editor (`wgpu` / `gpui` + `Taffy`)** | 4-in-1 Sovereign Forge GUI hosting `15–50+` `mmap` projects with Multi-Skin lenses and Causal Review Capsules. | Keeps `interlinked-{core,policy,jit,gates,cortex}` and `stria-*` **100% zero-third-party-dep** (exposing `interlinked lsp` + `acp-proxy` in Phase 3C), while housing GPU/windowing dependencies (`wgpu`/`gpui`) in an outer `crates/interlinked-forge` workstation shell linking the zero-dep core crates directly in-process. |
