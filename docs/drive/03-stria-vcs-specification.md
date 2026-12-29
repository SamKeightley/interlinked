# **Stria (Canonically Renamed to `Drongo`) — Post-Jujutsu Concrete-Syntax & Causal-Layer VCS Specification**

> **Normative Rename Notice (`v22.1-master`):** Archived here under its original Google Drive draft codename (`Stria`), this VCS and P2P Mesh subsystem is canonically named **`Drongo`** (`crates/drongo-{cas,syntax,graph,fs,git,mesh}`, `.drongo/`, `.git/drongo/`, CLI `drongo` / `interlinked drongo`, 5 nouns: `Timeline`, `Layers`, `Milestones`, `Shadows`, `Forks`) in [`docs/SPECIFICATION.md`](../SPECIFICATION.md).

**Architecture Target:** Standalone 6-Crate Zero-Dependency Rust 2024 Workspace (#![forbid(unsafe_code)] across all graph/syntax/CAS/Git crates; OS Copy-on-Write FFI isolated strictly to stria-fs).  
**Deployment Modes:** Dual-Mode Symbiotic (.git/stria/ with lossless bidirectional Git and GitHub compatibility) or Standalone Native (.stria/ with zero Git runtime dependency).

# **1. Why Move Beyond Both Git and Jujutsu (jj)?**

Git exposed raw filesystem plumbing—Merkle trees, the staging .git/index, mutable ref pointers, detached HEAD, mid-rebase state deadlocks, and 1970s diff3 line heuristics—directly as its user interface. While modern revision control systems such as **Jujutsu (`jj`)**, **GitButler**, and **Pijul** systematically improved working-copy ergonomics, several foundational limits persist:

  - When operating over a Git backend, jj continues to inherit **whole-file text blobs**, necessitating auxiliary systems like Git LFS for binary assets, while retaining its operational log locally within .jj/ without native replication across git push.
  - Checking out a conflicted revision in jj emits syntax-breaking `<<<<<<<` conflict markers into working files, immediately halting language servers, background test runners, and compilation pipelines.
  - Neither Git nor jj models **AST symbols or call-graph contracts**: relocating a function across files while a concurrent collaborator modifies its implementation triggers spurious line-based conflict markers, whereas modifying a public function signature in config.rs while another branch introduces a call to the old signature in worker.rs merges without warning into a non-compiling build.

**Stria** shifts this topology: **a concrete-syntax graph combined with FastCDC chunks and an append-only causal DAG serves as the primary native data layer**, while Git objects (blobs, trees, commits, refs) function as a **lossless, bidirectional compilation target** materialized on demand.

# **2. The Five First-Principles Laws of Stria**

1. **Meaning Over Line Numbers (Lossless Concrete-Syntax Graphs):** Source files on disk represent transient projections. Stria versions persistent 128-bit **SymbolIDs** (fn, struct, class, impl, interface, CREATE TABLE) decomposed into tuples of (ContractHash, BodyHash, TriviaLayoutSidecar), seamlessly falling back to **FastCDC (4–64 KB)** content-defined rolling chunks for arbitrary prose and multi-gigabyte binary assets.
2. **Time Is Continuous, Not Episodic:** Every file save and local test runner exit code appends a microsecond delta to Stria's causal timeline/ oplog, eliminating working-copy anxiety and manual stash mechanics.
3. **Composition Over Checkout (The Layer Mixer):** Mutating branch pointers in place invalidates file modification timestamps (mtime), destabilizing incremental build caches (target/, .next/) and disrupting concurrent editing agents. Stria structures active work as **Striations (toggleable layers)** that can be soloed, muted, or concurrently composed.
4. **Failures & Verification Are First-Class History:** In alignment with Tombstone and Proof-of-Use design patterns, Stria associates discarded experiments (**Shadow Capsules**) and cryptographic test-pass attestations directly with affected SymbolIDs.
5. **Symbiotic Transport Agnosticism:** When deployed within .git/stria/, Stria projects idiomatic Git branches into refs/heads/\*, preserves a clean .git/index for IDE consumption, and mirrors its native semantic graph across standard GitHub remotes via refs/notes/stria/peers/\*. In standalone .stria/ mode, it synchronizes in one round trip over S3/R2 endpoints or peer-to-peer QUIC streams via **Rateless Invertible Bloom Lookup Tables (RIBLT)**.

# **3. Dual-Mode Storage Topology & Bijective Git Bridge**

```text
Mode A — Standalone Native (.stria/)          Mode B — Git-Symbiotic (.git/stria/)
project/                                      project/
├── src/                                      ├── src/
└── .stria/                                   └── .git/
    ├── cas/        # BLAKE3 FastCDC + CST        ├── objects/          # Projected Git blobs/trees/commits
    ├── timeline/   # Append-only causal oplog    ├── index             # Synced for IDEs & clean git status
    ├── striations/ # Active layer definitions    ├── refs/
    ├── shadows/    # Discarded dead-end diffs    │   ├── heads/        # Projected Git branches
    └── graph.idx   # Mmap symbol + call index    │   └── notes/stria/  # Replicated native Stria DAG
                                                  └── stria/            # Native engine + bijective SHA map
```

  - **Stria to Git (`stria save` / `stria sync`):** Synthesizes byte-exact source documents from (SemanticSymbolGraph + TriviaLayoutSidecar), generates standard Git tree and commit structures, updates .git/index alongside refs/heads/<layer>, and packages native metadata (including SymbolIDs, chunk manifests, Shadow Capsules, and verification receipts) into refs/notes/stria/\*.
  - **Git to Stria (Direct `git commit` / `git pull` interoperability):** Evaluates .git/refs/heads/\* and .git/index state against bridge.map in under two milliseconds, parses incoming Git tree objects into native syntax symbols and rolling chunks, reconciles SymbolID mappings, and appends a corresponding event to timeline/.
  - **Cord-Cutting Portability (`stria detach-git` / `stria attach-git`):** Decouples from or reconstructs .git/ dynamically throughout repository lifecycles without altering internal causal history.

# **4. Comparative Matrix & Frontier Capabilities**

| **Capability** | **Git** | **Jujutsu (jj)** | **Stria (Post-jj Native Engine)** |
| :-: | :-: | :-: | :-: |
| **1. Atomic Change Unbraiding** (stria unbraid) | Manual staging via git add -p hunk selection | Manual commit splitting via jj split | Calculates connected components over the **Symbol Call/Type DAG** of current modifications to automatically partition tangled edits into distinct, compiling layer pull requests. |
| **2. Superposition Conflicts** (stria test --forks) | Injects inline `<<<<<<<` syntax markers; halts operations | Stores conflicts as first-class commit states; emits markers on checkout | Maintains syntactically valid source files through **runtime/environment AST forks** or dual CoW projections, running test permutations across alternate paths concurrently. |
| **3. Ambient Ghost-Merge Radar** | Collisions detected during remote integration or PR review | Collisions detected locally post-fetch or rebase | Background processes broadcast salted (SymbolID, ContractChangedBool) tuples on write, issuing workspace alerts when concurrent branches alter a signature under active consumption. |
| **4. Sub-Millisecond Causal Fault Rewind** (why-broke / rewind --green) | Sequential git bisect over historical commits requiring full recompilations | Inspection via jj op log followed by jj bisect | Intersects test failure call graphs directly with symbol modification logs; rewind --green restores the most recent passing state across uncommitted and committed changes alike. |
| **5. Negative-Space History** (stria shadows <sym>) | Discarded changes vanish upon git checkout -- . | Discarded paths drop out on jj abandon | Reverting away from an invalid build or benchmark attaches the abandoned delta and diagnostics as a **Shadow Capsule** on that SymbolID, preventing redundant failure loops. |
| **6. Build-Cache Layer Toggling** | Branch checkout invalidates file modification timestamps, forcing rebuilds | Worktree updates mutate all divergent files | Activating or deactivating striations modifies exclusively target files via OS Copy-on-Write reflinks, resetting deterministic (SymbolID, ContractHash) timestamps to maintain compiler caches. |
| **7. Layout-Preserving Formatting Lenses** | Divergent formatting choices cause persistent diff churn | Source line churn persists across reviews | Separating TriviaLayoutSidecar enables customized local code formatting while ensuring stria save reproduces canonical, project-standard byte streams. |

# **5. Human Mental Model (5 Nouns, 6 CLI Commands)**

Stria discards the staging index, temporary stashes, detached HEAD pointers, rebase rebinding procedures, and forced branch pushing. The interface centers on five primary entities: **Timeline**, **Striations (Layers)**, **Milestones**, **Shadows**, and **Forks**.

```bash
stria init                        # Embed invisibly inside .git/stria/ (or --native for zero-Git .stria/)
stria layer new feat-billing      # Create & activate a striation (also: on, off, solo, mix)
stria unbraid                     # Auto-partition tangled working edits into minimal compiling layers
stria rewind --green              # Scrub timeline to last passing test run (or `rewind 15m`, `redo`)
stria save "Add currency guards"  # Stamp a Milestone + attach test/gate verification receipts
stria sync                        # Reconcile with GitHub (.git bridge) or native S3/QUIC RIBLT remote
```

# **6. Two-Stage Structural Parser & 6-Crate Rust Workspace Blueprint**

## **6.1 Sub-Millisecond Symbol Identity & Contract-Cone Conflict Calculus**

  - **Structural Tracking Across Scope Moves:** An integrated lexical scanner evaluates declarations across Rust, TypeScript, JavaScript, Python, Go, C/C++, Zig, and SQL at sub-millisecond per megabyte throughput. Renamed declarations resolve via De Bruijn normalized BodyHash; refactored implementations match using (ParentScope, SignatureHash, CallNeighborhood) Jaccard similarity metrics with an acceptance threshold of 0.75 or higher.
  - **Algebraic Commutativity:** A striation relocating a function between modules (a Location + Trivia adjustment) commutes automatically with a concurrent striation applying an internal bugfix to that same function's BodyHash.
  - **Contract-Cone Verification:** If a striation modifies a function's ContractHash in an interface definition while a parallel striation introduces a call invocation against that symbol elsewhere, Stria flags a **Contract Drift Warning** irrespective of whether line collisions exist.
  - **Granular Multi-Agent Coordination:** Concurrent language agents lease distinct SymbolIDs via Stria's Model Context Protocol (MCP) server, allowing multiple processes to modify separate routines within a single source file without collision.

## **6.2 6-Crate Zero-Dependency Rust 2024 Topology**

  - **`stria-cas`:** Pure-Rust SHA-256 and BLAKE3 content-addressed store, Gear-table **FastCDC** rolling chunk engine, streaming delta compression, and **Rateless IBLT** sketch synchronization primitives.
  - **`stria-syntax`:** Lossless Red/Green concrete syntax decomposition engine generating SymbolID, normalized ContractHash, BodyHash, TriviaSidecar, and symbol call graph edges.
  - **`stria-graph`:** Commutative layer patch algebra, connected-components unbraiding solver, contract drift detection algorithms, Superposition Fork state coordinator, and Shadow Capsule retention store.
  - **`stria-fs`:** Operating system Copy-on-Write projection layer (utilizing macOS APFS clonefile, Linux Btrfs/XFS FICLONE, and verified atomic fallbacks) maintaining deterministic mtime integrity for compiler caches.
  - **`stria-git`:** Zero-dependency implementation of .git/objects parsing (loose and RFC 1951 deflate packfiles), .git/index v2 synchronization, and refs/notes/stria/\* transport protocols.
  - **`stria-cli`:** Human terminal interface, raw-mode terminal UI for layer orchestration, Language Server Protocol (LSP) diagnostics provider, and Model Context Protocol (MCP) symbol management engine.
