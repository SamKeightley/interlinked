# Git-Native Multi-Agent Shared Cortex Architecture

- **Source Artifacts:**
  - Google Doc: [Git-Native Multi-Agent Shared Cortex Architecture](https://docs.google.com/document/d/1KSAsFqmsUQ1Ga-hnEKTgw8mrcj6zlgtByO_mKTitPWc/edit) (Drive Folder `01 — Interlinked Architecture & Audits`)
  - Appendix Baseline: [GitHub Snapshot — SamKeightley/interlinked (v21.3.0)](https://docs.google.com/document/d/17Xu3oobhkiw-JDWKOqdVZ2S5XlbxE5uaC_wNyjsHLIk/edit) (`2026-12-29`)
- **Primary Module Targets:** `crates/interlinked-core/src/shared_cortex.rs` (v21.0 bundle) evolving into `crates/interlinked-cortex` (Phase 3B / v22; see [`01-interlinked-v22-architecture.md`](./01-interlinked-v22-architecture.md) and [`06-site-implementation-plan.md`](./06-site-implementation-plan.md))
- **Design Goal:** Provide `N` concurrent coding agents and human developers across local `git worktree` checkouts, CI runners, and remote clones with a real-time, conflict-free shared knowledge base using **zero external cloud servers or databases** — 100% invisible inside `.git/` with zero working-tree dirtiness.

---

## 1. Problem Statement: Why Working-Tree State Fails Multi-Agent Swarms

A standard Git repository isolates state by branch and working tree. While ideal for source code mutations, branch-bound working-tree state induces severe **coordination amnesia** when `N` parallel coding agents operate concurrently across local worktrees or distributed clones:

1. **Pre-Merge Amnesia on Tracked Files:** Tracked negative-memory and audit ledgers such as `docs/TOMBSTONES.md` and `docs/assurance-ledger.md` remain invisible to peer agents working on sibling branches until a pull request merges to `main`. Parallel workers independently rediscover the exact same architectural dead-ends.
2. **Checkout Siloing on Untracked Files:** Untracked operational files such as `.agents/handoff.md`, `.agents/.receipt.json`, `.agents/.state.json`, and PID-bound task leases remain trapped inside a single local directory checkout rather than spanning sibling `git worktree` directories or remote machines.
3. **Merge & CI Storms on Naive State Branches:** Checking out a shared coordination branch, mutating a monolithic JSON or SQLite file, committing, and pushing dirties `git status`, triggers redundant GitHub Actions CI runs on every heartbeat, and guarantees line-level or binary merge conflicts under concurrent writes.

---

## 2. Trade-Off Analysis of the 5 GitHub Storage Substrates

To eliminate external database dependencies while preserving deterministic multi-agent synchronization over standard Git remotes, all five storage substrates natively supported by Git and GitHub were evaluated across read/write mechanics, visibility latency, `N`-agent contention, `.git` bloat / CI noise, and optimal data class:

| Storage Plane | Read / Write Mechanism | Cross-Clone Visibility | Merge Contention (`N` Agents) | `.git` Bloat & CI Noise | Optimal Data Class |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1. Tracked Sharded Files on Branches** | Standard files in `docs/` or `.agents/`, ULID-sharded | Delayed until PR merges to `main` | Low if ULID-sharded; severe if single-file | Triggers branch CI; permanent commit history | Durable ADRs, audited rules, release fragments |
| **2. Local `$GIT_COMMON_DIR`** | Direct file / WAL / `mmap` I/O in `.git/interlinked/` | Immediate across all same-machine `git worktree` checkouts | Sub-millisecond OS file locks / atomic `rename` | Zero Git objects; zero CI runs | Sub-second local swarm locks, `mmap` symbol/AST index |
| **3. Orphan State Branch (`_agents/state`)** | Git plumbing (`hash-object`, `mktree`, `commit-tree`, `push`) | Immediate globally on `git fetch` | Low with tree-union CRDT CAS retry | Triggers wildcard branch CI unless explicitly excluded | Cross-machine task leases, ephemeral swarm state |
| **4. Hidden Git Notes Refs (`refs/notes/interlinked/*`)** | Direct Git plumbing writes to `refs/notes/interlinked/peers/<id>` | Immediate globally once fetch refspec is configured | **Zero-conflict** per-peer namespaces + OR-Set union | Invisible in branch/PR UI; **zero default CI noise** | Shared Tombstones, symbol invariants, verification receipts, bandit deltas |
| **5. Commit-Bound Append Log / Trailers** | `Interlinked-*` commit trailers or `.agents/cortex.jsonl` (`merge=union`) | Travels automatically with `git push` / `git pull` | Near-zero with 1-line JSONL + `.gitattributes` `merge=union` | Audited alongside code diffs in PRs | Commit-verified architectural contracts & perf baselines |

**Architectural Synthesis:** No single plane covers sub-millisecond local `PreToolUse` latency, zero-CI global pre-merge gossip, and permanent commit-bound provenance simultaneously. The Shared Cortex combines **Plane 2 (`$GIT_COMMON_DIR/interlinked/`)**, **Plane 4 (`refs/notes/interlinked/peers/*`)**, and **Plane 5 (`Interlinked-*` trailers / capsule notes)** into a unified 3-Tier Hot / Warm / Cold pipeline.

---

## 3. Core Unlock: Bypassing the Working Tree with Git Plumbing + Tree-Union CRDTs

Underneath branches, `.git/index`, and working-tree checkouts, `.git/objects` operates as a content-addressed Merkle object database replicated natively across any Git host (GitHub, GitLab, bare SSH, or local remotes) with zero workspace overhead.

### 3.1 Zero-Checkout Plumbing Read/Write Path

An agent actively editing source files on branch `feat/auth` reads and writes shared swarm facts without switching branches, touching `.git/index`, or dirtying `git status`:

1. **Write Fact Blob:** Serialize a compact canonical JSON record and pipe it directly into `git hash-object -w --stdin` (or write a zlib-framed `blob <len>\0<payload>` loose object directly from Rust) to obtain `<blob_sha>`.
2. **Update Peer Subtree:** Insert `<blob_sha>` into the acting peer's monotonic subtree under `refs/notes/interlinked/peers/<peer_uuid>` via `git mktree` -> `git commit-tree` -> `git update-ref` (preserving existing tree entries when extending a peer namespace).
3. **Replicate Atomically:** Push `refs/notes/interlinked/peers/<peer_uuid>` directly to `origin` (single-writer fast-forward), or execute a `--force-with-lease` Compare-And-Swap (CAS) retry on a consolidated ref by computing deterministic in-memory Merkle tree-unions with zero text diffing.
4. **Configure Refspec Once (`interlinked init`):** Register `+refs/notes/interlinked/*:refs/notes/interlinked/*` (or peer-isolated `+refs/notes/interlinked/peers/*:refs/notes/interlinked/remotes/*`) in `.git/config` under `[remote "origin"]` so standard `git fetch` synchronizes peer objects automatically, then stream payloads at high throughput via persistent `git cat-file --batch`.

#### Reference 4-Step Zero-Checkout Plumbing Sequence

```sh
# 1. Create a content-addressed fact payload inside .git/objects (zero index/worktree touch)
BLOB_SHA=$(printf '%s\n' '{"ulid":"01HXYZ1234","kind":"DeadEnd","symbol_scope":["auth::verify"],"assertion":"Stateless JWT refresh without jti replay cache allows token replay under clock skew","superseded_by":null,"created_at":1767000000}' | git hash-object -w --stdin)

# 2. Stage into a virtual tree entry (merged with existing peer tree entries if present)
TREE_SHA=$(printf "100644 blob %s\tfacts/dead_ends/01HXYZ1234.json\n" "$BLOB_SHA" | git mktree)

# 3. Create a decoupled commit object parented to the prior peer state
PARENT_REF=$(git rev-parse --verify refs/notes/interlinked/peers/agent-alpha 2>/dev/null || printf "")
if [ -z "$PARENT_REF" ]; then
  COMMIT_SHA=$(git commit-tree "$TREE_SHA" -m "cortex: record verification dead-end")
else
  COMMIT_SHA=$(git commit-tree "$TREE_SHA" -p "$PARENT_REF" -m "cortex: record verification dead-end")
fi

# 4. Atomically advance the isolated peer notes ref
git update-ref refs/notes/interlinked/peers/agent-alpha "$COMMIT_SHA"
```

#### `.git/config` Refspec Wiring (`interlinked init --posture team`)

```ini
[remote "origin"]
    url = git@github.com:SamKeightley/interlinked.git
    fetch = +refs/heads/*:refs/remotes/origin/*
    fetch = +refs/notes/interlinked/*:refs/notes/interlinked/*
```

### 3.2 Conflict-Free Replicated Data Model (OR-Set + Single-Writer Registers)

Every peer writes exclusively to its own `refs/notes/interlinked/peers/<peer_uuid>` namespace; cross-peer state materializes locally as a deterministic join-semilattice (`L, ⊔`) combining **Single-Writer Lease Registers** and an **Observed-Remove Fact Set (OR-Set)**.

1. **Per-Agent Lease Registers (`agents/<agent_uuid>/lease.json`):**
   - **Single-Writer Principle:** Only `<agent_uuid>` mutates its lease path, eliminating write-write conflicts by construction.
   - **Payload:** Active file globs and AST symbol scopes, `worktree_id`, Hybrid Logical Clock (HLC) / Unix `heartbeat_epoch_ms`, `ttl_ms`, and active session goal. Expired leases (`now_ms > heartbeat_epoch_ms + ttl_ms`) are treated as released during local read evaluation without requiring synchronous deletion commits.
2. **Observed-Remove Fact Set (`facts/<kind>/<ulid>-<sha8>.json`):**
   - **Monotonic Append-Only Records:** Captures `Invariant`, `DeadEnd` (pre-merge Tombstones), `PerfBaseline`, and `ContractDrift` facts keyed by `(ulid, sha8_content_digest)`.
   - **Tombstone Retractions:** Retractions and amendments never mutate or rewrite prior blobs; they append a new `FactRecord` (or explicit retraction entry) whose schema supersedes the prior `ulid` (or marks `superseded_by: Some(new_ulid)` during index projection).

#### Canonical Rust Schema (`crates/interlinked-core/src/shared_cortex.rs`)

```rust
#![forbid(unsafe_code)]

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactRecord {
    /// Lexicographically sortable 26-char ULID (or HLC-prefixed monotonic ID).
    pub ulid: String,
    /// Epistemic category governing PreToolUse and LSP surfacing rules.
    pub kind: FactKind,
    /// Canonical file globs or AST symbol identifiers (e.g., `["auth::verify"]`).
    pub symbol_scope: Vec<String>,
    /// Concise <= 45-token falsifiable invariant or dead-end failure reason.
    pub assertion: String,
    /// Optional ULID of a newer FactRecord that retracts or supersedes this entry.
    pub superseded_by: Option<String>,
    /// Monotonic creation timestamp (Unix epoch seconds / HLC physical component).
    pub created_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FactKind {
    Invariant,
    DeadEnd,
    PerfBaseline,
    ContractDrift,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentLeaseRecord {
    pub agent_uuid: String,
    pub worktree_id: String,
    pub file_globs: Vec<String>,
    pub symbol_scope: Vec<String>,
    pub heartbeat_epoch_ms: u64,
    pub ttl_ms: u64,
}
```

#### Semilattice Convergence & Phase-0 `SP-05` Fixed-Point Extension

- **OR-Set Join Law:** Given peer fact sets `F_a` and `F_b` keyed by `id = (ulid, sha8)`, the merged set is `F_a ∪ F_b`, and the active projection is `{ f ∈ (F_a ∪ F_b) | ¬∃ g ∈ (F_a ∪ F_b) : g.supersedes(f.ulid) }`. Union and supersession filtering are **idempotent** (`S ⊔ S = S`), **commutative** (`S_a ⊔ S_b = S_b ⊔ S_a`), and **associative** (`(S_a ⊔ S_b) ⊔ S_c = S_a ⊔ (S_b ⊔ S_c)`).
- **Commutative Bandit Extension (`SP-05` / v22 `crates/interlinked-cortex`):** When sufficient-statistic contextual bandit deltas `(ΔA_peer, Δb_peer)` are replicated alongside `FactRecord` entries under `refs/notes/interlinked/peers/<peer_uuid>`, floating-point `f64` decay is strictly forbidden (out-of-order `γ`-decay breaks associativity). All bandit accumulators use **`i128` fixed-point** integer scaling (or epoch-bucketed integer sums) so peer merges commute bit-identically across all sync orderings.

---

## 4. The 3-Tier Hot / Warm / Cold Shared Cortex Pipeline

```mermaid
flowchart TD
    subgraph Hot["Tier 1: Hot Local Speed Layer ($GIT_COMMON_DIR/interlinked/)"]
        WAL["pending.jsonl / scratch.wal (Session Scratch)"]
        IDX["index.bin / cortex.bin (mmap Symbol & Path Lookup)"]
    end

    subgraph Consumers["Sub-Millisecond Local Consumers (< 1 ms)"]
        PTU["PreToolUse Hook & MCP Server"]
        LSP["Editor LSP Hover Cards & Gutter Diagnostics"]
    end

    subgraph Warm["Tier 2: Warm Cross-Clone Replication"]
        NOTES["refs/notes/interlinked/peers/<peer_uuid> (OR-Set + Single-Writer Leases)"]
    end

    subgraph Cold["Tier 3: Cold Commit-Sealed Provenance & Compaction"]
        TRAIL["Interlinked-* Commit Trailers & Commit Capsule Notes"]
        SNAP["refs/notes/interlinked/snapshot (Rootless Orphan GC Compaction)"]
    end

    WAL -->|"Distill high-signal facts"| NOTES
    WAL -->|"commit-msg / post-commit"| TRAIL
    NOTES -->|"git fetch / post-merge incremental re-index"| IDX
    TRAIL -->|"post-commit / post-merge re-index"| IDX
    NOTES -->|"Periodic parentless compaction"| SNAP
    IDX --> PTU
    IDX --> LSP
```

### 4.1 Tier 1 — Hot Local Speed Layer (`$GIT_COMMON_DIR/interlinked/`)

- **Cross-Worktree Root Resolution:** Running `git rev-parse --git-common-dir` resolves the single shared root `.git/` directory across all local `git worktree` checkouts on the machine (whereas `$GIT_DIR` points only to `.git/worktrees/<name>`).
- **Local Resident Files:**
  - `$GIT_COMMON_DIR/interlinked/leases/`: Sub-millisecond local PID/worktree task leases updated via atomic write-temp-and-rename.
  - `$GIT_COMMON_DIR/interlinked/pending.jsonl` (and `scratch.wal`): Append-only local session scratch buffer absorbing high-frequency raw compile/test observations without creating loose Git objects on every tool call.
  - `$GIT_COMMON_DIR/interlinked/index.bin` (extended to 64-byte `ILCX`-header `cortex.bin` in v22): Memory-mapped (`mmap`) binary lookup table indexed by normalized path hash and AST symbol identifier.
- **Agent Integration (`PreToolUse` & MCP):** Before an agent edits or inspects a target file/symbol, `PreToolUse` and `interlinked mcp` query `index.bin` in `< 1 ms`, returning active peer leases and top-ranked `DeadEnd` / `Invariant` facts while preserving strict prompt token caps.
- **Editor Telemetry (`interlinked lsp` / Hover Cards):** Reads indexed symbol entries directly from the local `mmap` file to surface inline `ContractDrift` diagnostics, active peer symbol leases, and negative-space dead-end hover cards with zero LLM round-trips.

### 4.2 Tier 2 — Warm Cross-Clone Replication (`refs/notes/interlinked/peers/*`)

- **Per-Peer Isolation:** Replicates validated pre-merge dead-ends, symbol invariants, cross-machine swarm leases, and `i128` bandit deltas across remote developer workstations and CI shards via `refs/notes/interlinked/peers/<peer_uuid>`.
- **Zero UI & CI Pollution:** Piggybacks on standard `git fetch` and `git push` transports without appearing in GitHub branch dropdowns, polluting `git log` on code branches, or triggering branch-wildcard CI workflows.

### 4.3 Tier 3 — Cold Commit-Sealed Provenance & Snapshot Compaction

- **Commit-Sealed Provenance (`commit-msg`, `post-commit`, `post-merge`):**
  - Throughout an agent session, candidate friction and verification events accumulate in `$GIT_COMMON_DIR/interlinked/pending.jsonl`.
  - On commit finalization, lifecycle hooks distill verified invariants, performance baselines, and causal receipts into permanent `Interlinked-*` commit trailers or commit-attached capsule notes.
  - On `post-commit` and `post-merge` (fresh `git pull`), incremental re-indexing atomically rebuilds/updates `$GIT_COMMON_DIR/interlinked/index.bin` so newly pulled peer facts become immediately queryable.
- **Orphan Snapshot Compaction (`refs/notes/interlinked/snapshot`):**
  - To prevent unbounded `.git/objects` growth from long-lived per-peer commit chains, periodic compaction materializes the active live OR-Set projection (dropping expired `lease.json` blobs and retracted/superseded `FactRecord` entries) into a **parentless rootless orphan commit** on `refs/notes/interlinked/snapshot` and truncates folded peer histories, allowing standard `git gc` to reclaim obsolete blobs cleanly.

---

## Appendix A: Baseline Repository Snapshot — `SamKeightley/interlinked` (`v21.3.0`)

Captured `2026-12-29` via GitHub MCP Server (`17Xu3oobhkiw-JDWKOqdVZ2S5XlbxE5uaC_wNyjsHLIk`) as the authoritative repository baseline against which the Shared Cortex, Stria, and v21/v22 architectural upgrades are grounded:

- **Repository:** [SamKeightley/interlinked](https://github.com/SamKeightley/interlinked)
- **Default Branch:** `main`
- **Engine Architecture:** 100% Pure-Rust 2024 7-crate workspace (`interlinked-core`, `interlinked-policy`, `interlinked-jit`, `interlinked-gates`, `interlinked-sandbox`, `interlinked-mcp`, `interlinked-cli`); legacy Python dual-engine retired.
- **Root Repository Layout:** `AGENTS.md`, `BOOTSTRAP.md` (`19.8 KB`), `Cargo.toml`, `Cargo.lock`, `README.md` (`32.8 KB`), `RELEASE_NOTES.md` (`10.2 KB`), `manifest.json` (`37.2 KB`), `pack.schema.json` (`6.1 KB`), `clippy.toml`, `deny.toml`, `rustfmt.toml`, `crates/`, `docs/`, `evals/`, `assets/`, `release_notes/`, `scripts/`, `templates/`, `wiki/`.

### A.1 `v21.3.0` Catalog & Subsystem Baseline Metrics

| Catalog Tier / Baseline Metric | Live `v21.3.0` Count / Status | Key Additions & Verified Properties |
| :--- | :--- | :--- |
| **Ring 0 — Core Lifecycle Items** | `34` core items | Includes `pr-feedback-and-ci-resolve` and 18/18 active audit skill parity |
| **Ring 1 — Domain Packs** | `37` domains | Added `kernel-and-driver-engineering`, `compiler-and-toolchain-internals`, `media-audio-video`, `document-typography-and-layout`, `cad-geometry-and-procedural`, `virtualization-and-sandboxing` |
| **Ring 2 — Stack Packs** | `18` stacks | Added `blood` stack pack + 18/18 active audit skill & `NfaRegex` fitness parity |
| **Curated Presets** | `23` presets | Multi-pack compositions validated by pure-Rust `validate-kit` |
| **Frontier Theories Formalized** | `Theory 17` + Verification Laws | Fake-Testimony Invariant, Anchored Epistemic Contrast, Contrastive Sibling Bounds, RLVR/GRPO laws, restart-survival verification |

### A.2 Key Baseline Commit Ledger (`v21.1.0` -> `v21.3.0`)

| Commit | Date | Release | Architectural Deliverables Landed on `main` |
| :--- | :--- | :--- | :--- |
| `dccc0c0` | `2026-12-29` | `v21.3.0` (Docs) | Committed initial `docs/drive/` archive (7 Google Docs + `README.md`), `wiki/`, and `docs/frontier-theories.md` on top of `v21.3.0`. |
| `a6776ca` | `2026-12-29` | `v21.3.0` | Expanded catalog to `34` core items, `18` stacks (`blood` + 18/18 audit & `NfaRegex` fitness parity), `37` domains, and `23` presets; formalized Theory 17 (Fake-Testimony Invariant, Anchored Epistemic Contrast, Contrastive Sibling Bounds) + RLVR/GRPO and restart-survival verification laws. |
| `34b362a` | `2026-12-28` | `v21.2.x` | Restored deterministic upgrade recovery when local `.agents/` policy files are missing. |
| `e4e6417` | `2026-12-28` | `v21.2.0` | Mega-repo performance engine: `git ls-files -z` streaming enumeration, USL-bounded `std::thread::scope` parallelism, zero-allocation `GlobMatcher` & `NfaRegex` prefilters, `DirCaseCache`, `O(|diff|)` `Stop` hook evaluation, and release fat LTO. |
| `30ac559` | `2026-12-28` | `v21.1.x` | Recoverable autonomy policy and gitignored ephemeral session grants. |
| `d0c491f` / `3ccf298` | `2026-12-28` | `v21.1.0` | Dogfooded single-root `.agents/interlinked.toml`, unified v1 runtime hooks, 32-worker Streamable HTTP MCP pool, OS sandbox HAL (Unix PGID, Windows Job Objects, macOS Seatbelt), and Thompson-NFA linear-time fitness regex engine. |
