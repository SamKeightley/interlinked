# **NeoGit — Mesh-Native Version Control Notes**

**Source:** Consolidated from the NeoGit Gemini Notebook (Mesh-Native Version Control chat, 2026-12-29).

## **Core Thesis**

Shift version control from static dead snapshots (Git's 2005 patch-queue mental model with 5 separate zones: working directory, staging index, stash, local branch graph, and remote tracking branches) to a **living, stateful mesh-native repository** built for both intuitive human ergonomics and minimal-token AI agent swarms.

## **Why Legacy VCS Bleeds AI Agent Tokens**

1. **Monolithic File Granularity:** Agents read 800-line files to edit 12-line helpers, re-billing irrelevant context across turns.
2. **Unified Diff Fragility:** Exact line-offset arithmetic causes retry loops when hunks fail to apply.
3. **Parallel Agent Blindness:** Concurrent agents on isolated worktrees collide on shared interfaces at merge time.
4. **Lost Negative Knowledge:** Failed approaches and dead-end hypotheses vanish instead of attaching to symbols as durable memory.

## **4-Layer Living Repo Blueprint**

1. **Dual-Speed State:** Live ephemeral *Shadow Streams* (delta-CRDT gossip overlay; ambient editor presence without breaking peers' builds) + *Verified Checkpoints* (signed Merkle graph milestones once checks pass).
2. **Polyglot Symbol-Addressed Storage:** Content-addressed AST symbols projected onto normal files on disk. Agents use surgical RPC/MCP calls (get_symbol(id, context_depth=1), replace_symbol(id, code)) rather than full-file reads or line diffs.
3. **Mesh-Wide Semantic Intent Leases:** Soft, expiring signed leases broadcast before edits so orchestrators route parallel agents to non-overlapping call-graph nodes.
4. **Compact Transition Capsules & Mesh Attestations:** Schema-typed structural deltas (RENAMED, MODIFIED_SIGNATURE, ADDED_CALL), dead-end breadcrumbs (avoided:), and signed ATTEST_PASS receipts from idle mesh nodes.

## **Reusing xcr-org Zero-Dependency Primitives**

| XCR Module | Role in Credits (XCR) | Role in NeoGit Living Repo |
| :-: | :-: | :-: |
| mainline_dht + lan_multicast + nat_hole_punch | Zero-server node rendezvous & NAT traversal | Clone/sync by repo_id with instant LAN sync & hole-punched remote peers |
| GossipSketchTracker (sketch_reconcile.rs) | Homomorphic fingerprints + 256-ID sketches | Replaces git fetch packfile negotiation; 1–2 RTT missing AST/blob reconciliation |
| WireFrame (ChannelTag + ReceivePriority) | Priority-queued multiplexed frames | Separates Intent Leases & Shadow Streams from bulk lz77.rs blob backfill |
| AgilePeerIdentity + cold_sign_wire | Post-quantum node auth & threshold signing | Mainline checkpoint keys for humans; scoped subkeys for AI agents |
| DiskStateStore + WalRecord + LedgerUndoLog | 7-level LSM state, WAL replay, rollbacks | Content-addressed symbol/blob store + local timeline WAL (replaces stash/reflog) |
| PartitionOfflineAllowance + dtn:// bundles | Partition resilience | Offline coding & air-gapped agent sandboxes reconciled via sketch diffs |

## **Open Design Fork**

  - **Option A — Zero External Crates:** Pure-Rust Sans-I/O lexical/brace/indent structural chunker (~1.5k–2.5k LOC) + optional out-of-process WASM/LSP plugins.
  - **Option B — Embedded Grammars (Tree-sitter) in Outer Shell:** Keep neogit-protocol pure zero-dep Sans-I/O while linking incremental AST parsers in the CLI/daemon layer.
