---
description: Structural health standards covering essential vs accidental complexity, simple vs easy complecting checks, churn-weighted fan-in scoping, 4-tier dependency seams, two-adapter deletion tests, Parnas/Connascence file splitting, pattern selection, and Day-1 Quality Ratchets.
---

# Architecture Health & Day-1 Quality Ratchet

> Extends core [`engineering.md`](./engineering.md) with decidable modularization and quantitative ratchet gates.

- **Skip:** Typo-only, comment-only, or formatting diffs that do not change module boundaries, state, control flow, or public interfaces.
- **Essential vs accidental complexity (Out of the Tar Pit):** Keep **essential** domain rules. Kill **accidental** state and control: incidental mutable caches, flag-driven control flow, and order-dependent setup that the domain does not require. Decidable check: if deleting a piece of state or a control flag leaves the domain invariant intact, it is accidental—remove or isolate it.
- **Simple vs easy (Simple Made Easy):** Prefer **simple** (one role, one concept, uncomplected) over **easy** (familiar, nearby, or quick to type). Complecting check: if changing A forces a simultaneous change to unrelated B (state + control, identity + value, policy + mechanism), split the braid. Do not add a construct just because it is the local habit.
- **Churn × fan-in modularization gate:** Rank brownfield refactoring candidates by `git log` commit churn × inbound static dependency fan-in (`interlinked map` / import graph) before proposing splits; prioritize high-churn high-fan-in hotspots where independent change axes collide, and leave stable low-churn modules untouched regardless of size.
- **Parnas + Connascence file splitting:** Split by distinct *design secrets* (independent change axes, trust/I/O/`unsafe` boundaries, disjoint ownership)—never by arbitrary line counts, and never when splitting forces internals `pub` or breaks a single change vector. Refactor strongest dynamic connascence down to weakest static connascence (`design-and-modularize`).
- **Deletion Test & Two-Adapter Seam Rule:** Validate deep modules via the **Deletion Test**—replacing or retiring a backing strategy must delete or swap one leaf adapter with **`0` caller diffs**. Forbid single-implementation traits/interfaces unless `>= 2` concrete production adapters exist or the boundary isolates an external Tier 3/4 I/O seam for deterministic in-memory testing.
- **4-Tier Dependency Seams & Design-It-Twice:** Classify every boundary before adding indirection—**Tier 1** (in-memory pure domain: direct concrete calls, zero ports), **Tier 2** (local module/process boundary: narrow facade), **Tier 3** (owned cross-service/DB contract: versioned schema + fake-tested port), and **Tier 4** (unowned third-party SDK/wire boundary: wrap in a caller-owned narrow port/ACL so vendor types never leak inward). Before locking any Tier 3 architectural seam, sketch **`>= 3` genuinely divergent interfaces** (varying state ownership, granularity, or pull vs. push) and compare caller ergonomics, hidden coupling, and mock-free testability.
- **No barrel hubs & runtime-true cycle checks:** Forbid catch-all `utils`/`helpers`/`common` buckets and barrel `index` re-export hubs that magnetize cyclic imports. Strip or ignore erased type-only imports (`import type`, `TYPE_CHECKING`) in cycle gates so compile-time-only type references are never false-flagged as runtime initialization cycles.
- **Right pattern for the problem shape:** ADTs/Typestate, Sans-I/O, Functional Core/Imperative Shell, Data-Oriented/SoA, Bounded Channels/Actors, Immutable Pipelines—via `design-and-modularize`.
- **Day-1 Quality Ratchet (One-Way Gate):** Baseline on Commit #1 (or current brownfield debt); no PR may regress:
  - Cognitive Complexity `<= 10–15`
  - Clone ceiling via `jscpd` (respect Knowledge-DRY and Rule of Three)
  - Zero dead code; one-way downward lint-suppression cap
  - Architectural fitness functions for import/layer direction

## Kill-List
- New mutable state or control flags with no essential domain invariant.
- Abstractions that complect two independent change axes because they were easy to add.
- File splits by line count, or splits that widen visibility.
- Single-implementation traits/interfaces without `>= 2` concrete adapters or a Tier 3/4 I/O test seam, or Tier 3 seams locked from a single sketch.
- Catch-all `utils`/`helpers` buckets and barrel `index` re-export hubs that create cyclic import magnets.
