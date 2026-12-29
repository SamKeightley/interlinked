---
name: design-and-modularize
description: Designs subsystems and splits files via 4-tier seams, Design-It-Twice, and Parnas secrets. Use on new boundaries or splits. Skip cosmetic renames.
---

# Design Pattern Selection & Scientific File Splitting

Pick the right paradigm from line 1 and split source files by real architectural boundaries.

## Skip
Skip when the change is a cosmetic rename, comment, or formatting edit with no new subsystem, pattern choice, or file-split decision.

## Part 0: Simple, Essential, Uncomplected
- **Essential vs accidental:** Keep domain-required rules. Reject new mutable state, incidental caches, or control flags the invariant does not need.
- **Simple vs easy:** Choose the construct with one role and one concept. If a familiar shortcut braids two independent change axes, it is complected—untangle before adding code.
- **Decidable checks:** (1) Can you name the single reason this module changes? (2) Does deleting this state/flag leave the invariant intact? (3) Does changing A force an unrelated edit to B?

## Part 1: Pattern Selection Matrix

| Problem Shape | Optimal Pattern | Avoid Using |
| :--- | :--- | :--- |
| Finite states, protocol steps, error variants | **ADTs + Exhaustive Match / Typestate** | Deep inheritance or stringly-typed flags |
| Network protocols, consensus, storage/WAL | **Sans-I/O State Machine + Effect Queue** | Async callbacks invoking sockets/clocks |
| Business rules + external DB/HTTP/UI | **Functional Core, Imperative Shell** | Active-record I/O inside domain methods |
| Homogeneous entities / real-time hot paths | **Data-Oriented / SoA + Generational Handles** | Pointer-chasing object graphs |
| Isolated mutable concurrent state | **Message Passing / Bounded Channels** | Shared `Arc<Mutex<T>>` webs |
| Compilers, parsers, codecs, ETL | **Immutable Multi-Pass Pipeline** | One mutating God-struct |
| Evolving features & external SDKs | **Vertical Slice + Anti-Corruption Layer** | Anemic `controllers/services` layers |
| Replacing risky legacy subsystems | **Strangler Fig + Characterization Tests** | Big-bang rewrites |

## Part 2: 4-Tier Dependency Seams, Design-It-Twice & Deletion Test

- **Classify every boundary before adding traits/interfaces:**
  1. **Tier 1 — In-memory pure domain:** Direct concrete types/functions; zero ceremonial interfaces.
  2. **Tier 2 — Local module/process boundary:** Narrow module facade hiding internal data structures; forbid 1-implementation traits unless `>= 2` concrete production adapters exist (**Two-Adapter Seam Rule**).
  3. **Tier 3 — Owned cross-service/DB contract:** Explicit versioned contract + port paired with an in-memory fake sharing one conformance suite.
  4. **Tier 4 — Unowned third-party SDK/wire boundary:** Wrap immediately in a caller-owned narrow port/ACL so vendor SDK types and wire DTOs never leak past the leaf adapter.
- **Design-It-Twice (`>= 3` Divergent Sketches for Tier 3 Seams):** Before locking a Tier 3 architectural boundary, write `>= 3` genuinely distinct interface sketches (varying state ownership, pull vs. push, or batch vs. stream granularity) and compare **caller ergonomics**, **hidden temporal/schema coupling**, and **mock-free testability**.
- **Deletion Test Oracle:** Confirm deep-module hiding by verifying that replacing or retiring a backing strategy deletes/swaps one leaf adapter with **`0` caller diffs**.

## Part 3: When to Split (Parnas + Connascence)

### Split When (Any Hold)
1. **Distinct Design Secrets:** Two regions change for different reasons.
2. **Strong Connascence:** Internal structure or call order leaks across unrelated code—encapsulate and weaken connascence (Identity → Value → Timing → Execution → Algorithm, then static Position → Meaning → Type → Name).
3. **Trust/Safety Boundary:** `unsafe`/FFI, OS I/O, or `*_attack_tests` vs. safe cores.
4. **Independent Ownership:** Sub-capabilities that should not collide in parallel work.

### Keep Together When
1. **Single Change Vector:** Types always change in lockstep.
2. **Forced Visibility:** Split would mark internals `pub`.
3. **Shallow Wrapper:** New public API is nearly as complex as the implementation.
4. **Cold Low-Fan-In Module or Hub Magnet:** `git log` churn × inbound fan-in is low, or extracting would create a catch-all `utils`/`helpers` bucket or barrel `index` re-export hub.

## Steps When Splitting
1. Scope by `git log` churn × inbound fan-in (`interlinked map`); name the design secrets; confirm the split shrinks visibility and connascence and passes the **Deletion Test**.
2. Pin behavior with existing or characterization tests (`safe-refactor`).
3. Extract one vertical slice per `refactor:` commit; keep `lib.rs`/`mod.rs` as a narrow domain facade (never an indiscriminate barrel re-export hub).
4. Re-run `Single → Affected` tests, complexity/dead-code checks, and runtime cycle checks (excluding erased `import type` / `TYPE_CHECKING` type-only edges).
