# 02. Dual-Sympathy Code & Software Architecture

> How to write code that is simultaneously effortless for humans to maintain, maximally token-efficient for AI agents to scan and reason about, and structurally sound from Day 1.

← [01. Context Engineering](./01-context-engineering-and-hub-and-spoke.md) · [Wiki Home](./Home.md) · Next: [03. Convergent Assurance & Testing →](./03-convergent-assurance-and-testing.md)

---

## The 7 Laws of Dual-Sympathy (Human + Agent) Code

Encoded in [`agent-legibility.md`](../templates/core/.agents/rules/agent-legibility.md), these seven laws minimize LLM token burn and reasoning errors while making code far cleaner for human engineers:

| # | Law | Concrete Practice | Failure Mode Prevented |
| :--- | :--- | :--- | :--- |
| **1** | **Locality of Behavior (LoB)** | Keep cause and effect visible in one viewport; prefer flat explicit flow over control-flow-rewriting magic. | Multi-file tool hops and context drift across 6 abstraction layers. |
| **2** | **Literal Grep-Ability** | Spell out full domain identifiers (`verify_epoch_seal`); never assemble symbol names via string concatenation. | Agents failing to find functions via `ripgrep` and rewriting duplicates. |
| **3** | **Explicit Inline Contracts** | Declare complete parameter/return types, domain newtypes, and boundary schemas on public APIs. | Forcing agents to read 800-line bodies to infer data shapes. |
| **4** | **Inverted-Pyramid File Anatomy** | Order every file: (1) 2-line module doc → (2) public types & signatures → (3) orchestration → (4) private helpers. | Agents burning tokens reading lines 1–500 to find the public API. |
| **5** | **High Signal-to-Token Density** | Remove boilerplate getters, commented-out dead code, and syntax-restating comments; never code-golf. Comment *why* and `// SAFETY:`. | Token bloat diluting attention or cryptic one-liners causing bugs. |
| **6** | **Explicit Effects, Zero Magic** | Pass clocks, RNG, DB handles, and config explicitly—zero hidden globals or thread-local state. | Hidden side effects causing untestable code and subtle regressions. |
| **7** | **Unambiguous Domain Naming** | Use concrete domain nouns; ban junk-drawer `utils.*`, `helpers.*`, `common.*`, and generic `Manager` classes. | Search pollution and low-cohesion dumping grounds. |

---

## Foundational Software Design Theories

Unconstrained AI agents suffer from two opposite pathologies: **shallow-module fragmentation** (10 tiny 4-line wrapper files) and **premature over-DRY** (merging two vaguely related functions into a flag-heavy generic helper). This kit enforces five proven counter-principles:

1. **Deep Modules Over Shallow Wrappers (John Ousterhout):** Hide substantial complexity behind simple, narrow interfaces and pull edge-case handling *downward* inside modules.
2. **Functional Core, Imperative Shell (Gary Bernhardt):** Keep pure domain calculations and state transitions side-effect-free and deterministic (zero mocks needed to test); isolate DB, HTTP, filesystem, and UI in thin outer adapters.
3. **Make Illegal States Unrepresentable (Alexis King / Yaron Minsky):** Encode domain invariants into sum types/enums, newtypes, and boundary parsers so invalid states fail at compile time or ingestion.
4. **Knowledge-DRY vs. Rule of Three (AHA):** Enforce **strict single-source-of-truth DRY** for business rules, schemas, and security checks. For coincidental code similarity, wait for **3 concrete instances** before abstracting—while running **`jscpd`** in CI to catch genuine copy-paste clones.
5. **Day-1 Quality Ratchet (`architecture-health`):** Lock strict compiler flags, **Cognitive Complexity <= 10–15**, `jscpd` duplication ceilings, dead-code elimination (`knip`, `cargo-udeps`, `vulture`, `deadcode`), **Token-Economy Auditing**, and **Architectural Fitness Functions** (import DAG tests) on Commit #1 so debt can never regress.

---

## Scientific File Splitting (Parnas + Connascence)

Never split source files by arbitrary line count. Apply **David Parnas's *Information Hiding*** and **Meilir Page-Jones's *Connascence*** (`design-and-modularize`):

- **Split when:** (1) regions hide *distinct design secrets* (independent change axes), (2) internal changes leak across unrelated code, (3) isolating `unsafe`/FFI, I/O shells, or `*_attack_tests` from safe cores, or (4) distinct domain sub-capabilities require disjoint parallel ownership.
- **Keep together when:** (1) two elements share a single lockstep change vector, (2) splitting forces private internals to become `pub`, or (3) the new file is a shallow pass-through wrapper.

---

## Build vs. Supply-Chain Minimalism (3-Zone Rule)

Initial integration is ~20% of software cost; CVE patching, breaking upgrades, and abandoned maintainers are the remaining **80%**:

| Zone | Decision | Rule & Verification |
| :--- | :--- | :--- |
| **Zone 1: Build Natively** | Write from scratch | Core product IP and trivial utilities solvable in `<50–100` lines of standard library (zero `left-pad` micro-packages). |
| **Zone 2: Adopt Audited Libs** | Use battle-tested crates/pkgs | Cryptography, OAuth/OIDC, complex format/SQL/HTML/timezone parsers—**unless** the repo enforces a **Zero-Dependency / Clean-Room Policy**, in which case never add external deps and verify custom primitives with official **NIST CAVP/ACVP & RFC test vectors**, differential oracles, and fuzzing. |
| **Zone 3: Isolate Replaceable SDKs** | Wrap in Anti-Corruption Layer | Payment, AI, email, ORM, and vendor SDKs stay behind a narrow internal interface so domain logic never couples to vendor types. |

---

## Software Pattern Selection Matrix

| Problem Shape | Optimal Pattern | Avoid Using |
| :--- | :--- | :--- |
| Finite states, protocol steps, error variants | **Algebraic Data Types (Enums) + Exhaustive Match / Typestate** | Deep OOP inheritance or stringly-typed flags |
| Network protocols, consensus, WAL/storage | **Sans-I/O State Machine + Explicit Effect Queue** | Tangled async callbacks calling sockets/clocks directly |
| Business domain rules + external DB/HTTP/UI | **Functional Core, Imperative Shell (Hexagonal)** | Active-record models invoking I/O inside setters |
| Thousands of entities / real-time hot paths | **Data-Oriented Design / ECS / SoA + Generational Handles** | Pointer-chasing OOP object graphs with heap allocs |
| Concurrent subsystems with isolated state | **Message Passing / Actor / Bounded Channels (CSP)** | Webs of shared `Arc<Mutex<T>>` locks |
| Compilers, parsers, codecs, ETL, planners | **Immutable Multi-Pass Pipeline** (`Parse → Validate → Emit`) | Mutating one giant God-struct in place |
| Evolving product features & external SDKs | **Vertical Slice Architecture + Anti-Corruption Layer** | Anemic `controllers/services/managers` layers |
| Replacing risky legacy subsystems | **Strangler Fig + Immutable Characterization Tests** | Big-bang rewrites |
