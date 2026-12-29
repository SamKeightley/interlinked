# **Frontier Skill Synthesis — Refactoring, Stacked PRs, SaaS, NHI & AI Evals**

**Primary Research Ecosystems Synthesized:**

  - [Graphite Refactoring & Monorepo Guides](https://graphite.com/guides/refactoring-code-best-practices)
  - [OpenHands Agentic Code Refactoring Research](https://www.openhands.dev/blog/code-refactoring)
  - [freeCodeCamp Complex Codebase Modernization Workflow](https://www.freecodecamp.org/news/how-to-refactor-complex-codebases/)
  - [Fively Full-Cycle Product, SaaS, Browser Extension, Mobile & AI Catalog](https://fively.dev/expertise/)

# **1. De-Fluffed Empirical Signal Extraction**

Generic textbook refactoring advice ("extract method", "rename variable", "avoid magic numbers") carries **zero causal Token ROI** because frontier models already hold Fowler's catalog in pre-training weights. Stripping zero-lift prose reveals **seven high-leverage operational invariants**:

  - **Agentic Entropy & 30% Defect Asymmetry (OpenHands 211M LOC Corpus):** Refactoring share across AI-assisted commits fell from 25% to < 10% while copy-paste clone density rose from 8.3% to 12.3%. Direct LLM refactoring of low-health legacy code without preparatory seams carries ~30% higher defect risk, and 38% of engineers report higher cognitive review load on AI diffs. Safe agentic refactoring mandates a 4-stage loop (Identify -> Human Decide -> Prep Characterization Tests -> Execute Pure Structural Diffs), strictly separating structural commits from behavioral commits.
  - **Stacked PRs, Single-Version Policy & Speculative Merge Queues (Graphite):** Cross-module refactors require atomic DAG stacks (Seam -> Dual-Verify Impl -> Call-Site Cutover -> Dead-Code GC), workspace-root Single Version Policy (`workspace:*`), path-scoped CODEOWNERS, affected-DAG CI, and stack-aware speculative merge queues testing prefix compositions (C1, C1 + C2, C1 + C2 + C3).
  - **Hotspot Economics & Michael Feathers Seams (freeCodeCamp + OpenHands):** Ugly code with zero churn pays zero technical-debt interest. Refactoring ROI concentrates strictly at Churn_90d x BugFix_Weight x Complexity. Monoliths must be cut at explicit Adapter/Trait seams (Branch-by-Abstraction / Strangler-Fig) with hot-path latency/allocation baselines verified before deleting legacy paths.
  - **Vibe-Coding Security Collapse (Fively / RedAccess 5,000-App Audit):** Rapid AI-generated apps exhibit near-zero default authorization enforcement, with ~40% exposing live PII, medical, or corporate records due to missing Row-Level Security (RLS) and tenant isolation.
  - **Pre-Training Corpus Gravity & Stale-Epoch Hallucination (Fively React Native 0.76–0.84+):** Models trained on years of historical corpora hallucinate deleted architectures after paradigm breaks—most notably emitting legacy React Native Async JSON Bridge wrappers and findNodeHandle instead of the mandatory New Architecture (synchronous C++ JSI, immutable Fabric shadow trees, Codegen TurboModules, and Hermes V1).
  - **Single-Writer SaaS Sync & Non-Human Identity (NHI) Governance (Fively):** Multi-SaaS integrations (Stripe, HubSpot, Salesforce, ERP) enter infinite echo loops unless every entity/field has **one canonical Source-of-Truth owner** and causal event ID deduplication, backed by scoped least-privilege NHI tokens with rotation, revocation, and anomalous volume circuit breakers.
  - **Goodhart-Immune Semantic Metrics & 4-Layer AI Eval Funnels (Fively):** Business and AI KPIs drift when formulas are duplicated across UI views rather than read from a single typed semantic layer. Every optimization target requires an opposing Goodhart guardrail (e.g., AI chatbot containment rate must pair with abandonment rate, reopen rate, and CSAT across 4 layers: Adoption, Understanding, Resolution, Guardrails).

# **2. First-Principles Mathematical & Engine Elevations**

  - **Refactoring as Observational Bisimulation (`RefactorPure` Typestate in `crates/interlinked-gates/src/refactor_bisimulation.rs`):** A refactor T: P -> P' is valid iff Obs(P(x)) == Obs(P'(x)) and Cost(P'(x)) <= (1 + epsilon) \* Cost(P(x)) across domain X. Before deleting legacy function f_old, agents retain f_old in test scope and run **Property-Based Differential Fuzzing** (proptest / hypothesis / fast-check) asserting f_old(arb_x) == f_new(arb_x) over 10,000 edge inputs while existing tests/\*\* assertions remain cryptographically SHA-256 pinned. Furthermore, Stop / pre-commit blocks public route/CLI/wire contract drift on refactor: commits and flags diffs > 250 net LOC across >= 3 modules for 4-slice Stacked-PR decomposition.
  - **Native Hotspot Scanner (`crates/interlinked-core/src/hotspot_scanner.rs`):** Zero-dependency interlinked hotspots [--days 90] [--limit 10] [--json] (and MCP interlinked_hotspots) parses git log --numstat x bugfix/revert weight x single-pass lexical branch density in < 15 ms.
  - **Stale-Epoch & Domain Hazard Scanner (`crates/interlinked-jit/src/stale_epoch_and_domain_cards.rs`):** Sub-millisecond PreToolUse scanner arming 3-line micro-cards on legacy React Native Bridge APIs, SQL/BaaS tables lacking RLS, Manifest V3 Service Worker mutable globals, cyclic webhooks/unscoped NHI keys, and inline UI KPI aggregations.

# **3. Complete v21.0 & v21.1 3-Tier Catalog Specifications**

Every specification below conforms to pack.schema.json budgets (INDEX.md description <= 110 chars, 3-line jitMicroCard <= 45 tokens, SKILL.md <= 120 lines).

## **3.1 Ring-0 Core Lifecycle Skills (`templates/core/skills/`)**

### **1. `refactor-and-seam` (v21.1 New)**

  - **INDEX.md Trigger (108 chars):** Trigger before refactoring legacy/complex code: enforce hotspots, seams, differential parity, pure diffs.
  - **3-Line JIT Micro-Card:**

```text
[JIT:REFACTOR-SEAM] Never mix behavior changes with structural refactoring in one commit/PR.
Pin legacy behavior via characterization or differential property tests (`f_old(x) == f_new(x)`) BEFORE edits.
Cut monoliths at explicit Adapter/Trait seams; assert no >5% latency/allocation regression on hot paths.
```

  - **Mechanical Gate:** Enters RefactorPure typestate (SHA-256 test assertion lock; wire-contract parity check on refactor: commits).

### **2. `stacked-change-and-monorepo` (v21.1 New)**

  - **INDEX.md Trigger (107 chars):** Trigger when changes exceed ~250 LOC, span >=3 modules, or modify shared monorepo packages/dependencies.
  - **3-Line JIT Micro-Card:**

```text
[JIT:STACK-MONOREPO] Decompose cross-module changes into orthogonal stacked commits: Seam -> Impl -> Callers -> GC.
Enforce Single-Version Policy (`workspace:*`/root lock) across monorepo packages; never introduce duplicate dep versions.
Keep each PR single-purpose (<250 net non-mechanical LOC) and run affected-graph downstream consumer tests.
```

### **3. `challenge-and-frame` (v21.0 New + v21.1 Anti-Vibe-Coding Upgrade)**

  - **INDEX.md Trigger (89 chars):** Trigger on ambiguous, architectural (Tier-3), or greenfield prompts BEFORE editing code.
  - **Protocol:** (1) XY-problem & problem-first premise audit (Target Actor | Unsolved Pain | Smallest Verifiable Journey) + TOMBSTONES.md check; (2) Explicit <= 3 load-bearing assumptions & non-goals; (3) Bezos Type-1 One-Way Door 3-option trade-off table vs. Type-2 default; (4) Mandatory **4-Cell Anti-Vibe-Coding Matrix** (PII/Data Class | Residency | Row/Tenant Authz & RLS Policy | Store/Compliance Gate) before scaffolding routes or tables.

### **4. `spike-uncertainty` (v21.0 New)**

  - **INDEX.md Trigger (95 chars):** Trigger on multi-step tasks with unproven external APIs, perf bounds, or tricky invariants.
  - **Protocol:** Forbids boilerplate-first scaffolding; requires a < 50-line isolated falsifiable probe targeting highest epistemic variance first, committing proven mechanisms or logging dead-ends to TOMBSTONES.md at < 5% token spend.

### **5. `doom-loop-breaker` (v21.0 New)**

  - **INDEX.md Trigger (97 chars):** Auto-triggered by PostToolUse after >=3 consecutive failures on the same gate/test, or manual.
  - **Protocol:** Halts src/\*\* edits until a 4-line hypothesis bisection table is emitted, reverts unverified speculative band-aids against last green diff, and escalates to clean-room .agents/handoff.md sub-agent context at >= 5 attempts.

### **6. `rollout-and-blast-radius` (v21.0 New)**

  - **INDEX.md Trigger (89 chars):** Trigger before modifying stateful paths, external integrations, auth, or hot-path code.
  - **Protocol:** Mandates runtime kill-switches / Strangler-Fig seams with zero-data-loss single-commit rollback, shadow dual-read parity metrics, and explicit Debt Principal + Interest Trigger entries in docs/assurance-ledger.md.

## **3.2 Ring-1 Orthogonal Domain Packs (`templates/domains/`)**

| **Domain Pack** | **Included Skills** | **3-Line JIT Micro-Card (<= 45 tokens)** | **Deterministic fitnessDefaults Oracles** |
| :-: | :-: | :-: | :-: |
| **saas-integrations-and-nhi** *(v21.1)* | webhook-sync-and-authority, nhi-capability-governance | [JIT:SAAS-NHI] Assign ONE canonical Source-of-Truth owner per entity/field; stamp causal event IDs to block sync loops. Scope Non-Human Identities to least-privilege capabilities with rotation/revocation hooks. Verify webhook HMACs, idempotent replay dedup, and jittered dead-letter retries. | Authority Matrix table before bi-directional sync; 3x webhook replay + round-trip echo convergence test (<= 1 state write); ban unscoped root API keys. |
| **product-metrics-and-ai-evals** *(v21.1)* | semantic-kpi-and-conservation, agent-and-rag-eval-funnel | [JIT:METRICS-EVALS] Compute business & AI KPIs in ONE canonical semantic layer—never duplicate KPI math inside UI views. Pair every optimization target with an opposing Goodhart guardrail (containment MUST pair with abandonment/reopen/CSAT). Drop vanity metrics lacking decision triggers. | Static lint banning raw revenue/churn SQL in UI views; 4-layer AI telemetry contract (Adoption, Understanding, Resolution, Guardrails); double-entry cohort conservation tests. |
| **browser-extensions-and-sandboxes** *(v21.1)* | mv3-ephemeral-and-ipc-security | [JIT:BROWSER-EXT] Treat MV3 background service workers as ephemeral: zero in-memory globals; persist via storage.session/local. Treat host DOM and window.postMessage as hostile untrusted inputs across isolated worlds. Minimize host_permissions (activeTab first) for store review. | Reject top-level mutable state durability in MV3 workers; ban unsafe-eval / remote code; cross-world RPC spoofed-origin fuzz test. |
| **distributed-consensus-and-state** *(v21.0)* | consensus-and-consistency, saga-and-idempotency | [JIT:DIST-STATE] Separate monotonic CALM-safe state (CRDTs/idempotent sets) from coordination barriers. Require monotonic fencing tokens on distributed leases; never rely on wall-clock SystemTime for cross-node ordering—use HLCs or causal version vectors. | Deterministic network nemesis simulation (drop, reorder, partition, skew); ban SystemTime::now() in ordering modules; idempotency-key replay test. |
| **security-threat-modeling** *(v21.0)* | stride-trust-boundaries, authz-and-tenant-isolation | [JIT:THREAT-AUTHZ] Enforce deny-by-default authorization at domain/storage layers (never UI/router-only). Bind every tenant query/cache key to verified principal tenant_id; parse untrusted inputs into capability types at trust boundaries. | Mandatory negative cross-tenant access test (Tenant A token -> Tenant B ID); route auth whitelist check; trust-boundary deserializer fuzz target. |
| **algorithms-and-capacity-modeling** *(v21.0)* | complexity-and-data-structures, queuing-and-usl-sizing | [JIT:ALGO-CAPACITY] Prove worst-case time/space bounds on attacker-controlled N (ban accidental O(N^2) nested scans and hash collision chains). Size bounded queues via Little's Law (L = lambda \* W) and Kingman tail-latency knee (rho < 0.80). | Empirical scaling benchmark across N = 100, 1000, 10000 asserting ratio < 1.5x theoretical curve; ban unbounded queue constructors. |
| **i18n-time-and-text** *(v21.0)* | unicode-and-locale-safety, temporal-and-monetary-exactness | [JIT:TEXT-TIME-MONEY] Never slice strings by byte/UTF-16 index for user truncation (use UAX #29 graphemes) or compare identifiers without NFC/NFKC canonicalization. Separate Instant, UTC, and IANA Zone + Local. | Ban f32/f64 on money (require integer minor units + ISO-4217 newtype); adversarial vector suite (RTL BiDi, ZWJ emoji, Turkish I/i, DST fold/gap). |
| **engineering-governance-and-risk** *(v21.0)* | rfc-and-adr-synthesis, debt-and-hotspot-economics, postmortem-coe | [JIT:ENG-GOVERNANCE] Value technical debt by Churn x Complexity x BlastRadius (ignore low-churn ugly code; refactor hotspots first). Record architectural trade-offs as ADRs with falsification triggers and rejected alternatives. | Require ADR on workspace dependency additions or public schema diffs; enforce 90d churn x complexity hotspot ratchet in interlinked doctor. |

## **3.3 Ring-2 Stack Packs (`templates/stacks/`) & Presets**

  - **`react-native-modern` *(v21.1)*:** Signals: react-native >= 0.76, expo, TurboModule, Fabric, hermes. Enforces JSI + Fabric + Codegen TurboModules + Hermes V1 (< 8 ms UI worklets), AST-banning legacy NativeModules JSON-bridge wrappers, findNodeHandle, and App Store policy-violating OTA dynamic mutations.
  - **`wasm-wasi` *(v21.0)*:** Signals: \*.wit, wasm32-wasip1/wasip2, wasmtime, extism. Enforces WIT interface evolution, linear-memory guest pointer bounds validation, fuel/epoch interruption budgets, and capability-attenuated WASI imports.
  - **`nix-and-hermetic-builds` *(v21.0)*:** Signals: flake.nix, flake.lock, MODULE.bazel. Enforces pure hermetic derivations, content-addressed fixed-output hashes, and buildInputs vs. nativeBuildInputs cross-compilation strictness.
  - **`functional-typed` *(v21.0)*:** Signals: dune-project, \*.cabal, gleam.toml, \*.fsproj. Enforces total functions (zero partial head/fromJust), tail-recursion modulo cons, algebraic effect boundaries, and space-leak strictness.
  - **New Manifest Presets:** high-assurance-fintech (L2 autonomy, tdd-strict default) and wasm-plugin-runtime (strict-no-net enforced).
