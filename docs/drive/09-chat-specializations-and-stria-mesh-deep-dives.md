# Chat Deep-Dives — Molecular Specializations, XCR-to-Stria Mesh Mapping, Bisimulation & Stria Phase-1 Algorithms

**Sources Consolidated:** `Interlinked` Gemini Notebook (`https://gemini.google.com/notebook/d83b5169-3432-441a-9ca9-4373f2383068`) — Chat 3 (*Scaling AI Skills*, `https://gemini.google.com/app/d5ff77f23a6f7588`, Turns 7–13), Chat 4 (*Mesh-Native Version Control*, `https://gemini.google.com/app/39f1877d2ebf5060`, Turn 2), Chat 5 (*Workspace & Canonical Bundle Synthesis*, `https://gemini.google.com/app/575e6c6206f222b4`, Turns 1–6), Chat 6 (*Website Skill Research*, `https://gemini.google.com/app/f298e2f9d02fb7fc`, Turns 3–5), and Chat 7 (*Interlinked Architectural Audit*, `https://gemini.google.com/app/395ad509fbfbedbd`, Turns 7–12).  
**Companion Specifications:** [`01-interlinked-v22-architecture.md`](./01-interlinked-v22-architecture.md), [`02-frontier-skill-synthesis.md`](./02-frontier-skill-synthesis.md), [`03-stria-vcs-specification.md`](./03-stria-vcs-specification.md), and [`05-neogit-mesh-native-vcs-notes.md`](./05-neogit-mesh-native-vcs-notes.md).

---

## 1. Deep-CS Foundations & 12 Molecular Specialization Pillars (Chat 3, Turns 7–13)

While [`01-interlinked-v22-architecture.md`](./01-interlinked-v22-architecture.md) defines the 26 atomic Latent Primitive families (`0x01..0x1A` in `templates/primitives.json` `v1.4`), Turns 7–13 of Chat 3 specify the **tokenization algebra**, **catalog boundary & gap closures**, **20 frontier Computer Science atomic primitives**, and the **molecular specialization layer** (`templates/specializations.json` `v1.2`, loaded by `crates/interlinked-cortex/src/specializations.rs`) that bridges atomic conservation laws to domain/stack craft without cargo-cult over-engineering.

### 1.1 Zero-Dependency Conservative BPE Token Estimator & 5-Tier Disclosure Algebra

To enforce deterministic prompt budgets across Claude, GPT/Codex, and Gemini tokenizers without linking external crates (`tiktoken` or HuggingFace `tokenizers`), `crates/interlinked-cortex/src/token_budget.rs` implements `estimate_bpe_tokens(s: &str) -> usize` via the conservative subword bound:

```text
T_hat(s) = max(SubwordTransitions(s), ceil(UTF8Bytes(s) / 3.5))
```

- **`SubwordTransitions(s)`:** Single-pass lexical state machine counting transitions across ASCII word boundaries split at `camelCase` (`is_ascii_lowercase() -> is_ascii_uppercase()`), `snake_case` (`_`), contiguous digit runs (`0..=9`), individual ASCII punctuation/operator bytes, and multi-byte UTF-8 scalar boundaries (weighted conservatively at `>= 1` transition per non-ASCII codepoint).
- **Falsifiable Over-Approximation Property:** Because `T_hat(s)` slightly over-estimates subword counts on symbol- and operator-dense micro-cards, any artifact passing `interlinked validate-kit --target .` under `T_hat(s) <= B` satisfies true BPE budget `B` across all major frontier model vocabularies.

| Disclosure Tier | Carrier Artifact | Hard Enforced Budget (`validate-kit`) | Runtime Session Footprint (30-Turn Task) |
| :--- | :--- | :--- | :--- |
| **Tier 0: Ambient Root Hub** | `AGENTS.md` (52-line template) | `< 100` lines and `T_hat(s) <= 750` est. tokens | `~380–450` tokens loaded once at `SessionStart` |
| **Tier 1: Progressive Directory** | `.agents/INDEX.md` (installed packs) | `<= 110` chars (`~25` est. tokens) per trigger line | `0` ambient tokens; `~600–950` tokens on explicit read |
| **Tier 2: Reflexive `PreToolUse` JIT** | Stage-B 3-line cards (`interlinked-jit` + `cortex.bin`) | `T_hat(s) <= 45` tokens/card × **Top-2 cap** (`<= 90` tok/turn), 8-turn watermark cooldown | `~180–450` tokens total across 30 turns |
| **Tier 3: Deep Basis Pack** | Stage-A `SKILL.md` (`templates/{core,domains,stacks}`) | `<= 120` lines and `T_hat(s) <= 600` est. tokens (tables in `references/`) | `~600–1,200` tokens only on Tier-3 architectural turns |
| **Tier 4: Subconscious Gates & Cortex** | Stage-C `interlinked-gates` + `primitives.json` + `$GIT_COMMON_DIR/interlinked/cortex.bin` | `0` ambient prompt tokens (`< 2 ms` native Rust execution) | `0` tokens when clean; `~25–50` tokens per 1-line witness diagnostic or `ShadowCapsule` on violation |

### 1.2 `PrimitiveCode(u16)` Addressing, `PrimitiveSet([u64; 4])` Algebra & Catalog Refinements

Every node in `templates/primitives.json` (`v1.4`, 26 families `0x01..0x1A`, `~225` active nodes) carries a dual identifier: a canonical kebab-case slug and a fixed-width binary coordinate pair `(PrimitiveCode(u16), bit_index: u8)`:

```rust
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrimitiveCode(pub u16); // High byte: Family 0x01..=0x1A; Low byte: Node 0x00..=0xFF

#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PrimitiveSet(pub [u64; 4]); // 32 bytes = 256 dense bit slots (0..=255; ~31 spare in v1.4)

impl PrimitiveSet {
    #[inline]
    pub const fn insert(&mut self, bit_index: u8) {
        let lane = (bit_index >> 6) as usize;
        let shift = bit_index & 63;
        self.0[lane] |= 1u64 << shift;
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self([
            self.0[0] | other.0[0],
            self.0[1] | other.0[1],
            self.0[2] | other.0[2],
            self.0[3] | other.0[3],
        ])
    }

    #[inline]
    pub const fn satisfies_prereqs(self, required: Self) -> bool {
        (self.0[0] & required.0[0]) == required.0[0]
            && (self.0[1] & required.0[1]) == required.0[1]
            && (self.0[2] & required.0[2]) == required.0[2]
            && (self.0[3] & required.0[3]) == required.0[3]
    }
}
```

- **Nanosecond Bisociative Sampling (`Diverge -> Converge` Simplex Lease):** During `SessionTypestate::Diverge` (`mode = "explore"`), `interlinked-cortex` samples `>= 2` active bits from non-adjacent `PrimitiveCode` high-byte families exhibiting minimal historical co-occurrence in `cortex.bin`, prompting `>= 3` structurally distinct design candidates before locking `SessionTypestate::Converge` (`mode = "verify"`). LinUCB reward `r_t` switches from binary `k = 0` un-reverted gate satisfaction (`Converge`) to **retained structural novelty** (whether a non-default architectural candidate is selected and survives subsequent `HEAD` commits without revert).
- **Catalog Gap & Boundary Refinements (`SWEBOK v4.0` + `CS2023` Audit):**
  - **8 Domain Gap Packs Mapped to `0x09..0x16`:** `media-streaming-and-codecs` (premultiplied linear alpha, sRGB/BT.709/BT.2020 PQ/HLG transfer curves, MP4 `moov` streaming/decompression bombs, WebRTC jitter buffers, PLC, audio-mastered PTS/DTS lip-sync), `search-ir-and-ranking` (index/query analyzer parity, HNSW filtered-vector recall collapse, calibrated BM25+dense Reciprocal Rank Fusion, LTR position-bias loops), `robotics-and-control-systems` (PID anti-windup & derivative-on-measurement clamping, Kalman/EKF innovation outlier gating, kinematic singularities, ROS2/DDS QoS deadlines, IEC 61508 / ISO 26262 hardware E-Stop heartbeats), `energy-and-thermal-sympathy` (timer coalescing vs 16 ms idle polling, cellular/Wi-Fi radio tail-state batching, mobile SoC DVFS thermal cliffs, serverless scale-to-zero health loops), `ledger-and-financial-systems` (immutable append-only double-entry postings `sum(Debits) - sum(Credits) == 0`, two-phase auth-hold/capture/compensating-reversal lineage, FX triangulation, Largest-Remainder/Banker's Half-Even penny allocation), `statistical-inference-and-experimentation` (`chi^2` Sample Ratio Mismatch pre-gate, sequential `mSPRT` alpha-spending peeking bounds, train/val temporal leakage bans, Simpson's Paradox stratification, independent parallel PRNG streams), `accelerators-and-hdl` (GPU warp divergence, shared-memory bank conflicts, FP8/INT4 outlier clipping, KV-cache paging, Verilog/Chisel 2-FF CDC synchronizers & incomplete-`case` latch bans), and `cli-and-dx-ergonomics` (`stdout` payload vs `stderr` diagnostics, TTY/`NO_COLOR`, `sysexits.h`, `--json`/`--dry-run`, 3-part `state -> violated invariant -> copy-paste fix` errors).
  - **4 Stack Gap Packs:** `kotlin-android-native` (Jetpack Compose unstable-lambda recomposition, 1 MB Binder `TransactionTooLargeException`, JNI local-ref overflow), `ruby-rails` (`strict_loading` N+1 bans, Zeitwerk races, `method_missing` grep-ability, Sidekiq value-only args), `php-modern` (`declare(strict_types=1)`, strict `===`, Octane/FrankenPHP/Swoole worker request-state isolation), and `scientific-julia-r` (1-based vs 0-based FFI indexing, column-major Fortran/Julia/R vs row-major C/NumPy striding, Julia type-stability, R NSE hygiene).
  - **4 Cross-Pack Deduplication Fences:** (1) `refactor-and-seam` (single-PR `RefactorPure` bisimulation) vs `architecture-health` (continuous connascence/complexity ratchets) vs `legacy-migration` (multi-PR Strangler-Fig/shadow traffic); (2) `security-threat-modeling` (STRIDE) vs `privacy-and-compliance` (GDPR crypto-shredding) vs `saas-integrations-and-nhi` (webhook echo loops), sharing `0x02` `tenant-principal-binding` & `capability-expiry` without repeating RLS prose; (3) `ai-and-agent-systems` (weights, quantization, Lethal Trifecta sandboxing) vs `product-metrics-and-ai-evals` (semantic KPI layer, 4-layer funnel, Goodhart guardrails); (4) `ui-engineering` (DOM tokens & WCAG/axe) vs cross-platform psychophysical primitives (`0x0F..0x13`, including zero-alloc/zero-lock audio render callbacks, `ITU-R BS.1770-5` K-weighted LUFS with 4x-oversampled True Peak `<= -1.0 dBTP` EBU R128 / `<= -2.0 dBTP` ATSC A/85:2026-07, FTZ/DAZ subnormal protection, 5–20 ms parameter de-clicking ramps, and `<= 20 ms` single-impulse LRA transients banned from UI render loops).

### 1.3 Molecular Specialization Schema (`templates/specializations.json` `v1.2`)

Frontier LLMs routinely apply Clean Code, SOLID, and Gang-of-Four patterns *syntactically rather than causally*—splitting cohesive 40-line algorithms into 10 shallow wrappers or wrapping structs in trivial getters/setters. `templates/specializations.json` (`v1.2`) sits between atomic `primitives.json` (`v1.4`) and surface packs, binding each composite engineering craft to its `PrimitiveSet([u64; 4])` bitmask, academic `theoreticalBasis`, first-principles `causalWhy`, and explicit `antiDogmaBoundary` (the exact threshold where the heuristic inverts into over-engineering):

```json
{
  "schemaVersion": "1.2.0",
  "specializations": {
    "replace-primitive-and-boolean-flags-with-adt": {
      "pillar": "data-types-modal-ownership-and-memory-topology",
      "composedOf": [
        "0x1700:adt-cardinality-minimization",
        "0x1704:totality-exhaustive-match",
        "0x1802:connascence-rank-demotion",
        "0x0300:observational-bisimulation"
      ],
      "theoreticalBasis": "Algebraic Data Type Cardinality (|A + B| vs |A x B|) + Wadler (1989) Parametricity + Page-Jones Connascence Demotion",
      "causalWhy": "A struct holding `(is_loading: bool, is_error: bool, data: Option<T>, err: Option<E>)` admits 16 state combinations where 12 are illegal, forcing defensive checks across every caller (Connascence of Meaning). Refactoring to a 3-variant closed Sum Type reduces inhabitants to the 3 valid states and lets the compiler prove exhaustive handling.",
      "antiDogmaBoundary": "Do not wrap independent orthogonal configuration toggles (e.g., `enable_ansi_color` and `follow_symlinks`) into an artificial Cartesian state enum when all 2^k combinations are genuinely valid.",
      "astSmellSignals": [
        "correlated_bool_or_option_fields >= 3",
        "fn_signature_bool_mode_params >= 2"
      ],
      "jitTriggerId": "JIT:ADT-REFACTOR",
      "compiledGateIds": [
        "gate.types.boolean_trap_signature",
        "gate.types.exhaustive_sum_match"
      ]
    },
    "i-confluent-coordination-avoidance": {
      "pillar": "concurrency-relaxed-memory-and-coordination-avoidance",
      "composedOf": [
        "0x0108:i-confluence-coordination-avoidance",
        "0x0100:monotonicity-calm",
        "0x0800:usl-coherency-gating",
        "0x0103:idempotency-convergence"
      ],
      "theoreticalBasis": "Bailis et al. (PVLDB 2014) I-Confluence Theorem + Hellerstein CALM Theorem + Gunther USL Coherency Penalty (beta)",
      "causalWhy": "Synchronous cross-replica locking or consensus stalls throughput super-linearly via USL coherency delay (beta > 0) and sacrifices availability under partition. Operations whose state merge preserves application invariants (I-confluent joins, monotonic lattices, commutative deltas) scale linearly without runtime coordination.",
      "antiDogmaBoundary": "Non-I-confluent invariants—such as strict non-negative balance floors, global uniqueness claims, or revocable access revocations—cannot be enforced coordination-free and require explicit fencing leases, segmented escrow quotas, or serializable consensus.",
      "astSmellSignals": [
        "global_distributed_mutex_around_monotonic_append",
        "consensus_rpc_on_commutative_counter_or_orset"
      ],
      "jitTriggerId": "JIT:I-CONFLUENCE",
      "compiledGateIds": [
        "gate.distributed.non_monotonic_without_fencing"
      ]
    },
    "wysiwid-concept-synchronization-decoupling": {
      "pillar": "encapsulation-separation-logic-and-concept-modularity",
      "composedOf": [
        "0x1806:separation-logic-frame-isolation",
        "0x1807:wysiwid-concept-sync-decoupling",
        "0x1800:ousterhout-deep-module-ratio",
        "0x1801:parnas-volatility-secret-hiding"
      ],
      "theoreticalBasis": "Reynolds & O'Hearn Separation Logic Frame Rule (CACM 2019) + Meng & Jackson WYSIWID Concepts & Synchronizations (SPLASH Onward! 2025/2026)",
      "causalWhy": "When domain modules import and invoke peer modules directly to enforce cross-cutting product rules, local edits break distant invariants (violating disjoint heap separation P * R) and exceed human/LLM working-memory windows. Isolating each domain capability as a zero-peer-import Concept state machine coordinated via declarative event Synchronizations localizes reasoning and model-checking.",
      "antiDogmaBoundary": "Keep tightly coupled sub-states that must mutate atomically within a single Representation Invariant inside one deep Concept rather than splitting them across asynchronous event rules.",
      "astSmellSignals": [
        "cyclic_peer_domain_module_imports",
        "shallow_passthrough_wrapper_ratio > 0.5"
      ],
      "jitTriggerId": "JIT:CONCEPT-SYNC",
      "compiledGateIds": [
        "gate.arch.concept_peer_import_isolation"
      ]
    },
    "crash-consistent-fsync-rename-barrier": {
      "pillar": "machine-roofline-crash-and-incremental-automata-sympathy",
      "composedOf": [
        "0x040A:fsync-directory-crash-atomicity",
        "0x0103:idempotency-convergence",
        "0x0200:parse-dont-validate"
      ],
      "theoreticalBasis": "Pillai, Chidambaram et al. (USENIX OSDI 2014) ALICE Filesystem Crash-Consistency Protocol",
      "causalWhy": "POSIX rename() updates in-memory directory metadata without flushing delayed-allocation file blocks or parent directory entries to non-volatile media; power loss leaves zero-byte files or missing updates on ext4/XFS/Btrfs unless payload fsync precedes rename and parent-directory fsync follows it.",
      "antiDogmaBoundary": "Omit per-file fsync on regenerable ephemeral caches where rebuild cost is trivial, or amortize durability across concurrent writers using a group-commit append-only WAL.",
      "astSmellSignals": [
        "fs_write_followed_by_rename_without_sync_all"
      ],
      "jitTriggerId": "JIT:CRASH-FSYNC",
      "compiledGateIds": [
        "gate.fs.atomic_rename_durability_barrier"
      ]
    }
  }
}
```

In `crates/interlinked-cortex/src/specializations.rs`, each entry compiles at load time into a compact `SpecializationRecord` carrying `composed_mask: PrimitiveSet([u64; 4])`. This drives two-way distillation:
1. **Top-Down (`interlinked quotient --ingest <path>`):** Dissolves external tutorials (Fowler, GoF, Clean Code, algorithm catalogs) into `composed_mask` + `antiDogmaBoundary`, discarding generic syntax demos while queuing `astSmellSignals` for Stage-C `interlinked-gates` graduation.
2. **Bottom-Up (`interlinked cortex replay` + `interlinked lsp`):** Boosts LinUCB weights on specializations whose `astSmellSignals` precede SZZ bugfix/revert commits in the target repository, rendering 2-sentence `theoreticalBasis + causalWhy + Morphism` rationales on `textDocument/hover`.

### 1.4 Complete 12-Pillar Molecular Specialization Matrix (`v1.2`)

| # | Specialization Pillar | Seminal & Frontier Theoretical Basis | Deep Causal "Why" (Mathematical / Physical Law) | Anti-Dogma Inversion Boundary |
| :-: | :--- | :--- | :--- | :--- |
| **1** | **Data Types, Modal Ownership & Memory Topology** | Wadler (1989) *Theorems for Free*; Huet (1997) & McBride (2001) Type-Derivative Zippers (`dT/dX`); Lorenzen et al. (ICFP 2023) `FP^2` FIP; Jane Street OxCaml (ICFP 2024, OOPSLA 2025, ICFP 2026) Modal Axes | Product fields multiply states (`\|A x B\| = \|A\| * \|B\|`) while Sum types add valid cases (`\|A + B\|`); `dT(X)/dX` yields cycle-free `O(1)` 1-hole focal cursors without `Rc<RefCell<T>>`; OxCaml separates `local` (stack), `unique` (in-place reuse), and `portable`/`uncontended` (thread-safe) axes while SoA/arenas saturate 64B cache lines (`~0.5 ns` L1 vs `~100 ns` DRAM miss). | Skip SoA, generational arenas, or Zipper state machines on cold config ASTs (`N < 64`) where owned recursive enums fit in L1/L2 cache. |
| **2** | **Algorithmic Paradigms & Learning-Augmented Bounds** | Tarjan (1985) Amortized Potential `Phi(D)`; Lorenzen (ICALP 2026) Operational Persistent Credits; Frigo et al. (1999) Cache-Oblivious `O(log_B N)`; SETH/OV/3SUM; Mitzenmacher & Vassilvitskii (CACM 2022–2026) *Algorithms with Predictions* | Reductions to DAG reachability, 2-SAT, matroids, or monoid folds replace ad-hoc `O(N^2)` loops; SETH hardness steers away from impossible linear exact scans toward FPT (`O(ND)` Myers diff) or sketches; learning-augmented `CompetitiveRatio(A_lambda) <= min(c(lambda) + f(eta), r(lambda))` pairs `c(lambda) -> 1` Consistency with worst-case `r(lambda)` Robustness under distribution shift. | For small bounded collections (`N <= 32`), flat contiguous `Vec` linear/binary scans beat `O(1)` hash maps and vEB trees via zero hashing and hardware prefetching. |
| **3** | **Encapsulation, Separation Logic & Concept Modularity** | Parnas (1972) Volatility Hiding; Ousterhout Deep Modules; Page-Jones Connascence; Reynolds (2002) & O'Hearn (CACM 2019) Separation Logic Frame Rule; Meng & Jackson (SPLASH Onward! 2025/2026) & Cunha (2026) *WYSIWID* | Without heap separation `P * R`, proving `{P} C {Q}` scales at `O(N^2)` global alias cost; Frame Rule `{P * R} C {Q * R}` confines blast radius when `Interface << Hidden Mechanics`. Jackson's WYSIWID models features as zero-peer-import Concepts `C_k = (S_k, Sigma_k, delta_k, i_k)` composed strictly via declarative action Synchronizations. | Do not split co-mutating sub-states sharing synchronous Representation Invariants (`check_rep()`) across separate Concepts, nor extract DRY helpers before 3 evolutionary pressures (AHA). |
| **4** | **Algebraic Design Patterns & Effect Handlers** | Wadler (1998) Expression Problem; Gibbons & Oliveira (2009) *Datatype-Generic Origami* (`Fix(F)`); Oliveira & Cook (2012) Object Algebras; Plotkin & Pretnar Algebraic Effects; Tang et al. (OOPSLA 2025) Modal Effect Types | GoF patterns reduce to recursion schemes over `Fix(F)` (Composite = base functor `F`, Visitor = Catamorphism `F(A) -> A`, Builder = Anamorphism `A -> F(A)`). Fixed variants + open ops -> closed Sum ADT; open variants + fixed ops -> Trait vtable; both open -> Object Algebras / Finally Tagless. Effect handlers decouple pure ops from I/O/DST interpreters without DI containers. | Reject multi-file `Factory`/`Manager`/Finally-Tagless type gymnastics when a pure constructor function, closure, or 2-method capability trait suffices. |
| **5** | **Naming, Neuro-Cognition & Dual-Sympathy Craft** | Sweller (1988) Cognitive Load; Cowan (2001) `4 +- 1` Chunks; Hofmeister et al. (SANER 2017) Semantic Priming; Fakhoury et al. fNIRS Neuroimaging; Tornhill & Borg (*Code Red* & IEEE ICSME 2024) | Across 30,737 production files, low-Code-Health modules suffer **15x more defects**, **124% slower resolution**, **9x max cycle-time variance**, and **`>= 30%` higher AI edit defect risk**. Scope-proportional identifier entropy (`timeout_ms`, `unverified_hmac` at boundaries), De Morgan guard-clause flattening, and Inverted-Pyramid layout optimize human working memory and LLM grep windows jointly. | Inside 3–4 line local closures where enclosing types establish context, concise bindings (`i`, `acc`, `tx`) outperform 35-char verbose Java-style identifiers. |
| **6** | **Multi-Scale Refactoring & Equality Saturation** | Opdyke (1992) & Roberts (1999) Precondition Hoare Calculus; Milner (1989) Observational Bisimulation; Willsey et al. (POPL 2021) `egg`; Zhang et al. (PLDI 2023) `egglog` | Greedy sequential rewrites hit the **Phase-Ordering Trap** (premature DRY fusion blocks Split-Phase or SoA vectorization). Non-destructive e-graph congruence saturation retains equivalent forms simultaneously and extracts minimum `Churn x ConnascenceRank x Latency` morphisms verified under `Obs(P(x)) == Obs(P'(x))`. | Never refactor stable zero-churn legacy files (`Churn == 0 => ~0` debt interest) and never mix structural moves with behavioral changes in one commit. |
| **7** | **Machine, Roofline, Crash & Incremental Automata** | Williams, Waterman & Patterson (CACM 2009) Roofline Model; Pillai et al. (OSDI 2014) ALICE Crash Consistency; Thompson (1968) Linear NFA & Brzozowski Derivatives; Salsa/Rowan Red-Green CSTs | ALU micro-tuning yields ~0 lift left of the Roofline ridge (`OperationalIntensity < PeakFLOPs / PeakBW`) or when pointer-chasing starves Little's Law (`L = lambda * W`) MLP. Crash atomicity requires `write_all(tmp) -> tmp.sync_all() -> rename(tmp, dst) -> parent_dir.sync_all()`. Thompson NFAs defeat `O(2^N)` ReDoS; Red-Green CSTs incrementally re-parse broken buffers in `< 1 ms`. | Omit per-file `fsync` on regenerable scratch caches (or batch via group-commit WAL) and skip manual SIMD intrinsics outside profiled hot paths. |
| **8** | **Higher-Order Blame, Error Algebra & Delta Debugging** | Meyer DbC; Findler & Felleisen (ICFP 2002) & Findler-Blume Higher-Order Contract Blame; Duffy Midori Error Model; Zeller (2002) `ddmin` | Callbacks/closures/MCP tools require polarity-tracked contracts assigning contravariant (negative) blame to callers and covariant (positive) blame to callees. Midori bifurcates recoverable domain contingencies (`Result<T, DomainError>`) from invariant corruption (`check_rep()` -> immediate fault-domain abort). Zeller's `ddmin` isolates 1-minimal failure slices in `O(log N)` oracle runs. | Avoid 15-variant granular error enums for private internal helpers that never branch programmatically before reaching a single outer CLI/HTTP shell. |
| **9** | **Concurrency, Relaxed Memory & Coordination Avoidance** | Lamport Happens-Before; Herlihy & Wing Linearizability; Kang et al. (POPL 2017) & Lee et al. (PLDI 2020) Promising 2.0; Bailis et al. (PVLDB 2014) `I`-Confluence; Smith (2018) Trio Nurseries; Honda et al. (1998) MPST | On ARMv8/RISC-V/LLVM, `Ordering::Relaxed` permits reading `ready == true` alongside uninitialized payload pointers; publication demands `Release`/`Acquire` + epoch/hazard reclamation without OOTA cycles. Bailis proved linear coordination-free scaling holds iff ops are `I`-confluent (`D_i join D_j in I`, true for 10/12 TPC-C invariants). Lexical task nurseries forbid orphan detached `tokio::spawn`/`go func()`. | Prefer a single-threaded event loop or coarse `Mutex` over custom lock-free atomics when lock contention is `< 1–2%` of wall time. |
| **10** | **Access Physics (RUM/WCOJ), Incorrectness & LangSec** | Athanassoulis & Idreos (EDBT 2016) RUM Conjecture; Ngo, Porat, Ré & Rudra WCOJ AGM Bound; Neumann (PVLDB 2011); O'Hearn (POPL 2019) Incorrectness Logic; Chen (1998) Metamorphic; Sassaman et al. LangSec | Storage access methods obey `Read x Update x Memory` lower bounds (B-Tree = `R`, LSM = `U`, dense scan = `M`). Cyclic relational/Datalog joins blow up to `Omega(N^2)` under binary plans vs `O(N^(3/2))` AGM bound via variable-at-a-time Leapfrog Triejoin. Incorrectness Logic under-approximates reachable bugs (zero false-positive witness paths). LangSec mandates full regular/LL/LR AST recognition pre-execution to kill shotgun-parser weird machines. | Use standard pairwise hash joins on acyclic star/snowflake OLAP schemas where foreign-key cardinality already bounds intermediate rows linearly. |
| **11** | **Post-Quantum Crypto Agility & Side-Channel Immunity** | NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA); dual-PRF Hybrid KEM Combiners; Bernstein/Tamvakis *KyberSlash*; Chen et al. (2024) *GoFetch* DMP; Grover `2^(n/2)` Bound | Harvest-Now-Decrypt-Later defeats classical ECDH/RSA; hybrid `ML-KEM-768/1024 + X25519` dual-PRF combiners preserve security if either assumption holds. Branching on ML-KEM decapsulation failure breaks IND-CCA2 implicit rejection; secret division leaks lattice keys (`KyberSlash`); Apple/ARM Data-Memory-Dependent Prefetchers dereference secret values co-located with pointers (`GoFetch`). | Never hand-roll lattice/hash crypto primitives (delegate to verified constant-time libraries) and avoid multi-KB PQ cert chains on local OS-authenticated IPC pipes. |
| **12** | **Sans-I/O Protocol Automata & Compositional Security** | Sans-I/O State Machines; RFC 9000 QUIC `3x` Anti-Amplification; RFC 8446 0-RTT Replay Bounds; Goguen & Meseguer IFC Noninterference; Calcagno & O'Hearn Bi-Abduction (`SectionScrutiny`) | Two individually clean modules compose into vulnerabilities via proxy-vs-handler parser differentials, path-based symlink/DNS-rebinding TOCTOU, HTTP error/timing padding oracles, or non-cancel-safe `tokio::select!` half-read frames. Bi-abductive `RelationalSectionSummary` checks `(Precondition_callee, Postcondition_caller)` across Stria call cones in `< 2 ms`. | Do not impose network framing, TLV serialization, or async cancellation state machines onto purely synchronous in-memory domain functions. |

### 1.5 Twenty Frontier Computer Science Atomic Primitives (`primitives.json` `v1.3 -> v1.4`)

All 20 foundational CS primitives added during the Chat 3 Turn 13 deep-research audit pack cleanly within the 256-bit `PrimitiveSet([u64; 4])` envelope alongside the 20 PQC/compositional security nodes of `0x19..0x1A`:

| Hex Code & Canonical Slug | Formal Law / Primary Citation | Subtle Failure Mode Prevented | Enforcement Modality |
| :--- | :--- | :--- | :--- |
| `0x0108` `i-confluence-coordination-avoidance` | Bailis et al. (PVLDB 2014) `I`-Confluence | Wrapping commutative set appends/counters in global distributed locks (`beta > 0` USL collapse) | `hard_gate` + `JIT:I-CONFLUENCE` |
| `0x0109` `relaxed-memory-acquire-release` | Kang et al. (POPL 2017) / Lee et al. (PLDI 2020) Promising 2.0 | `Ordering::Relaxed` flag publication exposing uninitialized payload memory on ARMv8/RISC-V | `hard_gate` (`gate.concurrency.relaxed_pub_ban`) |
| `0x0208` `langsec-full-grammar-recognition` | Sassaman, Patterson & Bratus LangSec | "Shotgun parsing" regex checks interleaved with execution creating exploitable weird machines | `hard_gate` + boundary newtype AST check |
| `0x0209` `parser-differential-canonicalization` | LangSec Canonical Recognition Parity | Auth proxy and downstream handler interpreting duplicate JSON keys, URL normalization, or headers differently | `hard_gate` (Horizon-2 `SectionScrutiny`) |
| `0x0307` `egraph-nondestructive-equivalence` | Willsey et al. (POPL 2021) `egg` / Zhang et al. (PLDI 2023) `egglog` | Greedy destructive rewrite sequences locking out optimal Split-Phase or SoA layouts | `jit_card` + `Diverge` cost-extraction rubric |
| `0x0408` `rum-access-overhead-triangle` | Athanassoulis, Idreos et al. (EDBT 2016) RUM Conjecture | Deploying B-Trees on write-saturated streams or LSMs on low-latency point-read SLAs without Bloom/compaction sizing | `jit_card` (`JIT:ALGO-CAPACITY`) |
| `0x0409` `roofline-operational-intensity` | Williams, Waterman & Patterson (CACM 2009) Roofline | Micro-optimizing ALU math on DRAM-bandwidth-bound pointer-chasing loops (`MLP == 1`) | `jit_card` + scaling benchmark gate |
| `0x040A` `fsync-directory-crash-atomicity` | Pillai et al. (USENIX OSDI 2014) ALICE | `write(tmp) -> rename(tmp, dst)` leaving 0-byte files on power loss due to missing file + parent-dir `fsync` | `hard_gate` (`gate.fs.atomic_rename_durability_barrier`) |
| `0x0607` `underapproximate-incorrectness-witness` | O'Hearn (POPL 2019) Incorrectness Logic | Over-approximate static lint noise causing alarm fatigue instead of concrete reachable witness counterexamples | `hard_gate` (`validate-pack --empirical` witness seed) |
| `0x0608` `higher-order-contract-blame-polarity` | Findler & Felleisen (ICFP 2002) / Findler-Blume Blame Calculus | Misattributing callback, stream, or MCP closure contract violations between contravariant caller and covariant callee | `jit_card` + boundary wrapper diagnostics |
| `0x0707` `zeller-ddmin-fault-minimization` | Zeller (2002) Delta Debugging (`ddmin`) | Speculative multi-file guessing on test failures instead of `O(log N)` binary-partition minimal failure slicing | `hard_gate` (feeds 3-strike `DOOM_LOOP_BREAKER`) |
| `0x0708` `structured-concurrency-nursery-lifetime` | Nathaniel J. Smith (2018) Trio Nurseries | Detached `tokio::spawn` / `go func()` outliving parent cancellation scopes, leaking sockets, and swallowing panics | `hard_gate` (`gate.async.unscoped_spawn_ban`) |
| `0x1409` `red-green-incremental-cst` | Rowan / Salsa Lossless Red-Green Syntax Trees | Full-buffer AST re-parsing stalling editors/daemons or dropping comments/trivia on mid-keystroke syntax errors | `hard_gate` (`stria-syntax` byte-roundtrip invariant) |
| `0x160A` `wcoj-agm-hypergraph-bound` | Ngo, Porat, Ré & Rudra WCOJ / AGM Bound | Pairwise binary joins materializing `Omega(N^2)` intermediates on cyclic triangle/graph permission queries (`O(N^(3/2))` AGM) | `jit_card` + query-plan cardinality gate |
| `0x1706` `modal-locality-uniqueness-axes` | Lorenzen, White, Dolan et al. (ICFP 2024–2026) OxCaml Modes | Heap-allocating non-escaping temporaries (`local`) or cloning single-alias buffers (`unique`) unnecessarily | `jit_card` (`JIT:TYPE-ALGEBRA`) |
| `0x1707` `type-derivative-zipper-contexts` | Huet (1997) & McBride (2001) `dT(X)/dX` Zippers | Doubly-linked mutable parent pointers (`Rc<RefCell<T>>`) causing reference cycles and borrow panics in trees/editors | `jit_card` (`JIT:TYPE-ALGEBRA`) |
| `0x1708` `algebraic-effect-handler-decoupling` | Plotkin & Pretnar; Tang et al. (OOPSLA 2025) Modal Effects | Hard-wiring wall-clock/network I/O deep in domain logic or building multi-layer OO DI ceremony blocking seeded DST | `hard_gate` (Functional Core purity check) |
| `0x1806` `separation-logic-frame-isolation` | Reynolds (2002) & O'Hearn (CACM 2019) Frame Rule | Shared mutable singletons and leaky getters violating `{P * R}` disjoint heap footprints across modules | `hard_gate` (mutable global / leaky ref ratchet) |
| `0x1807` `wysiwid-concept-sync-decoupling` | Meng & Jackson (SPLASH Onward! 2025/2026) WYSIWID | Weaving cross-cutting auth/quota/notification calls directly inside peer entity methods | `hard_gate` (`gate.arch.concept_peer_import_isolation`) |
| `0x1808` `learning-augmented-consistency-robustness` | Mitzenmacher & Vassilvitskii (CACM 2022–2026) | Deploying heuristic/ML caches, indexes, or routers with no deterministic worst-case fallback bound under adversarial skew | `hard_gate` (Simplex safety-envelope fallback check) |

---

## 2. Complete `xcr-core` & `xcr-protocol` to Stria/NeoGit Mesh Architecture Mapping (Chat 4, Turn 2)

While [`05-neogit-mesh-native-vcs-notes.md`](./05-neogit-mesh-native-vcs-notes.md) summarizes the high-level 4-layer living-repository thesis, Chat 4 Turn 2 inspects `xcr-org/xcr-core` and `xcr-org/xcr-protocol` directly—mapping their zero-external-crate Sans-I/O state machines (`xcr-protocol`, `xcr-codec`, `xcr-crypto`) and persistence/transport engines (`xcr-p2p`, `xcr-wal-store`, `xcr-durable-fs`) onto a decentralized mesh VCS aligned with Stria (Google Site Phase 3, Step 3D).

### 2.1 Subsystem-by-Subsystem `xcr-*` to Stria Mesh Architecture Matrix

| XCR Crate & Source Module | Hardened Mechanism in XCR Credits | Exact Role in Stria / NeoGit Living Mesh Repository |
| :--- | :--- | :--- |
| `xcr-p2p/src/discovery/lan_multicast.rs` | Sub-second local link-layer UDP multicast peer beacons | Zero-configuration `< 1 ms` LAN discovery across developer workstations and local multi-machine agent clusters |
| `xcr-p2p/src/discovery/mainline_dht.rs` | BitTorrent Mainline DHT deriving **BEP-5 / BEP-32** `info_hash` targets from `chain_id` | Zero-server global peer rendezvous derived deterministically from cryptographic genesis `repo_id` (`stria clone <repo_id>` with no central GitHub URL) |
| `xcr-p2p/src/discovery/kademlia_driver.rs` | Iterative billion-node Kademlia (`alpha = 3` parallel lookups, `K = 20` k-bucket capacity) over signed `PeerEndpointRecord`s | Authenticated distributed routing table mapping `repo_id` and chunk-provider keys to live peer transport locators |
| `xcr-p2p/src/discovery/eclipse_guard.rs` | `/24` IPv4 and `/56` IPv6 `SubnetBucket` diversity admission caps | Defeats Sybil and Eclipse routing-table poisoning so an attacker cannot isolate a developer or CI node onto a forged repository fork |
| `xcr-p2p/src/discovery/nat_hole_punch.rs` | Simultaneous UDP hole-punching + quota-bounded circuit relay | Direct 1-RTT WAN peer connectivity across cone/port-restricted NATs with bounded relay fallback on symmetric enterprise NATs |
| `xcr-crypto` (`AgilePeerIdentity`, `cold_sign_wire`, `authority`) | Post-quantum `HybridSchnorr25519MlDsa65` signatures, `ML-KEM` key encapsulation, `SLH-DSA-256s` stateless hash root anchors, threshold/cold policy rotation | Cryptographic repository ACLs: human maintainers hold cold/threshold mainline `Checkpoint` keys (`SLH-DSA-256s` / hybrid), while parallel AI workers receive short-TTL attenuated subkeys |
| `xcr-p2p/src/transport` (`RetryCookie`, `HandshakePacketV4`, `Session`) | Stateless DoS-resistant `RetryCookie` challenge + `HandshakePacketV4` -> sliding-window AEAD `Session` | Zero-amplification PQC-authenticated peer sessions preventing spoofed-IP CPU/memory exhaustion against repo swarm nodes |
| `xcr-p2p/src/transport` (`WireFrame`, `ChannelTag`, `ReceivePriority`) + `xcr-codec/src/lz77.rs` | Priority-queued multiplexed framing over a single encrypted session | Isolates urgent real-time `ChannelTag::IntentLease` & `ChannelTag::ShadowStream` frames at highest `ReceivePriority` so `lz77.rs`-compressed historical CAS/checkpoint backfill never induces head-of-line blocking |
| `xcr-p2p/src/transport` (`TransportLocator`, BLE, `PartitionOfflineAllowance`, `dtn://`) | Multi-medium locators spanning UDP/QUIC, BLE local meshes, and delay-tolerant `dtn://` store-and-forward bundles | Air-gapped agent sandboxes, flight/offline coding, and sneakernet/BLE sync that deterministically merge via sketch reconciliation upon reconnect |
| `xcr-p2p/src/sketch_reconcile.rs` (`GossipSketchTracker`) | `EAGER_GOSSIP_FANOUT` push + lazy 256-ID `siphash24` paged sketches (`build_sketch`, `diff_incoming_sketch`) gated by homomorphic `shares_fp` / `ops_fp` | Replaces stateful multi-RTT `git fetch` `want`/`have` packfile negotiation: converged peers verify identical working/checkpoint sets in **1 homomorphic fingerprint check** and heal missing `SymbolId`/`FastCDC` hashes in **1–2 RTTs** |
| `xcr-wal-store` (`WalRecord`, `wal_raid6_ecc`, `DiskStateStore`, `LedgerUndoLog`, `pool_merkle_index.rs`) | Atomic WAL with **RAID-6 Reed-Solomon ECC** parity sidecars, **7-level LSM** `DiskStateStore` (TB scale), **`O(1)`-RAM Merkle Mountain Ranges**, and `LedgerUndoLog` | Bit-rot-resilient local CAS + continuous causal timeline store; MMR roots anchor historical checkpoint inclusion proofs in `O(1)` RAM while `LedgerUndoLog` powers instant `undo`/`redo` scrubbing |
| `xcr-durable-fs` | Symlink- and Windows-reparse-point-hardened atomic filesystem projection | Safely projects normalized source files from the CAS/Shadow Stream onto disk for `cargo check`/`tsc` while blocking path-traversal and symlink escape vectors |

### 2.2 Detailed Wire, Reconciliation & Storage Mechanics

1. **Two-Phase Homomorphic Fingerprint + Paged `siphash24` Sketch Sync (`GossipSketchTracker`):**
   - Each node maintains 64-bit/256-bit homomorphic XOR/addition fingerprints over its active Checkpoint DAG (`shares_fp` -> `checkpoints_fp`) and uncommitted Shadow Stream / Intent Lease op-set (`ops_fp`).
   - Periodic heartbeats include `(checkpoints_fp, ops_fp)`. When fingerprints match, idle mesh bandwidth is strictly zero beyond the heartbeat header.
   - On mismatch, peers derive a per-link `siphash24(k0, k1, object_id)` short-ID projection across 256-ID paged sketches via `build_sketch(page_idx)`, compute set symmetric difference in `diff_incoming_sketch`, and request only missing `ObjectId`s over `ChannelTag::BulkCasBackfill` (`ReceivePriority::Background`, `lz77.rs`-compressed), while newly minted deltas push immediately across `EAGER_GOSSIP_FANOUT` peers.
2. **Protocol-Enforced Merkle Symbol Capability Flags (Eliminating Prose `AGENTS.md` Warnings):**
   - In `xcr-core/AGENTS.md`, agents previously burned prompt tokens reading prose warnings around `[P2P-WIRE-FROZEN]`, `[UPGRADE-ABI-FROZEN]`, and crate-level `unsafe` allowlists.
   - In the unified Stria/XCR state machine, Merkle symbol and module directory entries carry signed bitfield attributes enforced deterministically before compilation:

```rust
bitflags_u16! {
    pub struct SymbolCapabilityFlags: u16 {
        const FROZEN_WIRE   = 1 << 0; // Wire codec / packet layout: requires `cap:wire-migration`
        const PUBLIC_ABI    = 1 << 1; // SemVer / C-ABI / cross-repo contract: blocks silent signature drift
        const FORBID_UNSAFE = 1 << 2; // Rejects `unsafe` tokens inside symbol body AST
        const GATED_DOCTRINE = 1 << 3; // Protected `.interlinked/gates/*.ast` & test assertions
    }
}
```

   - When an AI agent operating under a scoped `AgilePeerIdentity` subkey (lacking `cap:wire-migration`) invokes `patch_symbol` against a `FROZEN_WIRE` struct in `xcr-codec`, the Sans-I/O repo state machine rejects the mutation in `< 50 us` with a structured 20-token error code—saving thousands of tokens on aborted full-workspace `cargo test` runs.
3. **Cookie-Authenticated Sans-I/O Loopback RPC & Live Cross-Repo Shadow Streams:**
   - Mirroring `xcr-core`'s per-launch `admin.cookie` loopback admin socket, the local repo daemon exposes three surgical TLV/JSON-RPC agent verbs eliminating `cat`, `grep`, and line-counted unified `diff`:
     - `inspect_symbol(symbol_id, callers_depth = 1)` -> target `SymbolNode` body + compact `ContractHash` signatures of direct callers and callees (`~300` tokens vs `~15,000`-token full-file reads).
     - `claim_lease(symbol_ids, ttl_secs = 90, intent)` -> signs and gossips a soft expiring `LEASE` frame over `ChannelTag::IntentLease` (`ReceivePriority::Realtime`) so human IDE gutters and sibling agent orchestrators route around active refactors.
     - `patch_symbol(symbol_id, new_source, avoided_note)` -> parses and hashes `new_source` into the actor's **Live Shadow Stream**, records `avoided_note` negative-knowledge breadcrumbs, and projects valid `.rs` files via `xcr-durable-fs`.
   - **Live Cross-Repo Dependency Type-Checking:** Instead of pushing a commit to `xcr-protocol` and manually updating commit hashes (`d6314fd...`) across `xcr-core` `Cargo.toml` manifests to discover downstream breakage, a local or remote `xcr-core` mesh node subscribes to `xcr-protocol`'s active `ShadowStream`. An agent editing `HandshakePacketV4` in `xcr-protocol` receives immediate downstream `xcr-core` type-check feedback *prior* to stamping an immutable `Checkpoint`.
4. **Resolution of the Chat 4 Parser Fork:**
   - *Option A (100% Zero External Crates):* `~1,500–2,500` LOC pure-Rust Sans-I/O lexical brace/indent declaration scanner + optional out-of-process WASM/LSP grammar plugins.
   - *Option B (Outer-Shell Grammars):* Zero-dep `neogit-protocol` core + embedded C/Rust `tree-sitter` grammars in the outer CLI daemon.
   - *Phase-3 Convergence (`stria-syntax`):* Adopts **Option A** as the authoritative zero-dependency core (`crates/stria-syntax`, keeping supply-chain attack surface at zero and compiling cleanly to `wasm32-wasip1`) while allowing optional out-of-process LSP/WASM type-enrichment plugins.

---

## 3. Hotspot Economics Formula, Observational Bisimulation & 4-Slice Merge-Train Calculus (Chats 5 & 6)

[`02-frontier-skill-synthesis.md`](./02-frontier-skill-synthesis.md) summarizes the empirical findings from Graphite, OpenHands (211M changed LOC), freeCodeCamp, and Fively. Chats 5 and 6 supply the **exact zero-dependency Rust implementations**, **formal bisimulation inequalities**, and **speculative merge-train bisection algebra** shipped in `interlinked-v21.1-research-skills-and-gates.zip`.

### 3.1 Exact Hotspot Scanner Formula & Implementation (`crates/interlinked-core/src/hotspot_scanner.rs`)

Static cyclomatic complexity alone is a vanity metric because zero-churn legacy files accrue zero technical-debt interest. `interlinked hotspots [--days 90] [--limit 10] [--json]` (and read-only MCP tool `interlinked_hotspots`) scores every tracked source file in `< 15 ms` by combining 90-day `git log --numstat` commit frequency, defect/revert commit weighting (`fix:`, `hotfix:`, `bug`, `revert:`), and logarithmic single-pass lexical branch density:

```text
score(f) = churn_commits(f) * (1.0 + 1.5 * bugfix_commits(f)) * ln(1 + branch_tokens(f))
```

```rust
#![forbid(unsafe_code)]

#[derive(Debug, Clone, PartialEq)]
pub struct FileHotspot {
    pub path: String,
    pub churn_commits: usize,
    pub bugfix_commits: usize,
    pub branch_tokens: usize,
    pub score: f64,
}

pub fn lexical_branch_density(source: &str) -> usize {
    const BRANCH_KEYWORDS: &[&str] = &[
        "if ", "else ", "match ", "for ", "while ", "loop ", "? ", "&&", "||", "catch ",
    ];
    let mut count = 1usize;
    for line in source.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        for kw in BRANCH_KEYWORDS {
            count += trimmed.matches(kw).count();
        }
    }
    count
}

pub fn score_hotspot(
    path: impl Into<String>,
    churn_commits: usize,
    bugfix_commits: usize,
    source: &str,
) -> FileHotspot {
    let branch_tokens = lexical_branch_density(source);
    let bug_weight = 1.0 + (bugfix_commits as f64) * 1.5;
    let score = (churn_commits as f64) * bug_weight * (branch_tokens as f64).ln_1p();
    FileHotspot {
        path: path.into(),
        churn_commits,
        bugfix_commits,
        branch_tokens,
        score,
    }
}
```

- **Logarithmic Damping Rationale (`ln(1 + branch_tokens)`):** Prevents a 3,000-line auto-generated lookup table touched once (`churn = 1`) from outranking a 250-line router modified 24 times with 9 bugfixes (`score = 24 * (1 + 13.5) * ln(1 + B)`).

### 3.2 Observational Bisimulation, `RefactorLease` Pinning & `10^4` Differential Fuzzing

Across OpenHands' 211M-LOC corpus, AI-assisted refactoring share dropped from `25%` to `< 10%`, clone density rose from `8.3%` to `12.3%`, and direct LLM refactoring of low-health legacy code without seams exhibited **`~30%` higher defect risk**. Chat 6 formalizes refactoring as a Milner **Observational Bisimulation Morphism** `T: P -> P'` over input domain `X`:

```text
forall x in X:  Obs(P(x)) == Obs(P'(x))   AND   Cost(P'(x)) <= (1 + epsilon) * Cost(P(x))
```

where `Obs` denotes return values, serialized wire payloads, and external storage/effect traces, and `epsilon = 0.05` (`<= 5%` hot-path latency/allocation ceiling). Enforcement combines two mechanisms:

1. **`10^4`-Input Differential Shadow-Oracle Fuzzing (`f_old(x) == f_new(x)`):**
   - Rather than trusting sparse hand-written unit tests, during `[2/4 dual-verify]` the legacy implementation `f_old` remains in `#[cfg(test)]` scope alongside `f_new`.
   - Property-based generators (`proptest`, `hypothesis`, `fast-check`, or zero-dep SplitMix64 structured fuzzers) execute `10^4` adversarial edge inputs (`NaN`/`-0.0`, empty/max-length slices, multi-byte UTF-8/ZWJ grapheme boundaries, DST fold/gap timestamps) asserting `f_old(x) == f_new(x)` before `f_old` may be excised in `[4/4 gc]`.
2. **`RefactorLease` Assertion-Line Pinning (`crates/interlinked-gates/src/refactor_bisimulation.rs`):**
   - Mechanically prevents agents in `RefactorPure` typestate from weakening or deleting existing `assert!` / `expect(` lines to mask regressions, while allowing *additive* differential parity tests:

```rust
#![forbid(unsafe_code)]
use std::collections::BTreeMap;

#[derive(Debug, Clone)]
pub struct RefactorLease {
    pub characterization_green: bool,
    /// Map of test file path -> 64-bit FNV-1a (Phase 1) or 256-bit SHA-256 (Phase 2) digest of trimmed assertion lines.
    pub pinned_assertion_hashes: BTreeMap<String, u64>,
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

pub fn hash_assertion_lines(test_src: &str) -> u64 {
    let mut acc = String::new();
    for line in test_src.lines() {
        let t = line.trim();
        if t.contains("assert") || t.contains("expect(") {
            acc.push_str(t);
            acc.push('\n');
        }
    }
    fnv1a64(acc.as_bytes())
}

impl RefactorLease {
    pub fn check_pre_tool_edit(&self, path: &str, new_content: Option<&str>) -> Result<(), String> {
        if let Some(&pinned) = self.pinned_assertion_hashes.get(path) {
            if let Some(updated) = new_content {
                if hash_assertion_lines(updated) != pinned {
                    return Err(format!(
                        "RefactorPure lock: existing test assertions in {path} are immutable during structural refactoring (additive differential tests only)."
                    ));
                }
            }
        } else if !self.characterization_green && !path.contains("test") {
            return Err(
                "RefactorPure lock: run green characterization/differential parity tests BEFORE editing implementation modules.".into()
            );
        }
        Ok(())
    }

    pub fn verify_stop_gate(
        &self,
        commit_subject: &str,
        public_contract_changed: bool,
        net_non_mechanical_loc: usize,
        touched_modules: usize,
    ) -> Result<Option<String>, String> {
        if commit_subject.starts_with("refactor") && public_contract_changed {
            return Err(
                "RefactorPure Stop Gate: `refactor:` commits must preserve observable public wire/CLI/route contracts.".into()
            );
        }
        if net_non_mechanical_loc > 250 && touched_modules >= 3 {
            return Ok(Some(
                "Stacked-PR Warning: diff >250 net LOC across >=3 modules; decompose into [1/4 seam] -> [2/4 dual-verify] -> [3/4 cutover] -> [4/4 gc].".into()
            ));
        }
        Ok(None)
    }
}
```

- **Companion Stale-Epoch & Lagrangian KPI Trigger Rules (`crates/interlinked-jit/src/stale_epoch_and_domain_cards.rs`):**
  - `NativeModules` | `BatchedBridge` | `findNodeHandle` -> `[JIT:RN-NEW-ARCH]` (w=9, `< 8 ms` synchronous JSI/Fabric/TurboModules/Hermes V1 only).
  - (`CREATE TABLE` | `supabase.from(`) without `ROW LEVEL SECURITY` -> `[JIT:VIBE-AUTHZ-RLS]` (w=10, closes RedAccess 40% exposed-PII finding).
  - `"manifest_version": 3` | `chrome.runtime` -> `[JIT:BROWSER-EXT]` (w=8, zero mutable worker globals; `storage.session`/`local` + hostile cross-world `postMessage` validation).
  - `webhook` | `idempotency_key` | `stripe` | `hubspot` -> `[JIT:SAAS-NHI]` (w=8, single-writer field authority matrix + `origin_event_id` echo-loop acyclicity `<= 1` write on `3x` replay).
  - (`mrr` | `churn` | `containment`) + `SELECT ` -> `[JIT:METRICS-EVALS]` (w=7, single typed semantic KPI layer + Goodhart Lagrangian dual guardrails `max J(theta) s.t. g_i(theta) >= tau_i` and cohort conservation `MRR_t == MRR_{t-1} + New + Expansion - Contraction - Churn`).

### 3.3 Topological Cut-Vertex 4-Slice Stack & Speculative Merge-Train Bisection Calculus

1. **Kolmogorov Entropy Reduction via 4-Slice Cut-Vertex Decomposition:**
   - Mixing a 40-file symbol rename, an interface extraction, and a 6-line conditional bugfix inside one 400-LOC PR induces `O(N * M)` human review cross-referencing error. Partitioned along **Call-Graph Cut Vertices**, each slice becomes an orthogonal pure morphism under `< 250` net non-mechanical LOC:
     - **`[1/4 seam]` (`seam-additive`):** Introduces trait/adapter boundary or nullable/dual-read schema column; zero existing caller behavior changes.
     - **`[2/4 dual-verify]` (`bisimulation-verified`):** Lands new implementation behind the seam + `10^4`-input property differential oracle `f_old(x) == f_new(x)` + hot-path `<= 5%` benchmark check.
     - **`[3/4 cutover]` (`pure-mechanical`):** Compiler-verified AST call-site swap from legacy path to seam (`O(1)` Kolmogorov review complexity).
     - **`[4/4 gc]` (`subtractive`):** Excises dead `f_old` implementation and temporary dual-verify harness once cutover is green.
2. **Speculative Prefix-Batch Merge-Train Bisection (`interlinked orchestrate` Gatekeeper):**
   - When `k` parallel agent branches or stacked slices `(C_1, C_2, ..., C_k)` queue for trunk integration against base state `M_0`, sequential CI requires `k * T_ci` wall time, whereas naive batching fails to isolate **semantic merge collisions** (e.g., `C_1` alters `timeout()` units in `config.rs` while `C_3` adds a caller in `worker.rs`—zero line conflict, broken build).
   - The Gatekeeper constructs speculative cumulative prefix states in parallel CoW worktrees/striations:

```text
B_1 = M_0 (+) C_1
B_2 = M_0 (+) C_1 (+) C_2
...
B_k = M_0 (+) C_1 (+) C_2 (+) ... (+) C_k
```

   - **Case A (`B_k` passes all gates):** All `k` changes fast-forward onto trunk in `1 * T_ci` latency.
   - **Case B (Prefix failure):** Let `j` be the smallest index where `B_{j-1}` is green and `B_j` fails (located in `O(1)` when all prefixes run in parallel, or `O(log k)` via binary bisection `mid = floor((lo + hi) / 2)` when worker slots `< k`):
     1. Immediately fast-forward verified prefix `B_{j-1}` onto trunk (zero wasted throughput for `C_1..C_{j-1}`).
     2. Quarantine offending slice `C_j` with a `SemanticCollision` receipt (`ContractCone(C_1..C_{j-1}) cap CallCone(C_j)`).
     3. Automatically rebase independent suffix `(C_{j+1}..C_k)` onto `B_{j-1}` (`B'_m = B_{j-1} (+) C_{j+1} (+) ... (+) C_m`) without halting the merge train.

---

## 4. Stria Phase-1 Concrete Algorithms & Unison/Hazel/EdenFS Roots (Chat 7 Turns 7–12 & Chat 5)

[`03-stria-vcs-specification.md`](./03-stria-vcs-specification.md) outlines Stria's 5 laws and CLI surface. Chat 7 Turns 7–12 and Chat 5 Turn 6 contain the **programming-language theoretical lineage** and **compilable zero-dependency Rust 2024 algorithms** (`stria-phase1-workspace.zip`, 22 files, 35.8 KB, `#![forbid(unsafe_code)]`) implementing Stria's 6 crates.

### 4.1 Theoretical Lineage Beyond Jujutsu (`jj`)

| Research System | Core PL / Systems Breakthrough | Limitation in Original System | How Stria Generalizes It to Polyglot Repos |
| :--- | :--- | :--- | :--- |
| **Unison (`UCM`)** | Codebase stored as a relational/DAG database of 512-bit content-addressed AST definitions; names are `O(1)` metadata pointers; pure tests cache permanently by AST hash | Coupled exclusively to the custom Unison functional language; discards original file formatting, breaking `cargo`, `tsc`, `pytest`, and Git SHA parity | Decouples `(ContractHash, $SELF BodyHash)` from a byte-exact `TriviaLayoutSidecar` so polyglot `.rs`/`.ts`/`.py`/`.go`/`.sql` files reconstruct 100% losslessly |
| **Hazel & Grove Calculus** | Collaborative structure editor calculus representing unfinished code as *typed holes* and merge collisions as first-class *typed AST fork terms* `Conflict(BranchA, BranchB)` | Requires a custom live functional programming environment rather than standard compilers and CLI test runners | Projects incompatible same-symbol body edits as **Compilable Superposition Forks** (env/feature-selectable variants or dual CoW trees) tested via `stria test --forks` with zero `<<<<<<<` markers |
| **Meta `EdenFS` / `ProjFS` / CoW Reflinks** | Virtualized on-demand filesystem hydration + OS Copy-on-Write (`APFS clonefile`, Linux `ioctl(FICLONE)`, Windows ReFS) | Requires heavy central monorepo servers (Sapling/Mononoke) and FUSE/daemon infrastructure | Lightweight local `atomic_write_preserving_cache` + CoW reflinks inside `.git/stria/` or `.stria/`, keeping untouched `(SymbolId, ContractHash)` `mtime`s stable so `target/` stays hot |
| **`git-bug` / Gerrit `NoteDb` / Radicle COBs** | Serverless CRDT state machines replicated inside `.git/objects` under hidden `refs/notes/*` namespaces | Scoped to issue/review metadata rather than fine-grained AST symbol graphs, negative-space dead ends, or binary chunk manifests | Per-writer `refs/notes/stria/peers/<peer-id>` + parentless epoch snapshots (`refs/notes/stria/snapshot`, `git commit-tree` with zero `-p` flags for `git gc`) + fork ingest via `git fetch pull/<id>/head` |

### 4.2 Two-Stage Normalized Gear-Hash FastCDC (`crates/stria-cas/src/cdc.rs` & `hash.rs`)

To version multi-gigabyte binary assets (3D models, SQLite fixtures, ML weights) alongside code without Git LFS, `stria-cas` implements pure-Rust FIPS 180-4 SHA-256 (`Digest32` / `ObjectId([u8; 32])`), Git-compatible SHA-1, and two-stage normalized **Gear-hash FastCDC** (`4 KB` min, `16 KB` target average, `64 KB` max):

```rust
#![forbid(unsafe_code)]

pub const MIN_CHUNK: usize = 4 * 1024;  // 4 KB cut-point suppression window
pub const AVG_CHUNK: usize = 16 * 1024; // 16 KB normalization inflection point
pub const MAX_CHUNK: usize = 64 * 1024; // 64 KB hard upper bound
/// Two-stage normalized masks: stricter 15-bit mask below AVG_CHUNK prevents small-chunk skew;
/// looser 13-bit mask above AVG_CHUNK prevents long-tail oversized chunks.
pub const MASK_S: u64 = 0x0000_7fff_0000_0000;
pub const MASK_L: u64 = 0x0000_1fff_0000_0000;

#[inline]
fn gear_entry(byte: u8) -> u64 {
    // Deterministic 256-entry SplitMix64-derived Gear lookup constant
    let mut z = (u64::from(byte) ^ 0x9e37_79b9_7f4a_7c15).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

pub fn fastcdc_chunks(data: &[u8]) -> Vec<&[u8]> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut chunks = Vec::new();
    let mut start = 0usize;
    let mut n = data.len();

    while start < n {
        let rem = n - start;
        if rem <= MIN_CHUNK {
            chunks.push(&data[start..]);
            break;
        }
        let max_end = start + rem.min(MAX_CHUNK);
        let norm_end = start + rem.min(AVG_CHUNK);
        let mut fp: u64 = 0;
        let mut cut = max_end;

        // Stage 1: [start + MIN_CHUNK .. norm_end) tested against stricter MASK_S
        let mut i = start + MIN_CHUNK;
        while i < norm_end {
            fp = (fp << 1).wrapping_add(gear_entry(data[i]));
            if (fp & MASK_S) == 0 {
                cut = i + 1;
                break;
            }
            i += 1;
        }
        // Stage 2: [norm_end .. max_end) tested against looser MASK_L if Stage 1 did not cut
        if cut == max_end {
            while i < max_end {
                fp = (fp << 1).wrapping_add(gear_entry(data[i]));
                if (fp & MASK_L) == 0 {
                    cut = i + 1;
                    break;
                }
                i += 1;
            }
        }
        chunks.push(&data[start..cut]);
        start = cut;
    }
    chunks
}
```

- **Invariants Verified in `stria-cas` Unit Tests:** (1) `fastcdc_chunks(payload).concat() == payload` (byte-exact concatenation identity); (2) mutating 4 KB inside a 150 KB–4 GB buffer leaves `> 95%` of downstream `ObjectId` chunk digests unchanged due to Gear rolling-window resynchronization.

### 4.3 1-RTT Invertible Bloom Lookup Table (IBLT) Set Reconciliation (`crates/stria-cas/src/iblt.rs`)

For standalone `stria sync` over QUIC or static S3/R2 object buckets (zero compute server), `stria-cas` implements `IbltSketch` using `M` linear-algebraic XOR/count cells across `K = 3` independent hash projections (`h_0, h_1, h_2`):

```rust
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IbltCell {
    pub count: i32,          // Signed multiplicity (+1 local insert, -1 remote subtract)
    pub key_sum: [u8; 32],   // XOR accumulator of 256-bit ObjectIds mapped to this cell
    pub hash_sum: u64,       // XOR accumulator of 64-bit SipHash/SplitMix key checksums
}
```

- **1-RTT Peeling Reconciliation Protocol:**
  1. **Encode:** Peer A and Peer B each insert their reachable `ObjectId` sets into an `M`-cell `IbltSketch` (`cell.count += 1; cell.key_sum ^= id.0; cell.hash_sum ^= key_checksum(&id)` for each `idx in indices(&id)`). Peer A transmits its fixed-size sketch (`M * 44` bytes) in 1 UDP/QUIC datagram or reads Peer B's static `.iblt` manifest from S3/R2.
  2. **Subtract:** Peer B computes the symmetric difference sketch cell-wise: `diff.count = local.count - remote.count`, `diff.key_sum = local.key_sum ^ remote.key_sum`, `diff.hash_sum = local.hash_sum ^ remote.hash_sum`.
  3. **Peel:** Queue every **pure cell** satisfying `(diff.count == 1 || diff.count == -1) && key_checksum(&diff.key_sum) == diff.hash_sum`:
     - If `diff.count == +1`, `ObjectId(diff.key_sum)` belongs to `Local \ Remote` (`local_only`).
     - If `diff.count == -1`, `ObjectId(diff.key_sum)` belongs to `Remote \ Local` (`remote_only`).
     - Peel `id` out of all `K = 3` mapped cells (`peer_cell.count -= sgn; peer_cell.key_sum ^= id.0; peer_cell.hash_sum ^= ck`), enqueuing newly exposed pure cells until the table zeroes out (`decoded_complete == true`). In Rateless IBLT (RIBLT) streaming mode, coded cells stream incrementally until peeling drains `100%` of the symmetric difference regardless of divergence size.

### 4.4 Lossless Red/Green CST, `$SELF` De Bruijn `BodyHash` & 3-Pass `SymbolId` Reconciler (`crates/stria-syntax`)

1. **Byte-Exact Lossless CST Invariant:**
   - `parse_source(src: &str) -> ParsedFile` decomposes Rust, TypeScript/JS, Python, Go, C/C++, Zig, and SQL files into `leading_trivia` plus an ordered sequence of `SymbolNode` records (`SymbolId(u128)`, `kind`, `name`, `contract_hash`, `body_hash`, `raw_source` / `TriviaSidecar`, `callees: Vec<String>`), satisfying:

```text
forall src: &[u8] (UTF-8):   reconstruct(&parse_source(src)).as_bytes() == src
```

2. **`$SELF` De Bruijn Self-Reference Normalization:**
   - If recursive or self-referencing function `fn calc_tax(x: i64)` is renamed to `fn compute_gst(x: i64)`, naive AST hashing alters `body_hash` wherever `calc_tax(...)` appears inside its own body.
   - `stria-syntax` strips comments/whitespace, splits lexical tokens at signature/body boundary (`{` or `:`), and replaces every identifier token matching `symbol.name` inside the body stream with canonical De Bruijn self-index token `"$SELF"` prior to SHA-256/BLAKE3 hashing:
     - `contract_hash = H(normalize_contract_tokens(sig_without_name_or_with_arity))` (tracks public parameter/return types).
     - `body_hash = H(normalize_body_tokens_replacing(symbol.name -> "$SELF"))` (100% invariant across function alpha-renames, cross-file moves, and `rustfmt`/Prettier runs).
3. **Three-Pass Workspace `SymbolId` Move & Rewrite Reconciler (`reconcile_symbol_ids`):**
   When raw `git pull` or file saves mutate workspace files without explicit MCP `patch_symbol` IDs, `stria-syntax` preserves persistent 128-bit `SymbolId`s across three deterministic passes:
   - **Pass 1 — Exact Structural Coordinate (`O(N)`):** Unmatched `(file_path, parent_scope, kind, name)` pairs bind directly to their prior `SymbolId`.
   - **Pass 2 — Cross-File Move & Alpha-Rename via `$SELF` `BodyHash` (`O(U)`):** Remaining unmatched new symbols with unique `$SELF`-normalized `body_hash` matching a disappeared old symbol inherit its `SymbolId` seamlessly across file relocations and renames.
   - **Pass 3 — In-Place Rewrite via Neighborhood Jaccard (`>= 0.75`):** Remaining unmatched symbols build feature multisets `F(s) = {parent_scope_tok, kind_tok} cup SignatureTypeTokens(s) cup CalleeSet(s) cup CallerSet(s)` and match greedily by maximum Jaccard similarity:

```text
Jaccard(s_old, s_new) = |F(s_old) cap F(s_new)| / |F(s_old) cup F(s_new)| >= 0.75
```

### 4.5 Commutative Striation Algebra, Contract-Cone Drift & `unbraid_dirty_edits` (`crates/stria-graph`)

1. **`compose_striations` Algebraic Commutativity & Superposition Forks:**
   - Each striation stores per-`SymbolId` orthogonal component deltas: `Delta(s) = ( delta_location_trivia, delta_contract, delta_body )`.
   - **Commutative Theorem:** Two striations `L_A` and `L_B` touching the same `SymbolId(s)` commute (`compose(L_A, L_B) == compose(L_B, L_A)`) whenever they mutate disjoint tuple components—e.g., Agent A moves `calc_tax -> compute_gst` from `utils.rs` to `tax.rs` and reformats (`delta_location_trivia`), while Agent B fixes rounding inside `calc_tax`'s body (`delta_body`).
   - **Superposition Fork Projection:** Only when `L_A.delta_body.is_some() && L_B.delta_body.is_some() && L_A.new_body != L_B.new_body` does `compose_striations` emit `MergeOutcome::SuperpositionFork { symbol_id, variant_a, variant_b }`, projecting syntactically valid selectable variants for `stria test --forks` rather than `<<<<<<<` text markers.
2. **Contract-Cone Semantic Drift Trap (`detect_contract_cone_drift`):**
   - Computes `ChangedContracts(L_A) = { s | L_A.old_contract(s) != L_A.new_contract(s) }` and `TouchedCallEdges(L_B) = { (caller, callee) | caller in Edited(L_B), callee in callees(caller) }`.
   - Whenever `callee in ChangedContracts(L_A)` (or symmetrically `ChangedContracts(L_B) cap TouchedCallEdges(L_A) != empty`), emits `SemanticWarning::ContractDrift { callee_symbol, caller_symbol }`—catching zero-line-overlap signature/unit mismatches before CI runs.
3. **`unbraid_dirty_edits` Connected-Components PR Splitter (`stria unbraid`):**
   - Given an entangled working tree of `D` modified `SymbolDelta`s mixing a bugfix, refactor, and new feature:
     1. Construct undirected graph `G = (V, E)` where `V = { d.symbol_id | d in D }` and `(u, v) in E` iff `u in callees(v)`, `v in callees(u)`, or `u` and `v` share a mutated type definition in `D`.
     2. Extract deterministic sorted connected components `(C_1, C_2, ..., C_m)` via iterative DFS (`BTreeSet`-ordered for reproducible Striation naming).
     3. Emit `m` independent compiling Striations (`stria-unbraid-1..m`), automatically separating orthogonal edits even when they reside inside the same source file.
4. **Causal Timeline Rewind & `mtime` Build-Cache Guard (`rewind_to_last_green` & `stria-fs`):**
   - `.git/stria/timeline/events.tsv` logs monotonic `(seq, unix_ms, active_striations, root_digest32, verify_exit_code)` records. `stria rewind --green` scans backward to the latest `verify_exit_code == Some(0)` milestone in `O(1)` index steps, converting every discarded failing `(SymbolId, bad_body_hash, stderr_excerpt)` into an append-only `ShadowCapsule` in `shadows/` (surfaced on MCP `inspect_symbol` and LSP `hover`).
   - `stria_fs::atomic_write_preserving_cache(path, desired_bytes)` reads existing bytes first and returns `Ok(false)` without touching the inode or `mtime` whenever `existing == desired_bytes`, writing via `.stria.tmp` + atomic rename only on byte divergence so `cargo` and `tsc` incremental caches remain hot across `stria layer on|off|solo` toggles.

### 4.6 RFC 1950/1951 `.git/stria/` `bridge.map` Bijection & Workspace CLI/MCP Wiring (`crates/stria-git` & `stria-cli`)

1. **Zero-C-Dependency Git Object Codec (`crates/stria-git/src/lib.rs`):**
   - **Loose Object Framing:** Computes canonical Git SHA-1 `H("blob <len>\0" || bytes)`, `H("tree <len>\0" || entries)`, and `H("commit <len>\0" || header_body)` using pure-Rust FIPS 180-4 SHA-1.
   - **RFC 1950 / RFC 1951 Zlib Codec:** Phase 1 encodes Git-valid loose objects `.git/objects/<aa>/<bb...>` using RFC 1950 zlib headers (`CMF = 0x78, FLG = 0x01`) wrapping `65,535`-byte RFC 1951 stored blocks (`BTYPE = 00`, `LEN`, `NLEN = !LEN`) + big-endian Adler-32 trailer (`s1 = 1, s2 = 0 mod 65521`), verified compatible with `git fsck --full` and `git cat-file -p`. Phase 2 adds the pure-Rust RFC 1951 static/dynamic canonical Huffman `inflate` decompressor and `.git/objects/pack/pack-*.{idx,pack}` v2 reader (`OFS_DELTA` / `REF_DELTA` reconstruction) so `stria init` and `interlinked cortex replay` stream pre-existing Git histories directly in memory without spawning `git`.
2. **`bridge.map` Deterministic Bijection & Invisible Notes Refspec:**
   - `.git/stria/bridge.map` stores append-only fixed-width pairs `(stria_milestone_digest32: [u8; 32], git_commit_sha1: [u8; 20])`.
   - **`Stria -> Git` (`stria save` / `stria sync`):** Reconstructs byte-exact files from `(SymbolGraph + TriviaSidecar)`, writes Git `blob`/`tree`/`commit` objects, updates `.git/index` v2 + `refs/heads/<striation>`, records the pair in `bridge.map`, and writes Stria's native CST/chunk/shadow metadata tree to `refs/notes/stria/peers/<peer-id>`.
   - **`Git -> Stria` (`< 2 ms` Raw Git Interop):** Compares `.git/refs/heads/*` SHA-1 tips against `bridge.map`; any unknown SHA-1 created by raw `git commit` or `git pull` is inflated, parsed through `stria-syntax` + `reconcile_symbol_ids` + `fastcdc_chunks`, appended to `timeline/`, and recorded in `bridge.map`—enabling lossless `stria detach-git` and `stria attach-git` at any point in a project's life.
   - **`.git/config` Auto-Wired Refspec:** `fetch = +refs/notes/stria/peers/*:refs/notes/stria/remotes/*` replicates full semantic graphs across standard GitHub HTTPS/SSH remotes with zero non-fast-forward push collisions.
3. **Pure-Rust Workspace & Multi-Agent MCP Wiring (`interlinked stria`):**
   - Registers `crates/stria-{cas,cli,fs,git,graph,syntax}` in strict alphabetical order inside workspace `Cargo.toml` and `Cargo.lock` v4 (`edition = "2024"`, `style_edition = "2024"`, `cognitive_complexity <= 20`, `<= 100` cols, zero `.unwrap()`/`.expect()`/`panic!`/`todo!`).
   - Dispatches `interlinked stria <init|status|layer|unbraid|save|rewind|sync>` in `crates/interlinked-cli/src/commands/mod.rs` and `COMMAND_SPECS` (`crates/interlinked-cli/src/commands/schema.rs` flags: `--target`, `--native`, `--green`, `--message`, `--shadow-reason`, `--files`, `--json`), alongside `stria mcp` stdio JSON-RPC 2.0 per-`SymbolId` leases allowing 4 concurrent agents to edit 4 distinct functions inside one 1,500-line file with zero conflict.
