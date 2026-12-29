# **Interlinked v22 — Latent Primitives, Ingestion Quotient, Simplex Repo Cortex & Editor Strategy**

Target Repository: [SamKeightley/interlinked](https://github.com/SamKeightley/interlinked)  
Companion Symbiotic VCS Engine: Stria (.git/stria/ and standalone .stria/)  
Architecture Baseline: Zero-dependency pure-Rust workspace (#![forbid(unsafe_code)] across logic crates; OS FFI isolated to sandbox/fs HAL) + < 100-line Hub-and-Spoke AGENTS.md.

# **1. Breaking Wall 1: Defeating the "Millions of Skills" Combinatorial Explosion**

Treating agent skills as a flat library of static markdown files leads directly to combinatorial explosion, routing noise, and Shannon rate-distortion context collapse. Nearly all community skills are cross-products rather than true primitives:

Surface Skill = Universal Invariant × Domain Rule × Framework Syntax × Task Wrapper

With 40 universal computer science invariants, 50 domains, 100 frameworks, and 500 common tasks, naive authoring yields 100,000,000 distinct surface skills. Loading even 50 degrades model attention. Interlinked solves this by shifting from a Static Skill Catalog to a Basis-Set and Latent Capability Compiler.

## **1.1 Canonical Quotienting (Ingest and Dissolve, Do Not Collect)**

External or community skills are fed through an Ingestion Quotient Compiler (interlinked quotient / interlinked ingest <source>) rather than installed directly:

  - **Step 1 — Pre-Training Subtraction:** Score every clause against baseline frontier model weights. Standard framework syntax and textbook boilerplate with zero marginal lift are discarded immediately.
  - **Step 2 — Orthogonal Decomposition:** Surviving high-lift knowledge splits into three native slots:
    - **Latent First-Principles Invariants:** Universal causal rules (such as idempotency under at-least-once delivery) merge into ~45–60 bounded Basis Packs mapped to primitives.json.
    - **Stale-Epoch Deltas:** Paradigm breaks or post-cutoff API changes (such as React Native JSI/Fabric replacing the legacy Bridge, or Manifest V3 ephemeral workers) compile into 1-line AST/lockfile hazard triggers in crates/interlinked-jit.
    - **Zero-Token Mechanical Gates:** Deterministically checkable rules compile into crates/interlinked-gates or fitnessDefaults, costing zero runtime prompt tokens permanently.

## **1.2 Three-Stage Skill Graduation (Conscious to Subconscious Compilation)**

  - **Stage A — Conscious Prose:** Starts as a bounded SKILL.md (≤ 120 lines, zero essay filler).
  - **Stage B — Reflexive Micro-Card:** Compresses to a 3-line JIT card (≤ 45 tokens) injected by PreToolUse only when exact semantic AST symbols appear, governed by a Top-2 card cap and 8-turn cooldown watermark.
  - **Stage C — Subconscious Gate (Zero Context Tokens):** Graduates into a deterministic check in crates/interlinked-gates. Once enforced mechanically at PostToolUse or Stop with a 1-line diagnostic, the prose rule is deleted from the active prompt budget. Thousands of Stage-C skills execute in under 2 milliseconds of Rust compute with zero LLM attention dilution.

# **2. Breaking Wall 2: True Distillation, Sub-Skill Credit Assignment & Gap Coverage**

Passing an immediate surface task (for example, "Safe Database Migrations") frequently masks weaknesses in subtle underlying sub-skills (lock-queue contention math under active read traffic, N / N-1 dual-read wire compatibility, rollback asymmetry after partial data backfills, or epistemic XY-premise framing). Optimizing solely for task pass/fail triggers Goodhart's Law. Interlinked enforces deep sub-skill progress via four mechanisms:

## **2.1 Prerequisite Capability DAG (Knowledge Space Theory)**

Drawing on Falmagne's Knowledge Space Theory and Item Response Theory, capabilities are modeled as a Directed Acyclic Graph (DAG) of ~225 fixed nodes across 26 hex-addressed u16 families (0x01..0x1A in templates/primitives.json v1.4) paired with 12 Composite Specialization Pillars (templates/specializations.json v1.2).

  - Surface skills declare depends_on_primitives in frontmatter / pack.json.
  - **Causal Credit Assignment:** When a gate trips or recovery takes multiple turns (k ≥ 2) in .receipt.json, interlinked distill traces the failure beneath the open surface pack to the exact broken latent primitive (for example, task = "Webhook Endpoint", active pack = saas-integrations, broken primitives = trust-boundary-parsing + idempotency-convergence).
  - **Cross-Domain Transfer Lift:** Upgrading a primitive during a Rust task is tested against held-out tasks in unrelated stacks (such as TypeScript or SQL) sharing that primitive ID. Zero transfer lift indicates superficial local patching rather than genuine knowledge distillation.

## **2.2 Mapping Unknown Unknowns via Adversarial Perturbation & Mutation Gap Radar**

  - **Adversarial Perturbation Suites (`evals --adversarial`):** Routine-looking tasks seeded with hidden coupling traps (clock skew, retry storms, UTF-8 multi-byte splits, cross-tenant memoization leaks).
  - **Surviving Mutant & Revert Gap Ledger:** Every surviving mutant from mutation-tdd and every historical git log revert or bugfix commit detected by hotspot_scanner.rs represents a formal specification gap where active skills and gates permitted broken semantics. A gap remains open until distill binds it to a primitive/gate upgrade verified across three distinct contexts.

## **2.3 Four-Vector Pareto Progress Ratchet**

Progress requires Pareto improvement across four tracked dimensions in evals/ and .receipt.json:

1. **First-Pass Invariant Satisfaction (k = 0):** Satisfying domain, security, and performance gates on attempt zero prior to gate error feedback.
2. **Cross-Domain Transfer Score:** First-pass k = 0 improvement on held-out repositories and frameworks sharing the target primitive.
3. **Collateral Entropy (ΔDebt):** Ensuring hotspot complexity, clone density, hot-path allocations, and cross-module connascence do not degrade elsewhere in the repo. Skill edits that raise immediate pass rates while increasing collateral entropy are rejected.
4. **Compression Ratio (Information Density):** Monotonically increasing First-Pass Lift / Active Prompt Tokens as prose rules graduate into JIT cards and Rust gates.

## **2.4 Falsifiable Distillation Contracts (`validate-pack --empirical`)**

No clause enters Ring 0 or Ring 1 without a **Witness Failure**: at least one reproducible evals/ seed where the baseline agent fails without the clause and passes first-pass (k = 0) with it, plus positive or neutral transfer on underlying sub-skill tasks.

## **2.5 The Three-Layer Capability Pyramid**

| **Layer** | **Count Ceiling** | **Artifact Location** | **Empirical Progress Oracle** |
| :-: | :-: | :-: | :-: |
| 1. Latent Primitives Graph | ~225 fixed nodes across 26 hex-addressed u16 families (0x01..0x1A in templates/primitives.json v1.4) paired with 12 Composite Specialization Pillars (templates/specializations.json v1.2) | templates/primitives.json | Cross-Domain Transfer Lift across distinct stacks in evals/ |
| 2. Active Basis Packs & JIT Cards | ~45–60 packs (≤ 2 JIT cards/turn) | .agents/ & interlinked-jit | First-Pass (k = 0) Gate Pass Rate per Token (Token Shapley ROI) |
| 3. Compiled Subconscious Oracles | Unlimited (10³–10⁵ checks, 0 tokens) | crates/interlinked-gates | Escaped Defect, Surviving Mutant, and Git Revert rates trending downward |

# **3. Retroactive Catalog Backfill (Auditing Existing Skills Without Full Re-Scraping)**

Existing skills do not require manual re-scraping of raw external web sources from scratch. Instead, migration runs in two passes:

  - **Pass 1 — Automated Local Backfill (Minutes):** Scans existing templates/ and .agents/ (SKILL.md, rules/\*.md, pack.json, Rust gates), projects every clause onto primitives.json, collapses cross-pack duplicates, and flags deterministic prose rules ready for Stage-C Rust gate graduation.
  - **Pass 2 — Targeted Gap Re-Ingestion (~10–20% of Nodes):** Only primitive nodes exhibiting thin invariant coverage, orphaned DAG prerequisites, or missing witness evals receive targeted deep-research synthesis.

## **3.1 Twenty-Six Master Latent Primitive Families (Six Super-Tiers, Hex 0x01..0x1A)**

Capabilities across software engineering, orbiting product/legal/creative crafts, and human psychophysics compile into 26 orthogonal hex-addressed families (0x01..0x1A, ~225 total nodes) mapped into a 256-bit PrimitiveSet([u64; 4]) bitmask (leaving ~31 spare bit slots for future expansion) and partitioned by enforcement modality (hard_gate, jit_card, diverge_scaffold, or eval_rubric) so creative exploration is supported without weakening deterministic safety.

### **Super-Tier I — Computational & Systems Physics (Families 0x01–0x08)**

| **Primitive Family** | **Representative Latent Nodes** | **Subtle Blind Spot Caught by Backfill** | **Target Enforcement Modality** |
| :-: | :-: | :-: | :-: |
| 0x01 State & Causality | monotonicity-calm, fencing-tokens, hlc-causal-ordering, idempotency-convergence, single-writer-authority, i-confluence-coordination-avoidance, relaxed-memory-acquire-release, fsync-directory-crash-atomicity | Idempotency keys checked on retries while cyclic bi-directional webhook echo loops or wall-clock skew go unguarded | hard_gate + replay property test + AST ban on wall-clock causal ordering |
| 0x02 Boundaries & Trust | parse-dont-validate, tenant-principal-binding, capability-expiry, cross-world-origin-auth, secret-zeroization, langsec-full-grammar-recognition, parser-differential-canonicalization | Endpoint checks auth while memoization cache keys or async job payloads omit tenant_id scope | hard_gate + cross-tenant negative fixture + AST/SQL RLS force check |
| 0x03 Morphisms & Compatibility | observational-bisimulation, n-minus-1-wire-compat, expand-contract-phasing, seam-isolation, egraph-nondestructive-equivalence, red-green-incremental-cst | Non-null column addition or enum variant rename deployed before N-1 readers drain | hard_gate + Schema/ABI diff check + RefactorPure SHA-256 test assertion lock |
| 0x04 Resource & Queuing Physics | amortized-complexity-ceiling, kingman-utilization-knee, backpressure-load-shed, zero-alloc-hotpath, cache-line-sympathy, rum-access-overhead-triangle, roofline-operational-intensity, wcoj-agm-hypergraph-bound | Unbounded async channel or retry storm collapsing above utilization knee (ρ > 0.85) | hard_gate + scaling ratio assertion (N = 10^2..10^4) + bounded constructor lint |
| 0x05 Representation Exactness | fixed-scale-monetary, uax29-grapheme-boundaries, unicode-canonical-nfc, dimensional-unit-newtypes, ieee754-conditioning, learning-augmented-consistency-robustness | Raw byte string slicing breaking UTF-8/ZWJ graphemes or auth identifiers skipping NFC normalization | hard_gate + newtype boundary checks + adversarial Unicode/float corpus |
| 0x06 Epistemic & Framing | xy-premise-falsification, type1-door-escalation, evpi-uncertainty-spiking, goodhart-paired-guardrails, underapproximate-incorrectness-witness, higher-order-contract-blame-polarity | Agent scaffolds 600 LOC of boilerplate before spiking the single high-variance external constraint | jit_card + Ring-0 challenge-and-frame & spike-uncertainty pre-code lease |
| 0x07 Fault & Convergence Control | kalman-doom-loop-reset, bayesian-fault-bisection, blast-radius-feature-seam, tombstone-negative-memory, zeller-ddmin-fault-minimization | Patching symptoms across 4+ edits without bisecting falsified root hypotheses | hard_gate + PostToolUse 3-strike lock + TOMBSTONES.md / Cortex shadow lookup |
| 0x08 Multi-Agent & Change Algebra | usl-coherency-gating, frozen-interface-contracts, orthogonal-commit-stacking, hotspot-churn-roi, structured-concurrency-nursery-lifetime | Bundling mechanical symbol renames with behavioral logic edits or sharding tightly coupled modules | hard_gate + diff-morphism gate + Gunther USL β ≤ 0.22 shard cutoff |

### **Super-Tier II — Orbiting Product, Socio-Technical & Creative Disciplines (Families 0x09–0x0E)**

| **Primitive Family** | **Representative Latent Nodes** | **Subtle Blind Spot Caught by Backfill** | **Target Enforcement Modality** |
| :-: | :-: | :-: | :-: |
| 0x09 Design & Visual Perception | visual-hierarchy-f-pattern, cognitive-load-budget, affordance-signifier-parity, five-ui-states, wcag-assistive-parity | Shipping only the happy-path view while omitting empty/loading/error/partial/offline states or keyboard focus parity | hard_gate + jit_card (ui-audit state completeness & contrast checks) |
| 0x0A Learning & Pedagogy | zone-of-proximal-scaffolding, retrieval-practice-spacing, worked-example-fading, mental-model-first-projection, diataxis-lane-separation | Blending dense API reference tables into beginner tutorials or giving full spoilers in interactive learning flows | jit_card + eval_rubric (Diátaxis lane audit & progressive hint checks) |
| 0x0B Management, Strategy & Socio-Tech | conway-inverse-alignment, critical-path-variance-spiking, debt-interest-accounting, blameless-coe-synthesis, bus-factor-knowledge-codification | Polishing low-churn glue code ahead of unspiked critical-path dependencies or leaving untracked TODO debt without payoff triggers | jit_card + assurance-ledger interest trigger gate |
| 0x0C Legal, IP & Compliance | ip-chain-of-title-assignment, ai-authorship-provenance, copyleft-license-contagion, dark-pattern-monetization-guard, age-and-pii-minimization | Mixing incompatible SPDX/copyleft dependencies, leaking AI Co-Authored-By trailers against repo policy, or shipping unconsented PII collection | hard_gate (SPDX dependency scan, trailer policy gate, 4-cell PII/Store/IP matrix) |
| 0x0D Game Development & Interactive Feel | fixed-timestep-sim-decoupling, input-buffering-coyote-time, spatial-affordance-readability, juice-feedback-latency, deterministic-replay-lockstep | Coupling physics simulation to variable frame delta (dt), dropping jump inputs 1 frame before landing, or muddying combat figure-ground contrast | hard_gate (deterministic seed replay check) + jit_card (game-loop / frame-audit) |
| 0x0E Creativity & Abstract Thinking | first-principles-constraint-inversion, cross-domain-isomorphism, bisociative-concept-blending, divergent-option-widening, morphological-box-exploration | Premature LLM mean-mode collapse onto cliché architectures or mechanics without exploring orthogonal design spaces | diverge_scaffold (Simplex Cortex Diverge Lease requiring ≥ 3 structurally distinct candidates before converging) |

### **Super-Tier III — Human Psychophysics & Multisensory Engineering (Families 0x0F–0x13)**

| **Primitive Family** | **Representative Latent Nodes** | **Subtle Blind Spot Caught by Backfill** | **Target Enforcement Modality** |
| :-: | :-: | :-: | :-: |
| 0x0F Quantitative HCI & Sensorimotor Physics | fitts-target-ergonomics, hick-choice-entropy-cap, klm-interaction-step-budget, doherty-causal-immediacy, spatial-muscle-memory-stability, stdout-stderr-tty-purity | Undersized unpinned hit targets, mid-gesture layout shift (CLS), modal confirmation mazes, or dynamic menu reordering breaking motor memory | hard_gate (DOM/view hit-area & CLS bounds) + eval_rubric (KLM step budget) |
| 0x10 Cognitive & Perceptual Psychology | working-memory-chunk-ceiling, weber-fechner-perceptual-scaling, preattentive-salience-budget, peak-end-asymmetric-closure, change-blindness-motion-continuity | Linear gain/brightness/tension sliders that feel abrupt to human logarithmic perception, concurrent toast storms, or unchunked 15-option cold starts | hard_gate (AST check flagging raw linear gain sliders) + jit_card |
| 0x11 Reward Systems & Ethical Behavioral Design | reward-prediction-error-pacing, sdt-autonomy-competence-loop, goal-gradient-proximity, overjustification-crowding-guard, forgiving-streak-grace-state | Coercive Skinner-box variable-ratio dark patterns or punitive streak resets crowding out Self-Determination Theory competence & autonomy | jit_card + eval_rubric paired with dark-pattern-monetization-guard |
| 0x12 Audio Engineering & Psychoacoustics | realtime-audio-callback-purity, bs1770-lufs-true-peak-headroom, parameter-ramp-declicking, polyphonic-masking-voice-budget, micro-pitch-gain-humanization | Heap allocations, Mutex::lock, or I/O inside real-time audio callbacks; 0 dBFS sample-peak normalization clipping inter-sample DAC peaks (> -1 dBTP); un-ramped gain clicks | hard_gate (AST ban on alloc/lock/syscall in audio threads; ITU-R BS.1770-5 LUFS & True Peak vectors) |
| 0x13 Haptics & Multisensory Synchrony | lra-transient-duration-envelope, erm-hardware-fallback-degradation, cross-modal-temporal-binding, actuator-prewarm-readiness, tactile-silence-rhythm-contrast | Triggering haptics inside reactive UI render loops, > 20 ms single impulses turning crisp LRA clicks into buzzy vibrations, un-prewarmed audio-haptic desync, or ignoring OS accessibility toggles | hard_gate (render-loop haptic ban, <= 20 ms transient check, OS preference guard) + jit_card |

### **Super-Tier IV — Media/IR/Accelerators, Cyber-Physical/Energy & Ledger/Statistical Physics (Families 0x14–0x16)**

| **Hex & Primitive Family** | **Representative Latent Nodes** | **Subtle Blind Spot Caught by Backfill** | **Target Enforcement Modality** |
| :-: | :-: | :-: | :-: |
| 0x14 Media, IR & Accelerator Kernels | premultiplied-linear-color-pipeline, av-pts-dts-clock-sync, jitter-buffer-plc-bounds, hybrid-rrf-filtered-recall, warp-coalescing-quantization-guard, cdc-metastability-sync | Straight-alpha haloing or sRGB/HDR curve mismatches; audio/video PTS lip-sync drift; HNSW filtered-vector recall collapse; GPU warp divergence or RTL clock-domain crossing metastability | hard_gate (shader/RTL/container checks) + jit_card (JIT:MEDIA-IR) |
| 0x15 Cyber-Physical & Energy Physics | pid-anti-windup-clamp, kalman-innovation-outlier-gate, kinematic-singularity-envelope, estop-heartbeat-failsafe, timer-coalescing-radio-tail-guard, dvfs-thermal-headroom | Unclamped PID integral windup; sensor-spike state corruption; missing hardware E-Stop/dead-man heartbeat; 16 ms idle polling loops draining battery/radio tail states or tripping SoC thermal DVFS cliffs | hard_gate (idle-poll & watchdog checks) + jit_card (JIT:CONTROL-PWR) |
| 0x16 Ledger, Economic & Causal Statistics | double-entry-zero-sum-conservation, two-phase-hold-capture-lineage, penny-remainder-allocation, srm-chisquare-pregate, sequential-msprt-peeking-guard, temporal-split-leakage-ban | In-place balance mutation without zero-sum double-entry journal postings; lost penny remainders across split items; reading A/B lift without Sample Ratio Mismatch checks or sequential peeking bounds; train/test temporal leakage | hard_gate (ledger conservation & split-leakage assertions) + jit_card (JIT:LEDGER-STATS) |

### **Super-Tier V — PL Theory, Type Algebra & Software Construction Roots (Families 0x17–0x18)**

| **Hex & Primitive Family** | **Representative Latent Nodes** | **The Deep CS "Why" & Subtle Blind Spot Caught** | **Target Enforcement Modality** |
| :-: | :-: | :-: | :-: |
| 0x17 PL Theory, Type Algebra & Semantics | adt-cardinality-minimization, parametricity-and-variance, linear-affine-ownership, effect-purity-isolation, totality-exhaustive-match, thompson-linear-automata, modal-locality-uniqueness-axes, type-derivative-zipper-contexts, algebraic-effect-handler-decoupling | Tight Sum (A + B) and Product (A × B) types shrink state cardinality to valid inhabitants so illegal states cannot compile; catches correlated boolean/nullable state tuples, partial functions, and backtracking O(2^N) ReDoS regexes | hard_gate (non-exhaustive match, boolean-trap & backtracking-regex checks) + jit_card (JIT:TYPE-ALGEBRA) |
| 0x18 Abstraction, Encapsulation & Naming Theory | ousterhout-deep-module-ratio, parnas-volatility-secret-hiding, connascence-rank-demotion, aha-knowledge-dry-separation, scope-proportional-naming-entropy, locality-of-behavior-cohesion, separation-logic-frame-isolation, wysiwid-concept-sync-decoupling | Modularity pays cognitive/token rent only when Interface Complexity << Hidden Volatility & Mechanics; catches shallow pass-through wrappers, getter/setter invariant leaks, premature flag-coupled DRY helpers, and non-grep-able names | hard_gate (positional-arg ceilings, shallow-wrapper & connascence ratchets) + jit_card (JIT:CRAFT-CLEAN) |

### **Super-Tier VI — Quantum-Safe Cryptography, Network Soundness & Compositional Security (Families 0x19–0x1A)**

| **Hex & Primitive Family** | **Representative Latent Nodes** | **Subtle Security & Quantum Blind Spot Caught** | **Target Enforcement Modality** |
| :-: | :-: | :-: | :-: |
| 0x19 Cryptographic Assurance & Post-Quantum Safety | pqc-hybrid-kem-combiner, fips203-implicit-rejection-preservation, ml-dsa-hedged-domain-separation, constant-time-secret-independence, dmp-pointer-secret-blinding, aead-nonce-misuse-resistance, grover-256bit-symmetric-floor, crypto-agility-cbom-inventory, merkle-cert-size-amortization, verified-crypto-primitive-delegation | Quantum-vulnerable classical-only RSA/ECDH/ECDSA or incompatible draft Kyber (0x6399); breaking ML-KEM implicit rejection with error branches; KyberSlash/ q secret division; Apple/ARM DMP (GoFetch) secret-pointer co-location; or un-bound hybrid KEM combiners | hard_gate (live PreToolUse AST ban on classical-only public-key, draft Kyber, secret division, <256-bit HNDL keys, & software stateful LMS/XMSS) + jit_card (JIT:PQC-CRYPTO) |
| 0x1A Network Protocol Soundness & Compositional Security | sans-io-bounded-state-automaton, quic-udp-3x-anti-amplification, pqc-mtu-fragmentation-budget, tls-0rtt-replay-idempotency-fence, ifc-taint-noninterference-lattice, capability-pinned-toctou-immunity, uniform-error-oracle-masking, cross-section-parser-canonical-parity, cancel-safe-async-frame-boundary, biabductive-relational-contract-check | Two individually clean modules combining into DNS-rebinding/symlink TOCTOU, auth-proxy vs. router parser differentials, padding/auth HTTP error-code timing oracles, tokio::select! frame-drop corruption, or multi-KB PQ cert/cookie amplification deadlocks | hard_gate (PreToolUse taint/capability checks + mandatory PostSection 6-axis SectionScrutiny across Stria call/connascence cones) + jit_card (JIT:COMPOSITIONAL-SEC) |

## **3.2 Diverge -> Converge Simplex Cortex Lease & `primitives.json` v1.4 Schema**

To foster out-of-the-box synthesis without compromising mechanical reliability, SessionTypestate adds a two-phase creative transition:

  - **Phase A — Diverge Lease (`mode = "explore"`):** Temporarily suspends restrictive convergence gates (RefactorPure, strict LOC ceilings) while injecting Family-14 creative scaffolds (constraint-inversion, cross-domain-isomorphism, and low-co-occurrence bisociative-concept-blending node pairs sampled from primitives.json). Bandit reward r_t tracks **retained structural novelty** (whether a non-default candidate is chosen and survives subsequent commits).
  - **Phase B — Converge Lease (`mode = "verify"`):** Once an architectural or creative candidate is selected, transitions cleanly into AwaitingRed / RefactorPure / hard_gate verification so the novel design is built with deterministic rigor.

```json
{"schemaVersion": "1.4.0", "primitives": {"realtime-audio-callback-purity": {"code": "0x1200", "bitIndex": 128, "family": "audio-engineering-and-psychoacoustics", "modality": "hard_gate", "prereqs": ["zero-alloc-hotpath", "ieee754-conditioning"], "invariant": "Audio render and DSP callbacks execute in bounded deterministic O(buffer_frames) time with zero heap allocations, zero blocking locks/syscalls, FTZ/DAZ subnormal protection, and 5-20ms smoothed parameter ramps.", "subtleFailureModes": ["Mutex lock, heap allocation, or logging inside AudioWorklet/cpal render thread causing priority-inversion buffer underruns", "Instantaneous gain/cutoff step producing zipper clicks instead of smoothed parameter interpolation", "Raw 0 dBFS sample-peak normalization causing > -1.0 dBTP inter-sample DAC clipping without ITU-R BS.1770-5 K-weighted gating"], "surfaceBindings": ["domains/numerical-and-dsp", "domains/game-engineering", "domains/systems-and-hardware"], "jitTriggerId": "JIT:AUDIO-RT-DSP", "compiledGateIds": ["gate.audio.callback_no_alloc_or_lock", "gate.audio.bs1770_true_peak"], "witnessEvals": {"anchorTask": "evals/audio/lockfree_synth_parameter_ramp", "transferTasks": ["evals/web/audioworklet_meter_lufs", "evals/game/polyphonic_sfx_voice_stealing"]}}, "bisociative-concept-blending": {"code": "0x0E02", "bitIndex": 100, "family": "creativity-and-abstraction", "modality": "diverge_scaffold", "prereqs": ["first-principles-constraint-inversion"], "invariant": "During Diverge Lease ideation, synthesize at least three structurally distinct candidates—including one mapping an invariant from an orthogonal primitive family—before locking a Converge Lease.", "subtleFailureModes": ["Premature mean-mode collapse onto the highest-probability boilerplate pattern", "Decorative metaphor borrowing without mapping underlying conservation laws"], "surfaceBindings": ["core/challenge-and-frame", "domains/game-engineering", "domains/ui-engineering"], "jitTriggerId": "JIT:DIVERGE-BLEND", "compiledGateIds": [], "witnessEvals": {"anchorTask": "evals/creative/novel_vcs_mental_model", "transferTasks": ["evals/game/novel_core_loop_constraint"]}}, "double-entry-zero-sum-conservation": {"code": "0x1600", "bitIndex": 155, "family": "ledger-economic-and-causal-stats", "modality": "hard_gate", "prereqs": ["fixed-scale-monetary", "single-writer-authority"], "invariant": "Every balance-affecting business event is represented as an immutable append-only set of journal postings where debits minus credits strictly equals zero; in-place balance updates without journal lineage are forbidden.", "subtleFailureModes": ["Mutating an account balance directly in the database without corresponding journal postings", "Rounding fractional allocations independently across lines such that sum of debits differs from sum of credits"], "surfaceBindings": ["domains/ledger-and-financial-systems", "domains/data-and-storage"], "jitTriggerId": "JIT:LEDGER-STATS", "compiledGateIds": ["gate.ledger.zero_sum_conservation"], "witnessEvals": {"anchorTask": "evals/financial/journal_split_posting", "transferTasks": ["evals/data/multi_currency_reconciliation"]}}, "pqc-hybrid-kem-combiner": {"code": "0x1900", "bitIndex": 205, "family": "cryptographic-assurance-and-post-quantum-safety", "modality": "hard_gate", "prereqs": ["constant-time-secret-independence", "verified-crypto-primitive-delegation"], "invariant": "Public-key key establishment must combine ML-KEM-768/1024 with X25519 using a PRF dual-PRF combiner (e.g., HKDF-Extract over both shared secrets and public keys), preserving FIPS 203 implicit rejection and banning classical-only key exchange.", "subtleFailureModes": ["Directly exposing an error status upon decapsulation failure rather than returning a pseudorandom key derived from cipher/implicit seed", "Combining secrets via simple XOR instead of dual-PRF binding"], "surfaceBindings": ["domains/crypto-and-protocols", "domains/networking-and-transport"], "jitTriggerId": "JIT:PQC-CRYPTO", "compiledGateIds": ["gate.crypto.pqc_hybrid_kem", "gate.crypto.fips203_implicit_rejection"], "witnessEvals": {"anchorTask": "evals/crypto/hybrid_mlkem_x25519_handshake", "transferTasks": ["evals/network/tls_pqc_cipher_negotiation"]}}, "biabductive-relational-contract-check": {"code": "0x1A09", "bitIndex": 224, "family": "network-protocol-soundness-and-compositional-security", "modality": "hard_gate", "prereqs": ["ifc-taint-noninterference-lattice", "capability-pinned-toctou-immunity"], "invariant": "Cross-module call and dataflow boundaries must satisfy bi-abductive relational security contracts: caller tainted outputs must match callee sanitization preconditions, parser grammars must match canonical encodings, and async call sites must verify frame cancel-safety.", "subtleFailureModes": ["Sanitizing input against SQL injection while passing un-escaped data into an internal command builder across a module boundary", "Calling an async socket read across an un-cancellable select arm resulting in half-drained protocol frames"], "surfaceBindings": ["domains/security-threat-modeling", "domains/api-design", "domains/networking-and-transport"], "jitTriggerId": "JIT:COMPOSITIONAL-SEC", "compiledGateIds": ["gate.compositional_sec.relational_contract", "gate.compositional_sec.cancel_safe_boundary"], "witnessEvals": {"anchorTask": "evals/security/cross_module_taint_composition", "transferTasks": ["evals/network/async_cancel_safe_framing"]}}}
```

# **4. Learned Coordinator vs. Zero-Dep Core: The Three-Layer Simplex Cortex**

Bundling mandatory multi-gigabyte LLM weights directly inside core interlinked creates three hazards:

1. **Capability Inversion:** A 1B–3B local model rewriting architectural specs or micromanaging code generation caps a frontier model's reasoning ceiling. The coordinator must **route, budget, gate, and select topology/primitives**—never author plans or code on the frontier model's behalf.
2. **Portability & Latency Regression:** Mandatory GPU/CPU model runtimes break sub-millisecond PreToolUse hooks, airgapped zero-dep Rust installation, and IDE hosts (Claude Code, Cursor, Zed) that already own the outer conversation loop.
3. **Catastrophic Forgetting:** Naive online weight updates after noisy sessions memorize transient hacks that may be reverted days later.

## **4.1 Sha's Simplex Cortex Architecture**

| **Layer** | **Footprint & Packaging** | **Control Scope** | **Continuous Learning Mechanism** |
| :-: | :-: | :-: | :-: |
| 1. In-Binary Online Bandit Router (interlinked-core) | Built into zero-dep Rust binary (< 200 KB state, sub-ms CPU) | Ranks Top-2 JIT cards & Latent Primitives per PreToolUse turn; estimates P(k = 0 pass) | Hashed-feature **Contextual Bandit (LinUCB / Thompson Sampling)** updated in microseconds on PostToolUse / Stop |
| 2. Optional SLM Coordinator Sidecar (interlinked-brain) | Optional local plugin (0.6B–3B quantized GGUF/ONNX via CoordinatorProvider socket) | Drives interlinked orchestrate tier/topology arbitration, early doom-loop resets, & zero-API-cost background distill | Constrained JSON/enum action grammar; periodic **Null-Space Orthogonal LoRA** (CoDe-LoRA style) + DPO only on gate-verified, un-reverted episodes + canary replay check |
| 3. Deterministic Safety Envelope (policy, gates, sandbox) | Built into zero-dep Rust binary (hard invariants) | Unconditional veto over illegal state transitions (AwaitingGreen test locks, strict-no-net, USL β caps) | Graduates proven neural discoveries into zero-token deterministic Rust checks |

# **5. In-Repo Co-Evolution & Conflict-Free Distributed Learning**

To eliminate codebase amnesia across sessions and newly onboarded engineers without bloating .git/objects with binary neural checkpoints:

  - **Global Machine Layer (`~/.interlinked/models/`):** Optional frozen base SLM weights shared across all repos on a machine.
  - **Replicated Repo Cortex (`refs/notes/interlinked/peers/<peer-id>`):** Invisible per-writer Git notes refs inside .git/ syncing automatically via .git/config refspecs on git fetch / git push with zero working-tree noise and zero branch CI triggers.
  - **Materialized Local Speed Layer (`$GIT_COMMON_DIR/interlinked/cortex.bin`):** Memory-mapped binary index shared across all local git worktree checkouts for sub-millisecond agent, CLI, and editor queries.

## **5.1 Five Repo-Specific Dimensions Learned Over Time**

  - **Empirical Connascence Graph (~50–300 KB):** Directed co-change and revert-pair adjacency across files and symbols (for example, editing schema.rs warns that billing_dto.ts and seed.sql historically co-change).
  - **Per-Module Primitive Bandit (~80–200 KB):** Module-scoped weights identifying which Latent Primitives lift first-pass k = 0 gate pass rates in each subsystem.
  - **Symbol-Anchored Scar Tissue (~100–500 KB):** Append-only OR-Set binding dead-end tombstones to exact (SymbolID, ContractHash, BodyHash) tuples.
  - **Emergent Architecture & Performance Envelopes (~30–100 KB):** Layer DAG directionality and hot-path latency/allocation ratchets catching upward dependency leaks on their first commit.
  - **Repo Dialect & Internal Helper Sketch (~40–150 KB):** Points agents to canonical internal utilities to prevent duplicate helper clones.
  - **Relational Security Summary Table (~60–250 KB):** Bi-abductive per-symbol security contracts (taint level, canonical parser encoding, pinned capability preconditions, error-timing class, async cancel-safety, crypto domain label & CBOM OIDs) enabling < 2 ms compositional cross-section verification.

## **5.2 Commutative Monoid Math for Zero-Conflict Git Merging**

Linear contextual bandits derive weights θ = A⁻¹ · b exclusively from two sufficient statistics over feature vectors xₜ and first-pass rewards rₜ:

A = λI + ∑ (xₜ · xₜᵀ)  
b = ∑ (rₜ · xₜ)

Because matrix and vector addition form a commutative, associative abelian monoid:

A_merged = A₀ + ∑ ΔA_peer  
b_merged = b₀ + ∑ Δb_peer

Peers working offline on separate branches push independent (ΔA_peer, Δb_peer) deltas to refs/notes/interlinked/peers/<peer-id>. On git fetch, interlinked sums peer deltas locally into cortex.bin in milliseconds—achieving exact distributed online machine learning across humans, CI, and agents with zero central servers and zero merge conflicts.

## **5.3 Anti-Fossilization & Concept-Drift Guards**

  - **Structural Hash Anchoring:** Priors bind to Stria (SymbolID, ContractHash, BodyHash) rather than raw file paths; refactored or deleted symbols detach automatically from hot PreToolUse injection.
  - **Commit-Clock Exponential Forgetting (γ-Decay):** Applies exponential decay per clean module touch count (for example, γ = 0.98 per clean commit touching that module) rather than wall-clock days, preserving lessons in stable modules while shedding obsolete priors in refactored subsystems.

# **6. Hippocampal Mental Commit Replay (`interlinked cortex replay`)**

To defeat Day-1 Cold Start on mature repositories, the Cortex pre-trains itself by walking the commit DAG chronologically from root to HEAD directly out of .git/objects in memory—without checking out files, running compilers, or spending frontier LLM tokens.

## **6.1 Predictive-Coding Loop with Hindsight Oracle**

At each topological commit Cₜ, the replay engine:

1. **Observes Blind:** Extracts (ParentTree, Diff_t), changed SymbolIDs, ContractHash vs. BodyHash vs. TriviaLayout mutations, and interlinked-jit hazard tokens.
2. **Predicts:** Forecasts expected co-change twin files and primitive failure risk using weights at t - 1.
3. **Peeks Ahead (Hindsight Window C_{t+1..t+W}):** Uses future commits on the DAG as ground-truth supervision:
   - **Fault-Inducing Pairs (SZZ Symbol Attribution):** Follow-up fix:, hotfix:, or revert: commits restoring or patching SymbolIDs touched in Cₜ assign r = 0 to Cₜ's active hazard features.
   - **Forgotten Twin Follow-Ups:** Rapid same-author/branch follow-up edits touching a missing companion file strengthen directed connascence edges (file_A → file_B).
   - **Symbol Survival Half-Life:** Distinguishes durable canonical abstractions untouched across hundreds of commits from high-churn architectural hotspots.
   - **Trivia Filtering:** Formatting-only sweeps (TriviaLayout changes with invariant BodyHash) are skipped automatically.
4. **Updates & Verifies Prequential Lift:** Applies γ-decay, folds updates into (A, b) and the Connascence Graph, and logs **Prequential (Test-Then-Train) Accuracy** across commit history to verify mathematically that prediction accuracy improves from early commits to HEAD.

## **6.2 Two-Speed Replay & Three Anti-Hallucination Guardrails**

  - **Pass 1 — Fast Algebraic Stream (Pure Rust):** Streams tens of thousands of lexical symbol diffs in seconds on multi-core CPUs.
  - **Pass 2 — Selective Counterfactual Dreaming (`--dream`):** Isolates only the top 25–50 highest-regret (Broken Commit → Hotfix/Revert) pairs touching symbols still alive at HEAD for compact 1–2 line Shadow Capsule synthesis.
  - **Guardrails:**
    1. Hyperbolic Newman mega-commit damping (weight ∝ 1 / (N_files - 1) with ~30-file cap for squashed sweeps).
    2. Strict forward-time causal masking (no leakage past commit Cₜ during prediction step).
    3. HEAD symbol-liveness intersection before writing cortex.bin.

# **7. Unified Synthesis: Merging Everything Into Interlinked's Runtime**

All subsystems converge into a single pure-Rust workspace architecture (crates/interlinked-cortex added alongside core, policy, jit, gates, sandbox, mcp, cli, sharing Stria's zero-dep lexical SymbolID chunker):

  - **Day-0 / Day-1 Bootstrap (`interlinked init` + `interlinked cortex replay`):** Seeds .agents/, primitives.json (~225 fixed nodes across 26 hex-addressed u16 families (0x01..0x1A in templates/primitives.json v1.4) paired with 12 Composite Specialization Pillars (templates/specializations.json v1.2)), and hidden refs/notes/interlinked/\* refspecs, then replays .git/objects history in seconds to materialize a pre-trained $GIT_COMMON_DIR/interlinked/cortex.bin.
  - **Catalog & External Skill Ingestion (`interlinked quotient`):** Projects existing and incoming third-party skills onto primitives.json, graduates deterministic rules into interlinked-gates, and outputs targeted sub-skill gap reports.
  - **Live Turn Loop (`PreToolUse` → `Sandbox` → `PostToolUse` → `Stop`):** Horizon-1 live_sec_analyzer checks edits before writes land in PreToolUse, and Horizon-2 SectionScrutiny (compositional_sec) verifies 6-axis cross-module security composition before Stop.
    - PreToolUse blends semantic_scanner + cortex.bin (LinUCB primitive ranking + co-change twin alerts + symbol Shadow Capsules) within the strict Top-2 micro-card budget, while typestate enforces AwaitingRed / AwaitingGreen / RefactorPure locks.
    - PostToolUse & Stop record first-pass (k = 0) vs. multi-turn recovery triples per primitive ID into .git/interlinked/scratch.wal.
  - **Commit & Swarm Sync (`post-commit` / `git fetch`):** Seals gate-verified (ΔA, Δb) bandit deltas, connascence edges, and tombstones into refs/notes/interlinked/peers/<peer-id> and incrementally refreshes cortex.bin.
  - **Optional Outer-Loop Orchestration (`interlinked orchestrate` + `interlinked-brain`):** Uses USL β-conductance gating, Stria symbol-level leases / CoW layers, and optional local SLM action-grammar routing to coordinate frontier models safely.

# **8. Editor Strategy: Should Interlinked Become Its Own Code Editor?**

## **8.1 Why Building a Full Daily-Driver Text Buffer IDE Is a Tarpit**

Building a full replacement for Zed, VS Code, Cursor, Neovim, or JetBrains requires years of orthogonal UI engineering—HarfBuzz text shaping, GPU glyph atlases, IME/accessibility support, Vim/Emacs modal emulation, debugger DAP adapters, and extension marketplace parity. More importantly, interlinked's core moat is universal control-plane agnosticism across 9+ agent runtimes and editors. Forcing teams to abandon their muscle-memory editor shrinks adoption.

## **8.2 The 2026 Protocol Convergence: LSP + MCP + ACP Spine**

Across the late-2026 ecosystem, editor-agent architecture has split cleanly across three open JSON-RPC stdio standards:

  - **LSP (Language Server Protocol):** Editor ↔ Code intelligence (hover cards, diagnostics, CodeLens, inline gutter warnings).
  - **MCP (Model Context Protocol):** Agent ↔ Tools & Repo Cortex (interlinked mcp).
  - **ACP (Agent Client Protocol):** Launched by Zed and adopted across JetBrains, Neovim, Emacs, Gemini CLI, Copilot CLI, and 50+ agents. Governs Editor UI ↔ Coding Agent subprocess (session/prompt, streaming diffs, session/request_permission). Notably, ACP explicitly treats permissions cooperatively and delegates sandboxing and multi-agent durability outside the protocol.

## **8.3 Recommended Dual-Surface Strategy: "Protocol Spine Everywhere + Mission-Control Workbench"**

  - **Surface 1 — Embedded Inside Every Existing Editor (`interlinked lsp` + `interlinked acp-proxy` + `interlinked mcp`):**
    - **Zero-Dep `interlinked lsp` Mode:** Any editor (VS Code, Zed, Neovim, Cursor, Helix, JetBrains) attaches interlinked lsp alongside rust-analyzer or tsserver. Reading $GIT_COMMON_DIR/interlinked/cortex.bin in < 1 ms, it renders inline diagnostics for forgotten co-change twin files, hover cards showing symbol Shadow Capsules / SZZ revert history, hotspot heat scores, and active multi-agent symbol leases directly inside the developer's favorite editor.
    - **Deterministic `interlinked acp-proxy` Interceptor:** Wraps any ACP-compatible coding agent subprocess between the editor and the agent—injecting Simplex Cortex primitive routing, enforcing OS strict-no-net sandboxing, and gating RefactorPure / AwaitingGreen typestate transitions mechanically even when ACP itself is merely cooperative.
  - **Surface 2 — Purpose-Built "Agent & Striation Mission Control" (`interlinked ui` / `interlinked tui`):**
    - Traditional file-tree editors are built for *one human typing characters into one branch buffer at a time*. They are structurally poor at visualizing **5 parallel agent worktrees/striations, live Stria Layer Mixing (toggling/soloing semantic feature stacks), USL coupling graphs, Primitive DAG coverage heatmaps, and stacked bisimulation diff verification**.
    - Evolving interlinked ui (local native WebView/browser app or GPU TUI) into an **Architectural Cockpit & Striation Mixer** complements rather than competes with Zed/Neovim/VS Code: developers type prose/code in their preferred editor (augmented by interlinked lsp), and open the Interlinked Workbench to orchestrate parallel frontier agents, mix/unbraid Stria layers, audit Cortex learning curves, and approve proof-carrying stacked PRs.

# **9. Refined Pure-Rust v22 Specification & Phased Implementation Plan**

## **9.1 Live Repository Alignment & Non-Negotiable Build Constraints (v21.1.0 Baseline)**

Every v22 module is engineered directly against the live SamKeightley/interlinked pure-Rust workspace constraints:

  - **100% Pure-Rust Zero-Python Gate:** .github/workflows/validate.yml rejects tracked \*.py files. Accordingly, the skill quotient compiler, retroactive catalog auditor, LinUCB bandit, commit replay engine, LSP server, and ACP proxy ship strictly as native Rust 2024 crates and interlinked CLI subcommands (zero external crates, zero Python scripts).
  - **Workspace Lint & Complexity Envelope:** Every new logic crate inherits `[lints] workspace = true` (edition = "2024", style_edition = "2024", unsafe_code = "forbid", unwrap_used = "deny", expect_used = "deny", panic = "deny", todo = "deny", dbg_macro = "deny", redundant_clone = "deny", cognitive_complexity <= 20 in clippy.toml, <= 100 columns in rustfmt.toml, and < 1,800 lines per .rs file).
  - **Lockfile & CLI Schema Discipline:** Cargo.toml and Cargo.lock (v4, publish = false, Apache-2.0) remain strictly synchronized in alphabetical order for cargo run --locked -p interlinked-cli -- validate-kit --target ., and all new CLI verbs register in crates/interlinked-cli/src/commands/mod.rs and COMMAND_SPECS (schema.rs).
  - **Direct Symbiosis with `stria-*` Crates:** crates/interlinked-cortex links directly against stria-cas, stria-syntax (SymbolNode, $SELF-normalized ContractHash/BodyHash, TriviaLayout), stria-graph (Shadow Capsules), and stria-git (pure-Rust RFC 1951 deflate/packfile .git/objects reader and refs/notes/\* plumbing).

## **9.2 New Crate Topology: `crates/interlinked-cortex`**

Each module is kept focused (300–600 LOC, functions under cognitive complexity 20):

  - src/lib.rs: Public API surface, error types (Result<T, CortexError>, zero unwrap/expect), and versioned magic header constants.
  - src/primitives_dag.rs: Zero-dep JSON parser/validator for templates/primitives.json (v1.4, 26 families (0x01..0x1A), PrimitiveCode(u16) and PrimitiveSet([u64; 4]) bitmask algebra), prerequisite topological sort, and cycle/orphan validation.
  - src/specializations.rs: Zero-dep loader, bitmask composer, and anti-dogma boundary validator for templates/specializations.json (v1.2, 12 pillars with theoreticalBasis), mapping composite CS/SE crafts onto their underlying PrimitiveSet([u64; 4]) bitmasks.
  - src/live_sec_analyzer.rs: Horizon-1 keystroke/PreToolUse taint, constant-time/DMP, and PQC AST analyzer enforcing instant gate checks on incoming changes.
  - src/compositional_sec.rs: Horizon-2 RelationalSectionSummary 6-axis cross-section SectionScrutiny solver & CycloneDX interlinked cbom generator.
  - src/token_budget.rs: Deterministic zero-dep conservative subword BPE token estimator (estimate_bpe_tokens) enforcing all 5 context-disclosure tier ceilings (AGENTS.md <= 750 est. tokens, INDEX.md <= 110 chars/line, JIT <= 45 tokens × Top-2 cap, SKILL.md <= 120 lines / <= 600 est. tokens, Stage-C gates = 0 ambient tokens).
  - src/quotient.rs: Pure-Rust Ingestion Quotient Compiler & Retroactive Backfill scanner (interlinked quotient --audit | --ingest <path>), performing pre-training boilerplate scoring, cross-pack duplicate shingle clustering, Stage-C gate graduation detection, and Gap Ledger emission.
  - src/bandit.rs: Commutative hashed-feature Contextual Bandit (d = 32 fixed-point i64 / f64 sufficient statistics A and b, Cholesky/Gauss-Seidel A^(-1) b solver, γ-decay per module commit touch, and Diverge vs. Converge reward modes).
  - src/connascence.rs: Directed co-change adjacency graph with hyperbolic Newman mega-commit damping (1 / (N_files - 1), 30-file ceiling) and SymbolID survival half-life tracker.
  - src/replay.rs: In-memory topological .git/objects commit replay (interlinked cortex replay [--window 16] [--dream]), SZZ fix:/revert: hindsight attribution via stria-syntax, TriviaLayout sweep skipper, HEAD symbol-liveness filter, and Prequential Lift evaluator.
  - src/store.rs: Binary serializer/reader for $GIT_COMMON_DIR/interlinked/cortex.bin (ILCX magic + CRC32/SHA-256 footer) and conflict-free refs/notes/interlinked/peers/<peer-id> delta reader/writer.
  - src/coordinator.rs: Simplex Cortex CoordinatorProvider trait + Unix-socket / stdio JSON-RPC client for optional interlinked-brain sidecar with strict enum action-grammar validation and deterministic fallback to bandit.rs.

## **9.3 Binary & Protocol Specifications**

  - **cortex.bin Deterministic Layout:** Fixed 64-byte header (magic = b"ILCX", version = 1, head_oid, commit_epoch, section offsets) followed by 5 aligned tables: (1) PrimitiveBanditTable (per-module (A, b) matrices, where primitive references and prerequisite sets serialize compactly using PrimitiveCode(u16) and 32-byte PrimitiveSet([u64; 4]) bitmasks), (2) ConnascenceEdgeTable (sorted (src_path_hash, dst_path_hash, directed_weight_q16)), (3) SymbolShadowTable (sorted (SymbolID, ContractHash, BodyHash, tombstone_offset)), (4) RelationalSecurityTable (bi-abductive security summaries, taint contracts, parser signatures, and CBOM metadata), and (5) StringArena + trailing SHA-256 integrity digest. Sub-millisecond binary search without heap deserialization overhead.
  - **`interlinked lsp` (Zero-Dep JSON-RPC 2.0 over stdio):** Implements initialize, textDocument/didOpen, textDocument/didChange (running Horizon-1 live_sec_analyzer AST checks on keystroke/edit events), textDocument/didSave (running Horizon-2 SectionScrutiny cross-section compositional verification), textDocument/hover (renders SymbolID Shadow Capsules, SZZ fault history, hotspot score, and active latent primitives), and textDocument/publishDiagnostics (warns when an edited file omits a high-confidence co-change twin file or collides with an active peer symbol lease).
  - **`interlinked acp-proxy -- <agent-cmd>` (Line-Delimited JSON-RPC 2.0 over stdio):** Sits transparently between any ACP client editor (Zed, JetBrains, Neovim) and any ACP agent subprocess. Intercepts session/new (injects interlinked mcp server descriptor), session/prompt (prepends Top-2 Simplex Cortex JIT primitive micro-cards or active Diverge Lease scaffolds), session/request_permission (auto-vetoes AwaitingRed/AwaitingGreen/RefactorPure typestate violations), and wraps child agent execution inside interlinked-sandbox (strict-no-net when configured).

## **9.4 Seven-Phase Dependency-Ordered Implementation Plan**

| **Phase / PR** | **Scope & Target Paths** | **Key Deliverables** | **Deterministic Verification Gate (validate.yml Parity)** |
| :-: | :-: | :-: | :-: |
| PR-22.1: Latent Primitives DAG & Schema v1.4 | templates/primitives.json, templates/specializations.json, pack.schema.json, crates/interlinked-cortex/src/{primitives_dag.rs,specializations.rs} | Seed ~225-node 26-family u16 (0x01..0x1A) primitives.json v1.4; seed templates/specializations.json v1.2 (12 pillars with theoreticalBasis) & loader specializations.rs; wire zero-dep token_budget.rs subword BPE estimator; allow optional primitives array in pack.schema.json; wire validate-kit DAG cycle & reference check | cargo test --workspace + interlinked validate-kit --target . passes with zero schema or budget regressions |
| PR-22.2: Pure-Rust Quotient Compiler & Backfill | crates/interlinked-cortex/src/quotient.rs, crates/interlinked-cli/src/commands/quotient.rs | interlinked quotient --audit scans all existing templates/ packs, applies the 4 pack-boundary deduplication refinements, emits cross-pack duplicate clusters, Stage-C gate candidates, prioritized scaffolds for missing domain packs and missing stack packs, and under-covered primitive Gap Ledger; --ingest dissolves external SKILL.md files | Unit tests on synthetic bloated/duplicate skills + live --audit run across repo catalog exits 0 in < 50 ms |
| PR-22.3: Horizon-1 Live Security Analyzer & Quantum-Safe Gates | crates/interlinked-cortex/src/live_sec_analyzer.rs, crates/interlinked-gates/src/crypto_pqc.rs, crates/interlinked-jit/ | Horizon-1 keystroke/PreToolUse AST analyzer for Family 0x19: bans classical-only public-key algorithms, draft Kyber, secret division, <256-bit symmetric keys, and DMP pointer-secret hazards; enforces ML-KEM implicit rejection preservation; registers JIT:PQC-CRYPTO | cargo test -p interlinked-gates + adversarial AST fixtures for PQC, KyberSlash, and GoFetch DMP |
| PR-22.4: Horizon-2 Compositional Section Scrutiny & CBOM | crates/interlinked-cortex/src/compositional_sec.rs, crates/interlinked-cli/src/commands/cbom.rs | Horizon-2 6-axis SectionScrutiny solver for Family 0x1A: cross-section parser canonical parity, capability-pinned TOCTOU checks, uniform error masking, async frame cancel-safety, bi-abductive contract checking, and CycloneDX CBOM generation | Cross-module composition tests detecting split-parser differentials and TOCTOU in < 2 ms |
| PR-22.5: Multisensory, Psychophysical & Diverge Gates | crates/interlinked-gates/src/{audio_haptics.rs,diverge_lease.rs}, crates/interlinked-jit/ | Stage-C AST gates for real-time audio callback purity (no alloc/lock/syscall), <= 20 ms haptic impulse & render-loop bans, linear-slider perceptual warnings, and Diverge -> Converge session typestate lease | cargo clippy --workspace --all-targets -- -D warnings (cognitive_complexity <= 20) + adversarial fixture tests |
| PR-22.6: Commutative Bandit, Git-Notes Cortex & Commit Replay | crates/interlinked-cortex/src/{bandit.rs,connascence.rs,store.rs,replay.rs}, crates/stria-git/ | Commutative (ΔA, Δb) LinUCB router, 5-table cortex.bin layout with RelationalSecurityTable, refs/notes/interlinked/peers/\* sync, and in-memory topological DAG walker with SZZ attribution and Newman mega-commit damping | Bandit monoid commutativity property test + topological replay benchmark proving positive prequential lift |
| PR-22.7: Dual-Surface Editor Spine (lsp, acp-proxy, Workbench UI) | crates/interlinked-cli/src/commands/{lsp.rs,acp_proxy.rs,ui.rs}, crates/interlinked-cortex/src/coordinator.rs | Zero-dep interlinked lsp with Horizon-1 didChange and Horizon-2 didSave scrutiny, interlinked acp-proxy stdio interceptor, CoordinatorProvider sidecar socket trait, and Stria Layer Mixer + Primitive Heatmap view in interlinked ui | End-to-end stdio JSON-RPC framing tests for lsp and acp-proxy + full 3-OS workspace CI pass |

## **9.5 Interlinked Git Commit & Stacked PR Protocol (Wiki Pillar 06 + stacked-change-and-monorepo)**

Every commit inside PR-22.1 and PR-22.2 obeys Interlinked's native Git hygiene invariants:

  - **Atomic Conventional Commits (The "And" Test):** Imperative `<type>(<scope>): <concise summary>` (<= 72 chars, no trailing period) where each commit executes one cohesive morphism (Seam/Schema -> Core Engine -> CLI Callers -> Docs & Parity) without needing "and" to join unrelated edits, and compiles + passes cargo test --workspace independently.
  - **Zero AI Co-Authored-By: Trailers:** Strictly omitted in compliance with Wiki Pillar 06 copyright/DCO/Linux-kernel provenance rules (0x0Cai-authorship-provenance).
  - **Pure-Rust Zero-Python & Dogfood Scope Isolation:** Zero tracked \*.py files (validate.yml gate); zero edits to dogfooded root AGENTS.md or .agents/ inside engine/catalog PRs so interlinked guard and interlinked pr-check pass cleanly; same-PR docs/ living architecture parity (sync-docs).
  - **Reviewer-First Draft PR Structure:** Decomposed into two focused stacked branches (`feat/v22-1-latent-primitives-dag` -> `feat/v22-2-skill-quotient-compiler`), each accompanied by Reviewer Focus Areas, Morphism Type, Blast Radius, and Rollback Contract.
