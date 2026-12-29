# 00. The 12 First-Principles Laws

> The formal information-theoretic, type-theoretic, control-theoretic, and queueing laws governing `interlinked`—turning agent-assisted software engineering from ad-hoc prompting into a convergent engineering discipline.

← [Engineering Wiki Home](./Home.md) · Next: [01. Context Engineering & Hub-and-Spoke →](./01-context-engineering-and-hub-and-spoke.md)

---

## Law-to-Mechanism Matrix

| # | Formal Law / Theorem | Operational Mechanism | Primary Home |
| :-: | :--- | :--- | :--- |
| **1** | **Shannon Rate-Distortion & MDL** | Token-Rent Accounting (`.agents/fitness.json`) | `compound-and-prune`, `AGENTS.md` |
| **2** | **Ashby's Law of Requisite Variety** | Variety-Matched Oracles | `mutation-tdd`, `convergent-audit` |
| **3** | **Curry-Howard, Typestate & Capabilities** | Proof-Carrying Internal APIs | `engineering.md`, `threat-model` |
| **4** | **Rice's Theorem & Decidability Boundary** | Decidable-Subset Bias | `engineering.md` |
| **5** | **Relational Parametricity & Metamorphic Relations** | Metamorphic Oracles | `mutation-tdd`, `verification.md` |
| **6** | **Lehman's Second Law & Structural Entropy** | Subtractive Engineering Quotas | `engineering.md`, `plan-and-verify` |
| **7** | **Kalman Observability/Controllability & Nyquist Delay** | Kalman-Closed Delivery Loops | `compound-and-prune`, `plan-and-verify` |
| **8** | **Amdahl's Law & Gunther's USL** | Zero-Crosstalk Decomposition | `spec-feature`, `plan-and-verify` |
| **9** | **Goldratt's ToC, Little's Law & Kingman's Curve** | Bottleneck-First Flow & Bounded Queues | `performance-audit`, `plan-and-verify` |
| **10** | **Promise Theory & Contracting Fixed-Points** | Idempotent Reconciliation | `engineering.md`, `threat-model` |
| **11** | **Parnas's Volatility Hiding & Conway's Law** | Volatility-Encapsulated Boundaries | `engineering.md`, `plan-and-verify` |
| **12** | **Bayesian Fault Localization & Shannon Info Gain** | Maximum-Entropy-Split Diagnostics | `systematic-debug`, `TOMBSTONES.md` |

---

## I. Information, Verification & Oracles

### 1. Shannon Rate-Distortion & Minimum Description Length (MDL) → Token-Rent Accounting
Every always-loaded instruction consumes finite attention bandwidth and increases distortion on unrelated tasks. By MDL, a rule justifies its token rent only when its defect reduction exceeds its context cost. Any prose rule violated twice (`Rule-Ignored` ×2) fails its rate-distortion budget and **must graduate mechanically** into `.agents/fitness.json`, a linter, or a compiler check—and be evicted from prose.

### 2. Ashby's Law of Requisite Variety → Variety-Matched Oracles
*Only variety can absorb variety.* A test suite with fewer distinct states than the system under test cannot guarantee correctness—mock-heavy example tests leave huge defect subspaces unobserved. Match oracle variety to risk tier: deterministic unit tests for Tier 1, property-based and mutation tests for Tier 2, and fuzzing, differential oracles, or seeded simulation for Tier 3.

### 5. Relational Parametricity & Metamorphic Relations → Metamorphic Oracles
When computing exact expected outputs for arbitrary inputs is intractable (the test oracle problem), verify algebraic relations preserved under input transformations—round-trip encoding, idempotence, commutativity, monotonicity, and differential equivalence against a simple reference model.

---

## II. Static Proofs, Decidability & Entropy

### 3. Curry-Howard Isomorphism, Typestate & Capabilities → Proof-Carrying Internal APIs
Types are propositions and inhabiting values are proofs. Encoding state-machine transitions as typestates and privileges as unforgeable **Capability Tokens** minted exclusively at auth/validation boundaries moves entire classes of security and lifecycle bugs from runtime checklists to compile-time impossibilities.

### 4. Rice's Theorem & Decidability Boundary → Decidable-Subset Bias
Rice's Theorem proves that all non-trivial semantic properties of arbitrary Turing-complete programs are undecidable. Rather than relying on heroic whole-program inference, constrain critical paths (auth, parsers, schedulers, consensus) to **decidable subsets**: bounded loops, exhaustive `match` branches, linear/acyclic dataflow, and non-backtracking grammars.

### 6. Lehman's Second Law & Structural Entropy → Subtractive Engineering Quotas
As an evolving system changes, its structural complexity increases unless explicit work is spent reducing it. Counter entropy on every change: prefer net-negative-LOC designs, track complexity/LOC deltas during planning, retire dead flags and obsolete adapters alongside features, and forbid silent lint suppressions.

---

## III. Control, Scalability & Flow

### 7. Kalman Observability/Controllability Duality & Nyquist Delay → Kalman-Closed Delivery Loops
A feedback loop stabilizes only when hidden state is observable and feedback arrives faster than half the disturbance period (Nyquist). Tight `Single -> Affected -> Full` verification, structured failure signals, and closed-loop defect-escape tagging (`Missing-Spec`, `Rule-Ignored`, `Missing-Fitness-Gate`, `Weak-Test-Oracle`, `Novel-Landmine`) keep both code and agent harness controllable.

### 8. Amdahl's Law & Gunther's Universal Scalability Law (USL) → Zero-Crosstalk Decomposition
Serial fractions cap parallel speedup (Amdahl), while cross-worker coherence overhead drives **retrograde scaling** (USL)—adding more agents or threads makes throughput *worse*. Partition multi-agent and multi-service work into disjoint ownership slices and runnable **Walking-Skeleton Vertical Slices** with zero shared write contention.

### 9. Goldratt's Theory of Constraints, Little's Law & Kingman's Curve → Bottleneck-First Flow & Bounded Queues
By Little's Law (`L = λW`), unbounded WIP inflates cycle time; by Kingman's Curve, queueing latency explodes hyperbolically as utilization approaches 100%. Cap concurrent tasks, enforce bounded queues with backpressure at every runtime seam, and optimize strictly at the measured bottleneck—never locally outside it.

---

## IV. Autonomy, Boundaries & Diagnostics

### 10. Promise Theory & Contracting Fixed-Point Operators → Idempotent Reconciliation
Autonomous agents and distributed services cannot force remote state—they publish voluntary promises and reconcile observed drift. Design migrations, sync loops, and tool workflows as **idempotent contracting operators** (`f(f(x)) = f(x)`) so retries, partial failures, and replays converge to the same fixed point safely.

### 11. Parnas's Volatility Hiding & Conway's Law → Volatility-Encapsulated Boundaries
Decompose modules around *design decisions likely to change* (vendors, schemas, wire formats), not chronological pipeline steps. Pair Anti-Corruption Layers with **Temporal Co-Change Radar** (`git log` history) to expose hidden logical coupling and align code boundaries with team and agent ownership.

### 12. Bayesian Fault Localization & Shannon Information Gain → Maximum-Entropy-Split Diagnostics
Linear guess-and-patch costs `O(n)` turns and risks cascading regressions. Each diagnostic probe must maximize Shannon information gain by bisecting the remaining causal space (~50/50 split): `git bisect` across time, seam binary search across call paths, and Zeller's `ddmin` across inputs—while `docs/decisions/TOMBSTONES.md` permanently prunes ruled-out branches across sessions.

---

> [!IMPORTANT]
> **Laws Reinforce Each Other:** Curry-Howard (Law 3) and Decidable Subsets (Law 4) shrink the reachable error space so Ashby-matched Oracles (Law 2) and Metamorphic checks (Law 5) cover more with less effort; Shannon/MDL (Law 1) graduates recurring lessons out of prose into Kalman-closed gates (Law 7), keeping the whole harness fast, minimal, and convergent. For the 16 formal complexity, information-theoretic, weak-memory (`LKMM`/Arm), IR `poison`/provenance, second-class view/effect (`Blood`), and sacred userspace ABI permanence theorems, see [`docs/frontier-theories.md`](../docs/frontier-theories.md).

← [Engineering Wiki Home](./Home.md) · Next: [01. Context Engineering & Hub-and-Spoke →](./01-context-engineering-and-hub-and-spoke.md)
