# 03. Convergent Assurance, Testing & Agentic Orchestration

> How to end the "Infinite Audit Paradox," prove tests have real teeth via mutation testing, and run the exact same scale-invariant engineering loop with 1 agent or N parallel worktrees.

← [02. Dual-Sympathy Code & Architecture](./02-dual-sympathy-and-software-architecture.md) · [Wiki Home](./Home.md) · Next: [04. Systems, Networking & Mechanical Sympathy →](./04-systems-networking-and-mechanical-sympathy.md)

---

![Scale-Invariant Execution & Convergent Assurance Loop](./assets/convergent-assurance-loop.svg)

## Killing the Infinite Audit Paradox (`convergent-audit`)

Asking an LLM to *"find all bugs and security flaws"* never converges: **teleological bias** makes returning zero findings feel like failing the prompt, causing later passes to invent theoretical risks or reverse earlier decisions.

This kit replaces open-ended audits with a **5-Pillar Bounded Assurance Contract**:

1. **Separate Audit Lanes:** Audit **Lane A (Security & Trust Boundaries — OWASP ASVS 5.0 / NIST SSDF / CWE Top 25)** and **Lane B (Reliability & Faults)** separately. Keep efficiency strictly in measure-first `performance-audit`.
2. **Deterministic Gate First:** Run strict builds, SAST (Semgrep/CodeQL/Clippy/Ruff `S`/ESLint), SCA (`cargo-audit`/`npm audit`/`pip-audit`/`govulncheck`), secret scans, sanitizers/Miri/`-race`, and PBT/fuzzers before semantic review. Reserve LLM reasoning for business logic, IDOR/BOLA, state-machine flaws, and TOCTOU races that SAST misses.
3. **Quote-First Reachability + Explicit Zero-Findings Permission:** Every candidate finding requires exact quoted lines, a concrete input/execution path from source to sink, and a severity tier (`Blocker / High / Medium / Low`). Returning `0 confirmed findings` is explicitly defined as a successful pass.
4. **Fresh-Context Adversarial Retraction Pass ("Defense Attorney"):** An isolated read-only verifier actively tries to *disprove* every candidate finding against callers, middleware, types, and tests—retracting unreachable or theoretical claims before you see them.
5. **Assurance Ledger & Hard Exit Criteria (`docs/assurance-ledger.md`):** Track every finite attack surface (`Verified`, `Accepted Risk`, `Open Finding`). Issue **`PASS — Release-Ready`** only when: deterministic gates are green, 100% of in-scope surfaces are adjudicated, `0` Blocker/High remain, convergence delta on the fix diff is `= 0`, and residual risks are signed off.

---

## Killing "Test Quality Theater" (`testing-architecture` + `mutation-tdd`)

**Line coverage lies.** AI agents routinely write tautological tests mirroring buggy code or mock-echo tests that only verify what a mock was told to return. Five mechanical checks guarantee tests actually catch regressions:

| Mechanism | What It Proves | Primary Tooling |
| :--- | :--- | :--- |
| **Strict Red → Green → Refactor** | Test can actually fail for the exact spec reason before code exists. | Single-test runner + `spec-feature` Given/When/Then |
| **Mutation Testing** | Tests *kill* deliberate faults (`<`→`<=`, `&&`→`\|\|`, dropped returns) injected into production code. | `cargo-mutants`, `Stryker`, `mutmut`, `gremlins`, `Mull` |
| **Property-Based & Oracle Testing** | Universal invariants hold across thousands of generated edge inputs or match a simple reference oracle. | `proptest`, `fast-check`, `Hypothesis`, `go test -fuzz` |
| **Adversarial Attack Suites** | Dedicated `*_attack_tests` fail to break auth, conservation, or trust invariants. | Repo-native test suites + hostile-input corpora |
| **Deterministic Boundary Fakes** | Real behavior passes across real contracts with injected clocks/RNG and zero `sleep()` flakiness. | In-memory fakes / ephemeral test containers |

---

## Scale-Invariant Agentic Orchestration (`agent-orchestration`)

Following Anthropic's *Building Effective Agents*, deterministic workflows beat open-ended autonomy until complexity genuinely earns extra agents. Our **Contract-First Fan-Out / Fan-In** pattern runs identically for **1 sequential agent** or **N parallel worktree agents**:

1. **Contract Freeze:** Lock narrow public interfaces, acceptance criteria, and disjoint file slices—land the shared contract first.
2. **Spec-Driven Red Gate:** Write failing spec and negative/attack tests before implementation.
3. **Isolated Slice Execution:** Implement strictly inside owned files (`Single → Affected` tests, 2-hypothesis stop rule via `systematic-debug`).
4. **Fresh-Context Evaluator-Optimizer (Cap `<= 2` Cycles):** Independent read-only verifier audits `git diff` against the contract and deterministic gates—escalating to the human if unresolved after 2 cycles.
5. **Deterministic Gate & Compound:** Full suite + `sync-docs` + `compound-and-prune` before opening a Draft PR.

### 4 Frontier Patterns for Critical Subsystems
- **Clean-Room Blind Test vs. Implementation:** One pass writes spec + attack tests *without seeing the implementation*; another implements *without seeing internal test assertions* (only pass/fail output)—eliminating tautological AI tests.
- **Differential Reference Oracle:** Implement critical math, crypto, codecs, or consensus as both a tiny obvious reference model and a fast production engine, then fuzz 100k+ inputs proving bit-exact equivalence.
- **Mutation-Guided Convergence:** Feed *only* surviving mutants to an isolated test-hardening pass (forbidding production edits) until `0` real survivors remain.
- **Seeded DST / Chaos Loop:** Feed exact failing simulation seeds + minimal event traces to an agent for deterministic 1-shot fixes of race and partition bugs.
