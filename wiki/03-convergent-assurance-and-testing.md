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
| **Deterministic Boundary Fakes & Parity** | Real behavior passes across real contracts with injected clocks/RNG and zero `sleep()` flakiness; **fake-vs-real contract parity tests** run the identical contract suite against both the in-memory fake and real dependency so fakes never silently diverge. | Shared contract test suites + ephemeral containers |
| **Manual Mutation Spot-Check** | When automated mutation runners are unavailable, manually inject 3–5 targeted faults (`<`→`<=`, inverted guard, dropped persist) on modified logic and confirm tests fail before reverting. | Repo-native single-test runner (`CMD_TEST_SINGLE`) |
| **Two-Layer Visual Regression** | Combine **Layer 1 structural/DOM + accessibility assertions** (`axe-core`, layout/bounding-box invariants) with **Layer 2 perceptual screenshot diffs** on masked, deterministic viewports to catch visual breakage without font-antialiasing flake. | Playwright/Storybook snapshots + `axe-core` |
| **Foreground Hardware Counters** | Measure latency/memory regressions on critical hot paths with **foreground hardware performance counters** (instructions retired, cache misses, branch mispredictions, allocations) rather than noisy wall-clock microbenchmarks alone. | `perf stat`, `dhat`/`valgrind`, `cargo bench` |

### Beyond-Pass-Rate Empirical Evals (`evals/run_eval.py`)

Raw pass rate alone hides runaway retry spend, brittle tool loops, and non-reproducible builds. The `evals/` harness tracks four **Beyond-Pass-Rate Metrics** alongside solve rate and mutation kill rate:

- **`costPerPass`** — `totalCost / solvedTasks` when `solvedTasks > 0`: **total cost across all runs including failures divided by solved tasks (never median cost)**, exposing hidden retry economics.
- **`avgTurns`** — Mean agent turn count per task to catch verbose or thrashing reasoning loops.
- **`toolFailureRate`** — Fraction of tool invocations that errored (`totalToolFailures / totalToolCalls`), surfacing bad command ergonomics or flaky harness tooling.
- **`reproducibleArtifactRate`** — Fraction of runs yielding deterministic, reproducible build and verification artifacts.

---

## Default-On Conductor → Disjoint Workers → Two-Stage Gatekeeper (`agent-orchestration`)

Following Anthropic's *Building Effective Agents*, deterministic stage gates beat open-ended multi-agent chatter. With `multiAgentDefault: true` (and `--emit-agents` native `.claude/agents/interlinked-{explorer,worker,verifier}.md` roles), Tier 2 and Tier 3 tasks automatically run the **Conductor → Disjoint Workers → Two-Stage Gatekeeper** pipeline whenever subagents are available—while Tier 1 stays fast single-agent execution and single-agent CLI tools degrade seamlessly to phase-isolated sequential passes:

```mermaid
flowchart LR
    P1["Phase 1: Conductor & Wave 0 Contracts (orchestrate plan)"] --> P2["Phase 2: Leased Parallel Workers (disjoint globs)"]
    P2 --> P3["Phase 3: Deterministic Fan-In (orchestrate verify)"]
    P3 --> P4["Phase 4: Two-Stage Gatekeeper (Stage 1 Spec -> Stage 2 Quality)"]
    P4 -- "Defect -> owning shard (<= 2 cycles)" --> P2
```

1. **Phase 1 — Conductor & Wave 0 Contracts (`orchestrate plan`):** Run `python .agents/interlinked.py orchestrate plan --target . --goal "<goal>" --files <csv> --write-tasks` to partition work into non-overlapping worker glob leases using `impact` + temporal `cochange` coupling so historically coupled files stay in the same shard. Freeze and commit Wave 0 shared interfaces/schemas and red-gate spec tests first.
2. **Phase 2 — Wave 1 Leased Parallel Workers:** Spawn isolated fresh-context Workers (`interlinked-worker`) from `<25`-line Worker Briefs. Each worker edits strictly inside its leased globs (`tasks claim --files`), runs `Single → Affected` checks under backpressure (`interlinked.py run -- <cmd>`), logs conflict-free notes (`fragment new`), and records evidence (`tasks done --evidence "..."`).
3. **Phase 3 — Deterministic Fan-In Gate (`orchestrate verify`):** Run `python .agents/interlinked.py orchestrate verify --target .` to mechanically enforce zero lease escapes, completed worker tasks, `verify --changed`, `guard`, `cochange`, and `pr-check`.
4. **Phase 4 — Wave 2 Fresh-Context Two-Stage Gatekeeper (Cap `<= 2` Cycles):** An independent read-only Verifier (`interlinked-verifier`, given *only* `git diff`, `AGENTS.md`, the spec, and gate results) runs **Stage 1: Binary Spec Compliance (`PASS`/`FAIL` per requirement)** followed by **Stage 2: Engineering, Security & Test Oracle Quality**. Any defect routes back to the owning worker shard; once both stages pass, run full checks + `sync-docs` + `compound-and-prune` and open a Draft PR.

### 5 Frontier Patterns for Critical Subsystems
- **Clean-Room Blind Test vs. Implementation:** One pass writes spec + attack tests *without seeing the implementation*; another implements *without seeing internal test assertions* (only pass/fail output)—eliminating tautological AI tests.
- **Clean-Room Specifier / Builder Split:** A Specifier may study reference or copyleft (`GPL`/`LGPL`/`AGPL`) code and black-box behavior to understand the underlying ideas, algorithms, and protocols, then writes a pure behavioral specification stripping out protected expression (zero copied code, structure, naming layouts, control-flow quirks, or verbatim wording); an isolated Builder authors an independent implementation from that spec—never copying, pasting, or performing literal line-by-line translations.
- **Differential Reference Oracle:** Implement critical math, crypto, codecs, or consensus as both a tiny obvious reference model and a fast production engine, then fuzz 100k+ inputs proving bit-exact equivalence.
- **Mutation-Guided Convergence:** Feed *only* surviving mutants to an isolated test-hardening pass (forbidding production edits) until `0` real survivors remain.
- **Seeded DST / Chaos Loop:** Feed exact failing simulation seeds + minimal event traces to an agent for deterministic 1-shot fixes of race and partition bugs.
