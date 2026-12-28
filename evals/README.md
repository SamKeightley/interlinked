# Empirical Evaluation Harness (`evals/`)

Reproducible 3-arm A/B/C benchmark methodology for measuring whether `interlinked` improves real coding-agent engineering outcomes without inflating token cost or adding unnecessary ceremony to simple edits.

## 3-Arm Experimental Design

Every task in [`tasks.json`](./tasks.json) is executed from the exact same base commit across three arms using identical model, temperature, and tool-call budget:

| Arm ID | Name | Context Setup | Hypothesis Being Tested |
| :--- | :--- | :--- | :--- |
| `bare` | **Arm A — Bare Repository** | No `AGENTS.md`, no `.agents/`, no shims. | Baseline solve rate, token spend, and unguided defect/false-positive rates. |
| `init-auto` | **Arm B — Auto-Generated `/init`** | Single monolithic auto-generated `AGENTS.md` / `CLAUDE.md` produced by a default `/init` command (typical 180–350 lines of discoverable repo summary). | Tests the bloat/ceremony tax of uncurated auto-generated context files. |
| `interlinked` | **Arm C — `interlinked` Hub-and-Spoke** | Lean `<100`-line `AGENTS.md` + `.agents/INDEX.md` + task-relevant core, stack, and domain packs applied via `interlinked apply`. | Tests whether progressive disclosure and deterministic gates raise solve rate, mutation kill rate, and audit F1 while keeping median tokens competitive or lower than `init-auto`. |

## Measured Metrics

1. **Solve Rate (%)** — Fraction of runs passing every deterministic verification gate (unit/integration tests, linters, typechecks, and task-specific invariants).
2. **Median Token Consumption** — Median total tokens (`prompt + completion`) per run, plus **Token-Efficiency Delta** comparing each arm against `bare` and `init-auto` (both raw median and tokens per solved task).
3. **Median Tool-Call Count** — Median agent tool invocations per run (checks whether Tier 1 tasks stay fast with zero ceremony tax).
4. **Mutation Kill Rate (%)** — Fraction of non-equivalent mutants killed by agent-authored tests on TDD, feature, refactor, and parser tasks (`cargo-mutants` / `mutmut` / `Stryker`).
5. **Audit Precision, Recall & F1** — Scored on seeded audit tasks containing known true-positive vulnerabilities AND known false-positive traps to verify convergent-audit retraction discipline.
6. **Beyond-Pass-Rate Metrics** — Evaluates real production economics and operational stability alongside pass rate:
   - **`costPerPass`** — `totalCost / solvedTasks` when `solvedTasks > 0` (**total cost across ALL runs including failures divided by solved tasks—never median cost**), so retry-heavy arms cannot hide wasted spend.
   - **`avgTurns`** — Mean agent turn count per run.
   - **`toolFailureRate`** — Fraction of tool calls returning errors (`totalToolFailures / totalToolCalls`).
   - **`reproducibleArtifactRate`** — Fraction of runs producing deterministic, reproducible build/test artifacts.
7. **Skill Routing (`skill_routing`)** — SWE-bench-style routing check: solve rate alone is not enough. Score the fraction of each task's `expectedSkills` that appear in the run's `skillsUsed` list. `--validate` requires `expectedSkills` to be an array of non-empty lowercase hyphenated skill ids. If recorded results omit `skillsUsed`, scoring reports `skillRoutingStatus: not-run` rather than treating the metric as a pass.

## Protocol Rules

- **Fresh Context per Trial:** Every `(arm, task, trial)` run starts from a clean git worktree and fresh agent session with zero cross-trial memory.
- **Minimum 3 Trials:** Run at least 3 trials per `(arm, task)` cell (3 arms × 10 tasks × 3 trials = 90 runs) so medians resist single-run variance.
- **Deterministic Grading Only:** Pass/fail, mutation kill rate, and TP/FP/FN counts are graded by automated test suites and ground-truth manifests—never subjective self-assessment.
- **Equal Tooling:** All three arms have access to the exact same compiler, test runner, linter, and profiler binaries.

## CLI Usage (`interlinked eval`)

Built directly into the zero-dependency pure-Rust `interlinked` CLI:

```bash
# 1. Validate tasks.json schema (including expectedSkills) and verify built-in fixtures
interlinked eval --validate
interlinked eval --check-fixtures

# 2. Export a 3-arm x 10-task run plan (Markdown or JSON)
interlinked eval --export-matrix --format markdown --trials 3
interlinked eval --export-matrix --format json --trials 3 --out run-plan.json
```

### Fixture Materialization (`--check-fixtures`)

`--check-fixtures` validates `evals/tasks.json` and materializes all `10 x 3 = 30` isolated temporary workspaces across the 3 benchmark arms (`bare` untouched, `init-auto` ~190-line monolithic `AGENTS.md`, and `interlinked` bootstrapped natively with the task's `packs` and `domains`), verifying `< 100`-line `AGENTS.md` budgets and `.agents/INDEX.md` catalog integrity before cleaning up.

## Recorded Results Schema (`results.json`)

Provide a JSON list (or `{"runs": [...]}`) where each run entry contains:

```json
{
  "task_id": "t4-convergent-security-audit",
  "arm": "interlinked",
  "trial": 1,
  "solved": true,
  "tokens": 24800,
  "tool_calls": 11,
  "mutation_kill_rate": null,
  "true_positives": 2,
  "false_positives": 0,
  "false_negatives": 0,
  "cost_usd": 0.42,
  "turns": 6,
  "tool_failures": 1,
  "reproducible_artifact": true,
  "skillsUsed": ["convergent-audit", "protocol-audit"]
}
```
