# 01. Context Engineering & Hub-and-Spoke Architecture

> Why bloated instruction files hurt coding agents, how empirical research shapes every file in this kit, and how a lean root `AGENTS.md` plus `.agents/INDEX.md` keeps always-on context small.

← [Wiki Home](./Home.md) · Next: [02. Dual-Sympathy Code & Architecture →](./02-dual-sympathy-and-software-architecture.md)

---

## The Empirical Wake-Up Call (ETH Zurich & Context Rot)

Repository-level context files (`AGENTS.md`, `CLAUDE.md`, `.cursorrules`) fail when treated as dumping grounds. Empirical benchmarks (*Evaluating AGENTS.md*, ETH Zurich) and production context-engineering studies (HumanLayer) demonstrate four consistent findings:

1. **Auto-generated `/init` files reduce success rates (~3% drop)** while inflating inference cost by **19–20%+**.
2. **The "Too Obedient" Trap:** Agents do not ignore `AGENTS.md`—they obey vague prose *too literally* (1.6×–2.5× extra exploration and over-testing).
3. **Instruction Budgets Are Scarce:** Coding harnesses already inject ~50+ system instructions before reading your repo. Past ~100–150 lines in a root file, compliance decays via **context rot** and the *"lost in the middle"* effect.
4. **Stale Docs Poison Sessions:** Outdated directory trees or broken commands waste turns and induce hallucinated flags.

```mermaid
xychart-beta
    title "Root AGENTS.md Line Count vs. Effective Rule Compliance (Illustrative Model)"
    x-axis ["50 lines", "100 lines", "200 lines", "350 lines", "500+ lines"]
    y-axis "Effective Signal / Compliance (%)" 0 --> 100
    bar [95, 86, 64, 42, 25]
```

> [!IMPORTANT]
> **The Non-Discoverable Filter:** Every line in root `AGENTS.md` must pass one test—*could an agent infer this in 2 seconds from manifests or directory listings?* If yes, delete it.

---

## Hub-and-Spoke Scalability (52 Lines Forever)

Listing every rule and skill inline inside root `AGENTS.md` breaks down as soon as a repository grows. This toolkit decouples always-loaded context from on-demand knowledge:

| Layer | Location | Loaded When | Budget / Rule |
| :--- | :--- | :--- | :--- |
| **Thin Pointer Shims** | `CLAUDE.md`, `.cursor/rules/agents.mdc`, `.github/copilot-instructions.md`, `GEMINI.md` | Tool startup | `<= 6` lines; zero duplicated rules; Windows-safe pointers (no fragile OS symlinks). |
| **Always-Loaded Hub** | `AGENTS.md` | Every turn | **52 lines** (`< 100` enforced by CI): commands (`Single → Affected → Full`), boundaries, Task-Tier Router, Canonical Examples vs. Legacy Quarantine, Known Landmines, and one link to `.agents/INDEX.md`. |
| **On-Demand Router** | `.agents/INDEX.md` | When discovering capabilities | Catalogs all installed core rules, skills, language packs, and domain packs—scales to 50+ skills with **zero lines added to root `AGENTS.md`**. |
| **Sharded Sub-Hubs** | `<complex-subdir>/AGENTS.md` | Only when touching that folder | 10–25 lines of local-only commands, invariants, and landmines for monorepo crates/packages. |
| **Ephemeral Handoff** | `.agents/handoff.md` *(gitignored)* | Resuming a session / switching tools | `< 35` lines capturing verified facts, ruled-out hypotheses, and exact next command (`session-handoff`). |

---

## Adaptive Rigor & Context Lifecycle

Frameworks like `BMAD` and `superpowers` fail on large repos when they force heavy ceremony onto 3-line fixes. We use two self-regulating loops instead:

### 1. Adaptive Task-Tier Routing
- **Tier 1 (Localized fix, 1–2 files):** Edit directly, run single test + lint, atomic commit. Zero subagent ceremony.
- **Tier 2 (Multi-file feature/refactor):** **Multi-Agent Default (`agent-orchestration`)** — Conductor freezes contracts (`orchestrate plan`) → parallel disjoint-lease Workers → `orchestrate verify` + Fresh-Context Two-Stage Verifier, affected suite, `sync-docs`, Draft PR *(phase-isolated sequential fallback on single-agent runtimes)*.
- **Tier 3 (Schema, auth, infra, protocol, architecture):** Explicit approval + **Mandatory Multi-Agent Pipeline** — `spec-feature`/`threat-model` + Wave 0 contracts → parallel isolated Workers → `orchestrate verify` + Fresh-Context Two-Stage Verifier, full suite, Draft PR, ADR (`record-decision`).

### 2. Rule Graduation & Pruning (`compound-and-prune` + `audit-context`)

```mermaid
flowchart LR
    A["Non-obvious failure occurs"] --> B["Log 1-line Landmine"]
    B --> C{"Recurs or mechanically checkable?"}
    C -- "No" --> D["Keep in narrowest scope"]
    C -- "Yes" --> E["Graduate to Linter / Test / Fitness Function"]
    E --> F["Delete superseded English prose"]
    D --> G["audit-context keeps root < 100 lines"]
    F --> G
```

Every prose rule is treated as *temporary technical debt*. As a project matures and recurring failures graduate into deterministic linters, type constraints, or fitness functions, root `AGENTS.md` actually gets **shorter** while the repository gets **safer**.

---

## Zero-Typing HCI & Calm Ergonomics

Human cognitive budget matters just as much as LLM token budget. Every onboarding and Day-2 interaction is engineered around established Human-Computer Interaction (HCI) laws so developers confirm intent instead of typing boilerplate:

| HCI Principle | Mechanism in `interlinked` | Developer & Agent Benefit |
| :--- | :--- | :--- |
| **KLM-GOMS Keystroke Elimination** | `python interlinked.py init -y` & 1-click Setup Card confirmation | Collapses manual `vars.json` authoring and multi-flag CLI invocations into a single action. |
| **Recognition over Recall (Nielsen)** | Native 1-click chat choice pills (`ask_question` / `AskUserQuestion`) & zero-arg Arrow-Key TUI (`python interlinked.py`) | Surfaces concrete options (`Apply detected setup`, `Stealth Mode`, `Customize`) instead of free-text recall. |
| **Hick's Law Contextual Routing** | `inspect` auto-detects stack, topology, and domain presets upfront | Presents **1 pre-selected Setup Card** with 3 clear choices rather than an overwhelming 40-pack menu. |
| **Shneiderman Direct Manipulation** | Local browser Visual Control Center (`python .agents/interlinked.py ui`) | Visual Harness Health (`doctor`), live pack inspection, and active worker lease monitoring with zero cloud dependencies. |
| **Fitts's Law `/` Slash Commands** | `--emit-commands` palette (`/orchestrate`, `/doctor`, `/ship`, `/audit`, `/spec`, `/gc`, `/handoff`) | Places high-frequency Day-2 workflows 1 keystroke away right at the IDE/CLI prompt cursor. |
| **Calm Profile Persistence** | Reusable `~/.interlinked.json` (`--save-defaults`, `multiAgentDefault`, `shims`, `posture`) | Remembers team/personal preferences quietly so subsequent repositories onboard with zero repetitive prompts. |
