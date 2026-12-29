# **Interlinked & Stria — Engineering & Research Workspace**

**Primary Repository:** [SamKeightley/interlinked](https://github.com/SamKeightley/interlinked)

**Baseline Version Audited:** Interlinked v20.0.0 (Zero-Dependency 7-Crate Rust 2024 Engine + 3-Ring Modular Pack Catalog)

Target Architecture Releases: Interlinked v21.0 (Frontier Cybernetic Overhaul), Interlinked v21.1 (External Research Skill & Typestate Expansion), and Stria Phase 1 (Post-Jujutsu Symbiotic Concrete-Syntax VCS)

# **1. Executive Summary**

This workspace consolidates all theoretical audits, first-principles systems research, catalog expansions, multi-agent Git memory architectures, post-Jujutsu version control specifications, and drop-in zero-dependency Rust implementation bundles developed for **Interlinked** and **Stria**.

  - **Interlinked (v20.0.0 -\> v21.1):** Reframes coding-agent prompting into deterministic **cybernetic control systems engineering**. Rather than overloading context windows with static prose (CLAUDE.md / .cursorrules), Interlinked keeps root AGENTS.md under 100 lines (52-line template), routes progressive discovery through .agents/INDEX.md, injects 3-line Just-In-Time (JIT) micro-cards (\<= 45 tokens) on PreToolUse, confines execution via an OS-level Sandbox HAL, and enforces compile-gates and session typestates on PostToolUse and Stop across 9 agent runtimes (antigravity, claude, cursor, opencode, gemini, codex, copilot, windsurf, and git).
  - **Git-Native Shared Cortex:** Establishes a zero-server, invisible multi-agent shared memory substrate inside $GIT\_COMMON\_DIR/interlinked/ synced conflict-free across clones via refs/notes/interlinked/peers/\* Tree-Union CRDTs and Observed-Remove Sets.
  - **Stria (Post-Jujutsu Symbiotic VCS):** A next-generation Concrete-Syntax and Causal-Layer Version Control System operating either invisibly inside .git/stria/ (with lossless bijective BLAKE3 \<-\> Git SHA translation for free GitHub hosting) or standalone in .stria/ (zero Git dependency), introducing automatic DAG change unbraiding (stria unbraid), compilable superposition conflict forks, negative-space Shadow Capsules, and sub-millisecond CoW layer composition.

# **2. Workspace Directory & Artifact Map**

| **Folder / Location** | **Artifact Title** | **Format** | **Core Contents & Purpose** |
| :-: | :-: | :-: | :-: |
| **Root** | 00 — Workspace Overview & Master Roadmap | Google Doc | Executive summary, workspace index, repository baseline, and PR 1–7 execution sequence. |
| **01 — Interlinked Architecture & Audits** | Interlinked v20 Audit & v21 6-Stage Architecture Blueprint | Google Doc | Cybernetic evaluation of v20.0.0, fault-line analysis, and complete technical specs for v21 Stages 1–6. |
| **01 — Interlinked Architecture & Audits** | Git-Native Multi-Agent Shared Cortex Architecture | Google Doc | 5 GitHub storage planes, Git plumbing bypasses, Tree-Union CRDTs, commit-bound event sourcing, and local mmap indexing. |
| **02 — Frontier Skill Research & Catalog Specs** | Frontier Skill Synthesis — Refactoring, Stacked PRs, SaaS, NHI & AI Evals | Google Doc | First-principles synthesis of Graphite, OpenHands, freeCodeCamp, and Fively ecosystems + complete v21.0 & v21.1 3-Tier skill specs. |
| **03 — Stria Post-jj Symbiotic VCS** | Stria — Post-Jujutsu Concrete-Syntax & Causal-Layer VCS Specification | Google Doc | Five Laws of Stria, .git/stria vs .stria storage, 7 frontier capabilities, symbol identity calculus, and 6-crate Rust architecture. |
| **04 — Implementation Bundles, Trackers & Agent Handoffs** | Local Carbon Agent Integration Runbooks & Handoff Prompts | Google Doc | Copy-paste agent prompts, live call-site wiring instructions, budget verification steps, and CI gates. |
| **04 — Implementation Bundles, Trackers & Agent Handoffs** | Interlinked_v21_Catalog_and_Roadmap_Matrix.xlsx | Excel Workbook | Multi-tab engineering dashboard, PR roadmap tracker, complete 3-Ring skill/pack inventory, JIT trigger matrix, and Stria comparison matrix. |
| **04 — Implementation Bundles, Trackers & Agent Handoffs** | interlinked-v21-complete.zip | ZIP Archive | Drop-in v21.0 zero-dep Rust modules (7 files), Ring-0/1/2 skill & pack expansions, manifest patch, doc sync checker, and apply_v21.py. |
| **04 — Implementation Bundles, Trackers & Agent Handoffs** | interlinked-v21.1-research-skills-and-gates.zip | ZIP Archive | Drop-in v21.1 Rust modules (hotspot_scanner.rs, refactor_bisimulation.rs, stale_epoch_and_domain_cards.rs), 7 skill/pack templates, and installer. |
| **04 — Implementation Bundles, Trackers & Agent Handoffs** | stria-phase1-workspace.zip | ZIP Archive | Standalone compilable 6-crate zero-dependency Rust 2024 workspace (#![forbid(unsafe_code)]) for Stria Phase 1. |

# **3. Master Dependency-Ordered Execution Roadmap**

| **Phase / PR** | **Subsystem Scope** | **Key Deliverables** | **Verification Oracle** |
| :-: | :-: | :-: | :-: |
| **PR 1: Single-Source Truth & Count Lock** | crates/interlinked-cli, scripts/ | interlinked sync --self --check, bounded doc markers in README.md, BOOTSTRAP.md, wiki/, canonical interlinked.toml projection. | Zero byte-drift between templates/\*/pack.json, manifest.json, and documentation tables in validate.yml. |
| **PR 2: Cross-OS Sandbox & Command Guard** | interlinked-sandbox, interlinked-policy | Linux unshare + 12-instruction seccomp-bpf socket block, Windows zero-capability AppContainer SID, zero-shell POSIX pipeline/flag guard. | strict-no-net blocks AF_INET/AF_INET6 across macOS, Linux, and Windows; test_security_fuzz.py blocks git -c & subshells. |
| **PR 3: Session Typestates & AST Semantic JIT** | interlinked-gates, interlinked-jit | AwaitingRed / AwaitingGreen / RefactorPure locks with SHA-256 test assertion pinning, 3-strike DOOM_LOOP_BREAKER, <300 us DFA hazard scanner. | Agent cannot mutate src/\*\* in AwaitingRed or tamper with tests/\*\* in AwaitingGreen/RefactorPure; Top-2 JIT cap + 8-turn cooldown. |
| **PR 4: USL Orchestration, Shared Cortex & Fault Localizer** | interlinked-mcp, interlinked-core | Gunther USL beta <= 0.22 sharding gate, Phase-0 READ_ONLY_BOUNDARY stubs, Ochiai Bayesian fault localizer, refs/notes/interlinked/\* Shared Cortex. | High-coupling tasks auto-downshift to single/Chinese-Wall pair; parallel clones sync OR-Set facts with clean git status. |
| **PR 5: Counterfactual Distill & Hotspot Engine** | interlinked-core, evals/ | Causal turn-triples in .receipt.json, Token-ROI counterfactual ablation scorer, interlinked hotspots (90d Git churn x bugfix weight x branch density). | Zero-lift clauses flagged for pruning; late-discovered rules auto-proposed as PreToolUse AST triggers; hotspots computed in <15 ms. |
| **PR 6: Ring-0, Ring-1 & Ring-2 Catalog Expansion** | templates/, pack.schema.json | 6 new/upgraded Ring-0 skills, 8 new Ring-1 domain packs, 4 new stack packs, and 2 presets under <= 110-char and <= 45-token budgets. | validate-pack, INDEX.md budget gates, scripts/build_bundle.py --check, and dogfooded .agents/ all pass green. |
| **PR 7: Stria Symbiotic VCS Prototype** | stria 6-crate workspace | FastCDC CAS, lossless Red/Green syntax & trivia splitter, stria unbraid, Shadow Capsules, and pure-Rust .git/stria bidirectional bridge. | cargo test --workspace, cargo clippy --workspace --all-targets, and git fsck --full compatibility tests pass under Rust 2024. |

# **4. Reference Sources Synthesized**

  - **Interlinked Repository:** [SamKeightley/interlinked](https://github.com/SamKeightley/interlinked)
  - **Graphite Engineering Guides:** [Graphite Refactoring Code Best Practices](https://graphite.com/guides/refactoring-code-best-practices)
  - **OpenHands Agentic Refactoring Corpus Research:** [OpenHands Code Refactoring Research](https://www.openhands.dev/blog/code-refactoring)
  - **Fively Full-Cycle Product, SaaS & AI Engineering Catalog:** [Fively Expertise Catalog](https://fively.dev/expertise/)
  - **freeCodeCamp Complex Codebase Modernization Guide:** [freeCodeCamp Refactoring Complex Codebases](https://www.freecodecamp.org/news/how-to-refactor-complex-codebases/)
