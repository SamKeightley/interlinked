# Agent Tool Boilerplate

A pure agent-driven starter kit designed around empirical context-engineering research. Point any coding agent (Antigravity, Claude Code, Codex, Cursor, GitHub Copilot, etc.) at this repository and it will inspect your target repo, install a razor-thin `AGENTS.md` + `.agents/` architecture tailored to your project, and add Windows-safe thin shims for the tools you use.

## How to Use (Copy-Paste Prompt)

From inside your **new or existing target repository**, give your coding agent:

> Read `BOOTSTRAP.md` and `manifest.json` from `https://github.com/SamKeightley/agent-tool-boilerplate` (or local path `d:\-agent-tool-boilerplate`) and bootstrap this repository. Follow the non-destructive workflow, ask me only what you cannot infer from the repo, and wait for my approval on the file plan before writing files.

## What Makes This Boilerplate Different

Built to avoid the common failure modes uncovered by empirical `AGENTS.md` studies (context rot, bloated `/init` dumps, coercive workflows, and stale docs):

- **Non-Discoverable Filter:** Root `AGENTS.md` stays strictly under **100 lines** and records only what agents cannot infer in 2 seconds from configs or directory trees—exact commands (including **single-test** commands), hard boundaries, canonical example files, and known landmines.
- **Adaptive Task-Tier Routing:** Scales rigor proportionally (*Tier 1* localized fixes run directly with zero ceremony; *Tier 2* features get a brief plan; *Tier 3* schema/auth/architecture changes require approval + ADR).
- **Golden-Example Pointers Over Style Prose:** Points agents to 1 real exemplary file per pattern instead of 40 lines of style rules that drift.
- **Known Landmines & 2-Hypothesis Stop Rule:** Documents impossible paths, tool limits, and dead ends upfront, and stops agents from spinning in circles after two failed hypotheses.
- **Compound, Graduate & Prune Lifecycle:** Captures hard-won lessons (`compound-and-prune`), graduates recurring failures into deterministic linters/tests, and deletes prose rules so context stays lean over time.
- **Self-Auditing Context & Clean Session Handoffs:** Includes on-demand `audit-context` (context health check), `systematic-debug`, and `session-handoff` (`.agents/handoff.md`) skills for zero-rot continuity across sessions or tools.
- **Single Source of Truth + Windows-Safe Shims:** `AGENTS.md` and `.agents/` are canonical; `CLAUDE.md`, `GEMINI.md`, Cursor `.mdc`, and Copilot files are tiny pointers (no fragile cross-platform symlinks).

## Repository Layout

```text
.
├── README.md              # Human overview & usage prompt
├── AGENTS.md              # Dual-mode router for agents landing in this repo
├── BOOTSTRAP.md           # Step-by-step agent onboarding protocol
├── manifest.json          # Machine-readable catalog of templates, shims, & packs
└── templates/
    ├── core/              # Installed into every target repo (AGENTS.md, 3 rules, 7 skills, docs)
    ├── shims/             # Optional thin tool-specific pointer files
    └── stacks/            # Modular stack pack plugin slot (extensible)
```

## Extending with Stack Packs

See [templates/stacks/README.md](templates/stacks/README.md) for how to add reusable stack overlays (e.g., TypeScript/Node, Python, Cloudflare) and register them in `manifest.json`.
