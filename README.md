# Agent Tool Boilerplate

A pure agent-driven starter kit that removes guesswork at the start of any software project. Point any coding agent (Antigravity, Claude Code, Codex, Cursor, GitHub Copilot, etc.) at this repository and it will inspect your target repo, tailor a clean `.agents/` + `AGENTS.md` setup to your project, and add thin shims for the tools you use.

## How to Use (Copy-Paste Prompt)

From inside your **new or existing target repository**, give your coding agent a prompt like:

> Read `BOOTSTRAP.md` and `manifest.json` from `<path-or-url-to-this-repo>` and bootstrap this repository. Follow the non-destructive workflow, ask me only what you cannot infer from the repo, and wait for my approval on the file plan before writing files.

Example (GitHub URL or local path):
> Read `BOOTSTRAP.md` and `manifest.json` from `https://github.com/SamKeightley/agent-tool-boilerplate` (or local path `d:\-agent-tool-boilerplate`) and bootstrap this repository.

## Design Principles

- **Single Source of Truth:** `AGENTS.md` and `.agents/` hold all canonical instructions. Tool-specific files (`CLAUDE.md`, `GEMINI.md`, `.cursor/rules/agents.mdc`, `.github/copilot-instructions.md`) are tiny pointer shims so rules never drift.
- **Progressive Disclosure:** `AGENTS.md` stays short (~60–120 lines) and acts as a routing map. Detailed policies live in `.agents/rules/` and multi-step procedures live in on-demand `.agents/skills/<name>/SKILL.md`.
- **Executable Verification:** Agents are pointed to exact test, lint, typecheck, and build commands rather than vague prose.
- **Non-Destructive Onboarding:** Agents inspect the target repo first, propose a clear `create / merge / skip` plan, and never silently overwrite existing files.
- **Stack-Agnostic Core + Modular Packs:** Works on any language today, with a clean slot in `templates/stacks/` for stack-specific packs later.

## Repository Layout

```text
.
├── README.md              # Human overview & usage prompt
├── AGENTS.md              # Router for agents landing in this repo
├── BOOTSTRAP.md           # Step-by-step agent onboarding protocol
├── manifest.json          # Machine-readable catalog of templates, shims, & packs
└── templates/
    ├── core/              # Installed into every target repo
    ├── shims/             # Optional thin tool-specific pointer files
    └── stacks/            # Modular stack pack plugin slot (extensible)
```

## Extending with Stack Packs

See [templates/stacks/README.md](templates/stacks/README.md) for how to add reusable stack overlays (e.g., TypeScript/Node, Python, Cloudflare) and register them in `manifest.json`.
