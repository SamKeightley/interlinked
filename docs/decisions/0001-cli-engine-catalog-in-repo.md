# 0001: CLI engine on PATH, catalog in the repository

- **Status:** Accepted (Updated in `v21.0.0` — transitional Python fallback retired)
- **Date:** 2026-12-27 (Updated: 2026-12-28)

> **`v21.0.0` Superseding Note (2026-12-28):** The transitional Python fallback (`interlinked.py`, `src/interlinked/`, and `--vendor-fallback`) retained during `v20.0.0` has been completely retired. Once the zero-dependency 7-crate Rust binary (`interlinked`) achieved 100% parity across kit/pack validation, supply-chain skill scanning, 9-runtime hook installation, the 3-arm `eval` harness, 5-target prebuilt GitHub Release binaries with SHA-256-verified installers (`scripts/install.sh` / `scripts/install.ps1`), and remote Streamable HTTP MCP (`interlinked mcp --http`) for cloud agents, maintaining a duplicate Python runtime became pure drift tax. The single `interlinked` Rust binary on `PATH` (plus the Pure-Agent Markdown assembly fallback in `BOOTSTRAP.md` for locked-down hosts) is now the sole engine.

## Context

`interlinked` originally grew two installed layouts. Legacy Python `apply` vendored a 13k-line `.agents/interlinked.py` and copied the Ring 0 catalog into the target repo. Early native `interlinked init` wrote a thin 2-file layout (`AGENTS.md` + `.agents/interlinked.toml`) and expected agents to fetch rules through MCP. Those layouts produced different `AGENTS.md` contracts, different doctor scores, and different Day-2 commands.

Agents also auto-discover `.agents/skills/*/SKILL.md`. A catalog that lives only inside a binary or behind MCP is invisible to most runtimes. Committing OS-specific binaries into every repository is the wrong distribution path.

The 2026-04-17 tombstone already noted that single-file script vendoring should be retired once a universal zero-install binary distribution mechanism exists.

## Decision

- The engine is a single zero-dependency Rust command-line binary on `PATH` (`interlinked`), distributed via SHA-256-verified 5-target release installers (`scripts/install.sh` / `scripts/install.ps1`) and `cargo install`.
- Target repositories hold only declarative contracts and Markdown skill/rule files: lean `AGENTS.md`, `.agents/INDEX.md`, rules, skills, `interlinked.toml`, `fitness.json`, `autonomy.json`, and `interlinked.lock.json`.
- Hooks invoke `interlinked hook` directly across all 8 supported agent CLIs and Git.
- Native `init` and `apply` install the unified hub + catalog contract. Local stdio MCP (`interlinked mcp`) and remote Streamable HTTP MCP (`interlinked mcp --http` for Google Gemini Custom MCP Connectors and cloud agents) serve read-only tools, `interlinked://*` resources, and workflow prompts; repository Markdown files remain the primary source local agents Read.

## Alternatives Considered

- **Keep vendoring a Python engine in every repo:** Works offline without a binary install, but taxes every clone with a 13k-line script payload and forces dual-language parser/policy maintenance.
- **Thin repo + MCP-only rules:** Small footprint, but breaks native `.agents/skills/*/SKILL.md` auto-discovery and leaves local agents without files to Read.
- **Commit platform binaries into target repos:** Avoids `PATH` setup, but creates OS/arch churn and binary review noise.

## Consequences

- **Positive:** One pure-Rust product layout, ~1–2 ms native hooks, zero Python runtime dependency, discoverable skill files in local repos, and zero-repo-checkout remote MCP access over Streamable HTTP for cloud agents.
- **Trade-offs / Risks:** Local CLI workflows install `interlinked` onto `PATH` via the release installer or Cargo; completely locked-down environments without binary execution fall back to the Pure-Agent Markdown protocol in `BOOTSTRAP.md` or connect to a remote `interlinked mcp --http` endpoint.
