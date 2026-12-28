# 0001: CLI engine on PATH, catalog in the repository

- **Status:** Accepted
- **Date:** 2026-12-27

## Context

`interlinked` grew two installed layouts. Python `apply` vendored a 13k-line `.agents/interlinked.py` and copied the Ring 0 catalog into the target repo. Native `interlinked init` wrote a thin 2-file layout (`AGENTS.md` + `.agents/interlinked.toml`) and expected agents to fetch rules through MCP. Those layouts produced different `AGENTS.md` contracts, different doctor scores, and different Day-2 commands.

Agents also auto-discover `.agents/skills/*/SKILL.md`. A catalog that lives only inside a binary or behind MCP is invisible to most runtimes. Committing OS-specific binaries into every repository is the wrong distribution path.

The 2026-04-17 tombstone already said single-file vendoring should be revisited once a zero-install binary exists.

## Decision

- The engine is a command-line tool on `PATH` (`interlinked`), with `python interlinked.py` as the fallback when the native binary is missing.
- The repository holds contracts and skill files: lean `AGENTS.md`, `.agents/INDEX.md`, rules, skills, fitness, autonomy, and lock/config.
- Hooks invoke `interlinked hook` when the binary is present, otherwise the Python fallback.
- `.agents/interlinked.py` is optional (`--vendor-fallback`) for airgap or stealth, not the default Day-2 payload.
- Native `init` installs the same hub + catalog contract as Python `apply`. MCP remains an accelerator; files stay the source agents can Read.
- Native `inspect`, `apply`, `upgrade`, and `budget` are the Day-2 PATH commands. Python remains the fallback engine and still owns TUI/UI and the broader 30-command surface.

## Alternatives Considered

- **Keep vendoring the Python engine in every repo:** Works offline with zero install, but taxes every clone with a 13k-line payload and blocks the binary revisit trigger.
- **Thin repo + MCP-only rules:** Small footprint, but breaks native skill discovery and leaves agents without files to Read.
- **Commit platform binaries into target repos:** Avoids PATH setup, but creates OS/arch churn and review noise.

## Consequences

- **Positive:** One product layout, faster hooks when the binary is installed, skill files remain discoverable, upgrades happen on the machine rather than in every repo.
- **Trade-offs / Risks:** Users must install `interlinked` or keep the Python fallback. Airgap workflows need `--vendor-fallback`. Native and Python engines must keep hook/policy behavior aligned during the transition.
