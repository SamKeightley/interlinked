# Architecture Overview — `interlinked`

> Concise living architecture for maintainers and coding agents operating in Mode B. Update when module boundaries, build topology, or runtime invariants change.

## System Summary

`interlinked` is a **3-Ring Composable Hub-and-Spoke** agent engineering harness built on zero-dependency Python 3.10+ stdlib:

- **Ring 0 (Frozen Core):** `templates/core/` provides the permanently lean `AGENTS.md` hub (`< 100` lines), `.agents/INDEX.md` catalog, 6 universal rules, 16 lifecycle skills (`<= 160`-char frontmatter), `.agents/fitness.json`, `.agents/autonomy.json`, `.agents/hooks.json`, living docs, and PR template.
- **Ring 1 (Official Pack Matrix):** 14 language/compute stacks (`templates/stacks/`) and 26 orthogonal domain packs (`templates/domains/`) selected by repository signal and composed into 12 named presets.
- **Ring 2 (Community Packs & Overlays):** External `agentskills.io`-compliant packs validated against [`pack.schema.json`](../pack.schema.json) and layered via `--overlay` / `extends`.

## Build & Distribution Pipeline

```text
src/interlinked/*.py  ──▶  scripts/build_bundle.py  ──▶  interlinked.py
   (modular source)          (deterministic bundler;      (single-file zero-dep CLI + MCP;
                              --check enforced in CI)      vendored as .agents/interlinked.py)
```

Maintainers author and test modular Python code under `src/interlinked/` while target repositories receive a single self-contained `.agents/interlinked.py` file with zero third-party dependencies and zero `sys.path` setup.

## Components & Boundaries

| Component | Location | Responsibility |
| :--- | :--- | :--- |
| Authoritative Catalog | [`manifest.json`](../manifest.json) | Single source of truth for version, 32 core items, 10 shims, 14 stacks, 26 domains, 12 presets, and 16 core placeholders. |
| Modular Runtime Source | `src/interlinked/` | Maintainable Python modules implementing CLI commands, autonomy/hook enforcement, orchestrator, PageRank repo map, UI server, and MCP stdio server. |
| Deterministic Bundler | `scripts/build_bundle.py` | Compiles `src/interlinked/` into the single-file [`interlinked.py`](../interlinked.py) artifact; verified via `--check` in CI. |
| Single-File CLI & MCP | [`interlinked.py`](../interlinked.py) | 30 CLI subcommands, 0-arg interactive TUI, CSRF-guarded localhost `127.0.0.1` Visual Control Center (`ui`), and an **18-tool strictly read-only JSON-RPC 2.0 MCP stdio server**. |
| 9-Runtime Lifecycle Hooks | `hook` & `install-hooks` | Non-destructive hook installers and unified dispatcher for Antigravity, Claude Code, Cursor, OpenCode, Gemini CLI, Codex CLI, GitHub Copilot, Windsurf, and Git, writing Proof-of-Use receipts to `.agents/.receipt.json`. |
| Pack Schema & Templates | `templates/`, [`pack.schema.json`](../pack.schema.json) | Portable Markdown rules, skills, thin cross-agent shims (`<= 15` lines), and JSON Schema Draft 2020-12 pack validation. |
| Benchmark Harness | [`evals/README.md`](../evals/README.md) | Automated 3-arm (`bare` / `init-auto` / `interlinked`) git-worktree evaluation runner with beyond-pass-rate scoring. |
| Engineering Wiki | [`wiki/Home.md`](../wiki/Home.md) | 8-page Diátaxis reference covering the 12 First-Principles Laws and operational playbooks. |

## Key Invariants & Contracts

1. **Zero runtime dependencies:** `interlinked.py` and `evals/run_eval.py` use Python 3.10+ standard library only.
2. **Bundle parity:** `interlinked.py` must remain byte-identical to the output of `python scripts/build_bundle.py`.
3. **Manifest authority:** Every core template, shim, stack, domain, preset, and `{{PLACEHOLDER}}` is declared in [`manifest.json`](../manifest.json) and verified in CI.
4. **Fail-closed security gates:** Malformed `.agents/autonomy.json`, Unicode homograph/BiDi payloads, path-traversal inputs, and invalid CSRF tokens fail closed (see [`docs/assurance-ledger.md`](./assurance-ledger.md)).
5. **Thin shims & lean hub:** `templates/core/AGENTS.md` stays strictly `< 100` lines; every shim in `templates/shims/` stays `<= 15` lines with zero duplicated rules.

## Decision & Failure History

- Architectural Decision Records: [`docs/decisions/0000-template.md`](./decisions/0000-template.md)
- Counterfactual Failure Memory: [`docs/decisions/TOMBSTONES.md`](./decisions/TOMBSTONES.md)
- Security & Threat Coverage: [`docs/assurance-ledger.md`](./assurance-ledger.md)
