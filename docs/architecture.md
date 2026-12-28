# Architecture Overview — `interlinked`

> Concise living architecture for maintainers and coding agents operating in Mode B (`v20.0.0`). Update when module boundaries, build topology, or runtime invariants change.

## System Summary

`interlinked` is a **3-Ring Composable Hub-and-Spoke** agent engineering harness delivered via a **zero-dependency 7-crate Rust 2024 binary (`interlinked`)** alongside a zero-dependency Python 3.10+ stdlib fallback (`interlinked.py`):

- **Ring 0 (Frozen Core):** `templates/core/` provides the permanently lean `AGENTS.md` hub (`< 100` lines), `.agents/INDEX.md` catalog, 6 universal rules, 17 lifecycle skills (`<= 160`-char frontmatter), `.agents/fitness.json`, `.agents/autonomy.json`, `.agents/hooks.json`, living docs, and PR template. Native init also writes `.agents/interlinked.toml` for policy. The engine itself stays on `PATH`; see [`docs/decisions/0001-cli-engine-catalog-in-repo.md`](./decisions/0001-cli-engine-catalog-in-repo.md).
- **Ring 1 (Official Pack Matrix):** 17 language/compute stacks (`templates/stacks/`) and 29 orthogonal domain packs (`templates/domains/`) selected by repository signal, composed into 16 named presets, and compiled into `interlinked-core` at build time.
- **Ring 2 (Community Packs & Overlays):** External `agentskills.io`-compliant packs validated against [`pack.schema.json`](../pack.schema.json) and layered via `--overlay` / `extends`.

## 7-Crate Acyclic Rust Workspace DAG (`Cargo.toml`)

```text
                      ┌─────────────────────────┐
                      │     interlinked-cli     │  (binary: interlinked)
                      └────────────┬────────────┘
                                   │
                      ┌────────────▼────────────┐
                      │     interlinked-mcp     │  (MCP stdio, distill, doctor, map, tasks, verify)
                      └─┬──────┬──────┬──────┬──┘
                        │      │      │      │
          ┌─────────────┘      │      │      └─────────────┐
          ▼                    ▼      ▼                    ▼
┌──────────────────┐ ┌──────────────┐ ┌──────────────────┐ ┌─────────────────────┐
│interlinked-policy│ │interlinked-  │ │interlinked-gates │ │ interlinked-sandbox │
│(L0-L4, shell,    │ │jit (12 3-line│ │(compile-gates,   │ │ (quarantined OS HAL:│
│ homograph, ctrl) │ │ micro-cards) │ │ root confinement)│ │  Job/Seatbelt/LL)   │
└────────┬─────────┘ └──────────────┘ └────────┬─────────┘ └──────────┬──────────┘
         │                                     │                      │
         └───────────────────────┬─────────────┴──────────────────────┘
                                 ▼
                      ┌─────────────────────────┐
                      │    interlinked-core     │  (RFC 8259 JSON, TOML config, build.rs registry, receipts)
                      └─────────────────────────┘
```

- **Zero external crate dependencies:** Every crate compiles strictly on Rust `std` (edition 2024).
- **Quarantined `unsafe`:** Workspace lint sets `unsafe_code = "forbid"` across 6/7 crates; only `interlinked-sandbox` allows OS FFI (`unsafe_code = "warn"`) with explicit `// SAFETY:` proofs.

## Pack Registry & Legacy Python Bundler Pipeline

```text
manifest.json + templates/ ──▶ crates/interlinked-core/build.rs ──▶ interlinked (native binary)
src/interlinked/*.py       ──▶ scripts/build_bundle.py          ──▶ interlinked.py (Python fallback; --check in CI)
```

Maintainers author modular Python fallback code under `src/interlinked/` (compiled deterministically into single-file `interlinked.py` with zero `sys.path` setup) and native Rust engine code under `crates/`.

## Components & Boundaries

| Component | Location | Responsibility |
| :--- | :--- | :--- |
| Native Rust Workspace | [`Cargo.toml`](../Cargo.toml), `crates/` | 7-crate zero-dependency Rust engine (`core`, `policy`, `jit`, `gates`, `sandbox`, `mcp`, `cli`) powering `setup-global`, `init --compile-gates`, `inspect`, `apply`, `upgrade`, `budget`, `sync`, `matrix`, topological `map`, native hooks, 13 JIT micro-cards, OS sandbox HAL, and 11-tool native MCP + `distill`. |
| Authoritative Catalog | [`manifest.json`](../manifest.json) | Single source of truth for version, 34 core items, 10 shims, 17 stacks, 31 domains, 18 presets, and 16 core placeholders. |
| Modular Python Fallback | `src/interlinked/`, `scripts/build_bundle.py`, [`interlinked.py`](../interlinked.py) | Deterministic bundler compiling modular stdlib Python into the single-file fallback (30 CLI subcommands, 0-arg TUI, CSRF-guarded localhost `ui`, 18-tool MCP). Default apply does not vendor this file into target repos. |
| Lifecycle Hooks | `interlinked-cli` / `interlinked-policy` / `interlinked.py` | Non-destructive hook installers and dispatchers across agent CLIs and Git, writing Proof-of-Use receipts to `.agents/.receipt.json`. |
| Pack Schema & Templates | `templates/`, [`pack.schema.json`](../pack.schema.json) | Portable Markdown rules, skills, thin cross-agent shims (`<= 15` lines), and JSON Schema Draft 2020-12 pack validation. |
| Benchmark Harness | [`evals/README.md`](../evals/README.md) | Automated 3-arm (`bare` / `init-auto` / `interlinked`) git-worktree evaluation runner with beyond-pass-rate scoring. |
| Engineering Wiki | [`wiki/Home.md`](../wiki/Home.md) | 8-page Diátaxis reference covering the 12 First-Principles Laws and operational playbooks. |

## Key Invariants & Contracts

1. **Zero runtime dependencies:** The 7-crate Rust workspace uses Rust `std` only; `interlinked.py` and `evals/run_eval.py` use Python 3.10+ standard library only.
2. **Quarantined `unsafe` & strict lints:** `#![forbid(unsafe_code)]` holds across 6/7 crates, with `unwrap_used`, `expect_used`, `panic`, `todo`, `dbg_macro`, and `redundant_clone` denied workspace-wide.
3. **Bundle & version parity:** `interlinked.py` must remain byte-identical to `python scripts/build_bundle.py`, and `Cargo.toml`, `manifest.json`, `core.py`, and release docs stay locked to the same version.
4. **Manifest authority:** Every core template, shim, stack, domain, preset, and `{{PLACEHOLDER}}` is declared in [`manifest.json`](../manifest.json) and verified in CI.
5. **Fail-closed security gates:** Malformed `.agents/interlinked.toml` or `.agents/autonomy.json`, depth-exceeding JSON, Unicode homograph/BiDi payloads, path-traversal inputs, and invalid CSRF tokens fail closed (see [`docs/assurance-ledger.md`](./assurance-ledger.md)).
6. **Thin shims & lean hub:** `templates/core/AGENTS.md` stays strictly `< 100` lines; every shim in `templates/shims/` stays `<= 15` lines with zero duplicated rules.

## Decision & Failure History

- Frontier CS & Agentic Engineering Theories: [`docs/frontier-theories.md`](./frontier-theories.md)
- Architectural Decision Records: [`docs/decisions/0000-template.md`](./decisions/0000-template.md)
- Counterfactual Failure Memory: [`docs/decisions/TOMBSTONES.md`](./decisions/TOMBSTONES.md)
- Security & Threat Coverage: [`docs/assurance-ledger.md`](./assurance-ledger.md)
