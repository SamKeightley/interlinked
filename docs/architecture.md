# Architecture Overview — `interlinked`

> Concise living architecture for maintainers and coding agents operating in Mode B (`v21.3.0`). Update when module boundaries, build topology, or runtime invariants change.

## System Summary

`interlinked` is a **3-Ring Composable Hub-and-Spoke** agent engineering harness delivered as a **100% pure-Rust, zero-dependency 7-crate Rust 2024 single binary (`interlinked`)** with zero Python runtime:

- **Ring 0 (Frozen Core):** `templates/core/` provides the permanently lean `AGENTS.md` hub (`< 100` lines), `.agents/INDEX.md` catalog, 6 universal rules, 18 lifecycle skills (`<= 160`-char frontmatter), `.agents/fitness.json`, `.agents/hooks.json`, living docs, and PR template. Native init writes `.agents/interlinked.toml` for policy (with read-only fallback for legacy `.agents/autonomy.json`). The engine itself stays on `PATH`; see [`docs/decisions/0001-cli-engine-catalog-in-repo.md`](./decisions/0001-cli-engine-catalog-in-repo.md).
- **Ring 1 (Official Pack Matrix):** 18 language/compute stacks (`templates/stacks/`) and 37 orthogonal domain packs (`templates/domains/`) selected by repository signal, composed into 23 named presets, and compiled directly into `interlinked-core` at build time.
- **Ring 2 (Community & Org Packs):** External `agentskills.io`-compliant packs validated against [`pack.schema.json`](../pack.schema.json) via `interlinked validate-pack` and `interlinked scan-skills`.

## 7-Crate Acyclic Rust Workspace DAG (`Cargo.toml`)

```text
                      ┌─────────────────────────┐
                      │     interlinked-cli     │  (binary: interlinked — CLI, init/apply, hooks, eval, validate-kit)
                      └────────────┬────────────┘
                                   │
                      ┌────────────▼────────────┐
                      │     interlinked-mcp     │  (MCP stdio + Streamable HTTP, distill, doctor, map, scan, tasks, verify)
                      └─┬──────┬──────┬──────┬──┘
                        │      │      │      │
          ┌─────────────┘      │      │      └─────────────┐
          ▼                    ▼      ▼                    ▼
┌──────────────────┐ ┌──────────────┐ ┌──────────────────┐ ┌─────────────────────┐
│interlinked-policy│ │interlinked-  │ │interlinked-gates │ │ interlinked-sandbox │
│(L0-L4, shell,    │ │jit (13 2-3L  │ │(compile-gates,   │ │ (quarantined OS HAL:│
│ homograph, ctrl) │ │ micro-cards) │ │ root confinement)│ │  Job/Seatbelt/LL)   │
└────────┬─────────┘ └──────────────┘ └────────┬─────────┘ └──────────┬──────────┘
         │                                     │                      │
         └───────────────────────┬─────────────┴──────────────────────┘
                                 ▼
                      ┌─────────────────────────┐
                      │    interlinked-core     │  (RFC 8259 JSON, TOML config, build.rs registry, SHA-256, receipts)
                      └─────────────────────────┘
```

- **Zero external crate dependencies & zero Python:** Every crate compiles strictly on Rust `std` (edition 2024); CI enforces zero tracked `.py` files in the repository.
- **Quarantined `unsafe`:** Workspace lint sets `unsafe_code = "forbid"` across 6/7 crates; only `interlinked-sandbox` allows OS FFI (`unsafe_code = "warn"`) with explicit `// SAFETY:` proofs.

## Embedded Catalog & Release Pipeline

```text
manifest.json + templates/ + evals/tasks.json ──▶ crates/interlinked-core/build.rs ──▶ interlinked (single native binary)
.github/workflows/release.yml (5 OS/arch targets) ──▶ SHA256SUMS.txt ──▶ scripts/install.{sh,ps1} (~/.interlinked/bin)
```

## Components & Boundaries

| Component | Location | Responsibility |
| :--- | :--- | :--- |
| Native Rust Workspace | [`Cargo.toml`](../Cargo.toml), `crates/` | 7-crate zero-dependency Rust engine (`core`, `policy`, `jit`, `gates`, `sandbox`, `mcp`, `cli`) powering `setup-global`, `install-hooks`, `init --compile-gates`, `inspect`, `apply`, `upgrade`, `budget`, `sync`, `validate-kit`, `validate-pack`, `scan-skills`, `eval`, `matrix`, topological `map`, `impact`, `exec`, and MCP. |
| Local & Remote MCP Server | `crates/interlinked-mcp/` | JSON-RPC 2.0 over stdio (`interlinked mcp`) and Streamable HTTP (`interlinked mcp --http`) with constant-time Bearer auth and `Origin` allowlisting for Google Gemini Custom MCP Connectors and cloud agents (14 read-only tools + `interlinked://*` resources + `interlinked_*` prompts). |
| Release Matrix & Installers | [`.github/workflows/release.yml`](../.github/workflows/release.yml), [`scripts/install.sh`](../scripts/install.sh), [`scripts/install.ps1`](../scripts/install.ps1) | Builds 5 prebuilt release binaries (`linux-x86_64`, `linux-arm64`, `macos-arm64`, `macos-x86_64`, `windows-x86_64`) + `SHA256SUMS.txt` and verifies SHA-256 digests before installation (with Cargo source fallback). |
| Authoritative Catalog | [`manifest.json`](../manifest.json) | Single source of truth for version (`v21.3.0`), 34 core items, 10 shims, 18 stacks, 37 domains, 23 presets, and 16 core placeholders. |
| Lifecycle Hooks | `crates/interlinked-cli/`, `crates/interlinked-policy/` | Non-destructive hook installers (`install-hooks` / `setup-global`) and sub-2ms dispatchers across 8 agent CLIs + Git, writing Proof-of-Use receipts to `.agents/.receipt.json`. |
| Pack Schema & Templates | `templates/`, [`pack.schema.json`](../pack.schema.json) | Portable Markdown rules, skills, thin cross-agent shims (`<= 15` lines), and JSON Schema Draft 2020-12 pack validation. |
| Benchmark Harness | [`evals/README.md`](../evals/README.md), [`evals/tasks.json`](../evals/tasks.json) | Pure-Rust 3-arm (`bare` / `init-auto` / `interlinked`) isolated fixture validation and run-matrix emitter (`interlinked eval`). |
| Engineering Wiki | [`wiki/Home.md`](../wiki/Home.md) | 8-page Diátaxis reference covering the 12 First-Principles Laws and operational playbooks. |

## Key Invariants & Contracts

1. **100% pure Rust, zero runtime dependencies:** The 7-crate workspace uses Rust `std` only; CI rejects any tracked `.py` files.
2. **Quarantined `unsafe` & strict lints:** `#![forbid(unsafe_code)]` holds across 6/7 crates, with `unwrap_used`, `expect_used`, `panic`, `todo`, `dbg_macro`, and `redundant_clone` denied workspace-wide.
3. **Cross-artifact version parity:** `Cargo.toml`, `manifest.json`, `README.md`, `RELEASE_NOTES.md`, and `wiki/Home.md` stay locked to the same semantic version (`interlinked validate-kit --target .`).
4. **Manifest authority:** Every core template, shim, stack, domain, preset, and `{{PLACEHOLDER}}` is declared in [`manifest.json`](../manifest.json) and verified in CI.
5. **Fail-closed security gates:** Malformed `.agents/interlinked.toml` (or legacy `.agents/autonomy.json`), depth-exceeding JSON, unauthenticated non-loopback `--http` binds, disallowed HTTP `Origin` headers, Unicode homograph/BiDi payloads, and path-traversal inputs fail closed (see [`docs/assurance-ledger.md`](./assurance-ledger.md)). Recovery is explicit: `interlinked autonomy repair` quarantines the corrupt file and writes a valid default; gitignored `.agents/.autonomy-session.json` grants stay local to the checkout.
6. **Thin shims & lean hub:** `AGENTS.md` and `templates/core/AGENTS.md` stay strictly `< 100` lines; every shim in `templates/shims/` stays `<= 15` lines with zero duplicated rules.

## Decision & Failure History

- Official Master Specification (`v22.1` Zero-Dep Sovereign Forge, `mia-gpu` / `mia-ui` / `mia-gui` Stack & `Drongo` VCS Baseline): [`docs/SPECIFICATION.md`](./SPECIFICATION.md)
- Drive, Site, Notebook & Clean-Room Reference Design Archive (14 documents): [`docs/drive/README.md`](./drive/README.md)
- Architectural Decision Records: [`docs/decisions/0000-template.md`](./decisions/0000-template.md) · [`docs/decisions/0001-cli-engine-catalog-in-repo.md`](./decisions/0001-cli-engine-catalog-in-repo.md)
- Frontier CS & Agentic Engineering Theories: [`docs/frontier-theories.md`](./frontier-theories.md)
- Counterfactual Failure Memory: [`docs/decisions/TOMBSTONES.md`](./decisions/TOMBSTONES.md)
- Security & Threat Coverage: [`docs/assurance-ledger.md`](./assurance-ledger.md)
