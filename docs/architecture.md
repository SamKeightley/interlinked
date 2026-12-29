# Architecture Overview — `interlinked`

> Concise living architecture for maintainers and coding agents operating in Mode B (`v21.3.0`). Update when module boundaries, build topology, or runtime invariants change.

## System Summary

`interlinked` is a **3-Ring Composable Hub-and-Spoke** agent engineering harness and **Zero-Dependency Sovereign Forge** delivered as a **100% pure-Rust, zero-dependency 22-crate Rust 2024 unified binary (`interlinked` + CLI shorthand `il`, with optional `--features mia-gui` native workstation shell)** and zero Python runtime:

- **Ring 0 (Frozen Core — 40 Core Items):** `templates/core/` provides the permanently lean `AGENTS.md` hub (`< 100` lines), `.agents/INDEX.md` catalog, **6 universal rules**, **24 core lifecycle skills** (`<= 160`-char frontmatter) + `frontier-patterns.md` reference, `.agents/fitness.json`, `.agents/hooks.json`, living docs (`architecture.md`, `assurance-ledger.md`, `0000-template.md`, `TOMBSTONES.md`), and PR template—projected over the 26-family Latent Primitives DAG ([`templates/primitives.json`](../templates/primitives.json) `v1.4`) and 12 Composite Specialization Pillars ([`templates/specializations.json`](../templates/specializations.json) `v1.2`). Native init writes `.agents/interlinked.toml` for policy (with read-only fallback for legacy `.agents/autonomy.json`). The engine stays on `PATH`; see [`docs/decisions/0001-cli-engine-catalog-in-repo.md`](./decisions/0001-cli-engine-catalog-in-repo.md).
- **Ring 1 (Official Pack Matrix):** **19 language/compute stacks** (`templates/stacks/`) and **44 orthogonal domain packs** (`templates/domains/`) selected by repository signal, composed into **23 named presets** (paired with **10 thin cross-agent shims** and **16 core placeholders**), and compiled directly into `interlinked-core` at build time.
- **Ring 2 (Community & Org Packs):** External `agentskills.io`-compliant packs validated against [`pack.schema.json`](../pack.schema.json) via `interlinked validate-pack`, `interlinked quotient`, and `interlinked scan-skills`.

## 22-Crate Acyclic Zero-Dependency Rust Workspace DAG (`Cargo.toml`)

```text
                         ┌───────────────────────────────────────────────────────┐
                         │   interlinked-cli  (bins: interlinked, il)            │
                         │   CLI, init/apply, quotient, drongo, lsp, acp-proxy,  │
                         │   bridge, hooks, eval, validate-kit, --features mia-gui│
                         └─────┬──────────────────────┬────────────────────┬─────┘
                               │                      │ (optional feature) │
          ┌────────────────────▼──────────┐  ┌────────▼─────────┐  ┌───────▼────────────────────────┐
          │ interlinked-mcp & broker      │  │     mia-gui      │  │ drongo-{git,mesh}              │
          │ stdio + HTTP /mcp, bridge,    │  │ Blender 6-layer  │  │ OdbReader, reftable, 3-tier    │
          │ verify, doctor, map, SSE/quota│  │ shell: Editor,   │  │ QUIC/STUN/LAN P2P sync         │
          └──┬─────┬─────┬─────────┬──────┘  │ Terminal,Vcs,Agt │  └───┬──────────┬───────────┬─────┘
             │     │     │         │         └──┬─────┬─────┬───┘      │          │           │
             │     │     │         │            │     │     │          │          ▼           ▼
             │     │     │         │   ┌────────▼─┐ ┌─▼─────▼──────────▼─┐ ┌───────────┐ ┌────────────────────┐
             │     │     │         │   │  mia-ui  │ │ interlinked-cortex │ │ drongo-fs │ │interlinked-mesh-   │
             │     │     │         │   │ 8,192 SoA│ │ primitives v1.4,   │ │ 4-mode    │ │auth & identity     │
             │     │     │         │   │ layout,  │ │ specs v1.2, ILCX   │ │ CoW HAL#2 │ │OpenPubkey, PQ      │
             │     │     │         │   │ Tier-C   │ │ bandit, quotient   │ └─────┬─────┘ │AgentGrant, Collab  │
             │     │     │         │   └────┬─────┘ └──┬───────┬─────────┘       │       └─────────┬──────────┘
             ▼     ▼     ▼         ▼        ▼          ▼       ▼                 │                 │
        ┌────────────────────────────────┐ ┌─────────┐ ┌─────────────────────────┴───────┐         │
        │ interlinked-{policy,jit,gates, │ │ mia-gpu │ │ interlinked-base + drongo-graph │         │
        │ sandbox (HAL#1)}               │ │ RHI +   │ │ SumTree/CausalBuffer, CSR Lane  │         │
        └───────────────┬────────────────┘ │ dyn-load│ │ DAG, DAW Layers, unbraid, forks │         │
                        │                  │ HAL#3   │ └───────────┬─────────────────────┘         │
                        │                  └─────────┘             ▼                               │
                        │                               ┌──────────────────────────┐               │
                        │                               │ drongo-{cas,syntax}      │               │
                        │                               │ FastCDC/RAID6, Red/Green │               │
                        │                               │ SymbolId(u128) CST       │               │
                        │                               └─────────────┬────────────┘               │
                        ▼                                             ▼                            │
             ┌─────────────────────┐                       ┌─────────────────────┐                 │
             │  interlinked-core   │                       │ interlinked-crypto  │◀────────────────┘
             │  JSON/TOML/registry │                       │ PQ-Hybrid, BLAKE3,  │
             │  NFA/SHA-256/receipt│                       │ ChaCha20, Shamir    │
             └─────────────────────┘                       └─────────────────────┘
```

- **Zero external crate dependencies & zero Python (`0` `crates.io` packages):** All **22 workspace crates** (18 Ring-1 headless crates + 4 Ring-2 workstation crates enabled via `--features mia-gui`) compile strictly on Rust `std` (edition 2024); CI enforces zero tracked `.py` files.
- **3-Crate `unsafe` TCB Quarantine (`19/22` `#![forbid(unsafe_code)]`):** Workspace lints enforce `unsafe_code = "forbid"` across **19/22 crates**. Only three audited OS/GPU HAL crates allow FFI (`unsafe_code = "warn"` with `// SAFETY:` proofs): `interlinked-sandbox` (Job Objects/AppContainer, Seatbelt, Landlock/seccomp), `drongo-fs` (CoW `clonefile`/`FICLONE`/NTFS links & `fsync`), and `mia-gpu` (`mia_gpu::hal` `LoadLibraryW`/`dlopen` dynamic driver/window/font/a11y binding, while `mia_gpu::rhi` enforces `#[forbid(unsafe_code)]`).
- **Declarative Fitness DAG Rules ([`.agents/fitness.json`](../.agents/fitness.json)):** `interlinked verify` mechanically enforces acyclic crate and module boundaries—`interlinked-core` and `interlinked-jit` stay isolated from higher CLI/MCP crates, `interlinked-mcp` never imports `interlinked-cli`, `mia-ui` sits strictly below `mia-gui`, `mia-gui` Spaces (`space_editor.rs`, `space_vcs.rs`, `space_agent.rs`) maintain zero cross-Space imports, and `drongo-cas` / `drongo-syntax` never import `interlinked_cli`, `interlinked_mcp`, or `mia_*`.

## Embedded Catalog & Release Pipeline

```text
manifest.json + templates/{primitives.json,specializations.json,core,shims,stacks,domains} + evals/tasks.json
  ──▶ crates/interlinked-core/build.rs ──▶ interlinked & il (unified zero-dep native binaries)
.github/workflows/release.yml (5 OS/arch targets) ──▶ SHA256SUMS.txt ──▶ scripts/install.{sh,ps1} (~/.interlinked/bin)
```

## Components & Boundaries

| Component | Location | Responsibility |
| :--- | :--- | :--- |
| Cybernetic & Protocol Core (`interlinked-*`) | [`Cargo.toml`](../Cargo.toml), `crates/interlinked-{core,policy,jit,gates,sandbox,cortex,cli}/` | Foundation JSON/TOML/NFA registry (`core`), `L0`–`L4` policy (`policy`), 13 JIT micro-cards + DFA semantic scanner (`jit`), Curry-Howard typestate & `compile-gates` (`gates`), OS sandbox HAL (`sandbox`), `primitives.json` `v1.4` + `specializations.json` `v1.2` + `quotient` compiler + `b"ILCX"` `cortex.bin` `i128` bandit & Horizon-1/2 security (`cortex`), and unified `interlinked` / `il` CLI (`lsp`, `acp-proxy`, `quotient`, `drongo`, `bridge`, `eval`, `validate-kit`). |
| Sovereign PQ Crypto, Identity & Broker | `crates/interlinked-{crypto,identity,mesh-auth,broker}/` | Post-Quantum Hybrid `AgilePeerIdentity` (`HybridSchnorr25519MlDsa65`, `ML-KEM + X25519`, `ChaCha20-Poly1305`, 3-of-5 Shamir), hardware-delegated 20–30 min `AgentGrant` & `PatchAttestation` verifier, serverless `OpenPubkey` PKCE binder, and SSE/prompt-cache/5h-quota compute broker. |
| `Drongo` Symbiotic CST, Git & Mesh VCS (`drongo-*`) | `crates/drongo-{cas,syntax,graph,fs,git,mesh}/` | Dual-keyed BLAKE3/GitOid FastCDC + RAID-6 WAL + LSM CAS (`drongo-cas`), lossless Red/Green `SymbolId(u128)` polyglot CST (`drongo-syntax`), SoA CSR Lane DAG + DAW Layer mixer + `unbraid` + `SuperpositionFork`s (`drongo-graph`), 4-mode CoW `WorkspaceOpener` (`drongo-fs`), pure-Rust `OdbReader`/`reftable` (`drongo-git`), and 3-tier QUIC/STUN/LAN P2P sync (`drongo-mesh`) driving `interlinked drongo`. |
| Zero-Dep GPU, UI & Blender Shell (`--features mia-gui`) | `crates/interlinked-base/`, `crates/mia-{gpu,ui,gui}/` | Common Base `SumTree`/`TextCord`/`CausalBuffer`/`ProjectionBuffer`/`DisplayPipeline` (`interlinked-base`), dynamic-loaded RHI/HAL (`mia-gpu`), `8,192`-node SoA immediate builder + 6-pass `O(N)` layout + Slug `PathTile` + Tier-C CPU rasterizer (`mia-ui`), and Blender planar `ScrVert`/`ScrEdge`/`ScrArea` workstation shell (`mia-gui`) hosting zero-cross-dependency `SpaceEditor` (+ `SpaceTerminal`), `SpaceVcs`, and `SpaceAgent`. |
| Local & Remote MCP Server + Bridge | `crates/interlinked-mcp/` | JSON-RPC 2.0 over stdio (`interlinked mcp`), Streamable HTTP (`interlinked mcp --http`), and `interlinked bridge` with constant-time Bearer auth and `Origin` allowlisting for Google Gemini Custom MCP Connectors and cloud agents (14 read-only tools + `interlinked://*` resources + `interlinked_*` prompts). |
| Authoritative Catalog & Latent Taxonomies | [`manifest.json`](../manifest.json), [`templates/primitives.json`](../templates/primitives.json), [`templates/specializations.json`](../templates/specializations.json) | Single source of truth for version (`v21.3.0`), **40 core items** (6 rules, 24 skills), **10 shims**, **19 stacks**, **44 domains**, **23 presets**, **16 core placeholders**, 26 primitive families (`v1.4`), and 12 specialization pillars (`v1.2`). |
| Release Matrix, Lifecycle Hooks & Eval Suite | [`.github/workflows/release.yml`](../.github/workflows/release.yml), [`scripts/install.sh`](../scripts/install.sh), [`scripts/install.ps1`](../scripts/install.ps1), [`evals/README.md`](../evals/README.md), [`evals/tasks.json`](../evals/tasks.json) | 5-target prebuilt release pipeline + `SHA256SUMS.txt` installers, sub-2ms hook dispatchers across 8 agent CLIs + Git (`.agents/.receipt.json`), [`pack.schema.json`](../pack.schema.json) validation, pure-Rust 3-arm `interlinked eval` harness, and 8-page [`wiki/Home.md`](../wiki/Home.md). |

## Key Invariants & Contracts

1. **100% pure Rust, zero third-party dependencies:** All 22 crates (headless and `--features mia-gui`) resolve strictly to Rust `std`; CI rejects any tracked `.py` files.
2. **3-crate `unsafe` TCB & strict workspace lints:** `#![forbid(unsafe_code)]` holds across 19/22 crates (with OS/GPU FFI isolated to `interlinked-sandbox`, `drongo-fs`, and `mia-gpu`), and `unwrap_used`, `expect_used`, `panic`, `todo`, `dbg_macro`, `redundant_clone`, and `cognitive_complexity` (`> 20`) are denied workspace-wide (`< 1,800` lines per `.rs` file).
3. **Cross-artifact version parity:** `Cargo.toml`, `manifest.json`, `README.md`, `RELEASE_NOTES.md`, and `wiki/Home.md` stay locked to `v21.3.0` (`interlinked validate-kit --target .`).
4. **Manifest & fitness authority:** Every core template (`40`), shim (`10`), stack (`19`), domain (`44`), preset (`23`), and `{{PLACEHOLDER}}` (`16`) is declared in [`manifest.json`](../manifest.json), while crate/Space layering is enforced via [`.agents/fitness.json`](../.agents/fitness.json).
5. **Fail-closed security gates:** Malformed `.agents/interlinked.toml` (or legacy `.agents/autonomy.json`), depth-exceeding JSON, unauthenticated non-loopback `--http` binds, disallowed HTTP `Origin` headers, Unicode homograph/BiDi payloads, expired PQ `AgentGrant`s, and path-traversal inputs fail closed (see [`docs/assurance-ledger.md`](./assurance-ledger.md)).
6. **Thin shims & lean hub:** `AGENTS.md` and `templates/core/AGENTS.md` stay strictly `< 100` lines; every shim in `templates/shims/` stays `<= 15` lines with zero duplicated rules.

## Decision & Failure History

- Official Master Specification (`v22.1` Zero-Dep Sovereign Forge, `mia-gpu` / `mia-ui` / `mia-gui` Stack & `Drongo` VCS Baseline): [`docs/SPECIFICATION.md`](./SPECIFICATION.md)
- Drive, Site, Notebook & Clean-Room Reference Design Archive (14 documents): [`docs/drive/README.md`](./drive/README.md)
- Architectural Decision Records: [`docs/decisions/0000-template.md`](./decisions/0000-template.md) · [`docs/decisions/0001-cli-engine-catalog-in-repo.md`](./decisions/0001-cli-engine-catalog-in-repo.md)
- Frontier CS & Agentic Engineering Theories: [`docs/frontier-theories.md`](./frontier-theories.md)
- Counterfactual Failure Memory: [`docs/decisions/TOMBSTONES.md`](./decisions/TOMBSTONES.md)
- Security & Threat Coverage: [`docs/assurance-ledger.md`](./assurance-ledger.md)
