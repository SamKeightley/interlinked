# Release Notes — `interlinked`

Conflict-free release fragments live in [`release_notes/`](./release_notes/README.md) and roll up into this file.

<!-- interlinked:fragments -->

## v21.3.0 (2026-12-29)

- **Catalog count lock (live tree):** Authoritative `manifest.json` arrays are **40 core items, 19 stacks, 44 domains, and 23 presets**. Later pack landings (`react-native-modern` plus the seven additional domain packs) are registered in the manifest even where older v21.3 notes still quoted 18/37.
- **Added (First-Principles Catalog Expansion, 18/18 Stack Parity & Epistemic Distillation):** Expanded the catalog to **34 core items, 18 stacks, 37 domains, and 23 presets**:
  - **New Stack & Domain Packs + 4 Presets:** Added the `blood` stack pack, `kernel-and-driver-engineering`, `compiler-and-toolchain-internals`, `media-audio-video` (`media-pipeline-audit`), `document-typography-and-layout` (`document-and-layout-audit` + OOXML/PDF/shaping reference matrix), `cad-geometry-and-procedural` (`geometry-and-cad-audit`), and `virtualization-and-sandboxing` (`sandbox-and-vmm-audit`), plus the `media-pipeline`, `document-and-publishing`, `cad-and-vector-studio`, and `virtualization-and-sandbox` presets and automatic repository detection in `interlinked inspect` / `init`.
  - **New Core & Domain Skills + 18/18 Stack Skill & Fitness Parity:** Added core `pr-feedback-and-ci-resolve` (bounded failing-CI log triage, local repro, GraphQL review-thread triage, and lossless `--body-file` PR updates) and `ai-and-agent-systems` `distill-skill` (prior-delta filtering, additive-overlay anti-shadowing, and pre-sealed blind holdout verification), while equipping all 18 stack packs with active `PASS`/`BLOCKED` audit skills and linear-time `NfaRegex` `fitnessDefaults` gates (including `.metal` shader detection).
  - **Epistemic Contrast, Instrumental AI Testimony & Frontier Dataset/RL Laws:** Formalized Theory 17 in `docs/frontier-theories.md` (unifying Fricker's Fake-Testimony & No-Buck-Passing Invariant, Yang et al.'s Anchored Epistemic Contrast Law, and Baumann's Contrastive Sibling Bounds) alongside distilled feature-extraction, RLVR/GRPO, consumer-side restart-survival verification, and strict YAML 1.2 frontmatter validation gates.
- **Performance & Correctness (Mega-Repo Engine Hardening):** Closed remaining `v21.2.0` mega-repo gaps on `vectorcraft`, `artcraft-services`, `nixpkgs`, `linux`, and `llvm-project`:
  - **`$O(|\text{diff}|)$ `verify --changed`:** Filtered verification now resolves only the changed path set instead of listing the whole tree, skips binary/media extensions before open, and reuses shared Rust/Python scrubbers to drop doctest/string/PEM-comment/`AKIA…EXAMPLE` false positives.
  - **Single-pass `map` graph:** Builds the reference graph once, raises the source cap to `2 MiB`, de-prioritizes `vendor/` PageRank, bounds topology/impact JSON with exact counts, locality-disambiguates multi-arch `#include`s, and adds `.blood`/`.nix`/`.td`/`.def`/`.mts`/WGSL/Metal/WIT plus tokenized `$O(1)$` test-stem impact.
  - **Deterministic Day-1 CLI:** Sorted BFS pack detection (`Kbuild`, Cargo-less `rust/kernel/`, Nixpkgs `pkgs/` guard, exact `*.ext` globs), single-subprocess dirty-file collection, preserved `AGENTS.md` budget ratchet, case-exact PR-template links, Day-1 brownfield fitness quarantine, pinned upstream hashes when `upgrade` skips unlocked custom files, and `init -y` / `<cmd> --help` / `hook --agent` ergonomics.
- **Security & Engine Hardening:** Added strict YAML 1.2 frontmatter scalar validation (`validate_frontmatter_yaml12`) across rules, skills, and frontmatter shims; case-folded file-lease, governance, and target-confinement enforcement (`HOST_FS_CASE_INSENSITIVE`, `GlobMatcher::compile_for_fs`, interior symlink skipping); subdirectory `cargo:rerun-if-changed` tracking in `interlinked-core/build.rs`; and hermetic registry directory purging on `sync`.

## v21.2.0 (2026-12-29)

- **Performance (Mega-Repo Performance Engine):** Scaled repository discovery, verification, code-graph mapping, and lifecycle hooks to `80k–200k+`-file monorepos (`torvalds/linux`, `llvm/llvm-project`, `NixOS/nixpkgs`, and `storytold` scale):
  - **Git-Index Fast-Path & Zero-Stat Discovery:** `git ls-files -z` index discovery skips `.gitignore`d build artifacts and tracked symlinks without `stat` storms; `detect` uses `DirEntry::file_type()` and single-open bounded UTF-8 probes (`read_utf8_bounded_single_open`) to eliminate redundant `stat` and `CreateFileW` syscalls.
  - **USL-Bounded Parallel Scanning & Zero-Alloc Prefilters:** Lock-free `std::thread::scope` parallel file scanning paired with zero-allocation `GlobMatcher` and literal-anchored `NfaRegex` prefilters.
  - **In-Memory `verify` & $O(|\text{diff}|)$ Enforced Stop Gate:** Pre-read fitness rule eligibility gating, thread-safe memoized per-directory case-exact Markdown link validation in `verify`, and Git-dirty (`git status --porcelain=v1 -z -uall`) diff-scoped `stop_gate = "enforce"` verification (`< 35 ms` on `120k–175k`-file LLVM/Nixpkgs checkouts).
  - **Streaming `< 100 MiB` Parallel `map` & $O(V+E)$ Graph Core:** Parallel streaming `map` symbol extraction with $O(1)$ C/C++ `#include` and Go package suffix indexes plus $O(V+E)$ bucket-queue $k$-core degeneracy ordering.
  - **Auto-Vectorized Release Profile:** Upgraded `[profile.release]` to `opt-level = 3` and `lto = "fat"` (`codegen-units = 1`, `overflow-checks = true`) unlocking whole-program cross-crate LTO inlining, loop unrolling, and `AVX2`/`SSE2`/`NEON` auto-vectorization.

## v21.1.0

- **Security:** Hardened dogfood policy, OS sandbox, and bounded `interlinked mcp --http` worker-pool execution, unified secret scanning in `interlinked-core`, and replaced `.agents/hooks.json` with the canonical v1 Antigravity schema (eliminating `--target ..` parent-directory escape).
- **Added:** Linear-time Thompson-NFA `.agents/fitness.json` enforcement (`importRules`, `bannedPatterns`, `maxFileLines`, `maxAgentLines`) in `interlinked verify` / `interlinked_verify`, import-anchored + Cargo workspace crate-DAG resolution in `interlinked map` & `interlinked impact`, and `~/.interlinked.json` personal defaults + full 16-placeholder template rendering in `init` / `apply`.
- **Changed:** Dogfooded `.agents/interlinked.toml` and `deny.toml` (retiring dual-config `.agents/autonomy.json` from Ring 0 while preserving read-only legacy auto-migration), widened Rust `fitnessDefaults` globs to `{src,crates}/**/*.rs`, normalized all repository text files to strict LF, hardened `scripts/install.ps1` (WOW64 64-bit host detection, in-use `interlinked.exe` rename upgrade avoiding `ERROR_SHARING_VIOLATION`, persistent user `PATH` hint), and decomposed workspace monoliths below the 1,800-line module cap.

## v21.0.0

- **Added:** **Streamable HTTP Remote MCP Connector (`interlinked mcp --http`)** for **Google Gemini Custom MCP Connectors** and cloud agents (`POST` / `DELETE` / `OPTIONS /mcp` + stateless `405` on `GET /mcp`, fixed-time SHA-256 Bearer token auth via `--auth-token` / `INTERLINKED_MCP_TOKEN`, `Origin` allowlisting, `Mcp-Session-Id`), expanding the MCP server to **14 read-only tools** (adding stateless `interlinked_check_diff` cloud diff oracle, `interlinked_scan_skills`, and `interlinked_catalog`), `interlinked://*` catalog/theory **resources**, and `interlinked_*` workflow **prompts** (`interlinked_review`, `interlinked_audit`, `interlinked_spec`, `interlinked_architect`).
- **Added:** 5-target prebuilt GitHub Release binary matrix (`linux-x86_64`, `linux-arm64`, `macos-arm64`, `macos-x86_64`, `windows-x86_64`) with `SHA256SUMS.txt` and zero-dependency SHA-256-verified installers (`scripts/install.sh` and `scripts/install.ps1`) with automatic `cargo install` source fallback.
- **Changed:** **100% Pure-Rust Consolidation (Zero Python Runtime):** Migrated `validate-kit`, `validate-pack`, `scan-skills`, `install-hooks` (all 9 runtimes), and the 3-arm `eval` benchmark harness into the zero-dependency 7-crate Rust workspace, retired all Python scripts/tests/bundlers (`interlinked.py`, `src/interlinked/`, `scripts/build_bundle.py`, `evals/run_eval.py`, `tests/*.py`), and added a CI gate enforcing zero tracked `.py` files.

## v20.0.0

- **Added:** Zero-dependency 7-crate Rust 2024 native engine (`interlinked`: `interlinked-core`, `interlinked-policy`, `interlinked-jit`, `interlinked-gates`, `interlinked-sandbox`, `interlinked-mcp`, `interlinked-cli`) with `#![forbid(unsafe_code)]` across 6/7 crates and cross-OS GitHub Releases binaries (`release.yml`).
- **Added:** Thin 2-file repo layout (`AGENTS.md` + fail-closed `.agents/interlinked.toml`), global 8-runtime hook wiring (`interlinked setup-global`), ~1–2 ms lifecycle hooks with 12 3-line JIT micro-cards, repo-confined deterministic `compile-gates`, quarantined OS sandbox HAL (Windows Job Objects, macOS Seatbelt, Linux `NO_NEW_PRIVS` + Landlock, secret env scrubbing, threaded pipe draining, hard timeouts), and native MCP stdio server + `distill`.
- **Changed:** Extended `.github/workflows/validate.yml` with a 3-OS (`ubuntu-latest`, `windows-latest`, `macos-latest`) `rust-workspace` CI job (`cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test --workspace`) while keeping the zero-install `interlinked.py` Python runtime (30 CLI commands) fully supported as a fallback.

## v19.1.0 (2026-04-17)

- **Changed:** Dogfooded `interlinked` governance onto itself: modularized `src/interlinked/` source built deterministically into single-file `interlinked.py` via `scripts/build_bundle.py`, added `pyproject.toml`, `.gitattributes`, `.github/pull_request_template.md`, Mode-B `.agents/fitness.json` & `.agents/autonomy.json`, and living `docs/` (`architecture.md`, `assurance-ledger.md`, `decisions/0000-template.md`, `decisions/TOMBSTONES.md`).
- **Changed:** Upgraded `.github/workflows/validate.yml` with bundle-parity enforcement, a 3-OS (`ubuntu-latest`, `windows-latest`, `macos-latest`) SHA-pinned test matrix, and a targeted `ruff` security/correctness lint job.
- **Fixed:** Synced `wiki/Home.md` version (`v19.1.0`) and core item count (`32 core items`), tightened `README.md` lead-in prose, and bounded all `subprocess.run` calls in `evals/run_eval.py` with explicit `timeout=120`.

## v19.0.0

- **Added:** GPUI and Delta engineering craft updates alongside hardened autonomy (`autonomy simulate`, Unicode homograph/BiDi guard, control-plane mutation protection, fail-closed config), JSON Schema Draft 2020-12 `schema` emitter, `--owner-pid` liveness-coupled task leases, and `scan-skills` invocation-flag validation.

## v18.0.0 – v18.0.2

- **Added:** Native lifecycle hooks across all 9 runtimes (`antigravity`, `claude`, `cursor`, `opencode`, `gemini`, `codex`, `copilot`, `windsurf`, `git`) with unified `hook` dispatcher and `install-hooks` non-destructive installer.
- **Changed:** Clarified clean-room idea-vs-expression copyright boundaries in rules (`v18.0.1`–`v18.0.2`).

## v17.0.0

- **Added:** Per-repo `L0`–`L4` autonomy profiles, command-family allowlist/denylist registry (`.agents/autonomy.json`), Antigravity native hooks, and tamper-evident Proof-of-Use telemetry receipts (`.agents/.receipt.json`).

## v16.0.0 – v16.1.0

- **Added:** Default-on multi-agent `orchestrate` pipeline (`plan`/`verify`/`status`), 0-arg interactive TUI wizard, `init -y`, CSRF-guarded localhost `127.0.0.1` Visual Control Center (`ui`), slash-command/subagent emitters, and continuous approved-plan execution with non-blocking `[ASSUMPTION]` defaults.
- **Fixed:** Normalized CRLF line endings when comparing managed spoke SHA-256 hashes on Windows (`v16.0.1`).
