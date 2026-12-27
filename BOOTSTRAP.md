# Agent Bootstrap Protocol

You are bootstrapping or expanding a **target repository** using templates from `interlinked`. Follow the applicable mode below. Do **not** edit files inside the `interlinked` repository itself.

---

## Quick Mode Check

- **Option 0 — Native v20 Binary (`interlinked init` — Recommended):** Install the zero-dependency Rust binary (`cargo install --path crates/interlinked-cli` or download from GitHub Releases), wire global ~1–2 ms hooks once across all 8 agent runtimes with `interlinked setup-global`, then bootstrap any repository into the thin 2-file layout (`AGENTS.md` + `.agents/interlinked.toml`) with `interlinked init --compile-gates` (and keep gates/shims current via `interlinked sync`). Fall back to `interlinked.py` Modes 1–4 below when no native binary is installed.
- **Zero-Typing CLI, 1-Command Init & Visual Control Center:** Running `python interlinked.py` with zero arguments opens an arrow-key interactive TUI wizard; `python interlinked.py init -y [--save-defaults]` runs a zero-JSON 1-command auto-detected bootstrap (persisting preferences to `~/.interlinked.json`); and `python .agents/interlinked.py ui` launches the local browser Visual Control Center.
- **Mode 1 — Full Bootstrap:** Target repo does not yet have `AGENTS.md` + `.agents/` installed → follow Phases 1–5 below.
- **Mode 2 — Incremental "Add Pack" (Day-N Expansion):** Target repo is *already* bootstrapped and the user wants to add stack packs (`templates/stacks/`), domain packs (`templates/domains/`), or a named preset from `manifest.json` →
  1. Read `manifest.json` (`packs`, `domains`, `presets`) and each requested pack's `pack.json`.
  2. Present a compact `CREATE / MERGE / SKIP` plan and ask: *"Reply `yes` to apply, or list any overrides."*
  3. Copy the pack's `files` into `.agents/rules/` and `.agents/skills/` (never silently overwriting custom rules).
  4. Append each pack's `indexEntries` under `## Installed Stack & Domain Packs` in **`.agents/INDEX.md`**—never inflate root `AGENTS.md`.
  5. Verify links and zero broken paths (via `python <tmp>/interlinked.py check --target .` if Python 3 is available), then hand off.
- **Mode 3 — Non-Destructive Upgrade (`interlinked.py upgrade`):** Target repo already has `.agents/interlinked.lock.json` (or `interlinked.py check-update --target .` reports `UPDATE_AVAILABLE`) and the user wants to pull newer `interlinked` rules/skills without overwriting custom `AGENTS.md`, `docs/`, or locally edited rules →
  1. Acquire the latest (or pinned tag/SHA) `interlinked` into OS temp (`$TMPDIR` / `$env:TEMP`) and confirm version delta via `python <tmp>/interlinked/interlinked.py check-update --target . --kit-root <tmp>/interlinked`.
  2. Preview with `python <tmp>/interlinked/interlinked.py upgrade --target . --dry-run`, confirm with the user, then run `python <tmp>/interlinked/interlinked.py upgrade --target .`.
  3. Unmodified spoke files update cleanly; locally customized spoke files are reported as `SKIP (customized)`; `.agents/INDEX.md` and `.agents/interlinked.lock.json` refresh automatically, followed by `check`. Remove `<tmp>`.
- **Mode 4 — Stealth / External-Repo Mode (`--stealth` via `.git/info/exclude`):** Working on an external OSS or enterprise repository where agent files cannot be committed → run `python <tmp>/interlinked.py apply --vars <os-tmp>/vars.json --target <target-repo> --stealth`. All installed files are routed into local-only `.git/info/exclude` (never modifying `.gitignore`), keeping `git status` 100% clean.
- **Zero-Write Read-Only Mode (`interlinked.py mcp`):** On strictly read-only codebases, run `python <tmp>/interlinked.py mcp --target <target-repo>` as a stdio MCP server exposing 15 read-only tools (`list_packs`, `read_rule`, `read_skill`, `run_check`, `run_cochange`, `check_update`, `context_budget`, `run_guard`, `scan_skills`, `repo_map`, `list_tasks`, `run_doctor`, `inspect_repo`, `analyze_impact`, `check_pr_scope`) with zero disk writes.
- **Vendored Day-2 Runtime & ACI Suite (`.agents/interlinked.py`):** `apply` embeds the single-file stdlib engine directly at `.agents/interlinked.py` (kept up to date automatically by Mode 3 `upgrade`, including in-place SHA-256 `<!-- interlinked:managed ... -->` org policy block updates) so every Day-2 sensor works offline in `<40 ms` after `<os-tmp>` is deleted: `orchestrate <plan|verify|status>` (default-on Multi-Agent Conductor sharding, `<25`-line Worker Briefs, and deterministic fan-in gates with `multiAgentDefault: true`), `ui` (local browser Visual Control Center), `doctor` (0–100 Harness Health Score), `pr-check` (deterministic PR readiness & scope isolation), `fragment` (`new`/`list`/`rollup` conflict-free parallel logs), `run -- <cmd>` (Silent Pass / Loud Fail + stuck-loop breaker), `map [--changed]` (PageRank symbol map), `impact` (reverse-dependent + co-change + test-impact selector), `tasks` (dependency DAG + `claim --files` parallel file leases), `verify [--changed]` (pack-seeded `.agents/fitness.json`), `scan-skills`, `budget`, `guard [--owner]`, `posture`, `install-hooks`, and `emit-ci`—plus `--emit-agents` native `.claude/agents/interlinked-{explorer,worker,verifier}.md` subagent roles and `--emit-commands` `/` slash-command palette (`/orchestrate`, `/doctor`, `/ship`, `/audit`, `/spec`, `/gc`, `/handoff`).

---

## Phase 1: Fetch Catalog & Personal Defaults

1. **Acquire latest `interlinked` cleanly into OS temp (1 step):**
   - If using an existing local `interlinked` checkout, check that it matches upstream `https://github.com/SamKeightley/interlinked` (`git fetch` / compare `manifest.json` `version` against upstream) before applying so you never bootstrap from a stale copy.
   - If pointed at GitHub rather than a local checkout, shallow-clone **once over HTTPS** into an explicit OS temp directory (`$TMPDIR/interlinked` on POSIX, `$env:TEMP\interlinked` on Windows—never inside the target repo so interrupted runs cannot leave nested clones behind):
     `git clone --depth 1 https://github.com/SamKeightley/interlinked.git <os-tmp>/interlinked`
     *(Optionally pin a release tag or commit SHA with `--branch <tag>` for reproducible team rollouts.)*
   - If using a private fork and standard clone fails auth, pass GitHub CLI credentials over HTTPS:
     `git -c "credential.helper=!gh auth git-credential" clone --depth 1 <url> <os-tmp>/interlinked`
     *(Avoid `gh repo clone` where SSH keys may be unconfigured, avoid unauthenticated `raw.githubusercontent.com` on private repos, and **never** redirect binary `.tar.gz` streams with Windows PowerShell `>`, which corrupts archives via UTF-16 encoding.)*
   - Delete `<os-tmp>/interlinked` during Phase 5. Only fall back to individual `raw.githubusercontent.com` / `gh api` reads if Git is unavailable.
2. Read `manifest.json` (`core`, `shims`, `packs`, `domains`, `presets`, `placeholders`).
3. Check for reusable personal defaults (if accessible) in `~/.interlinked.json` (or `defaults.json` in a local checkout; see `defaults.example.json` for schema). If present, apply those preferences automatically without re-asking.
4. Do not crawl unrelated boilerplate files before inspecting the target repo.

---

## Phase 2: Inspect the Target Repository

Before asking the user anything, inspect the **target repository** (read-only) to infer as much as possible. **Fast Path (Python 3 available):** Run `python <os-tmp>/interlinked/interlinked.py inspect --target <target-repo> --emit-vars <os-tmp>/vars.json --json` first to deterministically detect topology, stacks, preset/domains, candidate commands, clean-room/`#![no_std]` traits, sharded candidates, `.cursorignore` paths, and `~/.interlinked.json` defaults in `<60 ms` with zero token burn—then refine only the 3 judgment fields (`PROJECT_SUMMARY`, `CANONICAL_EXAMPLE_ROWS`, `KNOWN_LANDMINES`):

1. **Fast, bounded discovery (scale & topology):** List **depth-1 root entries** and read `.gitignore` (or use `git ls-files`) *before* any recursive inspection—never run unfiltered recursive directory scans over `target/`, `node_modules/`, `.git/`, `dist/`, `build/`, or large data/corpus folders *(note: in Windows PowerShell 5.1, `Get-ChildItem -Recurse -Exclude ...` does not prune excluded directories)*. Classify as **Greenfield**, **Standard Existing**, **Large Brownfield / Monorepo** (>50 source files or multi-package workspace), or **Multi-Repo Umbrella Workspace** (no root `.git`, containing independent child Git repos).
2. **Stack, workspace & policy signals:** Inspect manifests and configs (`Cargo.toml` including `[workspace]`, `package.json`, `pnpm-workspace.yaml`, `nx.json`, `turbo.json`, `pyproject.toml`, `go.mod`, `go.work`, `CMakeLists.txt`, `Makefile`, `justfile`, CI workflows, `.gitattributes`, `.editorconfig`, pinned toolchain files). Note any **Zero-Dependency / Clean-Room**, `#![forbid(unsafe_code)]`, or **cross-repo local-patch vs. pinned-rev** mechanics so they are captured explicitly in `AGENTS.md`.
3. **Host-verified executable commands (critical):** Extract exact install, dev, **single-test**, **affected/package test**, full test, lint/format, typecheck, and build commands—including exact package manager and runner flags. Keep commands portable for the developer's shell (avoid bash-only `&&` chains when targeting Windows PowerShell 5.1, and verify interpreter aliases such as `python` vs. OS store stubs like `python3` on Windows).
4. **Canonical example files & Legacy Quarantine:** In existing codebases, identify 1–3 exemplary files (for `AGENTS.md` Canonical Examples) and any obvious deprecated/legacy formats to list in **Legacy Quarantine**.
5. **Brownfield / Monorepo Signals (skip if greenfield):**
   - Identify up to 3 high-complexity subsystems that benefit from tiny sharded local `AGENTS.md` files (10–25 lines).
   - Spot generated, vendored, or large static-data/vector directories (e.g., `target/`, `dist/`, `generated/`, large binary assets/corpora/vectors) for `.cursorignore`.
6. **Existing files, generated primers & `.gitignore`:** Check which destination paths from `manifest.json` already exist (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.agents/`, `.cursor/`, `.github/copilot-instructions.md`, `docs/architecture.md`, `docs/assurance-ledger.md`, etc.) and whether `.agents/handoff.md` is ignored in `.gitignore`. Also detect (a) **CI-generated agent docs** (e.g., `AGENTS.*.md` verified byte-for-byte in CI—preserve as `SKIP` and cross-link), and (b) **separate `.github/.git` org repos** inside multi-repo parent directories.

---

## Phase 3: Pre-Selected Setup Card & Zero-Typing Multiple-Choice Confirm (Recognition over Recall)

**Do NOT interrogate the user with multi-part questionnaires or free-text prompts when structured UI choices exist.** Instead, make the single best opinionated selection using Phase 2 facts + any loaded `~/.interlinked.json` defaults + any preset named by the user:

1. **Auto-select defaults:**
   - **Preset / Packs:** Pick the matching language `packs` and best-fitting `presets` entry (or orthogonal `domains` by repo trait: crypto/wire → `crypto-and-protocols`; sockets/P2P → `networking-and-transport`; real-time/GPU/DSP/FFI → `systems-and-hardware`; parsers/codecs/compilers/provers → `parsers-compilers-and-provers`; concurrency/WAL → `concurrency-and-resilience`; web/UI/API/data/ops/legacy accordingly). Even when the user names a preset, note 1–2 extra detected orthogonal domains inline as optional add-ons if strongly indicated by the repo.
   - **Shims, Multi-Agent & `/` Slash Surfaces:** Use `shims` from `~/.interlinked.json` if present; otherwise pre-select `CLAUDE.md`, `.cursor/rules/agents.mdc`, and `.github/copilot-instructions.md` (omit `GEMINI.md` unless requested, since Antigravity reads `AGENTS.md` natively), alongside `multiAgentDefault: true`, `emitAgents: true` (`.claude/agents/interlinked-{explorer,worker,verifier}.md`), and `emitCommands: true` (`/orchestrate`, `/doctor`, `/ship`, `/audit`, `/spec`, `/gc`, `/handoff`). **Guardrail:** If the target root has no `.git` and `.github/.git` is a separate org repository, default `.github/copilot-instructions.md` and `.github/pull_request_template.md` to `SKIP` (flagging inline) so you never dirty an unrelated org repo.
   - **Git / PR & Extras:** Pre-select PR-first + zero AI attribution trailers (flagging any conflicting repo file like `CONTRIBUTING.md` inline as `[Default: zero AI trailers — override if desired]`), preserve CI-generated primers (e.g., `AGENTS.*.md`) as `SKIP` + cross-linked, and pre-select sharded `AGENTS.md` and `.cursorignore` on large brownfield repos.
2. **Present ONE compact Setup Card (5–7 bullets) + Grouped Plan (`<= 8` rows):**
   - **Detected:** Scale, stack, key invariants (e.g., clean-room / `#![no_std]`), & extracted commands summary.
   - **Pre-Selected Setup:** Multi-Agent (`ON`) · Shims, Subagent Roles & `/` Commands · Language Packs · Domain Packs (or Preset) · Git/PR Policy · Sharded `AGENTS.md` / `.cursorignore` / Legacy Quarantine.
   - **Grouped File Plan:** Concise `CREATE / MERGE / REPLACE / SKIP` table (grouping `.agents/rules/`, `.agents/skills/`, `.claude/agents/`, and slash commands cleanly).
   - **Only ask a direct question** if the repo is completely empty (1-line project summary) or if a genuine contradiction exists—always showing your pre-selected default.
3. **Zero-Typing Clickable Multiple-Choice Confirm:**
   - **When your host provides a native multiple-choice UI tool** (such as Antigravity `ask_question`, Claude Code `AskUserQuestion`, or IDE choice pills), present the Setup Card followed immediately by a **1-click multiple-choice prompt** instead of asking the user to type text:
     1. `(Recommended) Apply detected setup (Multi-Agent ON)`
     2. `Apply in Stealth Mode (local .git/info/exclude, zero git diff)`
     3. `Customize packs, posture, or slash-command shims`
   - **Plain-text terminal fallback:** Fall back to the 1-word prompt *only* in plain-text terminals without choice UI tools:
     > **Reply `yes` to apply this exact setup, or list any overrides (e.g., `stealth`, `skip copilot`, `add networking-and-transport`, `no sharded AGENTS`).**
4. **Express Mode (opt-in):** If the user explicitly asked for *"express mode / apply automatically"* (or set `autoApplyIfNoOverwrite: true` in `~/.interlinked.json`, or ran `python interlinked.py init -y`) **AND** zero existing files require `REPLACE` or `MERGE`, proceed directly to Phase 4 without pausing. Never silently overwrite existing files.

---

## Phase 4: Install & Tailor (Deterministic Fast Path Preferred)

Once approved, write the planned files into the **target repository**:

- **Preferred Fast Path (Python 3 available — cuts ~85–90% of token burn & latency):**
  1. Emit a compact `vars.json` in OS temp containing `"preset"`, `"packs"`, `"domains"`, `"shims"`, `"multiAgentDefault": true`, `"emitAgents": true` (native `.claude/agents/interlinked-{explorer,worker,verifier}.md` roles), `"emitCommands": true` (`/` slash-command palette: `/orchestrate`, `/doctor`, `/ship`, `/audit`, `/spec`, `/gc`, `/handoff`), `"emitGlobShims"` (`true` if the user wants zero-hop conditional `.cursor/rules/*.mdc`, `.claude/rules/*.md`, or `.github/instructions/*.instructions.md` pointers), optional `"posture": "standard"|"raised"|"locked"`, optional `"extends": "<org-overlay-dir>"` (for two-layer private organization overlays), optional `"stealth": true` (Mode 4), `"skipPaths"`, and `"placeholders"` (applying the **Non-Discoverable Filter** below). *(For quick CLI onboarding without custom placeholder prose, `python <os-tmp>/interlinked/interlinked.py init --target <target-repo> -y [--stealth] [--save-defaults]` auto-detects and applies in 1 command, or `python <os-tmp>/interlinked/interlinked.py` opens the zero-arg interactive TUI.)*
  2. Run `python <os-tmp>/interlinked/interlinked.py apply --vars <os-tmp>/vars.json --target <target-repo> --emit-agents --emit-commands` (add `--force` only if the user explicitly approved replacing an existing `AGENTS.md`, or `--stealth` for Mode 4). This deterministically copies all core/pack/shim files, emits native subagent role definitions and `/` slash commands, vendors `.agents/interlinked.py` (including `orchestrate <plan|verify|status>` and `ui`) for offline Day-2 execution, seeds `.agents/fitness.json` with stack/domain `fitnessDefaults`, writes `docs/decisions/TOMBSTONES.md` with exact LF endings, registers `.agents/INDEX.md`, merges `.gitignore` (or `.git/info/exclude` in stealth mode), writes `.agents/interlinked.lock.json` (`multiAgentDefault: true`), and runs `check` in `<50 ms`.
  3. Add any approved sharded local `AGENTS.md` files (10–25 lines) and `.cursorignore`, optionally emit a SHA-pinned CI gate via `python .agents/interlinked.py emit-ci --target <target-repo>` or open the Visual Control Center via `python .agents/interlinked.py ui --target <target-repo>` if requested, then prune any irrelevant rows in root `AGENTS.md`.
- **Fallback Pure-Agent Path (if Python 3 is unavailable):** Follow steps 1–8 below manually:

1. **Apply the Non-Discoverable Filter:** Every line in root and sharded `AGENTS.md` files must pass this test: *Could an agent infer this in 2 seconds from manifests or listing directories?* If yes, leave it out. Never write generic coding sermons, style rules already enforced by linters, exhaustive file trees, or volatile counts (file counts, LOC totals, or mutable module line ranges—which cause constant churn).
2. **Copy & render core files** from `templates/core/` to their `target` paths in `manifest.json` (including `.agents/INDEX.md`).
3. **Copy selected shims** from `templates/shims/` to their `target` paths (pointer files as-is—never OS symlinks, which break on Windows without symlink privileges).
4. **Apply selected stack & domain packs:**
   - Read each selected pack's `pack.json` from `manifest.json` (`packs` and `domains`).
   - Copy its `files` into `.agents/rules/` and `.agents/skills/`.
   - Append each pack's `indexEntries` under `## Installed Stack & Domain Packs` in **`.agents/INDEX.md`**—never bloat root `AGENTS.md` with pack lists.
   - Use language pack `recommendedCommands` as fallback patterns if the target repo does not yet define a single-test, affected-test, or lint/security command.
5. **Shard complex subdirectories (large repos / monorepos):** If approved, create minimal local `AGENTS.md` files (10–25 lines) inside high-complexity subsystems/packages for local-only commands, invariants, and landmines.
6. **Replace all `{{PLACEHOLDERS}}` & sync footer links:**
   - Fill every placeholder with verified facts from the target repo or user overrides.
   - For greenfield repos where commands or canonical examples do not exist yet, replace placeholders with crisp inline notes such as `TBD — populate after first module/test is added` rather than leaving raw `{{...}}` tokens behind.
   - Prune irrelevant rows/lines (e.g., omit `Affected / Package Test` on tiny single-package repos, omit `Typecheck` if no typechecker exists, remove `Legacy Quarantine` on greenfield repos), and update or omit `AGENTS.md` footer links if `.github/pull_request_template.md` or `docs/` was skipped or uses different filename casing (e.g., `PULL_REQUEST_TEMPLATE.md`).
7. **Line-ending & `.gitignore` hygiene:** Match the target repository's `.gitattributes` / `.editorconfig` / formatter line endings (especially `LF` on Windows), and ensure `.agents/handoff.md` is listed in `.gitignore` (create or append cleanly if approved).
8. **Preserve existing content on `MERGE`:** Keep all user-authored project rules, commands, and docs intact; avoid duplicating instructions already present.

---

## Phase 5: Verify & Hand Off

Before finishing, run these checks on the **target repository** (run `python .agents/interlinked.py doctor --target <target-repo>` when Python 3 is available—running `check`, pack-seeded `.agents/fitness.json` `verify`, `budget`, and `scan-skills` in one pass—or verify manually; use `impact` and `cochange` during Tier 2/3 planning and `validate-pack` when authoring Ring 2 custom packs):

1. **Zero leftover placeholders:** Search created/updated files for `\{\{[A-Z0-9_]+\}\}` *(strict uppercase token regex avoids false positives on language template syntax like Go `{{.ImportPath}}`)* and resolve any remaining tokens.
2. **Valid internal links, `INDEX.md`, & line endings:** Confirm every relative path in `AGENTS.md`, sharded `AGENTS.md` files, `.agents/INDEX.md`, `docs/`, `.agents/rules/`, and `.agents/skills/` resolves on disk (with exact filename casing), every installed pack is listed in `.agents/INDEX.md`, and created files honor the repo's line-ending policy (`LF` vs `CRLF`).
3. **Strict token budget check:** Confirm root `AGENTS.md` is **under 100 lines** (ideally ~50–65 lines), contains no generic filler, and that no shim duplicates rules from `AGENTS.md`.
4. **Non-regression & cleanup:** Confirm no application source files were accidentally altered (e.g., check `git status` if Git is initialized), and delete any temporary `interlinked` clone created in Phase 1.

Finish with a short summary:
- Files created, merged, or skipped (including any stack/domain packs and sharded `AGENTS.md` files).
- Recommended **Day-1 Quality Ratchet** checks to wire into CI if missing.
- Suggested next step: recommend committing the verified bootstrap cleanly on its own commit/branch (and using `session-handoff` before chaining heavy multi-agent audits or Tier 3 remediation so context stays lean), then starting work or running `convergent-audit`, `architecture-review`, `mutation-tdd`, or domain audits.
