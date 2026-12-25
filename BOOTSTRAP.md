# Agent Bootstrap Protocol

You are bootstrapping or expanding a **target repository** using templates from `interlinked`. Follow the applicable mode below. Do **not** edit files inside the `interlinked` repository itself.

---

## Quick Mode Check

- **Mode 1 — Full Bootstrap:** Target repo does not yet have `AGENTS.md` + `.agents/` installed → follow Phases 1–5 below.
- **Mode 2 — Incremental "Add Pack" (Day-N Expansion):** Target repo is *already* bootstrapped and the user wants to add stack packs (`templates/stacks/`), domain packs (`templates/domains/`), or a named preset from `manifest.json` →
  1. Read `manifest.json` (`packs`, `domains`, `presets`) and each requested pack's `pack.json`.
  2. Present a compact `CREATE / MERGE / SKIP` plan and ask: *"Reply `yes` to apply, or list any overrides."*
  3. Copy the pack's `files` into `.agents/rules/` and `.agents/skills/` (never silently overwriting custom rules).
  4. Append each pack's `indexEntries` under `## Installed Stack & Domain Packs` in **`.agents/INDEX.md`**—never inflate root `AGENTS.md`.
  5. Verify links and zero broken paths, then hand off.

---

## Phase 1: Fetch Catalog & Personal Defaults

1. **Acquire `interlinked` (if remote):** If pointed at `https://github.com/SamKeightley/interlinked` rather than a local clone, shallow-clone it once into a temporary directory (`git clone --depth 1 https://github.com/SamKeightley/interlinked.git <tmp-interlinked>`) so all template reads and copies are fast and exact (remove `<tmp-interlinked>` in Phase 5). If Git clone is unavailable, fetch files directly from `https://raw.githubusercontent.com/SamKeightley/interlinked/main/<path>`.
2. Read `manifest.json` (`core`, `shims`, `packs`, `domains`, `presets`, `placeholders`).
3. Check for reusable personal defaults (if accessible) in `~/.interlinked.json` (or `defaults.json` in a local checkout; see `defaults.example.json` for schema). If present, apply those preferences automatically without re-asking.
4. Do not crawl unrelated boilerplate files before inspecting the target repo.

---

## Phase 2: Inspect the Target Repository

Before asking the user anything, inspect the **target repository** (read-only) to infer as much as possible:

1. **Project scale & mode:** Classify as **Greenfield**, **Standard Existing**, or **Large Brownfield / Monorepo** (multi-crate, multi-package workspace, or >50 source files). Check if Git is initialized.
2. **Stack, workspace & policy signals:** Inspect manifests and configs (`Cargo.toml` including `[workspace]`, `package.json`, `pnpm-workspace.yaml`, `nx.json`, `turbo.json`, `pyproject.toml`, `go.mod`, `go.work`, `CMakeLists.txt`, `Makefile`, `justfile`, CI workflows, `.gitattributes`, pinned toolchain files). Note any **Zero-Dependency / Clean-Room** or `#![forbid(unsafe_code)]` invariants so they are captured explicitly in `AGENTS.md`.
3. **Executable commands (critical):** Extract exact install, dev, **single-test**, **affected/package test**, full test, lint/format, typecheck, and build commands—including exact package manager and runner flags.
4. **Canonical example files & Legacy Quarantine:** In existing codebases, identify 1–3 exemplary files (for `AGENTS.md` Canonical Examples) and any obvious deprecated/legacy formats to list in **Legacy Quarantine**.
5. **Brownfield / Monorepo Signals (skip if greenfield):**
   - Identify up to 3 high-complexity subsystems that benefit from tiny sharded local `AGENTS.md` files (10–25 lines).
   - Spot generated, vendored, or large static-vector directories (e.g., `target/`, `dist/`, `generated/`, large vendored test vectors) for `.cursorignore`.
6. **Existing files & `.gitignore`:** Check which destination paths from `manifest.json` already exist (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.agents/`, `.cursor/`, `.github/copilot-instructions.md`, `docs/architecture.md`, `docs/assurance-ledger.md`, etc.) and whether `.agents/handoff.md` is ignored in `.gitignore`.

---

## Phase 3: Pre-Selected Setup Card & One-Word Confirm (Zero Interrogation)

**Do NOT interrogate the user with multi-part questionnaires.** Instead, make the single best opinionated selection using Phase 2 facts + any loaded `~/.interlinked.json` defaults + any preset named by the user:

1. **Auto-select defaults:**
   - **Preset / Packs:** Pick the matching language `packs` and best-fitting `presets` entry (or orthogonal `domains` by repo trait: crypto/wire → `crypto-and-protocols`; sockets/P2P → `networking-and-transport`; real-time/GPU/DSP/FFI → `systems-and-hardware`; parsers/codecs/compilers/provers → `parsers-compilers-and-provers`; concurrency/WAL → `concurrency-and-resilience`; web/UI/API/data/ops/legacy accordingly).
   - **Shims:** Use `shims` from `~/.interlinked.json` if present; otherwise pre-select `CLAUDE.md`, `.cursor/rules/agents.mdc`, and `.github/copilot-instructions.md` (omit `GEMINI.md` unless requested, since Antigravity reads `AGENTS.md` natively).
   - **Git / PR & Extras:** Pre-select PR-first + zero AI attribution trailers (flagging any conflicting repo file like `CONTRIBUTING.md` inline as `[Default: zero AI trailers — override if desired]`), plus sharded `AGENTS.md` and `.cursorignore` on large brownfield repos.
2. **Present ONE compact Setup Card (5–7 bullets) + Grouped Plan (`<= 8` rows):**
   - **Detected:** Scale, stack, key invariants (e.g., clean-room / `#![no_std]`), & extracted commands summary.
   - **Pre-Selected Setup:** Shims · Language Packs · Domain Packs (or Preset) · Git/PR Policy · Sharded `AGENTS.md` / `.cursorignore` / Legacy Quarantine.
   - **Grouped File Plan:** Concise `CREATE / MERGE / REPLACE / SKIP` table (grouping `.agents/rules/` and `.agents/skills/` into 1 row each).
   - **Only ask a direct question** if the repo is completely empty (1-line project summary) or if a genuine contradiction exists—always showing your pre-selected default.
3. **End with a one-word confirmation prompt:**
   > **Reply `yes` to apply this exact setup, or list any overrides (e.g., `skip copilot`, `add networking-and-transport`, `no sharded AGENTS`).**
4. **Express Mode (opt-in):** If the user explicitly asked for *"express mode / apply automatically"* (or set `autoApplyIfNoOverwrite: true` in `~/.interlinked.json`) **AND** zero existing files require `REPLACE` or `MERGE`, proceed directly to Phase 4 without pausing. Never silently overwrite existing files.

---

## Phase 4: Install & Tailor (Apply the Non-Discoverable Filter)

Once approved, write the planned files into the **target repository**:

1. **Apply the Non-Discoverable Filter:** Every line in root `AGENTS.md` must pass this test: *Could an agent infer this in 2 seconds from manifests or listing directories?* If yes, leave it out. Never write generic coding sermons, style rules already enforced by linters, or exhaustive file trees.
2. **Copy & render core files** from `templates/core/` to their `target` paths in `manifest.json` (including `.agents/INDEX.md`).
3. **Copy selected shims** from `templates/shims/` to their `target` paths (pointer files as-is—never OS symlinks, which break on Windows without symlink privileges).
4. **Apply selected stack & domain packs:**
   - Read each selected pack's `pack.json` from `manifest.json` (`packs` and `domains`).
   - Copy its `files` into `.agents/rules/` and `.agents/skills/`.
   - Append each pack's `indexEntries` under `## Installed Stack & Domain Packs` in **`.agents/INDEX.md`**—never bloat root `AGENTS.md` with pack lists.
   - Use language pack `recommendedCommands` as fallback patterns if the target repo does not yet define a single-test, affected-test, or lint/security command.
5. **Shard complex subdirectories (large repos / monorepos):** If approved, create minimal local `AGENTS.md` files (10–25 lines) inside high-complexity subsystems/packages for local-only commands, invariants, and landmines.
6. **Replace all `{{PLACEHOLDERS}}`:**
   - Fill every placeholder with verified facts from the target repo or user overrides.
   - For greenfield repos where commands or canonical examples do not exist yet, replace placeholders with crisp inline notes such as `TBD — populate after first module/test is added` rather than leaving raw `{{...}}` tokens behind.
   - Prune irrelevant rows/lines (e.g., omit `Affected / Package Test` on tiny single-package repos, omit `Typecheck` if no typechecker exists, remove `Legacy Quarantine` on greenfield repos).
7. **Gitignore ephemeral handoffs:** Ensure `.agents/handoff.md` is listed in the target repo's `.gitignore` (create or append cleanly if approved).
8. **Preserve existing content on `MERGE`:** Keep all user-authored project rules, commands, and docs intact; avoid duplicating instructions already present.

---

## Phase 5: Verify & Hand Off

Before finishing, run these checks on the **target repository**:

1. **Zero leftover placeholders:** Search created/updated files for `{{` or `}}` and resolve any remaining template tokens.
2. **Valid internal links, `INDEX.md`, & example pointers:** Confirm every relative path in `AGENTS.md`, `.agents/INDEX.md`, `.agents/rules/`, and `.agents/skills/` resolves on disk and every installed pack is listed in `.agents/INDEX.md`.
3. **Strict token budget check:** Confirm root `AGENTS.md` is **under 100 lines** (ideally ~50–65 lines), contains no generic filler, and that no shim duplicates rules from `AGENTS.md`.
4. **Non-regression & cleanup:** Confirm no application source files were accidentally altered (e.g., check `git status` if Git is initialized), and delete any temporary `interlinked` clone created in Phase 1.

Finish with a short summary:
- Files created, merged, or skipped (including any stack/domain packs and sharded `AGENTS.md` files).
- Recommended **Day-1 Quality Ratchet** checks to wire into CI if missing.
- Suggested next step (e.g., *"Ready to build—or run `convergent-audit`, `architecture-review`, `mutation-tdd`, or `protocol-audit`."*).
