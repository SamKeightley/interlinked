# Agent Bootstrap Protocol

You are bootstrapping or expanding a **target repository** using templates from this boilerplate repository. Follow the applicable mode below. Do **not** edit files inside the boilerplate repository itself.

---

## Quick Mode Check

- **Mode 1 — Full Bootstrap:** Target repo does not yet have `AGENTS.md` + `.agents/` installed → follow Phases 1–5 below.
- **Mode 2 — Incremental "Add Pack" (Day-N Expansion):** Target repo is *already* bootstrapped and the user wants to add one or more stack packs (`templates/stacks/`) or domain packs (`templates/domains/`) →
  1. Read `manifest.json` (`packs` and `domains`) and each requested pack's `pack.json`.
  2. Present a brief `CREATE / MERGE / SKIP` file plan and wait for approval.
  3. Copy the pack's `files` into `.agents/rules/` and `.agents/skills/` (never overwriting custom rules silently).
  4. Append the pack's `indexEntries` under `## Installed Stack & Domain Packs` in **`.agents/INDEX.md`**—do **not** inflate root `AGENTS.md`.
  5. Verify links and zero broken paths, then hand off.

---

## Phase 1: Load the Catalog (1 Read)

1. Read `manifest.json` in this boilerplate repository.
2. Use `manifest.json` as your index of `core` files, optional `shims`, language `packs`, opt-in `domains`, and `placeholders`. Do not crawl unrelated boilerplate files before inspecting the target repo.

---

## Phase 2: Inspect the Target Repository

Before asking the user anything, inspect the **target repository** (read-only) to infer as much as possible:

1. **Project scale & mode:** Classify the repo as **Greenfield** (empty/brand new), **Standard Existing**, or **Large Brownfield / Monorepo** (multi-crate, multi-package workspace, or >50 source files). Check if Git is initialized.
2. **Stack, workspace & policy signals:** Inspect manifests and configs (`Cargo.toml` including `[workspace]`, `package.json`, `pnpm-workspace.yaml`, `nx.json`, `turbo.json`, `pyproject.toml`, `go.mod`, `go.work`, `CMakeLists.txt`, `Makefile`, `justfile`, CI workflows, `.gitattributes`, pinned toolchain files like `rust-toolchain.toml`/`.nvmrc`/`.python-version`). Note if the repo enforces a **Zero-Dependency / Clean-Room** policy (e.g., zero external `crates.io` deps or `#![forbid(unsafe_code)]`) so you record that invariant explicitly in `AGENTS.md`.
3. **Executable commands (critical):** Extract exact install, dev, **single-test**, **affected/package test** (for workspaces/monorepos), full test, lint/format, typecheck, and build commands—including exact package manager and runner flags.
4. **Canonical example files:** In existing codebases, identify 1–3 clean, representative files (e.g., an API route, service module, UI view, or test file) that exemplify the repo's real idioms—so `AGENTS.md` points to code instead of prose style rules.
5. **Brownfield / Monorepo Signals (skip if greenfield):**
   - Identify the 2–3 most complex packages/subsystems that warrant tiny sharded local `AGENTS.md` files (10–25 lines) instead of bloating the root file.
   - Spot generated, vendored, or heavy build/migration directories (e.g., `dist/`, `target/`, `generated/`, `migrations/`, vendor folders) that should be excluded from agent search/context (e.g., via `.cursorignore` or workspace ignore settings).
6. **Existing agent/doc files & `.gitignore`:** Check whether any destination paths from `manifest.json` already exist (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.agents/`, `.cursor/`, `.github/copilot-instructions.md`, `docs/architecture.md`, `docs/assurance-ledger.md`, etc.) and whether `.agents/handoff.md` is ignored in `.gitignore`.

---

## Phase 3: Clarify Gaps & Present a File Plan (Wait for Approval)

Ask **only** what you could not infer from Phase 2 (keep it to 2–5 short questions max):

- **Project summary** (only if greenfield or no README/description): 1–2 sentence description of what the project will be and its intended stack.
- **Agent shims:** Ask which coding agents will be used so you only install needed shims from `manifest.json` (`shims`).
  - *Note:* Antigravity and Codex natively read `AGENTS.md` and `.agents/` — `GEMINI.md` is only needed if the user also uses tools that strictly require `GEMINI.md`.
- **Trait-based pack selection:** Recommend matching language `packs` and relevant orthogonal `domains` based on what the codebase *actually does* (not arbitrary project labels):
  - *Testing / Quality:* `testing-architecture`, `architecture-health`
  - *Web / UI / Interfaces:* `ui-engineering`, `web-engineering`, `api-design`
  - *Data / Ops / Legacy:* `data-migrations`, `observability`, `devops-release`, `legacy-migration`
  - *Systems Traits:* handles crypto/keys/wire protocols/deterministic state → `crypto-and-protocols`; sockets/P2P/RPC/transport/DoS/partitions → `networking-and-transport`; real-time loops/GPU/audio DSP/embedded/drivers/FFI → `systems-and-hardware`; parsers/codecs/DSLs/analyzers/compilers/provers → `parsers-compilers-and-provers`; multi-threaded/async/backpressure/crash-safe storage → `concurrency-and-resilience`.
- **Git / PR & history policy:** Confirm whether to keep the default **PR-first policy** (short-lived branches, atomic Conventional Commits, Draft PRs, zero AI attribution trailers) and, for existing repos with messy history, present the risk-stratified options (Controlled History Rewrite with `git bundle` backup for solo/private repos vs. Clean Forward Epoch + `.git-blame-ignore-revs` for shared/public repos).
- **Brownfield-specific questions (only for existing/large repos):**
  - **Legacy Quarantine:** Which directories or old patterns must agents **NOT** imitate (and what should they mirror instead)?
  - **Crown Jewels / Landmines:** Which 2–3 subsystems have the highest blast radius or non-obvious environment/tool traps?

Alongside your questions, present a concise **Bootstrap Plan** listing every target file and its action:
- `CREATE` — file does not exist in target repo.
- `MERGE` — file exists; preserve existing project-specific content and integrate missing sections cleanly.
- `SKIP` — file exists and should be left untouched (explain why).
- Also note if you will append `.agents/handoff.md` to `.gitignore`, recommend `.gitattributes` (`* text=auto eol=lf`) and pinned toolchain files if missing, propose any sharded subdirectory `AGENTS.md` files (for large workspaces), or suggest context-exclusion patterns (e.g., `.cursorignore`) for generated/vendored directories.

**Non-Destructive Rule:** Never silently overwrite existing files in the target repository. Wait for the user's answers/approval before writing.

---

## Phase 4: Install & Tailor (Apply the Non-Discoverable Filter)

Once approved, write the planned files into the **target repository**:

1. **Apply the Non-Discoverable Filter:** Every line in root `AGENTS.md` must pass this test: *Could an agent infer this in 2 seconds from manifests or listing directories?* If yes, leave it out. Never write generic coding sermons, style rules already enforced by linters, or exhaustive file trees.
2. **Copy & render core files** from `templates/core/` to their `target` paths in `manifest.json` (including `.agents/INDEX.md`).
3. **Copy selected shims** from `templates/shims/` to their `target` paths. (Use the pointer files as-is—do **not** use OS symlinks, which break on Windows without symlink privileges.)
4. **Apply selected stack & domain packs** (if any):
   - Read each selected pack's `pack.json` from `manifest.json` (`packs` and `domains`).
   - Copy its `files` into `.agents/rules/` and `.agents/skills/`.
   - Append each pack's `indexEntries` under `## Installed Stack & Domain Packs` in **`.agents/INDEX.md`**—never bloat root `AGENTS.md` with pack lists.
   - Use language pack `recommendedCommands` as reference patterns if the target repo does not yet define a single-test, affected-test, or lint/security command.
5. **Shard complex subdirectories (large repos / monorepos):** If approved, create minimal local `AGENTS.md` files (10–25 lines) inside high-complexity subsystems/packages (e.g., `crates/core/`, `db/migrations/`, `infra/`) for local-only commands, invariants, and landmines instead of inflating the root file.
6. **Replace all `{{PLACEHOLDERS}}`:**
   - Fill every placeholder with verified facts from the target repo or user answers.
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
4. **Non-regression check:** Confirm no application source files were accidentally altered (e.g., check `git status` if Git is initialized).

Finish with a short summary:
- Files created, merged, or skipped (including any stack/domain packs and sharded `AGENTS.md` files).
- Recommended **Day-1 Quality Ratchet** checks to wire into CI (strict compiler/types, complexity cap, `jscpd` clone ceiling, dead-code check, security/SCA gate).
- Suggested next step (e.g., *"Ready to start building—or run `convergent-audit`, `architecture-review`, `mutation-tdd`, or `ui-audit` on a target module."*).
