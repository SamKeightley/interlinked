# Agent Bootstrap Protocol

You are bootstrapping a **target repository** using templates from this boilerplate repository. Follow this protocol in order. Do **not** edit files inside the boilerplate repository itself.

---

## Phase 1: Load the Catalog (1 Read)

1. Read `manifest.json` in this boilerplate repository.
2. Use `manifest.json` as your index of `core` files, optional `shims`, available `packs`, and `placeholders`. Do not crawl unrelated boilerplate files before inspecting the target repo.

---

## Phase 2: Inspect the Target Repository

Before asking the user anything, inspect the **target repository** (read-only) to infer as much as possible:

1. **Project state:** Is the repo greenfield/empty or an existing codebase? Is Git initialized?
2. **Stack & tooling:** Inspect manifests and configs (`package.json`, `pyproject.toml`, `Cargo.toml`, `go.mod`, `Makefile`, `justfile`, `wrangler.toml`/`wrangler.jsonc`, `Dockerfile`, CI workflows, etc.).
3. **Executable commands (critical):** Extract exact install, dev, **single-test**, full test, lint/format, typecheck, and build commands—including non-obvious package manager or runner flags (e.g., `pnpm` vs `npm`, `uv` vs `pip`, `vitest run <file>`, `pytest <file> -k <name>`, `cargo test <name>`).
4. **Canonical example files:** In existing codebases, identify 1–3 clean, representative files (e.g., an API route, service module, UI component, or test file) that exemplify the repo's real idioms—so `AGENTS.md` can point to code instead of prose style rules.
5. **Monorepo / complex modules:** Note whether any high-complexity subdirectories (e.g., `db/`, `infra/`, `apps/*`, `crates/*`) warrant a tiny sharded local `AGENTS.md` instead of crowding the root file.
6. **Existing agent/doc files & `.gitignore`:** Check whether any destination paths from `manifest.json` already exist (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.agents/`, `.cursor/`, `.github/copilot-instructions.md`, `docs/architecture.md`, etc.) and whether `.agents/handoff.md` is ignored in `.gitignore`.

---

## Phase 3: Clarify Gaps & Present a File Plan (Wait for Approval)

Ask **only** what you could not infer from Phase 2 (keep it to 2–5 short questions max):

- **Project summary** (only if the repo is empty or has no README/description): 1–2 sentence description of what the project will be and its intended stack.
- **Agent shims:** Ask which coding agents will be used in this repo so you only install needed shims from `manifest.json` (`shims`).
  - *Note:* Antigravity and Codex natively read `AGENTS.md` and `.agents/` — `GEMINI.md` is only needed if the user also uses tools that strictly require `GEMINI.md`.
- **Stack packs:** If `manifest.json` lists matching `packs` for the detected/chosen stack, recommend them and ask to confirm.
- **Known landmines & hard constraints:** Ask if there are any non-obvious environment quirks, forbidden libraries/commands, or known dead ends agents should avoid.

Alongside your questions, present a concise **Bootstrap Plan** listing every target file and its action:
- `CREATE` — file does not exist in target repo.
- `MERGE` — file exists; preserve existing project-specific content and integrate missing sections cleanly.
- `SKIP` — file exists and should be left untouched (explain why).
- Also note if you will append `.agents/handoff.md` to `.gitignore` so ephemeral session handoffs are never committed.

**Non-Destructive Rule:** Never silently overwrite existing files in the target repository. Wait for the user's answers/approval before writing.

---

## Phase 4: Install & Tailor (Apply the Non-Discoverable Filter)

Once approved, write the planned files into the **target repository**:

1. **Apply the Non-Discoverable Filter:** Every line in root `AGENTS.md` must pass this test: *Could an agent infer this in 2 seconds from `package.json`/`Cargo.toml` or listing directories?* If yes, leave it out. Never write generic coding sermons, style rules already enforced by linters, or exhaustive file trees.
2. **Copy & render core files** from `templates/core/` to their `target` paths in `manifest.json`.
3. **Copy selected shims** from `templates/shims/` to their `target` paths. (Use the pointer files as-is—do **not** use OS symlinks, which break on Windows without symlink privileges.)
4. **Apply selected stack packs** (if any):
   - Read each selected pack's `pack.json` from `manifest.json` (`packs`).
   - Copy its `files` into `.agents/rules/` (and `.agents/skills/` if present).
   - Add its `agentsRoutingEntries` as a concise link in `AGENTS.md`'s Context Routing section—never paste full stack rules into root `AGENTS.md`.
   - Use the pack's `recommendedCommands` as reference patterns if the target repo does not yet define a single-test or lint/security command.
5. **Shard complex subdirectories (optional):** If the repo is a monorepo or has tricky isolated subsystems (e.g., `db/migrations/`, `infra/`), create minimal local `AGENTS.md` files (10–25 lines) inside those folders for local-only commands/invariants instead of inflating the root file.
6. **Replace all `{{PLACEHOLDERS}}`:**
   - Fill every placeholder with verified facts from the target repo or user answers.
   - For greenfield repos where commands or canonical examples do not exist yet, replace placeholders with crisp inline notes such as `TBD — populate after first module/test is added` rather than leaving raw `{{...}}` tokens behind.
   - Prune irrelevant rows (e.g., omit `Typecheck` for dynamically typed projects without a typechecker).
7. **Gitignore ephemeral handoffs:** Ensure `.agents/handoff.md` is listed in the target repo's `.gitignore` (create or append cleanly if approved).
8. **Preserve existing content on `MERGE`:** Keep all user-authored project rules, commands, and docs intact; avoid duplicating instructions already present.

---

## Phase 5: Verify & Hand Off

Before finishing, run these checks on the **target repository**:

1. **Zero leftover placeholders:** Search created/updated files for `{{` or `}}` and resolve any remaining template tokens.
2. **Valid internal links & example pointers:** Confirm every relative path and canonical example file referenced in `AGENTS.md`, `.agents/rules/`, and `.agents/skills/` actually exists in the target repo.
3. **Strict token budget check:** Confirm root `AGENTS.md` is **under 100 lines**, contains no generic filler, and that no shim duplicates rules from `AGENTS.md`.
4. **Non-regression check:** Confirm no application source files were accidentally altered (e.g., check `git status` if Git is initialized).

Finish with a short summary:
- Files created, merged, or skipped.
- Any `TBD` items to populate once the project is scaffolded (e.g., single-test command or canonical example files).
- Suggested next step (e.g., *"Ready to start building—let me know the first feature or architecture step."*).
