# Agent Bootstrap Protocol

You are bootstrapping a **target repository** using templates from this boilerplate repository. Follow this protocol in order. Do **not** edit files inside the boilerplate repository itself.

---

## Phase 1: Load the Catalog (1 Read)

1. Read `manifest.json` in this boilerplate repository.
2. Use `manifest.json` as your index of `core` files, optional `shims`, available `packs`, and `placeholders`. Do not crawl unrelated files before inspecting the target repo.

---

## Phase 2: Inspect the Target Repository

Before asking the user anything, inspect the **target repository** (read-only) to infer as much as possible:

1. **Project state:** Is the repo empty/greenfield or an existing codebase? Is Git initialized?
2. **Stack & tooling:** Look for manifests and configs (`package.json`, `pyproject.toml`, `Cargo.toml`, `go.mod`, `Makefile`, `justfile`, `wrangler.toml`/`wrangler.jsonc`, `Dockerfile`, CI workflows, etc.).
3. **Executable commands:** Extract real install, dev, test, lint, format, typecheck, and build commands from the repo's scripts/configs.
4. **Top-level layout:** Note the primary source, test, config, and docs directories.
5. **Existing agent/doc files:** Check whether any destination paths from `manifest.json` already exist (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.agents/`, `.cursor/`, `.github/copilot-instructions.md`, `docs/architecture.md`, etc.).

---

## Phase 3: Clarify Gaps & Present a File Plan (Wait for Approval)

Ask **only** what you could not infer from Phase 2 (keep it to 2–5 short questions max):

- **Project summary** (only if the repo is empty or has no README/description): 1–2 sentence description of what the project will be and its intended stack.
- **Agent shims:** Ask which coding agents will be used in this repo so you only install needed shims from `manifest.json` (`shims`).
  - *Note:* Antigravity and Codex natively read `AGENTS.md` and `.agents/` — `GEMINI.md` is only needed if the user also uses tools that strictly require `GEMINI.md`.
- **Stack packs:** If `manifest.json` lists matching `packs` for the detected/chosen stack, recommend them and ask to confirm.
- **Custom guardrails:** Ask if there are any project-specific hard rules (e.g., forbidden libraries, strict deployment/data rules, preferred package manager).

Alongside your questions, present a concise **Bootstrap Plan** listing every target file and its action:
- `CREATE` — file does not exist in target repo.
- `MERGE` — file exists; preserve existing project-specific content and integrate missing sections cleanly.
- `SKIP` — file exists and should be left untouched (explain why).

**Non-Destructive Rule:** Never silently overwrite existing files in the target repository. Wait for the user's answers/approval before writing.

---

## Phase 4: Install & Tailor

Once approved, write the planned files into the **target repository**:

1. **Copy & render core files** from `templates/core/` to their `target` paths in `manifest.json`.
2. **Copy selected shims** from `templates/shims/` to their `target` paths.
3. **Apply selected stack packs** (if any):
   - Copy pack rules/skills into `.agents/rules/` and `.agents/skills/`.
   - Integrate any stack snippet into `AGENTS.md` (keep `AGENTS.md` concise—link to rules/docs rather than bloating it).
4. **Replace all `{{PLACEHOLDERS}}`:**
   - Fill every placeholder with real facts inferred from the target repo or provided by the user.
   - For greenfield repos where commands (e.g., test/lint) do not exist yet, replace the placeholder with a clear inline note such as `TBD — update once test runner is added` rather than leaving raw `{{...}}` tokens behind.
   - Prune irrelevant template sections or empty bullets so there is no dead boilerplate.
5. **Preserve existing content on `MERGE`:** Keep all user-authored project rules, commands, and docs intact; avoid duplicating instructions already present.

---

## Phase 5: Verify & Hand Off

Before finishing, run these checks on the **target repository**:

1. **Zero leftover placeholders:** Search the newly created/updated files for `{{` or `}}` and resolve any remaining template tokens.
2. **Valid internal links:** Verify that every relative path referenced in `AGENTS.md`, `.agents/rules/`, and `.agents/skills/` points to a file or directory that actually exists in the target repo.
3. **Budget & conciseness check:** Confirm the target repo's `AGENTS.md` is concise (ideally under ~120 lines) and that no shim duplicates rules from `AGENTS.md`.
4. **Non-regression check:** Confirm no application source files were accidentally altered (e.g., check `git status` if Git is initialized).

Finish with a short summary:
- Files created, merged, or skipped.
- Any `TBD` items the user should fill in once the project is scaffolded (e.g., build/test commands).
- Suggested next step (e.g., *"Ready to start building—let me know the first feature or architecture step."*).
