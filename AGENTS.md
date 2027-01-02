# AGENTS.md (`interlinked`)

> **STOP AND CHECK YOUR ROLE FIRST.**

## Mode A: You are bootstrapping ANOTHER project using this repo

If the user pointed you here to set up a different repository:

1. **Do NOT modify any files in this repository.** Treat this directory as read-only source templates.
2. Read [`manifest.json`](./manifest.json) and [`BOOTSTRAP.md`](./BOOTSTRAP.md) immediately.
3. Follow `BOOTSTRAP.md` step by step inside the user's **target repository**.

---

## Mode B: You are maintaining THIS boilerplate repository

If the user asked you to edit, extend, or improve this boilerplate itself:

### Principles
- **Non-discoverable & permanently lean:** Every line in `templates/core/AGENTS.md` is paid on every turn in every future project. Keep it strictly under **100 lines** (ideally ~50–65 lines) by registering rules, skills, and packs in `.agents/INDEX.md` and placing specialized capabilities in `templates/stacks/` or `templates/domains/`.
- **Single source of truth:** Never duplicate substantive rules into `templates/shims/`. Shims must stay tiny pointers to `AGENTS.md` and `.agents/`.
- **Non-coercive rigor:** Workflows must scale to task complexity (Tier 1 / 2 / 3) rather than forcing heavy ceremony on trivial edits.
- **Keep `manifest.json` authoritative:** Whenever you add, rename, or remove a template, shim, placeholder, stack pack, or domain pack, update `manifest.json` in the same change.
- **Placeholder convention:** Use `{{UPPER_SNAKE_CASE}}` placeholders consistently across templates and list every core placeholder in `manifest.json`.
- **Cross-agent compatibility:** Keep Markdown standard and portable. Every `SKILL.md` must include YAML frontmatter with lowercase hyphenated `name` and third-person `description` (`<= 160` chars) stating *what* and *when* to use it.
- **100% pure-Rust workspace & maintainer dogfooding:** Edit the 26-crate native Rust workspace in `crates/` (zero third-party crate dependencies, `unsafe_code = "forbid"` in 23/26 crates; OS/GPU FFI quarantined to `interlinked-sandbox`, `drongo-fs`, and `mia-gpu`) and templates in `templates/`. Zero Python files exist in this repo. Keep the Mode A/B router in this file and sync consumer catalog edits from `templates/core/.agents/` into `.agents/` (`INDEX.md`, `hooks.json`, `rules/`, `skills/`), while `.agents/fitness.json` and `.agents/interlinked.toml` remain maintainer configs.

### Verification After Edits
1. Confirm `manifest.json`, `pack.schema.json`, and all stack/domain `pack.json` files are valid JSON and all `source`/`manifest` paths exist on disk.
2. Confirm both `AGENTS.md` and `templates/core/AGENTS.md` are strictly under 100 lines.
3. Confirm every `SKILL.md` (`<= 160`-char description) and rule `.md` has valid frontmatter, 100% `{{PLACEHOLDER}}` parity holds with `manifest.json`, and every relative Markdown link resolves cleanly.
4. Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `interlinked validate-kit --target .`, `interlinked scan-skills --target templates`, and `interlinked eval --check-fixtures`.
5. On-demand catalog: [`.agents/INDEX.md`](./.agents/INDEX.md).
