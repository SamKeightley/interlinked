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
- **Cross-agent compatibility:** Keep Markdown standard and portable. Every `SKILL.md` must include YAML frontmatter with lowercase hyphenated `name` and third-person `description` stating *what* and *when* to use it.
- **Modular source & maintainer dogfooding:** Edit native Rust crates in `crates/` (zero third-party deps, `unsafe_code = "forbid"` in 6/7 crates) and Python fallback modules in `src/interlinked/`, rebuilding `interlinked.py` via `python scripts/build_bundle.py` (verify parity with `python scripts/build_bundle.py --check`). This repo keeps the Mode A/B router in this file and dogfoods the consumer catalog under `.agents/` (`INDEX.md`, rules, skills). `.agents/fitness.json` and `.agents/autonomy.json` remain maintainer configs.

### Verification After Edits
1. Confirm `manifest.json` and all stack/domain `pack.json` files are valid JSON.
2. Confirm every `source` and `manifest` path in `manifest.json` exists on disk.
3. Confirm `templates/core/AGENTS.md` is under 100 lines.
4. Confirm every `SKILL.md` and rule `.md` has valid frontmatter.
5. Confirm every relative link inside `templates/core/`, `templates/stacks/README.md`, and `templates/domains/README.md` resolves cleanly.
6. Confirm 100% parity between `{{PLACEHOLDERS}}` used in `templates/core/` and keys documented in `manifest.json`.
7. Run `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace` whenever modifying Rust crates or `manifest.json`.
8. On-demand catalog: [`.agents/INDEX.md`](./.agents/INDEX.md).
