# AGENTS.md (Boilerplate Repository)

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
- **Non-discoverable & token-efficient:** Every line in `templates/core/AGENTS.md` is paid on every turn in every future project. Keep it strictly under **100 lines**—move policies to `.agents/rules/` and procedures to on-demand `.agents/skills/`.
- **Single source of truth:** Never duplicate substantive rules into `templates/shims/`. Shims must stay tiny pointers to `AGENTS.md` and `.agents/`.
- **Non-coercive rigor:** Workflows must scale to task complexity (Tier 1 / 2 / 3) rather than forcing heavy ceremony on trivial edits.
- **Keep `manifest.json` authoritative:** Whenever you add, rename, or remove a template, shim, placeholder, or stack pack, update `manifest.json` in the same change.
- **Placeholder convention:** Use `{{UPPER_SNAKE_CASE}}` placeholders consistently across templates and list every core placeholder in `manifest.json`.
- **Cross-agent compatibility:** Keep Markdown standard and portable. Every `SKILL.md` must include YAML frontmatter with lowercase hyphenated `name` and third-person `description` stating *what* and *when* to use it.

### Verification After Edits
1. Confirm `manifest.json` is valid JSON.
2. Confirm every `source` path in `manifest.json` exists on disk.
3. Confirm `templates/core/AGENTS.md` is under 100 lines.
4. Confirm every `SKILL.md` has valid `name` and `description` frontmatter.
5. Confirm every relative link inside `templates/core/` resolves cleanly once installed into a target repo.
6. Confirm 100% parity between `{{PLACEHOLDERS}}` used in templates and keys documented in `manifest.json`.
