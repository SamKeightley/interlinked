---
name: maintain-catalog
description: Use when editing this boilerplate catalog, packs, or skills. Skip when bootstrapping another repository.
---

# Maintain Catalog

Keep `interlinked` itself coherent when changing templates, packs, skills, Rust crates, or the manifest.

## Steps

1. Confirm Mode B in root `AGENTS.md`. Do not treat this repo as a consumer bootstrap target.
2. Edit native sources in `templates/` or the 22-crate pure-Rust workspace in `crates/` (zero Python files belong in this repository).
3. Register every new core file, pack, skill, or reference in `manifest.json` in the same change.
4. Keep every `SKILL.md` description third-person, what-and-when, with a skip clause, and `<= 160` characters.
5. Sync dogfood copies from `templates/core/.agents/` into repo-root `.agents/` after core catalog edits. Leave maintainer `fitness.json`, `interlinked.toml`, and `maintain-catalog` in place.
6. Run the Mode B verification suite: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `interlinked validate-kit --target .`, `interlinked scan-skills --target templates`, and `interlinked eval --check-fixtures`.
