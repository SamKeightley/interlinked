---
name: maintain-catalog
description: Use when editing this boilerplate catalog, packs, or skills. Skip when bootstrapping another repository.
---

# Maintain Catalog

Keep `interlinked` itself coherent when changing templates, packs, skills, or the manifest.

## Steps

1. Confirm Mode B in root `AGENTS.md`. Do not treat this repo as a consumer bootstrap target.
2. Edit native sources in `templates/`, `src/interlinked/`, or `crates/`. Rebuild `interlinked.py` after Python source edits.
3. Register every new core file, pack, skill, or reference in `manifest.json` in the same change.
4. Keep every `SKILL.md` description third-person, what-and-when, with a skip clause, and `<= 160` characters.
5. Sync dogfood copies from `templates/core/.agents/` into repo-root `.agents/` after core catalog edits. Leave maintainer `fitness.json` and `autonomy.json` in place.
6. Run the Mode B verification list in `AGENTS.md`, plus `python scripts/build_bundle.py --check` after Python edits.
