---
name: orient-codebase
description: >-
  Use this skill at the start of a new session on an unfamiliar repository,
  or after major structural changes, to rapidly map the codebase and keep
  AGENTS.md and docs/architecture.md accurate.
---

# Orient Codebase

Rapidly build an accurate mental model of the repository with minimal token waste.

## Steps

1. **Read the entry points first:**
   - Read `AGENTS.md` and `docs/architecture.md` (if present).
   - Check recent architectural decisions in `docs/decisions/` (titles/summaries only unless relevant).
2. **Inspect project metadata & layout:**
   - Read the primary manifest/config file (`package.json`, `pyproject.toml`, `Cargo.toml`, `go.mod`, etc.) to confirm dependencies and scripts.
   - List top-level directories (depth 2 max) instead of recursively dumping the entire tree.
3. **Check recent momentum (if Git is initialized):**
   - Run `git status --short` and `git log -n 10 --oneline` to see active work and conventions.
4. **Trace the active area:**
   - Locate the entry point and tests for the specific module relevant to the user's request before reading unrelated folders.
5. **Keep maps accurate:**
   - If you discover that `AGENTS.md` commands, the Repository Map, or `docs/architecture.md` are out of date, flag the drift and offer (or apply, if in scope) a targeted update.
