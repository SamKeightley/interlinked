---
name: orient-codebase
description: >-
  Use this skill at the start of a new session on an unfamiliar repository,
  when resuming from a handoff, or after major structural changes to map
  the codebase rapidly with minimal token waste.
---

# Orient Codebase

Build an accurate mental model quickly without dumping unnecessary files into context.

## Steps

1. **Check for an active session handoff first:**
   - If `.agents/handoff.md` exists, read it immediately to pick up verified facts, ruled-out hypotheses, and the exact next command.
2. **Read high-signal entry points:**
   - Read root `AGENTS.md` and `docs/architecture.md` (if present).
   - Check if any subdirectory you plan to edit contains a local sharded `AGENTS.md` and read it.
   - Scan filenames in `docs/decisions/` only if relevant to your task.
3. **Inspect project metadata & git momentum:**
   - Read the primary manifest (`package.json`, `pyproject.toml`, `Cargo.toml`, `go.mod`, etc.) to verify exact tooling and versions.
   - If Git is initialized, run `git status --short` and `git log -n 10 --oneline`.
4. **Jump straight to the active slice:**
   - Open the relevant canonical example file from `AGENTS.md` and the specific source/test files for the task—avoid recursively listing the entire repository.
5. **Flag stale context:**
   - If `AGENTS.md` commands, canonical examples, or landmines are out of date, note the drift (or run `audit-context` if widespread).
