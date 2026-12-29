---
name: python-boundary-and-type-audit
description: "Audits Python boundary validation, uv/PEP 735 locks, async loop non-blocking, and safe deserialization. Use on Python diffs. Skip throwaway notebooks."
---

# Audit Python Boundaries, Packaging Locks, and Async Safety

Run a Quote-First boundary, packaging, and event-loop audit aligned with `.agents/rules/python.md`.

## Ground Rules

- **Quote-First Evidence:** Cite exact `file:line` locations for every deserialization site, `async def` I/O call, subprocess/SQL boundary, and dependency declaration.
- **Locked Hermetic Tooling:** Execute gates inside locked project environments (`uv run --locked`)—never rely on unpinned global site-packages or `python -O`-strippable `assert` guards.
- **Zero Blocking on Event Loops:** Synchronous disk, network, or CPU calls inside `async def` stall every concurrent task on the loop.

## Steps

1. **Boundary Validation & Safe Loaders:** Quote every external payload, config, and CLI input. Enforce `pydantic` v2 (`ConfigDict(extra="forbid")`), `msgspec.Struct`, or `@dataclass(slots=True)`; reject `pickle.loads`, `marshal`, `yaml.load` (require `yaml.safe_load`), `eval`, `exec`, and `subprocess` `shell=True`.
2. **Reproducible `uv` / PEP 723 / PEP 735 & Typing:** Confirm dependency edits update `uv.lock`, separate dev/test tools under PEP 735 `[dependency-groups]`, pin PEP 723 `# /// script` inline metadata on standalone scripts, and pass `ty check`, `pyright`, or `mypy --strict` without blanket `# type: ignore`.
3. **Async Loop & Cancellation Discipline:** Verify `async def` handlers offload blocking I/O or CPU work via `asyncio.to_thread`, coordinate child tasks via `asyncio.TaskGroup`, re-raise `asyncio.CancelledError` after cleanup, and use zero mutable default arguments.
4. **Timeouts, Paths & Resource Bounds:** Require explicit `timeout=` on all `httpx`/`requests`/`subprocess` calls, `Path.resolve().is_relative_to(allowed_root)` on untrusted paths, parameterized SQL, and `with`/`async with` context managers.
5. **Mechanical Gates & Verdict:** Run `ruff check .` (including `S` rules), `ruff format --check .`, `ty check` or `pyright`, `pip-audit`, and targeted `pytest`. Report `PASS` or `BLOCKED` with quoted `file:line` evidence.
