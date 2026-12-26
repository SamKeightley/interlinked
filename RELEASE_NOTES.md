# Release Notes — `interlinked`

Conflict-free release fragments live in [`release_notes/`](./release_notes/README.md) and roll up into this file via `python interlinked.py fragment rollup --target . --dir release_notes --into RELEASE_NOTES.md`.

<!-- interlinked:fragments -->

## v19.1.0 (2026-04-17)

- **Changed:** Dogfooded `interlinked` governance onto itself: modularized `src/interlinked/` source built deterministically into single-file `interlinked.py` via `scripts/build_bundle.py`, added `pyproject.toml`, `.gitattributes`, `.github/pull_request_template.md`, Mode-B `.agents/fitness.json` & `.agents/autonomy.json`, and living `docs/` (`architecture.md`, `assurance-ledger.md`, `decisions/0000-template.md`, `decisions/TOMBSTONES.md`).
- **Changed:** Upgraded `.github/workflows/validate.yml` with bundle-parity enforcement, a 3-OS (`ubuntu-latest`, `windows-latest`, `macos-latest`) SHA-pinned test matrix, and a targeted `ruff` security/correctness lint job.
- **Fixed:** Synced `wiki/Home.md` version (`v19.1.0`) and core item count (`32 core items`), tightened `README.md` lead-in prose, and bounded all `subprocess.run` calls in `evals/run_eval.py` with explicit `timeout=120`.

## v19.0.0

- **Added:** GPUI and Delta engineering craft updates alongside hardened autonomy (`autonomy simulate`, Unicode homograph/BiDi guard, control-plane mutation protection, fail-closed config), JSON Schema Draft 2020-12 `schema` emitter, `--owner-pid` liveness-coupled task leases, and `scan-skills` invocation-flag validation.

## v18.0.0 – v18.0.2

- **Added:** Native lifecycle hooks across all 9 runtimes (`antigravity`, `claude`, `cursor`, `opencode`, `gemini`, `codex`, `copilot`, `windsurf`, `git`) with unified `hook` dispatcher and `install-hooks` non-destructive installer.
- **Changed:** Clarified clean-room idea-vs-expression copyright boundaries in rules (`v18.0.1`–`v18.0.2`).

## v17.0.0

- **Added:** Per-repo `L0`–`L4` autonomy profiles, command-family allowlist/denylist registry (`.agents/autonomy.json`), Antigravity native hooks, and tamper-evident Proof-of-Use telemetry receipts (`.agents/.receipt.json`).

## v16.0.0 – v16.1.0

- **Added:** Default-on multi-agent `orchestrate` pipeline (`plan`/`verify`/`status`), 0-arg interactive TUI wizard, `init -y`, CSRF-guarded localhost `127.0.0.1` Visual Control Center (`ui`), slash-command/subagent emitters, and continuous approved-plan execution with non-blocking `[ASSUMPTION]` defaults.
- **Fixed:** Normalized CRLF line endings when comparing managed spoke SHA-256 hashes on Windows (`v16.0.1`).
