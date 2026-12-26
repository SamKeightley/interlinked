# Assurance Ledger — `interlinked`

> Finite coverage record for bounded, convergent security and fault audits (`convergent-audit`). Skip `Accepted Risk` entries and unchanged `Verified` surfaces unless trust boundaries or code change. See [`docs/architecture.md`](./architecture.md) for system boundaries.

## Threat Model & Severity Floor

- **Trust Boundaries:**
  - *Untrusted:* Repository files and Markdown skills/packs scanned by `scan-skills` or loaded via `--overlay`; CLI tool-invocation JSON payloads arriving on `hook` stdin; HTTP requests arriving at the localhost `ui` server (`127.0.0.1`); user/agent-supplied file paths in `apply`, `upgrade`, and `fragment`; malformed or tampered `.agents/autonomy.json` files.
  - *Trusted:* Local OS kernel, Python 3.10+ stdlib runtime, local Git executable, and the maintainer-signed `manifest.json` / `templates/` tree inside the kit repository.
- **Out of Scope / Attacker Assumptions:** Local root/administrator compromise, compromised Python interpreter binaries, or malicious edits to `~/.interlinked.json` by a user with full local shell privileges.
- **Release Gate:** `0 open Blocker / High findings`, CI validation + cross-platform unit test matrix + `scan-skills` + `build_bundle.py --check` green.

## Attack-Surface & Invariant Coverage Matrix

| Surface / Invariant | Location | Lane | Status | Verified Release | Notes / Proof |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 9-runtime hook dispatch & event parsing | `src/interlinked/runtime_hooks.py`, `interlinked.py` | Security | Verified (Tool + Test) | `v19.1.0` | Deterministic stdin/exit-code contract across all 8 CLI runtimes + Git hooks; covered by `tests/test_autonomy_and_hooks.py`. |
| Unicode homograph & BiDi guard | `src/interlinked/autonomy.py`, `interlinked.py` | Security | Verified (Tool + Test) | `v19.1.0` | Detects mixed-script confusables and BiDi override codepoints (U+202A–U+202E, U+2066–U+2069) and blocks even at `L4`; fuzz-tested in `tests/test_security_fuzz.py`. |
| Control-plane mutation guard | `src/interlinked/autonomy.py`, `interlinked.py` | Security | Verified (Tool + Test) | `v19.1.0` | Blocks mutations to `.git/hooks`, `.git/config`, and shell RC/profile files at autonomy levels `L0`–`L3`; fuzz-tested in `tests/test_security_fuzz.py`. |
| Fail-closed `.agents/autonomy.json` config | `src/interlinked/autonomy.py`, `interlinked.py` | Security | Verified (Tool + Test) | `v19.1.0` | Invalid JSON, non-UTF-8 bytes, non-object schema, or out-of-range levels fail closed rather than falling back to permissive defaults. |
| CSRF-guarded localhost Visual Control Center (`ui`) | `src/interlinked/ui_and_tui.py`, `interlinked.py` | Security | Verified (Tool + Test) | `v19.1.0` | Binds strictly to `127.0.0.1`; mutating `POST` routes require per-session random CSRF token and reject cross-origin requests (`tests/test_mcp_and_ui.py`). |
| Path-traversal guards (`apply`, `upgrade`, `fragment`, `mcp`) | `src/interlinked/{apply_and_verify,upgrade_and_budget,pr_and_fragments,mcp_server}.py` | Security | Verified (Tool + Test) | `v19.1.0` | Rejects `..` escapes, absolute target escapes, and symlink traversals outside the target repo root. |
| Supply-chain skill & prompt-injection scanner | `src/interlinked/run_and_scan.py`, `interlinked.py` | Security | Verified (Tool + Test) | `v19.1.0` | Scans rules, skills, shims, and scripts for injection patterns, hidden Unicode, and `disable-model-invocation`/`user-invocable` policy violations; fuzz-tested and gated in CI. |
| Subprocess timeout bounds in runner & eval harness | `src/interlinked/run_and_scan.py`, `evals/run_eval.py` | Fault | Verified (Tool + Test) | `v19.1.0` | All `subprocess.run` calls enforce explicit timeouts (`--timeout 300` default / `timeout=120`) with `shell=False` argv lists. |

> Allowed statuses: `Pending` · `Verified (Tool + Test)` · `Verified (Audit + Retraction)` · `Accepted Risk` · `Open Finding`

## Accepted Risks (Do Not Re-Report Unless Assumptions Change)

| ID | Risk Summary | Rationale / Compensating Control | Approved By & Date |
| :--- | :--- | :--- | :--- |
| AR-01 | `L4` (`full-autonomous`) allows arbitrary repository commands | Explicit opt-in per-repo setting; Unicode homograph/BiDi guard and explicit `deny` rules remain active even at `L4`. | Maintainers, 2026-04-01 |
| AR-02 | Localhost `ui` serves over plaintext HTTP on `127.0.0.1` | Loopback-only ephemeral local session guarded by per-run CSRF token; never exposed on `0.0.0.0` or non-loopback interfaces. | Maintainers, 2026-04-01 |

## Audit Sign-Off History

| Date | Release | Scope | Deterministic Gate | Confirmed Blocker/High | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 2026-12-27 | `v19.1.0` | Dogfooding baseline: modular `src/interlinked/`, hooks, autonomy, UI CSRF, path guards, `scan-skills`, runner & `evals/` timeouts, 1,500-case security fuzz suite | CI validate + 3-OS matrix + `scan-skills` + `build_bundle.py --check` + ruff lint | 0 | Pass |
