# Assurance Ledger — `interlinked`

> Finite coverage record for bounded, convergent security and fault audits (`convergent-audit`). Skip `Accepted Risk` entries and unchanged `Verified` surfaces unless trust boundaries or code change. See [`docs/architecture.md`](./architecture.md) for system boundaries.

## Threat Model & Severity Floor

- **Trust Boundaries:**
  - *Untrusted:* Repository files and Markdown skills/packs scanned by `scan-skills` or loaded via `--overlay`; CLI tool-invocation JSON payloads arriving on `hook` or MCP stdin; malformed or tampered `.agents/interlinked.toml` and `.agents/autonomy.json` files; shell command strings evaluated by `interlinked-policy` or executed inside `interlinked-sandbox`; target paths passed to `compile-gates`, `apply`, `upgrade`, and `fragment`; HTTP requests arriving at the legacy localhost `ui` server (`127.0.0.1`).
  - *Trusted:* Local OS kernel (Job Objects, Seatbelt, Landlock/prctl), Rust `std` / Python 3.10+ stdlib runtimes, local Git executable, and the maintainer-signed `manifest.json` / `templates/` tree inside the kit repository.
- **Out of Scope / Attacker Assumptions:** Local root/administrator compromise, compromised compiler/interpreter binaries, or malicious edits to `~/.interlinked.json` by a user with full local shell privileges.
- **Release Gate:** `0 open Blocker / High findings`, CI validation + 3-OS Rust workspace (`fmt`/`clippy -D warnings`/`test`) + 3-OS Python test matrix + `scan-skills` + `build_bundle.py --check` green.

## Attack-Surface & Invariant Coverage Matrix

| Surface / Invariant | Location | Lane | Status | Verified Release | Notes / Proof |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Workspace memory-safety invariant (`#![forbid(unsafe_code)]`) | [`Cargo.toml`](../Cargo.toml), `crates/interlinked-{core,policy,jit,gates,mcp,cli}` | Security | Verified (Tool + Test) | `v20.0.0` | Enforced at compile time via `[workspace.lints.rust] unsafe_code = "forbid"` across 6/7 crates plus Clippy `deny` on `unwrap_used`/`expect_used`/`panic`. |
| Quarantined OS sandbox HAL & `// SAFETY:` proofs | `crates/interlinked-sandbox/src/{lib,windows,macos,linux,unix,env_scrub}.rs` | Security + Fault | Verified (Tool + Test) | `v20.0.0` | Timeouts, pipe drain, and env scrub on all platforms. Windows Job Objects kill the process tree and do not confine the filesystem. macOS Seatbelt confines writes; `strict-no-net` denies network. Linux `NO_NEW_PRIVS` + Landlock confine writes; `strict-no-net` unshares a new network namespace when the kernel permits it. |
| RFC 8259 depth-bounded JSON parser | `crates/interlinked-core/src/json.rs` | Security + Fault | Verified (Tool + Test) | `v20.0.0` | Hand-rolled zero-dependency RFC 8259 parser with strict nesting-depth ceiling preventing stack-exhaustion DoS on untrusted hook and MCP stdin payloads. |
| Fail-closed `.agents/interlinked.toml` config parser | `crates/interlinked-core/src/config.rs` | Security | Verified (Tool + Test) | `v20.0.0` | Rejects malformed TOML, unknown/invalid autonomy or sandbox settings, and out-of-range values fail-closed rather than silently relaxing policy. |
| Native policy engine (shell classifier, Unicode homograph/BiDi, control-plane guard) | `crates/interlinked-policy/src/{lib,shell,homograph,control_plane}.rs` | Security | Verified (Tool + Test) | `v20.0.0` | Enforces `L0`–`L4` command-family policy, detects mixed-script confusables and BiDi override codepoints even at `L4`, and blocks control-plane mutations at `L0`–`L3`. |
| JIT micro-card matcher (12 3-line cards) | `crates/interlinked-jit/src/{lib,cards,matcher}.rs` | Fault + Security | Verified (Tool + Test) | `v20.0.0` | Deterministic, bounded path/tool matching returning static 3-line cards with zero shell execution or unbounded regex backtracking. |
| `compile-gates` repo-root confinement | `crates/interlinked-gates/src/lib.rs` | Security | Verified (Tool + Test) | `v20.0.0` | Canonicalizes and confines generated linter/gate files strictly within the target repository root, rejecting traversal and symlink escapes. |
| Native MCP stdio server & `distill` engine | `crates/interlinked-mcp/src/{server,distill,doctor,map,tasks,verify}.rs` | Security + Fault | Verified (Tool + Test) | `v20.0.0` | Read-only JSON-RPC 2.0 transport backed by depth-bounded JSON, workspace confinement, and bounded `distill` context summarization. |
| Legacy 9-runtime hook dispatch & event parsing | `src/interlinked/runtime_hooks.py`, `interlinked.py` | Security | Verified (Tool + Test) | `v20.0.0` | Deterministic stdin/exit-code contract across all 8 CLI runtimes + Git hooks; covered by `tests/test_autonomy_and_hooks.py`. |
| Legacy Unicode homograph, BiDi, control-plane & fail-closed `.agents/autonomy.json` | `src/interlinked/autonomy.py`, `interlinked.py` | Security | Verified (Tool + Test) | `v20.0.0` | Parity with native `interlinked-policy`; invalid JSON/schema fails closed; fuzz-tested in `tests/test_security_fuzz.py`. |
| Legacy CSRF-guarded localhost Visual Control Center (`ui`) | `src/interlinked/ui_and_tui.py`, `interlinked.py` | Security | Verified (Tool + Test) | `v20.0.0` | Binds strictly to `127.0.0.1`; mutating `POST` routes require per-session random CSRF token and reject cross-origin requests (`tests/test_mcp_and_ui.py`). |
| Legacy path-traversal guards & supply-chain skill scanner | `src/interlinked/{apply_and_verify,upgrade_and_budget,pr_and_fragments,mcp_server,run_and_scan}.py` | Security | Verified (Tool + Test) | `v20.0.0` | Rejects `..`/symlink escapes outside repo root and scans rules/skills/shims for prompt injection, hidden Unicode, and invocation-flag policy violations. |
| Legacy subprocess timeout bounds in runner & eval harness | `src/interlinked/run_and_scan.py`, `evals/run_eval.py` | Fault | Verified (Tool + Test) | `v20.0.0` | All `subprocess.run` calls enforce explicit timeouts (`--timeout 300` default / `timeout=120`) with `shell=False` argv lists. |

> Allowed statuses: `Pending` · `Verified (Tool + Test)` · `Verified (Audit + Retraction)` · `Accepted Risk` · `Open Finding`

## Accepted Risks (Do Not Re-Report Unless Assumptions Change)

| ID | Risk Summary | Rationale / Compensating Control | Approved By & Date |
| :--- | :--- | :--- | :--- |
| AR-01 | `L4` (`full-autonomous`) allows arbitrary repository commands | Explicit opt-in per-repo setting; Unicode homograph/BiDi guard and explicit `deny` rules remain active even at `L4`. | Maintainers, 2026-04-01 |
| AR-02 | Localhost `ui` serves over plaintext HTTP on `127.0.0.1` | Loopback-only ephemeral local session guarded by per-run CSRF token; never exposed on `0.0.0.0` or non-loopback interfaces. | Maintainers, 2026-04-01 |
| AR-03 | `interlinked-sandbox` permits `unsafe` FFI for OS containment primitives | Strictly quarantined to `crates/interlinked-sandbox` (`unsafe_code = "warn"` with mandatory `// SAFETY:` proofs); all other 6 crates compile under `#![forbid(unsafe_code)]`. | Maintainers, 2026-12-27 |

## Audit Sign-Off History

| Date | Release | Scope | Deterministic Gate | Confirmed Blocker/High | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 2026-12-27 | `v20.0.0` | 7-crate Rust workspace (`core`, `policy`, `jit`, `gates`, `sandbox`, `mcp`, `cli`), quarantined OS sandbox HAL, RFC 8259 depth-bounded JSON, fail-closed `.agents/interlinked.toml`, JIT matcher, `compile-gates` confinement, and legacy Python fallback parity | CI validate + 3-OS Rust (`fmt`/`clippy`/`test`) + 3-OS Python matrix + `scan-skills` + `build_bundle.py --check` + ruff lint | 0 | Pass |
| 2026-12-27 | `v19.1.0` | Dogfooding baseline: modular `src/interlinked/`, hooks, autonomy, UI CSRF, path guards, `scan-skills`, runner & `evals/` timeouts, 1,500-case security fuzz suite | CI validate + 3-OS matrix + `scan-skills` + `build_bundle.py --check` + ruff lint | 0 | Pass |
