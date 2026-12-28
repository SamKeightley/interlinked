# Assurance Ledger — `interlinked`

> Finite coverage record for bounded, convergent security and fault audits (`convergent-audit`). Skip `Accepted Risk` entries and unchanged `Verified` surfaces unless trust boundaries or code change. See [`docs/architecture.md`](./architecture.md) for system boundaries.

## Threat Model & Severity Floor

- **Trust Boundaries:**
  - *Untrusted:* Repository files, unified diffs, and Markdown skills/packs scanned by `scan-skills`, `interlinked_check_diff`, or loaded via `--overlay`; CLI tool-invocation JSON payloads arriving on `hook` or MCP stdio; remote HTTP requests, headers (`Authorization`, `Origin`, `Mcp-Session-Id`), and JSON-RPC bodies arriving at `interlinked mcp --http`; malformed or tampered `.agents/interlinked.toml` and `.agents/autonomy.json` files; shell command strings evaluated by `interlinked-policy` or executed inside `interlinked-sandbox`; target paths passed to `compile-gates`, `init`, `apply`, `upgrade`, and `install-hooks`.
  - *Trusted:* Local OS kernel (Job Objects, Seatbelt, Landlock/prctl), Rust `std` runtime, TLS termination proxy (Google Cloud Run, Cloudflare Tunnel, or Caddy) fronting remote `--http` deployments, local Git executable, and the maintainer-signed `manifest.json` / `templates/` tree inside the kit repository.
- **Out of Scope / Attacker Assumptions:** Local root/administrator compromise, compromised compiler/OS binaries, or malicious edits to `~/.interlinked.json` by a user with full local shell privileges.
- **Release Gate:** `0 open Blocker / High findings`, pure-Rust CI `validate` (zero tracked `.py` files, `cargo fmt --check`, `cargo clippy -D warnings`, `validate-kit`, `scan-skills`, `eval --validate`, `eval --check-fixtures`, `doctor`) + 3-OS `rust-workspace` matrix (`ubuntu-latest`, `windows-latest`, `macos-latest`) green.

## Attack-Surface & Invariant Coverage Matrix

| Surface / Invariant | Location | Lane | Status | Verified Release | Notes / Proof |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Workspace memory-safety invariant (`#![forbid(unsafe_code)]`) | [`Cargo.toml`](../Cargo.toml), `crates/interlinked-{core,policy,jit,gates,mcp,cli}` | Security | Verified (Tool + Test) | `v21.0.0` | Enforced at compile time via `[workspace.lints.rust] unsafe_code = "forbid"` across 6/7 crates plus Clippy `deny` on `unwrap_used`/`expect_used`/`panic`/`todo`/`dbg_macro`. |
| Quarantined OS sandbox HAL & `// SAFETY:` proofs | `crates/interlinked-sandbox/src/{lib,windows,macos,linux,unix,env_scrub}.rs` | Security + Fault | Verified (Tool + Test) | `v21.0.0` | Timeouts, pipe drain, and secret env scrub on all platforms. Windows Job Objects kill process trees; macOS Seatbelt confines writes and denies network in `strict-no-net`; Linux `NO_NEW_PRIVS` + Landlock confine writes and TCP/network namespaces in `strict-no-net`. |
| RFC 8259 depth-bounded JSON parser & SHA-256 primitives | `crates/interlinked-core/src/{json,sha256}.rs` | Security + Fault | Verified (Tool + Test) | `v21.0.0` | Zero-dependency RFC 8259 parser with strict nesting-depth ceiling preventing stack-exhaustion DoS on untrusted hook and MCP stdio/HTTP payloads; pure-Rust FIPS 180-4 SHA-256 for lockfile and upgrade integrity. |
| Fail-closed `.agents/interlinked.toml` & `.agents/autonomy.json` parsing | `crates/interlinked-core/src/config.rs` | Security | Verified (Tool + Test) | `v21.0.0` | Rejects malformed TOML/JSON, unknown autonomy or sandbox settings, and out-of-range values fail-closed rather than silently relaxing policy. |
| Native policy engine (shell classifier, Unicode homograph/BiDi, control-plane guard) | `crates/interlinked-policy/src/{lib,shell,homograph,control_plane}.rs` | Security | Verified (Tool + Test) | `v21.0.0` | Enforces `L0`–`L4` command-family policy, detects mixed-script confusables and BiDi override codepoints even at `L4`, and blocks `.git/hooks`, `.git/config`, and shell profile mutations at `L0`–`L3`. |
| JIT micro-card matcher (13 2–3 line cards incl. anti-Goodhart floor-guard) | `crates/interlinked-jit/src/{lib,cards,matcher}.rs` | Fault + Security | Verified (Tool + Test) | `v21.0.0` | Deterministic, bounded path/tool matching returning static micro-cards with zero shell execution or unbounded backtracking. |
| `compile-gates` & catalog writer repo-root confinement | `crates/interlinked-gates/src/lib.rs`, `crates/interlinked-cli/src/{init,catalog}.rs` | Security | Verified (Tool + Test) | `v21.0.0` | Canonicalizes and confines generated gate, rule, skill, and hook files strictly within the target repository root, rejecting traversal and symlink escapes. |
| MCP Streamable HTTP transport, constant-time Bearer auth & `Origin` guard | `crates/interlinked-mcp/src/http.rs` | Security + Fault | Verified (Tool + Test) | `v21.0.0` | Fail-closed Bearer token check on non-loopback binds (unless loopback-only opt-in), constant-time token comparison, `Origin` allowlist against DNS rebinding, `Mcp-Session-Id` lifecycle, and bounded request bodies/timeouts. |
| MCP stdio + HTTP protocol (14 read-only tools, `interlinked://*` resources, `interlinked_*` prompts & stateless diff oracle) | `crates/interlinked-mcp/src/server.rs` | Security + Fault | Verified (Tool + Test) | `v21.0.0` | Read-only handlers never mutate target repositories; stateless `interlinked_check_diff`, `interlinked_scan_skills`, and `interlinked_catalog` inspect inline cloud payloads safely. |
| Supply-chain skill & rule scanner (`scan-skills`) | `crates/interlinked-mcp/src/scan.rs` | Security | Verified (Tool + Test) | `v21.0.0` | Detects prompt-injection overrides, hidden BiDi/zero-width Unicode, pipe-to-shell payloads, and credential exfiltration across `templates/` and custom Ring 2 packs. |
| 9-runtime hook installer, kit/pack validator & 3-arm `eval` harness | `crates/interlinked-cli/src/{commands,hooks,setup_global,validate_kit,eval}.rs` | Security + Fault | Verified (Tool + Test) | `v21.0.0` | Non-destructive hook merging/uninstallation across 8 agent CLIs + Git (`install-hooks` / `setup-global`), full `validate-kit` / `validate-pack` parity checks, and isolated temp-fixture teardown in `interlinked eval`. |
| SHA-256-verified prebuilt binary installers | [`scripts/install.sh`](../scripts/install.sh), [`scripts/install.ps1`](../scripts/install.ps1), [`.github/workflows/release.yml`](../.github/workflows/release.yml) | Security | Verified (Tool + Test) | `v21.0.0` | Verifies downloaded binary digest against `SHA256SUMS.txt` before moving into `~/.interlinked/bin` and hard-fails on any missing or mismatched digest. |

> Allowed statuses: `Pending` · `Verified (Tool + Test)` · `Verified (Audit + Retraction)` · `Accepted Risk` · `Open Finding`

## Accepted Risks (Do Not Re-Report Unless Assumptions Change)

| ID | Risk Summary | Rationale / Compensating Control | Approved By & Date |
| :--- | :--- | :--- | :--- |
| AR-01 | `L4` (`full-autonomous`) allows arbitrary repository commands | Explicit opt-in per-repo setting; Unicode homograph/BiDi guard and explicit `deny` rules remain active even at `L4`. | Maintainers, 2026-04-01 |
| AR-02 | `interlinked mcp --http` speaks HTTP behind an external TLS terminator | Keeps the binary 100% zero-dependency (`std::net::TcpListener` without C/TLS crates); non-loopback binds fail closed without a Bearer token, enforce `Origin` allowlists, and terminate TLS at Cloud Run, Cloudflare Tunnel, or Caddy. | Maintainers, 2026-12-28 |
| AR-03 | `interlinked-sandbox` permits `unsafe` FFI for OS containment primitives | Strictly quarantined to `crates/interlinked-sandbox` (`unsafe_code = "warn"` with mandatory `// SAFETY:` proofs); all other 6 crates compile under `#![forbid(unsafe_code)]`. | Maintainers, 2026-12-27 |

## Audit Sign-Off History

| Date | Release | Scope | Deterministic Gate | Confirmed Blocker/High | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 2026-12-28 | `v21.0.0` | 100% pure-Rust consolidation (retirement of all Python code), MCP Streamable HTTP (`interlinked mcp --http`) with Bearer auth & `Origin` guards, 14 MCP tools + resources + prompts + cloud diff oracle, native `scan-skills` / `validate-kit` / `validate-pack` / `install-hooks` / `eval`, and SHA-256-verified 5-target release installers | Pure-Rust CI `validate` (0 `.py` files, `validate-kit`, `scan-skills`, `eval`, `doctor`) + 3-OS `rust-workspace` (`fmt`/`clippy -D warnings`/`test`) | 0 | Pass |
| 2026-12-27 | `v20.0.0` | 7-crate Rust workspace (`core`, `policy`, `jit`, `gates`, `sandbox`, `mcp`, `cli`), quarantined OS sandbox HAL, RFC 8259 depth-bounded JSON, fail-closed `.agents/interlinked.toml`, JIT matcher, `compile-gates` confinement, and legacy Python fallback parity | CI validate + 3-OS Rust (`fmt`/`clippy`/`test`) + 3-OS Python matrix + `scan-skills` + `build_bundle.py --check` + ruff lint | 0 | Pass |
| 2026-12-27 | `v19.1.0` | Dogfooding baseline: modular `src/interlinked/`, hooks, autonomy, UI CSRF, path guards, `scan-skills`, runner & `evals/` timeouts, 1,500-case security fuzz suite | CI validate + 3-OS matrix + `scan-skills` + `build_bundle.py --check` + ruff lint | 0 | Pass |
