"""Comprehensive stdlib unittest suite for interlinked.py."""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import interlinked

KIT_ROOT = Path(__file__).resolve().parent.parent


def _sample_placeholders() -> dict[str, str]:
    return {
        "PROJECT_NAME": "Acme Core",
        "PROJECT_SUMMARY": "Deterministic high-assurance protocol library.",
        "TECH_STACK": "Rust 1.84, Python 3.12",
        "CMD_INSTALL": "cargo fetch",
        "CMD_DEV": "cargo check",
        "CMD_TEST_SINGLE": "cargo test test_parse -- --nocapture",
        "CMD_TEST_AFFECTED": "cargo test -p acme-core",
        "CMD_TEST": "cargo test --all-targets",
        "CMD_LINT": "cargo clippy --all-targets -- -D warnings",
        "CMD_TYPECHECK": "cargo check --all-targets",
        "CMD_BUILD": "cargo build --release",
        "CANONICAL_EXAMPLE_ROWS": "| Parser | `src/parser.rs` |",
        "LEGACY_QUARANTINE": "None (greenfield)",
        "KNOWN_LANDMINES": "- Never panic on untrusted input frames.",
        "ARCHITECTURE_OVERVIEW": "Pure functional core with thin I/O adapter.",
        "KEY_INVARIANTS": "- Bounded allocation per frame (<= 64 KiB).",
    }


def _run_cli(*argv: str) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = interlinked.main(list(argv))
    return rc, buf.getvalue()


def _write_vars(path: Path, payload: dict) -> Path:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


class TestInterlinked(unittest.TestCase):
    def test_apply_preset_packs_shims_glob_shims_and_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "repo"
            target.mkdir()
            (target / ".gitignore").write_text("target/\n.agents/handoff.md\n", encoding="utf-8")
            vars_file = _write_vars(
                root / "vars.json",
                {
                    "preset": "systems-cleanroom",
                    "packs": ["rust", "python"],
                    "domains": ["testing-architecture"],
                    "shims": ["claude", "cursor", "copilot"],
                    "placeholders": _sample_placeholders(),
                },
            )

            rc, out = _run_cli(
                "apply",
                "--vars", str(vars_file),
                "--target", str(target),
                "--kit-root", str(KIT_ROOT),
                "--emit-glob-shims",
            )
            self.assertEqual(rc, 0, out)

            agents_bytes = (target / "AGENTS.md").read_bytes()
            self.assertNotIn(b"\r\n", agents_bytes)
            agents_text = agents_bytes.decode("utf-8")
            self.assertLess(len(agents_text.splitlines()), 100)
            self.assertNotIn("{{", agents_text)

            # Verify glob shims were emitted cleanly and stay thin (<= 15 lines)
            glob_shims = [
                target / ".cursor/rules/interlinked-rust.mdc",
                target / ".claude/rules/interlinked-rust.md",
                target / ".github/instructions/interlinked-rust.instructions.md",
                target / ".cursor/rules/interlinked-python.mdc",
                target / ".claude/rules/interlinked-python.md",
                target / ".github/instructions/interlinked-python.instructions.md",
            ]
            for gs in glob_shims:
                self.assertTrue(gs.is_file(), f"Missing glob shim: {gs}")
                raw = gs.read_bytes()
                self.assertNotIn(b"\r\n", raw)
                self.assertLessEqual(len(raw.decode("utf-8").splitlines()), 15)
                self.assertIn(".agents/rules/", raw.decode("utf-8"))

            # Verify .gitignore did not duplicate .agents/handoff.md
            gi_lines = (target / ".gitignore").read_text(encoding="utf-8").splitlines()
            self.assertEqual(gi_lines.count(".agents/handoff.md"), 1)

            # Verify lockfile schema and merged preset + explicit domains
            lock = json.loads((target / ".agents/interlinked.lock.json").read_text(encoding="utf-8"))
            self.assertEqual(lock["preset"], "systems-cleanroom")
            self.assertEqual(lock["packs"], ["rust", "python"])
            self.assertIn("crypto-and-protocols", lock["domains"])
            self.assertIn("testing-architecture", lock["domains"])
            self.assertEqual(len(lock["domains"]), len(set(lock["domains"])))
            self.assertTrue(lock["emitGlobShims"])
            self.assertIn(".agents/rules/rust.md", lock["managedFiles"])
            self.assertIn(".cursor/rules/interlinked-rust.mdc", lock["managedFiles"])
            self.assertNotIn("AGENTS.md", lock["managedFiles"])

            # Verify protected files are NOT overwritten on a second apply without --force
            (target / "AGENTS.md").write_text(agents_text + "\n<!-- user-custom -->\n", encoding="utf-8")
            rc2, out2 = _run_cli(
                "apply", "--vars", str(vars_file), "--target", str(target), "--kit-root", str(KIT_ROOT)
            )
            self.assertEqual(rc2, 0, out2)
            self.assertIn("SKIP (exists): AGENTS.md", out2)
            self.assertIn("<!-- user-custom -->", (target / "AGENTS.md").read_text(encoding="utf-8"))

            # Verify JSON check output
            rc_chk, out_chk = _run_cli("check", "--target", str(target), "--json")
            self.assertEqual(rc_chk, 0, out_chk)
            parsed = json.loads(out_chk)
            self.assertTrue(parsed["ok"])
            self.assertEqual(parsed["errors"], [])

    def test_apply_dry_run_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "empty_repo"
            target.mkdir()
            vars_file = _write_vars(
                root / "vars.json",
                {"packs": ["rust"], "shims": ["claude"], "placeholders": _sample_placeholders()},
            )
            rc, out = _run_cli(
                "apply", "--vars", str(vars_file), "--target", str(target), "--kit-root", str(KIT_ROOT), "--dry-run"
            )
            self.assertEqual(rc, 0, out)
            self.assertIn("WOULD WRITE: AGENTS.md", out)
            self.assertEqual(list(target.iterdir()), [])

    def test_apply_multirepo_github_guardrail(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "multirepo"
            (target / ".github" / ".git").mkdir(parents=True)
            vars_file = _write_vars(
                root / "vars.json",
                {
                    "packs": ["rust"],
                    "shims": ["claude", "copilot"],
                    "placeholders": _sample_placeholders(),
                },
            )
            rc, out = _run_cli(
                "apply",
                "--vars", str(vars_file),
                "--target", str(target),
                "--kit-root", str(KIT_ROOT),
                "--emit-glob-shims",
            )
            self.assertEqual(rc, 0, out)
            self.assertIn("GUARDRAIL: detected .github/.git", out)
            self.assertFalse((target / ".github/copilot-instructions.md").exists())
            self.assertFalse((target / ".github/pull_request_template.md").exists())
            self.assertFalse((target / ".github/instructions/interlinked-rust.instructions.md").exists())
            self.assertTrue((target / "CLAUDE.md").is_file())
            self.assertNotIn("pull_request_template.md", (target / "AGENTS.md").read_text(encoding="utf-8"))

    def test_check_catches_all_violations(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "repo"
            target.mkdir()
            vars_file = _write_vars(
                root / "vars.json",
                {"packs": ["rust"], "shims": ["claude"], "placeholders": _sample_placeholders()},
            )
            rc, out = _run_cli("apply", "--vars", str(vars_file), "--target", str(target), "--kit-root", str(KIT_ROOT))
            self.assertEqual(rc, 0, out)

            # 1. Broken link
            arch = target / "docs/architecture.md"
            orig_arch = arch.read_text(encoding="utf-8")
            arch.write_text(orig_arch + "\nSee [missing](./does-not-exist.md).\n", encoding="utf-8")
            rc, out = _run_cli("check", "--target", str(target), "--json")
            self.assertEqual(rc, 1)
            self.assertTrue(any("Broken link" in e for e in json.loads(out)["errors"]))
            arch.write_text(orig_arch, encoding="utf-8")

            # 2. Wrong filename casing (must catch even on Windows!)
            idx = target / ".agents/INDEX.md"
            orig_idx = idx.read_text(encoding="utf-8")
            idx.write_text(orig_idx.replace("./rules/engineering.md", "./rules/Engineering.md"), encoding="utf-8")
            rc, out = _run_cli("check", "--target", str(target), "--json")
            self.assertEqual(rc, 1)
            self.assertTrue(any("Wrong filename casing" in e for e in json.loads(out)["errors"]), out)
            idx.write_text(orig_idx, encoding="utf-8")

            # 3. Leftover {{PLACEHOLDER}}
            arch.write_text(orig_arch + "\nTODO: {{UNFILLED_TOKEN}}\n", encoding="utf-8")
            rc, out = _run_cli("check", "--target", str(target), "--json")
            self.assertEqual(rc, 1)
            self.assertTrue(any("Leftover placeholder" in e for e in json.loads(out)["errors"]))
            arch.write_text(orig_arch, encoding="utf-8")

            # 4. Unregistered rule in .agents/rules/
            extra_rule = target / ".agents/rules/unlisted.md"
            extra_rule.write_text("---\ndescription: extra\n---\n# Unlisted\n", encoding="utf-8")
            rc, out = _run_cli("check", "--target", str(target), "--json")
            self.assertEqual(rc, 1)
            self.assertTrue(any("Unregistered in .agents/INDEX.md" in e for e in json.loads(out)["errors"]))
            extra_rule.unlink()

            # 5. Oversized AGENTS.md (>= 100 lines)
            agents = target / "AGENTS.md"
            orig_agents = agents.read_text(encoding="utf-8")
            agents.write_text(orig_agents + "\n" * 60 + "tail\n", encoding="utf-8")
            rc, out = _run_cli("check", "--target", str(target), "--json")
            self.assertEqual(rc, 1)
            self.assertTrue(any("exceeds 100-line budget" in e for e in json.loads(out)["errors"]))
            agents.write_text(orig_agents, encoding="utf-8")

            # 6. Oversized shim (> 15 lines)
            claude = target / "CLAUDE.md"
            orig_claude = claude.read_text(encoding="utf-8")
            claude.write_text(orig_claude + "\n".join(f"line {i}" for i in range(20)) + "\n", encoding="utf-8")
            rc, out = _run_cli("check", "--target", str(target), "--json")
            self.assertEqual(rc, 1)
            self.assertTrue(any("Shim exceeds 15-line limit" in e for e in json.loads(out)["errors"]))
            claude.write_text(orig_claude, encoding="utf-8")

            # Back to clean pass
            rc, out = _run_cli("check", "--target", str(target))
            self.assertEqual(rc, 0, out)

    def test_check_stale_assurance_ledger_in_git_repo(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "git_repo"
            repo.mkdir()
            (repo / "src/auth").mkdir(parents=True)
            (repo / "src/billing").mkdir(parents=True)
            (repo / "src/auth/verify.py").write_text("def verify(tok): return tok == 'ok'\n", encoding="utf-8")
            (repo / "src/billing/calc.py").write_text("def total(a, b): return a + b\n", encoding="utf-8")

            def git(*args: str) -> str:
                res = subprocess.run(
                    ["git", "-C", str(repo), *args],
                    capture_output=True, text=True, check=True,
                )
                return res.stdout.strip()

            git("init")
            git("config", "user.email", "test@example.com")
            git("config", "user.name", "Test User")
            git("config", "commit.gpgsign", "false")
            git("config", "tag.gpgsign", "false")
            git("config", "core.autocrlf", "false")
            git("add", ".")
            git("commit", "-m", "init sources")
            sha1 = git("rev-parse", "--short=12", "HEAD")

            vars_file = _write_vars(
                root / "vars.json",
                {"packs": ["python"], "shims": ["claude"], "placeholders": _sample_placeholders()},
            )
            rc, out = _run_cli("apply", "--vars", str(vars_file), "--target", str(repo), "--kit-root", str(KIT_ROOT))
            self.assertEqual(rc, 0, out)

            ledger = repo / "docs/assurance-ledger.md"
            ledger.write_text(
                ledger.read_text(encoding="utf-8").replace(
                    "| _Example: Auth token verification_ | _TBD_ | Security | Pending | — | _Populate as surfaces are built_ |",
                    f"| Auth verification | `src/auth/verify.py` | Security | Verified (Audit + Retraction) | `{sha1}` | Tested |\n"
                    f"| Billing math | `src/billing/calc.py` | Integrity | Verified (Tool + Test) | `{sha1}` | Tested |",
                ),
                encoding="utf-8",
            )
            # Clean at sha1
            rc_clean, out_clean = _run_cli("check", "--target", str(repo), "--strict-ledger", "--json")
            self.assertEqual(rc_clean, 0, out_clean)
            self.assertEqual(json.loads(out_clean)["warnings"], [])

            # Modify src/auth/verify.py in commit 2
            (repo / "src/auth/verify.py").write_text("def verify(tok): return bool(tok)\n", encoding="utf-8")
            git("add", "src/auth/verify.py")
            git("commit", "-m", "modify auth")

            # Default check: warns [STALE] on auth only, still exits 0
            rc_warn, out_warn = _run_cli("check", "--target", str(repo), "--json")
            self.assertEqual(rc_warn, 0, out_warn)
            payload = json.loads(out_warn)
            self.assertEqual(len(payload["warnings"]), 1)
            self.assertIn("[STALE]", payload["warnings"][0])
            self.assertIn("Auth verification", payload["warnings"][0])
            self.assertNotIn("Billing math", payload["warnings"][0])

            # Strict ledger mode: exits non-zero
            rc_strict, _ = _run_cli("check", "--target", str(repo), "--strict-ledger")
            self.assertEqual(rc_strict, 1)

    def test_upgrade_updates_unmodified_and_preserves_customized(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            kit_copy = root / "kit"
            shutil.copytree(KIT_ROOT / "templates", kit_copy / "templates")
            shutil.copy2(KIT_ROOT / "manifest.json", kit_copy / "manifest.json")

            target = root / "target_repo"
            target.mkdir()
            vars_file = _write_vars(
                root / "vars.json",
                {"packs": ["rust"], "shims": ["claude"], "placeholders": _sample_placeholders()},
            )
            rc, out = _run_cli("apply", "--vars", str(vars_file), "--target", str(target), "--kit-root", str(kit_copy))
            self.assertEqual(rc, 0, out)

            # User customizes AGENTS.md, docs/architecture.md, and .agents/rules/rust.md
            custom_agents = (target / "AGENTS.md").read_text(encoding="utf-8") + "\n<!-- keep-agents -->\n"
            (target / "AGENTS.md").write_text(custom_agents, encoding="utf-8")
            custom_rust = (target / ".agents/rules/rust.md").read_text(encoding="utf-8") + "\n<!-- user-rust -->\n"
            (target / ".agents/rules/rust.md").write_text(custom_rust, encoding="utf-8")

            # Upstream kit v12.0.0 edits engineering.md, rust.md, AGENTS.md, and adds a new file to rust pack
            manifest_path = kit_copy / "manifest.json"
            mdata = json.loads(manifest_path.read_text(encoding="utf-8"))
            mdata["version"] = "12.0.0"
            manifest_path.write_text(json.dumps(mdata, indent=2), encoding="utf-8")

            up_eng = kit_copy / "templates/core/.agents/rules/engineering.md"
            up_eng.write_text(up_eng.read_text(encoding="utf-8") + "\n<!-- upstream-v12 -->\n", encoding="utf-8")
            up_rust = kit_copy / "templates/stacks/rust/rules/rust.md"
            up_rust.write_text(up_rust.read_text(encoding="utf-8") + "\n<!-- upstream-rust-v12 -->\n", encoding="utf-8")
            up_agents = kit_copy / "templates/core/AGENTS.md"
            up_agents.write_text(up_agents.read_text(encoding="utf-8") + "\n<!-- upstream-agents -->\n", encoding="utf-8")

            # Add a new rule file to the rust pack upstream
            new_rule_src = kit_copy / "templates/stacks/rust/rules/rust-unsafe.md"
            new_rule_src.write_text("---\ndescription: Extra unsafe checklist.\n---\n# Rust Unsafe\n", encoding="utf-8")
            rust_pack_path = kit_copy / "templates/stacks/rust/pack.json"
            rpack = json.loads(rust_pack_path.read_text(encoding="utf-8"))
            rpack["files"].append(
                {"source": "templates/stacks/rust/rules/rust-unsafe.md", "target": ".agents/rules/rust-unsafe.md"}
            )
            rpack["indexEntries"].append(
                "- Stack Rule: [`rust-unsafe.md`](./rules/rust-unsafe.md) — Extra unsafe checklist."
            )
            rust_pack_path.write_text(json.dumps(rpack, indent=2), encoding="utf-8")

            rc_up, out_up = _run_cli("upgrade", "--target", str(target), "--kit-root", str(kit_copy))
            self.assertEqual(rc_up, 0, out_up)
            self.assertIn("UPDATE: .agents/rules/engineering.md", out_up)
            self.assertIn("SKIP (customized): .agents/rules/rust.md", out_up)
            self.assertIn("ADD: .agents/rules/rust-unsafe.md", out_up)

            # Verify outcomes on disk
            self.assertIn("<!-- upstream-v12 -->", (target / ".agents/rules/engineering.md").read_text(encoding="utf-8"))
            self.assertIn("<!-- user-rust -->", (target / ".agents/rules/rust.md").read_text(encoding="utf-8"))
            self.assertNotIn("<!-- upstream-rust-v12 -->", (target / ".agents/rules/rust.md").read_text(encoding="utf-8"))
            self.assertIn("<!-- keep-agents -->", (target / "AGENTS.md").read_text(encoding="utf-8"))
            self.assertNotIn("<!-- upstream-agents -->", (target / "AGENTS.md").read_text(encoding="utf-8"))
            self.assertTrue((target / ".agents/rules/rust-unsafe.md").is_file())
            self.assertIn("rust-unsafe.md", (target / ".agents/INDEX.md").read_text(encoding="utf-8"))

            lock_after = json.loads((target / ".agents/interlinked.lock.json").read_text(encoding="utf-8"))
            self.assertEqual(lock_after["interlinkedVersion"], "12.0.0")
            self.assertIn(".agents/rules/rust-unsafe.md", lock_after["managedFiles"])

    def test_apply_stealth_mode_clean_git_status_and_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "oss_repo"
            repo.mkdir()
            orig_gitignore = "target/\n*.log\n"
            (repo / ".gitignore").write_text(orig_gitignore, encoding="utf-8")
            (repo / "README.md").write_text("# Upstream OSS Repo\n", encoding="utf-8")

            def git(*args: str) -> str:
                res = subprocess.run(
                    ["git", "-C", str(repo), *args],
                    capture_output=True, text=True, check=True,
                )
                return res.stdout

            git("init")
            git("config", "user.email", "test@example.com")
            git("config", "user.name", "Test User")
            git("config", "commit.gpgsign", "false")
            git("config", "tag.gpgsign", "false")
            git("config", "core.autocrlf", "false")
            git("add", ".")
            git("commit", "-m", "initial upstream commit")

            exclude_file = repo / ".git/info/exclude"
            exclude_file.parent.mkdir(parents=True, exist_ok=True)
            exclude_file.write_text("# user custom exclude\n.scratch/\n", encoding="utf-8")

            vars_file = _write_vars(
                root / "vars.json",
                {
                    "packs": ["rust"],
                    "shims": ["claude", "cursor"],
                    "placeholders": _sample_placeholders(),
                },
            )
            rc, out = _run_cli(
                "apply",
                "--vars", str(vars_file),
                "--target", str(repo),
                "--kit-root", str(KIT_ROOT),
                "--emit-glob-shims",
                "--stealth",
            )
            self.assertEqual(rc, 0, out)
            self.assertIn("UPDATE: .git/info/exclude", out)
            self.assertNotIn(".gitignore", out)

            # .gitignore must remain completely untouched
            self.assertEqual((repo / ".gitignore").read_text(encoding="utf-8"), orig_gitignore)

            # .git/info/exclude must contain delimited stealth block and preserve user entries
            ex_text = exclude_file.read_text(encoding="utf-8")
            self.assertIn("# user custom exclude", ex_text)
            self.assertIn(".scratch/", ex_text)
            self.assertIn(interlinked.STEALTH_START, ex_text)
            self.assertIn(interlinked.STEALTH_END, ex_text)
            self.assertIn("AGENTS.md", ex_text)
            self.assertIn(".agents/", ex_text)
            self.assertIn("docs/", ex_text)
            self.assertIn("CLAUDE.md", ex_text)
            self.assertIn(".cursor/rules/interlinked-rust.mdc", ex_text)

            # Real git status must be 100% clean!
            self.assertEqual(git("status", "--short").strip(), "")

            # Idempotent second run via vars.json "stealth": true
            vars_stealth = _write_vars(
                root / "vars_stealth.json",
                {
                    "packs": ["rust"],
                    "shims": ["claude", "cursor"],
                    "stealth": True,
                    "placeholders": _sample_placeholders(),
                },
            )
            rc2, out2 = _run_cli(
                "apply",
                "--vars", str(vars_stealth),
                "--target", str(repo),
                "--kit-root", str(KIT_ROOT),
                "--emit-glob-shims",
            )
            self.assertEqual(rc2, 0, out2)
            ex_text2 = exclude_file.read_text(encoding="utf-8")
            self.assertEqual(ex_text2, ex_text)
            self.assertEqual(ex_text2.count(interlinked.STEALTH_START), 1)
            self.assertEqual(git("status", "--short").strip(), "")

    def test_apply_org_overlay_inheritance(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            overlay = root / "org-overlay"
            (overlay / "packs/acme-policy/rules").mkdir(parents=True)
            (overlay / "overrides").mkdir(parents=True)

            (overlay / "packs/acme-policy/rules/acme-policy.md").write_text(
                "---\ndescription: Acme internal compliance standards.\n---\n# Acme Policy\n- All RPCs require traceparent.\n",
                encoding="utf-8",
            )
            (overlay / "packs/acme-policy/pack.json").write_text(
                json.dumps(
                    {
                        "id": "acme-policy",
                        "name": "Acme Policy",
                        "description": "Acme internal engineering compliance rules.",
                        "files": [
                            {
                                "source": "packs/acme-policy/rules/acme-policy.md",
                                "target": ".agents/rules/acme-policy.md",
                            }
                        ],
                        "indexEntries": [
                            "- Org Rule: [`acme-policy.md`](./rules/acme-policy.md) — Acme internal compliance."
                        ],
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )
            (overlay / "overrides/engineering.md").write_text(
                "---\ndescription: Org-customized engineering standards.\n---\n# Acme Engineering\n- Custom org override active.\n",
                encoding="utf-8",
            )
            (overlay / "manifest.json").write_text(
                json.dumps(
                    {
                        "packs": [
                            {
                                "id": "acme-policy",
                                "name": "Acme Policy",
                                "manifest": "packs/acme-policy/pack.json",
                            }
                        ],
                        "files": [
                            {
                                "source": "overrides/engineering.md",
                                "target": ".agents/rules/engineering.md",
                            }
                        ],
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            # Test via --overlay CLI flag
            target1 = root / "repo1"
            target1.mkdir()
            vars1 = _write_vars(
                root / "vars1.json",
                {
                    "packs": ["rust", "acme-policy"],
                    "shims": ["claude"],
                    "placeholders": _sample_placeholders(),
                },
            )
            rc1, out1 = _run_cli(
                "apply",
                "--vars", str(vars1),
                "--target", str(target1),
                "--kit-root", str(KIT_ROOT),
                "--overlay", str(overlay),
            )
            self.assertEqual(rc1, 0, out1)
            self.assertTrue((target1 / ".agents/rules/acme-policy.md").is_file())
            self.assertIn("traceparent", (target1 / ".agents/rules/acme-policy.md").read_text(encoding="utf-8"))
            self.assertIn("Custom org override active", (target1 / ".agents/rules/engineering.md").read_text(encoding="utf-8"))
            self.assertIn("acme-policy.md", (target1 / ".agents/INDEX.md").read_text(encoding="utf-8"))

            # Test via "extends" in vars.json (relative path)
            target2 = root / "repo2"
            target2.mkdir()
            vars2 = _write_vars(
                root / "vars2.json",
                {
                    "extends": "org-overlay",
                    "packs": ["acme-policy"],
                    "shims": ["claude"],
                    "placeholders": _sample_placeholders(),
                },
            )
            rc2, out2 = _run_cli(
                "apply",
                "--vars", str(vars2),
                "--target", str(target2),
                "--kit-root", str(KIT_ROOT),
            )
            self.assertEqual(rc2, 0, out2)
            self.assertIn("Custom org override active", (target2 / ".agents/rules/engineering.md").read_text(encoding="utf-8"))
            lock2 = json.loads((target2 / ".agents/interlinked.lock.json").read_text(encoding="utf-8"))
            self.assertEqual(Path(lock2["overlay"]).resolve(), overlay.resolve())

    def test_verify_declarative_fitness_runner(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "repo"
            target.mkdir()
            vars_file = _write_vars(
                root / "vars.json",
                {"packs": ["rust", "python"], "shims": ["claude"], "placeholders": _sample_placeholders()},
            )
            rc, out = _run_cli("apply", "--vars", str(vars_file), "--target", str(target), "--kit-root", str(KIT_ROOT))
            self.assertEqual(rc, 0, out)

            fitness_cfg = {
                "schemaVersion": "1.0.0",
                "maxAgentLines": 100,
                "importRules": [
                    {
                        "name": "core-no-ui-or-db",
                        "fromGlob": "src/core/**",
                        "forbidImportPattern": r"from\s+.*(ui|db)|use\s+crate::(ui|db)",
                    }
                ],
                "bannedPatterns": [
                    {
                        "name": "no-unwrap-prod",
                        "glob": "src/**/*.rs",
                        "excludeGlobs": ["**/tests/**", "**/*_test.rs"],
                        "pattern": r"\.unwrap\(",
                    }
                ],
                "maxFileLines": [
                    {
                        "name": "python-size-cap",
                        "glob": "src/**/*.py",
                        "maxLines": 5,
                    }
                ],
            }
            (target / ".agents/fitness.json").write_text(json.dumps(fitness_cfg, indent=2), encoding="utf-8")

            # Clean files pass
            (target / "src/core").mkdir(parents=True)
            (target / "src/tests").mkdir(parents=True)
            (target / "src/core/model.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
            (target / "src/lib.rs").write_text("pub fn add(a: i32, b: i32) -> i32 { a + b }\n", encoding="utf-8")
            # Excluded test file with .unwrap() must be ignored
            (target / "src/tests/unit.rs").write_text("fn t() { Some(1).unwrap(); }\n", encoding="utf-8")
            # Ignored build directory with .unwrap() must be skipped
            (target / "target/debug").mkdir(parents=True)
            (target / "target/debug/gen.rs").write_text("fn g() { Some(1).unwrap(); }\n", encoding="utf-8")

            rc_ok, out_ok = _run_cli("verify", "--target", str(target), "--json")
            self.assertEqual(rc_ok, 0, out_ok)
            parsed_ok = json.loads(out_ok)
            self.assertTrue(parsed_ok["ok"])
            self.assertEqual(parsed_ok["fitnessViolations"], [])

            # Inject all 3 violation kinds
            (target / "src/core/bad_import.py").write_text("import os\nfrom app.db import session\n", encoding="utf-8")
            (target / "src/lib.rs").write_text("pub fn bad() {\n    let _ = Some(1).unwrap();\n}\n", encoding="utf-8")
            (target / "src/big.py").write_text("\n".join(f"x{i} = {i}" for i in range(8)) + "\n", encoding="utf-8")

            rc_fail, out_fail = _run_cli("verify", "--target", str(target), "--json")
            self.assertEqual(rc_fail, 1, out_fail)
            parsed_fail = json.loads(out_fail)
            self.assertFalse(parsed_fail["ok"])
            violations = parsed_fail["fitnessViolations"]
            kinds = {v["kind"] for v in violations}
            self.assertEqual(kinds, {"importRule", "bannedPattern", "maxFileLines"})

            imp_v = [v for v in violations if v["kind"] == "importRule"][0]
            self.assertEqual(imp_v["file"], "src/core/bad_import.py")
            self.assertEqual(imp_v["line"], 2)

            ban_v = [v for v in violations if v["kind"] == "bannedPattern"]
            self.assertEqual(len(ban_v), 1)
            self.assertEqual(ban_v[0]["file"], "src/lib.rs")
            self.assertEqual(ban_v[0]["line"], 2)

            max_v = [v for v in violations if v["kind"] == "maxFileLines"][0]
            self.assertEqual(max_v["file"], "src/big.py")

    def test_cochange_radar_flags_missing_partner(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "shader_repo"
            repo.mkdir()

            def git(*args: str) -> str:
                res = subprocess.run(
                    ["git", "-C", str(repo), *args],
                    capture_output=True, text=True, check=True,
                )
                return res.stdout

            git("init")
            git("config", "user.email", "test@example.com")
            git("config", "user.name", "Test User")
            git("config", "commit.gpgsign", "false")
            git("config", "tag.gpgsign", "false")
            git("config", "core.autocrlf", "false")

            # 3 coupled commits modifying a.rs and a.wgsl together
            for i in range(1, 4):
                (repo / "a.rs").write_text(f"// version {i}\npub const V: u32 = {i};\n", encoding="utf-8")
                (repo / "a.wgsl").write_text(f"// shader version {i}\nconst V: u32 = {i}u;\n", encoding="utf-8")
                git("add", "a.rs", "a.wgsl")
                git("commit", "-m", f"coupled change {i}")

            # 1 mega-commit touching 35 files (must be ignored by >30-file filter)
            (repo / "bulk").mkdir()
            for j in range(35):
                (repo / f"bulk/f{j}.txt").write_text(f"bulk {j}\n", encoding="utf-8")
            (repo / "a.rs").write_text("// mega touch\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "mega formatting commit")

            # Now modify ONLY a.rs in working tree
            (repo / "a.rs").write_text("// version 4 - forgot shader\n", encoding="utf-8")

            rc, out = _run_cli("cochange", "--target", str(repo), "--json")
            self.assertEqual(rc, 0, out)
            parsed = json.loads(out)
            self.assertTrue(parsed["ok"])
            self.assertEqual(parsed["skippedMegaCommits"], 1)
            self.assertEqual(parsed["changedFiles"], ["a.rs"])
            self.assertEqual(len(parsed["warnings"]), 1)
            w = parsed["warnings"][0]
            self.assertEqual(w["changedFile"], "a.rs")
            self.assertEqual(w["partnerFile"], "a.wgsl")
            self.assertEqual(w["coChanges"], 3)
            self.assertGreaterEqual(w["confidence"], 0.99)

            # --strict exits non-zero when a partner is missing
            rc_strict, _ = _run_cli("cochange", "--target", str(repo), "--strict")
            self.assertEqual(rc_strict, 1)

            # Once a.wgsl is also modified, radar reports 0 missing partners
            (repo / "a.wgsl").write_text("// shader version 4\n", encoding="utf-8")
            rc_both, out_both = _run_cli("cochange", "--target", str(repo), "--json")
            self.assertEqual(rc_both, 0, out_both)
            self.assertEqual(json.loads(out_both)["warnings"], [])

    def test_validate_pack_valid_and_invalid_cases(self) -> None:
        # 1. Existing Ring 1 packs pass
        for rel_pack in (
            "templates/stacks/rust/pack.json",
            "templates/domains/testing-architecture/pack.json",
        ):
            rc, out = _run_cli(
                "validate-pack",
                "--pack", str(KIT_ROOT / rel_pack),
                "--kit-root", str(KIT_ROOT),
                "--json",
            )
            self.assertEqual(rc, 0, out)
            self.assertTrue(json.loads(out)["ok"])

        # 2. Standalone Ring 2 pack: valid -> pass, then break indexEntries & frontmatter -> fail
        with tempfile.TemporaryDirectory() as td:
            pdir = Path(td) / "my-open-pack"
            (pdir / "rules").mkdir(parents=True)
            (pdir / "skills/check-thing").mkdir(parents=True)
            (pdir / "rules/my-open-pack.md").write_text(
                "---\ndescription: Open pack rule.\n---\n# My Open Pack\n", encoding="utf-8"
            )
            (pdir / "skills/check-thing/SKILL.md").write_text(
                "---\nname: check-thing\ndescription: Use when checking things.\n---\n# Check Thing\n",
                encoding="utf-8",
            )
            pack_json = pdir / "pack.json"
            valid_pack = {
                "id": "my-open-pack",
                "name": "My Open Pack",
                "description": "Ring 2 open pack fixture.",
                "files": [
                    {"source": "rules/my-open-pack.md", "target": ".agents/rules/my-open-pack.md"},
                    {"source": "skills/check-thing/SKILL.md", "target": ".agents/skills/check-thing/SKILL.md"},
                ],
                "indexEntries": [
                    "- Rule: [`my-open-pack.md`](./rules/my-open-pack.md) — Open pack rule.",
                    "- Skill: [`check-thing`](./skills/check-thing/SKILL.md) — Use when checking things.",
                ],
            }
            pack_json.write_text(json.dumps(valid_pack, indent=2), encoding="utf-8")

            rc_ok, out_ok = _run_cli("validate-pack", "--pack", str(pack_json), "--json")
            self.assertEqual(rc_ok, 0, out_ok)

            # Break indexEntries parity (drop skill entry)
            broken_index = {**valid_pack, "indexEntries": [valid_pack["indexEntries"][0]]}
            pack_json.write_text(json.dumps(broken_index, indent=2), encoding="utf-8")
            rc_idx, out_idx = _run_cli("validate-pack", "--pack", str(pack_json), "--json")
            self.assertEqual(rc_idx, 1)
            self.assertTrue(any("missing from 'indexEntries'" in e for e in json.loads(out_idx)["errors"]), out_idx)

            # Restore pack.json and break skill frontmatter name mismatch + placeholder leak
            pack_json.write_text(json.dumps(valid_pack, indent=2), encoding="utf-8")
            (pdir / "skills/check-thing/SKILL.md").write_text(
                "---\nname: wrong-name\ndescription: Bad skill with {{LEAKED_VAR}}.\n---\n# Bad\n",
                encoding="utf-8",
            )
            rc_fm, out_fm = _run_cli("validate-pack", "--pack", str(pack_json), "--json")
            self.assertEqual(rc_fm, 1)
            errs = json.loads(out_fm)["errors"]
            self.assertTrue(any("does not match target folder" in e for e in errs), errs)
            self.assertTrue(any("Placeholder leak" in e for e in errs), errs)

    def test_mcp_stdio_jsonrpc_readonly(self) -> None:
        # Test NDJSON framing (initialize, notification, tools/list, tools/call)
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_packs", "arguments": {}}},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "read_rule", "arguments": {"name": "engineering"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "read_skill", "arguments": {"name": "orient-codebase"}},
            },
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "read_rule", "arguments": {"name": "../manifest.json"}},
            },
        ]
        in_buf = io.BytesIO(("\n".join(json.dumps(r) for r in requests) + "\n").encode("utf-8"))
        out_buf = io.BytesIO()
        rc = interlinked.run_mcp_server(KIT_ROOT, KIT_ROOT, in_stream=in_buf, out_stream=out_buf)
        self.assertEqual(rc, 0)

        responses = [json.loads(ln) for ln in out_buf.getvalue().decode("utf-8").splitlines() if ln.strip()]
        # 6 responses (notification must NOT produce a response)
        self.assertEqual([r["id"] for r in responses], [1, 2, 3, 4, 5, 6])

        # Verify initialize
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "interlinked")

        # Verify tools/list: all 8 tools with strictly read-only hints
        tools = responses[1]["result"]["tools"]
        self.assertEqual(
            [t["name"] for t in tools],
            [
                "list_packs",
                "read_rule",
                "read_skill",
                "run_check",
                "run_cochange",
                "check_update",
                "context_budget",
                "run_guard",
            ],
        )
        for tool in tools:
            self.assertTrue(tool["annotations"]["readOnlyHint"], tool["name"])
            self.assertFalse(tool["annotations"]["destructiveHint"], tool["name"])

        # Verify list_packs
        packs_res = responses[2]["result"]
        self.assertFalse(packs_res["isError"])
        packs_json = json.loads(packs_res["content"][0]["text"])
        self.assertTrue(any(s["id"] == "rust" for s in packs_json["stacks"]))
        self.assertIn("systems-cleanroom", packs_json["presets"])

        # Verify read_rule
        rule_res = responses[3]["result"]
        self.assertFalse(rule_res["isError"])
        self.assertIn("Engineering Standards", rule_res["content"][0]["text"])

        # Verify read_skill
        skill_res = responses[4]["result"]
        self.assertFalse(skill_res["isError"])
        self.assertIn("Orient Codebase", skill_res["content"][0]["text"])

        # Verify traversal rejection
        bad_res = responses[5]["result"]
        self.assertTrue(bad_res["isError"])

        # Verify Content-Length LSP framing works cleanly too
        lsp_body = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "tools/list"}).encode("utf-8")
        lsp_in = io.BytesIO(f"Content-Length: {len(lsp_body)}\r\n\r\n".encode("ascii") + lsp_body)
        lsp_out = io.BytesIO()
        rc_lsp = interlinked.run_mcp_server(KIT_ROOT, KIT_ROOT, in_stream=lsp_in, out_stream=lsp_out)
        self.assertEqual(rc_lsp, 0)
        raw_lsp = lsp_out.getvalue()
        self.assertTrue(raw_lsp.startswith(b"Content-Length: "))
        _, payload_bytes = raw_lsp.split(b"\r\n\r\n", 1)
        self.assertEqual(json.loads(payload_bytes.decode("utf-8"))["id"], 99)

        # Verify 16 KB truncation helper
        big = "A" * (interlinked.MCP_MAX_OUTPUT_BYTES + 5000)
        capped = interlinked._cap_mcp_text(big)
        self.assertLessEqual(len(capped.encode("utf-8")), interlinked.MCP_MAX_OUTPUT_BYTES)
        self.assertIn("[truncated at 16 KB limit]", capped)

    def test_check_update_statuses_and_offline_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "repo"
            target.mkdir()
            vars_file = _write_vars(
                Path(td) / "vars.json",
                {
                    "packs": ["rust"],
                    "domains": ["testing-architecture"],
                    "shims": ["claude"],
                    "placeholders": _sample_placeholders(),
                },
            )

            # 1. Not installed yet
            rc0, out0 = _run_cli("check-update", "--target", str(target), "--kit-root", str(KIT_ROOT), "--json")
            self.assertEqual(rc0, 0, out0)
            self.assertEqual(json.loads(out0)["status"], "NOT_INSTALLED")

            # 2. Apply and verify UP_TO_DATE against local kit
            rc_apply, out_apply = _run_cli("apply", "--vars", str(vars_file), "--target", str(target))
            self.assertEqual(rc_apply, 0, out_apply)
            rc1, out1 = _run_cli("check-update", "--target", str(target), "--kit-root", str(KIT_ROOT), "--json")
            self.assertEqual(rc1, 0, out1)
            p1 = json.loads(out1)
            self.assertEqual(p1["status"], "UP_TO_DATE")
            self.assertFalse(p1["updateAvailable"])

            # 3. Simulate older installed lockfile -> UPDATE_AVAILABLE (and strict returns 1)
            lock_path = target / interlinked.LOCK_REL
            lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
            self.assertIn("upstreamManifestUrl", lock_data)
            lock_data["interlinkedVersion"] = "11.2.0"
            lock_path.write_text(json.dumps(lock_data, indent=2) + "\n", encoding="utf-8")

            rc2, out2 = _run_cli("check-update", "--target", str(target), "--kit-root", str(KIT_ROOT), "--json")
            self.assertEqual(rc2, 0, out2)
            p2 = json.loads(out2)
            self.assertEqual(p2["status"], "UPDATE_AVAILABLE")
            self.assertTrue(p2["updateAvailable"])
            self.assertEqual(p2["installedVersion"], "11.2.0")

            rc2_strict, _ = _run_cli(
                "check-update", "--target", str(target), "--kit-root", str(KIT_ROOT), "--strict", "--json"
            )
            self.assertEqual(rc2_strict, 1)

            # 4. Pre-lockfile legacy .agents/ directory -> UPDATE_AVAILABLE
            lock_path.unlink()
            rc3, out3 = _run_cli("check-update", "--target", str(target), "--kit-root", str(KIT_ROOT), "--json")
            self.assertEqual(rc3, 0, out3)
            self.assertEqual(json.loads(out3)["status"], "UPDATE_AVAILABLE")

            # 5. Unreachable URL degrades gracefully to OFFLINE (exit 0 without --strict)
            rc4, out4 = _run_cli(
                "check-update",
                "--target",
                str(target),
                "--upstream-url",
                "http://127.0.0.1:1/manifest.json",
                "--timeout",
                "0.3",
                "--json",
            )
            self.assertEqual(rc4, 0, out4)
            self.assertEqual(json.loads(out4)["status"], "OFFLINE")

    def test_budget_measures_floor_skills_and_thresholds(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "repo"
            target.mkdir()
            vars_file = _write_vars(
                Path(td) / "vars.json",
                {
                    "packs": ["rust"],
                    "domains": ["testing-architecture"],
                    "shims": ["claude", "cursor"],
                    "emitGlobShims": True,
                    "placeholders": _sample_placeholders(),
                },
            )
            rc_apply, out_apply = _run_cli("apply", "--vars", str(vars_file), "--target", str(target))
            self.assertEqual(rc_apply, 0, out_apply)

            rc, out = _run_cli("budget", "--target", str(target), "--json")
            self.assertEqual(rc, 0, out)
            payload = json.loads(out)
            self.assertGreater(payload["summary"]["alwaysLoadedFloor"]["estimatedTokens"], 0)
            self.assertGreater(payload["summary"]["conditionalAndSharded"]["files"], 0)
            self.assertGreater(payload["summary"]["onDemandRules"]["files"], 0)
            self.assertGreater(payload["summary"]["onDemandSkillBodies"]["files"], 0)
            categories = {i["category"] for i in payload["alwaysLoadedItems"]}
            self.assertIn("root-hub", categories)
            self.assertIn("always-shim", categories)
            self.assertIn("skill-frontmatter-tax", categories)

            # Add oversized sharded AGENTS.md (>40 lines) and verbose SKILL.md description (>300 chars)
            sub = target / "pkg"
            sub.mkdir()
            (sub / "AGENTS.md").write_text("# Sub\n" + ("- rule\n" * 45), encoding="utf-8")
            bad_skill = target / ".agents/skills/verbose-skill"
            bad_skill.mkdir(parents=True)
            (bad_skill / "SKILL.md").write_text(
                f"---\nname: verbose-skill\ndescription: {'x' * 340}\n---\n# Verbose\n",
                encoding="utf-8",
            )

            rc_strict, out_strict = _run_cli(
                "budget", "--target", str(target), "--max-always-tokens", "50", "--strict", "--json"
            )
            self.assertEqual(rc_strict, 1)
            p2 = json.loads(out_strict)
            self.assertTrue(any("Sharded pkg/AGENTS.md" in w for w in p2["warnings"]), p2["warnings"])
            self.assertTrue(any("Verbose SKILL.md description" in w for w in p2["warnings"]), p2["warnings"])
            self.assertTrue(any("Always-loaded context floor" in w for w in p2["warnings"]), p2["warnings"])

    def test_guard_blocks_secrets_env_main_ai_trailers_and_redacts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "guarded_repo"
            repo.mkdir()

            def git(*args: str) -> str:
                res = subprocess.run(
                    ["git", "-C", str(repo), *args],
                    capture_output=True, text=True, check=True,
                )
                return res.stdout

            git("init", "-b", "main")
            git("config", "user.email", "test@example.com")
            git("config", "user.name", "Test User")
            git("config", "commit.gpgsign", "false")
            git("config", "core.autocrlf", "false")
            (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
            git("add", "README.md")
            git("commit", "-m", "chore: initial commit")

            # Construct synthetic test token at runtime so test source contains no raw token literal
            fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
            fake_aws_real = "AKIA" + "9X8Y7Z6W5V4U3T2S"
            fake_gh = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"

            # 1. Staged on main with .env, .agents/handoff.md, and leaked secret
            (repo / ".env").write_text("SECRET=1\n", encoding="utf-8")
            (repo / ".agents").mkdir()
            (repo / ".agents/handoff.md").write_text("# Handoff\n", encoding="utf-8")
            (repo / "app.py").write_text(f'AWS = "{fake_aws_real}"\nGH = "{fake_gh}"\n', encoding="utf-8")
            git("add", "-f", ".env", ".agents/handoff.md", "app.py")

            rc, out = _run_cli("guard", "--target", str(repo), "--staged", "--json")
            self.assertEqual(rc, 1)
            payload = json.loads(out)
            kinds = {v["kind"] for v in payload["violations"]}
            self.assertIn("protected-branch", kinds)
            self.assertIn("blocked-path", kinds)
            self.assertIn("secret:aws-access-key", kinds)
            self.assertIn("secret:github-token", kinds)
            # Raw secrets must never be echoed back in guard output
            self.assertNotIn(fake_aws_real, out)
            self.assertNotIn(fake_gh, out)

            # 2. Switch to feature branch with clean file -> PASS
            git("reset", "--hard", "HEAD")
            git("checkout", "-b", "feat/clean")
            (repo / "clean.py").write_text(f'EXAMPLE_KEY = "{fake_aws}"\nVALUE = 42\n', encoding="utf-8")
            git("add", "clean.py")
            rc_ok, out_ok = _run_cli("guard", "--target", str(repo), "--staged", "--json")
            self.assertEqual(rc_ok, 0, out_ok)

            # 3. Commit message AI attribution trailer check
            bad_msg = Path(td) / "COMMIT_EDITMSG_BAD"
            bad_msg.write_text("feat: add api\n\nCo-Authored-By: Claude <noreply@anthropic.com>\n", encoding="utf-8")
            rc_msg, out_msg = _run_cli("guard", "--target", str(repo), "--commit-msg", str(bad_msg), "--json")
            self.assertEqual(rc_msg, 1)
            self.assertTrue(
                any(v["kind"] == "ai-attribution-trailer" for v in json.loads(out_msg)["violations"]),
                out_msg,
            )

            good_msg = Path(td) / "COMMIT_EDITMSG_GOOD"
            good_msg.write_text("feat: add api\n\nImplements bounded handler.\n", encoding="utf-8")
            rc_gmsg, out_gmsg = _run_cli("guard", "--target", str(repo), "--commit-msg", str(good_msg), "--json")
            self.assertEqual(rc_gmsg, 0, out_gmsg)

            # 4. --scan-paths catches secret and rejects path traversal
            (repo / "notes.log").write_text(f"token={fake_gh}\n", encoding="utf-8")
            rc_scan, out_scan = _run_cli(
                "guard", "--target", str(repo), "--scan-paths", "notes.log,../outside.txt", "--json"
            )
            self.assertEqual(rc_scan, 1)
            scan_kinds = {v["kind"] for v in json.loads(out_scan)["violations"]}
            self.assertIn("secret:github-token", scan_kinds)
            self.assertIn("path-outside-target", scan_kinds)

            # 5. _redact_text scrubs real secrets while keeping placeholders intact
            redacted, count = interlinked._redact_text(f"gh={fake_gh} ex={fake_aws}")
            self.assertEqual(count, 1)
            self.assertIn("[REDACTED:github-token]", redacted)
            self.assertNotIn(fake_gh, redacted)
            self.assertIn(fake_aws, redacted)

    def test_posture_tiers_locked_enforcement_and_retire_when_expiry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "repo"
            target.mkdir()
            vars_file = _write_vars(
                Path(td) / "vars.json",
                {
                    "packs": ["rust"],
                    "domains": ["testing-architecture"],
                    "shims": ["claude"],
                    "placeholders": {
                        **_sample_placeholders(),
                        "KNOWN_LANDMINES": (
                            "- Old workaround [retire-when: 2020-01-01]\n"
                            "- Future migration [retire-when: 2099-12-31]"
                        ),
                    },
                },
            )

            # Apply with --posture raised
            rc, out = _run_cli(
                "apply", "--vars", str(vars_file), "--target", str(target), "--posture", "raised"
            )
            self.assertEqual(rc, 0, out)

            # Check reports posture=raised and flags only the expired [retire-when: 2020-01-01]
            rc_chk, out_chk = _run_cli("check", "--target", str(target), "--json")
            self.assertEqual(rc_chk, 0, out_chk)
            pchk = json.loads(out_chk)
            self.assertEqual(pchk["stats"]["posture"], "raised")
            self.assertEqual(pchk["stats"]["retireTags"], 2)
            self.assertEqual(pchk["stats"]["expiredRetireTags"], 1)
            self.assertTrue(any("[EXPIRED]" in w and "2020-01-01" in w for w in pchk["warnings"]), pchk["warnings"])

            # Switch to locked posture
            rc_p, out_p = _run_cli("posture", "--target", str(target), "--set", "locked", "--json")
            self.assertEqual(rc_p, 0, out_p)
            self.assertEqual(json.loads(out_p)["posture"], "locked")

            # Locked posture blocks guard --staged unconditionally
            rc_g, out_g = _run_cli("guard", "--target", str(target), "--staged", "--json")
            self.assertEqual(rc_g, 1)
            self.assertTrue(
                any(v["kind"] == "posture-locked" for v in json.loads(out_g)["violations"]),
                out_g,
            )

            # Claude hook handler blocks Edit in locked posture, blocks --no-verify, allows git status
            c1, m1 = interlinked._handle_claude_hook(
                target, json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Edit", "tool_input": {}})
            )
            self.assertEqual(c1, 2)
            self.assertIn("locked", m1)

            c2, _ = interlinked._handle_claude_hook(
                target,
                json.dumps(
                    {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "git status"}}
                ),
            )
            self.assertEqual(c2, 0)

            c3, _ = interlinked._handle_claude_hook(
                target,
                json.dumps(
                    {
                        "hook_event_name": "PreToolUse",
                        "tool_name": "Bash",
                        "tool_input": {"command": "git commit --no-verify -m x"},
                    }
                ),
            )
            self.assertEqual(c3, 2)

    def test_install_hooks_git_and_claude_idempotent_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "hooked_repo"
            repo.mkdir()
            subprocess.run(["git", "-C", str(repo), "init"], capture_output=True, text=True, check=True)

            # Seed existing custom pre-commit hook and custom .claude/settings.json
            pre_commit = repo / ".git/hooks/pre-commit"
            pre_commit.write_text("#!/usr/bin/env sh\necho custom-hook\n", encoding="utf-8")
            (repo / ".claude").mkdir()
            settings_path = repo / ".claude/settings.json"
            settings_path.write_text(
                json.dumps(
                    {
                        "permissions": {"allow": ["Read"]},
                        "hooks": {"PreToolUse": [{"matcher": "WebFetch", "hooks": [{"type": "command", "command": "echo hi"}]}]},
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            # Install twice (idempotency)
            for _ in range(2):
                rc, out = _run_cli("install-hooks", "--target", str(repo), "--agent", "all")
                self.assertEqual(rc, 0, out)

            pc_text = pre_commit.read_text(encoding="utf-8")
            self.assertIn("echo custom-hook", pc_text)
            self.assertEqual(pc_text.count(interlinked.HOOK_START), 1)
            self.assertTrue((repo / ".git/hooks/commit-msg").is_file())

            cfg = json.loads(settings_path.read_text(encoding="utf-8"))
            self.assertEqual(cfg["permissions"], {"allow": ["Read"]})
            self.assertEqual(len(cfg["hooks"]["PreToolUse"]), 2)

            # Uninstall preserves custom hook and custom Claude settings, removes commit-msg cleanly
            rc_un, out_un = _run_cli("install-hooks", "--target", str(repo), "--agent", "all", "--uninstall")
            self.assertEqual(rc_un, 0, out_un)

            pc_after = pre_commit.read_text(encoding="utf-8")
            self.assertIn("echo custom-hook", pc_after)
            self.assertNotIn(interlinked.HOOK_START, pc_after)
            self.assertFalse((repo / ".git/hooks/commit-msg").exists())

            cfg_after = json.loads(settings_path.read_text(encoding="utf-8"))
            self.assertEqual(cfg_after["permissions"], {"allow": ["Read"]})
            self.assertEqual(len(cfg_after["hooks"]["PreToolUse"]), 1)
            self.assertEqual(cfg_after["hooks"]["PreToolUse"][0]["matcher"], "WebFetch")


if __name__ == "__main__":
    unittest.main()
