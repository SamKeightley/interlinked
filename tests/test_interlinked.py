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


if __name__ == "__main__":
    unittest.main()
