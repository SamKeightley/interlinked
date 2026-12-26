"""Guard, pr-check, and fragment (new/list/preview/rollup) tests."""

from __future__ import annotations

import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

try:
    from tests.helpers import KIT_ROOT, _run_cli
except ImportError:
    from helpers import KIT_ROOT, _run_cli

import interlinked


class TestPrFragmentVerify(unittest.TestCase):
    def test_guard_blocks_secrets_env_main_ai_trailers_and_redacts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "guarded_repo"
            repo.mkdir()

            def git(*args: str) -> str:
                res = subprocess.run(
                    ["git", "-C", str(repo), *args],
                    capture_output=True, text=True, check=True,
                    timeout=60,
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

    def test_guard_constitution_protection_and_raised_claude_hook(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "const_repo"
            repo.mkdir()

            def git(*args: str) -> str:
                res = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True, timeout=60)
                return res.stdout

            git("init", "-b", "main")
            git("config", "user.email", "test@example.com")
            git("config", "user.name", "Test User")
            git("config", "commit.gpgsign", "false")
            git("config", "core.autocrlf", "false")
            (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
            git("add", "README.md")
            git("commit", "-m", "chore: init")
            git("checkout", "-b", "feat/work")

            (repo / "crates/core").mkdir(parents=True)
            (repo / "crates/core/AGENTS.md").write_text("# Local Guide\n", encoding="utf-8")
            (repo / "crates/core/lib.rs").write_text("pub fn x() {}\n", encoding="utf-8")

            # 1. Mixed staging (sharded AGENTS.md + app code) -> blocked
            git("add", "crates/core/AGENTS.md", "crates/core/lib.rs")
            rc_mix, out_mix = _run_cli("guard", "--target", str(repo), "--staged", "--json")
            self.assertEqual(rc_mix, 1, out_mix)
            self.assertTrue(
                any(v["kind"] == "constitution-mixed-edit" for v in json.loads(out_mix)["violations"]),
                out_mix,
            )

            # 2. Explicit override --allow-constitution-edit -> PASS
            rc_ovr, out_ovr = _run_cli(
                "guard", "--target", str(repo), "--staged", "--allow-constitution-edit", "--json"
            )
            self.assertEqual(rc_ovr, 0, out_ovr)

            # 3. Constitution-only staging -> PASS without override
            git("reset", "HEAD", "crates/core/lib.rs")
            rc_only, out_only = _run_cli("guard", "--target", str(repo), "--staged", "--json")
            self.assertEqual(rc_only, 0, out_only)

            # 4. Claude hook in 'raised' posture blocks Edit on AGENTS.md / .agents/rules/*, allows app code
            (repo / ".agents").mkdir(exist_ok=True)
            (repo / ".agents/interlinked.lock.json").write_text(
                json.dumps({"interlinkedVersion": "14.0.1", "posture": "raised"}, indent=2) + "\n",
                encoding="utf-8",
            )
            c_sharded, m_sharded = interlinked._handle_claude_hook(
                repo,
                json.dumps(
                    {
                        "hook_event_name": "PreToolUse",
                        "tool_name": "Edit",
                        "tool_input": {"file_path": str(repo / "crates/core/AGENTS.md")},
                    }
                ),
            )
            self.assertEqual(c_sharded, 2)
            self.assertIn("constitution file", m_sharded)

            c_rule, _ = interlinked._handle_claude_hook(
                repo,
                json.dumps(
                    {
                        "hook_event_name": "PreToolUse",
                        "tool_name": "Write",
                        "tool_input": {"file_path": ".agents/rules/security.md"},
                    }
                ),
            )
            self.assertEqual(c_rule, 2)

            c_app, _ = interlinked._handle_claude_hook(
                repo,
                json.dumps(
                    {
                        "hook_event_name": "PreToolUse",
                        "tool_name": "Edit",
                        "tool_input": {"file_path": str(repo / "crates/core/lib.rs")},
                    }
                ),
            )
            self.assertEqual(c_app, 0)

    def test_v15_1_pr_check_truth_table_lockfiles_scope_warnings_and_mcp(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "pr_repo"
            (repo / "src").mkdir(parents=True)
            (repo / "tests").mkdir(parents=True)
            (repo / "migrations").mkdir(parents=True)
            (repo / ".github/workflows").mkdir(parents=True)
            (repo / ".agents").mkdir(parents=True)

            def git(*args: str) -> str:
                res = subprocess.run(
                    ["git", "-C", str(repo), *args],
                    capture_output=True, text=True, check=True,
                    timeout=60,
                )
                return res.stdout

            git("init", "-b", "main")
            git("config", "user.email", "t@example.com")
            git("config", "user.name", "Tester")
            git("config", "commit.gpgsign", "false")
            git("config", "core.autocrlf", "false")

            (repo / "AGENTS.md").write_text("# Demo PR Repo\n", encoding="utf-8")
            (repo / "src/core.py").write_text("def compute(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
            (repo / "tests/test_core.py").write_text("def test_compute():\n    assert True\n", encoding="utf-8")
            (repo / "migrations/001_init.sql").write_text("CREATE TABLE items (id INT PRIMARY KEY);\n", encoding="utf-8")
            (repo / ".github/workflows/ci.yml").write_text("name: ci\non: [push]\n", encoding="utf-8")
            (repo / ".agents/interlinked.py").write_text("# vendored baseline\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "chore: baseline on main")

            # 1. Clean small branch ignoring massive Cargo.lock & vendored .agents/interlinked.py -> Ready-For-Draft-PR
            git("checkout", "-b", "feat/easy-clean")
            (repo / "src/core.py").write_text(
                "def compute(x: int) -> int:\n    return (x * 2) + 1\n",
                encoding="utf-8",
            )
            huge_lock = "\n".join(f'[[package]]\nname = "pkg-{i}"\nversion = "1.0.0"' for i in range(600)) + "\n"
            (repo / "Cargo.lock").write_text(huge_lock, encoding="utf-8")
            (repo / ".agents/interlinked.py").write_text(
                "# vendored update\n" + ("\n".join(f"X_{i} = {i}" for i in range(500))) + "\n",
                encoding="utf-8",
            )
            git("add", ".")
            git("commit", "-m", "feat: update compute with lockfile bump")

            rc_ok, out_ok = _run_cli("pr-check", "--target", str(repo), "--strict", "--json")
            self.assertEqual(rc_ok, 0, out_ok)
            p_ok = json.loads(out_ok)
            self.assertEqual(p_ok["status"], "Ready-For-Draft-PR")
            self.assertEqual(p_ok["base"], "main")
            self.assertEqual(p_ok["ease"], "easy")
            self.assertEqual(p_ok["lockfilesExcluded"], ["Cargo.lock"])
            self.assertLess(p_ok["logicLocChanged"], 20)
            self.assertGreater(p_ok["totalLocChanged"], 2000)
            self.assertEqual(p_ok["scopeWarnings"], [])

            # Also verify 15th read-only MCP tool `check_pr_scope`
            mcp_req = {
                "jsonrpc": "2.0",
                "id": 151,
                "method": "tools/call",
                "params": {"name": "check_pr_scope", "arguments": {"target": str(repo), "maxLoc": 400}},
            }
            in_b = io.BytesIO((json.dumps(mcp_req) + "\n").encode("utf-8"))
            out_b = io.BytesIO()
            self.assertEqual(interlinked.run_mcp_server(KIT_ROOT, repo, in_stream=in_b, out_stream=out_b), 0)
            mcp_resp = json.loads(out_b.getvalue().decode("utf-8").strip())
            self.assertFalse(mcp_resp["result"]["isError"])
            p_mcp = json.loads(mcp_resp["result"]["content"][0]["text"])
            self.assertEqual(p_mcp["status"], "Ready-For-Draft-PR")
            self.assertEqual(p_mcp["lockfilesExcluded"], ["Cargo.lock"])

            # 2. Newly added forward migration (status == 'A') is valid, marks ease == 'hard' due to sensitive path
            (repo / "migrations/002_add_col.sql").write_text("ALTER TABLE items ADD COLUMN name TEXT;\n", encoding="utf-8")
            git("add", "migrations/002_add_col.sql")
            git("commit", "-m", "feat: add forward migration")
            rc_mig_a, out_mig_a = _run_cli("pr-check", "--target", str(repo), "--strict", "--json")
            self.assertEqual(rc_mig_a, 0, out_mig_a)
            p_mig_a = json.loads(out_mig_a)
            self.assertEqual(p_mig_a["status"], "Ready-For-Draft-PR")
            self.assertEqual(p_mig_a["ease"], "hard")

            # 3. Dirty-Worktree (unstaged/untracked changes): non-strict exits 0, --strict exits 1
            (repo / "src/scratch.py").write_text("TMP = 1\n", encoding="utf-8")
            rc_dw0, out_dw0 = _run_cli("pr-check", "--target", str(repo), "--json")
            self.assertEqual(rc_dw0, 0, out_dw0)
            self.assertEqual(json.loads(out_dw0)["status"], "Dirty-Worktree")
            rc_dw1, _ = _run_cli("pr-check", "--target", str(repo), "--strict", "--json")
            self.assertEqual(rc_dw1, 1)
            (repo / "src/scratch.py").unlink()

            # 4. Needs-Split: mixed .github/workflows/* alongside application source
            git("checkout", "main")
            git("checkout", "-b", "feat/mixed-ci")
            (repo / ".github/workflows/ci.yml").write_text("name: ci\non: [push, pull_request]\n", encoding="utf-8")
            (repo / "src/core.py").write_text("def compute(x: int) -> int:\n    return x + 10\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "chore: mix ci and app")
            rc_ci0, out_ci0 = _run_cli("pr-check", "--target", str(repo), "--json")
            self.assertEqual(rc_ci0, 0, out_ci0)
            p_ci = json.loads(out_ci0)
            self.assertEqual(p_ci["status"], "Needs-Split")
            self.assertTrue(any(w["kind"] == "mixed-ci-workflow" for w in p_ci["scopeWarnings"]), p_ci)
            rc_ci1, _ = _run_cli("pr-check", "--target", str(repo), "--strict", "--json")
            self.assertEqual(rc_ci1, 1)

            # 5. Needs-Split: mixed test deletion alongside non-test file changes
            git("checkout", "main")
            git("checkout", "-b", "feat/mixed-test-del")
            git("rm", "tests/test_core.py")
            (repo / "src/core.py").write_text("def compute(x: int) -> int:\n    return x + 20\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "refactor: drop test with app edit")
            rc_td, out_td = _run_cli("pr-check", "--target", str(repo), "--json")
            self.assertEqual(rc_td, 0, out_td)
            p_td = json.loads(out_td)
            self.assertEqual(p_td["status"], "Needs-Split")
            self.assertTrue(
                any(w["kind"] == "mixed-test-deletion" and "tests/test_core.py" in w["files"] for w in p_td["scopeWarnings"]),
                p_td,
            )

            # 6. Needs-Split: modified committed SQL migration
            git("checkout", "main")
            git("checkout", "-b", "feat/mod-migration")
            (repo / "migrations/001_init.sql").write_text(
                "CREATE TABLE items (id BIGINT PRIMARY KEY);\n", encoding="utf-8"
            )
            git("add", "migrations/001_init.sql")
            git("commit", "-m", "fix: mutate committed migration")
            rc_mm, out_mm = _run_cli("pr-check", "--target", str(repo), "--json")
            self.assertEqual(rc_mm, 0, out_mm)
            p_mm = json.loads(out_mm)
            self.assertEqual(p_mm["status"], "Needs-Split")
            self.assertTrue(
                any(
                    w["kind"] == "modified-committed-migration" and "migrations/001_init.sql" in w["files"]
                    for w in p_mm["scopeWarnings"]
                ),
                p_mm,
            )

            # 7. Needs-Split: oversized non-lockfile logic LOC (> 400)
            git("checkout", "main")
            git("checkout", "-b", "feat/oversized")
            (repo / "src/large.py").write_text(
                "\n".join(f"def helper_{i}() -> int:\n    return {i}" for i in range(220)) + "\n",
                encoding="utf-8",
            )
            git("add", "src/large.py")
            git("commit", "-m", "feat: add 440 LOC module")
            rc_ov, out_ov = _run_cli("pr-check", "--target", str(repo), "--json")
            self.assertEqual(rc_ov, 0, out_ov)
            p_ov = json.loads(out_ov)
            self.assertEqual(p_ov["status"], "Needs-Split")
            self.assertGreater(p_ov["logicLocChanged"], 400)
            self.assertTrue(any(w["kind"] == "oversized-pr" for w in p_ov["scopeWarnings"]), p_ov)

            # Raising --max-loc 500 allows it cleanly
            rc_ov_hi, out_ov_hi = _run_cli("pr-check", "--target", str(repo), "--max-loc", "500", "--strict", "--json")
            self.assertEqual(rc_ov_hi, 0, out_ov_hi)
            self.assertEqual(json.loads(out_ov_hi)["status"], "Ready-For-Draft-PR")

            # 8. Blocked: staged secret OR check error exits 1 even without --strict
            fake_aws_real = "AKIA" + "9X8Y7Z6W5V4U3T2S"
            (repo / "src/leaked.py").write_text(f'AWS_KEY = "{fake_aws_real}"\n', encoding="utf-8")
            git("add", "src/leaked.py")
            rc_blk, out_blk = _run_cli("pr-check", "--target", str(repo), "--max-loc", "500", "--json")
            self.assertEqual(rc_blk, 1, out_blk)
            self.assertEqual(json.loads(out_blk)["status"], "Blocked")
            git("reset", "--hard", "HEAD")

            (repo / "AGENTS.md").write_text("# Broken\nSee [missing](./missing-doc.md)\n", encoding="utf-8")
            git("add", "AGENTS.md")
            git("commit", "-m", "docs: broken link")
            rc_blk2, out_blk2 = _run_cli("pr-check", "--target", str(repo), "--max-loc", "500", "--json")
            self.assertEqual(rc_blk2, 1, out_blk2)
            self.assertEqual(json.loads(out_blk2)["status"], "Blocked")

    def test_v15_1_fragment_new_list_rollup_marker_keep_and_traversal_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "frag_repo"
            (repo / "docs/fragments").mkdir(parents=True)
            (repo / "docs/fragments/README.md").write_text("# Pending Fragments\n", encoding="utf-8")

            # 1. Path traversal rejection on --id, --dir, and --into
            for bad_argv in (
                ("fragment", "--target", str(repo), "new", "--title", "Bad", "--id", "../escape", "--json"),
                ("fragment", "--target", str(repo), "new", "--title", "Bad", "--id", "sub/nested", "--json"),
                ("fragment", "--target", str(repo), "new", "--title", "Bad", "--dir", "../outside", "--json"),
                ("fragment", "--target", str(repo), "rollup", "--into", "../outside.md", "--json"),
            ):
                rc_bad, out_bad = _run_cli(*bad_argv)
                self.assertEqual(rc_bad, 1, f"Expected failure for {bad_argv}: {out_bad}")
                self.assertFalse(json.loads(out_bad)["ok"])

            # 2. Explicit --id fragment creation + refusal to overwrite existing fragment
            rc_n1, out_n1 = _run_cli(
                "fragment", "--target", str(repo), "new",
                "--id", "01-rate-limiter",
                "--kind", "added",
                "--title", "Add token-bucket rate limiter",
                "--body", "Enforces bounded burst capacity per tenant.",
                "--json",
            )
            self.assertEqual(rc_n1, 0, out_n1)
            f1_path = repo / "docs/fragments/01-rate-limiter.md"
            self.assertTrue(f1_path.is_file())
            f1_txt = f1_path.read_text(encoding="utf-8")
            self.assertIn("id: 01-rate-limiter", f1_txt)
            self.assertIn("kind: added", f1_txt)
            self.assertIn("- **[added] Add token-bucket rate limiter**", f1_txt)
            self.assertIn("Enforces bounded burst capacity per tenant.", f1_txt)

            # Duplicate --id must fail without overwriting
            rc_dup, out_dup = _run_cli(
                "fragment", "--target", str(repo), "new",
                "--id", "01-rate-limiter",
                "--kind", "removed",
                "--title", "Attempt overwrite",
                "--json",
            )
            self.assertEqual(rc_dup, 1, out_dup)
            self.assertIn("Add token-bucket rate limiter", f1_path.read_text(encoding="utf-8"))

            # 3. Auto-slugged fragments (<utc_compact>_<slug>.md)
            rc_n2, out_n2 = _run_cli(
                "fragment", "--target", str(repo), "new",
                "--kind", "fixed",
                "--title", "Handle empty frame edge case",
                "--json",
            )
            self.assertEqual(rc_n2, 0, out_n2)
            f2_rel = json.loads(out_n2)["fragment"]["path"]
            self.assertTrue(f2_rel.endswith("_handle-empty-frame-edge-case.md"), f2_rel)

            rc_n3, out_n3 = _run_cli(
                "fragment", "--target", str(repo), "new",
                "--kind", "tombstone",
                "--title", "Retire legacy v1 parser shim",
                "--json",
            )
            self.assertEqual(rc_n3, 0, out_n3)

            # 4. fragment list ignores README.md and sorts deterministically by filename
            rc_ls, out_ls = _run_cli("fragment", "--target", str(repo), "list", "--json")
            self.assertEqual(rc_ls, 0, out_ls)
            p_ls = json.loads(out_ls)
            self.assertEqual(p_ls["count"], 3)
            fnames = [it["filename"] for it in p_ls["fragments"]]
            self.assertEqual(fnames, sorted(fnames))
            self.assertNotIn("README.md", fnames)
            self.assertEqual(fnames[0], "01-rate-limiter.md")

            # 5. rollup WITHOUT marker (creates missing file, then appends on second rollup) + --keep preserves fragments
            rc_ru_keep, out_ru_keep = _run_cli(
                "fragment", "--target", str(repo), "rollup",
                "--into", "docs/release-notes.md",
                "--heading", "## v1.0.0",
                "--keep",
                "--json",
            )
            self.assertEqual(rc_ru_keep, 0, out_ru_keep)
            notes_path = repo / "docs/release-notes.md"
            self.assertTrue(notes_path.is_file())
            notes_txt = notes_path.read_text(encoding="utf-8")
            self.assertIn("## v1.0.0", notes_txt)
            self.assertIn("### Added", notes_txt)
            self.assertIn("### Fixed", notes_txt)
            self.assertIn("### Tombstone", notes_txt)
            self.assertIn("- **[added] Add token-bucket rate limiter**", notes_txt)
            # Source fragments still present because --keep was used
            self.assertEqual(json.loads(_run_cli("fragment", "--target", str(repo), "list", "--json")[1])["count"], 3)

            # 6. rollup WITH <!-- interlinked:fragments --> marker inserts right after marker and deletes fragments
            changelog = repo / "CHANGELOG.md"
            changelog.write_text(
                "# Changelog\n\n<!-- interlinked:fragments -->\n\n## v0.9.0\n- Initial release\n",
                encoding="utf-8",
            )
            rc_dry, _ = _run_cli(
                "fragment", "--target", str(repo), "rollup",
                "--into", "CHANGELOG.md",
                "--heading", "## v1.1.0",
                "--dry-run",
                "--json",
            )
            self.assertEqual(rc_dry, 0)
            self.assertNotIn("## v1.1.0", changelog.read_text(encoding="utf-8"))

            rc_ru, out_ru = _run_cli(
                "fragment", "--target", str(repo), "rollup",
                "--into", "CHANGELOG.md",
                "--heading", "## v1.1.0",
                "--json",
            )
            self.assertEqual(rc_ru, 0, out_ru)
            cl_txt = changelog.read_text(encoding="utf-8")
            marker_idx = cl_txt.index("<!-- interlinked:fragments -->")
            v11_idx = cl_txt.index("## v1.1.0")
            v09_idx = cl_txt.index("## v0.9.0")
            self.assertLess(marker_idx, v11_idx)
            self.assertLess(v11_idx, v09_idx)

            # Pending fragments deleted, README.md preserved!
            self.assertTrue((repo / "docs/fragments/README.md").is_file())
            self.assertEqual(json.loads(_run_cli("fragment", "--target", str(repo), "list", "--json")[1])["count"], 0)

    def test_v15_1_guard_staged_immutable_committed_migrations(self) -> None:
        # 1. Verify _is_migration_file helper across supported ORM / SQL layouts
        for mig_p in (
            "migrations/001_init.sql",
            "services/billing/migrations/002_ledger.sql",
            "db/migrate/20260101_create_users.rb",
            "apps/core/db/migrate/20260102_idx.rb",
            "alembic/versions/a1b2c3_init.py",
            "backend/alembic/versions/d4e5f6_col.py",
            "prisma/migrations/20260101_init/migration.sql",
            "packages/db/prisma/migrations/20260101_init/migration.sql",
        ):
            self.assertTrue(interlinked._is_migration_file(mig_p), mig_p)
        for non_mig in ("src/migrations.py", "docs/migrations.md", "alembic/versions/__init__.py"):
            self.assertFalse(interlinked._is_migration_file(non_mig), non_mig)

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "mig_repo"
            (repo / "migrations").mkdir(parents=True)

            def git(*args: str) -> str:
                res = subprocess.run(
                    ["git", "-C", str(repo), *args],
                    capture_output=True, text=True, check=True,
                    timeout=60,
                )
                return res.stdout

            git("init", "-b", "main")
            git("config", "user.email", "t@example.com")
            git("config", "user.name", "Tester")
            git("config", "commit.gpgsign", "false")
            git("config", "core.autocrlf", "false")

            (repo / "migrations/001_init.sql").write_text("CREATE TABLE users (id INT PRIMARY KEY);\n", encoding="utf-8")
            git("add", "migrations/001_init.sql")
            git("commit", "-m", "chore: initial schema")
            git("checkout", "-b", "feat/new-migration")

            # 2. Newly added forward migration (status == 'A') is completely allowed
            (repo / "migrations/002_add_col.sql").write_text("ALTER TABLE users ADD COLUMN email TEXT;\n", encoding="utf-8")
            git("add", "migrations/002_add_col.sql")
            rc_add, out_add = _run_cli("guard", "--target", str(repo), "--staged", "--json")
            self.assertEqual(rc_add, 0, out_add)
            self.assertEqual(json.loads(out_add)["violations"], [])
            git("commit", "-m", "feat: add 002 migration")

            # 3. In-place modification of committed migrations/001_init.sql is blocked
            (repo / "migrations/001_init.sql").write_text(
                "CREATE TABLE users (id BIGINT PRIMARY KEY);\n", encoding="utf-8"
            )
            git("add", "migrations/001_init.sql")
            rc_mod, out_mod = _run_cli("guard", "--target", str(repo), "--staged", "--json")
            self.assertEqual(rc_mod, 1, out_mod)
            mod_viols = json.loads(out_mod)["violations"]
            self.assertTrue(
                any(
                    v["kind"] == "immutable-migration-modified" and v["file"] == "migrations/001_init.sql"
                    for v in mod_viols
                ),
                mod_viols,
            )

            # 4. --allow-migration-edit explicitly permits the staged edit
            rc_allow, out_allow = _run_cli(
                "guard", "--target", str(repo), "--staged", "--allow-migration-edit", "--json"
            )
            self.assertEqual(rc_allow, 0, out_allow)

            # 5. Deleting or renaming a committed migration is also caught
            git("reset", "--hard", "HEAD")
            git("rm", "migrations/001_init.sql")
            rc_del, out_del = _run_cli("guard", "--target", str(repo), "--staged", "--json")
            self.assertEqual(rc_del, 1, out_del)
            self.assertTrue(
                any(v["kind"] == "immutable-migration-modified" for v in json.loads(out_del)["violations"])
            )

            git("reset", "--hard", "HEAD")
            git("mv", "migrations/001_init.sql", "migrations/001_renamed.sql")
            rc_ren, out_ren = _run_cli("guard", "--target", str(repo), "--staged", "--json")
            self.assertEqual(rc_ren, 1, out_ren)
            self.assertTrue(
                any(v["kind"] == "immutable-migration-modified" for v in json.loads(out_ren)["violations"])
            )

if __name__ == "__main__":
    unittest.main()
