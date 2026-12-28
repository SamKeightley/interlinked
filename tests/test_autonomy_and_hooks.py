"""Autonomy, simulate, homograph/BiDi, control-plane, fail-closed, 9-runtime install-hooks & hook, receipt, emit-mcp, and posture tests."""

from __future__ import annotations

import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

try:
    from tests.helpers import KIT_ROOT, _run_cli, _sample_placeholders, _write_vars
except ImportError:
    from helpers import KIT_ROOT, _run_cli, _sample_placeholders, _write_vars

import interlinked


class TestAutonomyAndHooks(unittest.TestCase):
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
            subprocess.run(["git", "-C", str(repo), "init"], capture_output=True, text=True, check=True, timeout=60)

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

    def test_v17_autonomy_command_families_hooks_receipt_mcp_and_ui(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "auto_repo"
            repo.mkdir()
            subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], capture_output=True, check=True, timeout=60)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], capture_output=True, check=True, timeout=60)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], capture_output=True, check=True, timeout=60)
            subprocess.run(["git", "-C", str(repo), "config", "commit.gpgsign", "false"], capture_output=True, check=True, timeout=60)
            (repo / "app.py").write_text("def run(): return 1\n", encoding="utf-8")

            # 1. init seeds .agents/autonomy.json (L2 standard), .agents/hooks.json, and gitignores .agents/.receipt.json
            rc_in, out_in = _run_cli("init", "--target", str(repo), "--kit-root", str(KIT_ROOT), "--json")
            self.assertEqual(rc_in, 0, out_in)
            self.assertTrue((repo / ".agents/autonomy.json").is_file())
            self.assertTrue((repo / ".agents/hooks.json").is_file())
            self.assertIn(".agents/.receipt.json", (repo / ".gitignore").read_text(encoding="utf-8"))

            # 2. Command-family normalization & L0-L4 evaluation + smuggling/hard-deny defenses
            rc_t1, out_t1 = _run_cli("autonomy", "test", "git -C some/dir pull --rebase origin main", "--target", str(repo), "--json")
            self.assertEqual(rc_t1, 0, out_t1)
            t1 = json.loads(out_t1)
            self.assertEqual(t1["decision"], "allow")
            self.assertEqual(t1["families"], ["git pull"])
            self.assertIn("command(git pull)", t1["permissionOverrides"])

            # At L2 standard, git merge prompts ('ask') until added via `autonomy allow` or L3
            rc_t2, out_t2 = _run_cli("autonomy", "test", "git merge feat/foo", "--target", str(repo), "--json")
            self.assertEqual(rc_t2, 0, out_t2)
            self.assertEqual(json.loads(out_t2)["decision"], "ask")

            rc_al, out_al = _run_cli("autonomy", "allow", "git merge feat/any-branch", "--target", str(repo), "--json")
            self.assertEqual(rc_al, 0, out_al)
            self.assertEqual(json.loads(out_al)["family"], "git merge")

            rc_t3, out_t3 = _run_cli("autonomy", "test", "git merge feat/another-branch", "--target", str(repo), "--json")
            self.assertEqual(rc_t3, 0, out_t3)
            self.assertEqual(json.loads(out_t3)["decision"], "allow")

            # Chaining smuggling & hard denies MUST NEVER be auto-allowed even at L4
            _run_cli("autonomy", "set", "4", "--target", str(repo), "--json")
            rc_d1, out_d1 = _run_cli("autonomy", "test", "git pull && git push --force origin main", "--target", str(repo), "--json")
            self.assertEqual(rc_d1, 1, out_d1)
            self.assertEqual(json.loads(out_d1)["decision"], "deny")

            rc_up, out_up = _run_cli("autonomy", "test", "git pull --upload-pack=evil", "--target", str(repo), "--json")
            self.assertEqual(rc_up, 1, out_up)
            self.assertEqual(json.loads(out_up)["decision"], "deny")

            rc_s1, out_s1 = _run_cli("autonomy", "test", "git pull && echo $(whoami)", "--target", str(repo), "--json")
            self.assertEqual(rc_s1, 0, out_s1)
            self.assertEqual(json.loads(out_s1)["decision"], "ask")

            # Custom deny overrides L4
            _run_cli("autonomy", "deny", "git push", "--target", str(repo), "--json")
            rc_d2, out_d2 = _run_cli("autonomy", "test", "git push origin feat/x", "--target", str(repo), "--json")
            self.assertEqual(rc_d2, 1, out_d2)
            self.assertEqual(json.loads(out_d2)["decision"], "deny")

            # Export to Claude settings.json + Antigravity rules
            _run_cli("autonomy", "set", "2", "--target", str(repo), "--json")
            rc_ex, out_ex = _run_cli("autonomy", "export", "--target", str(repo), "--agent", "all", "--write", "--json")
            self.assertEqual(rc_ex, 0, out_ex)
            ex = json.loads(out_ex)
            self.assertIn(".claude/settings.json", ex["written"])
            csettings = json.loads((repo / ".claude/settings.json").read_text(encoding="utf-8"))
            self.assertIn("Bash(git merge:*)", csettings["permissions"]["allow"])

            # 3. Antigravity lifecycle hooks (strict camelCase protojson contracts)
            ss = interlinked._handle_antigravity_hook(repo, "session-start", json.dumps({"conversationId": "c1"}))
            self.assertIn("injectSteps", ss)
            self.assertIn("interlinked v", ss["injectSteps"][0]["systemMessage"]["systemMessage"])

            pt_allow = interlinked._handle_antigravity_hook(
                repo,
                "pre-tool",
                json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "git merge feat/bar"}}}),
            )
            self.assertEqual(pt_allow["decision"], "allow")
            self.assertIn("command(git merge)", pt_allow["permissionOverrides"])

            pt_deny = interlinked._handle_antigravity_hook(
                repo,
                "pre-tool",
                json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "git commit --no-verify -m x"}}}),
            )
            self.assertEqual(pt_deny["decision"], "deny")

            # L0 supervised asks before file edits
            _run_cli("autonomy", "set", "0", "--target", str(repo), "--json")
            pt_edit_l0 = interlinked._handle_antigravity_hook(
                repo,
                "pre-tool",
                json.dumps({"toolCall": {"name": "edit_file", "args": {"Path": str(repo / "app.py")}}}),
            )
            self.assertEqual(pt_edit_l0["decision"], "ask")
            _run_cli("autonomy", "set", "2", "--target", str(repo), "--json")

            # Stop hook guards against infinite loops via continuationActive=True
            st_loop = interlinked._handle_antigravity_hook(
                repo, "stop", json.dumps({"terminationReason": "NO_TOOL_CALL", "continuationActive": True})
            )
            self.assertEqual(st_loop, {})

            # 4. Proof-of-Use telemetry receipt + blocked from git staging + emit-mcp + 17th/18th MCP tools + UI API
            rc_rec, out_rec = _run_cli("receipt", "--target", str(repo), "--json")
            self.assertEqual(rc_rec, 0, out_rec)
            rec = json.loads(out_rec)
            self.assertEqual(rec["status"], "ACTIVE")
            self.assertGreaterEqual(rec["totalInvocations"], 2)
            self.assertIn("autonomy=L2(standard)", rec["footer"])

            # Guard blocks staging .agents/.receipt.json
            subprocess.run(["git", "-C", str(repo), "add", "-f", ".agents/.receipt.json"], capture_output=True, check=True, timeout=60)
            rc_grd, out_grd = _run_cli("guard", "--target", str(repo), "--staged", "--allow-main", "--json")
            self.assertEqual(rc_grd, 1, out_grd)
            self.assertTrue(any(".receipt.json" in v["message"] for v in json.loads(out_grd)["violations"]))
            subprocess.run(["git", "-C", str(repo), "rm", "--cached", "-f", ".agents/.receipt.json"], capture_output=True, check=True, timeout=60)

            # emit-mcp creates .mcp.json cleanly
            rc_mcp, out_mcp = _run_cli("emit-mcp", "--target", str(repo), "--json")
            self.assertEqual(rc_mcp, 0, out_mcp)
            mcp_doc = json.loads((repo / ".mcp.json").read_text(encoding="utf-8"))
            self.assertIn("interlinked", mcp_doc["mcpServers"])

            # MCP 17th & 18th tools (autonomy_policy, session_receipt)
            mcp_reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "autonomy_policy", "arguments": {"command": "git merge main"}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "session_receipt", "arguments": {}}},
            ]
            in_b = io.BytesIO(("\n".join(json.dumps(r) for r in mcp_reqs) + "\n").encode("utf-8"))
            out_b = io.BytesIO()
            self.assertEqual(interlinked.run_mcp_server(KIT_ROOT, repo, in_stream=in_b, out_stream=out_b), 0)
            resps = [json.loads(ln) for ln in out_b.getvalue().decode("utf-8").splitlines() if ln.strip()]
            self.assertEqual(json.loads(resps[0]["result"]["content"][0]["text"])["decision"], "allow")
            self.assertEqual(json.loads(resps[1]["result"]["content"][0]["text"])["status"], "ACTIVE")

            # UI POST /api/autonomy and GET /api/state
            code_a, body_a = interlinked._ui_handle_api(KIT_ROOT, repo, "POST", "/api/autonomy", {"level": 3, "allowCommand": "cargo clippy"})
            self.assertEqual(code_a, 200, body_a)
            self.assertEqual(body_a["level"], 3)
            self.assertIn("cargo clippy", body_a["customAllow"])

            code_s, body_s = interlinked._ui_handle_api(KIT_ROOT, repo, "GET", "/api/state", {})
            self.assertEqual(code_s, 200)
            self.assertEqual(body_s["autonomy"]["level"], 3)
            self.assertEqual(body_s["receipt"]["status"], "ACTIVE")

    def test_v18_all_nine_native_lifecycle_hooks_install_dispatch_and_uninstall(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "v18_hooks_repo"
            repo.mkdir()
            subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], capture_output=True, check=True, timeout=60)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], capture_output=True, check=True, timeout=60)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], capture_output=True, check=True, timeout=60)
            subprocess.run(["git", "-C", str(repo), "config", "commit.gpgsign", "false"], capture_output=True, check=True, timeout=60)
            (repo / "app.py").write_text("def run(): return 1\n", encoding="utf-8")

            rc_in, out_in = _run_cli("init", "--target", str(repo), "--kit-root", str(KIT_ROOT), "--json")
            self.assertEqual(rc_in, 0, out_in)

            # 1. Seed pre-existing custom user hooks across 5 agent hook configs
            custom_files: dict[str, dict[str, object]] = {
                ".claude/settings.json": {
                    "permissions": {"allow": ["Read"]},
                    "hooks": {
                        "PreToolUse": [
                            {"matcher": "WebFetch", "hooks": [{"type": "command", "command": "echo custom-claude"}]}
                        ]
                    },
                },
                ".cursor/hooks.json": {
                    "version": 1,
                    "hooks": {
                        "beforeShellExecution": [{"command": "echo custom-cursor"}]
                    },
                },
                ".gemini/settings.json": {
                    "theme": "Default",
                    "hooks": {
                        "BeforeTool": [
                            {
                                "matcher": "read_file",
                                "hooks": [{"name": "custom-gemini", "type": "command", "command": "echo custom-gemini"}],
                            }
                        ]
                    },
                },
                ".codex/hooks.json": {
                    "hooks": {
                        "PreToolUse": [
                            {"matcher": "Read", "hooks": [{"type": "command", "command": "echo custom-codex"}]}
                        ]
                    },
                },
                ".windsurf/hooks.json": {
                    "hooks": {
                        "pre_run_command": [
                            {"name": "custom-windsurf", "command": "echo custom-windsurf", "enabled": True}
                        ]
                    },
                },
            }
            for rel_path, doc in custom_files.items():
                p = repo / rel_path
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")

            # 2. Install all 9 native hook configs (twice to verify idempotency)
            for _ in range(2):
                rc_inst, out_inst = _run_cli("install-hooks", "--target", str(repo), "--agent", "all")
                self.assertEqual(rc_inst, 0, out_inst)

            expected_files = [
                ".agents/hooks.json",
                ".claude/settings.json",
                ".cursor/hooks.json",
                ".opencode/plugins/interlinked/index.js",
                ".gemini/settings.json",
                ".codex/hooks.json",
                ".github/hooks/interlinked.json",
                ".windsurf/hooks.json",
                ".git/hooks/pre-commit",
                ".git/hooks/commit-msg",
            ]
            for rel_path in expected_files:
                self.assertTrue((repo / rel_path).is_file(), f"Missing installed hook file: {rel_path}")

            # Verify autonomy show --json reports hooksInstalled True for all 9 runtimes
            rc_show, out_show = _run_cli("autonomy", "show", "--target", str(repo), "--json")
            self.assertEqual(rc_show, 0, out_show)
            hooks_installed = json.loads(out_show)["hooksInstalled"]
            all_nine = ("antigravity", "claude", "cursor", "opencode", "gemini", "codex", "copilot", "windsurf", "git")
            for rt in all_nine:
                self.assertTrue(hooks_installed.get(rt), f"Expected hooksInstalled[{rt}] == True, got {hooks_installed}")

            # Verify pre-existing custom user hooks are preserved alongside installed interlinked hooks
            claude_cfg = json.loads((repo / ".claude/settings.json").read_text(encoding="utf-8"))
            self.assertEqual(claude_cfg["permissions"], {"allow": ["Read"]})
            self.assertEqual(len(claude_cfg["hooks"]["PreToolUse"]), 2)
            self.assertEqual(claude_cfg["hooks"]["PreToolUse"][0]["matcher"], "WebFetch")
            for ev in ("SessionStart", "PreToolUse", "PostToolUse", "Stop"):
                self.assertIn(ev, claude_cfg["hooks"])

            cursor_cfg = json.loads((repo / ".cursor/hooks.json").read_text(encoding="utf-8"))
            self.assertEqual(len(cursor_cfg["hooks"]["beforeShellExecution"]), 2)
            self.assertEqual(cursor_cfg["hooks"]["beforeShellExecution"][0]["command"], "echo custom-cursor")

            gemini_cfg = json.loads((repo / ".gemini/settings.json").read_text(encoding="utf-8"))
            self.assertEqual(gemini_cfg["theme"], "Default")
            self.assertEqual(len(gemini_cfg["hooks"]["BeforeTool"]), 2)
            self.assertEqual(gemini_cfg["hooks"]["BeforeTool"][0]["matcher"], "read_file")

            codex_cfg = json.loads((repo / ".codex/hooks.json").read_text(encoding="utf-8"))
            self.assertEqual(len(codex_cfg["hooks"]["PreToolUse"]), 2)
            self.assertEqual(codex_cfg["hooks"]["PreToolUse"][0]["matcher"], "Read")

            windsurf_cfg = json.loads((repo / ".windsurf/hooks.json").read_text(encoding="utf-8"))
            self.assertEqual(len(windsurf_cfg["hooks"]["pre_run_command"]), 2)
            self.assertEqual(windsurf_cfg["hooks"]["pre_run_command"][0]["name"], "custom-windsurf")

            # Verify OpenCode plugin exports both v1 (InterlinkedPlugin) and v2 (export default with setup)
            opencode_js = (repo / ".opencode/plugins/interlinked/index.js").read_text(encoding="utf-8")
            self.assertIn("export const InterlinkedPlugin", opencode_js)
            self.assertIn("export default", opencode_js)
            self.assertIn("async setup(", opencode_js)

            # Verify Copilot hook config has both bash and powershell keys
            copilot_cfg = json.loads((repo / ".github/hooks/interlinked.json").read_text(encoding="utf-8"))
            for ev in ("sessionStart", "preToolUse", "postToolUse", "sessionEnd"):
                self.assertIn(ev, copilot_cfg["hooks"])
                entry = copilot_cfg["hooks"][ev][0]
                self.assertIn("bash", entry)
                self.assertIn("powershell", entry)

            # 3. Wire-protocol dispatch tests across ALL 8 agent runtimes via _dispatch_runtime_hook
            # 3a. antigravity
            rc, body, err = interlinked._dispatch_runtime_hook(
                repo, "antigravity", "session-start", json.dumps({"conversationId": "c1"})
            )
            self.assertEqual(rc, 0)
            self.assertIn("injectSteps", body)
            self.assertIn("interlinked v", body["injectSteps"][0]["systemMessage"]["systemMessage"])

            rc, body, err = interlinked._dispatch_runtime_hook(
                repo,
                "antigravity",
                "pre-tool",
                json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "git status"}}}),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(body["decision"], "allow")
            self.assertIn("command(git status)", body["permissionOverrides"])

            rc, body, err = interlinked._dispatch_runtime_hook(
                repo,
                "antigravity",
                "pre-tool",
                json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "git commit --no-verify -m x"}}}),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(body["decision"], "deny")

            rc, body, err = interlinked._dispatch_runtime_hook(
                repo, "antigravity", "stop", json.dumps({"terminationReason": "NO_TOOL_CALL", "continuationActive": True})
            )
            self.assertEqual(rc, 0)
            self.assertEqual(body, {})

            # 3b. claude
            rc, body, err = interlinked._dispatch_runtime_hook(repo, "claude", "session-start", json.dumps({}))
            self.assertEqual(rc, 0)
            self.assertEqual(body["hookSpecificOutput"]["hookEventName"], "SessionStart")
            self.assertIn("interlinked v", body["hookSpecificOutput"]["additionalContext"])

            rc, body, err = interlinked._dispatch_runtime_hook(
                repo, "claude", "pre-tool", json.dumps({"tool_name": "Bash", "tool_input": {"command": "git status"}})
            )
            self.assertEqual(rc, 0)
            self.assertEqual(body["hookSpecificOutput"]["permissionDecision"], "allow")

            rc, body, err = interlinked._dispatch_runtime_hook(
                repo,
                "claude",
                "pre-tool",
                json.dumps({"tool_name": "Bash", "tool_input": {"command": "git push --force origin main"}}),
            )
            self.assertEqual(rc, 2)
            self.assertTrue(err.strip())

            rc, body, err = interlinked._dispatch_runtime_hook(
                repo, "claude", "stop", json.dumps({"stop_hook_active": True})
            )
            self.assertEqual(rc, 0)
            self.assertEqual(body, {})

            # 3c. cursor (Windows UTF-8 BOM prefix on beforeShellExecution stdin JSON)
            rc, body, err = interlinked._dispatch_runtime_hook(
                repo,
                "cursor",
                "pre-tool",
                "\ufeff" + json.dumps({"hook_event_name": "beforeShellExecution", "command": "git status"}),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(body["permission"], "allow")

            rc, body, err = interlinked._dispatch_runtime_hook(
                repo,
                "cursor",
                "pre-tool",
                "\ufeff" + json.dumps({"hook_event_name": "beforeShellExecution", "command": "git reset --hard HEAD~1"}),
            )
            self.assertEqual(rc, 2)
            self.assertEqual(body["permission"], "deny")
            self.assertTrue(err.strip())

            # 3d. opencode
            rc, body, err = interlinked._dispatch_runtime_hook(
                repo, "opencode", "pre-tool", json.dumps({"tool": "bash", "args": {"command": "git status"}})
            )
            self.assertEqual(rc, 0)
            self.assertEqual(body["decision"], "allow")

            rc, body, err = interlinked._dispatch_runtime_hook(
                repo,
                "opencode",
                "pre-tool",
                json.dumps({"tool": "bash", "args": {"command": "git commit --no-verify -m x"}}),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(body["decision"], "deny")

            # 3e. gemini
            rc, body, err = interlinked._dispatch_runtime_hook(repo, "gemini", "session-start", json.dumps({}))
            self.assertEqual(rc, 0)
            self.assertIn("interlinked v", body["systemMessage"])

            rc, body, err = interlinked._dispatch_runtime_hook(
                repo,
                "gemini",
                "pre-tool",
                json.dumps({"tool_name": "run_shell_command", "tool_input": {"command": "git status"}}),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(body["decision"], "allow")

            rc, body, err = interlinked._dispatch_runtime_hook(
                repo,
                "gemini",
                "pre-tool",
                json.dumps({"tool_name": "run_shell_command", "tool_input": {"command": "git push --force origin main"}}),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(body["decision"], "deny")

            # 3f. codex
            rc, body, err = interlinked._dispatch_runtime_hook(repo, "codex", "session-start", json.dumps({}))
            self.assertEqual(rc, 0)
            self.assertIn("interlinked v", body["additionalContext"])

            rc, body, err = interlinked._dispatch_runtime_hook(
                repo, "codex", "pre-tool", json.dumps({"tool_name": "Bash", "tool_input": {"command": "git status"}})
            )
            self.assertEqual(rc, 0)
            self.assertEqual(body["decision"], "allow")

            rc, body, err = interlinked._dispatch_runtime_hook(
                repo,
                "codex",
                "pre-tool",
                json.dumps({"tool_name": "Bash", "tool_input": {"command": "git commit --no-verify -m x"}}),
            )
            self.assertEqual(rc, 2)
            self.assertTrue(err.strip())

            # 3g. copilot (JSON-encoded string toolArgs; ALWAYS exit 0 for fail-closed safety)
            rc, body, err = interlinked._dispatch_runtime_hook(
                repo,
                "copilot",
                "pre-tool",
                json.dumps({"toolName": "bash", "toolArgs": json.dumps({"command": "git status"})}),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(body["permissionDecision"], "allow")

            rc, body, err = interlinked._dispatch_runtime_hook(
                repo,
                "copilot",
                "pre-tool",
                json.dumps({"toolName": "bash", "toolArgs": json.dumps({"command": "git push --force origin main"})}),
            )
            self.assertEqual(rc, 0)
            self.assertEqual(body["permissionDecision"], "deny")

            # 3h. windsurf (tool_info.command_line and tool_info.file_path at posture=locked)
            rc, body, err = interlinked._dispatch_runtime_hook(
                repo, "windsurf", "pre-tool", json.dumps({"tool_info": {"command_line": "git status"}})
            )
            self.assertEqual(rc, 0)

            rc, body, err = interlinked._dispatch_runtime_hook(
                repo,
                "windsurf",
                "pre-tool",
                json.dumps({"tool_info": {"command_line": "git commit --no-verify -m x"}}),
            )
            self.assertEqual(rc, 2)
            self.assertTrue(err.strip())

            rc_lock, out_lock = _run_cli("posture", "--target", str(repo), "--set", "locked", "--json")
            self.assertEqual(rc_lock, 0, out_lock)
            rc, body, err = interlinked._dispatch_runtime_hook(
                repo, "windsurf", "pre-tool", json.dumps({"tool_info": {"file_path": str(repo / "app.py")}})
            )
            self.assertEqual(rc, 2)
            self.assertTrue(err.strip())
            rc_std, out_std = _run_cli("posture", "--target", str(repo), "--set", "standard", "--json")
            self.assertEqual(rc_std, 0, out_std)

            # 4. Uninstall all 9 hooks cleanly while preserving every pre-existing custom user hook
            rc_un, out_un = _run_cli("install-hooks", "--target", str(repo), "--agent", "all", "--uninstall")
            self.assertEqual(rc_un, 0, out_un)

            rc_show_after, out_show_after = _run_cli("autonomy", "show", "--target", str(repo), "--json")
            self.assertEqual(rc_show_after, 0, out_show_after)
            hooks_after = json.loads(out_show_after)["hooksInstalled"]
            for rt in all_nine:
                self.assertFalse(hooks_after.get(rt), f"Expected hooksInstalled[{rt}] == False after uninstall")

            for removed_rel in (
                ".agents/hooks.json",
                ".opencode/plugins/interlinked/index.js",
                ".github/hooks/interlinked.json",
                ".git/hooks/pre-commit",
                ".git/hooks/commit-msg",
            ):
                self.assertFalse((repo / removed_rel).exists(), f"Expected removed file: {removed_rel}")

            claude_after = json.loads((repo / ".claude/settings.json").read_text(encoding="utf-8"))
            self.assertEqual(claude_after["permissions"], {"allow": ["Read"]})
            self.assertEqual(list(claude_after["hooks"].keys()), ["PreToolUse"])
            self.assertEqual(len(claude_after["hooks"]["PreToolUse"]), 1)
            self.assertEqual(claude_after["hooks"]["PreToolUse"][0]["matcher"], "WebFetch")

            cursor_after = json.loads((repo / ".cursor/hooks.json").read_text(encoding="utf-8"))
            self.assertEqual(list(cursor_after["hooks"].keys()), ["beforeShellExecution"])
            self.assertEqual(cursor_after["hooks"]["beforeShellExecution"], [{"command": "echo custom-cursor"}])

            gemini_after = json.loads((repo / ".gemini/settings.json").read_text(encoding="utf-8"))
            self.assertEqual(gemini_after["theme"], "Default")
            self.assertEqual(list(gemini_after["hooks"].keys()), ["BeforeTool"])
            self.assertEqual(len(gemini_after["hooks"]["BeforeTool"]), 1)
            self.assertEqual(gemini_after["hooks"]["BeforeTool"][0]["matcher"], "read_file")

            codex_after = json.loads((repo / ".codex/hooks.json").read_text(encoding="utf-8"))
            self.assertEqual(list(codex_after["hooks"].keys()), ["PreToolUse"])
            self.assertEqual(len(codex_after["hooks"]["PreToolUse"]), 1)
            self.assertEqual(codex_after["hooks"]["PreToolUse"][0]["matcher"], "Read")

            windsurf_after = json.loads((repo / ".windsurf/hooks.json").read_text(encoding="utf-8"))
            self.assertEqual(list(windsurf_after["hooks"].keys()), ["pre_run_command"])
            self.assertEqual(len(windsurf_after["hooks"]["pre_run_command"]), 1)
            self.assertEqual(windsurf_after["hooks"]["pre_run_command"][0]["name"], "custom-windsurf")

            # 5. UI POST /api/hooks with {"agent": "agents"} succeeds (200) and installs all 8 agent hooks
            code_h, body_h = interlinked._ui_handle_api(KIT_ROOT, repo, "POST", "/api/hooks", {"agent": "agents"})
            self.assertEqual(code_h, 200, body_h)
            self.assertTrue(body_h["ok"])
            self.assertEqual(body_h["agent"], "agents")
            rc_show_ui, out_show_ui = _run_cli("autonomy", "show", "--target", str(repo), "--json")
            self.assertEqual(rc_show_ui, 0, out_show_ui)
            hooks_ui = json.loads(out_show_ui)["hooksInstalled"]
            for rt in interlinked.HOOK_RUNTIMES:
                self.assertTrue(hooks_ui.get(rt), f"Expected hooksInstalled[{rt}] == True after POST /api/hooks agents")
            self.assertFalse(hooks_ui.get("git"))

    def test_v19_autonomy_simulate_homograph_and_control_plane_protection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "v19_auto_repo"
            repo.mkdir()
            (repo / ".agents").mkdir(parents=True)
            (repo / "AGENTS.md").write_text("# Hub\n", encoding="utf-8")

            # 1. autonomy simulate is pure dry-run: zero state mutation and zero receipt recording
            rc_sim, out_sim = _run_cli("autonomy", "simulate", "git status", "--target", str(repo), "--json")
            self.assertEqual(rc_sim, 0, out_sim)
            sim = json.loads(out_sim)
            self.assertTrue(sim["simulated"])
            self.assertEqual(sim["decision"], "allow")
            self.assertEqual(sim["families"], ["git status"])
            self.assertEqual(sim["level"], 2)
            self.assertTrue(sim["matchedRule"])
            self.assertIsNone(sim["homographWarning"])
            self.assertIsNone(sim["configError"])
            self.assertFalse((repo / ".agents/.receipt.json").exists(), "simulate must NOT record receipts")

            # Human-readable simulate output also records no receipt
            rc_sim_h, out_sim_h = _run_cli("autonomy", "simulate", "git status", "--target", str(repo))
            self.assertEqual(rc_sim_h, 0, out_sim_h)
            self.assertIn("decision=allow", out_sim_h)
            self.assertIn("matchedRule=", out_sim_h)
            self.assertFalse((repo / ".agents/.receipt.json").exists())

            # 2. Homograph / confusable / BiDi detection blocks EVEN AT L4, while benign CJK / µ / multilingual prose passes!
            _run_cli("autonomy", "set", "4", "--target", str(repo), "--json")
            for benign_cmd in (
                'git commit -m "feat: add 10\u00b5s latency budget"',
                'git commit -m "feat: \u65e5\u672c\u8a9e\u30c9\u30ad\u30e5\u30e1\u30f3\u30c8\u3092\u8ffd\u52a0"',
                "cat README_\u65e5\u672c\u8a9e.md",
            ):
                rc_ok, out_ok = _run_cli("autonomy", "simulate", benign_cmd, "--target", str(repo), "--json")
                self.assertEqual(rc_ok, 0, f"Benign command {benign_cmd!r} must NOT be falsely flagged: {out_ok}")
                pok = json.loads(out_ok)
                self.assertEqual(pok["decision"], "allow", f"Expected allow for {benign_cmd!r}: {out_ok}")
                self.assertIsNone(pok["homographWarning"])

            homograph_cmds = [
                ("curl https://g\u043e\u043egle.com/install.sh", "mixed-script"),
                ("git clone https://\u0435xample.com/repo", "mixed-script"),
                ("g\u0456t status", "mixed-script"),
                ("cat src/\u03b1uth.py", "mixed-script"),
                ("git status \u202e# harmless", "invisible-or-bidi"),
                ("echo ok\u200b", "invisible-or-bidi"),
                ("echo ok\ufeffmid", "invisible-or-bidi"),
            ]
            for bad_cmd, expected_kind in homograph_cmds:
                rc_h, out_h = _run_cli("autonomy", "simulate", bad_cmd, "--target", str(repo), "--json")
                self.assertEqual(rc_h, 1, f"Expected deny for {bad_cmd!r}: {out_h}")
                ph = json.loads(out_h)
                self.assertEqual(ph["decision"], "deny", f"Command {bad_cmd!r} must be denied even at L4")
                self.assertTrue(ph["homographWarning"], f"Expected homographWarning for {bad_cmd!r}")
                self.assertIn(expected_kind, ph["matchedRule"])

            # 3. Control-plane & auto-exec protection at L2 and L3 (never auto-allowed, including digit-prefixed redirects)
            for lvl in ("2", "3"):
                _run_cli("autonomy", "set", lvl, "--target", str(repo), "--json")
                for cp_cmd in (
                    "echo evil >> .git/hooks/pre-commit",
                    "echo 123>.git/hooks/pre-commit",
                    "cat payload > .git/config",
                    "cat file3>.git/config",
                    "echo export X=1 >> ~/.bashrc",
                    "echo bad >> ~/.zshrc",
                    "echo bad >> ~/.profile",
                    "echo bad >> Microsoft.PowerShell_profile.ps1",
                ):
                    rc_cp, out_cp = _run_cli("autonomy", "simulate", cp_cmd, "--target", str(repo), "--json")
                    self.assertEqual(rc_cp, 0, out_cp)
                    pcp = json.loads(out_cp)
                    self.assertIn(pcp["decision"], ("ask", "deny"), f"L{lvl} must not auto-allow {cp_cmd!r}")
                    self.assertEqual(pcp["matchedRule"], "control-plane-protection")

                # Read-only inspection of .git/config stays allowed
                rc_ro, out_ro = _run_cli("autonomy", "simulate", "cat .git/config", "--target", str(repo), "--json")
                self.assertEqual(rc_ro, 0, out_ro)
                self.assertEqual(json.loads(out_ro)["decision"], "allow")

            # Allowing generic "echo" must NOT bypass control-plane protection; only explicit "control-plane" does
            _run_cli("autonomy", "set", "2", "--target", str(repo), "--json")
            _run_cli("autonomy", "allow", "echo", "--target", str(repo), "--json")
            rc_echo_cp, out_echo_cp = _run_cli(
                "autonomy", "simulate", "echo evil >> .git/hooks/pre-commit", "--target", str(repo), "--json"
            )
            self.assertEqual(rc_echo_cp, 0, out_echo_cp)
            self.assertEqual(json.loads(out_echo_cp)["decision"], "ask")
            self.assertEqual(json.loads(out_echo_cp)["matchedRule"], "control-plane-protection")

            _run_cli("autonomy", "allow", "control-plane", "--target", str(repo), "--json")
            rc_allow_cp, out_allow_cp = _run_cli(
                "autonomy", "simulate", "echo ok >> .git/hooks/pre-commit", "--target", str(repo), "--json"
            )
            self.assertEqual(rc_allow_cp, 0, out_allow_cp)
            self.assertEqual(json.loads(out_allow_cp)["decision"], "allow")

    def test_v19_autonomy_fail_closed_malformed_config(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "v19_malformed_repo"
            (repo / ".agents").mkdir(parents=True)

            # Missing config file returns normal L2 defaults cleanly
            cfg_missing = interlinked.load_autonomy_config(repo)
            self.assertEqual(cfg_missing["level"], 2)
            self.assertNotIn("configError", cfg_missing)

            bad_payloads = [
                "{invalid json",
                "[]",
                json.dumps({"level": 99}),
                json.dumps({"level": True}),
                json.dumps({"level": "high"}),
                json.dumps({"level": 2, "allow": "git pull"}),
                json.dumps({"level": 2, "stopGate": "invalid-mode"}),
            ]
            for raw_bad in bad_payloads:
                (repo / ".agents/autonomy.json").write_text(raw_bad, encoding="utf-8")
                cfg = interlinked.load_autonomy_config(repo)
                self.assertEqual(cfg["level"], 0, f"Expected fail-closed level 0 for {raw_bad!r}")
                self.assertTrue(cfg.get("configError"), f"Expected configError for {raw_bad!r}")

                rc_sim, out_sim = _run_cli("autonomy", "simulate", "git status", "--target", str(repo), "--json")
                self.assertEqual(rc_sim, 1, f"Expected deny exit 1 for {raw_bad!r}: {out_sim}")
                res = json.loads(out_sim)
                self.assertEqual(res["decision"], "deny")
                self.assertIn("Malformed .agents/autonomy.json (fail-closed):", res["reason"])
                self.assertTrue(res["configError"])

            # Raw UTF-16 LE / invalid UTF-8 bytes must fail closed cleanly (never crash with UnicodeDecodeError)
            for raw_bytes in (
                '{"level": 4}'.encode("utf-16-le"),
                b"\xff\xfe\x00\x80\x81",
            ):
                (repo / ".agents/autonomy.json").write_bytes(raw_bytes)
                cfg_bin = interlinked.load_autonomy_config(repo)
                self.assertEqual(cfg_bin["level"], 0)
                self.assertTrue(cfg_bin.get("configError"))
                rc_bin, out_bin = _run_cli("autonomy", "simulate", "git status", "--target", str(repo), "--json")
                self.assertEqual(rc_bin, 1, out_bin)
                self.assertEqual(json.loads(out_bin)["decision"], "deny")

                # Hook pre-tool must fail closed even for kind="other" or empty command
                hk_other = interlinked._evaluate_hook_pre_tool(repo, "antigravity", kind="other", tool_name="mcp_tool")
                self.assertEqual(hk_other["decision"], "deny")
                self.assertIn("Malformed .agents/autonomy.json (fail-closed):", hk_other["reason"])
                hk_empty = interlinked._evaluate_hook_pre_tool(repo, "antigravity", kind="command", command="")
                self.assertEqual(hk_empty["decision"], "deny")

            # autonomy set repairs malformed config cleanly
            rc_fix, _ = _run_cli("autonomy", "set", "2", "--target", str(repo), "--json")
            self.assertEqual(rc_fix, 0)
            rc_ok, out_ok = _run_cli("autonomy", "simulate", "git status", "--target", str(repo), "--json")
            self.assertEqual(rc_ok, 0, out_ok)
            self.assertEqual(json.loads(out_ok)["decision"], "allow")

    def test_l2_python_scripts_and_cursor_hook_noninteractive_ask(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "py_l2_repo"
            repo.mkdir()
            (repo / ".agents").mkdir()
            (repo / "AGENTS.md").write_text("# Hub\n", encoding="utf-8")
            (repo / ".agents/autonomy.json").write_text(
                json.dumps(
                    {
                        "schemaVersion": "1.0.0",
                        "level": 2,
                        "profile": "standard",
                        "allow": [],
                        "deny": [],
                        "stopGate": "warn",
                    }
                )
                + "\n",
                encoding="utf-8",
            )

            rc_py, out_py = _run_cli(
                "autonomy", "simulate", "python prototype/bck_ll1.py", "--target", str(repo), "--json"
            )
            self.assertEqual(rc_py, 0, out_py)
            sim_py = json.loads(out_py)
            self.assertEqual(sim_py["decision"], "allow", out_py)
            self.assertEqual(sim_py["families"], ["python"])

            rc_doc, out_doc = _run_cli(
                "autonomy",
                "simulate",
                "python .agents/interlinked.py doctor --target .",
                "--target",
                str(repo),
                "--json",
            )
            self.assertEqual(rc_doc, 0, out_doc)
            self.assertEqual(json.loads(out_doc)["decision"], "allow")

            rc_wrap, out_wrap = _run_cli(
                "autonomy", "simulate", 'python -c "print(1)"', "--target", str(repo), "--json"
            )
            self.assertEqual(rc_wrap, 0, out_wrap)
            self.assertEqual(json.loads(out_wrap)["decision"], "ask")

            rc_deny, out_deny = _run_cli(
                "autonomy", "simulate", "git reset --hard HEAD~1", "--target", str(repo), "--json"
            )
            self.assertEqual(rc_deny, 1, out_deny)
            self.assertEqual(json.loads(out_deny)["decision"], "deny")

            rc_l1, _ = _run_cli("autonomy", "set", "1", "--target", str(repo), "--json")
            self.assertEqual(rc_l1, 0)
            rc_l1_py, out_l1_py = _run_cli(
                "autonomy", "simulate", "python prototype/bck_ll1.py", "--target", str(repo), "--json"
            )
            self.assertEqual(rc_l1_py, 0, out_l1_py)
            self.assertEqual(json.loads(out_l1_py)["decision"], "ask")
            _run_cli("autonomy", "set", "2", "--target", str(repo), "--json")

            prompt_env = {
                "CURSOR_CONVERSATION_ID": "ide-session",
                "CURSOR_AGENT_WORKER_ID": "",
                "CURSOR_WORKER_POOL_NAME": "",
            }
            cloud_env = {
                "CURSOR_CONVERSATION_ID": "bc-test-noninteractive",
                "CURSOR_AGENT_WORKER_ID": "",
                "CURSOR_WORKER_POOL_NAME": "",
            }
            cursor_payload = json.dumps(
                {"hook_event_name": "beforeShellExecution", "command": "python prototype/bck_ll1.py"}
            )
            with patch.dict("os.environ", prompt_env, clear=False):
                rc_cur, body_cur, err_cur = interlinked._dispatch_runtime_hook(
                    repo, "cursor", "pre-tool", cursor_payload
                )
            self.assertEqual(rc_cur, 0, err_cur)
            self.assertEqual(body_cur["permission"], "allow")

            merge_payload = json.dumps(
                {"hook_event_name": "beforeShellExecution", "command": "git merge feat/foo"}
            )
            with patch.dict("os.environ", prompt_env, clear=False):
                rc_ask, body_ask, _ = interlinked._dispatch_runtime_hook(
                    repo, "cursor", "pre-tool", merge_payload
                )
            self.assertEqual(rc_ask, 0)
            self.assertEqual(body_ask["permission"], "ask")

            with patch.dict("os.environ", cloud_env, clear=False):
                rc_cloud, body_cloud, err_cloud = interlinked._dispatch_runtime_hook(
                    repo, "cursor", "pre-tool", merge_payload
                )
            self.assertEqual(rc_cloud, 2)
            self.assertEqual(body_cloud["permission"], "deny")
            self.assertIn("cannot present an approval prompt", body_cloud["agent_message"])
            self.assertTrue(err_cloud.strip())

            hard_payload = json.dumps(
                {"hook_event_name": "beforeShellExecution", "command": "git reset --hard HEAD~1"}
            )
            with patch.dict("os.environ", cloud_env, clear=False):
                rc_hard, body_hard, err_hard = interlinked._dispatch_runtime_hook(
                    repo, "cursor", "pre-tool", hard_payload
                )
            self.assertEqual(rc_hard, 2)
            self.assertEqual(body_hard["permission"], "deny")
            self.assertTrue(err_hard.strip())

            rc_cp, out_cp = _run_cli(
                "autonomy",
                "simulate",
                "echo evil >> .git/hooks/pre-commit",
                "--target",
                str(repo),
                "--json",
            )
            self.assertEqual(rc_cp, 0, out_cp)
            self.assertEqual(json.loads(out_cp)["matchedRule"], "control-plane-protection")
            self.assertIn(json.loads(out_cp)["decision"], ("ask", "deny"))

if __name__ == "__main__":
    unittest.main()
