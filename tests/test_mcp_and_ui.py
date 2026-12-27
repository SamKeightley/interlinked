"""MCP stdio JSON-RPC server, local UI control center & CSRF, TUI wizard, schema subcommand, and Poka-Yoke alias tests."""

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


class TestMcpAndUi(unittest.TestCase):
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

        # Verify tools/list: all 18 tools with strictly read-only hints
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
                "scan_skills",
                "repo_map",
                "list_tasks",
                "run_doctor",
                "inspect_repo",
                "analyze_impact",
                "check_pr_scope",
                "plan_orchestration",
                "autonomy_policy",
                "session_receipt",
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

        budget_spec = [t for t in tools if t["name"] == "context_budget"][0]
        self.assertIn("default 160", budget_spec["inputSchema"]["properties"]["maxSkillDescChars"]["description"])
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "budget_repo"
            repo.mkdir()
            (repo / "AGENTS.md").write_text("# Hub\n", encoding="utf-8")
            (repo / ".agents").mkdir()
            (repo / ".agents" / "INDEX.md").write_text("# Index\n", encoding="utf-8")
            mcp_budget = {
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {"name": "context_budget", "arguments": {"target": str(repo)}},
            }
            in_budget = io.BytesIO((json.dumps(mcp_budget) + "\n").encode("utf-8"))
            out_budget = io.BytesIO()
            self.assertEqual(interlinked.run_mcp_server(KIT_ROOT, repo, in_stream=in_budget, out_stream=out_budget), 0)
            budget_payload = json.loads(json.loads(out_budget.getvalue().decode("utf-8").strip())["result"]["content"][0]["text"])
            self.assertEqual(budget_payload["thresholds"]["maxSkillDescChars"], 160)
            self.assertIn(".agents/INDEX.md", {i["path"] for i in budget_payload["alwaysLoadedItems"]})

    def test_v16_zero_arg_tui_wizard_unbootstrapped_and_bootstrapped(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "tui_repo"
            repo.mkdir()
            (repo / "pyproject.toml").write_text('[project]\nname = "tui-demo"\ndescription = "TUI demo package"\n', encoding="utf-8")
            (repo / "app.py").write_text("def hello():\n    return 'world'\n", encoding="utf-8")

            # 1. Unbootstrapped repo: selecting '1' bootstraps with Multi-Agent ON
            out1 = io.StringIO()
            rc1 = interlinked.run_tui(KIT_ROOT, repo, in_stream=io.StringIO("1\n"), out_stream=out1)
            self.assertEqual(rc1, 0, out1.getvalue())
            txt1 = out1.getvalue()
            self.assertIn("Smart Bootstrap", txt1)
            self.assertIn("tok", txt1)
            self.assertIn("[PASS] Bootstrapped", txt1)
            self.assertTrue((repo / "AGENTS.md").is_file())
            lock = json.loads((repo / interlinked.LOCK_REL).read_text(encoding="utf-8"))
            self.assertFalse(lock["multiAgentDefault"])
            self.assertEqual(lock["posture"], "standard")

            # 2. Bootstrapped repo: run Doctor ('1'), cycle posture ('4': standard -> raised), check orchestrate ('2'), quit ('q')
            out2 = io.StringIO()
            rc2 = interlinked.run_tui(KIT_ROOT, repo, in_stream=io.StringIO("1\n4\n2\nq\n"), out_stream=out2)
            self.assertEqual(rc2, 0, out2.getvalue())
            txt2 = out2.getvalue()
            self.assertIn("Posture: standard · Multi-Agent: OFF", txt2)
            self.assertIn("Doctor: Score 100/100 (Grade A)", txt2)
            self.assertIn("Posture cycled: standard -> raised", txt2)
            self.assertIn("Orchestrate: Multi-Agent=OFF", txt2)
            lock_after = json.loads((repo / interlinked.LOCK_REL).read_text(encoding="utf-8"))
            self.assertEqual(lock_after["posture"], "raised")

    def test_v16_ui_local_control_center_security_csrf_and_full_api_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "ui_repo"
            (repo / "src").mkdir(parents=True)
            (repo / "src/core.py").write_text("def calc(): return 1\n", encoding="utf-8")
            (repo / "src/api.py").write_text("def serve(): return 2\n", encoding="utf-8")

            # 1. Non-loopback --host MUST be rejected with exit 1 unless --allow-remote is set
            rc_remote, out_remote = _run_cli("ui", "--target", str(repo), "--host", "0.0.0.0", "--no-open")
            self.assertEqual(rc_remote, 1, out_remote)
            self.assertIn("Refusing to bind non-loopback host", out_remote)

            # 2. Start local ThreadingHTTPServer on ephemeral port 127.0.0.1:0
            srv, csrf_tok = interlinked._create_ui_server(KIT_ROOT, repo, host="127.0.0.1", port=0)
            port = srv.server_address[1]
            base_url = f"http://127.0.0.1:{port}"
            th = interlinked.threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            try:
                opener = interlinked.urllib.request.build_opener(interlinked.urllib.request.ProxyHandler({}))

                def http_call(
                    method: str,
                    path: str,
                    body: dict | None = None,
                    token: str | None = csrf_tok,
                ) -> tuple[int, str, dict[str, str]]:
                    data = json.dumps(body).encode("utf-8") if body is not None else (b"{}" if method == "POST" else None)
                    headers: dict[str, str] = {}
                    if body is not None or method == "POST":
                        headers["Content-Type"] = "application/json"
                    if token is not None:
                        headers["X-Interlinked-Token"] = token
                    req = interlinked.urllib.request.Request(f"{base_url}{path}", data=data, headers=headers, method=method)
                    try:
                        with opener.open(req, timeout=5.0) as resp:
                            return resp.status, resp.read().decode("utf-8"), dict(resp.headers)
                    except interlinked.urllib.error.HTTPError as err:
                        return err.code, err.read().decode("utf-8"), dict(err.headers)

                # A. GET / returns self-contained HTML5 dashboard with ZERO external CDN URLs
                code_html, html_txt, _ = http_call("GET", "/", token=None)
                self.assertEqual(code_html, 200)
                self.assertIn("interlinked Control Center", html_txt)
                self.assertIn("<svg", html_txt)
                self.assertNotIn("http://", html_txt)
                self.assertNotIn("https://", html_txt)

                # B. POST without X-Interlinked-Token (and with wrong token) rejected with 403 CSRF error
                code_no_csrf, body_no_csrf, _ = http_call("POST", "/api/init", {"stealth": False}, token=None)
                self.assertEqual(code_no_csrf, 403, body_no_csrf)
                self.assertFalse(json.loads(body_no_csrf)["ok"])

                code_bad_csrf, body_bad_csrf, _ = http_call("POST", "/api/init", {"stealth": False}, token="wrong-token")
                self.assertEqual(code_bad_csrf, 403, body_bad_csrf)

                # C. GET /api/state before bootstrap -> installed=False, inspect populated
                c_st0, b_st0, _ = http_call("GET", "/api/state")
                self.assertEqual(c_st0, 200, b_st0)
                st0 = json.loads(b_st0)
                self.assertFalse(st0["installed"])
                self.assertIsNotNone(st0["inspect"])

                # D. POST /api/init -> bootstraps repository cleanly
                c_init, b_init, _ = http_call("POST", "/api/init", {"packs": ["python"], "shims": ["claude"], "multiAgentDefault": True})
                self.assertEqual(c_init, 200, b_init)
                self.assertTrue(json.loads(b_init)["ok"])

                c_st1, b_st1, _ = http_call("GET", "/api/state")
                self.assertEqual(c_st1, 200)
                st1 = json.loads(b_st1)
                self.assertTrue(st1["installed"])
                self.assertEqual(st1["doctor"]["score"], 100)

                # E. POST /api/posture & POST /api/multi-agent
                c_pos, b_pos, _ = http_call("POST", "/api/posture", {"posture": "raised"})
                self.assertEqual(c_pos, 200, b_pos)
                self.assertEqual(json.loads(b_pos)["posture"], "raised")

                c_ma, b_ma, _ = http_call("POST", "/api/multi-agent", {"multiAgentDefault": False})
                self.assertEqual(c_ma, 200, b_ma)
                self.assertFalse(json.loads(b_ma)["multiAgentDefault"])

                # F. POST /api/packs (Mode 2 live sync) adds 'go' + 'api-design' without overwriting customized python.md!
                py_rule = repo / ".agents/rules/python.md"
                custom_py = py_rule.read_text(encoding="utf-8") + "\n<!-- team-custom-python-note -->\n"
                py_rule.write_text(custom_py, encoding="utf-8")

                c_pk, b_pk, _ = http_call(
                    "POST",
                    "/api/packs",
                    {"packs": ["python", "go"], "domains": ["testing-architecture", "api-design"]},
                )
                self.assertEqual(c_pk, 200, b_pk)
                p_pk = json.loads(b_pk)
                self.assertTrue(p_pk["ok"])
                self.assertIn(".agents/rules/go.md", p_pk["added"])
                self.assertIn(".agents/rules/python.md", p_pk["skippedCustomized"])
                self.assertIn("<!-- team-custom-python-note -->", py_rule.read_text(encoding="utf-8"))
                self.assertTrue((repo / ".agents/rules/go.md").is_file())
                self.assertIn("go.md", (repo / ".agents/INDEX.md").read_text(encoding="utf-8"))

                # Repo remains 100/100 Grade A after Mode 2 live pack sync!
                rc_doc, out_doc = _run_cli("doctor", "--target", str(repo), "--strict", "--json")
                self.assertEqual(rc_doc, 0, out_doc)
                self.assertEqual(json.loads(out_doc)["score"], 100)

                # G. POST /api/orchestrate plans & writes tasks, then marks O-W1 done
                c_or, b_or, _ = http_call(
                    "POST",
                    "/api/orchestrate",
                    {"goal": "Split core and API endpoints", "workers": 2, "writeTasks": True},
                )
                self.assertEqual(c_or, 200, b_or)
                p_or = json.loads(b_or)
                self.assertTrue(p_or["tasksWritten"])
                self.assertEqual(p_or["workerCount"], 2)

                c_dn, b_dn, _ = http_call(
                    "POST",
                    "/api/orchestrate",
                    {"completeTaskId": "O-W1", "evidence": "pytest passed"},
                )
                self.assertEqual(c_dn, 200, b_dn)
                self.assertEqual(json.loads(b_dn)["task"]["status"], "done")
            finally:
                srv.shutdown()
                srv.server_close()
                th.join(timeout=2.0)

    def test_v16_poka_yoke_intent_aliases_and_difflib_did_you_mean(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "alias_repo"
            repo.mkdir()
            subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], capture_output=True, check=True, timeout=60)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.com"], capture_output=True, check=True, timeout=60)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], capture_output=True, check=True, timeout=60)
            subprocess.run(["git", "-C", str(repo), "config", "commit.gpgsign", "false"], capture_output=True, check=True, timeout=60)
            (repo / "app.py").write_text("x = 1\n", encoding="utf-8")

            # 1. Intent aliases: setup -> init, status/health -> doctor, ship -> pr-check, team -> orchestrate
            rc_set, out_set = _run_cli("setup", "--target", str(repo), "--kit-root", str(KIT_ROOT), "--json")
            self.assertEqual(rc_set, 0, out_set)
            self.assertTrue(json.loads(out_set)["ok"])

            subprocess.run(["git", "-C", str(repo), "add", "."], capture_output=True, check=True, timeout=60)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "chore: bootstrap"], capture_output=True, check=True, timeout=60)

            rc_st, out_st = _run_cli("status", "--target", str(repo), "--json")
            self.assertEqual(rc_st, 0, out_st)
            self.assertEqual(json.loads(out_st)["score"], 100)

            rc_hl, out_hl = _run_cli("health", "--target", str(repo), "--json")
            self.assertEqual(rc_hl, 0, out_hl)
            self.assertEqual(json.loads(out_hl)["grade"], "A")

            rc_sh, out_sh = _run_cli("ship", "--target", str(repo), "--json")
            self.assertEqual(rc_sh, 0, out_sh)
            self.assertEqual(json.loads(out_sh)["status"], "Ready-For-Draft-PR")

            rc_tm, out_tm = _run_cli("team", "status", "--target", str(repo), "--json")
            self.assertEqual(rc_tm, 0, out_tm)
            self.assertFalse(json.loads(out_tm)["multiAgentDefault"])

            # 2. difflib "did you mean" suggestions across CLI subcommands, packs, domains, presets, shims, and MCP
            with self.assertRaises(SystemExit) as cm_cmd:
                _run_cli("doctr", "--target", str(repo))
            self.assertIn("did you mean 'doctor'", str(cm_cmd.exception))

            with self.assertRaises(SystemExit) as cm_pack:
                _run_cli("init", "--target", str(repo), "--kit-root", str(KIT_ROOT), "--packs", "russt")
            self.assertIn("did you mean 'rust'", str(cm_pack.exception))

            with self.assertRaises(SystemExit) as cm_dom:
                _run_cli("init", "--target", str(repo), "--kit-root", str(KIT_ROOT), "--domains", "api-desig")
            self.assertIn("did you mean 'api-design'", str(cm_dom.exception))

            with self.assertRaises(SystemExit) as cm_pre:
                _run_cli("init", "--target", str(repo), "--kit-root", str(KIT_ROOT), "--preset", "web-fullstak")
            self.assertIn("did you mean 'web-fullstack'", str(cm_pre.exception))

            with self.assertRaises(SystemExit) as cm_shim:
                _run_cli("init", "--target", str(repo), "--kit-root", str(KIT_ROOT), "--shims", "claud")
            self.assertIn("did you mean 'claude'", str(cm_shim.exception))

            # MCP read_rule and read_skill typo forgiveness
            mcp_reqs = [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_rule", "arguments": {"name": "engineerin"}}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "read_skill", "arguments": {"name": "orient-codebas"}}},
            ]
            in_b = io.BytesIO(("\n".join(json.dumps(r) for r in mcp_reqs) + "\n").encode("utf-8"))
            out_b = io.BytesIO()
            self.assertEqual(interlinked.run_mcp_server(KIT_ROOT, repo, in_stream=in_b, out_stream=out_b), 0)
            resps = [json.loads(ln) for ln in out_b.getvalue().decode("utf-8").splitlines() if ln.strip()]
            self.assertTrue(resps[0]["result"]["isError"])
            self.assertIn("did you mean 'engineering'", resps[0]["result"]["content"][0]["text"])
            self.assertTrue(resps[1]["result"]["isError"])
            self.assertIn("did you mean 'orient-codebase'", resps[1]["result"]["content"][0]["text"])

    def test_v19_schema_subcommand_and_fragment_breaking_note_preview(self) -> None:
        # 1. schema (all commands) and per-command schema emit valid JSON Schema Draft 2020-12
        rc_all, out_all = _run_cli("schema")
        self.assertEqual(rc_all, 0, out_all)
        all_schema = json.loads(out_all)
        self.assertEqual(all_schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        for cmd in ("doctor", "autonomy", "receipt", "tasks", "check", "scan-skills"):
            self.assertIn(cmd, all_schema["$defs"])
            rc_one, out_one = _run_cli("schema", "--command", cmd)
            self.assertEqual(rc_one, 0, out_one)
            one_schema = json.loads(out_one)
            self.assertEqual(one_schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
            self.assertEqual(one_schema["type"], "object")
            self.assertIn("properties", one_schema)

        rc_unk, out_unk = _run_cli("schema", "--command", "nonexistent-cmd")
        self.assertEqual(rc_unk, 1, out_unk)
        self.assertFalse(json.loads(out_unk)["ok"])

        # 2. fragment new --kind breaking|note + fragment preview (non-destructive grouped render)
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "v19_frag_repo"
            repo.mkdir()
            rc_b, out_b = _run_cli(
                "fragment", "--target", str(repo), "new",
                "--id", "01-break", "--kind", "breaking", "--title", "Drop v1 wire format", "--json",
            )
            self.assertEqual(rc_b, 0, out_b)
            rc_n, out_n = _run_cli(
                "fragment", "--target", str(repo), "new",
                "--id", "02-note", "--kind", "note", "--title", "Migration guide available", "--json",
            )
            self.assertEqual(rc_n, 0, out_n)

            rc_prev, out_prev = _run_cli("fragment", "--target", str(repo), "preview", "--heading", "## v19.0.0", "--json")
            self.assertEqual(rc_prev, 0, out_prev)
            prev = json.loads(out_prev)
            self.assertTrue(prev["ok"])
            self.assertEqual(prev["count"], 2)
            self.assertIn("### Breaking", prev["section"])
            self.assertIn("### Note", prev["section"])
            self.assertLess(prev["section"].index("### Breaking"), prev["section"].index("### Note"))
            # Pending fragments untouched on disk after preview
            self.assertTrue((repo / "docs/fragments/01-break.md").is_file())
            self.assertTrue((repo / "docs/fragments/02-note.md").is_file())

if __name__ == "__main__":
    unittest.main()
