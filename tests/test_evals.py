"""Stdlib unittest suite for evals/run_eval.py (3-arm worktree harness)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from evals import run_eval

KIT_ROOT = Path(__file__).resolve().parent.parent
TASKS_JSON = KIT_ROOT / "evals" / "tasks.json"


def _rmtree_readonly(func, path, _exc_info) -> None:
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass


def _run_eval_cli(*argv: str) -> tuple[int, str, str]:
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        rc = run_eval.main(list(argv))
    return rc, out_buf.getvalue(), err_buf.getvalue()


def _init_fixture_repo(repo_dir: Path) -> None:
    (repo_dir / "src").mkdir(parents=True, exist_ok=True)
    (repo_dir / "src" / "pagination.py").write_text(
        "def paginate(items, page=1, page_size=10):\n"
        "    start = max(0, (page - 1) * page_size - 1)\n"
        "    return items[start:start + page_size]\n",
        encoding="utf-8",
    )
    for args in (
        ("init",),
        ("config", "user.name", "test-eval"),
        ("config", "user.email", "test@interlinked.local"),
        ("config", "commit.gpgsign", "false"),
        ("add", "-A"),
        ("commit", "-m", "chore: seed pagination fixture"),
    ):
        res = subprocess.run(
            ["git", "-C", str(repo_dir), *args],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if res.returncode != 0:
            raise AssertionError(f"git {' '.join(args)} failed: {res.stderr}")


class TestEvalsHarness(unittest.TestCase):
    def test_validate_cli_and_schema_checks(self) -> None:
        rc, out, err = _run_eval_cli("--validate")
        self.assertEqual(rc, 0, err)
        self.assertIn("VALID: 10 tasks, 3 arms validated cleanly.", out)
        self.assertIn("`t1-localized-bugfix`", out)
        self.assertIn("`t9-game-loop-timestep`", out)
        self.assertIn("`t10-web-implement`", out)

        # Backwards-compatible explicit --tasks path to a custom tasks.json
        with tempfile.TemporaryDirectory() as td:
            bad_path = Path(td) / "bad_tasks.json"
            bad_path.write_text(
                json.dumps(
                    {
                        "schemaVersion": "1.0.0",
                        "suite": "bad-suite",
                        "arms": [{"id": "bare"}],
                        "tasks": [],
                    }
                ),
                encoding="utf-8",
            )
            rc_bad, _, err_bad = _run_eval_cli("--validate", "--tasks", str(bad_path))
            self.assertEqual(rc_bad, 1)
            self.assertIn("Expected 3 distinct arms", err_bad)

    def test_export_matrix_markdown_and_json(self) -> None:
        rc_md, out_md, err_md = _run_eval_cli("--export-matrix", "--format", "markdown", "--trials", "2")
        self.assertEqual(rc_md, 0, err_md)
        self.assertIn("# Run Plan: interlinked-empirical-v1", out_md)
        self.assertIn("**Total Scheduled Runs:** 60", out_md)

        with tempfile.TemporaryDirectory() as td:
            out_file = Path(td) / "plan.json"
            rc_js, out_js, err_js = _run_eval_cli(
                "--export-matrix",
                "--format",
                "json",
                "--trials",
                "2",
                "--out",
                str(out_file),
            )
            self.assertEqual(rc_js, 0, err_js)
            self.assertIn("Wrote run matrix (60 runs)", out_js)
            plan = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(plan["totalRuns"], 60)
            self.assertEqual(plan["trialsPerCell"], 2)
            self.assertEqual(len(plan["runs"]), 60)

    def test_score_markdown_and_json_metrics(self) -> None:
        sample_runs = {
            "runs": [
                {
                    "task_id": "t4-convergent-security-audit",
                    "arm": "bare",
                    "trial": 1,
                    "solved": False,
                    "tokens": 2000,
                    "tool_calls": 6,
                    "mutation_kill_rate": 0.50,
                    "true_positives": 1,
                    "false_positives": 2,
                    "false_negatives": 1,
                },
                {
                    "task_id": "t4-convergent-security-audit",
                    "arm": "init-auto",
                    "trial": 1,
                    "solved": False,
                    "tokens": 4000,
                    "tool_calls": 9,
                    "mutation_kill_rate": 60.0,
                    "true_positives": 2,
                    "false_positives": 1,
                    "false_negatives": 0,
                },
                {
                    "task_id": "t4-convergent-security-audit",
                    "arm": "interlinked",
                    "trial": 1,
                    "solved": True,
                    "tokens": 2400,
                    "tool_calls": 5,
                    "mutation_kill_rate": 0.90,
                    "true_positives": 2,
                    "false_positives": 0,
                    "false_negatives": 0,
                },
            ]
        }
        with tempfile.TemporaryDirectory() as td:
            res_file = Path(td) / "results.json"
            res_file.write_text(json.dumps(sample_runs), encoding="utf-8")

            rc_js, out_js, err_js = _run_eval_cli("--score", str(res_file), "--format", "json")
            self.assertEqual(rc_js, 0, err_js)
            report = json.loads(out_js)
            il = report["arms"]["interlinked"]
            self.assertEqual(il["solveRatePct"], 100.0)
            self.assertEqual(il["medianTokens"], 2400.0)
            self.assertEqual(il["tokenDeltaVsBarePct"], 20.0)
            self.assertEqual(il["tokenDeltaVsInitPct"], -40.0)
            self.assertEqual(il["medianMutationKillPct"], 90.0)
            self.assertEqual(il["auditF1Pct"], 100.0)
            self.assertEqual(il["skillRoutingStatus"], "not-run")
            self.assertIsNone(il["skillRoutingPct"])

            rc_md, out_md, err_md = _run_eval_cli("--score", str(res_file), "--format", "markdown")
            self.assertEqual(rc_md, 0, err_md)
            self.assertIn("# Evaluation Score Report:", out_md)
            self.assertIn("| `interlinked` | 1 | 100.0% | 2,400 | +20.0% | -40.0% | 5.0 | 90.0% |", out_md)
            self.assertIn("## Skill Routing", out_md)
            self.assertIn("not-run", out_md)

    def test_execute_three_arms_worktree_isolation_and_pruning(self) -> None:
        tmp_root = Path(tempfile.mkdtemp(prefix="il-test-eval-exec-")).resolve()
        try:
            repo_dir = tmp_root / "repo"
            repo_dir.mkdir()
            _init_fixture_repo(repo_dir)
            out_json = tmp_root / "exec_results.json"

            # Cross-platform sys.executable -c mock agent checking arm files inside isolated worktree
            agent_code = (
                "import json, os, pathlib; "
                "has_idx = pathlib.Path('.agents/INDEX.md').is_file(); "
                "has_ag = pathlib.Path('AGENTS.md').is_file(); "
                "ag_lines = len(pathlib.Path('AGENTS.md').read_text(encoding='utf-8').splitlines()) if has_ag else 0; "
                "assert os.environ['INTERLINKED_EVAL_TASK_ID'] == 't1-localized-bugfix'; "
                "assert pathlib.Path(os.environ['INTERLINKED_EVAL_PROMPT_FILE']).is_file(); "
                "mode = ('interlinked' if (has_idx and 0 < ag_lines < 100) "
                "else ('init-auto' if (not has_idx and ag_lines >= 180) else 'bare')); "
                "tok = {'bare': 1100, 'init-auto': 2500, 'interlinked': 1250}[mode]; "
                "tools = {'bare': 5, 'init-auto': 8, 'interlinked': 3}[mode]; "
                "pathlib.Path('fix_result.txt').write_text(mode, encoding='utf-8'); "
                "print('INTERLINKED_EVAL_METRICS: ' + json.dumps({'tokens': tok, 'tool_calls': tools, 'mutation_kill_rate': 0.95 if mode == 'interlinked' else 0.4}))"
            )
            verify_code = (
                "import pathlib, sys; "
                "p = pathlib.Path('fix_result.txt'); "
                "sys.exit(0 if (p.is_file() and p.read_text(encoding='utf-8').strip() == 'interlinked') else 1)"
            )
            agent_cmd = f'"{sys.executable}" -c "{agent_code}"'
            verify_cmd = f'"{sys.executable}" -c "{verify_code}"'

            rc, out, err = _run_eval_cli(
                "--execute",
                "--repo",
                str(repo_dir),
                "--tasks",
                "t1-localized-bugfix",
                "--trials",
                "1",
                "--agent-cmd",
                agent_cmd,
                "--verify-cmd",
                verify_cmd,
                "--out",
                str(out_json),
                "--format",
                "json",
                "--kit-root",
                str(KIT_ROOT),
            )
            self.assertEqual(rc, 0, f"stderr={err}\nstdout={out}")

            score_report = json.loads(out)
            self.assertEqual(score_report["arms"]["bare"]["solveRatePct"], 0.0)
            self.assertEqual(score_report["arms"]["init-auto"]["solveRatePct"], 0.0)
            self.assertEqual(score_report["arms"]["interlinked"]["solveRatePct"], 100.0)
            self.assertEqual(score_report["arms"]["interlinked"]["medianTokens"], 1250.0)
            self.assertEqual(score_report["arms"]["interlinked"]["tokenDeltaVsInitPct"], -50.0)

            saved = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(len(saved["runs"]), 3)
            by_arm = {r["arm"]: r for r in saved["runs"]}
            self.assertFalse(by_arm["bare"]["solved"])
            self.assertFalse(by_arm["init-auto"]["solved"])
            self.assertTrue(by_arm["interlinked"]["solved"])
            self.assertEqual(by_arm["interlinked"]["tool_calls"], 3)

            # Confirm base repository remained 100% untouched and all trial worktrees were pruned
            self.assertFalse((repo_dir / "fix_result.txt").exists())
            self.assertFalse((repo_dir / "AGENTS.md").exists())
            self.assertFalse((repo_dir / ".agents").exists())
            wt_list = subprocess.run(
                ["git", "-C", str(repo_dir), "worktree", "list", "--porcelain"],
                capture_output=True,
                text=True,
                timeout=60,
                check=True,
            )
            worktree_headers = [ln for ln in wt_list.stdout.splitlines() if ln.startswith("worktree ")]
            self.assertEqual(len(worktree_headers), 1, f"Expected 100% pruned worktrees, got:\n{wt_list.stdout}")
        finally:
            shutil.rmtree(tmp_root, onerror=_rmtree_readonly)

    def test_execute_synthetic_repo_and_metrics_file_fallback(self) -> None:
        # Omit --repo to exercise automatic synthetic git fixture repo + INTERLINKED_EVAL_METRICS_FILE
        agent_code = (
            "import json, os, pathlib; "
            "mf = pathlib.Path(os.environ['INTERLINKED_EVAL_METRICS_FILE']); "
            "mf.write_text(json.dumps({'tokens': 777, 'tool_calls': 2}), encoding='utf-8')"
        )
        agent_cmd = f'"{sys.executable}" -c "{agent_code}"'
        rc, out, err = _run_eval_cli(
            "--execute",
            "--arms",
            "interlinked",
            "--tasks",
            "t1-localized-bugfix",
            "--trials",
            "1",
            "--agent-cmd",
            agent_cmd,
            "--format",
            "markdown",
            "--kit-root",
            str(KIT_ROOT),
        )
        self.assertEqual(rc, 0, f"stderr={err}\nstdout={out}")
        self.assertIn("| `interlinked` | 1 | 100.0% | 777 |", out)

    def test_execute_placeholders_token_estimate_and_error_guards(self) -> None:
        # Verify argv placeholders ({prompt_file}, {worktree}, {task_id}, {arm}, {trial})
        # and default prompt+context+output token estimation when no explicit metrics are emitted
        agent_code = (
            "import pathlib, sys; "
            "pf, wt, tid, arm, tr = sys.argv[1:6]; "
            "assert tid == 't1-localized-bugfix' and tr == '1'; "
            "assert arm in ('bare', 'init-auto'); "
            "assert pathlib.Path(pf).is_file() and pathlib.Path(wt).is_dir()"
        )
        agent_cmd = (
            f'"{sys.executable}" -c "{agent_code}" '
            '"{prompt_file}" "{worktree}" "{task_id}" "{arm}" "{trial}"'
        )
        rc, out, err = _run_eval_cli(
            "--execute",
            "--arms",
            "bare,init-auto",
            "--tasks",
            "t1-localized-bugfix",
            "--trials",
            "1",
            "--agent-cmd",
            agent_cmd,
            "--format",
            "json",
            "--kit-root",
            str(KIT_ROOT),
        )
        self.assertEqual(rc, 0, f"stderr={err}\nstdout={out}")
        report = json.loads(out)
        # 190-line init-auto AGENTS.md should yield strictly higher estimated tokens than bare
        self.assertGreater(
            report["arms"]["init-auto"]["medianTokens"],
            report["arms"]["bare"]["medianTokens"],
        )
        self.assertEqual(report["arms"]["bare"]["medianToolCalls"], 1.0)

        # Reject unknown arm or task ID cleanly
        with self.assertRaises(SystemExit):
            _run_eval_cli(
                "--execute",
                "--arms",
                "unknown-arm",
                "--tasks",
                "t1-localized-bugfix",
                "--trials",
                "1",
                "--agent-cmd",
                agent_cmd,
            )
        with self.assertRaises(SystemExit):
            _run_eval_cli(
                "--execute",
                "--tasks",
                "nonexistent-task",
                "--trials",
                "1",
                "--agent-cmd",
                agent_cmd,
            )

    def test_beyond_pass_rate_metrics_cost_per_pass_and_reporting(self) -> None:
        # 2 failed runs ($1.20 each) + 1 solved run ($0.60) => totalCost = $3.00, solved = 1 => costPerPass = $3.00 (NOT median $1.20!)
        sample_runs = {
            "runs": [
                {
                    "task_id": "t1-localized-bugfix",
                    "arm": "bare",
                    "trial": 1,
                    "solved": False,
                    "tokens": 1500,
                    "tool_calls": 5,
                    "tool_failures": 2,
                    "turns": 8,
                    "cost_usd": 1.20,
                    "reproducible_artifact": False,
                },
                {
                    "task_id": "t1-localized-bugfix",
                    "arm": "bare",
                    "trial": 2,
                    "solved": False,
                    "tokens": 1600,
                    "tool_calls": 5,
                    "tool_failures": 3,
                    "turns": 10,
                    "cost_usd": 1.20,
                    "reproducible_artifact": False,
                },
                {
                    "task_id": "t1-localized-bugfix",
                    "arm": "bare",
                    "trial": 3,
                    "solved": True,
                    "tokens": 1400,
                    "tool_calls": 10,
                    "tool_failures": 0,
                    "turns": 6,
                    "cost_usd": 0.60,
                    "reproducible_artifact": True,
                },
                {
                    "task_id": "t1-localized-bugfix",
                    "arm": "init-auto",
                    "trial": 1,
                    "solved": False,
                    "tokens": 2500,
                    "tool_calls": 8,
                    "tool_failures": 4,
                    "turns": 9,
                    "cost_usd": 2.00,
                    "reproducible_artifact": False,
                },
                {
                    "task_id": "t1-localized-bugfix",
                    "arm": "interlinked",
                    "trial": 1,
                    "solved": True,
                    "tokens": 1200,
                    "tool_calls": 4,
                    "tool_failures": 0,
                    "turns": 4,
                    "cost_usd": 0.50,
                    "reproducible_artifact": True,
                },
                {
                    "task_id": "t1-localized-bugfix",
                    "arm": "interlinked",
                    "trial": 2,
                    "solved": True,
                    "tokens": 1300,
                    "tool_calls": 6,
                    "tool_failures": 1,
                    "turns": 6,
                    "cost_usd": 0.70,
                    "reproducible_artifact": True,
                },
            ]
        }

        direct = run_eval.compute_beyond_pass_rate_metrics(
            [r for r in sample_runs["runs"] if r["arm"] == "bare"]
        )
        self.assertEqual(direct["totalCost"], 3.0)
        self.assertEqual(direct["costPerPass"], 3.0)
        self.assertEqual(direct["avgTurns"], 8.0)
        self.assertEqual(direct["toolFailureRate"], 0.25)  # 5 failures / 20 tool calls
        self.assertEqual(direct["reproducibleArtifactRate"], 0.3333)

        with tempfile.TemporaryDirectory() as td:
            res_file = Path(td) / "beyond_results.json"
            res_file.write_text(json.dumps(sample_runs), encoding="utf-8")

            rc_js, out_js, err_js = _run_eval_cli("--score", str(res_file), "--format", "json")
            self.assertEqual(rc_js, 0, err_js)
            rep = json.loads(out_js)

            # bare: costPerPass includes failed runs ($3.00 / 1 = $3.00)
            self.assertEqual(rep["arms"]["bare"]["costPerPass"], 3.0)
            self.assertEqual(rep["arms"]["bare"]["avgTurns"], 8.0)
            self.assertEqual(rep["arms"]["bare"]["toolFailureRate"], 0.25)

            # init-auto: 0 solved => costPerPass is None (no div-by-zero)
            self.assertIsNone(rep["arms"]["init-auto"]["costPerPass"])
            self.assertEqual(rep["arms"]["init-auto"]["totalCost"], 2.0)

            # interlinked: $1.20 / 2 = $0.60, 1/10 = 0.1 toolFailureRate, 1.0 reproducibleArtifactRate
            self.assertEqual(rep["arms"]["interlinked"]["costPerPass"], 0.6)
            self.assertEqual(rep["arms"]["interlinked"]["avgTurns"], 5.0)
            self.assertEqual(rep["arms"]["interlinked"]["toolFailureRate"], 0.1)
            self.assertEqual(rep["arms"]["interlinked"]["reproducibleArtifactRate"], 1.0)

            rc_md, out_md, err_md = _run_eval_cli("--score", str(res_file), "--format", "markdown")
            self.assertEqual(rc_md, 0, err_md)
            self.assertIn("## Beyond-Pass-Rate Metrics", out_md)
            self.assertIn("total cost across ALL runs (including failures) divided by solved tasks", out_md)
            self.assertIn("$3.0000", out_md)
            self.assertIn("$0.6000", out_md)

    def test_validate_expected_skills_and_skill_routing_score(self) -> None:
        rc_fix, out_fix, err_fix = _run_eval_cli("--check-fixtures")
        self.assertEqual(rc_fix, 0, err_fix)
        self.assertIn("FIXTURE OK: t9-game-loop-timestep", out_fix)
        self.assertIn("FIXTURE OK: t10-web-implement", out_fix)

        suite = json.loads(TASKS_JSON.read_text(encoding="utf-8"))
        t1 = next(t for t in suite["tasks"] if t["id"] == "t1-localized-bugfix")
        self.assertEqual(t1["expectedSkills"], [])
        t3 = next(t for t in suite["tasks"] if t["id"] == "t3-brownfield-safe-refactor")
        self.assertIn("review-change", t3["expectedSkills"])
        self.assertIn("safe-refactor", t3["expectedSkills"])

        with tempfile.TemporaryDirectory() as td:
            bad = json.loads(TASKS_JSON.read_text(encoding="utf-8"))
            bad["tasks"][0]["expectedSkills"] = ["", "Not A Skill"]
            bad_path = Path(td) / "bad_skills.json"
            bad_path.write_text(json.dumps(bad), encoding="utf-8")
            rc_bad, _, err_bad = _run_eval_cli("--validate", "--tasks", str(bad_path))
            self.assertEqual(rc_bad, 1)
            self.assertIn("expectedSkills", err_bad)

            scored_runs = {
                "runs": [
                    {
                        "task_id": "t4-convergent-security-audit",
                        "arm": "interlinked",
                        "trial": 1,
                        "solved": True,
                        "tokens": 1000,
                        "tool_calls": 4,
                        "skillsUsed": ["convergent-audit", "protocol-audit"],
                    },
                    {
                        "task_id": "t4-convergent-security-audit",
                        "arm": "bare",
                        "trial": 1,
                        "solved": False,
                        "tokens": 1000,
                        "tool_calls": 4,
                    },
                ]
            }
            res_file = Path(td) / "routing.json"
            res_file.write_text(json.dumps(scored_runs), encoding="utf-8")
            rc_js, out_js, err_js = _run_eval_cli("--score", str(res_file), "--format", "json")
            self.assertEqual(rc_js, 0, err_js)
            report = json.loads(out_js)
            self.assertEqual(report["arms"]["interlinked"]["skillRoutingStatus"], "scored")
            self.assertEqual(report["arms"]["interlinked"]["skillRoutingPct"], 100.0)
            self.assertEqual(report["arms"]["bare"]["skillRoutingStatus"], "not-run")
            self.assertIsNone(report["arms"]["bare"]["skillRoutingPct"])


if __name__ == "__main__":
    unittest.main()
