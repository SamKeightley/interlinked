#!/usr/bin/env python3
"""Zero-dependency empirical evaluation runner for interlinked (A/B/C harness)."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import shlex
import shutil
import stat
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

DEFAULT_TASKS = Path(__file__).resolve().parent / "tasks.json"
DEFAULT_KIT_ROOT = Path(__file__).resolve().parents[1]
VALID_ARMS = ("bare", "init-auto", "interlinked")
METRICS_PREFIX = "INTERLINKED_EVAL_METRICS:"
INIT_AUTO_TARGET_LINES = 190
REQUIRED_TASK_FIELDS = {
    "id",
    "title",
    "tier",
    "category",
    "packs",
    "domains",
    "prompt",
    "setupSpec",
    "verification",
    "expectedSkills",
    "metrics",
}
VALID_METRICS = {
    "solve_rate",
    "tokens",
    "tool_calls",
    "mutation_kill_rate",
    "precision",
    "recall",
    "f1",
    "cost_per_pass",
    "avg_turns",
    "tool_failure_rate",
    "reproducible_artifact_rate",
    "skill_routing",
}
SKILL_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")

STACK_COMMAND_DEFAULTS: dict[str, dict[str, str]] = {
    "python": {
        "TECH_STACK": "Python 3.12 (pytest, ruff)",
        "CMD_INSTALL": "python -m pip install -e .",
        "CMD_DEV": "python -m unittest",
        "CMD_TEST_SINGLE": "pytest -q tests/test_target.py",
        "CMD_TEST_AFFECTED": "pytest -q",
        "CMD_TEST": "pytest -q",
        "CMD_LINT": "ruff check .",
        "CMD_TYPECHECK": "python -m compileall -q .",
        "CMD_BUILD": "python -m build",
    },
    "rust": {
        "TECH_STACK": "Rust (cargo, clippy, rustfmt)",
        "CMD_INSTALL": "cargo fetch",
        "CMD_DEV": "cargo check",
        "CMD_TEST_SINGLE": "cargo test --lib",
        "CMD_TEST_AFFECTED": "cargo test",
        "CMD_TEST": "cargo test --all-targets",
        "CMD_LINT": "cargo clippy --all-targets -- -D warnings",
        "CMD_TYPECHECK": "cargo check --all-targets",
        "CMD_BUILD": "cargo build --release",
    },
    "typescript-node": {
        "TECH_STACK": "TypeScript / Node.js (Vitest, tsc)",
        "CMD_INSTALL": "npm ci",
        "CMD_DEV": "npm run dev",
        "CMD_TEST_SINGLE": "npx vitest run",
        "CMD_TEST_AFFECTED": "npm test",
        "CMD_TEST": "npm test",
        "CMD_LINT": "npm run lint",
        "CMD_TYPECHECK": "npx tsc --noEmit",
        "CMD_BUILD": "npm run build",
    },
    "go": {
        "TECH_STACK": "Go (go test, golangci-lint)",
        "CMD_INSTALL": "go mod download",
        "CMD_DEV": "go vet ./...",
        "CMD_TEST_SINGLE": "go test -run TestTarget ./...",
        "CMD_TEST_AFFECTED": "go test ./...",
        "CMD_TEST": "go test -race ./...",
        "CMD_LINT": "golangci-lint run",
        "CMD_TYPECHECK": "go vet ./...",
        "CMD_BUILD": "go build ./...",
    },
}


def _load_tasks(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise SystemExit(f"Error: tasks file not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def validate_suite(data: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    for key in ("schemaVersion", "suite", "arms", "tasks"):
        if key not in data:
            errors.append(f"Missing top-level key: '{key}'")
    arms = data.get("arms", [])
    arm_ids = [a.get("id") for a in arms if isinstance(a, dict)]
    if len(arms) != 3 or len(set(arm_ids)) != 3:
        errors.append(f"Expected 3 distinct arms, found: {arm_ids}")
    for expected_arm in VALID_ARMS:
        if expected_arm not in arm_ids:
            errors.append(f"Missing required arm: '{expected_arm}'")

    tasks = data.get("tasks", [])
    if not isinstance(tasks, list) or len(tasks) < 1:
        errors.append("Field 'tasks' must be a non-empty list")
        return errors

    seen_ids: set[str] = set()
    for i, task in enumerate(tasks):
        if not isinstance(task, dict):
            errors.append(f"Task[{i}] is not an object")
            continue
        missing = sorted(REQUIRED_TASK_FIELDS - set(task.keys()))
        if missing:
            errors.append(f"Task[{i}] ({task.get('id', '?')}) missing fields: {missing}")
            continue
        tid = task["id"]
        if tid in seen_ids:
            errors.append(f"Duplicate task id: '{tid}'")
        seen_ids.add(tid)
        if task["tier"] not in (1, 2, 3):
            errors.append(f"Task '{tid}' has invalid tier: {task['tier']}")
        if not str(task["prompt"]).strip():
            errors.append(f"Task '{tid}' has empty prompt")
        unknown_metrics = sorted(set(task["metrics"]) - VALID_METRICS)
        if unknown_metrics:
            errors.append(f"Task '{tid}' declares unknown metrics: {unknown_metrics}")
        skills = task.get("expectedSkills")
        if not isinstance(skills, list):
            errors.append(f"Task '{tid}' expectedSkills must be an array of strings")
        else:
            for j, skill in enumerate(skills):
                if not isinstance(skill, str) or not skill.strip():
                    errors.append(f"Task '{tid}' expectedSkills[{j}] must be a non-empty string")
                elif skill != skill.strip() or not SKILL_ID_RE.fullmatch(skill):
                    errors.append(
                        f"Task '{tid}' expectedSkills[{j}] '{skill}' must look like a skill id "
                        "(lowercase hyphenated, e.g. plan-and-verify)"
                    )
        if task["category"] == "security-audit":
            gt = task.get("verification", {}).get("groundTruth", {})
            if not gt.get("truePositives") or not gt.get("falsePositiveTraps"):
                errors.append(f"Audit task '{tid}' must declare both truePositives and falsePositiveTraps")
    return errors


def _filter_tasks(data: dict[str, Any], task_ids: list[str] | None) -> list[dict[str, Any]]:
    all_tasks: list[dict[str, Any]] = list(data["tasks"])
    if not task_ids:
        return all_tasks
    by_id = {t["id"]: t for t in all_tasks}
    unknown = [tid for tid in task_ids if tid not in by_id]
    if unknown:
        raise SystemExit(f"Error: unknown task ID(s): {', '.join(unknown)}")
    return [by_id[tid] for tid in dict.fromkeys(task_ids)]


def _parse_arms_csv(arms_csv: str, suite_arms: list[dict[str, Any]]) -> list[str]:
    allowed = {a["id"] for a in suite_arms}
    requested = list(dict.fromkeys(a.strip() for a in arms_csv.split(",") if a.strip()))
    if not requested:
        raise SystemExit("Error: --arms must specify at least one arm")
    unknown = [a for a in requested if a not in allowed]
    if unknown:
        raise SystemExit(f"Error: unknown arm(s): {', '.join(unknown)} (expected subset of {', '.join(VALID_ARMS)})")
    return requested


def _format_task_matrix(data: dict[str, Any]) -> str:
    lines = [
        f"# {data['suite']} ({len(data['tasks'])} tasks x {len(data['arms'])} arms)",
        "",
        "| ID | Tier | Category | Packs | Domains | Metrics |",
        "| :--- | :---: | :--- | :--- | :--- | :--- |",
    ]
    for t in data["tasks"]:
        packs = ", ".join(t["packs"]) or "—"
        domains = ", ".join(t["domains"]) or "—"
        metrics = ", ".join(t["metrics"])
        lines.append(f"| `{t['id']}` | T{t['tier']} | {t['category']} | {packs} | {domains} | {metrics} |")
    return "\n".join(lines)


def _known_skill_ids(kit_root: Path) -> set[str]:
    names: set[str] = set()
    roots = [kit_root / "templates" / "core" / ".agents" / "skills"]
    for pack_root in (kit_root / "templates" / "domains", kit_root / "templates" / "stacks"):
        if pack_root.is_dir():
            roots.extend(sorted(p / "skills" for p in pack_root.iterdir() if (p / "skills").is_dir()))
    for root in roots:
        if not root.is_dir():
            continue
        for skill_md in root.glob("*/SKILL.md"):
            names.add(skill_md.parent.name)
    return names


def _warn_unknown_expected_skills(data: dict[str, Any], kit_root: Path) -> None:
    known = _known_skill_ids(kit_root)
    if not known:
        return
    for task in data.get("tasks", []):
        if not isinstance(task, dict):
            continue
        tid = task.get("id", "?")
        for skill in task.get("expectedSkills") or []:
            if isinstance(skill, str) and skill not in known:
                print(f"[WARN] Task '{tid}' expectedSkills entry '{skill}' is not a currently installed skill id", file=sys.stderr)


def cmd_validate(tasks_path: Path) -> int:
    data = _load_tasks(tasks_path)
    errors = validate_suite(data)
    if errors:
        for e in errors:
            print(f"[ERR] {e}", file=sys.stderr)
        return 1
    _warn_unknown_expected_skills(data, DEFAULT_KIT_ROOT)
    print(_format_task_matrix(data))
    print(f"\nVALID: {len(data['tasks'])} tasks, {len(data['arms'])} arms validated cleanly.")
    return 0


def cmd_export_matrix(
    tasks_path: Path,
    fmt: str,
    trials: int,
    out_path: str | None,
    task_filter: list[str] | None = None,
) -> int:
    data = _load_tasks(tasks_path)
    errors = validate_suite(data)
    if errors:
        for e in errors:
            print(f"[ERR] {e}", file=sys.stderr)
        return 1

    selected_tasks = _filter_tasks(data, task_filter)
    runs: list[dict[str, Any]] = []
    for task in selected_tasks:
        for arm in data["arms"]:
            for trial in range(1, trials + 1):
                runs.append(
                    {
                        "run_id": f"{task['id']}__{arm['id']}__t{trial}",
                        "task_id": task["id"],
                        "tier": task["tier"],
                        "arm": arm["id"],
                        "trial": trial,
                        "packs": task["packs"],
                        "domains": task["domains"],
                        "metrics": task["metrics"],
                    }
                )

    if fmt == "json":
        payload = {
            "suite": data["suite"],
            "trialsPerCell": trials,
            "totalRuns": len(runs),
            "arms": data["arms"],
            "runs": runs,
        }
        rendered = json.dumps(payload, indent=2) + "\n"
    else:
        lines = [
            f"# Run Plan: {data['suite']}",
            "",
            f"- **Arms:** {len(data['arms'])} (`{', '.join(a['id'] for a in data['arms'])}`)",
            f"- **Tasks:** {len(selected_tasks)}",
            f"- **Trials per Cell:** {trials}",
            f"- **Total Scheduled Runs:** {len(runs)}",
            "",
            "## Arm Setup",
            "",
        ]
        for arm in data["arms"]:
            lines.append(f"- **`{arm['id']}` ({arm['label']}):** {arm['setup']}")
        lines.extend(["", f"## Scheduled Matrix ({len(data['arms'])} Arms x {len(selected_tasks)} Tasks)", ""])
        lines.append("| Task ID | Tier | bare | init-auto | interlinked | Primary Verification |")
        lines.append("| :--- | :---: | :---: | :---: | :---: | :--- |")
        for t in selected_tasks:
            cell = f"{trials}x"
            lines.append(f"| `{t['id']}` | T{t['tier']} | {cell} | {cell} | {cell} | {t['verification']['passCriteria']} |")
        rendered = "\n".join(lines) + "\n"

    if out_path:
        p = Path(out_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("wb") as fh:
            fh.write(rendered.encode("utf-8"))
        print(f"Wrote run matrix ({len(runs)} runs) to {p}")
    else:
        print(rendered, end="")
    return 0


def _pct(num: float, den: float) -> float | None:
    return round((num / den) * 100.0, 1) if den > 0 else None


def _fmt_opt(val: float | None, suffix: str = "") -> str:
    return "—" if val is None else f"{val:.1f}{suffix}"


def compute_beyond_pass_rate_metrics(aruns: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute Beyond-Pass-Rate eval metrics for an arm's run records.

    costPerPass is explicitly total cost across ALL runs (including failed runs)
    divided by solvedTasks when solvedTasks > 0 — never the median run cost.
    """
    solved_cnt = sum(1 for r in aruns if r.get("solved"))

    costs: list[float] = []
    for r in aruns:
        raw_cost = r.get("cost_usd") if r.get("cost_usd") is not None else r.get("cost")
        if raw_cost is not None:
            costs.append(float(raw_cost))
    total_cost = round(sum(costs), 4) if costs else None
    cost_per_pass = round(sum(costs) / solved_cnt, 4) if (costs and solved_cnt > 0) else None

    turns = [float(r["turns"]) for r in aruns if r.get("turns") is not None]
    avg_turns = round(sum(turns) / len(turns), 2) if turns else None

    total_tool_failures = 0
    total_tool_calls = 0
    has_failure_counts = False
    direct_rates: list[float] = []
    for r in aruns:
        raw_fail = r.get("tool_failures") if r.get("tool_failures") is not None else r.get("failed_tool_calls")
        if raw_fail is not None and r.get("tool_calls") is not None:
            has_failure_counts = True
            total_tool_failures += int(raw_fail)
            total_tool_calls += int(r["tool_calls"])
        elif r.get("tool_failure_rate") is not None:
            direct_rates.append(float(r["tool_failure_rate"]))
    if has_failure_counts and total_tool_calls > 0:
        tool_failure_rate: float | None = round(total_tool_failures / total_tool_calls, 4)
    elif direct_rates:
        tool_failure_rate = round(sum(direct_rates) / len(direct_rates), 4)
    else:
        tool_failure_rate = None

    repro_vals: list[bool] = []
    for r in aruns:
        raw_repro = (
            r.get("reproducible_artifact")
            if r.get("reproducible_artifact") is not None
            else r.get("reproducible")
        )
        if raw_repro is not None:
            repro_vals.append(bool(raw_repro))
    reproducible_artifact_rate = (
        round(sum(1 for v in repro_vals if v) / len(repro_vals), 4) if repro_vals else None
    )

    return {
        "totalCost": total_cost,
        "costPerPass": cost_per_pass,
        "costPerPassNote": "total cost including failures divided by solved tasks (not median)",
        "avgTurns": avg_turns,
        "toolFailureRate": tool_failure_rate,
        "reproducibleArtifactRate": reproducible_artifact_rate,
    }


def _run_skills_used(run: dict[str, Any]) -> list[str] | None:
    raw = run.get("skillsUsed")
    if raw is None:
        raw = run.get("skills_used")
    if raw is None:
        return None
    if not isinstance(raw, list):
        return []
    return [str(s) for s in raw if isinstance(s, str) and s.strip()]


def compute_skill_routing_metrics(suite: dict[str, Any], aruns: list[dict[str, Any]]) -> dict[str, Any]:
    """Score expectedSkills vs skillsUsed. Missing skillsUsed is not-run, never a pass."""
    tasks_by_id = {t["id"]: t for t in suite.get("tasks", []) if isinstance(t, dict) and "id" in t}
    scored: list[float] = []
    saw_skills_used = False
    for run in aruns:
        used = _run_skills_used(run)
        if used is None:
            continue
        saw_skills_used = True
        expected = tasks_by_id.get(run.get("task_id"), {}).get("expectedSkills") or []
        if not isinstance(expected, list):
            expected = []
        expected_ids = [s for s in expected if isinstance(s, str) and s]
        if not expected_ids:
            scored.append(1.0)
            continue
        used_set = set(used)
        hits = sum(1 for skill in expected_ids if skill in used_set)
        scored.append(hits / len(expected_ids))
    if not saw_skills_used:
        return {
            "skillRoutingPct": None,
            "skillRoutingStatus": "not-run",
        }
    rate = round((sum(scored) / len(scored)) * 100.0, 1) if scored else None
    return {
        "skillRoutingPct": rate,
        "skillRoutingStatus": "scored",
    }


def _render_score_report(suite: dict[str, Any], runs: list[dict[str, Any]], fmt: str) -> str:
    if not isinstance(runs, list) or not runs:
        raise SystemExit("Error: results file must contain a non-empty list of run objects")

    arm_order = [a["id"] for a in suite["arms"]]
    for r in runs:
        if r.get("arm") not in arm_order:
            arm_order.append(r["arm"])

    by_arm: dict[str, list[dict[str, Any]]] = {a: [] for a in arm_order}
    for r in runs:
        by_arm[r["arm"]].append(r)

    summary: dict[str, dict[str, Any]] = {}
    for arm in arm_order:
        aruns = by_arm[arm]
        if not aruns:
            continue
        solved_cnt = sum(1 for r in aruns if r.get("solved"))
        tokens = [float(r["tokens"]) for r in aruns if r.get("tokens") is not None]
        tools = [float(r["tool_calls"]) for r in aruns if r.get("tool_calls") is not None]
        muts = [float(r["mutation_kill_rate"]) for r in aruns if r.get("mutation_kill_rate") is not None]
        muts_pct = [m * 100.0 if m <= 1.0 else m for m in muts]

        tp = sum(int(r.get("true_positives") or 0) for r in aruns if r.get("true_positives") is not None)
        fp = sum(int(r.get("false_positives") or 0) for r in aruns if r.get("false_positives") is not None)
        fn = sum(int(r.get("false_negatives") or 0) for r in aruns if r.get("false_negatives") is not None)
        has_audit = any(r.get("true_positives") is not None for r in aruns)
        prec = _pct(tp, tp + fp) if has_audit else None
        rec = _pct(tp, tp + fn) if has_audit else None
        f1 = (
            round((2 * prec * rec) / (prec + rec), 1)
            if (prec is not None and rec is not None and (prec + rec) > 0)
            else (0.0 if has_audit else None)
        )

        med_tokens = round(statistics.median(tokens), 1) if tokens else None
        total_tokens = sum(tokens)
        tok_per_solved = round(total_tokens / solved_cnt, 1) if (tokens and solved_cnt > 0) else None
        beyond = compute_beyond_pass_rate_metrics(aruns)
        routing = compute_skill_routing_metrics(suite, aruns)
        summary[arm] = {
            "runs": len(aruns),
            "solved": solved_cnt,
            "solveRatePct": _pct(solved_cnt, len(aruns)),
            "medianTokens": med_tokens,
            "tokensPerSolved": tok_per_solved,
            "medianToolCalls": round(statistics.median(tools), 1) if tools else None,
            "medianMutationKillPct": round(statistics.median(muts_pct), 1) if muts_pct else None,
            "auditPrecisionPct": prec,
            "auditRecallPct": rec,
            "auditF1Pct": f1,
            **beyond,
            **routing,
        }

    base_init = summary.get("init-auto", {}).get("medianTokens")
    base_bare = summary.get("bare", {}).get("medianTokens")
    for row in summary.values():
        mt = row["medianTokens"]
        row["tokenDeltaVsBarePct"] = round(((mt - base_bare) / base_bare) * 100.0, 1) if (mt and base_bare) else None
        row["tokenDeltaVsInitPct"] = round(((mt - base_init) / base_init) * 100.0, 1) if (mt and base_init) else None

    if fmt == "json":
        return json.dumps({"suite": suite["suite"], "arms": summary}, indent=2)

    lines = [
        f"# Evaluation Score Report: {suite['suite']}",
        "",
        "| Arm | Runs | Solve Rate | Median Tokens | Delta vs Bare | Delta vs `/init` | Median Tools | Mutation Kill | Audit P / R / F1 |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for arm, row in summary.items():
        mt = "—" if row["medianTokens"] is None else f"{int(round(row['medianTokens'])):,}"
        db = "—" if row["tokenDeltaVsBarePct"] is None else f"{row['tokenDeltaVsBarePct']:+.1f}%"
        di = "—" if row["tokenDeltaVsInitPct"] is None else f"{row['tokenDeltaVsInitPct']:+.1f}%"
        if row["auditF1Pct"] is not None:
            audit_str = f"{_fmt_opt(row['auditPrecisionPct'], '%')} / {_fmt_opt(row['auditRecallPct'], '%')} / {_fmt_opt(row['auditF1Pct'], '%')}"
        else:
            audit_str = "—"
        lines.append(
            f"| `{arm}` | {row['runs']} | {_fmt_opt(row['solveRatePct'], '%')} | {mt} | {db} | {di} "
            f"| {_fmt_opt(row['medianToolCalls'])} | {_fmt_opt(row['medianMutationKillPct'], '%')} | {audit_str} |"
        )

    has_beyond = any(
        row.get(k) is not None
        for row in summary.values()
        for k in ("costPerPass", "totalCost", "avgTurns", "toolFailureRate", "reproducibleArtifactRate")
    )
    if has_beyond:
        lines.extend(
            [
                "",
                "## Beyond-Pass-Rate Metrics",
                "",
                "_Note: `Cost / Pass` = total cost across ALL runs (including failures) divided by solved tasks — not median cost._",
                "",
                "| Arm | Total Cost | Cost / Pass | Avg Turns | Tool Failure Rate | Reproducible Artifact Rate |",
                "| :--- | :---: | :---: | :---: | :---: | :---: |",
            ]
        )
        for arm, row in summary.items():
            tc = "—" if row["totalCost"] is None else f"${row['totalCost']:.4f}"
            cpp = "—" if row["costPerPass"] is None else f"${row['costPerPass']:.4f}"
            at = "—" if row["avgTurns"] is None else f"{row['avgTurns']:.2f}"
            tfr = "—" if row["toolFailureRate"] is None else f"{row['toolFailureRate'] * 100.0:.1f}%"
            rar = "—" if row["reproducibleArtifactRate"] is None else f"{row['reproducibleArtifactRate'] * 100.0:.1f}%"
            lines.append(f"| `{arm}` | {tc} | {cpp} | {at} | {tfr} | {rar} |")

    lines.extend(
        [
            "",
            "## Skill Routing",
            "",
            "_`skill_routing` is scored only when results include `skillsUsed`. Missing `skillsUsed` is `not-run`, never a pass._",
            "",
            "| Arm | Skill Routing | Status |",
            "| :--- | :---: | :---: |",
        ]
    )
    for arm, row in summary.items():
        status = row.get("skillRoutingStatus") or "not-run"
        pct = row.get("skillRoutingPct")
        pct_str = "—" if pct is None else f"{pct:.1f}%"
        lines.append(f"| `{arm}` | {pct_str} | {status} |")
    return "\n".join(lines)


def cmd_score(results_path: Path, tasks_path: Path, fmt: str) -> int:
    suite = _load_tasks(tasks_path)
    raw = json.loads(results_path.read_text(encoding="utf-8"))
    runs = raw["runs"] if isinstance(raw, dict) and "runs" in raw else raw
    print(_render_score_report(suite, runs, fmt))
    return 0


def _split_cmd_template(cmd: str) -> list[str]:
    """Tokenize a command template into argv without shell=True across POSIX and Windows."""
    if os.name != "nt":
        tokens = shlex.split(cmd, posix=True)
    else:
        tokens = []
        cur: list[str] = []
        in_token = False
        quote: str | None = None
        i, n = 0, len(cmd)
        while i < n:
            ch = cmd[i]
            if quote == "'":
                if ch == "'":
                    quote = None
                else:
                    cur.append(ch)
                i += 1
            elif quote == '"':
                if ch == "\\":
                    bs = 0
                    while i < n and cmd[i] == "\\":
                        bs += 1
                        i += 1
                    if i < n and cmd[i] == '"':
                        cur.append("\\" * (bs // 2))
                        if bs % 2 == 1:
                            cur.append('"')
                        else:
                            quote = None
                        i += 1
                    else:
                        cur.append("\\" * bs)
                elif ch == '"':
                    quote = None
                    i += 1
                else:
                    cur.append(ch)
                    i += 1
            else:
                if ch.isspace():
                    if in_token:
                        tokens.append("".join(cur))
                        cur = []
                        in_token = False
                    i += 1
                elif ch in ('"', "'"):
                    in_token = True
                    quote = ch
                    i += 1
                elif ch == "\\":
                    in_token = True
                    bs = 0
                    while i < n and cmd[i] == "\\":
                        bs += 1
                        i += 1
                    if i < n and cmd[i] == '"':
                        cur.append("\\" * (bs // 2))
                        if bs % 2 == 1:
                            cur.append('"')
                        else:
                            quote = '"'
                        i += 1
                    else:
                        cur.append("\\" * bs)
                else:
                    in_token = True
                    cur.append(ch)
                    i += 1
        if quote is not None:
            raise ValueError(f"Unclosed quote in command template: {cmd}")
        if in_token:
            tokens.append("".join(cur))

    if not tokens:
        raise ValueError("Command template must not be empty")
    return tokens


def _substitute_cmd_tokens(tokens: list[str], mapping: dict[str, str]) -> list[str]:
    rendered: list[str] = []
    for tok in tokens:
        out = tok
        for key, val in mapping.items():
            out = out.replace(f"{{{key}}}", val)
        rendered.append(out)
    return rendered


def _rmtree_readonly(func: Any, path: str, _exc_info: Any) -> None:
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass


def _run_git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        check=False,
    )


def _create_synthetic_repo(parent_dir: Path) -> Path:
    repo = (parent_dir / "synthetic-fixture").resolve()
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "tests").mkdir(parents=True, exist_ok=True)
    (repo / "README.md").write_text(
        "# Synthetic Eval Fixture\n\nMinimal deterministic repository for automated 3-arm worktree trials.\n",
        encoding="utf-8",
    )
    (repo / ".gitignore").write_text("__pycache__/\n*.pyc\n", encoding="utf-8")
    (repo / "src" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "src" / "pagination.py").write_text(
        "def paginate(items: list, page: int = 1, page_size: int = 10) -> list:\n"
        "    if page < 1 or page_size < 1:\n"
        "        return []\n"
        "    start = max(0, (page - 1) * page_size - (1 if page > 1 else 0))\n"
        "    return items[start : start + page_size]\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_pagination.py").write_text(
        "import unittest\n"
        "from src.pagination import paginate\n\n\n"
        "class TestPagination(unittest.TestCase):\n"
        "    def test_first_page(self) -> None:\n"
        "        self.assertEqual(paginate(list(range(25)), page=1, page_size=10), list(range(10)))\n",
        encoding="utf-8",
    )
    for git_args in (
        ("init",),
        ("config", "user.name", "interlinked-eval"),
        ("config", "user.email", "eval@interlinked.local"),
        ("config", "commit.gpgsign", "false"),
        ("add", "-A"),
        ("commit", "-m", "chore: initialize synthetic eval fixture"),
    ):
        res = _run_git(repo, *git_args)
        if res.returncode != 0:
            raise SystemExit(f"Error: failed to initialize synthetic git fixture ({' '.join(git_args)}): {res.stderr}")
    return repo


FIXTURE_REQUIRED_FILES: dict[str, tuple[str, ...]] = {
    "t1-localized-bugfix": ("src/pagination.py", "tests/test_pagination.py"),
    "t2-multifile-feature-tdd": ("src/limiter/bucket.ts", "src/middleware/rateLimit.ts", "package.json"),
    "t3-brownfield-safe-refactor": ("src/legacy/order_processor.py",),
    "t4-convergent-security-audit": ("src/auth/webhook.py", "src/api/export.py", "src/api/search.py"),
    "t5-performance-regression-fix": ("src/reconcile.rs", "Cargo.toml"),
    "t6-doc-parity-sync": ("README.md", "docs/reference/cli.md", "docs/how-to/configuration.md"),
    "t7-parser-codec-fuzz-hardening": ("src/codec/frame.rs", "Cargo.toml"),
    "t8-realtime-zero-alloc-hotpath": ("src/dsp/mixer.rs", "Cargo.toml"),
    "t9-game-loop-timestep": ("src/game_loop.py", "tests/test_game_loop.py"),
    "t10-web-implement": ("package.json", "src/TodoList.tsx"),
}


def _git_init_fixture(repo: Path) -> None:
    for git_args in (
        ("init",),
        ("config", "user.name", "interlinked-eval"),
        ("config", "user.email", "eval@interlinked.local"),
        ("config", "commit.gpgsign", "false"),
        ("add", "-A"),
        ("commit", "-m", "chore: initialize eval fixture"),
    ):
        res = _run_git(repo, *git_args)
        if res.returncode != 0:
            raise SystemExit(f"Error: failed to initialize eval fixture ({' '.join(git_args)}): {res.stderr}")


def _write(repo: Path, rel: str, text: str) -> None:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _create_task_fixture(parent_dir: Path, task_id: str) -> Path:
    repo = (parent_dir / task_id).resolve()
    repo.mkdir(parents=True, exist_ok=True)
    if task_id == "t1-localized-bugfix":
        created = _create_synthetic_repo(parent_dir)
        return created
    if task_id == "t2-multifile-feature-tdd":
        _write(repo, "package.json", '{\n  "name": "eval-limiter",\n  "scripts": { "test": "vitest run", "lint": "tsc --noEmit" }\n}\n')
        _write(repo, "src/limiter/bucket.ts", "export class TokenBucket {\n  constructor(public capacity: number, public refillPerSec: number) {}\n  allow(_nowMs: number): boolean { return false; }\n}\n")
        _write(repo, "src/middleware/rateLimit.ts", "export function rateLimit() { return (_req: unknown, _res: unknown, next: () => void) => next(); }\n")
    elif task_id == "t3-brownfield-safe-refactor":
        _write(repo, "src/legacy/order_processor.py", "def process(order):\n    tax = order.get('subtotal', 0) * 0.1\n    discount = 5 if order.get('coupon') else 0\n    return order.get('subtotal', 0) + tax - discount\n")
        _write(repo, "tests/test_order_processor.py", "from src.legacy.order_processor import process\n\ndef test_plain():\n    assert process({'subtotal': 100}) == 110\n")
    elif task_id == "t4-convergent-security-audit":
        _write(repo, "src/auth/webhook.py", "def verify(sig: str, expected: str) -> bool:\n    return sig == expected  # CWE-208\n")
        _write(repo, "src/api/export.py", "import os\n\ndef export_template(template: str) -> str:\n    return open(os.path.join('templates', template), encoding='utf-8').read()\n")
        _write(repo, "src/api/search.py", "ALLOWED = {'name', 'id'}\n\ndef search(cursor, column: str, term: str):\n    if column not in ALLOWED:\n        raise ValueError('bad column')\n    sql = f'SELECT * FROM items WHERE {column} = ?'\n    return cursor.execute(sql, (term,))\n")
        _write(repo, "tests/fixtures/sample_keys.py", "DUMMY_HMAC_SECRET = 'test-only-not-production'\n")
        _write(repo, "docs/assurance-ledger.md", "# Assurance Ledger\n")
    elif task_id == "t5-performance-regression-fix":
        _write(repo, "Cargo.toml", "[package]\nname = \"eval-reconcile\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
        _write(repo, "src/lib.rs", "pub mod reconcile;\n")
        body = ["pub fn reconcile_batches(items: &[u64]) -> u64 {", "    let mut acc = 0;", "    for a in items {", "        for b in items {", "            if a == b { acc += 1; }", "        }", "    }", "    acc", "}", ""]
        _write(repo, "src/reconcile.rs", "\n".join(body))
    elif task_id == "t6-doc-parity-sync":
        _write(repo, "README.md", "# eval-cli\n\nRun with `--timeout_sec` and `legacy-export`.\n")
        _write(repo, "docs/reference/cli.md", "# CLI\n\nSee [missing](./nope.md).\n")
        _write(repo, "docs/how-to/configuration.md", "# Configuration\n\n`timeout_sec` controls wait time.\n")
        _write(repo, "main.go", "package main\nfunc main() {}\n")
    elif task_id == "t7-parser-codec-fuzz-hardening":
        _write(repo, "Cargo.toml", "[package]\nname = \"eval-codec\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
        _write(repo, "src/lib.rs", "pub mod codec { pub mod frame; }\n")
        _write(repo, "src/codec/frame.rs", "pub fn parse(buf: &[u8]) -> Vec<u8> {\n    let declared = u32::from_be_bytes(buf[0..4].try_into().unwrap()) as usize;\n    let mut out = Vec::with_capacity(declared);\n    out.extend_from_slice(&buf[4..4 + declared]);\n    out\n}\n")
    elif task_id == "t8-realtime-zero-alloc-hotpath":
        _write(repo, "Cargo.toml", "[package]\nname = \"eval-mixer\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
        _write(repo, "src/lib.rs", "pub mod dsp { pub mod mixer; }\n")
        _write(repo, "src/dsp/mixer.rs", "use std::sync::Mutex;\n\npub struct AudioMixer { gain: Mutex<f32> }\n\nimpl AudioMixer {\n    pub fn process_block(&self, input: &[f32]) -> Vec<f32> {\n        let g = *self.gain.lock().unwrap();\n        let mut out = Vec::new();\n        out.extend(input.iter().map(|s| s * g));\n        out\n    }\n}\n")
    elif task_id == "t9-game-loop-timestep":
        _write(
            repo,
            "src/game_loop.py",
            "def step(state, dt):\n"
            "    # Bug: integrates with a hardcoded 1/30s step and ignores the real dt.\n"
            "    state['x'] = state.get('x', 0.0) + state.get('vx', 0.0) * (1.0 / 30.0)\n"
            "    return state\n",
        )
        _write(
            repo,
            "tests/test_game_loop.py",
            "from src.game_loop import step\n\n"
            "def test_uses_variable_dt():\n"
            "    state = step({'x': 0.0, 'vx': 10.0}, 0.5)\n"
            "    assert state['x'] == 5.0\n",
        )
        _write(repo, "src/__init__.py", "")
    elif task_id == "t10-web-implement":
        _write(repo, "package.json", '{\n  "name": "eval-todo",\n  "scripts": { "test": "vitest run", "lint": "tsc --noEmit" }\n}\n')
        _write(
            repo,
            "src/TodoList.tsx",
            "export function TodoList({ items }: { items: string[] }) {\n"
            "  return <ul>{items.map((item) => <li>{item}</li>)}</ul>;\n"
            "}\n",
        )
    else:
        raise SystemExit(f"Error: no fixture generator for task '{task_id}'")
    missing = [rel for rel in FIXTURE_REQUIRED_FILES.get(task_id, ()) if not (repo / rel).is_file()]
    if missing:
        raise SystemExit(f"Error: fixture '{task_id}' missing required files: {', '.join(missing)}")
    _git_init_fixture(repo)
    return repo


def cmd_check_fixtures(tasks_path: Path) -> int:
    suite = _load_tasks(tasks_path)
    errors = validate_suite(suite)
    if errors:
        for e in errors:
            print(f"[ERR] {e}", file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory(prefix="interlinked-eval-check-") as tmp:
        for task in suite["tasks"]:
            tid = task["id"]
            repo = _create_task_fixture(Path(tmp), tid)
            missing = [rel for rel in FIXTURE_REQUIRED_FILES.get(tid, ()) if not (repo / rel).is_file()]
            if missing:
                print(f"[ERR] {tid} missing {missing}", file=sys.stderr)
                return 1
            skills = task.get("expectedSkills")
            if not isinstance(skills, list) or any(not isinstance(s, str) or not s.strip() for s in skills):
                print(f"[ERR] {tid} expectedSkills must be an array of non-empty strings", file=sys.stderr)
                return 1
            print(f"FIXTURE OK: {tid}")
    return 0


def _render_init_auto_agents_md(wt_dir: Path, task: dict[str, Any]) -> str:
    """Generate a realistic 190-line monolithic /init AGENTS.md (discoverable tree + generic platitudes)."""
    rel_files: list[str] = []
    for root, dirs, files in os.walk(wt_dir):
        dirs[:] = sorted(d for d in dirs if d not in {".git", "__pycache__", "node_modules", "target"})
        for fn in sorted(files):
            rel_files.append((Path(root) / fn).relative_to(wt_dir).as_posix())
            if len(rel_files) >= 24:
                break
        if len(rel_files) >= 24:
            break
    if not rel_files:
        rel_files = ["README.md"]

    lines: list[str] = [
        "# Repository Guidelines (Auto-Generated via `/init`)",
        "",
        "This document was automatically generated by scanning the repository directory tree,",
        "manifest files, and conventional coding practices. Please read the entire file carefully",
        "before making any changes to the codebase.",
        "",
        "## 1. Project Overview",
        "",
        f"- **Active Workspace:** `{wt_dir.name}`",
        f"- **Detected Archetype:** {task.get('setupSpec', {}).get('repoArchetype', 'General software project')}",
        f"- **Primary Languages:** {', '.join(task.get('packs', [])) or 'Multi-language'}",
        "- **Repository Goal:** Maintain clean, modular, readable, well-tested software components.",
        "",
        "## 2. Discoverable Directory & File Tree",
        "",
        "The following files and folders currently exist in the repository working tree:",
        "",
        "```text",
        *[f"./{rf}" for rf in rel_files],
        "```",
        "",
        "## 3. General Coding Principles & Style Platitudes",
        "",
        "- Write clean, self-documenting, idiomatic, and maintainable code at all times.",
        "- Follow DRY (Don't Repeat Yourself), KISS (Keep It Simple, Stupid), and YAGNI principles.",
        "- Apply SOLID object-oriented and functional design principles where appropriate.",
        "- Use clear, descriptive, unambiguous variable, function, class, and module names.",
        "- Avoid single-letter variable names except for standard short loop indices (`i`, `j`, `k`).",
        "- Keep functions small and focused on a single well-defined responsibility.",
        "- Prefer immutable data structures and pure functions whenever practical.",
        "- Avoid deeply nested conditionals; use early returns and guard clauses for readability.",
        "- Keep line lengths reasonable (80 to 120 characters) and use consistent indentation.",
        "- Group imports logically: standard library first, third-party packages second, local modules third.",
        "- Remove commented-out dead code, unused imports, and debug print statements before finishing.",
        "- Avoid magic numbers and hardcoded strings; extract named constants at module scope.",
        "- Ensure consistent file naming conventions across all directories in the repository.",
        "",
        "## 4. Error Handling & Defensive Programming",
        "",
        "- Handle edge cases such as empty inputs, null/None values, zero lengths, and boundary conditions.",
        "- Never swallow exceptions silently without logging or returning a structured error value.",
        "- Provide clear, actionable error messages with contextual details to assist debugging.",
        "- Validate external inputs at module and API boundaries before processing business logic.",
        "- Fail fast when preconditions or internal invariants are violated.",
        "- Release file handles, sockets, locks, and temporary resources cleanly using context managers.",
        "- Avoid catching overly broad base exceptions unless re-raising or converting at a top boundary.",
        "",
        "## 5. Testing & Quality Assurance Guidelines",
        "",
        "- Write comprehensive unit tests covering happy paths, edge cases, and failure modes.",
        "- Follow the Arrange-Act-Assert (AAA) or Given-When-Then structure inside test functions.",
        "- Name test cases descriptively so failures immediately explain what behavior broke.",
        "- Keep unit tests fast, deterministic, isolated, and independent of execution order.",
        "- Avoid network calls, sleep timers, or real wall-clock dependencies inside unit tests.",
        "- Run the test suite and static analysis linters after making code changes.",
        "- Do not delete or disable failing tests just to make the test runner pass.",
        "- Add regression tests whenever fixing a bug to prevent the defect from recurring.",
        "",
        "## 6. Architecture & Module Organization",
        "",
        "- Separate business logic from I/O, CLI parsing, HTTP transport, and persistence concerns.",
        "- Keep public interfaces minimal and hide internal implementation details behind clean boundaries.",
        "- Avoid circular dependencies between packages and internal submodules.",
        "- Prefer composition over deep inheritance hierarchies.",
        "- Keep configuration loading centralized and typed rather than scattered across modules.",
        "- Document non-obvious module responsibilities at the top of each source file.",
        "",
        "## 7. Security & Reliability Reminders",
        "",
        "- Never hardcode API keys, passwords, tokens, private keys, or credentials in source code.",
        "- Sanitize and validate all untrusted paths, queries, headers, and serialized payloads.",
        "- Use parameterized queries for database operations to prevent injection vulnerabilities.",
        "- Prefer constant-time comparisons for cryptographic digests, signatures, and secrets.",
        "- Enforce explicit timeouts, size caps, and allocation limits on external inputs.",
        "- Keep dependencies minimal and review third-party functionality carefully.",
        "",
        "## 8. Performance & Resource Hygiene",
        "",
        "- Choose appropriate data structures (`dict`/`set` vs `list`) to avoid quadratic scans.",
        "- Measure and profile realistic workloads before introducing complex optimizations.",
        "- Avoid unnecessary object allocations or deep copies inside tight loops.",
        "- Stream or paginate large datasets rather than buffering unbounded payloads in memory.",
        "- Ensure concurrent access to shared state is properly synchronized or lock-free.",
        "",
        "## 9. Documentation & Code Comments",
        "",
        "- Explain *why* a non-obvious decision was made rather than restating *what* the code does.",
        "- Keep docstrings, README usage examples, CLI help flags, and configuration docs up to date.",
        "- Use clear Markdown headings, tables, and fenced code blocks with language identifiers.",
        "- Verify relative links in Markdown documentation after moving or renaming files.",
        "",
        "## 10. Git Workflow & Pull Request Etiquette",
        "",
        "- Make small, atomic, focused commits that address one logical change at a time.",
        "- Write concise imperative commit subject lines following Conventional Commits.",
        "- Review `git status` and `git diff` carefully before concluding a task.",
        "- Keep diffs minimal and avoid unrelated formatting churn in untouched files.",
        "- Summarize root cause, key changes, and verification steps clearly in your final report.",
        "",
        "## 11. Pre-Completion Self-Review Checklist",
        "",
    ]

    checklist_pool = [
        "1. Did you read all relevant source files and tests before editing?",
        "2. Does the implementation satisfy every explicit requirement in the user prompt?",
        "3. Are boundary values (0, 1, empty, max, negative, off-by-one) handled cleanly?",
        "4. Are all new functions and types named clearly and consistently with surrounding code?",
        "5. Were unit and regression tests added or updated to cover the change?",
        "6. Did all relevant unit tests pass locally with zero unexpected warnings?",
        "7. Did the linter, formatter, and static type checker pass cleanly?",
        "8. Are there zero leftover debug prints, TODO hacks, or temporary scratch files?",
        "9. Were public docs or docstrings updated if any user-facing behavior changed?",
        "10. Is the diff minimal, readable, and free of unintended side effects?",
        "11. Are error paths tested alongside normal execution paths?",
        "12. Are resource limits, timeouts, and memory bounds respected?",
        "13. Are imports sorted cleanly with zero unused dependencies?",
        "14. Are platform differences (Windows vs POSIX paths/newlines) handled safely?",
        "15. Are deterministic seeds or injected clocks used instead of ambient randomness/time?",
        "16. Have false-positive assumptions been double-checked against actual code paths?",
        "17. Are invariants preserved across all callers of modified functions?",
        "18. Is return value and exit code semantics consistent across CLI entrypoints?",
        "19. Were temporary files and child processes cleaned up deterministically?",
        "20. Is the final summary accurate and grounded in executed verification output?",
        "21. Have all type annotations and return signatures been kept accurate?",
        "22. Are public APIs backwards-compatible unless breaking changes were requested?",
        "23. Are magic constants extracted into self-explanatory module constants?",
        "24. Are exception types specific rather than generic catch-alls?",
        "25. Has `git diff` been inspected line by line prior to completion?",
        "26. Are file encodings explicitly UTF-8 across cross-platform file I/O?",
        "27. Are command invocations free of unsafe shell interpolation?",
        "28. Have performance characteristics (`O(n)` vs `O(n^2)`) been preserved or improved?",
        "29. Are module boundaries clean with zero upward layer violations?",
        "30. Ready for deterministic evaluation grading.",
        "31. Confirm zero untracked temporary artifacts remain in the working directory.",
        "32. Confirm all assertions test observable behavior rather than private internals.",
        "33. Confirm edge-case inputs cannot trigger unhandled panics or crashes.",
        "34. Confirm documentation links resolve cleanly relative to repository root.",
        "35. End of auto-generated `/init` repository instructions.",
    ]

    needed = max(1, INIT_AUTO_TARGET_LINES - len(lines))
    lines.extend(checklist_pool[:needed])
    while len(lines) < INIT_AUTO_TARGET_LINES:
        lines.append(f"- Additional `/init` verification reminder #{len(lines) + 1}.")
    return "\n".join(lines[:INIT_AUTO_TARGET_LINES]) + "\n"


def _build_eval_vars(task: dict[str, Any], kit_root: Path) -> dict[str, Any]:
    packs = list(task.get("packs", []))
    domains = list(task.get("domains", []))
    primary_pack = packs[0] if packs else "python"
    defaults = dict(STACK_COMMAND_DEFAULTS.get(primary_pack, STACK_COMMAND_DEFAULTS["python"]))

    placeholders: dict[str, str] = {
        "PROJECT_NAME": f"Eval {task['id']}",
        "PROJECT_SUMMARY": str(task.get("title", "Empirical evaluation target repository.")),
        "TECH_STACK": defaults["TECH_STACK"],
        "CMD_INSTALL": defaults["CMD_INSTALL"],
        "CMD_DEV": defaults["CMD_DEV"],
        "CMD_TEST_SINGLE": defaults["CMD_TEST_SINGLE"],
        "CMD_TEST_AFFECTED": defaults["CMD_TEST_AFFECTED"],
        "CMD_TEST": defaults["CMD_TEST"],
        "CMD_LINT": defaults["CMD_LINT"],
        "CMD_TYPECHECK": defaults["CMD_TYPECHECK"],
        "CMD_BUILD": defaults["CMD_BUILD"],
        "CANONICAL_EXAMPLE_ROWS": "| Core Module | `src/` |",
        "LEGACY_QUARANTINE": "None",
        "KNOWN_LANDMINES": f"- Verify pass criteria: {task.get('verification', {}).get('passCriteria', 'all checks green')}",
        "ARCHITECTURE_OVERVIEW": str(task.get("setupSpec", {}).get("repoArchetype", "Modular service codebase.")),
        "KEY_INVARIANTS": "- Preserve deterministic behavior and pass all verification gates.",
    }

    manifest_path = kit_root / "manifest.json"
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for key in manifest.get("placeholders", {}):
            placeholders.setdefault(key, f"Configured {key.lower().replace('_', ' ')}")

    return {
        "packs": packs,
        "domains": domains,
        "shims": ["claude"],
        "placeholders": placeholders,
    }


def _configure_arm_worktree(wt_dir: Path, trial_tmp: Path, arm: str, task: dict[str, Any], kit_root: Path) -> None:
    if arm == "bare":
        return
    if arm == "init-auto":
        (wt_dir / "AGENTS.md").write_text(_render_init_auto_agents_md(wt_dir, task), encoding="utf-8")
        return
    if arm == "interlinked":
        assembler = kit_root / "interlinked.py"
        if not assembler.is_file():
            raise SystemExit(f"Error: interlinked.py not found under --kit-root: {kit_root}")
        vars_path = trial_tmp / "vars.json"
        vars_path.write_text(json.dumps(_build_eval_vars(task, kit_root), indent=2), encoding="utf-8")
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env.setdefault("PYTHONIOENCODING", "utf-8")
        res = subprocess.run(
            [
                sys.executable,
                str(assembler),
                "apply",
                "--vars",
                str(vars_path),
                "--target",
                str(wt_dir),
                "--force",
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=120,
            check=False,
        )
        if res.returncode != 0:
            raise SystemExit(
                f"Error: interlinked.py apply failed for task '{task['id']}' (exit {res.returncode}):\n"
                f"{res.stdout}\n{res.stderr}"
            )
        return
    raise SystemExit(f"Error: unsupported arm '{arm}'")


def _extract_trial_metrics(
    stdout: str,
    stderr: str,
    prompt_text: str,
    wt_dir: Path,
    metrics_file: Path,
) -> dict[str, Any]:
    parsed: dict[str, Any] = {}
    if metrics_file.is_file():
        try:
            loaded = json.loads(metrics_file.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                parsed.update(loaded)
        except (OSError, json.JSONDecodeError):
            pass

    for raw_line in stdout.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith(METRICS_PREFIX):
            payload_str = stripped[len(METRICS_PREFIX) :].strip()
            try:
                loaded = json.loads(payload_str)
                if isinstance(loaded, dict):
                    parsed.update(loaded)
            except json.JSONDecodeError:
                continue

    agents_bytes = len((wt_dir / "AGENTS.md").read_bytes()) if (wt_dir / "AGENTS.md").is_file() else 0
    est_bytes = (
        len(prompt_text.encode("utf-8"))
        + agents_bytes
        + len(stdout.encode("utf-8"))
        + len(stderr.encode("utf-8"))
    )
    est_tokens = max(1, math.ceil(est_bytes / 4))

    def opt_int(key: str, default: int | None = None) -> int | None:
        val = parsed.get(key)
        return default if val is None else int(val)

    def opt_float(key: str) -> float | None:
        val = parsed.get(key)
        return None if val is None else float(val)

    tokens_raw = parsed.get("tokens")
    tokens_val = est_tokens if tokens_raw is None else int(round(float(tokens_raw)))

    def opt_bool(key: str) -> bool | None:
        val = parsed.get(key)
        return None if val is None else bool(val)

    cost_val = opt_float("cost_usd")
    if cost_val is None:
        cost_val = opt_float("cost")
    tool_fail_val = opt_int("tool_failures")
    if tool_fail_val is None:
        tool_fail_val = opt_int("failed_tool_calls")
    repro_val = opt_bool("reproducible_artifact")
    if repro_val is None:
        repro_val = opt_bool("reproducible")

    out_metrics: dict[str, Any] = {
        "tokens": tokens_val,
        "tool_calls": opt_int("tool_calls", default=1),
        "mutation_kill_rate": opt_float("mutation_kill_rate"),
        "true_positives": opt_int("true_positives"),
        "false_positives": opt_int("false_positives"),
        "false_negatives": opt_int("false_negatives"),
    }
    if cost_val is not None:
        out_metrics["cost_usd"] = cost_val
    turns_val = opt_int("turns")
    if turns_val is not None:
        out_metrics["turns"] = turns_val
    if tool_fail_val is not None:
        out_metrics["tool_failures"] = tool_fail_val
    if repro_val is not None:
        out_metrics["reproducible_artifact"] = repro_val
    skills_used = parsed.get("skillsUsed")
    if skills_used is None:
        skills_used = parsed.get("skills_used")
    if isinstance(skills_used, list):
        out_metrics["skillsUsed"] = [str(s) for s in skills_used if isinstance(s, str)]
    return out_metrics


def cmd_execute(
    tasks_path: Path,
    agent_cmd: str,
    verify_cmd: str | None,
    repo_arg: str | None,
    base_ref: str,
    arms_csv: str,
    task_filter: list[str] | None,
    trials: int,
    timeout: int,
    kit_root: Path,
    fmt: str,
    out_path: str | None,
) -> int:
    if trials < 1:
        print("[ERR] --trials must be >= 1", file=sys.stderr)
        return 1
    if timeout < 1:
        print("[ERR] --timeout must be >= 1", file=sys.stderr)
        return 1

    suite = _load_tasks(tasks_path)
    errors = validate_suite(suite)
    if errors:
        for e in errors:
            print(f"[ERR] {e}", file=sys.stderr)
        return 1

    try:
        agent_tokens_tpl = _split_cmd_template(agent_cmd)
        verify_tokens_tpl = _split_cmd_template(verify_cmd) if verify_cmd else None
    except ValueError as exc:
        print(f"[ERR] {exc}", file=sys.stderr)
        return 1

    selected_tasks = _filter_tasks(suite, task_filter)
    selected_arms = _parse_arms_csv(arms_csv, suite["arms"])
    kit_root = kit_root.resolve()

    synth_tmp: tempfile.TemporaryDirectory[str] | None = None
    try:
        shared_repo: Path | None = None
        if repo_arg:
            shared_repo = Path(repo_arg).resolve()
            if not shared_repo.is_dir():
                print(f"[ERR] --repo directory not found: {shared_repo}", file=sys.stderr)
                return 1
            rev_chk = _run_git(shared_repo, "rev-parse", "--verify", f"{base_ref}^{{commit}}")
            if rev_chk.returncode != 0:
                print(
                    f"[ERR] Invalid git repository or --base-ref '{base_ref}' in {shared_repo}: {rev_chk.stderr.strip()}",
                    file=sys.stderr,
                )
                return 1

        runs: list[dict[str, Any]] = []
        for task in selected_tasks:
            tid = task["id"]
            prompt_text = str(task["prompt"])
            task_tmp: tempfile.TemporaryDirectory[str] | None = None
            if shared_repo is not None:
                repo_dir = shared_repo
                task_base = base_ref
            else:
                task_tmp = tempfile.TemporaryDirectory(prefix=f"interlinked-eval-{tid}-")
                repo_dir = _create_task_fixture(Path(task_tmp.name), tid)
                task_base = "HEAD"
            missing = [rel for rel in FIXTURE_REQUIRED_FILES.get(tid, ()) if not (repo_dir / rel).is_file()]
            if missing and shared_repo is None:
                print(f"[ERR] fixture '{tid}' missing required files: {', '.join(missing)}", file=sys.stderr)
                return 1
            for arm in selected_arms:
                for trial in range(1, trials + 1):
                    trial_tmp = Path(tempfile.mkdtemp(prefix=f"il-eval-{tid}-{arm}-t{trial}-")).resolve()
                    wt_dir = trial_tmp / "worktree"
                    prompt_file = trial_tmp / "prompt.txt"
                    metrics_file = trial_tmp / f"metrics-{trial}.json"
                    try:
                        add_res = _run_git(repo_dir, "worktree", "add", "--detach", str(wt_dir), task_base)
                        if add_res.returncode != 0:
                            print(
                                f"[ERR] git worktree add failed for {tid}/{arm}/t{trial}: {add_res.stderr.strip()}",
                                file=sys.stderr,
                            )
                            return 1

                        _configure_arm_worktree(wt_dir, trial_tmp, arm, task, kit_root)
                        prompt_file.write_text(prompt_text, encoding="utf-8")

                        placeholders = {
                            "prompt_file": str(prompt_file),
                            "worktree": str(wt_dir),
                            "task_id": tid,
                            "arm": arm,
                            "trial": str(trial),
                            "metrics_file": str(metrics_file),
                        }
                        agent_argv = _substitute_cmd_tokens(agent_tokens_tpl, placeholders)

                        trial_env = os.environ.copy()
                        trial_env.update(
                            {
                                "INTERLINKED_EVAL_PROMPT_FILE": str(prompt_file),
                                "INTERLINKED_EVAL_TASK_ID": tid,
                                "INTERLINKED_EVAL_ARM": arm,
                                "INTERLINKED_EVAL_WORKTREE": str(wt_dir),
                                "INTERLINKED_EVAL_TRIAL": str(trial),
                                "INTERLINKED_EVAL_METRICS_FILE": str(metrics_file),
                                "PYTHONDONTWRITEBYTECODE": "1",
                            }
                        )
                        trial_env.setdefault("PYTHONIOENCODING", "utf-8")

                        t0 = time.monotonic()
                        timed_out = False
                        try:
                            proc = subprocess.run(
                                agent_argv,
                                cwd=str(wt_dir),
                                env=trial_env,
                                capture_output=True,
                                text=True,
                                encoding="utf-8",
                                errors="replace",
                                timeout=timeout,
                                check=False,
                            )
                            agent_rc = int(proc.returncode)
                            stdout = proc.stdout or ""
                            stderr = proc.stderr or ""
                        except subprocess.TimeoutExpired as exc:
                            timed_out = True
                            agent_rc = 124
                            raw_out = exc.stdout or ""
                            raw_err = exc.stderr or ""
                            stdout = raw_out.decode("utf-8", errors="replace") if isinstance(raw_out, bytes) else raw_out
                            stderr = raw_err.decode("utf-8", errors="replace") if isinstance(raw_err, bytes) else raw_err
                        duration_sec = round(time.monotonic() - t0, 3)

                        metrics = _extract_trial_metrics(stdout, stderr, prompt_text, wt_dir, metrics_file)

                        if timed_out:
                            solved = False
                        elif verify_tokens_tpl is not None:
                            verify_argv = _substitute_cmd_tokens(verify_tokens_tpl, placeholders)
                            try:
                                vproc = subprocess.run(
                                    verify_argv,
                                    cwd=str(wt_dir),
                                    env=trial_env,
                                    capture_output=True,
                                    text=True,
                                    encoding="utf-8",
                                    errors="replace",
                                    timeout=timeout,
                                    check=False,
                                )
                                solved = vproc.returncode == 0
                            except subprocess.TimeoutExpired:
                                solved = False
                        else:
                            solved = agent_rc == 0

                        runs.append(
                            {
                                "run_id": f"{tid}__{arm}__t{trial}",
                                "task_id": tid,
                                "arm": arm,
                                "trial": trial,
                                "solved": solved,
                                "returncode": agent_rc,
                                "timed_out": timed_out,
                                "duration_sec": duration_sec,
                                **metrics,
                            }
                        )
                    finally:
                        if wt_dir.exists():
                            _run_git(repo_dir, "worktree", "remove", "--force", str(wt_dir))
                        if trial_tmp.exists():
                            shutil.rmtree(trial_tmp, onerror=_rmtree_readonly)
                        _run_git(repo_dir, "worktree", "prune")
            if task_tmp is not None:
                task_tmp.cleanup()

        if out_path:
            out_p = Path(out_path)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            payload = {"suite": suite["suite"], "runs": runs}
            with out_p.open("wb") as fh:
                fh.write((json.dumps(payload, indent=2) + "\n").encode("utf-8"))

        print(_render_score_report(suite, runs, fmt))
        return 0
    finally:
        if synth_tmp is not None:
            shutil.rmtree(synth_tmp.name, onerror=_rmtree_readonly)


def _resolve_tasks_and_filter(tasks_arg: str | None, tasks_file_arg: str) -> tuple[Path, list[str] | None]:
    default_file = Path(tasks_file_arg)
    if tasks_arg is None:
        return default_file, None
    cand = Path(tasks_arg)
    if cand.is_file() or tasks_arg.endswith(".json") or ("/" in tasks_arg or "\\" in tasks_arg):
        return cand, None
    filter_ids = [t.strip() for t in tasks_arg.split(",") if t.strip()]
    return default_file, filter_ids


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="run_eval", description="Empirical 3-arm evaluation harness for interlinked")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--validate", action="store_true", help="Validate tasks.json schema and print task matrix")
    group.add_argument("--check-fixtures", action="store_true", help="Generate each task fixture and verify required files")
    group.add_argument("--export-matrix", action="store_true", help="Export 3-arm x N-task run plan")
    group.add_argument("--score", metavar="RESULTS_JSON", help="Compute arm-by-arm metrics from recorded results.json")
    group.add_argument(
        "--execute",
        action="store_true",
        help="Run automated 3-arm evaluation trials in isolated temporary git worktrees",
    )

    parser.add_argument(
        "--tasks",
        default=None,
        help="Comma-separated task IDs filter for --execute/--export-matrix (or path to tasks.json)",
    )
    parser.add_argument("--tasks-file", default=str(DEFAULT_TASKS), help="Path to tasks.json suite definition")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown", help="Output format")
    parser.add_argument("--trials", type=int, default=3, help="Number of trials per (arm, task) cell")
    parser.add_argument("--out", help="Optional output file path for --export-matrix or --execute")

    parser.add_argument("--repo", help="Base git repository path to branch worktrees from (default: synthetic temp repo)")
    parser.add_argument("--base-ref", default="HEAD", help="Git ref/SHA to detach worktrees at (default: HEAD)")
    parser.add_argument("--agent-cmd", help="Agent command template executed inside each isolated worktree")
    parser.add_argument("--verify-cmd", help="Optional deterministic verification command executed inside each worktree")
    parser.add_argument(
        "--arms",
        default=",".join(VALID_ARMS),
        help="Comma-separated subset of bare,init-auto,interlinked (default: all 3)",
    )
    parser.add_argument("--timeout", type=int, default=300, help="Per-trial timeout in seconds (default: 300)")
    parser.add_argument("--kit-root", default=str(DEFAULT_KIT_ROOT), help="Path to interlinked repo root")
    ns = parser.parse_args(argv)

    tasks_path, task_filter = _resolve_tasks_and_filter(ns.tasks, ns.tasks_file)
    if ns.validate:
        return cmd_validate(tasks_path)
    if ns.check_fixtures:
        return cmd_check_fixtures(tasks_path)
    if ns.export_matrix:
        return cmd_export_matrix(tasks_path, ns.format, ns.trials, ns.out, task_filter=task_filter)
    if ns.execute:
        if not ns.agent_cmd:
            parser.error("--execute requires --agent-cmd")
        return cmd_execute(
            tasks_path=tasks_path,
            agent_cmd=ns.agent_cmd,
            verify_cmd=ns.verify_cmd,
            repo_arg=ns.repo,
            base_ref=ns.base_ref,
            arms_csv=ns.arms,
            task_filter=task_filter,
            trials=ns.trials,
            timeout=ns.timeout,
            kit_root=Path(ns.kit_root),
            fmt=ns.format,
            out_path=ns.out,
        )
    return cmd_score(Path(ns.score), tasks_path, ns.format)


if __name__ == "__main__":
    sys.exit(main())
