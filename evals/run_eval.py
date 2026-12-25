#!/usr/bin/env python3
"""Zero-dependency empirical evaluation runner for interlinked (A/B/C harness)."""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path
from typing import Any

DEFAULT_TASKS = Path(__file__).resolve().parent / "tasks.json"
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
VALID_METRICS = {"solve_rate", "tokens", "tool_calls", "mutation_kill_rate", "precision", "recall", "f1"}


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
    for expected_arm in ("bare", "init-auto", "interlinked"):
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
        if task["category"] == "security-audit":
            gt = task.get("verification", {}).get("groundTruth", {})
            if not gt.get("truePositives") or not gt.get("falsePositiveTraps"):
                errors.append(f"Audit task '{tid}' must declare both truePositives and falsePositiveTraps")
    return errors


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


def cmd_validate(tasks_path: Path) -> int:
    data = _load_tasks(tasks_path)
    errors = validate_suite(data)
    if errors:
        for e in errors:
            print(f"[ERR] {e}", file=sys.stderr)
        return 1
    print(_format_task_matrix(data))
    print(f"\nVALID: {len(data['tasks'])} tasks, {len(data['arms'])} arms validated cleanly.")
    return 0


def cmd_export_matrix(tasks_path: Path, fmt: str, trials: int, out_path: str | None) -> int:
    data = _load_tasks(tasks_path)
    errors = validate_suite(data)
    if errors:
        for e in errors:
            print(f"[ERR] {e}", file=sys.stderr)
        return 1

    runs: list[dict[str, Any]] = []
    for task in data["tasks"]:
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
            f"- **Tasks:** {len(data['tasks'])}",
            f"- **Trials per Cell:** {trials}",
            f"- **Total Scheduled Runs:** {len(runs)}",
            "",
            "## Arm Setup",
            "",
        ]
        for arm in data["arms"]:
            lines.append(f"- **`{arm['id']}` ({arm['label']}):** {arm['setup']}")
        lines.extend(["", "## Scheduled Matrix (3 Arms x 8 Tasks)", ""])
        lines.append("| Task ID | Tier | bare | init-auto | interlinked | Primary Verification |")
        lines.append("| :--- | :---: | :---: | :---: | :---: | :--- |")
        for t in data["tasks"]:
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


def cmd_score(results_path: Path, tasks_path: Path, fmt: str) -> int:
    suite = _load_tasks(tasks_path)
    raw = json.loads(results_path.read_text(encoding="utf-8"))
    runs = raw["runs"] if isinstance(raw, dict) and "runs" in raw else raw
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
        # Normalize mutation kill rate if given as 0..1 ratio vs 0..100 pct
        muts_pct = [m * 100.0 if m <= 1.0 else m for m in muts]

        tp = sum(int(r.get("true_positives") or 0) for r in aruns if r.get("true_positives") is not None)
        fp = sum(int(r.get("false_positives") or 0) for r in aruns if r.get("false_positives") is not None)
        fn = sum(int(r.get("false_negatives") or 0) for r in aruns if r.get("false_negatives") is not None)
        has_audit = any(r.get("true_positives") is not None for r in aruns)
        prec = _pct(tp, tp + fp) if has_audit else None
        rec = _pct(tp, tp + fn) if has_audit else None
        f1 = round((2 * prec * rec) / (prec + rec), 1) if (prec is not None and rec is not None and (prec + rec) > 0) else (0.0 if has_audit else None)

        med_tokens = round(statistics.median(tokens), 1) if tokens else None
        total_tokens = sum(tokens)
        tok_per_solved = round(total_tokens / solved_cnt, 1) if (tokens and solved_cnt > 0) else None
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
        }

    base_init = summary.get("init-auto", {}).get("medianTokens")
    base_bare = summary.get("bare", {}).get("medianTokens")
    for arm, row in summary.items():
        mt = row["medianTokens"]
        row["tokenDeltaVsBarePct"] = round(((mt - base_bare) / base_bare) * 100.0, 1) if (mt and base_bare) else None
        row["tokenDeltaVsInitPct"] = round(((mt - base_init) / base_init) * 100.0, 1) if (mt and base_init) else None

    if fmt == "json":
        print(json.dumps({"suite": suite["suite"], "arms": summary}, indent=2))
        return 0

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
    print("\n".join(lines))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="run_eval", description="Empirical 3-arm evaluation harness for interlinked")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--validate", action="store_true", help="Validate tasks.json schema and print task matrix")
    group.add_argument("--export-matrix", action="store_true", help="Export 3-arm x N-task run plan")
    group.add_argument("--score", metavar="RESULTS_JSON", help="Compute arm-by-arm metrics from recorded results.json")

    parser.add_argument("--tasks", default=str(DEFAULT_TASKS), help="Path to tasks.json")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown", help="Output format")
    parser.add_argument("--trials", type=int, default=3, help="Number of trials per (arm, task) cell")
    parser.add_argument("--out", help="Optional output file path for --export-matrix")
    ns = parser.parse_args(argv)

    tasks_path = Path(ns.tasks)
    if ns.validate:
        return cmd_validate(tasks_path)
    if ns.export_matrix:
        return cmd_export_matrix(tasks_path, ns.format, ns.trials, ns.out)
    return cmd_score(Path(ns.score), tasks_path, ns.format)


if __name__ == "__main__":
    sys.exit(main())
