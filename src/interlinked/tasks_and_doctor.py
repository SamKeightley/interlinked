"""Dependency-aware task DAG tracker and unified 0-100 harness doctor dashboard."""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
from pathlib import Path
from typing import Any

from .core import (
    TASKS_REL,
    _dedup,
    _detect_newline,
    _git,
    _is_task_lease_stale,
    _posix,
    _write_text,
)
from .apply_and_verify import _evaluate_check, _evaluate_verify
from .upgrade_and_budget import _evaluate_budget, _evaluate_check_update, _load_posture
from .guard_and_hooks_install import _evaluate_guard, _globs_overlap
from .run_and_scan import _evaluate_scan_skills


# ---------------------------------------------------------------------------
# 4. Dependency-Aware Task DAG (tasks)
# ---------------------------------------------------------------------------

VALID_TASK_STATUSES = ("open", "in_progress", "done", "blocked")






def _tasks_path(target: Path, file_arg: str | None) -> Path:
    rel_or_abs = Path(file_arg) if file_arg else Path(TASKS_REL)
    return rel_or_abs.resolve() if rel_or_abs.is_absolute() else (target.resolve() / rel_or_abs).resolve()


def _load_tasks_doc(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"schemaVersion": "1.0.0", "tasks": []}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("tasks"), list):
        raise ValueError(f"Invalid task DAG schema in {path}")
    return data


def _save_tasks_doc(path: Path, doc: dict[str, Any], target: Path) -> None:
    _write_text(path, json.dumps(doc, indent=2) + "\n", _detect_newline(target), dry_run=False)


def _find_task_cycles(tasks: list[dict[str, Any]]) -> list[list[str]]:
    adj: dict[str, list[str]] = {
        str(t["id"]): [str(d) for d in t.get("depends", [])] for t in tasks if isinstance(t, dict) and "id" in t
    }
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    stack: list[str] = []
    cycles: list[list[str]] = []
    seen_cycles: set[tuple[str, ...]] = set()

    def dfs(u: str) -> None:
        state[u] = 1
        stack.append(u)
        for v in adj.get(u, []):
            if v not in adj:
                continue
            st = state.get(v, 0)
            if st == 1:
                idx = stack.index(v)
                cyc = stack[idx:] + [v]
                sig = tuple(sorted(set(cyc)))
                if sig not in seen_cycles:
                    seen_cycles.add(sig)
                    cycles.append(cyc)
            elif st == 0:
                dfs(v)
        stack.pop()
        state[u] = 2

    for nid in sorted(adj):
        if state.get(nid, 0) == 0:
            dfs(nid)
    return cycles


def _next_task_id(tasks: list[dict[str, Any]]) -> str:
    existing = {str(t.get("id", "")) for t in tasks}
    max_num = 0
    for tid in existing:
        m = re.fullmatch(r"T-(\d+)", tid)
        if m:
            max_num = max(max_num, int(m.group(1)))
    cand_num = max_num + 1
    while f"T-{cand_num}" in existing:
        cand_num += 1
    return f"T-{cand_num}"


def _task_sort_key(task: dict[str, Any]) -> tuple[int, str]:
    try:
        prio = int(task.get("priority", 2))
    except (TypeError, ValueError):
        prio = 2
    return (prio, str(task.get("id", "")))


def _render_task_tree(tasks: list[dict[str, Any]]) -> str:
    if not tasks:
        return "(no tasks)"
    by_id = {str(t["id"]): t for t in tasks}
    children: dict[str, list[str]] = {tid: [] for tid in by_id}
    roots: list[str] = []
    for t in sorted(tasks, key=_task_sort_key):
        tid = str(t["id"])
        deps = [d for d in t.get("depends", []) if d in by_id]
        if not deps:
            roots.append(tid)
        else:
            for d in deps:
                children[d].append(tid)

    lines: list[str] = []
    visited_global: set[str] = set()

    def walk(tid: str, prefix: str, is_last: bool, is_root: bool, path_set: set[str]) -> None:
        t = by_id[tid]
        status = t.get("status", "open")
        prio = t.get("priority", 2)
        owner = f" @{t['owner']}" if t.get("owner") else ""
        branch = "" if is_root else ("`-- " if is_last else "|-- ")
        cyc_note = " [CYCLE]" if tid in path_set else ""
        lines.append(f"{prefix}{branch}[{status}] {tid} (P{prio}){owner}: {t.get('title', '')}{cyc_note}")
        if tid in path_set:
            return
        visited_global.add(tid)
        next_prefix = "" if is_root else (prefix + ("    " if is_last else "|   "))
        kids = sorted(children.get(tid, []), key=lambda k: _task_sort_key(by_id[k]))
        for idx, kid in enumerate(kids):
            walk(kid, next_prefix, idx == len(kids) - 1, False, path_set | {tid})

    for idx, r in enumerate(roots):
        walk(r, "", idx == len(roots) - 1, True, set())
    # Render any cyclic/disconnected tasks not reachable from roots
    for tid in sorted(set(by_id) - visited_global, key=lambda k: _task_sort_key(by_id[k])):
        walk(tid, "", True, True, set())
    return "\n".join(lines)


def _evaluate_tasks_read(
    target: Path,
    file_arg: str | None = None,
    status_filter: str | None = None,
) -> dict[str, Any]:
    target = target.resolve()
    tpath = _tasks_path(target, file_arg)
    try:
        doc = _load_tasks_doc(tpath)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {"ok": False, "target": str(target), "file": str(tpath), "error": str(exc)}

    tasks = list(doc.get("tasks", []))
    annotated_tasks: list[dict[str, Any]] = []
    stale_leases: list[dict[str, Any]] = []
    for t in tasks:
        if not isinstance(t, dict):
            continue
        t_copy = dict(t)
        if _is_task_lease_stale(t_copy):
            t_copy["staleLease"] = True
            stale_leases.append(
                {
                    "id": str(t_copy.get("id", "")),
                    "owner": t_copy.get("owner"),
                    "ownerPid": t_copy.get("ownerPid"),
                    "files": list(t_copy.get("files") or []),
                }
            )
        else:
            t_copy.pop("staleLease", None)
        annotated_tasks.append(t_copy)

    by_id = {str(t["id"]): t for t in annotated_tasks if "id" in t}
    cycles = _find_task_cycles(annotated_tasks)
    ready = sorted(
        [
            t
            for t in annotated_tasks
            if t.get("status") == "open"
            and all(d in by_id and by_id[d].get("status") == "done" for d in t.get("depends", []))
        ],
        key=_task_sort_key,
    )
    filtered = sorted(
        [t for t in annotated_tasks if not status_filter or t.get("status") == status_filter],
        key=_task_sort_key,
    )
    counts = {st: sum(1 for t in annotated_tasks if t.get("status") == st) for st in VALID_TASK_STATUSES}
    counts["total"] = len(annotated_tasks)
    counts["ready"] = len(ready)
    counts["stale"] = len(stale_leases)
    return {
        "ok": not cycles,
        "target": str(target),
        "file": str(tpath),
        "exists": tpath.is_file(),
        "counts": counts,
        "cycles": cycles,
        "staleLeases": stale_leases,
        "ready": ready,
        "tasks": filtered,
        "tree": _render_task_tree(annotated_tasks),
    }


def _tasks_emit(
    payload: dict[str, Any],
    text_lines: list[str],
    as_json: bool,
    exit_code: int = 0,
) -> int:
    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        for ln in text_lines:
            print(ln)
    return exit_code


def _tasks_cmd_init(target: Path, tpath: Path, as_json: bool) -> int:
    created = False
    if not tpath.is_file():
        _save_tasks_doc(tpath, {"schemaVersion": "1.0.0", "tasks": []}, target)
        created = True
    return _tasks_emit(
        {"ok": True, "action": "init", "file": str(tpath), "created": created},
        [f"interlinked tasks init: {'created' if created else 'exists'} {tpath}"],
        as_json,
    )


def _tasks_cmd_add(
    args: argparse.Namespace,
    target: Path,
    tpath: Path,
    utc_now: str,
    as_json: bool,
) -> int:
    try:
        doc = _load_tasks_doc(tpath)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return _tasks_emit({"ok": False, "error": str(exc)}, [f"[ERR] {exc}"], as_json, 1)
    tasks = list(doc["tasks"])
    by_id = {str(t["id"]): t for t in tasks}
    tid = (args.id or "").strip() or _next_task_id(tasks)
    if tid in by_id:
        msg = f"Task ID already exists: {tid}"
        return _tasks_emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], as_json, 1)

    depends = _dedup([d.strip() for d in (args.depends or "").split(",") if d.strip()])
    if tid in depends:
        msg = f"Self-dependency is not allowed: {tid}"
        return _tasks_emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], as_json, 1)
    missing_deps = [d for d in depends if d not in by_id]
    if missing_deps:
        msg = f"Unknown dependency ID(s): {', '.join(missing_deps)}"
        return _tasks_emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], as_json, 1)

    new_task: dict[str, Any] = {
        "id": tid,
        "title": args.title,
        "status": "open",
        "priority": int(args.priority),
        "depends": depends,
        "spec": args.spec,
        "owner": None,
        "evidence": None,
        "blockReason": None,
        "createdAt": utc_now,
        "updatedAt": utc_now,
        "completedAt": None,
    }
    candidate_tasks = tasks + [new_task]
    cycles = _find_task_cycles(candidate_tasks)
    if cycles:
        msg = f"Dependency cycle detected: {' -> '.join(cycles[0])}"
        return _tasks_emit({"ok": False, "error": msg, "cycles": cycles}, [f"[ERR] {msg}"], as_json, 1)

    doc["tasks"] = candidate_tasks
    _save_tasks_doc(tpath, doc, target)
    return _tasks_emit(
        {"ok": True, "action": "add", "task": new_task, "file": str(tpath)},
        [f"[ADD] {tid} (P{new_task['priority']}): {new_task['title']}"],
        as_json,
    )


def _tasks_cmd_ready(target: Path, file_arg: str, as_json: bool) -> int:
    payload = _evaluate_tasks_read(target, file_arg=file_arg)
    if not payload.get("ok", False) and "error" in payload:
        return _tasks_emit(payload, [f"[ERR] {payload['error']}"], as_json, 1)
    lines = [
        f"[READY] {t['id']} (P{t['priority']}): {t['title']}" for t in payload["ready"]
    ]
    for st in payload.get("staleLeases", []):
        lines.append(
            f"[STALE] {st['id']} (owner={st.get('owner')}, dead pid={st.get('ownerPid')}): "
            "orphaned lease reclaimable via tasks claim"
        )
    for cyc in payload["cycles"]:
        lines.append(f"[CYCLE] {' -> '.join(cyc)}")
    lines.append(
        f"interlinked tasks ready: {len(payload['ready'])} ready, "
        f"{len(payload.get('staleLeases', []))} stale, {len(payload['cycles'])} cycle(s)"
    )
    return _tasks_emit(payload, lines, as_json, 0 if not payload["cycles"] else 1)


def _tasks_claim_find_overlap(
    target: Path,
    claim_files: list[str],
    other_files: list[str],
) -> tuple[str, str] | None:
    for g1 in claim_files:
        for g2 in other_files:
            if _globs_overlap(target, g1, g2):
                return (g1, g2)
    return None


def _tasks_claim_resolve_leases(
    doc: dict[str, Any],
    task: dict[str, Any],
    target: Path,
    owner: str,
    claim_files: list[str],
    force: bool,
    utc_now: str,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    reclaimed_leases: list[dict[str, Any]] = []
    if _is_task_lease_stale(task):
        reclaimed_leases.append(
            {
                "taskId": str(task["id"]),
                "previousOwner": task.get("owner"),
                "deadPid": task.get("ownerPid"),
                "releasedFiles": list(task.get("files") or []),
            }
        )

    if not claim_files or force:
        return reclaimed_leases, None

    for other in doc["tasks"]:
        if not isinstance(other, dict):
            continue
        oid = str(other.get("id", ""))
        if oid == str(task["id"]) or other.get("status") != "in_progress":
            continue
        other_files = [_posix(str(g).strip()) for g in (other.get("files") or []) if str(g).strip()]
        if not other_files:
            continue
        overlap_hit = _tasks_claim_find_overlap(target, claim_files, other_files)
        if overlap_hit is None:
            continue
        if _is_task_lease_stale(other):
            o_owner = other.get("owner") or "unknown"
            dead_pid = other.get("ownerPid")
            other["files"] = []
            other["staleLease"] = True
            other["leaseReleasedReason"] = (
                f"Orphaned ownerPid={dead_pid} (owner='{o_owner}') is not alive; "
                f"lease reclaimed by {task['id']} (owner='{owner}')"
            )
            other["updatedAt"] = utc_now
            reclaimed_leases.append(
                {
                    "taskId": oid,
                    "previousOwner": o_owner,
                    "deadPid": dead_pid,
                    "releasedFiles": other_files,
                }
            )
        else:
            g1, g2 = overlap_hit
            o_owner = other.get("owner") or "unknown"
            msg = (
                f"File lease collision claiming {task['id']}: glob '{g1}' overlaps active "
                f"in_progress task {oid} (owner='{o_owner}', glob='{g2}')"
            )
            return reclaimed_leases, {
                "ok": False,
                "error": msg,
                "conflict": {
                    "taskId": oid,
                    "owner": o_owner,
                    "requestedGlob": g1,
                    "existingGlob": g2,
                },
            }
    return reclaimed_leases, None


def _tasks_cmd_claim(
    args: argparse.Namespace,
    target: Path,
    tpath: Path,
    utc_now: str,
    as_json: bool,
) -> int:
    try:
        doc = _load_tasks_doc(tpath)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return _tasks_emit({"ok": False, "error": str(exc)}, [f"[ERR] {exc}"], as_json, 1)
    by_id = {str(t["id"]): t for t in doc["tasks"]}
    task = by_id.get(args.id)
    if task is None:
        msg = f"Task not found: {args.id}"
        return _tasks_emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], as_json, 1)
    unmet = [d for d in task.get("depends", []) if d not in by_id or by_id[d].get("status") != "done"]
    if unmet and not args.force:
        msg = f"Task {args.id} has unmet dependencies: {', '.join(unmet)}"
        return _tasks_emit({"ok": False, "error": msg, "unmetDependencies": unmet}, [f"[ERR] {msg}"], as_json, 1)

    raw_owner_pid = getattr(args, "owner_pid", None)
    max_pid = 0xFFFFFFFF if os.name == "nt" else 0x7FFFFFFF
    if raw_owner_pid is not None and (raw_owner_pid <= 0 or raw_owner_pid > max_pid):
        msg = f"--owner-pid must be between 1 and {max_pid}, got {raw_owner_pid}"
        return _tasks_emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], as_json, 1)

    raw_claim_files = getattr(args, "files", None)
    if raw_claim_files is not None:
        claim_files = _dedup([_posix(f.strip()) for f in raw_claim_files.split(",") if f.strip()])
    else:
        claim_files = [_posix(str(f).strip()) for f in (task.get("files") or []) if str(f).strip()]

    reclaimed_leases, conflict_err = _tasks_claim_resolve_leases(
        doc, task, target, args.owner, claim_files, bool(args.force), utc_now
    )
    if conflict_err is not None:
        return _tasks_emit(conflict_err, [f"[ERR] {conflict_err['error']}"], as_json, 1)

    task["status"] = "in_progress"
    task["owner"] = args.owner
    if raw_owner_pid is not None:
        task["ownerPid"] = int(raw_owner_pid)
    else:
        task.pop("ownerPid", None)
    task.pop("staleLease", None)
    task.pop("leaseReleasedReason", None)
    if raw_claim_files is not None or "files" in task:
        task["files"] = claim_files
    task["updatedAt"] = utc_now
    _save_tasks_doc(tpath, doc, target)
    lease_note = f", files={','.join(claim_files)}" if claim_files else ""
    pid_note = f", pid={task['ownerPid']}" if task.get("ownerPid") is not None else ""
    out_lines = [
        f"[RECLAIM] Released stale lease from {rl['taskId']} (owner={rl['previousOwner']}, dead pid={rl['deadPid']})"
        for rl in reclaimed_leases
    ]
    out_lines.append(f"[CLAIM] {task['id']} -> in_progress (owner={task['owner']}{pid_note}{lease_note})")
    return _tasks_emit(
        {"ok": True, "action": "claim", "task": task, "reclaimedLeases": reclaimed_leases},
        out_lines,
        as_json,
    )


def _tasks_cmd_done(
    args: argparse.Namespace,
    target: Path,
    tpath: Path,
    utc_now: str,
    as_json: bool,
) -> int:
    try:
        doc = _load_tasks_doc(tpath)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return _tasks_emit({"ok": False, "error": str(exc)}, [f"[ERR] {exc}"], as_json, 1)
    by_id = {str(t["id"]): t for t in doc["tasks"]}
    task = by_id.get(args.id)
    if task is None:
        msg = f"Task not found: {args.id}"
        return _tasks_emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], as_json, 1)
    task["status"] = "done"
    task.pop("staleLease", None)
    task.pop("leaseReleasedReason", None)
    if args.evidence is not None:
        task["evidence"] = args.evidence
    task["completedAt"] = utc_now
    task["updatedAt"] = utc_now
    _save_tasks_doc(tpath, doc, target)
    return _tasks_emit(
        {"ok": True, "action": "done", "task": task},
        [f"[DONE] {task['id']}: {task['title']}"],
        as_json,
    )


def _tasks_cmd_block(
    args: argparse.Namespace,
    target: Path,
    tpath: Path,
    utc_now: str,
    as_json: bool,
) -> int:
    try:
        doc = _load_tasks_doc(tpath)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return _tasks_emit({"ok": False, "error": str(exc)}, [f"[ERR] {exc}"], as_json, 1)
    by_id = {str(t["id"]): t for t in doc["tasks"]}
    task = by_id.get(args.id)
    if task is None:
        msg = f"Task not found: {args.id}"
        return _tasks_emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], as_json, 1)
    task["status"] = "blocked"
    task["blockReason"] = args.reason
    task["updatedAt"] = utc_now
    _save_tasks_doc(tpath, doc, target)
    return _tasks_emit(
        {"ok": True, "action": "block", "task": task},
        [f"[BLOCK] {task['id']}: {task['blockReason']}"],
        as_json,
    )


def _tasks_cmd_list(
    args: argparse.Namespace,
    target: Path,
    file_arg: str,
    as_json: bool,
) -> int:
    payload = _evaluate_tasks_read(target, file_arg=file_arg, status_filter=getattr(args, "status", None))
    if not payload.get("ok", False) and "error" in payload:
        return _tasks_emit(payload, [f"[ERR] {payload['error']}"], as_json, 1)
    lines = [
        f"[{t['status']}] {t['id']} (P{t['priority']}): {t['title']}"
        + (f" (deps: {', '.join(t['depends'])})" if t.get("depends") else "")
        + (f" [STALE LEASE pid={t.get('ownerPid')}]" if t.get("staleLease") else "")
        for t in payload["tasks"]
    ]
    if not lines:
        lines.append("(no matching tasks)")
    return _tasks_emit(payload, lines, as_json, 0 if not payload["cycles"] else 1)


def _tasks_cmd_tree(target: Path, file_arg: str, as_json: bool) -> int:
    payload = _evaluate_tasks_read(target, file_arg=file_arg)
    if not payload.get("ok", False) and "error" in payload:
        return _tasks_emit(payload, [f"[ERR] {payload['error']}"], as_json, 1)
    return _tasks_emit(payload, [payload["tree"]], as_json, 0 if not payload["cycles"] else 1)


def cmd_tasks(args: argparse.Namespace) -> int:
    raw_target = getattr(args, "target", None)
    if not raw_target:
        raise SystemExit("Error: --target is required for 'tasks'")
    target = Path(raw_target).resolve()
    file_arg = getattr(args, "file", None) or TASKS_REL
    tpath = _tasks_path(target, file_arg)
    action = args.action
    as_json = bool(getattr(args, "json", False))
    utc_now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if action == "init":
        return _tasks_cmd_init(target, tpath, as_json)
    if action == "add":
        return _tasks_cmd_add(args, target, tpath, utc_now, as_json)
    if action == "ready":
        return _tasks_cmd_ready(target, file_arg, as_json)
    if action == "claim":
        return _tasks_cmd_claim(args, target, tpath, utc_now, as_json)
    if action == "done":
        return _tasks_cmd_done(args, target, tpath, utc_now, as_json)
    if action == "block":
        return _tasks_cmd_block(args, target, tpath, utc_now, as_json)
    if action == "list":
        return _tasks_cmd_list(args, target, file_arg, as_json)
    if action == "tree":
        return _tasks_cmd_tree(target, file_arg, as_json)
    raise SystemExit(f"Error: unknown tasks action '{action}'")


# ---------------------------------------------------------------------------
# 5. Unified Harness Health Dashboard (doctor)
# ---------------------------------------------------------------------------


def _doctor_catalog_issues(target: Path) -> list[str]:
    issues: list[str] = []
    agents = target / "AGENTS.md"
    index = target / ".agents" / "INDEX.md"
    skills_dir = target / ".agents" / "skills"
    if agents.is_file() and not index.is_file():
        issues.append("Missing .agents/INDEX.md catalog")
    skill_files = list(skills_dir.glob("*/SKILL.md")) if skills_dir.is_dir() else []
    if index.is_file() and not skill_files:
        issues.append("Catalog INDEX exists but no .agents/skills/*/SKILL.md files are installed")
    if agents.is_file():
        text = agents.read_text(encoding="utf-8", errors="ignore")
        if re.search(r"(?im)^\|\s*Single Test\s*\|\s*`interlinked (verify|doctor)`", text):
            issues.append("AGENTS.md uses harness commands as the project test suite")
        if "TBD — populate" in text and "TBD" not in text.split("Known Landmines", 1)[-1]:
            issues.append("AGENTS.md has TBD commands without a matching landmine")
    bootstrapped = (target / ".agents" / "interlinked.lock.json").is_file() or (
        target / ".agents" / "interlinked.toml"
    ).is_file()
    has_policy = (target / ".agents" / "autonomy.json").is_file() or (target / ".agents" / "interlinked.toml").is_file()
    if bootstrapped and not has_policy:
        issues.append("Bootstrapped catalog is missing autonomy.json or interlinked.toml")
    return issues


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _evaluate_doctor(
    target: Path,
    config_arg: str | None = None,
    check_update: bool = False,
    kit_root: Path | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    target = target.resolve()
    check_res = _evaluate_check(target)
    verify_res = _evaluate_verify(target, config_arg=config_arg)
    budget_res = _evaluate_budget(target)
    scan_res = _evaluate_scan_skills(target, kit_root=kit_root)

    # Extra config/regex errors from verify not already in check_res["errors"]
    check_err_set = set(check_res["errors"])
    verify_only_errors = [e for e in verify_res["errors"] if e not in check_err_set]

    # Run guard ONLY if inside git repo AND (has staged files OR posture is locked)
    posture = _load_posture(target)
    in_git = False
    has_staged = False
    chk = _git(target, "rev-parse", "--is-inside-work-tree")
    if chk and chk.returncode == 0:
        in_git = True
        diff_res = _git(target, "diff", "--cached", "--name-only", "--diff-filter=ACMR")
        if diff_res and diff_res.returncode == 0:
            has_staged = any(ln.strip() for ln in diff_res.stdout.splitlines())

    if in_git and (has_staged or posture == "locked"):
        guard_res = _evaluate_guard(target, staged=True)
        guard_res["skipped"] = False
    else:
        guard_res = {
            "ok": True,
            "target": str(target),
            "posture": posture,
            "scannedFiles": 0,
            "violations": [],
            "skipped": True,
            "reason": "not a git repository" if not in_git else "no staged changes",
        }

    update_res: dict[str, Any] | None = None
    if check_update:
        update_res = _evaluate_check_update(target, kit_root=kit_root)

    # Transparent 0-100 scoring model
    deductions: list[dict[str, Any]] = []
    score = 100

    n_check_err = len(check_res["errors"]) + len(verify_only_errors)
    if n_check_err:
        pts = 20 * n_check_err
        score -= pts
        deductions.append({"category": "check-errors", "count": n_check_err, "points": -pts})

    n_threats = len(scan_res["findings"])
    if n_threats:
        pts = 15 * n_threats
        score -= pts
        deductions.append({"category": "skill-security-threats", "count": n_threats, "points": -pts})

    n_fitness = len(verify_res["fitnessViolations"])
    if n_fitness:
        pts = 10 * n_fitness
        score -= pts
        deductions.append({"category": "fitness-violations", "count": n_fitness, "points": -pts})

    n_guard = len(guard_res["violations"])
    if n_guard:
        pts = 10 * n_guard
        score -= pts
        deductions.append({"category": "guard-violations", "count": n_guard, "points": -pts})

    n_warnings = len(budget_res["warnings"]) + len(check_res["warnings"])
    if n_warnings:
        pts = 5 * n_warnings
        score -= pts
        deductions.append({"category": "warnings", "count": n_warnings, "points": -pts})

    catalog_issues = _doctor_catalog_issues(target)
    if catalog_issues:
        pts = 10 * len(catalog_issues)
        score -= pts
        deductions.append({"category": "catalog-or-layout", "count": len(catalog_issues), "points": -pts})

    score = max(0, min(100, score))
    grade = _score_to_grade(score)

    remediations: list[dict[str, Any]] = []
    for f in scan_res["findings"]:
        remediations.append(
            {
                "priority": 1,
                "category": "security",
                "action": f"Remove {f['rule']} ({f['severity']}) in {f['file']}:{f['line']}: {f['message']}",
            }
        )
    for err in check_res["errors"] + verify_only_errors:
        remediations.append({"priority": 2, "category": "check", "action": err})
    for issue in catalog_issues:
        remediations.append({"priority": 2, "category": "catalog", "action": issue})
    for gv in guard_res["violations"]:
        remediations.append({"priority": 2, "category": "guard", "action": gv["message"]})
    for fv in verify_res["fitnessViolations"]:
        remediations.append({"priority": 3, "category": "fitness", "action": fv["message"]})
    for bw in budget_res["warnings"]:
        remediations.append({"priority": 4, "category": "budget", "action": bw})
    for cw in check_res["warnings"]:
        remediations.append({"priority": 4, "category": "hygiene", "action": cw})
    if update_res and update_res.get("updateAvailable"):
        remediations.append(
            {
                "priority": 5,
                "category": "update",
                "action": f"Upgrade interlinked {update_res.get('installedVersion')} -> {update_res.get('upstreamVersion')}",
            }
        )

    has_critical = bool(n_check_err or n_threats or n_fitness or n_guard or catalog_issues)
    ok = (not has_critical) and (not strict or score == 100)
    return {
        "ok": ok,
        "target": str(target),
        "score": score,
        "grade": grade,
        "strict": strict,
        "deductions": deductions,
        "remediations": remediations,
        "sensors": {
            "check": check_res,
            "verify": {
                "ok": verify_res["ok"],
                "config": verify_res["config"],
                "fitnessViolations": verify_res["fitnessViolations"],
                "scannedFiles": verify_res["stats"]["scannedFiles"],
            },
            "budget": budget_res,
            "scanSkills": scan_res,
            "guard": guard_res,
            "checkUpdate": update_res,
        },
    }


def cmd_doctor(args: argparse.Namespace) -> int:
    kit_root = Path(args.kit_root).resolve() if args.kit_root else None
    payload = _evaluate_doctor(
        Path(args.target),
        config_arg=args.config,
        check_update=args.check_update,
        kit_root=kit_root,
        strict=args.strict,
    )
    ok = bool(payload["ok"])
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"interlinked doctor {'PASS' if ok else 'FAIL'} — "
            f"Score: {payload['score']}/100 (Grade {payload['grade']})"
        )
        for rem in payload["remediations"]:
            print(f"  [P{rem['priority']}:{rem['category']}] {rem['action']}")
    return 0 if ok else 1
