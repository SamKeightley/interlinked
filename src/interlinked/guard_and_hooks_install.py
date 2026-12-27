"""Deterministic guard gate, security posture, and 9-runtime native hook installer."""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shutil
import stat
import sys
from pathlib import Path
from typing import Any

from .core import (
    ALLOWED_ENV_SUFFIXES,
    BLOCKED_STAGED_NAMES,
    CODEX_HOOKS_REL,
    COPILOT_HOOKS_REL,
    CURSOR_HOOKS_REL,
    EMBED_CLI_REL,
    GEMINI_SETTINGS_REL,
    HOOKS_REL,
    HOOK_END,
    HOOK_RUNTIMES,
    HOOK_START,
    INDEX_REL,
    INSTALL_HOOK_AGENTS,
    LOCK_REL,
    OPENCODE_PLUGIN_REL,
    RECEIPT_REL,
    SKIP_WALK_DIRS,
    TASKS_REL,
    THIN_ROOT_SHIMS,
    VALID_POSTURES,
    WINDSURF_HOOKS_REL,
    _dedup,
    _detect_newline,
    _did_you_mean,
    _git,
    _glob_match,
    _guard_patterns,
    _is_task_lease_stale,
    _posix,
    _write_text,
)
from .apply_and_verify import _git_dir
from .upgrade_and_budget import (
    _load_posture,
    _read_stealth_entries,
    _redact_text,
    _scan_text_for_secrets,
)


def _is_blocked_staged_path(rel_posix: str, stealth_entries: list[str]) -> str | None:
    rel = _posix(rel_posix)
    name = Path(rel).name
    low = name.lower()
    if low in BLOCKED_STAGED_NAMES:
        return f"sensitive file '{rel}'"
    if low.startswith(".env.") and not any(low.endswith(suf) for suf in ALLOWED_ENV_SUFFIXES):
        return f"secret env file '{rel}'"
    if low.endswith((".pem", ".key", ".p12", ".pfx")):
        return f"private key material '{rel}'"
    if rel == ".agents/handoff.md":
        return "ephemeral handoff '.agents/handoff.md' must remain gitignored"
    if rel == RECEIPT_REL:
        return "ephemeral session receipt '.agents/.receipt.json' must remain gitignored"
    for entry in stealth_entries:
        e = _posix(entry)
        if e.endswith("/"):
            if rel.startswith(e):
                return f"stealth-excluded path '{rel}' (Mode 4)"
        elif rel == e or _glob_match(rel, e):
            return f"stealth-excluded path '{rel}' (Mode 4)"
    return None


def _is_constitution_path(rel_posix: str) -> bool:
    rel = _posix(rel_posix)
    return (
        rel == "AGENTS.md"
        or rel.endswith("/AGENTS.md")
        or rel == INDEX_REL
        or rel == EMBED_CLI_REL
        or rel.startswith(".agents/rules/")
        or rel.startswith(".agents/skills/")
    )


def _is_governance_companion_path(rel_posix: str) -> bool:
    rel = _posix(rel_posix)
    if _is_constitution_path(rel):
        return True
    if rel in THIN_ROOT_SHIMS or rel in (".gitignore", ".cursorignore", ".mcp.json", ".github/pull_request_template.md"):
        return True
    return rel.startswith(
        (
            ".agents/",
            "docs/",
            ".cursor/",
            ".claude/",
            ".opencode/",
            ".gemini/",
            ".codex/",
            ".windsurf/",
            ".github/hooks/",
            ".github/instructions/",
            ".github/prompts/",
        )
    )


def _has_glob_meta(pattern: str) -> bool:
    return any(ch in pattern for ch in ("*", "?", "["))


def _norm_lease_glob(target: Path, raw: str) -> str:
    s = _posix(raw.strip())
    if s.endswith("/"):
        return s + "**"
    if s and not _has_glob_meta(s) and (target / s).is_dir():
        return s + "/**"
    return s


def _lease_matches_file(rel_posix: str, pattern: str, target: Path | None = None) -> bool:
    rel = _posix(rel_posix)
    pat = _norm_lease_glob(target, pattern) if target is not None else _posix(pattern.strip())
    if pat.endswith("/"):
        pat = pat + "**"
    if not _has_glob_meta(pat):
        return rel == pat or rel.startswith(pat + "/")
    return _glob_match(rel, pat)


def _static_glob_prefix_parts(pattern: str) -> list[str]:
    parts: list[str] = []
    for seg in _posix(pattern).split("/"):
        if not seg or seg == ".":
            continue
        if _has_glob_meta(seg):
            break
        parts.append(seg)
    return parts


def _rigid_glob_extension(pattern: str) -> str | None:
    last = _posix(pattern).split("/")[-1]
    if "**" in last or "?" in last or "[" in last:
        return None
    if "*" not in last:
        suf = Path(last).suffix.lower()
        return suf or None
    after_star = last.rsplit("*", 1)[-1]
    if after_star.startswith(".") and len(after_star) > 1:
        return after_star.lower()
    return None


def _globs_overlap(target: Path, g1: str, g2: str) -> bool:
    p1 = _norm_lease_glob(target, g1)
    p2 = _norm_lease_glob(target, g2)
    if not p1 or not p2:
        return False
    if p1 == p2:
        return True

    m1, m2 = _has_glob_meta(p1), _has_glob_meta(p2)
    if not m1 and not m2:
        return p1 == p2 or p1.startswith(p2 + "/") or p2.startswith(p1 + "/")

    if not m1 and m2:
        if _glob_match(p1, p2):
            return True
        sp2 = "/".join(_static_glob_prefix_parts(p2))
        return bool(sp2 and (sp2 == p1 or sp2.startswith(p1 + "/")))

    if m1 and not m2:
        if _glob_match(p2, p1):
            return True
        sp1 = "/".join(_static_glob_prefix_parts(p1))
        return bool(sp1 and (sp1 == p2 or sp1.startswith(p2 + "/")))

    s1 = _static_glob_prefix_parts(p1)
    s2 = _static_glob_prefix_parts(p2)
    k = min(len(s1), len(s2))
    if s1[:k] != s2[:k]:
        return False

    if target.is_dir():
        count = 0
        for root, dirs, files in os.walk(target):
            dirs[:] = [d for d in dirs if d not in SKIP_WALK_DIRS]
            for fn in files:
                rel = _posix((Path(root) / fn).relative_to(target))
                if _glob_match(rel, p1) and _glob_match(rel, p2):
                    return True
                count += 1
                if count >= 5000:
                    break
            if count >= 5000:
                break

    ext1 = _rigid_glob_extension(p1)
    ext2 = _rigid_glob_extension(p2)
    if ext1 and ext2 and ext1 != ext2:
        return False

    deeper = "/".join(s1 if len(s1) >= len(s2) else s2)
    ext = ext1 or ext2 or ".py"
    probes = [
        f"{deeper}/probe{ext}" if deeper else f"probe{ext}",
        f"{deeper}/sub/probe{ext}" if deeper else f"sub/probe{ext}",
    ]
    if any(_glob_match(pr, p1) and _glob_match(pr, p2) for pr in probes):
        return True

    if "**" not in p1 and "**" not in p2:
        segs1 = p1.split("/")
        segs2 = p2.split("/")
        if len(segs1) != len(segs2):
            return False
        return all(
            fnmatch.fnmatchcase(a, b)
            or fnmatch.fnmatchcase(b, a)
            or (_has_glob_meta(a) and _has_glob_meta(b))
            for a, b in zip(segs1, segs2)
        )

    return True


def _is_migration_file(rel_posix: str) -> bool:
    rel = _posix(rel_posix)
    name = Path(rel).name
    if name in ("__init__.py", ".gitkeep", "README.md"):
        return False
    return any(
        _glob_match(rel, pat)
        for pat in (
            "migrations/*.sql",
            "**/migrations/*.sql",
            "**/migrations/**/*.sql",
            "db/migrate/*",
            "**/db/migrate/*",
            "**/alembic/versions/*.py",
            "**/prisma/migrations/**/*.sql",
        )
    )


def _parse_git_name_status_z(stdout: str) -> list[tuple[str, str, str | None]]:
    """Parse `git diff -z --name-status` into (status_code, primary_path, old_path_if_renamed)."""
    if not stdout:
        return []
    toks = stdout.split("\x00")
    if toks and toks[-1] == "":
        toks.pop()
    out: list[tuple[str, str, str | None]] = []
    i, n = 0, len(toks)
    while i < n:
        code = toks[i].strip()
        if not code:
            i += 1
            continue
        if code.startswith(("R", "C")) and i + 2 < n:
            old_p = _posix(toks[i + 1])
            new_p = _posix(toks[i + 2])
            out.append((code, new_p, old_p))
            i += 3
        elif i + 1 < n:
            out.append((code, _posix(toks[i + 1]), None))
            i += 2
        else:
            break
    return out


def _guard_check_branch_policy(target: Path, allow_main: bool) -> list[dict[str, Any]]:
    br = _git(target, "symbolic-ref", "--short", "HEAD")
    branch = br.stdout.strip() if (br and br.returncode == 0) else ""
    env_allow = os.environ.get("INTERLINKED_ALLOW_MAIN") == "1"
    if branch in ("main", "master") and not allow_main and not env_allow:
        return [
            {
                "kind": "protected-branch",
                "file": ".git/HEAD",
                "message": f"Direct commit on protected branch '{branch}' blocked (use a feature branch or --allow-main).",
            }
        ]
    return []


def _guard_check_staged_paths(target: Path) -> tuple[list[str], int, list[dict[str, Any]]]:
    stealth_entries = _read_stealth_entries(target)
    diff_res = _git(target, "diff", "--cached", "--name-only", "--diff-filter=ACMR")
    staged_files = (
        [_posix(ln.strip()) for ln in diff_res.stdout.splitlines() if ln.strip()]
        if (diff_res and diff_res.returncode == 0)
        else []
    )
    scanned = 0
    violations: list[dict[str, Any]] = []
    for rel in staged_files:
        scanned += 1
        reason = _is_blocked_staged_path(rel, stealth_entries)
        if reason:
            violations.append(
                {
                    "kind": "blocked-path",
                    "file": rel,
                    "message": f"Blocked staged file: {reason}",
                }
            )
        show_res = _git(target, "show", f":{rel}")
        if not show_res or show_res.returncode != 0:
            continue
        content = show_res.stdout
        if "\x00" in content[:8192]:
            continue
        for hit in _scan_text_for_secrets(content):
            violations.append(
                {
                    "kind": f"secret:{hit['kind']}",
                    "file": rel,
                    "line": hit["line"],
                    "message": f"Possible {hit['kind']} in staged {rel}:{hit['line']} ({hit['preview']})",
                }
            )
    return staged_files, scanned, violations


def _guard_check_migrations(target: Path, allow_migration_edit: bool) -> list[dict[str, Any]]:
    env_allow_mig = os.environ.get("INTERLINKED_ALLOW_MIGRATION_EDIT") == "1"
    if allow_migration_edit or env_allow_mig:
        return []
    ns_res = _git(target, "diff", "--cached", "-z", "--name-status")
    if not ns_res or ns_res.returncode != 0:
        return []
    violations: list[dict[str, Any]] = []
    for code, cur_rel, old_rel in _parse_git_name_status_z(ns_res.stdout):
        letter = code[0]
        mig_rel: str | None = None
        if letter in ("M", "D") and _is_migration_file(cur_rel):
            mig_rel = cur_rel
        elif letter == "R":
            if old_rel and _is_migration_file(old_rel):
                mig_rel = old_rel
            elif _is_migration_file(cur_rel):
                mig_rel = cur_rel
        if mig_rel is not None:
            violations.append(
                {
                    "kind": "immutable-migration-modified",
                    "file": mig_rel,
                    "status": code,
                    "message": (
                        f"Committed migration file '{mig_rel}' modified/deleted ({code}); "
                        "committed migrations must not be modified in-place—add a new forward migration "
                        "(or pass --allow-migration-edit)."
                    ),
                }
            )
    return violations


def _guard_check_constitution_mix(staged_files: list[str], allow_constitution_edit: bool) -> list[dict[str, Any]]:
    if allow_constitution_edit or not staged_files:
        return []
    const_staged = [f for f in staged_files if _is_constitution_path(f)]
    app_staged = [f for f in staged_files if not _is_governance_companion_path(f)]
    if not (const_staged and app_staged):
        return []
    return [
        {
            "kind": "constitution-mixed-edit",
            "file": const_staged[0],
            "message": (
                f"Constitution file(s) ({', '.join(const_staged)}) staged alongside application code "
                f"({app_staged[0]}); keep AGENTS.md/.agents/ edits in a separate approved commit "
                "(or pass --allow-constitution-edit)."
            ),
        }
    ]


def _guard_check_task_leases(
    target: Path,
    staged_files: list[str],
    eff_owner: str | None,
) -> list[dict[str, Any]]:
    if eff_owner is None or not staged_files or not (target / TASKS_REL).is_file():
        return []
    try:
        tasks_doc = json.loads((target / TASKS_REL).read_text(encoding="utf-8"))
        active_tasks = tasks_doc.get("tasks", []) if isinstance(tasks_doc, dict) else []
    except (OSError, json.JSONDecodeError):
        active_tasks = []
    violations: list[dict[str, Any]] = []
    for t_item in active_tasks:
        if not isinstance(t_item, dict) or t_item.get("status") != "in_progress":
            continue
        if _is_task_lease_stale(t_item):
            continue
        task_owner = str(t_item.get("owner") or "").strip()
        if not task_owner or task_owner == eff_owner:
            continue
        leases = [str(g).strip() for g in (t_item.get("files") or []) if isinstance(g, str) and g.strip()]
        if not leases:
            continue
        for rel in staged_files:
            matched_glob = next((g for g in leases if _lease_matches_file(rel, g, target)), None)
            if matched_glob is not None:
                violations.append(
                    {
                        "kind": "task-lease-conflict",
                        "file": rel,
                        "taskId": str(t_item.get("id", "")),
                        "leaseOwner": task_owner,
                        "glob": matched_glob,
                        "message": (
                            f"Staged file '{rel}' conflicts with active file lease on task {t_item.get('id')} "
                            f"(owner='{task_owner}', glob='{matched_glob}'; current owner='{eff_owner}')."
                        ),
                    }
                )
    return violations


def _guard_check_commit_msg(commit_msg: Path, allow_ai_trailers: bool) -> list[dict[str, Any]]:
    if not commit_msg.is_file():
        return [
            {
                "kind": "commit-msg-missing",
                "file": str(commit_msg),
                "message": f"Commit message file not found: {commit_msg}",
            }
        ]
    violations: list[dict[str, Any]] = []
    raw_msg = commit_msg.read_text(encoding="utf-8", errors="ignore")
    active_lines = [ln for ln in raw_msg.splitlines() if not ln.lstrip().startswith("#")]
    cleaned = "\n".join(active_lines).strip()
    if not cleaned:
        violations.append(
            {
                "kind": "empty-commit-msg",
                "file": str(commit_msg),
                "message": "Commit message is empty.",
            }
        )
    if not allow_ai_trailers:
        ai_trailer_re = _guard_patterns()["ai_trailer"]
        for idx, ln in enumerate(active_lines, start=1):
            if ai_trailer_re.search(ln):
                violations.append(
                    {
                        "kind": "ai-attribution-trailer",
                        "file": str(commit_msg),
                        "line": idx,
                        "message": f"Forbidden AI attribution trailer on line {idx} (override with --allow-ai-trailers).",
                    }
                )
    for hit in _scan_text_for_secrets(cleaned):
        violations.append(
            {
                "kind": f"secret:{hit['kind']}",
                "file": str(commit_msg),
                "line": hit["line"],
                "message": f"Possible {hit['kind']} in commit message ({hit['preview']})",
            }
        )
    return violations


def _guard_check_scan_paths(target: Path, scan_paths: list[str]) -> tuple[int, list[dict[str, Any]]]:
    scanned = 0
    violations: list[dict[str, Any]] = []
    for raw_p in scan_paths:
        p = (target / raw_p).resolve() if not Path(raw_p).is_absolute() else Path(raw_p).resolve()
        try:
            rel = _posix(p.relative_to(target))
        except ValueError:
            violations.append(
                {
                    "kind": "path-outside-target",
                    "file": raw_p,
                    "message": f"Scan path escapes target directory: {raw_p}",
                }
            )
            continue
        if not p.is_file():
            continue
        scanned += 1
        raw_bytes = p.read_bytes()
        if b"\x00" in raw_bytes[:8192]:
            continue
        for hit in _scan_text_for_secrets(raw_bytes.decode("utf-8", errors="ignore")):
            violations.append(
                {
                    "kind": f"secret:{hit['kind']}",
                    "file": rel,
                    "line": hit["line"],
                    "message": f"Possible {hit['kind']} in {rel}:{hit['line']} ({hit['preview']})",
                }
            )
    return scanned, violations


def _evaluate_guard(
    target: Path,
    staged: bool = True,
    commit_msg: Path | None = None,
    scan_paths: list[str] | None = None,
    allow_main: bool = False,
    allow_ai_trailers: bool = False,
    allow_constitution_edit: bool = False,
    allow_migration_edit: bool = False,
    owner: str | None = None,
) -> dict[str, Any]:
    target = target.resolve()
    posture = _load_posture(target)
    violations: list[dict[str, Any]] = []
    scanned_files = 0
    eff_owner = (owner if owner is not None else os.environ.get("INTERLINKED_OWNER") or "").strip() or None

    if posture == "locked" and (staged or commit_msg is not None):
        violations.append(
            {
                "kind": "posture-locked",
                "file": LOCK_REL,
                "message": "Security posture is 'locked' (read-only audit mode); commits and mutations are blocked.",
            }
        )

    if staged:
        chk = _git(target, "rev-parse", "--is-inside-work-tree")
        if chk and chk.returncode == 0:
            violations.extend(_guard_check_branch_policy(target, allow_main))
            staged_files, staged_scanned, staged_violations = _guard_check_staged_paths(target)
            scanned_files += staged_scanned
            violations.extend(staged_violations)
            violations.extend(_guard_check_migrations(target, allow_migration_edit))
            violations.extend(_guard_check_constitution_mix(staged_files, allow_constitution_edit))
            violations.extend(_guard_check_task_leases(target, staged_files, eff_owner))

    if commit_msg is not None:
        violations.extend(_guard_check_commit_msg(commit_msg, allow_ai_trailers))

    if scan_paths:
        path_scanned, path_violations = _guard_check_scan_paths(target, scan_paths)
        scanned_files += path_scanned
        violations.extend(path_violations)

    return {
        "ok": not violations,
        "target": str(target),
        "posture": posture,
        "scannedFiles": scanned_files,
        "violations": violations,
    }


MUTATING_CLAUDE_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}


def _handle_claude_hook(target: Path, stdin_text: str) -> tuple[int, str]:
    """Process a Claude Code PreToolUse/PostToolUse JSON hook payload from stdin.

    Returns (exit_code, message). Exit code 2 blocks the tool call in Claude Code.
    """
    try:
        event = json.loads(stdin_text) if stdin_text.strip() else {}
    except json.JSONDecodeError:
        return 0, ""
    if not isinstance(event, dict):
        return 0, ""

    posture = _load_posture(target)
    tool_name = str(event.get("tool_name", "") or "")
    tool_input = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    hook_event = str(event.get("hook_event_name", "PreToolUse") or "PreToolUse")

    if hook_event == "PreToolUse":
        if posture == "locked" and tool_name in MUTATING_CLAUDE_TOOLS:
            return (
                2,
                f"[interlinked:locked] Blocked {tool_name}: repository posture is 'locked' (read-only audit mode).",
            )
        if posture == "raised" and tool_name in MUTATING_CLAUDE_TOOLS:
            raw_fp = str(tool_input.get("file_path") or tool_input.get("path") or "").strip()
            if raw_fp:
                fp_path = Path(raw_fp)
                try:
                    rel_fp = _posix(fp_path.resolve().relative_to(target.resolve())) if fp_path.is_absolute() else _posix(fp_path)
                except ValueError:
                    rel_fp = _posix(fp_path)
                if _is_constitution_path(rel_fp):
                    return (
                        2,
                        f"[interlinked:raised] Blocked unapproved {tool_name} on constitution file '{rel_fp}' (ask user first or switch posture).",
                    )
        if tool_name == "Bash":
            cmd = str(tool_input.get("command", "") or "")
            gpats = _guard_patterns()
            if gpats["dangerous_git"].search(cmd):
                return (
                    2,
                    "[interlinked:guard] Blocked dangerous git flag (--no-verify or force-push to main/master).",
                )
            if posture == "locked" and gpats["git_commit"].search(cmd):
                return (
                    2,
                    "[interlinked:locked] Blocked git commit: repository posture is 'locked' (read-only audit mode).",
                )
            if gpats["git_commit"].search(cmd):
                res = _evaluate_guard(target, staged=True)
                if not res["ok"]:
                    msgs = "; ".join(v["message"] for v in res["violations"])
                    return 2, f"[interlinked:guard] Blocked git commit: {msgs}"
    return 0, ""


def cmd_guard(args: argparse.Namespace) -> int:
    if args.redact_stdin:
        text = sys.stdin.read()
        sanitized, _ = _redact_text(text)
        sys.stdout.write(sanitized)
        return 0

    if args.claude_hook:
        code, msg = _handle_claude_hook(Path(args.target).resolve(), sys.stdin.read())
        if msg:
            print(msg, file=sys.stderr if code != 0 else sys.stdout)
        return code

    scan_paths = [p.strip() for p in args.scan_paths.split(",") if p.strip()] if args.scan_paths else None
    commit_msg = Path(args.commit_msg) if args.commit_msg else None
    staged = bool(args.staged) or (commit_msg is None and scan_paths is None)
    payload = _evaluate_guard(
        Path(args.target),
        staged=staged,
        commit_msg=commit_msg,
        scan_paths=scan_paths,
        allow_main=args.allow_main,
        allow_ai_trailers=args.allow_ai_trailers,
        allow_constitution_edit=args.allow_constitution_edit,
        allow_migration_edit=getattr(args, "allow_migration_edit", False),
        owner=getattr(args, "owner", None),
    )
    ok = bool(payload["ok"])
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        for v in payload["violations"]:
            print(f"[GUARD:{v['kind']}] {v['message']}")
        print(
            f"interlinked guard {'PASS' if ok else 'FAIL'} "
            f"(posture={payload['posture']}, scanned={payload['scannedFiles']}, violations={len(payload['violations'])})"
        )
    return 0 if ok else 1


def cmd_posture(args: argparse.Namespace) -> int:
    target = Path(args.target).resolve()
    lock_path = target / LOCK_REL
    if args.set_posture:
        new_p = args.set_posture.strip().lower()
        if new_p not in VALID_POSTURES:
            raise SystemExit(f"Error: invalid posture '{new_p}' (expected one of {', '.join(VALID_POSTURES)})")
        if not lock_path.is_file():
            raise SystemExit(f"Error: lockfile not found at {lock_path}; run apply first.")
        lock = json.loads(lock_path.read_text(encoding="utf-8"))
        prev = lock.get("posture", "standard")
        lock["posture"] = new_p
        _write_text(lock_path, json.dumps(lock, indent=2) + "\n", _detect_newline(target), dry_run=False)
        payload = {"ok": True, "target": str(target), "previous": prev, "posture": new_p}
    else:
        cur = _load_posture(target)
        payload = {"ok": True, "target": str(target), "posture": cur}

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        if "previous" in payload:
            print(f"interlinked posture: {payload['previous']} -> {payload['posture']}")
        else:
            print(f"interlinked posture: {payload['posture']}")
    return 0


def _merge_hook_block(existing: str, block: str | None) -> str:
    norm = existing.replace("\r\n", "\n").replace("\r", "\n")
    block_re = re.compile(
        rf"\n?^{re.escape(HOOK_START)}\n.*?^{re.escape(HOOK_END)}\n?",
        re.M | re.S,
    )
    cleaned = block_re.sub("\n", norm)
    if block is None:
        return cleaned.strip("\n") + "\n" if cleaned.strip() else ""
    base = cleaned.rstrip("\n")
    if not base:
        base = "#!/usr/bin/env sh"
    return f"{base}\n\n{HOOK_START}\n{block.rstrip()}\n{HOOK_END}\n"


def _install_git_hooks(target: Path, script_path: Path, dry_run: bool, uninstall: bool) -> list[str]:
    gdir = _git_dir(target)
    if not gdir.is_dir():
        raise SystemExit(f"Error: git directory not found at {gdir}")
    hooks_dir = gdir / "hooks"
    script_posix = script_path.resolve().as_posix()
    actions: list[str] = []

    def _build_git_hook(guard_args: str) -> str:
        return (
            f'INTERLINKED_SCRIPT="{EMBED_CLI_REL}"\n'
            'if [ ! -f "$INTERLINKED_SCRIPT" ]; then\n'
            f'  INTERLINKED_SCRIPT="{script_posix}"\n'
            'fi\n'
            'if [ -f "$INTERLINKED_SCRIPT" ]; then\n'
            '  if command -v python3 >/dev/null 2>&1; then\n'
            f'    python3 "$INTERLINKED_SCRIPT" {guard_args} || exit 1\n'
            '  elif command -v python >/dev/null 2>&1; then\n'
            f'    python "$INTERLINKED_SCRIPT" {guard_args} || exit 1\n'
            '  fi\n'
            'fi'
        )

    hook_specs = {
        "pre-commit": _build_git_hook("guard --target . --staged"),
        "commit-msg": _build_git_hook('guard --target . --commit-msg "$1"'),
    }

    for hname, body in hook_specs.items():
        hpath = hooks_dir / hname
        existing = hpath.read_text(encoding="utf-8", errors="ignore") if hpath.is_file() else ""
        updated = _merge_hook_block(existing, None if uninstall else body)
        if uninstall:
            if not hpath.is_file():
                continue
            if updated.strip() in ("", "#!/usr/bin/env sh"):
                if not dry_run:
                    hpath.unlink()
                actions.append(f"{'WOULD REMOVE' if dry_run else 'REMOVE'}: {hpath}")
            else:
                _write_text(hpath, updated, "\n", dry_run)
                actions.append(f"{'WOULD UPDATE' if dry_run else 'UPDATE'}: {hpath}")
        else:
            _write_text(hpath, updated, "\n", dry_run)
            if not dry_run:
                try:
                    mode = hpath.stat().st_mode
                    hpath.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                except OSError:
                    pass
            actions.append(f"{'WOULD INSTALL' if dry_run else 'INSTALL'}: {hpath}")
    return actions


def _hook_cmd_str(eff_script: str, runtime: str, event: str, target_arg: str = ".") -> str:
    native = shutil.which("interlinked")
    if native:
        return f'"{native}" hook --runtime {runtime} --event {event} --target {target_arg}'
    return f'python "{eff_script}" hook --runtime {runtime} --event {event} --target {target_arg}'


def _is_managed_hook_entry(entry: Any, marker: str = "interlinked-managed-hook") -> bool:
    if not isinstance(entry, dict):
        return False
    if entry.get("_managedBy") == marker:
        return True
    cmd_direct = str(entry.get("command") or entry.get("bash") or entry.get("script") or "")
    if ("interlinked.py" in cmd_direct or "interlinked" in cmd_direct) and ("hook" in cmd_direct or "guard" in cmd_direct):
        return True
    for h in entry.get("hooks", []):
        if isinstance(h, dict):
            hc = str(h.get("command") or h.get("bash") or "")
            if ("interlinked.py" in hc or "interlinked" in hc) and ("hook" in hc or "guard" in hc):
                return True
    return False


def _merge_event_hook_map(
    settings_path: Path,
    target: Path,
    event_entries: dict[str, list[dict[str, Any]]],
    *,
    dry_run: bool,
    uninstall: bool,
    version: int | None = None,
) -> list[str]:
    data: dict[str, Any] = {}
    if settings_path.is_file():
        try:
            loaded = json.loads(settings_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, json.JSONDecodeError) as exc:
            raise SystemExit(f"Error: invalid JSON in {settings_path}: {exc}")

    if version is not None and not uninstall and "version" not in data:
        data["version"] = version
    hooks_obj = data.setdefault("hooks", {})
    if not isinstance(hooks_obj, dict):
        raise SystemExit(f"Error: 'hooks' in {settings_path} must be a JSON object")

    for ev_name, new_items in event_entries.items():
        cur_list = hooks_obj.get(ev_name, [])
        if not isinstance(cur_list, list):
            cur_list = []
        cleaned = [e for e in cur_list if not _is_managed_hook_entry(e)]
        if not uninstall:
            cleaned.extend(new_items)
        if cleaned:
            hooks_obj[ev_name] = cleaned
        else:
            hooks_obj.pop(ev_name, None)

    if not hooks_obj:
        data.pop("hooks", None)

    rel = _posix(settings_path.relative_to(target))
    if uninstall and (not data or list(data.keys()) == ["version"]):
        if not dry_run and settings_path.is_file():
            settings_path.unlink()
        return [f"{'WOULD REMOVE' if dry_run else 'REMOVE'}: {rel}"]

    _write_text(settings_path, json.dumps(data, indent=2) + "\n", _detect_newline(target), dry_run)
    verb = "UNINSTALL" if uninstall else "INSTALL"
    return [f"{'WOULD ' + verb if dry_run else verb}: {rel}"]


def _install_claude_hooks(target: Path, script_path: Path, dry_run: bool, uninstall: bool) -> list[str]:
    eff_script = EMBED_CLI_REL if (target / EMBED_CLI_REL).is_file() else script_path.resolve().as_posix()
    marker = "interlinked-managed-hook"
    events = {
        "SessionStart": [
            {
                "_managedBy": marker,
                "matcher": "",
                "hooks": [{"type": "command", "command": _hook_cmd_str(eff_script, "claude", "session-start"), "timeout": 10}],
            }
        ],
        "PreToolUse": [
            {
                "_managedBy": marker,
                "matcher": "Bash|Edit|Write|MultiEdit|NotebookEdit",
                "hooks": [{"type": "command", "command": _hook_cmd_str(eff_script, "claude", "pre-tool"), "timeout": 10}],
            }
        ],
        "PostToolUse": [
            {
                "_managedBy": marker,
                "matcher": "Bash",
                "hooks": [{"type": "command", "command": _hook_cmd_str(eff_script, "claude", "post-tool"), "timeout": 10}],
            }
        ],
        "Stop": [
            {
                "_managedBy": marker,
                "matcher": "",
                "hooks": [{"type": "command", "command": _hook_cmd_str(eff_script, "claude", "stop"), "timeout": 15}],
            }
        ],
    }
    return _merge_event_hook_map(target / ".claude" / "settings.json", target, events, dry_run=dry_run, uninstall=uninstall)


def _cursor_fail_closed(target: Path) -> bool:
    auto_path = target / ".agents" / "autonomy.json"
    if not auto_path.is_file():
        return False
    try:
        doc = json.loads(auto_path.read_text(encoding="utf-8"))
        return int(doc.get("level", 2)) <= 1
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return True


def _install_cursor_hooks(target: Path, script_path: Path, dry_run: bool, uninstall: bool) -> list[str]:
    eff_script = EMBED_CLI_REL if (target / EMBED_CLI_REL).is_file() else script_path.resolve().as_posix()
    events = {
        "beforeShellExecution": [
            {"command": _hook_cmd_str(eff_script, "cursor", "pre-tool"), "timeout": 10, "failClosed": _cursor_fail_closed(target)}
        ],
        "afterShellExecution": [
            {"command": _hook_cmd_str(eff_script, "cursor", "post-tool"), "timeout": 10}
        ],
        "afterFileEdit": [
            {"command": _hook_cmd_str(eff_script, "cursor", "post-tool"), "timeout": 10}
        ],
        "stop": [
            {"command": _hook_cmd_str(eff_script, "cursor", "stop"), "timeout": 15}
        ],
    }
    return _merge_event_hook_map(target / CURSOR_HOOKS_REL, target, events, dry_run=dry_run, uninstall=uninstall, version=1)


def _install_gemini_hooks(target: Path, script_path: Path, dry_run: bool, uninstall: bool) -> list[str]:
    eff_script = EMBED_CLI_REL if (target / EMBED_CLI_REL).is_file() else script_path.resolve().as_posix()
    marker = "interlinked-managed-hook"
    events = {
        "SessionStart": [
            {
                "_managedBy": marker,
                "matcher": "startup",
                "hooks": [{"name": "interlinked-session-start", "type": "command", "command": _hook_cmd_str(eff_script, "gemini", "session-start"), "timeout": 10000}],
            }
        ],
        "BeforeTool": [
            {
                "_managedBy": marker,
                "matcher": "run_shell_command|write_file|replace",
                "hooks": [{"name": "interlinked-before-tool", "type": "command", "command": _hook_cmd_str(eff_script, "gemini", "pre-tool"), "timeout": 10000}],
            }
        ],
        "AfterTool": [
            {
                "_managedBy": marker,
                "matcher": "run_shell_command",
                "hooks": [{"name": "interlinked-after-tool", "type": "command", "command": _hook_cmd_str(eff_script, "gemini", "post-tool"), "timeout": 10000}],
            }
        ],
        "AfterAgent": [
            {
                "_managedBy": marker,
                "matcher": "",
                "hooks": [{"name": "interlinked-after-agent", "type": "command", "command": _hook_cmd_str(eff_script, "gemini", "stop"), "timeout": 15000}],
            }
        ],
    }
    return _merge_event_hook_map(target / GEMINI_SETTINGS_REL, target, events, dry_run=dry_run, uninstall=uninstall)


def _install_codex_hooks(target: Path, script_path: Path, dry_run: bool, uninstall: bool) -> list[str]:
    eff_script = EMBED_CLI_REL if (target / EMBED_CLI_REL).is_file() else script_path.resolve().as_posix()
    marker = "interlinked-managed-hook"
    events = {
        "SessionStart": [
            {
                "_managedBy": marker,
                "hooks": [{"type": "command", "command": _hook_cmd_str(eff_script, "codex", "session-start"), "timeout": 10}],
            }
        ],
        "PreToolUse": [
            {
                "_managedBy": marker,
                "matcher": "Bash|Edit|Write|ApplyPatch",
                "hooks": [{"type": "command", "command": _hook_cmd_str(eff_script, "codex", "pre-tool"), "timeout": 10}],
            }
        ],
        "PostToolUse": [
            {
                "_managedBy": marker,
                "matcher": "Bash",
                "hooks": [{"type": "command", "command": _hook_cmd_str(eff_script, "codex", "post-tool"), "timeout": 10}],
            }
        ],
        "Stop": [
            {
                "_managedBy": marker,
                "hooks": [{"type": "command", "command": _hook_cmd_str(eff_script, "codex", "stop"), "timeout": 15}],
            }
        ],
    }
    return _merge_event_hook_map(target / CODEX_HOOKS_REL, target, events, dry_run=dry_run, uninstall=uninstall)


def _install_copilot_hooks(target: Path, script_path: Path, dry_run: bool, uninstall: bool) -> list[str]:
    eff_script = EMBED_CLI_REL if (target / EMBED_CLI_REL).is_file() else script_path.resolve().as_posix()
    def _cop_entry(ev: str, timeout: int = 10) -> dict[str, Any]:
        cmd = _hook_cmd_str(eff_script, "copilot", ev)
        return {"type": "command", "bash": cmd, "powershell": cmd, "timeoutSec": timeout}

    events = {
        "sessionStart": [_cop_entry("session-start", 10)],
        "preToolUse": [_cop_entry("pre-tool", 10)],
        "postToolUse": [_cop_entry("post-tool", 10)],
        "sessionEnd": [_cop_entry("stop", 15)],
    }
    return _merge_event_hook_map(target / COPILOT_HOOKS_REL, target, events, dry_run=dry_run, uninstall=uninstall, version=1)


def _install_windsurf_hooks(target: Path, script_path: Path, dry_run: bool, uninstall: bool) -> list[str]:
    eff_script = EMBED_CLI_REL if (target / EMBED_CLI_REL).is_file() else script_path.resolve().as_posix()
    events = {
        "pre_run_command": [
            {"name": "interlinked-pre-run", "command": _hook_cmd_str(eff_script, "windsurf", "pre-tool"), "enabled": True}
        ],
        "post_run_command": [
            {"name": "interlinked-post-run", "command": _hook_cmd_str(eff_script, "windsurf", "post-tool"), "enabled": True}
        ],
        "pre_write_code": [
            {"name": "interlinked-pre-write", "command": _hook_cmd_str(eff_script, "windsurf", "pre-tool"), "enabled": True}
        ],
        "post_write_code": [
            {"name": "interlinked-post-write", "command": _hook_cmd_str(eff_script, "windsurf", "post-tool"), "enabled": True}
        ],
    }
    return _merge_event_hook_map(target / WINDSURF_HOOKS_REL, target, events, dry_run=dry_run, uninstall=uninstall)


def _build_opencode_plugin_js(eff_script: str) -> str:
    script_json = json.dumps(eff_script)
    return (
        "// interlinked-managed-hook: OpenCode native lifecycle plugin (zero npm deps; supports v1 & v2).\n"
        'import { execFileSync } from "node:child_process";\n\n'
        f"const INTERLINKED_SCRIPT = {script_json};\n\n"
        "function runInterlinkedHook(dir, eventName, payload) {\n"
        "  for (const py of [\"python3\", \"python\"]) {\n"
        "    try {\n"
        "      const out = execFileSync(\n"
        "        py,\n"
        "        [INTERLINKED_SCRIPT, \"hook\", \"--runtime\", \"opencode\", \"--event\", eventName, \"--target\", dir],\n"
        "        { input: JSON.stringify(payload || {}), encoding: \"utf8\", timeout: 10000 }\n"
        "      );\n"
        "      return out && out.trim() ? JSON.parse(out.trim()) : {};\n"
        "    } catch (err) {\n"
        "      if (err && err.code === \"ENOENT\") continue;\n"
        "      return {};\n"
        "    }\n"
        "  }\n"
        "  return {};\n"
        "}\n\n"
        "// OpenCode v1 functional plugin export\n"
        "export const InterlinkedPlugin = async ({ directory } = {}) => {\n"
        "  const dir = directory || process.cwd();\n"
        "  runInterlinkedHook(dir, \"session-start\", {});\n"
        "  return {\n"
        "    \"tool.execute.before\": async (input, output) => {\n"
        "      const res = runInterlinkedHook(dir, \"pre-tool\", { tool: input?.tool, args: output?.args || input?.args || {} });\n"
        "      if (res && res.decision === \"deny\") {\n"
        "        throw new Error(res.reason || \"Blocked by interlinked autonomy/guard policy.\");\n"
        "      }\n"
        "    },\n"
        "    \"tool.execute.after\": async (input, output) => {\n"
        "      runInterlinkedHook(dir, \"post-tool\", { tool: input?.tool, args: output?.args || input?.args || {}, error: output?.error || \"\" });\n"
        "    },\n"
        "    event: async ({ event }) => {\n"
        "      if (event?.type === \"session.idle\") {\n"
        "        runInterlinkedHook(dir, \"stop\", { terminationReason: \"NO_TOOL_CALL\" });\n"
        "      }\n"
        "    },\n"
        "  };\n"
        "};\n\n"
        "// OpenCode v2 Plugin.define-compatible default export\n"
        "export default {\n"
        "  id: \"interlinked\",\n"
        "  async setup(ctx) {\n"
        "    const dir = ctx?.directory || process.cwd();\n"
        "    runInterlinkedHook(dir, \"session-start\", {});\n"
        "    if (ctx?.tool?.hook) {\n"
        "      await ctx.tool.hook(\"execute.before\", async (ev) => {\n"
        "        const res = runInterlinkedHook(dir, \"pre-tool\", { tool: ev?.tool, args: ev?.input || ev?.args || {} });\n"
        "        if (res && res.decision === \"deny\") {\n"
        "          throw new Error(res.reason || \"Blocked by interlinked autonomy/guard policy.\");\n"
        "        }\n"
        "      });\n"
        "      await ctx.tool.hook(\"execute.after\", async (ev) => {\n"
        "        runInterlinkedHook(dir, \"post-tool\", { tool: ev?.tool, args: ev?.input || ev?.args || {}, error: ev?.error || \"\" });\n"
        "      });\n"
        "    }\n"
        "    if (ctx?.event?.subscribe) {\n"
        "      await ctx.event.subscribe(async (ev) => {\n"
        "        if (ev?.type === \"session.idle\") {\n"
        "          runInterlinkedHook(dir, \"stop\", { terminationReason: \"NO_TOOL_CALL\" });\n"
        "        }\n"
        "      });\n"
        "    }\n"
        "  },\n"
        "};\n"
    )


def _install_opencode_hooks(target: Path, script_path: Path, dry_run: bool, uninstall: bool) -> list[str]:
    eff_script = EMBED_CLI_REL if (target / EMBED_CLI_REL).is_file() else script_path.resolve().as_posix()
    plug_path = target / OPENCODE_PLUGIN_REL
    if uninstall:
        if not plug_path.is_file():
            return []
        if not dry_run:
            plug_path.unlink()
            try:
                plug_path.parent.rmdir()
            except OSError:
                pass
        return [f"{'WOULD REMOVE' if dry_run else 'REMOVE'}: {OPENCODE_PLUGIN_REL}"]
    _write_text(plug_path, _build_opencode_plugin_js(eff_script), "\n", dry_run)
    return [f"{'WOULD INSTALL' if dry_run else 'INSTALL'}: {OPENCODE_PLUGIN_REL}"]


def _build_antigravity_hooks_entry() -> dict[str, Any]:
    return {
        "enabled": True,
        "SessionStart": [
            {
                "type": "command",
                "command": "python interlinked.py hook --runtime antigravity --event session-start --target ..",
                "timeout": 10,
            }
        ],
        "PreToolUse": [
            {
                "matcher": "run_command|edit_file|write_file|replace_file_content|multi_replace_file_content",
                "hooks": [
                    {
                        "type": "command",
                        "command": "python interlinked.py hook --runtime antigravity --event pre-tool --target ..",
                        "timeout": 10,
                    }
                ],
            }
        ],
        "PostToolUse": [
            {
                "matcher": "run_command",
                "hooks": [
                    {
                        "type": "command",
                        "command": "python interlinked.py hook --runtime antigravity --event post-tool --target ..",
                        "timeout": 10,
                    }
                ],
            }
        ],
        "Stop": [
            {
                "type": "command",
                "command": "python interlinked.py hook --runtime antigravity --event stop --target ..",
                "timeout": 15,
            }
        ],
    }


def _install_antigravity_hooks(target: Path, dry_run: bool, uninstall: bool) -> list[str]:
    hooks_path = target / HOOKS_REL
    data: dict[str, Any] = {}
    if hooks_path.is_file():
        try:
            loaded = json.loads(hooks_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, json.JSONDecodeError) as exc:
            raise SystemExit(f"Error: invalid JSON in {hooks_path}: {exc}")

    if uninstall:
        if "interlinked" not in data:
            return []
        data.pop("interlinked", None)
        if not data:
            if not dry_run and hooks_path.is_file():
                hooks_path.unlink()
            return [f"{'WOULD REMOVE' if dry_run else 'REMOVE'}: {HOOKS_REL}"]
        _write_text(hooks_path, json.dumps(data, indent=2) + "\n", _detect_newline(target), dry_run)
        return [f"{'WOULD UPDATE' if dry_run else 'UPDATE'}: {HOOKS_REL}"]

    data["interlinked"] = _build_antigravity_hooks_entry()
    _write_text(hooks_path, json.dumps(data, indent=2) + "\n", _detect_newline(target), dry_run)
    return [f"{'WOULD INSTALL' if dry_run else 'INSTALL'}: {HOOKS_REL}"]


def _resolve_hook_agents(agent_spec: str) -> list[str]:
    raw = str(agent_spec or "git").strip().lower()
    if raw == "all":
        return list(INSTALL_HOOK_AGENTS)
    if raw == "agents":
        return list(HOOK_RUNTIMES)
    parts = [p.strip().lower() for p in raw.split(",") if p.strip()]
    out: list[str] = []
    for p in parts:
        if p == "all":
            return list(INSTALL_HOOK_AGENTS)
        if p == "agents":
            out.extend(HOOK_RUNTIMES)
            continue
        if p not in INSTALL_HOOK_AGENTS:
            hint = _did_you_mean(p, list(INSTALL_HOOK_AGENTS) + ["agents", "all"])
            raise SystemExit(
                f"Error: unknown hook agent '{p}'{hint} (expected one of {', '.join(INSTALL_HOOK_AGENTS)}, agents, all)"
            )
        out.append(p)
    return _dedup(out)


def _install_hooks_for_agents(
    target: Path, script_path: Path, agents: list[str], *, dry_run: bool, uninstall: bool
) -> list[str]:
    actions: list[str] = []
    if "git" in agents:
        actions.extend(_install_git_hooks(target, script_path, dry_run, uninstall))
    if "antigravity" in agents:
        actions.extend(_install_antigravity_hooks(target, dry_run, uninstall))
    if "claude" in agents:
        actions.extend(_install_claude_hooks(target, script_path, dry_run, uninstall))
    if "cursor" in agents:
        actions.extend(_install_cursor_hooks(target, script_path, dry_run, uninstall))
    if "opencode" in agents:
        actions.extend(_install_opencode_hooks(target, script_path, dry_run, uninstall))
    if "gemini" in agents:
        actions.extend(_install_gemini_hooks(target, script_path, dry_run, uninstall))
    if "codex" in agents:
        actions.extend(_install_codex_hooks(target, script_path, dry_run, uninstall))
    if "copilot" in agents:
        actions.extend(_install_copilot_hooks(target, script_path, dry_run, uninstall))
    if "windsurf" in agents:
        actions.extend(_install_windsurf_hooks(target, script_path, dry_run, uninstall))
    return actions


def cmd_install_hooks(args: argparse.Namespace) -> int:
    target = Path(args.target).resolve()
    script_path = Path(args.kit_root).resolve() / "interlinked.py"
    if not script_path.is_file():
        script_path = Path(__file__).resolve()
    agents = _resolve_hook_agents(args.agent)
    actions = _install_hooks_for_agents(target, script_path, agents, dry_run=args.dry_run, uninstall=args.uninstall)
    for act in actions:
        print(act)
    return 0
