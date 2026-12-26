"""Deterministic PR scope/LOC readiness gate and conflict-free Markdown fragment manager."""

from __future__ import annotations

import argparse
import datetime
import functools
import json
import re
from pathlib import Path
from typing import Any

from .core import (
    EMBED_CLI_REL,
    FRAGMENT_MARKER,
    PR_LOCKFILE_NAMES,
    VALID_FRAGMENT_KINDS,
    _dedup,
    _detect_newline,
    _encode,
    _git,
    _posix,
    _write_text,
)
from .apply_and_verify import _evaluate_check, _parse_frontmatter, _read_text_lines_if_text
from .upgrade_and_budget import _load_posture
from .guard_and_hooks_install import _evaluate_guard, _is_migration_file, _parse_git_name_status_z


# ---------------------------------------------------------------------------
# 7. Deterministic PR Scope & Readiness Gate (pr-check) & Fragment Manager (fragment)
# ---------------------------------------------------------------------------


@functools.lru_cache(maxsize=1)
def _pr_and_fragment_patterns() -> dict[str, re.Pattern[str]]:
    return {
        "sensitive_seg": re.compile(
            r"(?i)(?:^|[_.-])(?:auth|authn|authz|crypto|jwt|oauth|tls|secret|secrets)(?:$|[_.-])"
        ),
        "frag_id": re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,120}$"),
        "slug_non_alnum": re.compile(r"[^a-z0-9]+"),
    }


def _is_lockfile(rel_posix: str) -> bool:
    name_low = Path(_posix(rel_posix)).name.lower()
    return name_low in PR_LOCKFILE_NAMES or name_low.endswith(".lock")


def _is_pr_test_file(rel_posix: str) -> bool:
    rel = _posix(rel_posix)
    p = Path(rel)
    name = p.name.lower()
    stem = p.stem.lower()
    parts_low = [pt.lower() for pt in p.parts[:-1]]
    return (
        "tests" in parts_low
        or "__tests__" in parts_low
        or name.startswith("test_")
        or stem.endswith("_test")
        or ".test." in name
        or ".spec." in name
    )


def _is_sensitive_pr_path(rel_posix: str) -> bool:
    rel = _posix(rel_posix)
    if rel.startswith(".github/workflows/") or _is_migration_file(rel):
        return True
    p = Path(rel)
    parts_low = [pt.lower() for pt in p.parts]
    if "migrations" in parts_low:
        return True
    seg_re = _pr_and_fragment_patterns()["sensitive_seg"]
    return any(seg_re.search(pt) is not None for pt in p.parts)


def _parse_git_numstat_z(stdout: str) -> dict[str, tuple[int, int]]:
    if not stdout:
        return {}
    toks = stdout.split("\x00")
    if toks and toks[-1] == "":
        toks.pop()
    stats: dict[str, tuple[int, int]] = {}
    i, n = 0, len(toks)
    while i < n:
        rec = toks[i]
        parts = rec.split("\t", 2)
        if len(parts) < 3:
            i += 1
            continue
        add_s, del_s, path_s = parts
        adds = int(add_s) if add_s.isdigit() else 0
        dels = int(del_s) if del_s.isdigit() else 0
        if path_s == "" and i + 2 < n:
            new_p = _posix(toks[i + 2])
            stats[new_p] = (adds, dels)
            i += 3
        else:
            stats[_posix(path_s)] = (adds, dels)
            i += 1
    return stats


def _parse_git_porcelain_z(stdout: str) -> tuple[list[str], list[str], list[str]]:
    """Return (staged_files, unstaged_files, untracked_files) from `git status --porcelain -z -uall`."""
    if not stdout:
        return [], [], []
    toks = stdout.split("\x00")
    if toks and toks[-1] == "":
        toks.pop()
    staged: list[str] = []
    unstaged: list[str] = []
    untracked: list[str] = []
    i, n = 0, len(toks)
    while i < n:
        entry = toks[i]
        if len(entry) < 4:
            i += 1
            continue
        x, y = entry[0], entry[1]
        rel = _posix(entry[3:])
        if x in ("R", "C") or y in ("R", "C"):
            i += 2
        else:
            i += 1
        if x == "?" and y == "?":
            untracked.append(rel)
        elif x == "!" and y == "!":
            continue
        else:
            if x != " ":
                staged.append(rel)
            if y != " ":
                unstaged.append(rel)
    return sorted(set(staged)), sorted(set(unstaged)), sorted(set(untracked))


def _resolve_pr_base(target: Path, base: str | None) -> tuple[str | None, str | None]:
    if base is not None and base.strip():
        raw = base.strip()
        probe = raw.split("..", 1)[0] or "HEAD"
        res = _git(target, "rev-parse", "--verify", "--quiet", f"{probe}^{{commit}}")
        if not res or res.returncode != 0:
            return None, f"Unknown or invalid git base ref: {raw!r}"
        return raw, None
    for cand in ("origin/main", "origin/master", "main", "master", "HEAD~1", "HEAD"):
        res = _git(target, "rev-parse", "--verify", "--quiet", f"{cand}^{{commit}}")
        if res and res.returncode == 0:
            return cand, None
    return None, None


def _pr_check_blocked_result(
    target: Path,
    base: str | None,
    max_loc: int,
    error: str,
) -> dict[str, Any]:
    return {
        "ok": False,
        "target": str(target),
        "base": base,
        "status": "Blocked",
        "ease": "easy",
        "maxLoc": max_loc,
        "error": error,
        "filesChanged": 0,
        "insertions": 0,
        "deletions": 0,
        "logicLocChanged": 0,
        "totalLocChanged": 0,
        "lockfilesExcluded": [],
        "sensitiveFiles": [],
        "changedFiles": [],
        "dirtyWorktree": False,
        "stagedFiles": [],
        "unstagedFiles": [],
        "untrackedFiles": [],
        "scopeWarnings": [],
    }


def _pr_check_merge_diff_layer(
    target: Path,
    file_changes: dict[str, dict[str, Any]],
    ns_args: tuple[str, ...],
    num_args: tuple[str, ...],
    accumulate: bool = False,
) -> None:
    ns_r = _git(target, *ns_args)
    num_r = _git(target, *num_args)
    ns_items = _parse_git_name_status_z(ns_r.stdout if (ns_r and ns_r.returncode == 0) else "")
    num_map = _parse_git_numstat_z(num_r.stdout if (num_r and num_r.returncode == 0) else "")
    for code, cur_rel, old_rel in ns_items:
        adds, dels = num_map.get(cur_rel, (0, 0))
        if cur_rel not in file_changes:
            file_changes[cur_rel] = {
                "status": code[0],
                "rawStatus": code,
                "oldPath": old_rel,
                "insertions": adds,
                "deletions": dels,
            }
        elif accumulate:
            file_changes[cur_rel]["insertions"] += adds
            file_changes[cur_rel]["deletions"] += dels


def _pr_check_diff_stats(
    target: Path,
    eff_base: str | None,
    untracked_files: list[str],
) -> dict[str, Any]:
    file_changes: dict[str, dict[str, Any]] = {}
    if eff_base is not None:
        _pr_check_merge_diff_layer(
            target,
            file_changes,
            ("diff", "-z", "--name-status", eff_base),
            ("diff", "-z", "--numstat", eff_base),
            accumulate=False,
        )
        is_range = ".." in eff_base
        _pr_check_merge_diff_layer(
            target,
            file_changes,
            ("diff", "--cached", "-z", "--name-status"),
            ("diff", "--cached", "-z", "--numstat"),
            accumulate=is_range,
        )
        _pr_check_merge_diff_layer(
            target,
            file_changes,
            ("diff", "-z", "--name-status"),
            ("diff", "-z", "--numstat"),
            accumulate=is_range,
        )
    else:
        _pr_check_merge_diff_layer(
            target,
            file_changes,
            ("diff", "--cached", "-z", "--name-status"),
            ("diff", "--cached", "-z", "--numstat"),
            accumulate=False,
        )
        _pr_check_merge_diff_layer(
            target,
            file_changes,
            ("diff", "-z", "--name-status"),
            ("diff", "-z", "--numstat"),
            accumulate=True,
        )

    for urel in untracked_files:
        if urel not in file_changes:
            lines = _read_text_lines_if_text(target / urel)
            u_adds = len(lines) if lines is not None else 0
            file_changes[urel] = {
                "status": "A",
                "rawStatus": "A",
                "oldPath": None,
                "insertions": u_adds,
                "deletions": 0,
            }

    changed_files = sorted(file_changes)
    lockfiles_excluded: list[str] = []
    logic_insertions = 0
    logic_deletions = 0
    total_loc_changed = 0
    logic_file_locs: list[tuple[str, int]] = []

    for rel in changed_files:
        info = file_changes[rel]
        loc = int(info["insertions"]) + int(info["deletions"])
        total_loc_changed += loc
        if _is_lockfile(rel):
            lockfiles_excluded.append(rel)
            continue
        if rel == EMBED_CLI_REL:
            continue
        logic_insertions += int(info["insertions"])
        logic_deletions += int(info["deletions"])
        logic_file_locs.append((rel, loc))

    logic_loc_changed = logic_insertions + logic_deletions
    logic_file_locs.sort(key=lambda kv: (-kv[1], kv[0]))

    return {
        "fileChanges": file_changes,
        "changedFiles": changed_files,
        "lockfilesExcluded": lockfiles_excluded,
        "logicInsertions": logic_insertions,
        "logicDeletions": logic_deletions,
        "logicLocChanged": logic_loc_changed,
        "totalLocChanged": total_loc_changed,
        "logicFileLocs": logic_file_locs,
    }


def _pr_check_scope_isolation(
    changed_files: list[str],
    file_changes: dict[str, dict[str, Any]],
    logic_loc_changed: int,
    logic_file_locs: list[tuple[str, int]],
    max_loc: int,
) -> list[dict[str, Any]]:
    scope_warnings: list[dict[str, Any]] = []

    # 1. mixed-ci-workflow
    ci_files = [f for f in changed_files if f.startswith(".github/workflows/")]
    non_ci_files = [f for f in changed_files if not f.startswith(".github/")]
    if ci_files and non_ci_files:
        scope_warnings.append(
            {
                "kind": "mixed-ci-workflow",
                "files": ci_files,
                "message": (
                    f"CI workflow file(s) ({', '.join(ci_files)}) changed alongside non-CI source files "
                    f"({', '.join(non_ci_files[:3])}); isolate CI workflow changes in a dedicated PR."
                ),
            }
        )

    # 2. mixed-test-deletion
    deleted_tests = [
        f for f in changed_files if file_changes[f]["status"] == "D" and _is_pr_test_file(f)
    ]
    non_test_files = [f for f in changed_files if not _is_pr_test_file(f)]
    if deleted_tests and non_test_files:
        scope_warnings.append(
            {
                "kind": "mixed-test-deletion",
                "files": deleted_tests,
                "message": (
                    f"Existing test file(s) deleted ({', '.join(deleted_tests)}) alongside non-test file changes "
                    f"({', '.join(non_test_files[:3])}); isolate test removals/quarantines in a dedicated PR."
                ),
            }
        )

    # 3. modified-committed-migration
    bad_migrations: list[str] = []
    for f in changed_files:
        info = file_changes[f]
        st = info["status"]
        old_p = info.get("oldPath")
        if st in ("M", "D") and _is_migration_file(f):
            bad_migrations.append(f)
        elif st == "R":
            if old_p and _is_migration_file(old_p):
                bad_migrations.append(old_p)
            elif _is_migration_file(f):
                bad_migrations.append(f)
    bad_migrations = _dedup(bad_migrations)
    if bad_migrations:
        scope_warnings.append(
            {
                "kind": "modified-committed-migration",
                "files": bad_migrations,
                "message": (
                    f"Committed migration file(s) ({', '.join(bad_migrations)}) modified or deleted; "
                    "add a new forward migration instead of mutating committed migrations."
                ),
            }
        )

    # 4. oversized-pr
    if logic_loc_changed > max_loc:
        scope_warnings.append(
            {
                "kind": "oversized-pr",
                "files": [f for f, _ in logic_file_locs[:5]],
                "message": (
                    f"Logic LOC changed ({logic_loc_changed}) exceeds --max-loc {max_loc}; "
                    "split into smaller, reviewable PRs."
                ),
            }
        )

    return scope_warnings


def _pr_check_truth_table(
    target: Path,
    changed_files: list[str],
    staged_files: list[str],
    dirty_worktree: bool,
    scope_warnings: list[dict[str, Any]],
    logic_loc_changed: int,
    strict: bool,
) -> dict[str, Any]:
    check_res = _evaluate_check(target)
    posture = _load_posture(target)
    if staged_files or posture == "locked":
        guard_res = _evaluate_guard(target, staged=True, allow_main=True)
        guard_res["skipped"] = False
    else:
        guard_res = {
            "ok": True,
            "target": str(target),
            "posture": posture,
            "scannedFiles": 0,
            "violations": [],
            "skipped": True,
        }

    blocking_guard = [
        v
        for v in guard_res.get("violations", [])
        if str(v.get("kind", "")).startswith("secret:")
        or v.get("kind") in ("posture-locked", "blocked-path", "task-lease-conflict")
    ]

    if check_res["errors"] or blocking_guard:
        status = "Blocked"
    elif scope_warnings:
        status = "Needs-Split"
    elif dirty_worktree:
        status = "Dirty-Worktree"
    else:
        status = "Ready-For-Draft-PR"

    files_changed = len(changed_files)
    sensitive_files = [f for f in changed_files if _is_sensitive_pr_path(f)]
    if logic_loc_changed > 300 or files_changed > 10 or bool(sensitive_files):
        ease = "hard"
    elif logic_loc_changed <= 120 and files_changed <= 4 and not sensitive_files:
        ease = "easy"
    else:
        ease = "medium"

    ok = (status == "Ready-For-Draft-PR") if strict else (status != "Blocked")
    return {
        "ok": ok,
        "status": status,
        "ease": ease,
        "sensitiveFiles": sensitive_files,
        "sensors": {
            "check": {
                "ok": check_res["ok"],
                "errors": check_res["errors"],
                "warnings": check_res["warnings"],
            },
            "guard": {
                "ok": guard_res["ok"],
                "skipped": guard_res.get("skipped", False),
                "violations": guard_res["violations"],
                "blockingViolations": blocking_guard,
            },
        },
    }


def _evaluate_pr_check(
    target: Path,
    base: str | None = None,
    max_loc: int = 400,
    strict: bool = False,
) -> dict[str, Any]:
    target = target.resolve()
    max_loc = max(1, int(max_loc))
    chk = _git(target, "rev-parse", "--is-inside-work-tree")
    if not chk or chk.returncode != 0:
        return _pr_check_blocked_result(target, base, max_loc, f"Not a git repository: {target}")

    eff_base, base_err = _resolve_pr_base(target, base)
    if base_err is not None:
        return _pr_check_blocked_result(target, base, max_loc, base_err)

    porc_res = _git(target, "status", "--porcelain", "-z", "-uall")
    staged_files, unstaged_files, untracked_files = _parse_git_porcelain_z(
        porc_res.stdout if (porc_res and porc_res.returncode == 0) else ""
    )
    dirty_worktree = bool(unstaged_files or untracked_files)

    stats = _pr_check_diff_stats(target, eff_base, untracked_files)
    file_changes = stats["fileChanges"]
    changed_files = stats["changedFiles"]
    logic_loc_changed = stats["logicLocChanged"]

    scope_warnings = _pr_check_scope_isolation(
        changed_files,
        file_changes,
        logic_loc_changed,
        stats["logicFileLocs"],
        max_loc,
    )
    truth = _pr_check_truth_table(
        target,
        changed_files,
        staged_files,
        dirty_worktree,
        scope_warnings,
        logic_loc_changed,
        strict,
    )

    return {
        "ok": truth["ok"],
        "target": str(target),
        "base": eff_base,
        "status": truth["status"],
        "ease": truth["ease"],
        "maxLoc": max_loc,
        "filesChanged": len(changed_files),
        "insertions": stats["logicInsertions"],
        "deletions": stats["logicDeletions"],
        "logicLocChanged": logic_loc_changed,
        "totalLocChanged": stats["totalLocChanged"],
        "lockfilesExcluded": stats["lockfilesExcluded"],
        "sensitiveFiles": truth["sensitiveFiles"],
        "changedFiles": changed_files,
        "fileStats": [
            {
                "path": f,
                "status": file_changes[f]["rawStatus"],
                "insertions": file_changes[f]["insertions"],
                "deletions": file_changes[f]["deletions"],
            }
            for f in changed_files
        ],
        "dirtyWorktree": dirty_worktree,
        "stagedFiles": staged_files,
        "unstagedFiles": unstaged_files,
        "untrackedFiles": untracked_files,
        "scopeWarnings": scope_warnings,
        "sensors": truth["sensors"],
    }


def cmd_pr_check(args: argparse.Namespace) -> int:
    payload = _evaluate_pr_check(
        Path(args.target),
        base=args.base,
        max_loc=args.max_loc,
        strict=args.strict,
    )
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"interlinked pr-check: status={payload['status']}, ease={payload['ease']}, "
            f"base={payload['base'] or 'unborn'}, files={payload['filesChanged']}, "
            f"logicLOC={payload['logicLocChanged']}/{payload['maxLoc']} "
            f"(+{payload['insertions']}/-{payload['deletions']}, "
            f"excludedLockfiles={len(payload['lockfilesExcluded'])})"
        )
        if payload.get("error"):
            print(f"  [ERR] {payload['error']}")
        for err in payload.get("sensors", {}).get("check", {}).get("errors", []):
            print(f"  [CHECK-ERR] {err}")
        for gv in payload.get("sensors", {}).get("guard", {}).get("blockingViolations", []):
            print(f"  [GUARD-ERR] {gv['message']}")
        for sw in payload["scopeWarnings"]:
            print(f"  [SCOPE:{sw['kind']}] {sw['message']}")
        if payload["dirtyWorktree"]:
            dirty_n = len(payload["unstagedFiles"]) + len(payload["untrackedFiles"])
            print(f"  [DIRTY] {dirty_n} unstaged/untracked file(s) in working tree")
    if args.strict:
        return 0 if payload["status"] == "Ready-For-Draft-PR" else 1
    return 1 if payload["status"] == "Blocked" else 0


def _resolve_within_target(target: Path, raw_rel: str) -> Path | None:
    s = raw_rel.strip()
    if not s:
        return None
    p = Path(s)
    if ".." in p.parts:
        return None
    resolved_target = target.resolve()
    cand = p.resolve() if p.is_absolute() else (resolved_target / p).resolve()
    try:
        cand.relative_to(resolved_target)
    except ValueError:
        return None
    return cand


def _slugify_fragment_title(title: str) -> str:
    slug_re = _pr_and_fragment_patterns()["slug_non_alnum"]
    slug = slug_re.sub("-", title.lower()).strip("-")[:48].strip("-")
    return slug or "fragment"


def _parse_fragment_file(fpath: Path, target: Path) -> dict[str, Any]:
    raw = fpath.read_text(encoding="utf-8", errors="ignore").replace("\r\n", "\n").replace("\r", "\n")
    fm = _parse_frontmatter(raw) or {}
    frag_id = fm.get("id", "").strip() or fpath.stem
    kind = fm.get("kind", "").strip().lower() or "changed"
    created = fm.get("created", "").strip() or ""
    title = fm.get("title", "").strip().replace('\\"', '"')

    # Strip frontmatter block to inspect markdown body
    body_text = raw
    lines = raw.splitlines()
    if len(lines) >= 3 and lines[0].strip() == "---":
        for idx in range(1, len(lines)):
            if lines[idx].strip() == "---":
                body_text = "\n".join(lines[idx + 1 :]).strip()
                break

    bullet_line = f"- **[{kind}] {title}**" if title else ""
    extra_body = ""
    if body_text:
        b_lines = body_text.splitlines()
        first = b_lines[0].strip()
        if not title:
            title = first.lstrip("-* ").strip()
            bullet_line = f"- **[{kind}] {title}**"
            rest_lines = [ln.strip() for ln in b_lines[1:] if ln.strip()]
            extra_body = "\n".join(rest_lines)
        elif first == bullet_line or first.startswith("- **["):
            raw_rest = "\n".join(b_lines[1:]).strip("\n")
            dedented = [ln[2:] if ln.startswith("  ") else ln for ln in raw_rest.splitlines()]
            extra_body = "\n".join(dedented).strip()
        else:
            extra_body = body_text

    return {
        "id": frag_id,
        "filename": fpath.name,
        "path": _posix(fpath.relative_to(target)),
        "kind": kind,
        "created": created,
        "title": title,
        "body": extra_body,
    }


def _list_fragment_files(frag_dir: Path) -> list[Path]:
    if not frag_dir.is_dir():
        return []
    return sorted(
        (
            p
            for p in frag_dir.iterdir()
            if p.is_file() and p.suffix.lower() == ".md" and p.name.lower() != "readme.md"
        ),
        key=lambda p: p.name,
    )


def _render_fragments_section(fragments: list[dict[str, Any]], heading: str) -> str:
    hdr = heading.strip()
    if not hdr.startswith("#"):
        hdr = f"## {hdr}"
    by_kind: dict[str, list[dict[str, Any]]] = {}
    for frag in fragments:
        by_kind.setdefault(frag["kind"], []).append(frag)

    ordered_kinds = [k for k in VALID_FRAGMENT_KINDS if k in by_kind] + sorted(
        k for k in by_kind if k not in VALID_FRAGMENT_KINDS
    )
    out_lines: list[str] = [hdr]
    for kind in ordered_kinds:
        out_lines.append("")
        out_lines.append(f"### {kind.capitalize()}")
        for frag in by_kind[kind]:
            out_lines.append(f"- **[{kind}] {frag['title']}**")
            if frag.get("body"):
                for bln in str(frag["body"]).splitlines():
                    out_lines.append(f"  {bln}" if bln.strip() else "")
    return "\n".join(out_lines).rstrip()


def _fragment_cmd_emit(
    as_json: bool,
    payload: dict[str, Any],
    text_lines: list[str],
    exit_code: int = 0,
) -> int:
    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        for ln in text_lines:
            print(ln)
    return exit_code


def _fragment_cmd_resolve_id(
    raw_id: Any,
    clean_title: str,
    utc_compact: str,
    target: Path,
    frag_dir: Path,
) -> tuple[str | None, Path | None, str | None]:
    if raw_id is not None and str(raw_id).strip():
        cand_raw = str(raw_id).strip()
        if "/" in cand_raw or "\\" in cand_raw or ".." in cand_raw:
            return None, None, f"Invalid fragment --id (path traversal rejected): {cand_raw!r}"
        if cand_raw.lower().endswith(".md"):
            cand_raw = cand_raw[:-3]
        if not _pr_and_fragment_patterns()["frag_id"].match(cand_raw) or cand_raw.lower() == "readme":
            return None, None, f"Invalid fragment --id {cand_raw!r} (must match [A-Za-z0-9][A-Za-z0-9_-]*)"
        dest = (frag_dir / f"{cand_raw}.md").resolve()
        if dest.parent != frag_dir.resolve():
            return None, None, f"Fragment path escapes fragment directory: {cand_raw!r}"
        if dest.exists():
            return None, None, f"Fragment already exists and will not be overwritten: {_posix(dest.relative_to(target))}"
        return cand_raw, dest, None

    slug = _slugify_fragment_title(clean_title)
    base_id = f"{utc_compact}_{slug}"
    frag_id = base_id
    suffix_n = 2
    while (frag_dir / f"{frag_id}.md").exists():
        frag_id = f"{base_id}-{suffix_n}"
        suffix_n += 1
    return frag_id, (frag_dir / f"{frag_id}.md").resolve(), None


def _fragment_cmd_new(
    args: argparse.Namespace,
    target: Path,
    frag_dir: Path,
    newline: str,
) -> tuple[dict[str, Any], list[str], int]:
    clean_title = " ".join(str(args.title).splitlines()).strip()
    if not clean_title:
        msg = "Fragment --title must be non-empty"
        return {"ok": False, "error": msg}, [f"[ERR] {msg}"], 1
    kind = str(args.kind).strip().lower()
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    created_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    utc_compact = now_utc.strftime("%Y%m%dT%H%M%SZ")

    frag_id, dest, id_err = _fragment_cmd_resolve_id(
        getattr(args, "id", None),
        clean_title,
        utc_compact,
        target,
        frag_dir,
    )
    if id_err is not None or frag_id is None or dest is None:
        msg = id_err or "Invalid fragment id"
        return {"ok": False, "error": msg}, [f"[ERR] {msg}"], 1

    escaped_title = clean_title.replace("\\", "\\\\").replace('"', '\\"')
    doc_lines = [
        "---",
        f"id: {frag_id}",
        f"kind: {kind}",
        f"created: {created_iso}",
        f'title: "{escaped_title}"',
        "---",
        "",
        f"- **[{kind}] {clean_title}**",
    ]
    raw_body = getattr(args, "body", None)
    body_clean = ""
    if raw_body is not None and str(raw_body).strip():
        body_clean = str(raw_body).replace("\r\n", "\n").replace("\r", "\n").strip()
        doc_lines.append("")
        for bln in body_clean.splitlines():
            doc_lines.append(f"  {bln}" if bln.strip() else "")

    rendered = "\n".join(doc_lines) + "\n"
    frag_dir.mkdir(parents=True, exist_ok=True)
    try:
        with dest.open("xb") as fh:
            fh.write(_encode(rendered, newline))
    except FileExistsError:
        msg = f"Fragment already exists and will not be overwritten: {_posix(dest.relative_to(target))}"
        return {"ok": False, "error": msg}, [f"[ERR] {msg}"], 1

    rel_dest = _posix(dest.relative_to(target))
    frag_meta = {
        "id": frag_id,
        "filename": dest.name,
        "path": rel_dest,
        "kind": kind,
        "created": created_iso,
        "title": clean_title,
        "body": body_clean,
    }
    return {"ok": True, "action": "new", "fragment": frag_meta}, [f"WRITE: {rel_dest}"], 0


def _fragment_cmd_list(target: Path, frag_dir: Path) -> tuple[dict[str, Any], list[str], int]:
    files = _list_fragment_files(frag_dir)
    items = [_parse_fragment_file(fp, target) for fp in files]
    lines_out = [f"[{it['kind']}] {it['filename']}: {it['title']}" for it in items]
    if not lines_out:
        lines_out.append("(no pending fragments)")
    return (
        {
            "ok": True,
            "action": "list",
            "target": str(target),
            "dir": _posix(frag_dir.relative_to(target)),
            "count": len(items),
            "fragments": items,
        },
        lines_out,
        0,
    )


def _fragment_cmd_preview(
    args: argparse.Namespace,
    target: Path,
    frag_dir: Path,
) -> tuple[dict[str, Any], list[str], int]:
    files = _list_fragment_files(frag_dir)
    items = [_parse_fragment_file(fp, target) for fp in files]
    today_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    eff_heading = (getattr(args, "heading", None) or "").strip() or f"## Unreleased ({today_iso})"
    section = _render_fragments_section(items, eff_heading) if items else ""
    grouped: dict[str, list[dict[str, Any]]] = {}
    for it in items:
        grouped.setdefault(it["kind"], []).append(it)
    return (
        {
            "ok": True,
            "action": "preview",
            "target": str(target),
            "dir": _posix(frag_dir.relative_to(target)),
            "heading": eff_heading,
            "count": len(items),
            "byKind": grouped,
            "section": section,
        },
        section.splitlines() if section else ["(no pending fragments)"],
        0,
    )


def _fragment_cmd_rollup(
    args: argparse.Namespace,
    target: Path,
    frag_dir: Path,
    newline: str,
) -> tuple[dict[str, Any], list[str], int]:
    into_raw = str(args.into)
    into_path = _resolve_within_target(target, into_raw)
    if into_path is None:
        msg = f"Invalid --into path (path traversal outside target rejected): {into_raw!r}"
        return {"ok": False, "error": msg}, [f"[ERR] {msg}"], 1

    files = _list_fragment_files(frag_dir)
    into_rel = _posix(into_path.relative_to(target))
    today_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    eff_heading = (args.heading or "").strip() or f"## Unreleased ({today_iso})"
    dry_run = bool(args.dry_run)
    keep = bool(args.keep)

    if not files:
        return (
            {
                "ok": True,
                "action": "rollup",
                "into": into_rel,
                "heading": eff_heading,
                "rolledUp": 0,
                "deleted": [],
                "kept": keep,
                "dryRun": dry_run,
                "section": "",
            },
            [f"interlinked fragment rollup: 0 pending fragments in {_posix(frag_dir.relative_to(target))}"],
            0,
        )

    items = [_parse_fragment_file(fp, target) for fp in files]
    section = _render_fragments_section(items, eff_heading)

    if into_path.is_file():
        existing_norm = (
            into_path.read_text(encoding="utf-8", errors="ignore")
            .replace("\r\n", "\n")
            .replace("\r", "\n")
        )
        mpos = existing_norm.find(FRAGMENT_MARKER)
        if mpos != -1:
            after_pos = mpos + len(FRAGMENT_MARKER)
            eol = existing_norm.find("\n", after_pos)
            if eol == -1:
                prefix = existing_norm
                suffix = ""
            else:
                prefix = existing_norm[:eol]
                suffix = existing_norm[eol + 1 :].lstrip("\n")
            if suffix.strip():
                updated_doc = f"{prefix}\n\n{section}\n\n{suffix.rstrip()}\n"
            else:
                updated_doc = f"{prefix}\n\n{section}\n"
        else:
            base_doc = existing_norm.rstrip()
            updated_doc = f"{base_doc}\n\n{section}\n" if base_doc else f"{section}\n"
    else:
        updated_doc = f"{section}\n"

    _write_text(into_path, updated_doc, newline, dry_run=dry_run)
    deleted_rels: list[str] = []
    if not keep:
        for fp in files:
            deleted_rels.append(_posix(fp.relative_to(target)))
            if not dry_run:
                fp.unlink()

    verb = "WOULD ROLLUP" if dry_run else "ROLLUP"
    return (
        {
            "ok": True,
            "action": "rollup",
            "into": into_rel,
            "heading": eff_heading,
            "rolledUp": len(items),
            "fragments": [it["path"] for it in items],
            "deleted": deleted_rels,
            "kept": keep,
            "dryRun": dry_run,
            "section": section,
        },
        [
            f"{verb}: {len(items)} fragment(s) -> {into_rel} "
            f"({'kept' if keep else ('would delete' if dry_run else 'deleted')} source fragments)"
        ],
        0,
    )


def cmd_fragment(args: argparse.Namespace) -> int:
    raw_target = getattr(args, "target", None)
    if not raw_target:
        raise SystemExit("Error: --target is required for 'fragment'")
    target = Path(raw_target).resolve()
    action = args.action
    as_json = bool(getattr(args, "json", False))
    dir_arg = getattr(args, "dir", "docs/fragments") or "docs/fragments"
    newline = _detect_newline(target)

    frag_dir = _resolve_within_target(target, dir_arg)
    if frag_dir is None:
        msg = f"Invalid fragment directory (path traversal outside target rejected): {dir_arg!r}"
        return _fragment_cmd_emit(as_json, {"ok": False, "error": msg}, [f"[ERR] {msg}"], 1)

    if action == "new":
        payload, lines_out, rc = _fragment_cmd_new(args, target, frag_dir, newline)
        return _fragment_cmd_emit(as_json, payload, lines_out, rc)
    if action == "list":
        payload, lines_out, rc = _fragment_cmd_list(target, frag_dir)
        return _fragment_cmd_emit(as_json, payload, lines_out, rc)
    if action == "preview":
        payload, lines_out, rc = _fragment_cmd_preview(args, target, frag_dir)
        return _fragment_cmd_emit(as_json, payload, lines_out, rc)
    if action == "rollup":
        payload, lines_out, rc = _fragment_cmd_rollup(args, target, frag_dir, newline)
        return _fragment_cmd_emit(as_json, payload, lines_out, rc)

    raise SystemExit(f"Error: unknown fragment action '{action}'")
