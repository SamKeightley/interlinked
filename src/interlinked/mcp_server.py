"""Strictly read-only 18-tool JSON-RPC 2.0 MCP stdio server."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, BinaryIO

from .core import (
    MCP_MAX_OUTPUT_BYTES,
    MCP_PROTOCOL_VERSION,
    TARGET_SKILL_RE,
    _did_you_mean,
    _load_manifest,
    _posix,
)
from .apply_and_verify import _evaluate_cochange, _evaluate_verify
from .upgrade_and_budget import _evaluate_budget, _evaluate_check_update
from .guard_and_hooks_install import _evaluate_guard
from .autonomy import _evaluate_autonomy_command, _evaluate_autonomy_show
from .runtime_hooks import _evaluate_receipt, _record_receipt
from .run_and_scan import _evaluate_scan_skills
from .map_and_impact import _evaluate_impact, _evaluate_map
from .tasks_and_doctor import _evaluate_doctor, _evaluate_tasks_read
from .inspect_and_ci import _evaluate_inspect
from .pr_and_fragments import _evaluate_pr_check
from .init_and_orchestrate import _evaluate_orchestrate_plan


def _cap_mcp_text(text: str, max_bytes: int = MCP_MAX_OUTPUT_BYTES) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    note = "\n... [truncated at 16 KB limit]"
    budget = max(0, max_bytes - len(note.encode("utf-8")))
    return raw[:budget].decode("utf-8", errors="ignore") + note


def _mcp_collect_catalog(kit_root: Path, manifest: dict[str, Any]) -> tuple[dict[str, Path], dict[str, Path]]:
    rules: dict[str, Path] = {}
    skills: dict[str, Path] = {}

    def register(target_rel: str, src_path: Path, alias: str | None = None) -> None:
        t = _posix(target_rel)
        if not src_path.is_file():
            return
        if t.startswith(".agents/rules/"):
            fname = Path(t).name
            stem = Path(t).stem
            rules[stem] = src_path
            rules[fname] = src_path
            if alias:
                rules.setdefault(alias, src_path)
        elif TARGET_SKILL_RE.match(t):
            sname = TARGET_SKILL_RE.match(t).group(1)  # type: ignore[union-attr]
            skills[sname] = src_path

    for item in manifest.get("core", []):
        register(item["target"], kit_root / item["source"])
    for group in ("packs", "domains"):
        for entry in manifest.get(group, []):
            mpath = kit_root / entry["manifest"]
            if not mpath.is_file():
                continue
            pdata = json.loads(mpath.read_text(encoding="utf-8"))
            for fitem in pdata.get("files", []):
                src = kit_root / fitem["source"]
                if not src.is_file():
                    src = mpath.parent / fitem["source"]
                register(fitem["target"], src, alias=entry["id"])
    return rules, skills


def _mcp_tools_spec() -> list[dict[str, Any]]:
    ro_hints = {
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
    return [
        {
            "name": "list_packs",
            "description": "List available stacks, domains, presets, and shims from interlinked manifest.json.",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            "annotations": ro_hints,
        },
        {
            "name": "read_rule",
            "description": "Read a named core, stack, or domain rule markdown file from kit-root.",
            "inputSchema": {
                "type": "object",
                "properties": {"name": {"type": "string", "description": "Rule name (e.g. 'engineering', 'rust', 'api-design')."}},
                "required": ["name"],
                "additionalProperties": False,
            },
            "annotations": ro_hints,
        },
        {
            "name": "read_skill",
            "description": "Read a named core or domain SKILL.md workflow from kit-root.",
            "inputSchema": {
                "type": "object",
                "properties": {"name": {"type": "string", "description": "Skill name (e.g. 'orient-codebase', 'mutation-tdd')."}},
                "required": ["name"],
                "additionalProperties": False,
            },
            "annotations": ro_hints,
        },
        {
            "name": "run_check",
            "description": "Run read-only interlinked verify/check validation on a target repository.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target repository directory (defaults to server --target)."},
                    "config": {"type": "string", "description": "Optional fitness.json path relative to target."},
                    "strictLedger": {"type": "boolean", "description": "Fail if assurance ledger has stale SHAs."},
                    "changed": {"type": "boolean", "description": "Only evaluate fitness rules against git-changed files."},
                    "base": {"type": "string", "description": "Optional git ref to diff against when changed=true."},
                },
                "additionalProperties": False,
            },
            "annotations": ro_hints,
        },
        {
            "name": "run_cochange",
            "description": "Run read-only temporal co-change radar on a target git repository.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target git repository directory (defaults to server --target)."},
                    "base": {"type": "string", "description": "Optional git ref to diff against."},
                    "minCommits": {"type": "integer", "description": "Minimum co-change commits (default 2)."},
                    "minConfidence": {"type": "number", "description": "Minimum co-change confidence 0-1 (default 0.6)."},
                    "maxCommits": {"type": "integer", "description": "Maximum commits to scan (default 200)."},
                    "files": {
                        "oneOf": [
                            {"type": "string"},
                            {"type": "array", "items": {"type": "string"}},
                        ],
                        "description": "Optional changed files override.",
                    },
                },
                "additionalProperties": False,
            },
            "annotations": ro_hints,
        },
        {
            "name": "check_update",
            "description": "Compare a repository's installed interlinked version against upstream manifest.json (read-only, non-blocking offline fallback).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target repository directory (defaults to server --target)."},
                    "upstreamUrl": {"type": "string", "description": "Optional upstream manifest.json HTTPS URL override."},
                    "timeout": {"type": "number", "description": "HTTP timeout in seconds (default 3.0)."},
                },
                "additionalProperties": False,
            },
            "annotations": ro_hints,
        },
        {
            "name": "context_budget",
            "description": "Measure always-loaded vs. on-demand lines, bytes, and estimated tokens across AGENTS.md, shims, skills frontmatter, and rules.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target repository directory (defaults to server --target)."},
                    "maxAlwaysTokens": {"type": "integer", "description": "Warning threshold for always-loaded floor tokens (default 2500)."},
                    "maxSkillDescChars": {"type": "integer", "description": "Warning threshold for SKILL.md description length (default 300)."},
                },
                "additionalProperties": False,
            },
            "annotations": ro_hints,
        },
        {
            "name": "run_guard",
            "description": "Run read-only secret, blocked-file, stealth-leak, task-lease, and posture hygiene scan on staged git changes or explicit paths.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target repository directory (defaults to server --target)."},
                    "staged": {"type": "boolean", "description": "Scan git staged changes (default true if scanPaths omitted)."},
                    "scanPaths": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Optional repo-relative file paths to scan for leaked secrets.",
                    },
                    "allowMain": {"type": "boolean", "description": "Allow commits on main/master during check."},
                    "allowMigrationEdit": {"type": "boolean", "description": "Allow modifying committed migration files during check."},
                    "owner": {"type": "string", "description": "Optional active agent owner ID for disjoint task file-lease validation."},
                },
                "additionalProperties": False,
            },
            "annotations": ro_hints,
        },
        {
            "name": "scan_skills",
            "description": "Audit rules, skills, shims, and skill scripts for supply-chain prompt injection, invisible Unicode, hidden HTML directives, exfiltration pipes, and markdown beacons.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target repository or pack directory (defaults to server --target)."},
                },
                "additionalProperties": False,
            },
            "annotations": ro_hints,
        },
        {
            "name": "repo_map",
            "description": "Generate a zero-dependency Personalized PageRank structural symbol map of a repository packed into a token budget.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target repository directory (defaults to server --target)."},
                    "maxTokens": {"type": "integer", "description": "Maximum token budget for packed map (default 1500)."},
                    "focus": {
                        "oneOf": [
                            {"type": "string"},
                            {"type": "array", "items": {"type": "string"}},
                        ],
                        "description": "Optional CSV string or list of files/paths to boost 5x in Personalized PageRank.",
                    },
                    "changed": {"type": "boolean", "description": "Boost git-changed files 5x in Personalized PageRank."},
                    "base": {"type": "string", "description": "Optional git ref to diff against when changed=true."},
                },
                "additionalProperties": False,
            },
            "annotations": ro_hints,
        },
        {
            "name": "list_tasks",
            "description": "Read the dependency-aware task DAG (.agents/tasks.json), compute the unblocked ready queue, and detect dependency cycles (read-only).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target repository directory (defaults to server --target)."},
                    "file": {"type": "string", "description": "Optional task DAG path relative to target (default .agents/tasks.json)."},
                    "status": {"type": "string", "description": "Optional status filter (open|in_progress|done|blocked)."},
                },
                "additionalProperties": False,
            },
            "annotations": ro_hints,
        },
        {
            "name": "run_doctor",
            "description": "Run the unified harness health dashboard (check, verify, budget, scan-skills, conditional guard, optional check-update) with a 0-100 score and remediation plan.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target repository directory (defaults to server --target)."},
                    "config": {"type": "string", "description": "Optional fitness.json path relative to target."},
                    "checkUpdate": {"type": "boolean", "description": "Include upstream version freshness check (default false)."},
                    "strict": {"type": "boolean", "description": "Require a perfect 100/100 score for ok=true (default false)."},
                },
                "additionalProperties": False,
            },
            "annotations": ro_hints,
        },
        {
            "name": "inspect_repo",
            "description": "Deterministically inspect a target repository (topology, matched stacks, domains, preset, candidate commands, traits, sharded/cursorignore candidates, and ready-to-edit varsTemplate) with zero disk writes.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target repository directory (defaults to server --target)."},
                },
                "additionalProperties": False,
            },
            "annotations": ro_hints,
        },
        {
            "name": "analyze_impact",
            "description": "Compute deterministic blast radius (direct and transitive reverse-import dependents, historical co-change partners, and affected test files) for modified or specified files.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target repository directory (defaults to server --target)."},
                    "files": {
                        "oneOf": [
                            {"type": "string"},
                            {"type": "array", "items": {"type": "string"}},
                        ],
                        "description": "Optional CSV string or list of repo-relative target files (defaults to git-changed files).",
                    },
                    "base": {"type": "string", "description": "Optional git ref to diff against when files are omitted."},
                    "depth": {"type": "integer", "description": "Maximum reverse-dependency traversal depth (default 2)."},
                },
                "additionalProperties": False,
            },
            "annotations": ro_hints,
        },
        {
            "name": "check_pr_scope",
            "description": "Evaluate deterministic PR scope isolation, non-lockfile LOC budget, review ease, worktree cleanliness, and readiness status (Ready-For-Draft-PR, Dirty-Worktree, Needs-Split, Blocked).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target git repository directory (defaults to server --target)."},
                    "base": {"type": "string", "description": "Optional git base ref to diff against (auto-resolves origin/main, origin/master, main, master, HEAD~1, HEAD if omitted)."},
                    "maxLoc": {"type": "integer", "description": "Maximum non-lockfile logic LOC changed before flagging oversized-pr (default 400)."},
                },
                "additionalProperties": False,
            },
            "annotations": ro_hints,
        },
        {
            "name": "plan_orchestration",
            "description": "Compute a deterministic read-only multi-agent orchestration plan: provably disjoint worker file-lease shards, co-change coupling preservation/warnings, Wave 0 shared boundary contracts, and <25-line Worker + Fresh-Context Two-Stage Gatekeeper Verifier briefs.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target repository directory (defaults to server --target)."},
                    "goal": {"type": "string", "description": "Engineering goal to partition across parallel workers and blind verifier."},
                    "files": {
                        "oneOf": [
                            {"type": "string"},
                            {"type": "array", "items": {"type": "string"}},
                        ],
                        "description": "Optional CSV string or list of repo-relative files to shard.",
                    },
                    "shards": {
                        "type": "string",
                        "description": "Optional explicit disjoint shard spec (e.g. 'worker-1:src/core/**,src/types.rs;worker-2:src/api/**').",
                    },
                    "workers": {
                        "type": "integer",
                        "description": "Maximum parallel worker shards (1-8, default 3).",
                    },
                },
                "required": ["goal"],
                "additionalProperties": False,
            },
            "annotations": ro_hints,
        },
        {
            "name": "autonomy_policy",
            "description": "Inspect the repository's per-repo autonomy level (0-4), effective command-family allowlist/denylist, and optionally dry-run evaluate a shell command string.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target repository directory (defaults to server --target)."},
                    "command": {"type": "string", "description": "Optional shell command line to dry-run evaluate against the repo's autonomy policy."},
                },
                "additionalProperties": False,
            },
            "annotations": ro_hints,
        },
        {
            "name": "session_receipt",
            "description": "Read tamper-evident interlinked Proof-of-Use telemetry (.agents/.receipt.json), installed hook layers, autonomy level, and compact verification footer.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target": {"type": "string", "description": "Target repository directory (defaults to server --target)."},
                },
                "additionalProperties": False,
            },
            "annotations": ro_hints,
        },
    ]


def _mcp_ok_result(text: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": _cap_mcp_text(text)}], "isError": False}


def _mcp_err_result(text: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": _cap_mcp_text(text)}], "isError": True}


def _mcp_resolve_target(arguments: dict[str, Any], default_target: Path) -> Path:
    return Path(arguments["target"]).resolve() if arguments.get("target") else default_target


def _mcp_parse_str_list(raw: Any) -> list[str] | None:
    if isinstance(raw, str):
        return [f.strip() for f in raw.split(",") if f.strip()]
    if isinstance(raw, list):
        return [str(f).strip() for f in raw if str(f).strip()]
    return None


def _mcp_handle_catalog_tool(
    kit_root: Path,
    manifest: dict[str, Any],
    name: str,
    arguments: dict[str, Any],
) -> dict[str, Any] | None:
    if name == "list_packs":
        summary = {
            "version": manifest.get("version"),
            "stacks": [
                {"id": p["id"], "name": p.get("name"), "detectFiles": p.get("detectFiles", [])}
                for p in manifest.get("packs", [])
            ],
            "domains": [{"id": d["id"], "name": d.get("name")} for d in manifest.get("domains", [])],
            "presets": manifest.get("presets", {}),
            "shims": [
                {"id": s["id"], "agent": s.get("agent"), "target": s.get("target")}
                for s in manifest.get("shims", [])
            ],
        }
        return _mcp_ok_result(json.dumps(summary, indent=2))

    if name == "read_rule":
        rname = str(arguments.get("name", "")).strip()
        if not rname or "/" in rname or "\\" in rname or ".." in rname:
            return _mcp_err_result(f"Invalid rule name: {rname!r}")
        rules, _ = _mcp_collect_catalog(kit_root, manifest)
        path = rules.get(rname) or rules.get(rname.removesuffix(".md"))
        if path is None:
            avail = sorted({k for k in rules if not k.endswith(".md")})
            hint = _did_you_mean(rname.removesuffix(".md"), avail)
            return _mcp_err_result(f"Unknown rule {rname!r}{hint}. Available rules: {', '.join(avail)}")
        return _mcp_ok_result(path.read_text(encoding="utf-8", errors="ignore"))

    if name == "read_skill":
        sname = str(arguments.get("name", "")).strip()
        if not sname or "/" in sname or "\\" in sname or ".." in sname:
            return _mcp_err_result(f"Invalid skill name: {sname!r}")
        _, skills = _mcp_collect_catalog(kit_root, manifest)
        path = skills.get(sname)
        if path is None:
            avail_sk = sorted(skills)
            hint = _did_you_mean(sname, avail_sk)
            return _mcp_err_result(f"Unknown skill {sname!r}{hint}. Available skills: {', '.join(avail_sk)}")
        return _mcp_ok_result(path.read_text(encoding="utf-8", errors="ignore"))

    return None


def _mcp_handle_analysis_tool(
    kit_root: Path,
    default_target: Path,
    name: str,
    arguments: dict[str, Any],
) -> dict[str, Any] | None:
    if name == "run_cochange":
        tgt = _mcp_resolve_target(arguments, default_target)
        payload = _evaluate_cochange(
            tgt,
            base=arguments.get("base"),
            min_commits=int(arguments.get("minCommits", 2)),
            min_confidence=float(arguments.get("minConfidence", 0.6)),
            max_commits=int(arguments.get("maxCommits", 200)),
            files_override=_mcp_parse_str_list(arguments.get("files")),
        )
        return _mcp_ok_result(json.dumps(payload, indent=2))

    if name == "context_budget":
        tgt = _mcp_resolve_target(arguments, default_target)
        payload = _evaluate_budget(
            tgt,
            max_always_tokens=int(arguments.get("maxAlwaysTokens", 2500)),
            max_skill_desc_chars=int(arguments.get("maxSkillDescChars", 300)),
        )
        return _mcp_ok_result(json.dumps(payload, indent=2))

    if name == "repo_map":
        tgt = _mcp_resolve_target(arguments, default_target)
        payload = _evaluate_map(
            tgt,
            max_tokens=int(arguments.get("maxTokens", 1500)),
            focus=_mcp_parse_str_list(arguments.get("focus")),
            changed=bool(arguments.get("changed", False)),
            base=arguments.get("base"),
        )
        return _mcp_ok_result(json.dumps(payload, indent=2))

    if name == "list_tasks":
        tgt = _mcp_resolve_target(arguments, default_target)
        payload = _evaluate_tasks_read(
            tgt,
            file_arg=arguments.get("file"),
            status_filter=arguments.get("status"),
        )
        return _mcp_ok_result(json.dumps(payload, indent=2))

    if name == "inspect_repo":
        tgt = _mcp_resolve_target(arguments, default_target)
        payload = _evaluate_inspect(tgt, kit_root=kit_root)
        return _mcp_ok_result(json.dumps(payload, indent=2))

    if name == "analyze_impact":
        tgt = _mcp_resolve_target(arguments, default_target)
        payload = _evaluate_impact(
            tgt,
            files_override=_mcp_parse_str_list(arguments.get("files")),
            base=arguments.get("base"),
            depth=int(arguments.get("depth", 2)),
        )
        return _mcp_ok_result(json.dumps(payload, indent=2))

    if name == "check_pr_scope":
        tgt = _mcp_resolve_target(arguments, default_target)
        payload = _evaluate_pr_check(
            tgt,
            base=arguments.get("base"),
            max_loc=int(arguments.get("maxLoc", 400)),
        )
        return _mcp_ok_result(json.dumps(payload, indent=2))

    return None


def _mcp_handle_governance_tool(
    kit_root: Path,
    default_target: Path,
    name: str,
    arguments: dict[str, Any],
) -> dict[str, Any] | None:
    if name == "run_check":
        tgt = _mcp_resolve_target(arguments, default_target)
        payload = _evaluate_verify(
            tgt,
            config_arg=arguments.get("config"),
            strict_ledger=bool(arguments.get("strictLedger", False)),
            changed=bool(arguments.get("changed", False)),
            base=arguments.get("base"),
        )
        return _mcp_ok_result(json.dumps(payload, indent=2))

    if name == "check_update":
        tgt = _mcp_resolve_target(arguments, default_target)
        payload = _evaluate_check_update(
            tgt,
            upstream_url=arguments.get("upstreamUrl"),
            kit_root=kit_root if not arguments.get("upstreamUrl") else None,
            timeout=float(arguments.get("timeout", 3.0)),
        )
        return _mcp_ok_result(json.dumps(payload, indent=2))

    if name == "run_guard":
        tgt = _mcp_resolve_target(arguments, default_target)
        raw_paths = arguments.get("scanPaths")
        scan_paths = [str(p) for p in raw_paths] if isinstance(raw_paths, list) else None
        staged = bool(arguments.get("staged", scan_paths is None))
        payload = _evaluate_guard(
            tgt,
            staged=staged,
            scan_paths=scan_paths,
            allow_main=bool(arguments.get("allowMain", False)),
            allow_migration_edit=bool(arguments.get("allowMigrationEdit", False)),
            owner=arguments.get("owner"),
        )
        return _mcp_ok_result(json.dumps(payload, indent=2))

    if name == "scan_skills":
        tgt = _mcp_resolve_target(arguments, default_target)
        payload = _evaluate_scan_skills(tgt, kit_root=kit_root)
        return _mcp_ok_result(json.dumps(payload, indent=2))

    if name == "run_doctor":
        tgt = _mcp_resolve_target(arguments, default_target)
        payload = _evaluate_doctor(
            tgt,
            config_arg=arguments.get("config"),
            check_update=bool(arguments.get("checkUpdate", False)),
            kit_root=kit_root,
            strict=bool(arguments.get("strict", False)),
        )
        return _mcp_ok_result(json.dumps(payload, indent=2))

    if name == "plan_orchestration":
        goal = str(arguments.get("goal", "")).strip()
        if not goal:
            return _mcp_err_result("Missing required 'goal' for plan_orchestration")
        tgt = _mcp_resolve_target(arguments, default_target)
        payload = _evaluate_orchestrate_plan(
            tgt,
            goal=goal,
            files_override=_mcp_parse_str_list(arguments.get("files")),
            shards_spec=arguments.get("shards"),
            workers=int(arguments.get("workers", 3)),
            write_tasks=False,
        )
        _record_receipt(tgt, "mcp:plan_orchestration", ok=bool(payload.get("ok")), detail=goal[:60], source="mcp")
        return _mcp_ok_result(json.dumps(payload, indent=2))

    if name == "autonomy_policy":
        tgt = _mcp_resolve_target(arguments, default_target)
        cmd_str = str(arguments.get("command", "") or "").strip()
        if cmd_str:
            payload = _evaluate_autonomy_command(tgt, cmd_str)
        else:
            payload = _evaluate_autonomy_show(tgt)
        _record_receipt(tgt, "mcp:autonomy_policy", ok=True, detail=cmd_str[:60], source="mcp")
        return _mcp_ok_result(json.dumps(payload, indent=2))

    if name == "session_receipt":
        tgt = _mcp_resolve_target(arguments, default_target)
        payload = _evaluate_receipt(tgt)
        return _mcp_ok_result(json.dumps(payload, indent=2))

    return None


def _mcp_call_tool(
    kit_root: Path,
    default_target: Path,
    manifest: dict[str, Any],
    name: str,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    res = _mcp_handle_catalog_tool(kit_root, manifest, name, arguments)
    if res is not None:
        return res
    res = _mcp_handle_analysis_tool(kit_root, default_target, name, arguments)
    if res is not None:
        return res
    res = _mcp_handle_governance_tool(kit_root, default_target, name, arguments)
    if res is not None:
        return res
    return _mcp_err_result(f"Unknown tool: {name}")


def _mcp_read_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, str]:
    while True:
        line = stream.readline()
        if not line:
            return None, "eof"
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith(b"{"):
            try:
                return json.loads(stripped.decode("utf-8")), "ndjson"
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                return {"__parse_error__": str(exc)}, "ndjson"
        if stripped.lower().startswith(b"content-length:"):
            try:
                length = int(stripped.split(b":", 1)[1].strip())
            except ValueError as exc:
                return {"__parse_error__": f"Invalid Content-Length: {exc}"}, "lsp"
            while True:
                hdr = stream.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = stream.read(length)
            if not body:
                return None, "eof"
            try:
                return json.loads(body.decode("utf-8")), "lsp"
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                return {"__parse_error__": str(exc)}, "lsp"
        return {"__parse_error__": f"Unsupported framing line: {stripped[:40]!r}"}, "ndjson"


def _mcp_write_message(stream: BinaryIO, payload: dict[str, Any], framing: str) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if framing == "lsp":
        stream.write(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body)
    else:
        stream.write(body + b"\n")
    stream.flush()


def run_mcp_server(
    kit_root: Path,
    default_target: Path,
    in_stream: BinaryIO | None = None,
    out_stream: BinaryIO | None = None,
) -> int:
    kit_root = kit_root.resolve()
    default_target = default_target.resolve()
    manifest = _load_manifest(kit_root)
    inp = in_stream if in_stream is not None else sys.stdin.buffer
    out = out_stream if out_stream is not None else sys.stdout.buffer

    while True:
        msg, framing = _mcp_read_message(inp)
        if msg is None:
            return 0
        if "__parse_error__" in msg:
            _mcp_write_message(
                out,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {msg['__parse_error__']}"},
                },
                framing,
            )
            continue

        req_id = msg.get("id")
        method = msg.get("method", "")
        params = msg.get("params") or {}

        # Notifications carry no id and must not receive a response.
        if "id" not in msg or method == "notifications/initialized":
            continue

        if method == "initialize":
            proto = params.get("protocolVersion")
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto if isinstance(proto, str) and proto else MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "interlinked", "version": manifest.get("version", "0.0.0")},
                },
            }
        elif method == "ping":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {}}
        elif method == "tools/list":
            resp = {"jsonrpc": "2.0", "id": req_id, "result": {"tools": _mcp_tools_spec()}}
        elif method == "tools/call":
            tname = params.get("name", "")
            targs = params.get("arguments") or {}
            if not isinstance(targs, dict):
                resp = {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Invalid params: 'arguments' must be an object"},
                }
            else:
                result = _mcp_call_tool(kit_root, default_target, manifest, str(tname), targs)
                resp = {"jsonrpc": "2.0", "id": req_id, "result": result}
        else:
            resp = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        _mcp_write_message(out, resp, framing)


def cmd_mcp(args: argparse.Namespace) -> int:
    return run_mcp_server(Path(args.kit_root), Path(args.target))
