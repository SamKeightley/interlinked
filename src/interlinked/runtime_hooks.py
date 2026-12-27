"""Proof-of-use receipt ledger, universal 8-CLI runtime hook dispatcher, and emit-mcp."""

from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
from pathlib import Path
from typing import Any

from .core import (
    CLI_FALLBACK_VERSION,
    EMBED_CLI_REL,
    LOCK_REL,
    MCP_REL,
    RECEIPT_HISTORY_CAP,
    RECEIPT_REL,
    _dedup,
    _detect_newline,
    _git_changed_files,
    _guard_patterns,
    _posix,
    _write_text,
)
from .apply_and_verify import _evaluate_check, _evaluate_verify, _git_dir
from .upgrade_and_budget import _load_posture
from .guard_and_hooks_install import _evaluate_guard, _is_constitution_path
from .autonomy import (
    _CONTROL_PLANE_PATH_RE,
    _evaluate_autonomy_command,
    _evaluate_autonomy_show,
    _load_autonomy_config,
)
from .tasks_and_doctor import _load_tasks_doc, _tasks_path


def _record_receipt(
    target: Path,
    command: str,
    *,
    ok: bool = True,
    detail: str = "",
    source: str = "cli",
) -> None:
    """Append a lightweight proof-of-use telemetry entry to gitignored .agents/.receipt.json."""
    try:
        target = target.resolve()
        agents_dir = target / ".agents"
        if not agents_dir.is_dir():
            return
        if not ((target / LOCK_REL).is_file() or (target / "AGENTS.md").is_file()):
            return
        rpath = target / RECEIPT_REL
        # Ensure ephemeral receipt never dirties git status even in repos without .gitignore entry
        gi = target / ".gitignore"
        has_gi_rule = gi.is_file() and RECEIPT_REL in gi.read_text(encoding="utf-8", errors="ignore")
        if not has_gi_rule:
            gdir = _git_dir(target)
            if gdir.is_dir():
                excl = gdir / "info" / "exclude"
                excl.parent.mkdir(parents=True, exist_ok=True)
                cur_ex = excl.read_text(encoding="utf-8", errors="ignore") if excl.is_file() else ""
                if RECEIPT_REL not in cur_ex.splitlines():
                    sep = "" if (not cur_ex or cur_ex.endswith("\n")) else "\n"
                    excl.write_text(cur_ex + sep + RECEIPT_REL + "\n", encoding="utf-8")
        entries: list[dict[str, Any]] = []
        if rpath.is_file():
            try:
                loaded = json.loads(rpath.read_text(encoding="utf-8"))
                if isinstance(loaded, dict) and isinstance(loaded.get("entries"), list):
                    entries = loaded["entries"]
            except (OSError, json.JSONDecodeError):
                entries = []
        utc_now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        entries.append(
            {
                "ts": utc_now,
                "command": command,
                "source": source,
                "ok": bool(ok),
                "detail": detail[:160],
            }
        )
        doc = {
            "schemaVersion": "1.0.0",
            "updatedAt": utc_now,
            "entries": entries[-RECEIPT_HISTORY_CAP:],
        }
        rpath.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    except OSError:
        pass


def _evaluate_receipt(target: Path) -> dict[str, Any]:
    target = target.resolve()
    lock_path = target / LOCK_REL
    version = CLI_FALLBACK_VERSION
    if lock_path.is_file():
        try:
            ld = json.loads(lock_path.read_text(encoding="utf-8"))
            if isinstance(ld, dict) and ld.get("interlinkedVersion"):
                version = str(ld["interlinkedVersion"])
        except (OSError, json.JSONDecodeError):
            pass

    auto = _evaluate_autonomy_show(target)
    rpath = target / RECEIPT_REL
    entries: list[dict[str, Any]] = []
    if rpath.is_file():
        try:
            loaded = json.loads(rpath.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("entries"), list):
                entries = [e for e in loaded["entries"] if isinstance(e, dict)]
        except (OSError, json.JSONDecodeError):
            entries = []

    distinct = _dedup([str(e.get("command", "")) for e in entries if e.get("command")])
    last_verified = next(
        (e.get("ts") for e in reversed(entries) if e.get("ok") and str(e.get("command", "")) in ("verify", "check", "doctor", "mcp:run_check", "mcp:run_doctor")),
        None,
    )
    last_guard = next(
        (e.get("ts") for e in reversed(entries) if e.get("ok") and str(e.get("command", "")) in ("guard", "mcp:run_guard")),
        None,
    )
    active_hooks = [k for k, v in auto["hooksInstalled"].items() if v]
    status = "ACTIVE" if entries else "UNUSED"
    ran_preview = ", ".join(distinct[-6:]) if distinct else "none"
    footer = (
        f"interlinked v{version} · autonomy=L{auto['level']}({auto['profile']}) · "
        f"hooks={','.join(active_hooks) or 'none'} · ran: {ran_preview}"
    )
    return {
        "ok": True,
        "target": str(target),
        "version": version,
        "posture": _load_posture(target),
        "autonomy": {"level": auto["level"], "profile": auto["profile"]},
        "hooks": auto["hooksInstalled"],
        "mcpConfigured": (target / MCP_REL).is_file(),
        "status": status,
        "totalInvocations": len(entries),
        "distinctCommands": distinct,
        "lastVerifiedAt": last_verified,
        "lastGuardAt": last_guard,
        "recentEntries": entries[-10:],
        "footer": footer,
    }


def cmd_receipt(args: argparse.Namespace) -> int:
    target = Path(args.target or ".").resolve()
    if getattr(args, "reset", False):
        rpath = target / RECEIPT_REL
        if rpath.is_file():
            rpath.unlink()
        if args.json:
            print(json.dumps({"ok": True, "reset": True}, indent=2))
        else:
            print("interlinked receipt: cleared .agents/.receipt.json")
        return 0
    payload = _evaluate_receipt(target)
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"interlinked receipt [{payload['status']}] ({payload['totalInvocations']} invocations)")
        print(f"  {payload['footer']}")
        print(f"  last_verified={payload['lastVerifiedAt'] or 'never'} | last_guard={payload['lastGuardAt'] or 'never'} | .mcp.json={payload['mcpConfigured']}")
    return 0


def _parse_hook_stdin(stdin_text: str) -> dict[str, Any]:
    """Parse hook stdin JSON safely, stripping Windows UTF-8 BOM (Cursor/PowerShell quirk)."""
    cleaned = stdin_text.lstrip("\ufeff").strip()
    if not cleaned:
        return {}
    try:
        loaded = json.loads(cleaned)
        return loaded if isinstance(loaded, dict) else {}
    except json.JSONDecodeError:
        return {}


def _evaluate_hook_session_start_msg(target: Path, runtime: str) -> str:
    rec = _evaluate_receipt(target)
    tpath = _tasks_path(target, None)
    ready_cnt = 0
    if tpath.is_file():
        try:
            tdoc = _load_tasks_doc(tpath)
            done_ids = {t.get("id") for t in tdoc.get("tasks", []) if t.get("status") == "done"}
            ready_cnt = sum(
                1
                for t in tdoc.get("tasks", [])
                if t.get("status") == "open" and all(d in done_ids for d in t.get("depends", []))
            )
        except (OSError, ValueError, json.JSONDecodeError):
            pass
    _record_receipt(target, f"hook:{runtime}:session-start", ok=True, detail=f"L{rec['autonomy']['level']}", source="hook")
    return (
        f"[interlinked v{rec['version']} | runtime={runtime} | autonomy=L{rec['autonomy']['level']}({rec['autonomy']['profile']}) "
        f"| posture={rec['posture']} | ready_tasks={ready_cnt}] "
        "Follow AGENTS.md and .agents/INDEX.md. Load only the skill that matches the current task. "
        "Keep Tier 1 cheap. Execute approved plans continuously without pausing between subtasks "
        "(record reversible [ASSUMPTION] defaults instead of stalling). Run `interlinked` gates "
        "(impact/orchestrate/run/verify/guard) and include the 1-line receipt footer on Tier 2/3 work."
    )


def _evaluate_hook_pre_tool(
    target: Path,
    runtime: str,
    *,
    kind: str,
    command: str = "",
    file_path: str = "",
    tool_name: str = "",
) -> dict[str, Any]:
    posture = _load_posture(target)
    auto = _load_autonomy_config(target)
    lvl = int(auto["level"])

    if auto.get("configError"):
        reason = f"Malformed .agents/autonomy.json (fail-closed): {auto['configError']}"
        _record_receipt(target, f"hook:{runtime}:pre-tool", ok=False, detail=reason[:120], source="hook")
        return {"decision": "deny", "reason": reason, "permissionOverrides": []}

    if kind == "edit":
        if posture == "locked":
            reason = f"[interlinked:locked] Blocked {tool_name or 'file edit'}: repository posture is 'locked'."
            _record_receipt(target, f"hook:{runtime}:pre-tool", ok=False, detail=reason[:120], source="hook")
            return {"decision": "deny", "reason": reason, "permissionOverrides": []}
        if file_path and lvl < 4 and _CONTROL_PLANE_PATH_RE.search(file_path):
            return {
                "decision": "ask",
                "reason": f"[interlinked:autonomy L{lvl}] Editing control-plane/auto-exec file '{file_path}' requires approval.",
                "permissionOverrides": [],
            }
        if posture == "raised" and file_path:
            fp_p = Path(file_path)
            try:
                rel_fp = _posix(fp_p.resolve().relative_to(target)) if fp_p.is_absolute() else _posix(fp_p)
            except ValueError:
                rel_fp = _posix(fp_p)
            if _is_constitution_path(rel_fp):
                reason = f"[interlinked:raised] Blocked unapproved edit on constitution file '{rel_fp}'."
                _record_receipt(target, f"hook:{runtime}:pre-tool", ok=False, detail=reason[:120], source="hook")
                return {"decision": "deny", "reason": reason, "permissionOverrides": []}
        if lvl < 2:
            return {
                "decision": "ask",
                "reason": f"[interlinked:autonomy L{lvl} ({auto['profile']})] Confirm file edit ({tool_name or file_path}).",
                "permissionOverrides": [],
            }
        return {"decision": "allow", "reason": "", "permissionOverrides": []}

    if kind == "command" and command:
        res = _evaluate_autonomy_command(target, command)
        if res["decision"] == "deny":
            _record_receipt(target, f"hook:{runtime}:pre-tool", ok=False, detail=res["reason"][:120], source="hook")
        elif "interlinked.py" in command:
            _record_receipt(target, f"hook:{runtime}:pre-tool", ok=True, detail="interlinked CLI", source="hook")
        if res["decision"] != "deny" and _guard_patterns()["git_commit"].search(command):
            grd = _evaluate_guard(target, staged=True)
            if not grd["ok"]:
                msgs = "; ".join(v["message"] for v in grd["violations"])
                reason = f"[interlinked:guard] Blocked git commit: {msgs}"
                _record_receipt(target, f"hook:{runtime}:pre-tool", ok=False, detail=reason[:120], source="hook")
                return {"decision": "deny", "reason": reason, "permissionOverrides": []}
        return {
            "decision": res["decision"],
            "reason": res["reason"],
            "permissionOverrides": res.get("permissionOverrides", []),
        }

    return {"decision": "allow", "reason": "", "permissionOverrides": []}


def _evaluate_hook_stop(target: Path, runtime: str, *, continuation_active: bool = False, termination_reason: str = "NO_TOOL_CALL") -> tuple[bool, str]:
    if continuation_active or termination_reason != "NO_TOOL_CALL":
        return False, ""
    auto = _load_autonomy_config(target)
    if auto["stopGate"] == "off":
        return False, ""
    changed = _git_changed_files(target)
    if not changed:
        return False, ""
    if any(_is_constitution_path(c) for c in changed):
        chk = _evaluate_check(target)
        if not chk["ok"]:
            reason = "[interlinked Stop Gate] Harness validation failed on modified governance files: " + "; ".join(chk["errors"][:3])
            _record_receipt(target, f"hook:{runtime}:stop", ok=False, detail=f"{len(chk['errors'])} check errors", source="hook")
            return True, reason
    if auto["stopGate"] == "enforce":
        ver = _evaluate_verify(target, changed=True)
        if not ver["ok"]:
            errs = ver["errors"][:2] + [v["message"] for v in ver.get("fitnessViolations", [])[:2]]
            reason = "[interlinked Stop Gate] Fix changed-file fitness violations before finishing: " + "; ".join(errs)
            _record_receipt(target, f"hook:{runtime}:stop", ok=False, detail="fitness violations", source="hook")
            return True, reason
    return False, ""


def _extract_tool_action(runtime: str, payload: dict[str, Any]) -> tuple[str, str, str, str]:
    """Extract (kind='command'|'edit'|'other', command, file_path, tool_name) across all 8 agent runtimes."""
    edit_names = {
        "edit",
        "write",
        "multiedit",
        "notebookedit",
        "edit_file",
        "write_file",
        "replace",
        "replace_file_content",
        "multi_replace_file_content",
        "applypatch",
        "apply_patch",
        "pre_write_code",
        "create_file",
    }
    cmd_names = {"bash", "run_command", "run_shell_command", "shell", "terminal", "powershell", "pre_run_command"}

    if runtime == "antigravity":
        tcall = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
        tname = str(tcall.get("name", "") or "").strip()
        targs = tcall.get("args") if isinstance(tcall.get("args"), dict) else {}
    elif runtime == "cursor":
        if "command" in payload or str(payload.get("hook_event_name", "")) == "beforeShellExecution":
            return "command", str(payload.get("command", "") or "").strip(), "", "beforeShellExecution"
        return "other", "", str(payload.get("file_path", "") or ""), str(payload.get("hook_event_name", ""))
    elif runtime == "windsurf":
        tinfo = payload.get("tool_info") if isinstance(payload.get("tool_info"), dict) else {}
        if "command_line" in tinfo or "command" in tinfo:
            return "command", str(tinfo.get("command_line") or tinfo.get("command") or "").strip(), "", "pre_run_command"
        if "file_path" in tinfo or "path" in tinfo:
            return "edit", "", str(tinfo.get("file_path") or tinfo.get("path") or "").strip(), "pre_write_code"
        return "other", "", "", ""
    elif runtime == "copilot":
        tname = str(payload.get("toolName") or payload.get("tool_name") or "").strip()
        raw_args = payload.get("toolArgs") if "toolArgs" in payload else payload.get("tool_input", {})
        if isinstance(raw_args, str):
            try:
                targs = json.loads(raw_args)
                if not isinstance(targs, dict):
                    targs = {"command": raw_args}
            except json.JSONDecodeError:
                targs = {"command": raw_args}
        elif isinstance(raw_args, dict):
            targs = raw_args
        else:
            targs = {}
    elif runtime == "opencode":
        tname = str(payload.get("tool") or payload.get("tool_name") or "").strip()
        targs = payload.get("args") if isinstance(payload.get("args"), dict) else {}
    else:
        # claude, codex, gemini
        tname = str(payload.get("tool_name") or payload.get("toolName") or "").strip()
        targs = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}

    tlow = tname.lower()
    if tlow in edit_names:
        fp = str(targs.get("file_path") or targs.get("filePath") or targs.get("path") or targs.get("Path") or targs.get("TargetFile") or "").strip()
        return "edit", "", fp, tname
    if tlow in cmd_names or "command" in targs or "CommandLine" in targs:
        cmd = str(targs.get("CommandLine") or targs.get("command") or targs.get("cmd") or "").strip()
        return "command", cmd, "", tname
    return "other", "", "", tname


def _cursor_host_can_prompt_for_approval() -> bool:
    """Return False when this Cursor host cannot present a hook approval prompt.

    Cloud/background agents auto-run tools and reject `permission: ask` with a
    hard block. Local IDE sessions can still prompt, so they keep `ask`.
    """
    conv = str(os.environ.get("CURSOR_CONVERSATION_ID") or "").strip().lower()
    if conv.startswith("bc-"):
        return False
    if os.environ.get("CURSOR_AGENT_WORKER_ID") or os.environ.get("CURSOR_WORKER_POOL_NAME"):
        return False
    return True


def _cursor_hook_permission(decision: str, reason: str) -> tuple[str, str]:
    """Map Cursor hook decisions onto permissions this host can enforce."""
    if decision != "ask" or _cursor_host_can_prompt_for_approval():
        return decision, reason
    mapped = (reason or "Command requires approval.").rstrip()
    mapped += (
        " This Cursor host cannot present an approval prompt, so the command was denied. "
        'Allow the command family with `python .agents/interlinked.py autonomy allow "<family>"` '
        "if it should run unattended."
    )
    return "deny", mapped


def _dispatch_runtime_hook(target: Path, runtime: str, event_name: str, stdin_text: str) -> tuple[int, dict[str, Any], str]:
    """Unified multi-runtime hook dispatcher returning (exit_code, stdout_json_dict, stderr_msg)."""
    target = target.resolve()
    rt = runtime.strip().lower()
    ev = event_name.strip().lower()
    payload = _parse_hook_stdin(stdin_text)

    if ev == "session-start":
        msg = _evaluate_hook_session_start_msg(target, rt)
        if rt == "antigravity":
            return 0, {"injectSteps": [{"systemMessage": {"systemMessage": msg}}]}, ""
        if rt == "claude":
            return 0, {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": msg}}, ""
        if rt == "codex":
            return 0, {"additionalContext": msg}, ""
        if rt in ("gemini", "opencode"):
            return 0, {"systemMessage": msg}, ""
        return 0, {}, ""

    if ev == "pre-tool":
        kind, cmd, fp, tname = _extract_tool_action(rt, payload)
        res: dict[str, Any]
        if kind == "other":
            auto = _load_autonomy_config(target)
            lvl = int(auto.get("level", 2))
            tlow = (tname or "").lower()
            mutating = any(tok in tlow for tok in ("write", "edit", "delete", "remove", "apply", "patch", "create", "move"))
            if mutating and lvl <= 2:
                res = {
                    "decision": "ask",
                    "reason": f"[interlinked:autonomy L{lvl}] Unmapped mutating tool '{tname}' requires approval.",
                    "permissionOverrides": [],
                }
            else:
                return 0, {}, ""
        else:
            res = _evaluate_hook_pre_tool(target, rt, kind=kind, command=cmd, file_path=fp, tool_name=tname)
        dec = res["decision"]
        reason = res["reason"]

        if rt == "antigravity":
            out: dict[str, Any] = {"decision": dec}
            if reason:
                out["reason"] = reason
            if res.get("permissionOverrides"):
                out["permissionOverrides"] = res["permissionOverrides"]
            return 0, out, ""

        if rt == "claude":
            if dec == "deny":
                return 2, {}, reason
            return 0, {
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": dec,
                    "permissionDecisionReason": reason,
                }
            }, ""

        if rt == "cursor":
            dec, reason = _cursor_hook_permission(dec, reason)
            out_c = {"permission": dec, "user_message": reason, "agent_message": reason}
            return (2 if dec == "deny" else 0), out_c, (reason if dec == "deny" else "")

        if rt == "opencode":
            return 0, {"decision": dec, "reason": reason}, ""

        if rt == "gemini":
            if dec == "deny":
                return 0, {"decision": "deny", "reason": reason, "systemMessage": reason}, ""
            return 0, {"decision": "allow"}, ""

        if rt == "codex":
            if dec == "deny":
                return 2, {}, reason
            return 0, {"decision": dec, "reason": reason}, ""

        if rt == "copilot":
            # Copilot preToolUse is fail-closed on non-zero exit -> ALWAYS exit 0 with permissionDecision JSON
            return 0, {"permissionDecision": dec, "permissionDecisionReason": reason}, ""

        if rt == "windsurf":
            if dec == "deny":
                return 2, {}, reason
            return 0, {}, ""

        return 0, {}, ""

    if ev == "post-tool":
        kind, cmd, _, _ = _extract_tool_action(rt, payload)
        err = str(payload.get("error", "") or "").strip()
        if kind == "command" and "interlinked.py" in cmd:
            _record_receipt(target, f"hook:{rt}:post-tool", ok=(not err), detail=cmd[:100], source="hook")
        return 0, {}, ""

    if ev == "stop":
        cont_active = bool(payload.get("continuationActive") or payload.get("stop_hook_active"))
        term_reason = str(payload.get("terminationReason", "NO_TOOL_CALL") or "NO_TOOL_CALL")
        should_cont, reason = _evaluate_hook_stop(target, rt, continuation_active=cont_active, termination_reason=term_reason)
        if not should_cont:
            return 0, {}, ""
        if rt == "antigravity":
            return 0, {"decision": "continue", "reason": reason}, ""
        if rt in ("claude", "codex"):
            return 2, {"decision": "block", "reason": reason}, reason
        if rt == "gemini":
            return 0, {"decision": "deny", "reason": reason}, ""
        if rt == "cursor":
            return 0, {"followup_message": reason}, ""
        if rt == "opencode":
            return 0, {"decision": "continue", "reason": reason}, ""
        return 0, {}, ""

    return 0, {}, ""


def _handle_antigravity_hook(target: Path, event_name: str, stdin_text: str) -> dict[str, Any]:
    """Backward-compatible wrapper around _dispatch_runtime_hook for Antigravity."""
    _, out, _ = _dispatch_runtime_hook(target, "antigravity", event_name, stdin_text)
    return out


def cmd_hook(args: argparse.Namespace) -> int:
    target = Path(args.target or ".").resolve()
    stdin_text = sys.stdin.read() if not sys.stdin.isatty() else ""
    runtime = getattr(args, "runtime", "antigravity") or "antigravity"
    rc, result, err_msg = _dispatch_runtime_hook(target, runtime, args.event, stdin_text)
    if result or rc == 0:
        sys.stdout.write(json.dumps(result) + "\n")
    if err_msg:
        print(err_msg, file=sys.stderr)
    return rc


def cmd_emit_mcp(args: argparse.Namespace) -> int:
    target = Path(args.target or ".").resolve()
    out_path = target / args.out
    data: dict[str, Any] = {}
    if out_path.is_file():
        try:
            loaded = json.loads(out_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, json.JSONDecodeError) as exc:
            raise SystemExit(f"Error: invalid JSON in {out_path}: {exc}")

    servers = data.setdefault("mcpServers", {})
    if not isinstance(servers, dict):
        raise SystemExit(f"Error: 'mcpServers' in {out_path} must be a JSON object")

    servers["interlinked"] = {
        "command": "python",
        "args": [EMBED_CLI_REL, "mcp", "--target", "."],
    }
    agy_snippet = {
        "mcpServers": {
            f"interlinked-{target.name}": {
                "command": "python",
                "args": [str((target / EMBED_CLI_REL).resolve()), "mcp", "--target", str(target)],
            }
        }
    }
    _write_text(out_path, json.dumps(data, indent=2) + "\n", _detect_newline(target), dry_run=bool(args.dry_run))
    payload = {
        "ok": True,
        "path": _posix(args.out),
        "dryRun": bool(args.dry_run),
        "antigravityGlobalSnippet": agy_snippet,
    }
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(f"{'WOULD WRITE' if args.dry_run else 'WRITE'}: {args.out}")
        print("Antigravity global ~/.gemini/config/mcp_config.json snippet:")
        print(json.dumps(agy_snippet, indent=2))
    return 0
