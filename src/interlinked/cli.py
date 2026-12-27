"""JSON Schema emitter (schema) and top-level argparse CLI entrypoint (main)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .core import (
    CLI_FALLBACK_VERSION,
    FITNESS_REL,
    HOOK_RUNTIMES,
    MCP_REL,
    SUBCOMMAND_ALIASES,
    VALID_FRAGMENT_KINDS,
    VALID_POSTURES,
    _did_you_mean,
)
from .apply_and_verify import (
    cmd_apply,
    cmd_cochange,
    cmd_validate_pack,
    cmd_verify,
    run_check,
)
from .mcp_server import cmd_mcp
from .upgrade_and_budget import cmd_budget, cmd_check_update, cmd_upgrade
from .guard_and_hooks_install import cmd_guard, cmd_install_hooks, cmd_posture
from .autonomy import cmd_autonomy
from .runtime_hooks import (
    _record_receipt,
    cmd_emit_mcp,
    cmd_hook,
    cmd_receipt,
)
from .run_and_scan import cmd_run, cmd_scan_skills
from .map_and_impact import cmd_impact, cmd_map
from .tasks_and_doctor import VALID_TASK_STATUSES, cmd_doctor, cmd_tasks
from .inspect_and_ci import cmd_emit_ci, cmd_inspect
from .pr_and_fragments import cmd_fragment, cmd_pr_check
from .init_and_orchestrate import cmd_init, cmd_orchestrate
from .ui_and_tui import cmd_ui, run_tui


JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"


def _command_json_schemas() -> dict[str, dict[str, Any]]:
    return {
        "doctor": {
            "$schema": JSON_SCHEMA_DRAFT_2020_12,
            "$id": "https://github.com/SamKeightley/interlinked/schemas/doctor.json",
            "title": "interlinked doctor --json output",
            "type": "object",
            "required": ["ok", "target", "score", "grade", "strict", "deductions", "remediations", "sensors"],
            "properties": {
                "ok": {"type": "boolean"},
                "target": {"type": "string"},
                "score": {"type": "integer", "minimum": 0, "maximum": 100},
                "grade": {"type": "string", "enum": ["A", "B", "C", "D", "F"]},
                "strict": {"type": "boolean"},
                "deductions": {"type": "array", "items": {"type": "object"}},
                "remediations": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["priority", "category", "action"],
                        "properties": {
                            "priority": {"type": "integer"},
                            "category": {"type": "string"},
                            "action": {"type": "string"},
                        },
                    },
                },
                "sensors": {"type": "object"},
            },
        },
        "autonomy": {
            "$schema": JSON_SCHEMA_DRAFT_2020_12,
            "$id": "https://github.com/SamKeightley/interlinked/schemas/autonomy.json",
            "title": "interlinked autonomy (test/simulate/show) --json output",
            "type": "object",
            "required": ["ok", "level", "profile"],
            "properties": {
                "ok": {"type": "boolean"},
                "decision": {"type": "string", "enum": ["allow", "ask", "deny"]},
                "reason": {"type": "string"},
                "level": {"type": "integer", "minimum": 0, "maximum": 4},
                "profile": {"type": "string"},
                "families": {"type": "array", "items": {"type": "string"}},
                "matchedRule": {"type": ["string", "null"]},
                "homographWarning": {"type": ["string", "null"]},
                "configError": {"type": ["string", "null"]},
                "simulated": {"type": "boolean"},
                "command": {"type": "string"},
                "permissionOverrides": {"type": "array", "items": {"type": "string"}},
            },
        },
        "receipt": {
            "$schema": JSON_SCHEMA_DRAFT_2020_12,
            "$id": "https://github.com/SamKeightley/interlinked/schemas/receipt.json",
            "title": "interlinked receipt --json output",
            "type": "object",
            "required": ["ok", "target", "version", "posture", "autonomy", "hooks", "status", "totalInvocations", "footer"],
            "properties": {
                "ok": {"type": "boolean"},
                "target": {"type": "string"},
                "version": {"type": "string"},
                "posture": {"type": "string", "enum": list(VALID_POSTURES)},
                "autonomy": {"type": "object"},
                "hooks": {"type": "object"},
                "mcpConfigured": {"type": "boolean"},
                "status": {"type": "string", "enum": ["ACTIVE", "UNUSED"]},
                "totalInvocations": {"type": "integer", "minimum": 0},
                "distinctCommands": {"type": "array", "items": {"type": "string"}},
                "lastVerifiedAt": {"type": ["string", "null"]},
                "lastGuardAt": {"type": ["string", "null"]},
                "recentEntries": {"type": "array", "items": {"type": "object"}},
                "footer": {"type": "string"},
            },
        },
        "tasks": {
            "$schema": JSON_SCHEMA_DRAFT_2020_12,
            "$id": "https://github.com/SamKeightley/interlinked/schemas/tasks.json",
            "title": "interlinked tasks --json output",
            "type": "object",
            "required": ["ok"],
            "properties": {
                "ok": {"type": "boolean"},
                "action": {"type": "string"},
                "target": {"type": "string"},
                "file": {"type": "string"},
                "exists": {"type": "boolean"},
                "counts": {"type": "object"},
                "cycles": {"type": "array", "items": {"type": "array", "items": {"type": "string"}}},
                "staleLeases": {"type": "array", "items": {"type": "object"}},
                "reclaimedLeases": {"type": "array", "items": {"type": "object"}},
                "ready": {"type": "array", "items": {"type": "object"}},
                "tasks": {"type": "array", "items": {"type": "object"}},
                "task": {"type": "object"},
                "tree": {"type": "string"},
            },
        },
        "check": {
            "$schema": JSON_SCHEMA_DRAFT_2020_12,
            "$id": "https://github.com/SamKeightley/interlinked/schemas/check.json",
            "title": "interlinked check --json output",
            "type": "object",
            "required": ["ok", "target", "errors", "warnings", "stats"],
            "properties": {
                "ok": {"type": "boolean"},
                "target": {"type": "string"},
                "errors": {"type": "array", "items": {"type": "string"}},
                "warnings": {"type": "array", "items": {"type": "string"}},
                "stats": {
                    "type": "object",
                    "required": ["agentsLines", "rules", "skills", "shims", "posture"],
                    "properties": {
                        "agentsLines": {"type": "integer", "minimum": 0},
                        "rules": {"type": "integer", "minimum": 0},
                        "skills": {"type": "integer", "minimum": 0},
                        "shims": {"type": "integer", "minimum": 0},
                        "checkedMarkdownFiles": {"type": "integer", "minimum": 0},
                        "posture": {"type": "string"},
                        "retireTags": {"type": "integer", "minimum": 0},
                        "expiredRetireTags": {"type": "integer", "minimum": 0},
                        "managedBlocks": {"type": "integer", "minimum": 0},
                    },
                },
            },
        },
        "scan-skills": {
            "$schema": JSON_SCHEMA_DRAFT_2020_12,
            "$id": "https://github.com/SamKeightley/interlinked/schemas/scan-skills.json",
            "title": "interlinked scan-skills --json output",
            "type": "object",
            "required": ["ok", "target", "scannedFiles", "counts", "skills", "findings"],
            "properties": {
                "ok": {"type": "boolean"},
                "target": {"type": "string"},
                "scannedFiles": {"type": "integer", "minimum": 0},
                "counts": {
                    "type": "object",
                    "required": ["critical", "high", "total"],
                    "properties": {
                        "critical": {"type": "integer", "minimum": 0},
                        "high": {"type": "integer", "minimum": 0},
                        "total": {"type": "integer", "minimum": 0},
                    },
                },
                "skills": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["file", "name", "disableModelInvocation", "userInvocable", "valid"],
                        "properties": {
                            "file": {"type": "string"},
                            "name": {"type": "string"},
                            "disableModelInvocation": {"type": ["boolean", "null"]},
                            "userInvocable": {"type": ["boolean", "null"]},
                            "valid": {"type": "boolean"},
                        },
                    },
                },
                "findings": {"type": "array", "items": {"type": "object"}},
            },
        },
    }


def cmd_schema(args: argparse.Namespace) -> int:
    schemas = _command_json_schemas()
    cmd_name = getattr(args, "command_name", None)
    if cmd_name:
        key = str(cmd_name).strip().lower()
        if key not in schemas:
            hint = _did_you_mean(key, sorted(schemas.keys()))
            msg = f"Unknown schema command '{cmd_name}' (supported: {', '.join(sorted(schemas.keys()))}){hint}"
            print(json.dumps({"ok": False, "error": msg}, indent=2))
            return 1
        print(json.dumps(schemas[key], indent=2))
        return 0
    bundle = {
        "$schema": JSON_SCHEMA_DRAFT_2020_12,
        "$id": "https://github.com/SamKeightley/interlinked/schemas/all.json",
        "title": "interlinked CLI JSON Output Schemas",
        "version": CLI_FALLBACK_VERSION,
        "commands": sorted(schemas.keys()),
        "$defs": {k: {dk: dv for dk, dv in v.items() if dk != "$schema"} for k, v in schemas.items()},
    }
    print(json.dumps(bundle, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    default_kit = str(Path(__file__).resolve().parent)
    p = argparse.ArgumentParser(
        prog="interlinked",
        description=(
            "interlinked zero-arg TUI wizard, init, apply, inspect, orchestrate, autonomy, hook, receipt, "
            "emit-mcp, schema, ui, check, check-update, verify, budget, guard, pr-check, fragment, posture, "
            "install-hooks, cochange, impact, validate-pack, run, scan-skills, map, tasks, doctor, emit-ci, "
            "upgrade, and 18-tool read-only MCP CLI"
        ),
    )
    sub = p.add_subparsers(dest="command", required=False)

    pinit = sub.add_parser("init", help="Zero-JSON one-command repository bootstrap with automatic discovery")
    pinit.add_argument("--target", default=".")
    pinit.add_argument("--kit-root", default=default_kit)
    pinit.add_argument("-y", "--yes", action="store_true", help="Non-interactive confirmation flag")
    pinit.add_argument("--preset", default=None, help="Optional domain preset ID override")
    pinit.add_argument("--packs", default=None, help="Optional comma-separated stack pack IDs override")
    pinit.add_argument("--domains", default=None, help="Optional comma-separated domain pack IDs override")
    pinit.add_argument("--shims", default=None, help="Optional comma-separated agent shim IDs override")
    pinit.add_argument("--posture", choices=VALID_POSTURES, default=None, help="Security posture tier: standard, raised, or locked")
    pinit.add_argument("--single-agent", action="store_true", help="Set multiAgentDefault=false in lockfile")
    pinit.add_argument("--emit-commands", action="store_true", help="Emit / slash-command shims for Claude, Windsurf, and Copilot")
    pinit.add_argument("--emit-agents", action="store_true", help="Emit native subagent role shims (.claude/agents/*.md)")
    pinit.add_argument("--no-emit-agents", action="store_true", help="Disable emitting native subagent role shims")
    pinit.add_argument("--emit-glob-shims", action="store_true", help="Emit path-scoped glob rule shims")
    pinit.add_argument("--stealth", action="store_true", help="Mode 4 Stealth: exclude managed paths via .git/info/exclude")
    pinit.add_argument("--save-defaults", action="store_true", help="Save flags as personal global defaults (~/.interlinked.json)")
    pinit.add_argument("--defaults-path", default=None, help="Custom personal defaults file path (default: ~/.interlinked.json)")
    pinit.add_argument("--dry-run", action="store_true")
    pinit.add_argument("--force", action="store_true")
    pinit.add_argument("--vendor-fallback", action="store_true", help="Vendor .agents/interlinked.py for airgap/stealth fallback")
    pinit.add_argument("--json", action="store_true")
    pinit.set_defaults(func=cmd_init)

    pa = sub.add_parser("apply", help="Apply core templates, shims, packs, overlays, and lockfile")
    pa.add_argument("--vars", required=True)
    pa.add_argument("--target", required=True)
    pa.add_argument("--kit-root", default=default_kit)
    pa.add_argument("--overlay", default=None, help="Optional organization overlay directory containing manifest.json")
    pa.add_argument("--posture", choices=VALID_POSTURES, default=None, help="Security posture tier: standard, raised, or locked")
    pa.add_argument("--stealth", action="store_true", help="Mode 4 Stealth: exclude managed paths via .git/info/exclude without touching .gitignore")
    pa.add_argument("--dry-run", action="store_true")
    pa.add_argument("--single-agent", action="store_true", help="Set multiAgentDefault=false in lockfile")
    pa.add_argument("--emit-commands", action="store_true", help="Emit / slash-command shims for Claude, Windsurf, and Copilot")
    pa.add_argument("--emit-agents", action="store_true", help="Emit native subagent role shims (.claude/agents/*.md)")
    pa.add_argument("--no-emit-agents", action="store_true", help="Disable emitting native subagent role shims")
    pa.add_argument("--emit-glob-shims", action="store_true")
    pa.add_argument("--no-embed-cli", action="store_true", help="Do not vendor interlinked.py into .agents/interlinked.py")
    pa.add_argument("--vendor-fallback", action="store_true", help="Vendor .agents/interlinked.py for airgap/stealth fallback")
    pa.add_argument("--no-seed-fitness", action="store_true", help="Do not seed pack fitnessDefaults into .agents/fitness.json")
    pa.add_argument("--force", action="store_true")
    pa.set_defaults(func=cmd_apply)

    porch = sub.add_parser("orchestrate", help="Deterministic multi-agent sharding, brief generator, and fan-in gatekeeper")
    porch.add_argument("--target", default=".")
    osub = porch.add_subparsers(dest="action", required=True)

    def _add_orch_common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--target", default=argparse.SUPPRESS)
        sp.add_argument("--json", action="store_true")

    po_plan = osub.add_parser("plan", help="Partition work into provably disjoint worker shards + Wave 0/1/2 briefs")
    _add_orch_common(po_plan)
    po_plan.add_argument("--goal", required=True, help="Engineering goal to partition across parallel workers")
    po_plan.add_argument("--files", default=None, help="Optional comma-separated repo-relative files or globs to shard")
    po_plan.add_argument("--shards", default=None, help="Optional explicit disjoint shard spec (e.g. 'worker-1:src/core/**;worker-2:src/api/**')")
    po_plan.add_argument("--workers", type=int, default=3, help="Maximum parallel worker shards (1-8, default: 3)")
    po_plan.add_argument("--write-tasks", action="store_true", help="Write/merge Wave 0/1/2 tasks and leases into .agents/tasks.json")

    po_verify = osub.add_parser("verify", help="Post-worker deterministic fan-in gatekeeper (leases, tasks, verify, cochange, pr-check)")
    _add_orch_common(po_verify)
    po_verify.add_argument("--base", default=None, help="Optional git base ref to diff against")
    po_verify.add_argument("--strict", action="store_true", help="Exit 1 unless verdict is VERIFIED_PASS")

    po_status = osub.add_parser("status", help="Summarize multiAgentDefault, active waves, file leases, and readiness")
    _add_orch_common(po_status)

    porch.set_defaults(func=cmd_orchestrate)

    pui = sub.add_parser("ui", help="Launch local zero-dependency Visual Control Center dashboard")
    pui.add_argument("--target", default=".")
    pui.add_argument("--kit-root", default=default_kit)
    pui.add_argument("--host", default="127.0.0.1", help="Bind address (loopback-only unless --allow-remote)")
    pui.add_argument("--port", type=int, default=8765, help="Bind port (default: 8765; 0 for ephemeral)")
    pui.add_argument("--no-open", action="store_true", help="Do not automatically open the URL in a browser")
    pui.add_argument("--allow-remote", action="store_true", help="Explicitly permit binding a non-loopback host")
    pui.set_defaults(func=cmd_ui)

    pins = sub.add_parser("inspect", help="Deterministically auto-inspect a repository and emit a ready-to-edit vars.json template")
    pins.add_argument("--target", required=True)
    pins.add_argument("--kit-root", default=default_kit)
    pins.add_argument("--defaults", default=None, help="Optional personal defaults JSON path (defaults to ~/.interlinked.json if present)")
    pins.add_argument("--emit-vars", default=None, help="Optional output path to write generated vars.json template")
    pins.add_argument("--json", action="store_true")
    pins.set_defaults(func=cmd_inspect)

    pc = sub.add_parser("check", help="Deterministically validate an interlinked repository")
    pc.add_argument("--target", required=True)
    pc.add_argument("--strict-ledger", action="store_true")
    pc.add_argument("--json", action="store_true")
    pc.set_defaults(func=lambda a: run_check(Path(a.target), a.strict_ledger, a.json))

    pv = sub.add_parser("verify", help="Run check assertions plus declarative .agents/fitness.json rules")
    pv.add_argument("--target", required=True)
    pv.add_argument("--config", default=FITNESS_REL, help="Path to fitness.json (default: .agents/fitness.json)")
    pv.add_argument("--strict-ledger", action="store_true")
    pv.add_argument("--changed", action="store_true", help="Evaluate fitness rules only on git-changed files")
    pv.add_argument("--base", default=None, help="Optional git ref to diff against when --changed is active")
    pv.add_argument("--json", action="store_true")
    pv.set_defaults(func=cmd_verify)

    pb = sub.add_parser("budget", help="Measure always-loaded vs. on-demand context token rent")
    pb.add_argument("--target", required=True)
    pb.add_argument("--max-always-tokens", type=int, default=6000)
    pb.add_argument("--max-skill-desc-chars", type=int, default=160)
    pb.add_argument("--strict", action="store_true", help="Exit non-zero if any context budget threshold is exceeded")
    pb.add_argument("--json", action="store_true")
    pb.set_defaults(func=cmd_budget)

    pg = sub.add_parser("guard", help="Deterministic secret, blocked-file, AI-trailer, and posture gate")
    pg.add_argument("--target", required=True)
    pg.add_argument("--staged", action="store_true", help="Scan staged git diff, branch, stealth paths, and secrets")
    pg.add_argument("--commit-msg", default=None, help="Path to commit message file to verify (blocks AI attribution trailers)")
    pg.add_argument("--scan-paths", default=None, help="Comma-separated repo-relative file paths to scan for secrets")
    pg.add_argument("--redact-stdin", action="store_true", help="Read stdin and output secret-redacted text to stdout")
    pg.add_argument("--claude-hook", action="store_true", help="Process Claude Code PreToolUse hook JSON on stdin (exit 2 blocks)")
    pg.add_argument("--allow-main", action="store_true", help="Allow direct commits on main/master")
    pg.add_argument("--allow-ai-trailers", action="store_true", help="Allow AI attribution trailers in commit messages")
    pg.add_argument("--allow-constitution-edit", action="store_true", help="Allow staging AGENTS.md/.agents/ alongside application code")
    pg.add_argument("--allow-migration-edit", action="store_true", help="Allow modifying or deleting existing committed migration files")
    pg.add_argument("--owner", default=None, help="Active agent owner ID for task file-lease conflict detection (falls back to INTERLINKED_OWNER)")
    pg.add_argument("--json", action="store_true")
    pg.set_defaults(func=cmd_guard)

    ppr = sub.add_parser("pr-check", help="Deterministic PR scope-isolation, non-lockfile LOC budget, and readiness gate")
    ppr.add_argument("--target", default=".")
    ppr.add_argument("--base", default=None, help="Git base ref to diff against (auto-resolves origin/main, origin/master, main, master, HEAD~1, HEAD)")
    ppr.add_argument("--max-loc", type=int, default=400, help="Maximum non-lockfile logic LOC changed before flagging oversized-pr (default: 400)")
    ppr.add_argument("--strict", action="store_true", help="Exit 1 unless status is Ready-For-Draft-PR")
    ppr.add_argument("--json", action="store_true")
    ppr.set_defaults(func=cmd_pr_check)

    pfrag = sub.add_parser("fragment", help="Conflict-free append-only Markdown fragment manager")
    pfrag.add_argument("--target", default=None)
    fsub = pfrag.add_subparsers(dest="action", required=True)

    def _add_frag_common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--target", default=argparse.SUPPRESS)
        sp.add_argument("--dir", default="docs/fragments", help="Fragment directory relative to target (default: docs/fragments)")
        sp.add_argument("--json", action="store_true")

    pf_new = fsub.add_parser("new", help="Create a conflict-free append-only Markdown fragment")
    _add_frag_common(pf_new)
    pf_new.add_argument("--title", required=True)
    pf_new.add_argument("--kind", choices=VALID_FRAGMENT_KINDS, default="changed")
    pf_new.add_argument("--id", default=None, help="Optional explicit fragment slug (rejects path traversal and existing files)")
    pf_new.add_argument("--body", default=None, help="Optional extra Markdown body under the summary bullet")

    pf_list = fsub.add_parser("list", help="List pending Markdown fragments sorted deterministically by filename")
    _add_frag_common(pf_list)

    pf_preview = fsub.add_parser("preview", help="Preview pending Markdown fragments grouped by kind without modifying files")
    _add_frag_common(pf_preview)
    pf_preview.add_argument("--heading", default=None, help="Optional heading override (default: '## Unreleased (<YYYY-MM-DD>)')")

    pf_rollup = fsub.add_parser("rollup", help="Roll up pending fragments into a target Markdown document")
    _add_frag_common(pf_rollup)
    pf_rollup.add_argument("--into", required=True, help="Target Markdown document relative to target (e.g. CHANGELOG.md)")
    pf_rollup.add_argument("--heading", default=None, help="Optional heading override (default: '## Unreleased (<YYYY-MM-DD>)')")
    pf_rollup.add_argument("--keep", action="store_true", help="Keep rolled-up fragment files on disk")
    pf_rollup.add_argument("--dry-run", action="store_true", help="Preview rolled-up section without writing or deleting")

    pfrag.set_defaults(func=cmd_fragment)

    pp = sub.add_parser("posture", help="Inspect or switch defensive security posture (standard|raised|locked)")
    pp.add_argument("--target", required=True)
    pp.add_argument("--set", dest="set_posture", choices=VALID_POSTURES, default=None)
    pp.add_argument("--json", action="store_true")
    pp.set_defaults(func=cmd_posture)

    pih = sub.add_parser(
        "install-hooks",
        help="Non-destructive installation of native lifecycle hooks (antigravity, claude, cursor, opencode, gemini, codex, copilot, windsurf, git, agents, all)",
    )
    pih.add_argument("--target", required=True)
    pih.add_argument(
        "--agent",
        default="git",
        help="Target runtime(s): git, antigravity, claude, cursor, opencode, gemini, codex, copilot, windsurf, agents (all 8 CLIs), all (9 incl. git), or CSV",
    )
    pih.add_argument("--kit-root", default=default_kit)
    pih.add_argument("--dry-run", action="store_true")
    pih.add_argument("--uninstall", action="store_true")
    pih.set_defaults(func=cmd_install_hooks)

    paut = sub.add_parser("autonomy", help="Configure per-repo autonomy level (0-4) and command-family allowlist/denylist")
    paut.add_argument("--target", default=".")
    asub = paut.add_subparsers(dest="action", required=True)

    def _add_auto_common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--target", default=argparse.SUPPRESS)
        sp.add_argument("--json", action="store_true")

    pa_show = asub.add_parser("show", help="Display current autonomy level, allow/deny command families, and hook status")
    _add_auto_common(pa_show)

    pa_set = asub.add_parser("set", help="Set repo autonomy level (0-4 or supervised|readonly-verify|standard|branch-autonomous|full-autonomous)")
    _add_auto_common(pa_set)
    pa_set.add_argument("level", help="Autonomy level 0-4 or profile name")
    pa_set.add_argument("--stop-gate", choices=("off", "warn", "enforce"), default=None)

    pa_allow = asub.add_parser("allow", help="Always allow a command family in this repo (e.g. 'git pull', 'git merge')")
    _add_auto_common(pa_allow)
    pa_allow.add_argument("command", help="Command or command family to normalize and allow")

    pa_deny = asub.add_parser("deny", help="Always deny a command family in this repo")
    _add_auto_common(pa_deny)
    pa_deny.add_argument("command", help="Command or command family to normalize and deny")

    pa_rem = asub.add_parser("remove", help="Remove a command family from custom allow/deny lists")
    _add_auto_common(pa_rem)
    pa_rem.add_argument("command", help="Command or command family to remove")

    pa_test = asub.add_parser("test", help="Dry-run evaluate a command string against this repo's autonomy policy")
    _add_auto_common(pa_test)
    pa_test.add_argument("command", help="Exact shell command line to test")

    pa_sim = asub.add_parser("simulate", help="Pure dry-run policy simulation (no state mutation or receipt recording)")
    _add_auto_common(pa_sim)
    pa_sim.add_argument("command", help="Exact shell command line to simulate")

    pa_exp = asub.add_parser("export", help="Export command-family allowlists to host permission configs (.claude/settings.json, Antigravity)")
    _add_auto_common(pa_exp)
    pa_exp.add_argument("--agent", choices=("claude", "antigravity", "all"), default="all")
    pa_exp.add_argument("--write", action="store_true", help="Write exported configs to disk")

    paut.set_defaults(func=cmd_autonomy)

    phk = sub.add_parser("hook", help="Universal native lifecycle hook dispatcher for all 8 major coding agent CLIs")
    phk.add_argument("--runtime", choices=HOOK_RUNTIMES, default="antigravity")
    phk.add_argument("--event", choices=("session-start", "pre-tool", "post-tool", "stop"), required=True)
    phk.add_argument("--target", default=".")
    phk.set_defaults(func=cmd_hook)

    prec = sub.add_parser("receipt", help="Inspect or reset Proof-of-Use telemetry (.agents/.receipt.json)")
    prec.add_argument("--target", default=".")
    prec.add_argument("--reset", action="store_true", help="Clear recorded session receipt entries")
    prec.add_argument("--json", action="store_true")
    prec.set_defaults(func=cmd_receipt)

    pem = sub.add_parser("emit-mcp", help="Emit repo-local .mcp.json and Antigravity mcp_config.json snippet for interlinked MCP tools")
    pem.add_argument("--target", default=".")
    pem.add_argument("--out", default=MCP_REL)
    pem.add_argument("--dry-run", action="store_true")
    pem.add_argument("--json", action="store_true")
    pem.set_defaults(func=cmd_emit_mcp)

    psch = sub.add_parser("schema", help="Emit self-describing JSON Schema (Draft 2020-12) for structured CLI --json outputs")
    psch.add_argument("--command", dest="command_name", default=None, help="Optional command name (doctor|autonomy|receipt|tasks|check|scan-skills)")
    psch.add_argument("--json", action="store_true", help="Output JSON (always JSON)")
    psch.set_defaults(func=cmd_schema)

    pco = sub.add_parser("cochange", help="Temporal co-change radar flagging missing historically coupled files")
    pco.add_argument("--target", required=True)
    pco.add_argument("--base", default=None, help="Git ref to diff against (defaults to working-tree changes if dirty, else HEAD~1)")
    pco.add_argument("--min-commits", type=int, default=2)
    pco.add_argument("--min-confidence", type=float, default=0.6)
    pco.add_argument("--max-commits", type=int, default=200)
    pco.add_argument("--files", default=None, help="Comma-separated changed files override")
    pco.add_argument("--strict", action="store_true", help="Exit non-zero if missing co-change partners are detected")
    pco.add_argument("--json", action="store_true")
    pco.set_defaults(func=cmd_cochange)

    pvp = sub.add_parser("validate-pack", help="Validate a Ring 1 or Ring 2 pack.json manifest and its files")
    pvp.add_argument("--pack", required=True)
    pvp.add_argument("--kit-root", default=default_kit)
    pvp.add_argument("--json", action="store_true")
    pvp.set_defaults(func=cmd_validate_pack)

    prun = sub.add_parser("run", help="Context-efficient backpressure runner with stuck-loop circuit breaker")
    prun.add_argument("--target", required=True)
    prun.add_argument("--max-lines", type=int, default=80)
    prun.add_argument("--label", default=None)
    prun.add_argument("--reset-loop", action="store_true")
    prun.add_argument("--timeout", type=int, default=300, help="Hard command timeout in seconds (default: 300; 0 disables timeout)")
    prun.add_argument("--json", action="store_true")
    prun.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to execute (prefix with --)")
    prun.set_defaults(func=cmd_run)

    pss = sub.add_parser("scan-skills", help="Supply-chain security scanner for rules, skills, shims, and skill scripts")
    pss.add_argument("--target", required=True, help="Repository directory, pack directory, or pack.json path")
    pss.add_argument("--kit-root", default=default_kit)
    pss.add_argument("--json", action="store_true")
    pss.set_defaults(func=cmd_scan_skills)

    pmap = sub.add_parser("map", help="Zero-dependency Personalized PageRank structural repo map")
    pmap.add_argument("--target", required=True)
    pmap.add_argument("--max-tokens", type=int, default=1500)
    pmap.add_argument("--focus", default=None, help="Comma-separated file paths or globs to boost 5x in PageRank")
    pmap.add_argument("--changed", action="store_true", help="Automatically boost git-changed files 5x in PageRank")
    pmap.add_argument("--base", default=None, help="Optional git ref to diff against when --changed is active")
    pmap.add_argument("--json", action="store_true")
    pmap.set_defaults(func=cmd_map)

    pimp = sub.add_parser("impact", help="Deterministic blast-radius and test-impact analyzer")
    pimp.add_argument("--target", required=True)
    pimp.add_argument("--files", default=None, help="Comma-separated target files override (defaults to git-changed files)")
    pimp.add_argument("--base", default=None, help="Optional git ref to diff against when --files is omitted")
    pimp.add_argument("--depth", type=int, default=2, help="Maximum reverse-dependency traversal depth (default: 2)")
    pimp.add_argument("--json", action="store_true")
    pimp.set_defaults(func=cmd_impact)

    ptasks = sub.add_parser("tasks", help="Dependency-aware task DAG tracker (.agents/tasks.json)")
    ptasks.add_argument("--target", default=None)
    ptasks.add_argument("--file", default=None, help="Task DAG path relative to target (default: .agents/tasks.json)")
    tsub = ptasks.add_subparsers(dest="action", required=True)

    def _add_task_common(sp: argparse.ArgumentParser) -> None:
        sp.add_argument("--target", default=argparse.SUPPRESS)
        sp.add_argument("--file", default=argparse.SUPPRESS)
        sp.add_argument("--json", action="store_true")

    pt_init = tsub.add_parser("init", help="Create empty task DAG file if missing")
    _add_task_common(pt_init)

    pt_add = tsub.add_parser("add", help="Add a task node with optional dependencies")
    _add_task_common(pt_add)
    pt_add.add_argument("--title", required=True)
    pt_add.add_argument("--id", default=None)
    pt_add.add_argument("--depends", default=None, help="Comma-separated prerequisite task IDs")
    pt_add.add_argument("--priority", type=int, default=2)
    pt_add.add_argument("--spec", default=None)

    pt_ready = tsub.add_parser("ready", help="List open tasks whose dependencies are all done")
    _add_task_common(pt_ready)

    pt_claim = tsub.add_parser("claim", help="Claim a task as in_progress")
    _add_task_common(pt_claim)
    pt_claim.add_argument("--id", required=True)
    pt_claim.add_argument("--owner", required=True)
    pt_claim.add_argument("--owner-pid", type=int, default=None, help="Optional worker process PID for liveness-coupled lease reclamation")
    pt_claim.add_argument("--files", default=None, help="Comma-separated file paths or globs leased by this task")
    pt_claim.add_argument("--force", action="store_true")

    pt_done = tsub.add_parser("done", help="Mark a task as done with optional evidence")
    _add_task_common(pt_done)
    pt_done.add_argument("--id", required=True)
    pt_done.add_argument("--evidence", default=None)

    pt_block = tsub.add_parser("block", help="Mark a task as blocked with a reason")
    _add_task_common(pt_block)
    pt_block.add_argument("--id", required=True)
    pt_block.add_argument("--reason", required=True)

    pt_list = tsub.add_parser("list", help="List tasks optionally filtered by status")
    _add_task_common(pt_list)
    pt_list.add_argument("--status", choices=VALID_TASK_STATUSES, default=None)

    pt_tree = tsub.add_parser("tree", help="Render ASCII dependency tree")
    _add_task_common(pt_tree)

    ptasks.set_defaults(func=cmd_tasks)

    pdoc = sub.add_parser("doctor", help="Unified harness health dashboard with 0-100 score and remediation plan")
    pdoc.add_argument("--target", default=".")
    pdoc.add_argument("--config", default=FITNESS_REL, help="Path to fitness.json (default: .agents/fitness.json)")
    pdoc.add_argument("--check-update", action="store_true")
    pdoc.add_argument("--kit-root", default=None)
    pdoc.add_argument("--strict", action="store_true", help="Exit non-zero if score < 100")
    pdoc.add_argument("--json", action="store_true")
    pdoc.set_defaults(func=cmd_doctor)

    peci = sub.add_parser("emit-ci", help="Generate a minimal SHA-pinned CI harness health gate workflow")
    peci.add_argument("--target", required=True)
    peci.add_argument("--provider", choices=("github",), default="github")
    peci.add_argument("--out", default=".github/workflows/interlinked.yml")
    peci.add_argument("--dry-run", action="store_true")
    peci.add_argument("--force", action="store_true")
    peci.add_argument("--json", action="store_true")
    peci.set_defaults(func=cmd_emit_ci)

    pmcp = sub.add_parser("mcp", help="Run strictly read-only JSON-RPC 2.0 MCP server over stdio")
    pmcp.add_argument("--kit-root", default=default_kit)
    pmcp.add_argument("--target", default=".")
    pmcp.set_defaults(func=cmd_mcp)

    pu = sub.add_parser("upgrade", help="Non-destructively upgrade managed spoke files from kit")
    pu.add_argument("--target", default=".")
    pu.add_argument("--kit-root", default=default_kit)
    pu.add_argument("--overlay", default=None)
    pu.add_argument("--dry-run", action="store_true")
    pu.set_defaults(func=cmd_upgrade)

    pcu = sub.add_parser("check-update", help="Compare installed interlinked version against upstream manifest.json")
    pcu.add_argument("--target", required=True)
    pcu.add_argument("--upstream-url", default=None, help="Optional upstream manifest.json HTTPS URL")
    pcu.add_argument("--kit-root", default=None, help="Optional local upstream kit directory (offline comparison)")
    pcu.add_argument("--timeout", type=float, default=3.0, help="HTTP timeout in seconds (default 3.0)")
    pcu.add_argument("--strict", action="store_true", help="Exit non-zero if behind upstream or offline")
    pcu.add_argument("--json", action="store_true")
    pcu.set_defaults(func=cmd_check_update)

    eff_argv = list(sys.argv[1:] if argv is None else argv)
    known_cmds = set(sub.choices.keys())
    if eff_argv and not eff_argv[0].startswith("-"):
        first_cmd = eff_argv[0]
        if first_cmd in SUBCOMMAND_ALIASES:
            eff_argv[0] = SUBCOMMAND_ALIASES[first_cmd]
        elif first_cmd not in known_cmds:
            hint = _did_you_mean(first_cmd, sorted(known_cmds | set(SUBCOMMAND_ALIASES.keys())))
            msg = f"Error: unknown subcommand '{first_cmd}'{hint}"
            print(msg)
            raise SystemExit(msg)

    ns = p.parse_args(eff_argv)
    if ns.command is None:
        return run_tui(Path(default_kit), Path.cwd(), in_stream=sys.stdin, out_stream=sys.stdout)
    rc = int(ns.func(ns))
    if (
        ns.command in {
            "check",
            "verify",
            "guard",
            "doctor",
            "budget",
            "map",
            "impact",
            "orchestrate",
            "run",
            "pr-check",
            "tasks",
            "autonomy",
        }
        and not getattr(ns, "dry_run", False)
        and not (ns.command == "autonomy" and getattr(ns, "action", None) == "simulate")
    ):
        raw_t = getattr(ns, "target", None)
        if raw_t:
            _record_receipt(Path(raw_t), str(ns.command), ok=(rc == 0), source="cli")
    return rc
