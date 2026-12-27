"""Zero-argument interactive TUI wizard and local loopback Visual Control Center HTTP server."""

from __future__ import annotations

import argparse
import datetime
import http.server
import json
import os
import secrets
import socket
import sys
import threading
import webbrowser
from pathlib import Path
from typing import Any, TextIO

from .core import (
    AUTONOMY_NAME_TO_LEVEL,
    AUTONOMY_PROFILES,
    CLI_FALLBACK_VERSION,
    EMBED_CLI_REL,
    FITNESS_REL,
    INDEX_REL,
    LOCK_REL,
    PROTECTED_FILES,
    VALID_POSTURES,
    _dedup,
    _detect_newline,
    _did_you_mean,
    _encode,
    _load_manifest,
    _load_pack,
    _merge_overlay_manifest,
    _resolve_overlay_dir,
    _sha256,
    _write_text,
)
from .apply_and_verify import (
    _collect_spokes,
    _collect_stealth_entries,
    _merge_index,
    _seed_fitness_json,
    _update_stealth_exclude,
)
from .upgrade_and_budget import (
    _estimate_tokens,
    _evaluate_budget,
    _evaluate_check_update,
    _load_posture,
)
from .guard_and_hooks_install import _install_hooks_for_agents, _resolve_hook_agents
from .autonomy import (
    _evaluate_autonomy_show,
    _load_autonomy_config,
    _normalize_command_family,
    _save_autonomy_config,
)
from .runtime_hooks import _evaluate_receipt
from .tasks_and_doctor import (
    _evaluate_doctor,
    _load_tasks_doc,
    _save_tasks_doc,
    _tasks_path,
)
from .inspect_and_ci import _evaluate_inspect
from .pr_and_fragments import _evaluate_pr_check
from .init_and_orchestrate import (
    _evaluate_init,
    _evaluate_orchestrate_plan,
    _evaluate_orchestrate_status,
)


# ---------------------------------------------------------------------------
# 10. Zero-Argument Smart Contextual TUI Wizard (run_tui)
# ---------------------------------------------------------------------------


def _resolve_cli_version(kit_root: Path, target: Path) -> str:
    lock_p = target / LOCK_REL
    if lock_p.is_file():
        try:
            ld = json.loads(lock_p.read_text(encoding="utf-8"))
            if isinstance(ld, dict) and isinstance(ld.get("interlinkedVersion"), str) and ld["interlinkedVersion"]:
                return ld["interlinkedVersion"]
        except (OSError, json.JSONDecodeError):
            pass
    mp = kit_root / "manifest.json"
    if mp.is_file():
        try:
            md = json.loads(mp.read_text(encoding="utf-8"))
            if isinstance(md, dict) and isinstance(md.get("version"), str) and md["version"]:
                return md["version"]
        except (OSError, json.JSONDecodeError):
            pass
    return CLI_FALLBACK_VERSION


def _estimate_inspect_token_floor(kit_root: Path, inspect_res: dict[str, Any]) -> int:
    mp = kit_root / "manifest.json"
    if not mp.is_file():
        return 1150
    try:
        manifest = json.loads(mp.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return 1150
    total_bytes = 0
    agents_tpl = kit_root / "templates/core/AGENTS.md"
    if agents_tpl.is_file():
        total_bytes += agents_tpl.stat().st_size
    shims_sel = set(inspect_res.get("shims", []))
    for s in manifest.get("shims", []):
        if s.get("id") in shims_sel:
            sp = kit_root / s.get("source", "")
            if sp.is_file():
                total_bytes += sp.stat().st_size
    # Estimate core + matched domain SKILL.md frontmatter tax (~135B per skill)
    core_skills = sum(1 for c in manifest.get("core", []) if str(c.get("target", "")).endswith("/SKILL.md"))
    dom_skills = len(inspect_res.get("domains", []))
    total_bytes += (core_skills + dom_skills) * 135
    return max(400, _estimate_tokens(total_bytes))


def _tui_select_choice(
    options: list[tuple[str, str]],
    in_stream: TextIO,
    out_stream: TextIO,
) -> str | None:
    is_tty = bool(
        getattr(in_stream, "isatty", lambda: False)()
        and in_stream is sys.stdin
        and getattr(out_stream, "isatty", lambda: False)()
    )
    valid_keys = [k for k, _ in options]
    key_hint = "/".join(valid_keys)

    if not is_tty:
        for k, label in options:
            out_stream.write(f"  [{k}] {label}\n")
        out_stream.write(f"Select [{key_hint}]: ")
        out_stream.flush()
        while True:
            raw = in_stream.readline()
            if raw == "":
                return None
            choice = raw.strip().lower()
            if choice == "":
                return valid_keys[0]
            if choice in ("quit", "exit"):
                choice = "q"
            if choice in valid_keys:
                return choice
            out_stream.write(f"Invalid option {choice!r}. Choose [{key_hint}]: ")
            out_stream.flush()

    # Interactive TTY arrow-key / hotkey menu
    idx = 0

    def render_menu(first: bool = False) -> None:
        if not first:
            out_stream.write(f"\x1b[{len(options)}A")
        for i, (k, label) in enumerate(options):
            cursor = ">" if i == idx else " "
            out_stream.write(f"\r\x1b[2K  {cursor} [{k}] {label}\n")
        out_stream.flush()

    render_menu(first=True)
    try:
        if os.name == "nt":
            import msvcrt  # type: ignore[import-not-found]

            while True:
                ch = msvcrt.getwch()
                if ch in ("\x00", "\xe0"):
                    ch2 = msvcrt.getwch()
                    if ch2 == "H":  # Up
                        idx = (idx - 1) % len(options)
                        render_menu()
                    elif ch2 == "P":  # Down
                        idx = (idx + 1) % len(options)
                        render_menu()
                elif ch in ("\r", "\n"):
                    return options[idx][0]
                elif ch == "\x03":
                    return "q"
                elif ch.lower() in ("k",):
                    idx = (idx - 1) % len(options)
                    render_menu()
                elif ch.lower() in ("j",):
                    idx = (idx + 1) % len(options)
                    render_menu()
                elif ch.lower() in valid_keys:
                    return ch.lower()
        else:
            import termios
            import tty

            fd = in_stream.fileno()
            old_settings = termios.tcgetattr(fd)
            try:
                tty.setraw(fd)
                while True:
                    ch = in_stream.read(1)
                    if not ch:
                        return None
                    if ch == "\x1b":
                        seq = in_stream.read(2)
                        if seq == "[A":
                            idx = (idx - 1) % len(options)
                            render_menu()
                        elif seq == "[B":
                            idx = (idx + 1) % len(options)
                            render_menu()
                    elif ch in ("\r", "\n"):
                        return options[idx][0]
                    elif ch == "\x03":
                        return "q"
                    elif ch.lower() == "k":
                        idx = (idx - 1) % len(options)
                        render_menu()
                    elif ch.lower() == "j":
                        idx = (idx + 1) % len(options)
                        render_menu()
                    elif ch.lower() in valid_keys:
                        return ch.lower()
            finally:
                termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
    except Exception:
        raw_line = in_stream.readline()
        if not raw_line:
            return None
        c = raw_line.strip().lower()
        return c if c in valid_keys else valid_keys[0]


def run_tui(
    kit_root: Path,
    target: Path,
    in_stream: TextIO | None = None,
    out_stream: TextIO | None = None,
    defaults_path: Path | None = None,
) -> int:
    kit_root = kit_root.resolve()
    target = target.resolve()
    inp = in_stream if in_stream is not None else sys.stdin
    out = out_stream if out_stream is not None else sys.stdout

    if not (target / "AGENTS.md").is_file():
        ins = _evaluate_inspect(target, kit_root=kit_root, defaults_path=defaults_path if (defaults_path and defaults_path.is_file()) else None)
        ver = _resolve_cli_version(kit_root, target)
        est_tok = _estimate_inspect_token_floor(kit_root, ins)
        packs_s = ", ".join(ins["packs"]) if ins["packs"] else "polyglot / greenfield"
        doms_s = ", ".join(ins["domains"][:4]) + (f" (+{len(ins['domains']) - 4} more)" if len(ins["domains"]) > 4 else "")
        if not doms_s:
            doms_s = "core baseline"

        out.write(
            f"interlinked v{ver} · Smart Bootstrap ({target.name})\n"
            f"  Detected Stacks:  {packs_s} ({ins['topology']})\n"
            f"  Matched Domains:  {doms_s}\n"
            f"  Context Floor:    ~{est_tok} tok · Multi-Agent: ON\n"
        )
        choice = _tui_select_choice(
            [
                ("1", "Apply recommended setup (Multi-Agent OFF)"),
                ("2", "Apply in Stealth Mode (.git/info/exclude, zero git diff)"),
                ("3", "Apply + save as my global default (~/.interlinked.json)"),
                ("q", "Quit without changes"),
            ],
            inp,
            out,
        )
        if choice in (None, "q"):
            out.write("Exited without changes.\n")
            out.flush()
            return 0
        rc, res = _evaluate_init(
            target,
            kit_root,
            stealth=(choice == "2"),
            save_defaults=(choice == "3"),
            defaults_path=defaults_path,
            quiet=True,
        )
        mode_lbl = "Stealth Mode" if choice == "2" else ("Saved Global Defaults" if choice == "3" else "Standard Mode")
        out.write(
            f"[{'PASS' if rc == 0 else 'FAIL'}] Bootstrapped {target.name} ({mode_lbl}, "
            f"Multi-Agent={'ON' if res['multiAgentDefault'] else 'OFF'}, files={len(res['writtenFiles'])}).\n"
        )
        out.flush()
        return rc

    # Context 2: Target repository IS already bootstrapped
    while True:
        ver = _resolve_cli_version(kit_root, target)
        ost = _evaluate_orchestrate_status(target)
        posture = ost["posture"]
        ma_str = "ON" if ost["multiAgentDefault"] else "OFF"
        out.write(f"interlinked v{ver} · Posture: {posture} · Multi-Agent: {ma_str}\n")
        choice = _tui_select_choice(
            [
                ("1", "Doctor Health Dashboard (doctor)"),
                ("2", "Multi-Agent Orchestration Status (orchestrate status)"),
                ("3", "Pre-PR Readiness Check (pr-check)"),
                ("4", "Cycle Security Posture (standard -> raised -> locked)"),
                ("5", "Check Upstream Updates (check-update)"),
                ("q", "Quit"),
            ],
            inp,
            out,
        )
        if choice in (None, "q"):
            out.flush()
            return 0
        if choice == "1":
            kp = kit_root if (kit_root / "manifest.json").is_file() else None
            doc = _evaluate_doctor(target, kit_root=kp)
            out.write(f"Doctor: Score {doc['score']}/100 (Grade {doc['grade']}) — {'PASS' if doc['ok'] else 'FAIL'}\n")
            for rem in doc["remediations"][:5]:
                out.write(f"  [P{rem['priority']}:{rem['category']}] {rem['action']}\n")
        elif choice == "2":
            st = _evaluate_orchestrate_status(target)
            c = st["counts"]
            out.write(
                f"Orchestrate: Multi-Agent={'ON' if st['multiAgentDefault'] else 'OFF'}, "
                f"readiness={st['readiness']}, tasks={c.get('total', 0)} "
                f"(in_progress={c.get('in_progress', 0)}, done={c.get('done', 0)})\n"
            )
        elif choice == "3":
            pr = _evaluate_pr_check(target)
            out.write(
                f"PR Check: status={pr['status']}, ease={pr['ease']}, "
                f"logicLOC={pr['logicLocChanged']}/{pr['maxLoc']}\n"
            )
        elif choice == "4":
            cycle_order = list(VALID_POSTURES)
            cur_idx = cycle_order.index(posture) if posture in cycle_order else 0
            nxt_p = cycle_order[(cur_idx + 1) % len(cycle_order)]
            lock_path = target / LOCK_REL
            lock_obj: dict[str, Any] = {}
            if lock_path.is_file():
                try:
                    loaded_l = json.loads(lock_path.read_text(encoding="utf-8"))
                    if isinstance(loaded_l, dict):
                        lock_obj = loaded_l
                except (OSError, json.JSONDecodeError):
                    pass
            else:
                lock_obj = {"interlinkedVersion": ver, "multiAgentDefault": False}
            lock_obj["posture"] = nxt_p
            _write_text(lock_path, json.dumps(lock_obj, indent=2) + "\n", _detect_newline(target), dry_run=False)
            out.write(f"Posture cycled: {posture} -> {nxt_p}\n")
        elif choice == "5":
            kp = kit_root if (kit_root / "manifest.json").is_file() else None
            cu = _evaluate_check_update(target, kit_root=kp)
            out.write(
                f"Check-Update: {cu['status']} (installed={cu.get('installedVersion')}, "
                f"upstream={cu.get('upstreamVersion')})\n"
            )
        out.flush()


# ---------------------------------------------------------------------------
# 11. Local Zero-Dep Visual Control Center (interlinked.py ui)
# ---------------------------------------------------------------------------


def _is_loopback_host(host: str) -> bool:
    return host.strip().lower() in ("127.0.0.1", "localhost", "::1", "[::1]")


def _load_catalog_safe(kit_root: Path, lock: dict[str, Any]) -> dict[str, Any]:
    mp = kit_root / "manifest.json"
    if mp.is_file():
        m = _load_manifest(kit_root)
        return {
            "version": m.get("version", CLI_FALLBACK_VERSION),
            "packs": [{"id": p["id"], "name": p.get("name", p["id"]), "detectFiles": p.get("detectFiles", [])} for p in m.get("packs", [])],
            "domains": [{"id": d["id"], "name": d.get("name", d["id"])} for d in m.get("domains", [])],
            "presets": m.get("presets", {}),
            "shims": [{"id": s["id"], "agent": s.get("agent", s["id"]), "target": s.get("target", "")} for s in m.get("shims", [])],
        }
    return {
        "version": lock.get("interlinkedVersion", CLI_FALLBACK_VERSION),
        "packs": [{"id": p, "name": p, "detectFiles": []} for p in lock.get("packs", [])],
        "domains": [{"id": d, "name": d} for d in lock.get("domains", [])],
        "presets": {},
        "shims": [{"id": s, "agent": s, "target": ""} for s in lock.get("shims", [])],
    }


def _ui_update_packs_mode2(
    kit_root: Path,
    target: Path,
    new_packs: list[str],
    new_domains: list[str],
) -> tuple[int, dict[str, Any]]:
    lock_path = target / LOCK_REL
    if not lock_path.is_file():
        return 400, {"ok": False, "error": f"Lockfile not found at {LOCK_REL}; bootstrap repository first."}
    if not (kit_root / "manifest.json").is_file():
        return 400, {"ok": False, "error": f"Kit manifest.json not found in {kit_root}; pass --kit-root."}

    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    overlay_root = _resolve_overlay_dir(None, lock.get("overlay"))
    if overlay_root is not None and not (overlay_root / "manifest.json").is_file():
        overlay_root = None
    manifest = _merge_overlay_manifest(kit_root, _load_manifest(kit_root), overlay_root)

    valid_packs = [p["id"] for p in manifest.get("packs", [])]
    valid_domains = [d["id"] for d in manifest.get("domains", [])]
    clean_packs = _dedup([str(p).strip() for p in new_packs if str(p).strip()])
    clean_domains = _dedup([str(d).strip() for d in new_domains if str(d).strip()])
    for pid in clean_packs:
        if pid not in valid_packs:
            return 400, {"ok": False, "error": f"Unknown pack '{pid}'{_did_you_mean(pid, valid_packs)}"}
    for did in clean_domains:
        if did not in valid_domains:
            return 400, {"ok": False, "error": f"Unknown domain '{did}'{_did_you_mean(did, valid_domains)}"}

    newline = _detect_newline(target)
    skip_github = (target / ".github" / ".git").exists() and not (target / ".git").exists()
    skip_patterns = list(lock.get("skipPaths", []))
    shims = list(lock.get("shims", []))
    emit_glob = bool(lock.get("emitGlobShims", False))
    emit_commands = bool(lock.get("emitCommands", False))
    emit_agents = bool(lock.get("emitAgents", False))
    seed_fitness = bool(lock.get("seedFitness", True))

    spokes, index_entries, _ = _collect_spokes(
        kit_root,
        manifest,
        clean_packs,
        clean_domains,
        shims,
        emit_glob,
        skip_patterns,
        skip_github,
        seed_fitness=False,
        emit_commands=emit_commands,
        emit_agents=emit_agents,
    )

    managed: dict[str, dict[str, str]] = dict(lock.get("managedFiles", {}))
    added: list[str] = []
    removed: list[str] = []
    skipped_customized: list[str] = []

    # Remove deselected unmodified pack files cleanly while preserving customized files!
    removed_rel_links: set[str] = set()
    for old_rel, meta in list(managed.items()):
        if old_rel == EMBED_CLI_REL or old_rel == FITNESS_REL or old_rel in spokes:
            continue
        dest_old = target / old_rel
        if not dest_old.is_file():
            managed.pop(old_rel, None)
            if old_rel.startswith(".agents/"):
                removed_rel_links.add("./" + old_rel[len(".agents/") :])
            continue
        cur_sha = _sha256(dest_old.read_bytes())
        if cur_sha == meta.get("sha256"):
            dest_old.unlink()
            managed.pop(old_rel, None)
            removed.append(old_rel)
            if old_rel.startswith(".agents/"):
                removed_rel_links.add("./" + old_rel[len(".agents/") :])
        else:
            skipped_customized.append(old_rel)

    # Add newly selected pack files without overwriting customized files
    for rel, (src_id, content) in sorted(spokes.items()):
        if rel == FITNESS_REL:
            continue
        dest = target / rel
        new_bytes = _encode(content, newline)
        new_sha = _sha256(new_bytes)
        if not dest.is_file():
            _write_text(dest, content, newline, dry_run=False)
            managed[rel] = {"source": src_id, "sha256": new_sha}
            added.append(rel)
        else:
            cur_sha = _sha256(dest.read_bytes())
            prev_meta = managed.get(rel)
            if prev_meta is not None and cur_sha == prev_meta.get("sha256"):
                if cur_sha != new_sha:
                    _write_text(dest, content, newline, dry_run=False)
                managed[rel] = {"source": src_id, "sha256": new_sha}
            elif cur_sha == new_sha:
                managed[rel] = {"source": src_id, "sha256": new_sha}
            else:
                skipped_customized.append(rel)

    # Update .agents/INDEX.md (prune links to cleanly removed pack files, merge new indexEntries)
    idx_path = target / INDEX_REL
    if idx_path.is_file():
        old_idx = idx_path.read_text(encoding="utf-8")
        if removed_rel_links:
            kept_lines = [
                ln
                for ln in old_idx.splitlines()
                if not any(f"]({rl})" in ln for rl in removed_rel_links)
            ]
            pruned_idx = "\n".join(kept_lines) + "\n"
        else:
            pruned_idx = old_idx
        updated_idx = _merge_index(pruned_idx, index_entries)
        if updated_idx != old_idx:
            _write_text(idx_path, updated_idx, newline, dry_run=False)

    # Seed .agents/fitness.json non-destructively (preserving all existing rules)
    fit_path = target / FITNESS_REL
    if seed_fitness and fit_path.is_file():
        pack_defs = [_load_pack(kit_root, manifest, "packs", p) for p in clean_packs] + [
            _load_pack(kit_root, manifest, "domains", d) for d in clean_domains
        ]
        cur_fit = fit_path.read_text(encoding="utf-8")
        seeded_fit = _seed_fitness_json(cur_fit, pack_defs)
        if seeded_fit != cur_fit:
            fit_data = _write_text(fit_path, seeded_fit, newline, dry_run=False)
            if FITNESS_REL in managed:
                managed[FITNESS_REL]["sha256"] = _sha256(fit_data)

    lock["packs"] = clean_packs
    lock["domains"] = clean_domains
    lock["managedFiles"] = dict(sorted(managed.items()))
    if lock.get("stealth"):
        active = ["AGENTS.md"] + list(managed.keys())
        for p in PROTECTED_FILES:
            if (target / p).is_file():
                active.append(p)
        _update_stealth_exclude(target, _collect_stealth_entries(target, active), newline, dry_run=False)

    _write_text(lock_path, json.dumps(lock, indent=2) + "\n", newline, dry_run=False)
    return 200, {
        "ok": True,
        "packs": clean_packs,
        "domains": clean_domains,
        "added": added,
        "removed": removed,
        "skippedCustomized": sorted(set(skipped_customized)),
    }


def _ui_api_state(
    kit_root: Path,
    target: Path,
    _payload: dict[str, Any],
) -> tuple[int, dict[str, Any]]:
    lock_path = target / LOCK_REL
    lock: dict[str, Any] = {}
    if lock_path.is_file():
        try:
            ld = json.loads(lock_path.read_text(encoding="utf-8"))
            if isinstance(ld, dict):
                lock = ld
        except (OSError, json.JSONDecodeError):
            pass
    installed = (target / "AGENTS.md").is_file() or lock_path.is_file()
    catalog = _load_catalog_safe(kit_root, lock)
    kp = kit_root if (kit_root / "manifest.json").is_file() else None
    doctor_res = _evaluate_doctor(target, kit_root=kp) if installed else None
    inspect_res = _evaluate_inspect(target, kit_root=kit_root) if (not installed and kp is not None) else None
    budget_res = _evaluate_budget(target)
    orch_res = _evaluate_orchestrate_status(target)
    auto_res = _evaluate_autonomy_show(target)
    receipt_res = _evaluate_receipt(target)
    return 200, {
        "ok": True,
        "installed": installed,
        "target": str(target),
        "manifest": catalog,
        "lock": {
            "posture": _load_posture(target),
            "multiAgentDefault": True if lock.get("multiAgentDefault") is True else False,
            "emitCommands": bool(lock.get("emitCommands", False)),
            "emitAgents": bool(lock.get("emitAgents", False)),
            "emitGlobShims": bool(lock.get("emitGlobShims", False)),
            "stealth": bool(lock.get("stealth", False)),
            "preset": lock.get("preset"),
            "packs": lock.get("packs", []),
            "domains": lock.get("domains", []),
            "shims": lock.get("shims", []),
            "interlinkedVersion": lock.get("interlinkedVersion", catalog["version"]),
        },
        "doctor": doctor_res,
        "inspect": inspect_res,
        "budget": budget_res,
        "orchestrate": orch_res,
        "autonomy": auto_res,
        "receipt": receipt_res,
    }


def _ui_api_init(
    kit_root: Path,
    target: Path,
    payload: dict[str, Any],
) -> tuple[int, dict[str, Any]]:
    if not (kit_root / "manifest.json").is_file():
        return 400, {"ok": False, "error": f"Kit manifest.json not found in {kit_root}"}
    try:
        packs_arg = payload.get("packs") if isinstance(payload.get("packs"), list) else None
        domains_arg = payload.get("domains") if isinstance(payload.get("domains"), list) else None
        shims_arg = payload.get("shims") if isinstance(payload.get("shims"), list) else None
        ma_raw = payload.get("multiAgentDefault")
        ma_ov = bool(ma_raw) if isinstance(ma_raw, bool) else None
        rc, res = _evaluate_init(
            target,
            kit_root,
            preset_override=payload.get("preset"),
            packs_override=[str(x) for x in packs_arg] if packs_arg is not None else None,
            domains_override=[str(x) for x in domains_arg] if domains_arg is not None else None,
            shims_override=[str(x) for x in shims_arg] if shims_arg is not None else None,
            posture_override=payload.get("posture"),
            multi_agent_override=ma_ov,
            emit_commands=bool(payload.get("emitCommands", False)),
            emit_agents=bool(payload.get("emitAgents", False)),
            emit_glob_shims=bool(payload.get("emitGlobShims", False)),
            stealth=bool(payload.get("stealth", False)),
            force=bool(payload.get("force", False)),
            quiet=True,
        )
        return (200 if rc == 0 else 400), res
    except SystemExit as exc:
        return 400, {"ok": False, "error": str(exc)}


def _ui_api_posture(
    _kit_root: Path,
    target: Path,
    payload: dict[str, Any],
) -> tuple[int, dict[str, Any]]:
    new_p = str(payload.get("posture", "")).strip().lower()
    if new_p not in VALID_POSTURES:
        return 400, {"ok": False, "error": f"Invalid posture {new_p!r} (expected {', '.join(VALID_POSTURES)})"}
    lock_path = target / LOCK_REL
    if not lock_path.is_file():
        return 400, {"ok": False, "error": f"Lockfile not found at {LOCK_REL}; bootstrap repository first."}
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    prev = lock.get("posture", "standard")
    lock["posture"] = new_p
    _write_text(lock_path, json.dumps(lock, indent=2) + "\n", _detect_newline(target), dry_run=False)
    return 200, {"ok": True, "previous": prev, "posture": new_p}


def _ui_api_multi_agent(
    _kit_root: Path,
    target: Path,
    payload: dict[str, Any],
) -> tuple[int, dict[str, Any]]:
    if "multiAgentDefault" not in payload or not isinstance(payload.get("multiAgentDefault"), bool):
        return 400, {"ok": False, "error": "Field 'multiAgentDefault' (boolean) is required."}
    lock_path = target / LOCK_REL
    if not lock_path.is_file():
        return 400, {"ok": False, "error": f"Lockfile not found at {LOCK_REL}; bootstrap repository first."}
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    val = bool(payload["multiAgentDefault"])
    lock["multiAgentDefault"] = val
    _write_text(lock_path, json.dumps(lock, indent=2) + "\n", _detect_newline(target), dry_run=False)
    return 200, {"ok": True, "multiAgentDefault": val}


def _ui_api_packs(
    kit_root: Path,
    target: Path,
    payload: dict[str, Any],
) -> tuple[int, dict[str, Any]]:
    lock_path = target / LOCK_REL
    if not lock_path.is_file():
        return 400, {"ok": False, "error": f"Lockfile not found at {LOCK_REL}; bootstrap repository first."}
    cur_lock = json.loads(lock_path.read_text(encoding="utf-8"))
    raw_packs = payload.get("packs", cur_lock.get("packs", []))
    raw_domains = payload.get("domains", cur_lock.get("domains", []))
    if not isinstance(raw_packs, list) or not isinstance(raw_domains, list):
        return 400, {"ok": False, "error": "Fields 'packs' and 'domains' must be lists."}
    return _ui_update_packs_mode2(kit_root, target, [str(x) for x in raw_packs], [str(x) for x in raw_domains])


def _ui_api_autonomy(
    _kit_root: Path,
    target: Path,
    payload: dict[str, Any],
) -> tuple[int, dict[str, Any]]:
    cfg = _load_autonomy_config(target)
    if "level" in payload:
        raw_lvl = str(payload["level"]).strip().lower()
        if raw_lvl not in AUTONOMY_NAME_TO_LEVEL:
            return 400, {"ok": False, "error": f"Invalid autonomy level {payload['level']!r} (expected 0-4)"}
        cfg["level"] = AUTONOMY_NAME_TO_LEVEL[raw_lvl]
        cfg["profile"] = AUTONOMY_PROFILES[cfg["level"]]
    if "stopGate" in payload:
        sg = str(payload["stopGate"]).strip().lower()
        if sg not in ("off", "warn", "enforce"):
            return 400, {"ok": False, "error": f"Invalid stopGate {sg!r} (expected off, warn, or enforce)"}
        cfg["stopGate"] = sg
    if payload.get("allowCommand"):
        fam, _ = _normalize_command_family(str(payload["allowCommand"]))
        norm = (fam or str(payload["allowCommand"])).strip().lower()
        cfg["deny"] = [x for x in cfg["deny"] if x != norm]
        if norm and norm not in cfg["allow"]:
            cfg["allow"].append(norm)
    if payload.get("denyCommand"):
        fam, _ = _normalize_command_family(str(payload["denyCommand"]))
        norm = (fam or str(payload["denyCommand"])).strip().lower()
        cfg["allow"] = [x for x in cfg["allow"] if x != norm]
        if norm and norm not in cfg["deny"]:
            cfg["deny"].append(norm)
    if payload.get("removeCommand"):
        fam, _ = _normalize_command_family(str(payload["removeCommand"]))
        norm = (fam or str(payload["removeCommand"])).strip().lower()
        cfg["allow"] = [x for x in cfg["allow"] if x != norm]
        cfg["deny"] = [x for x in cfg["deny"] if x != norm]
    _save_autonomy_config(target, cfg)
    return 200, _evaluate_autonomy_show(target)


def _ui_api_hooks(
    kit_root: Path,
    target: Path,
    payload: dict[str, Any],
) -> tuple[int, dict[str, Any]]:
    agent = str(payload.get("agent", "git")).strip().lower()
    uninstall = bool(payload.get("uninstall", False))
    script_path = kit_root / "interlinked.py"
    if not script_path.is_file():
        script_path = Path(__file__).resolve()
    try:
        agents = _resolve_hook_agents(agent)
        actions = _install_hooks_for_agents(target, script_path, agents, dry_run=False, uninstall=uninstall)
    except SystemExit as exc:
        return 400, {"ok": False, "error": str(exc)}
    return 200, {"ok": True, "agent": agent, "uninstall": uninstall, "actions": actions}


def _ui_api_orchestrate(
    _kit_root: Path,
    target: Path,
    payload: dict[str, Any],
) -> tuple[int, dict[str, Any]]:
    comp_id = str(payload.get("completeTaskId", "") or "").strip()
    if comp_id:
        tpath = _tasks_path(target, None)
        try:
            doc = _load_tasks_doc(tpath)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return 400, {"ok": False, "error": str(exc)}
        by_id = {str(t.get("id")): t for t in doc.get("tasks", []) if isinstance(t, dict)}
        task = by_id.get(comp_id)
        if task is None:
            return 404, {"ok": False, "error": f"Task not found: {comp_id}"}
        utc_now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        task["status"] = "done"
        if payload.get("evidence") is not None:
            task["evidence"] = str(payload["evidence"])
        task["completedAt"] = utc_now
        task["updatedAt"] = utc_now
        _save_tasks_doc(tpath, doc, target)
        return 200, {"ok": True, "action": "done", "task": task, "orchestrate": _evaluate_orchestrate_status(target)}

    goal = str(payload.get("goal", "") or "").strip()
    workers = int(payload.get("workers", 3))
    write_tasks = bool(payload.get("writeTasks", True))
    raw_files = payload.get("files")
    files_ov: list[str] | None = None
    if isinstance(raw_files, str):
        files_ov = [f.strip() for f in raw_files.split(",") if f.strip()]
    elif isinstance(raw_files, list):
        files_ov = [str(f).strip() for f in raw_files if str(f).strip()]
    plan_res = _evaluate_orchestrate_plan(
        target,
        goal=goal,
        files_override=files_ov,
        shards_spec=payload.get("shards"),
        workers=workers,
        write_tasks=write_tasks,
    )
    plan_res["status"] = _evaluate_orchestrate_status(target)
    return (200 if plan_res.get("ok") else 400), plan_res


def _ui_handle_api(
    kit_root: Path,
    target: Path,
    method: str,
    path: str,
    payload: dict[str, Any],
) -> tuple[int, dict[str, Any]]:
    kit_root = kit_root.resolve()
    target = target.resolve()
    clean_path = path.split("?", 1)[0].rstrip("/") or "/"
    method_up = method.strip().upper()

    routes = {
        ("GET", "/api/state"): _ui_api_state,
        ("POST", "/api/init"): _ui_api_init,
        ("POST", "/api/posture"): _ui_api_posture,
        ("POST", "/api/multi-agent"): _ui_api_multi_agent,
        ("POST", "/api/packs"): _ui_api_packs,
        ("POST", "/api/autonomy"): _ui_api_autonomy,
        ("POST", "/api/hooks"): _ui_api_hooks,
        ("POST", "/api/orchestrate"): _ui_api_orchestrate,
    }
    handler = routes.get((method_up, clean_path))
    if handler is not None:
        return handler(kit_root, target, payload)

    return 404, {"ok": False, "error": f"Unknown API endpoint: {method_up} {clean_path}"}


def _render_ui_html(csrf_token: str) -> str:
    tok_json = json.dumps(csrf_token)
    return f"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>interlinked · Visual Control Center</title>
<style>
:root {{
  --bg: #0b0f17; --panel: #131a26; --panel-2: #1b2434; --border: #28344a;
  --text: #e6edf7; --muted: #93a3bc; --accent: #4f9cf9; --ok: #2dd4bf;
  --warn: #fbbf24; --err: #f87171; --radius: 10px;
}}
html[data-theme="light"] {{
  --bg: #f4f7fb; --panel: #ffffff; --panel-2: #edf2f9; --border: #d4deec;
  --text: #111827; --muted: #52627a; --accent: #2563eb; --ok: #0d9488;
  --warn: #d97706; --err: #dc2626;
}}
* {{ box-sizing: border-box; }}
body {{
  margin: 0; font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
  background: var(--bg); color: var(--text); line-height: 1.45;
}}
header {{
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 12px; padding: 14px 22px; background: var(--panel); border-bottom: 1px solid var(--border);
}}
.brand {{ display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 1.05rem; }}
.badge {{
  font-size: 0.76rem; padding: 2px 8px; border-radius: 999px;
  background: var(--panel-2); border: 1px solid var(--border); color: var(--muted);
}}
main {{ max-width: 1240px; margin: 0 auto; padding: 20px; display: grid; gap: 18px; }}
.grid-top {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(290px, 1fr)); gap: 16px; }}
.card {{
  background: var(--panel); border: 1px solid var(--border); border-radius: var(--radius); padding: 16px;
}}
.card h2 {{ margin: 0 0 12px; font-size: 0.96rem; letter-spacing: 0.01em; }}
.gauge-wrap {{ display: flex; align-items: center; gap: 16px; }}
.bar-track {{
  height: 10px; background: var(--panel-2); border-radius: 999px; overflow: hidden; margin: 8px 0;
}}
.bar-fill {{ height: 100%; background: var(--accent); transition: width 0.25s ease; }}
.seg {{ display: inline-flex; border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }}
.seg button {{
  border: 0; background: transparent; color: var(--muted); padding: 6px 12px; cursor: pointer; font-weight: 600;
}}
.seg button.active {{ background: var(--accent); color: #fff; }}
button.btn {{
  background: var(--accent); color: #fff; border: 0; border-radius: 8px;
  padding: 7px 13px; font-weight: 600; cursor: pointer;
}}
button.btn.secondary {{ background: var(--panel-2); color: var(--text); border: 1px solid var(--border); }}
button:focus-visible, input:focus-visible {{ outline: 2px solid var(--accent); outline-offset: 2px; }}
input[type="text"], input[type="number"] {{
  background: var(--panel-2); color: var(--text); border: 1px solid var(--border);
  border-radius: 7px; padding: 7px 10px;
}}
.packs-grid {{
  display: grid; grid-template-columns: repeat(auto-fill, minmax(210px, 1fr));
  gap: 8px; max-height: 260px; overflow-y: auto; margin-top: 10px;
}}
.pack-pill {{
  display: flex; align-items: center; gap: 8px; padding: 7px 10px;
  background: var(--panel-2); border: 1px solid var(--border); border-radius: 7px; font-size: 0.85rem;
}}
.waves {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; margin-top: 12px; }}
.task-item {{
  background: var(--panel-2); border: 1px solid var(--border); border-radius: 8px;
  padding: 9px 11px; margin-bottom: 8px; font-size: 0.85rem;
}}
pre.brief {{
  white-space: pre-wrap; background: var(--bg); border: 1px solid var(--border);
  border-radius: 7px; padding: 10px; font-size: 0.78rem; max-height: 210px; overflow-y: auto;
}}
#toast {{ font-size: 0.84rem; color: var(--ok); min-height: 1.2em; }}
</style>
</head>
<body>
<header>
  <div class="brand">
    <span>interlinked Control Center</span>
    <span class="badge" id="verBadge">v16.0.0</span>
    <span class="badge" id="targetBadge">.</span>
  </div>
  <div style="display:flex;align-items:center;gap:10px;">
    <span id="toast" role="status" aria-live="polite"></span>
    <button class="btn secondary" id="themeBtn" type="button" aria-label="Toggle color theme">Theme</button>
  </div>
</header>
<main>
  <section class="card" id="bootstrapBanner" hidden>
    <h2>One-Click Zero-JSON Bootstrap</h2>
    <p style="margin:0 0 10px;color:var(--muted);font-size:0.9rem;" id="inspectSummary"></p>
    <div style="display:flex;gap:10px;flex-wrap:wrap;">
      <button class="btn" type="button" onclick="runInit(false)">Bootstrap Recommended (Multi-Agent OFF)</button>
      <button class="btn secondary" type="button" onclick="runInit(true)">Bootstrap Stealth (.git/info/exclude)</button>
    </div>
  </section>

  <div class="grid-top">
    <section class="card" aria-label="Harness Health Score">
      <h2>Harness Health Gauge</h2>
      <div class="gauge-wrap">
        <svg width="88" height="88" viewBox="0 0 88 88" aria-hidden="true">
          <circle cx="44" cy="44" r="36" fill="none" stroke="var(--panel-2)" stroke-width="8"/>
          <circle id="gaugeArc" cx="44" cy="44" r="36" fill="none" stroke="var(--ok)" stroke-width="8"
            stroke-linecap="round" transform="rotate(-90 44 44)" stroke-dasharray="0 226.2"/>
          <text id="gaugeText" x="44" y="49" text-anchor="middle" fill="var(--text)" font-size="18" font-weight="700">--</text>
        </svg>
        <div>
          <div id="gradeLabel" style="font-weight:700;font-size:1.05rem;">Not Installed</div>
          <div id="remSummary" style="color:var(--muted);font-size:0.84rem;margin-top:4px;"></div>
        </div>
      </div>
    </section>

    <section class="card" aria-label="Context Token Rent">
      <h2>Always-Loaded Token Rent</h2>
      <div style="display:flex;justify-content:space-between;font-size:0.86rem;">
        <span id="tokFloor">0 tok</span>
        <span style="color:var(--muted);">Budget &le; 2,500 tok</span>
      </div>
      <div class="bar-track"><div class="bar-fill" id="tokBar" style="width:0%"></div></div>
      <div id="tokBreakdown" style="color:var(--muted);font-size:0.82rem;"></div>
    </section>

    <section class="card" aria-label="Posture, Multi-Agent, and Hooks">
      <h2>Posture, Multi-Agent &amp; Hooks</h2>
      <div style="margin-bottom:10px;">
        <div style="font-size:0.8rem;color:var(--muted);margin-bottom:4px;">Security Posture</div>
        <div class="seg" role="group" aria-label="Security Posture">
          <button type="button" data-posture="standard" onclick="setPosture('standard')">standard</button>
          <button type="button" data-posture="raised" onclick="setPosture('raised')">raised</button>
          <button type="button" data-posture="locked" onclick="setPosture('locked')">locked</button>
        </div>
      </div>
      <div style="margin-bottom:10px;display:flex;align-items:center;justify-content:space-between;">
        <span style="font-size:0.84rem;">Default Multi-Agent</span>
        <div class="seg" role="group" aria-label="Multi-Agent Default">
          <button type="button" id="maOn" onclick="setMultiAgent(true)">ON</button>
          <button type="button" id="maOff" onclick="setMultiAgent(false)">OFF</button>
        </div>
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;">
        <button class="btn" type="button" onclick="setHooks('agents', false)">Install All 8 Agent Hooks</button>
        <button class="btn secondary" type="button" onclick="setHooks('antigravity', false)">Antigravity</button>
        <button class="btn secondary" type="button" onclick="setHooks('claude', false)">Claude</button>
        <button class="btn secondary" type="button" onclick="setHooks('cursor', false)">Cursor</button>
        <button class="btn secondary" type="button" onclick="setHooks('opencode', false)">OpenCode</button>
        <button class="btn secondary" type="button" onclick="setHooks('gemini', false)">Gemini CLI</button>
        <button class="btn secondary" type="button" onclick="setHooks('codex', false)">Codex</button>
        <button class="btn secondary" type="button" onclick="setHooks('copilot', false)">Copilot</button>
        <button class="btn secondary" type="button" onclick="setHooks('windsurf', false)">Windsurf</button>
        <button class="btn secondary" type="button" onclick="setHooks('git', false)">Git</button>
      </div>
    </section>
  </div>

  <section class="card" aria-label="Per-Repo Autonomy and Proof-of-Use Telemetry">
    <h2>Per-Repo Autonomy Level (L0–L4) &amp; Proof-of-Use Receipt</h2>
    <div style="display:flex;gap:12px;flex-wrap:wrap;align-items:center;justify-content:space-between;margin-bottom:10px;">
      <div class="seg" role="group" aria-label="Autonomy Level">
        <button type="button" data-auto="0" onclick="setAutonomy(0)">L0 Supervised</button>
        <button type="button" data-auto="1" onclick="setAutonomy(1)">L1 Verify</button>
        <button type="button" data-auto="2" onclick="setAutonomy(2)">L2 Standard</button>
        <button type="button" data-auto="3" onclick="setAutonomy(3)">L3 Branch</button>
        <button type="button" data-auto="4" onclick="setAutonomy(4)">L4 Full</button>
      </div>
      <div style="display:flex;gap:8px;align-items:center;">
        <input type="text" id="allowCmdInput" placeholder="Command family (e.g. git merge)" aria-label="Allow command family">
        <button class="btn secondary" type="button" onclick="addAllowCmd()">Always Allow Family</button>
      </div>
    </div>
    <div id="autonomySummary" style="font-size:0.84rem;color:var(--muted);margin-bottom:6px;"></div>
    <div id="receiptFooter" style="font-family:monospace;font-size:0.82rem;background:var(--panel-2);padding:8px 10px;border-radius:8px;"></div>
  </section>

  <section class="card" aria-label="Multi-Agent Orchestration Board">
    <h2>Multi-Agent Orchestration Wave &amp; Task DAG</h2>
    <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
      <input type="text" id="goalInput" placeholder="Goal (e.g. Implement OAuth token refresh + tests)" style="flex:1;min-width:240px;" aria-label="Orchestration Goal">
      <input type="number" id="workersInput" min="1" max="8" value="3" style="width:74px;" aria-label="Worker Count">
      <button class="btn" type="button" onclick="planOrchestration()">Plan &amp; Seed Disjoint Shards</button>
    </div>
    <div class="waves" id="wavesBoard"></div>
    <div id="briefsBox" style="margin-top:10px;"></div>
  </section>

  <section class="card" aria-label="Stack and Domain Packs">
    <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap;">
      <h2 style="margin:0;">Stack &amp; Domain Packs (Live Mode 2 Sync)</h2>
      <div style="display:flex;gap:8px;">
        <input type="text" id="packFilter" placeholder="Filter 40 packs..." oninput="renderPacks()" aria-label="Filter packs">
        <button class="btn" type="button" onclick="savePacks()">Apply Packs</button>
      </div>
    </div>
    <div class="packs-grid" id="packsGrid"></div>
  </section>
</main>
<script>
const CSRF_TOKEN = {tok_json};
let APP_STATE = null;
let SELECTED_PACKS = new Set();
let SELECTED_DOMAINS = new Set();

async function api(method, path, body) {{
  const opts = {{ method, headers: {{ "X-Interlinked-Token": CSRF_TOKEN }} }};
  if (body !== undefined) {{
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }}
  const res = await fetch(path, opts);
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
  return data;
}}

function toast(msg) {{
  const el = document.getElementById("toast");
  el.textContent = msg;
}}

function renderPacks() {{
  if (!APP_STATE) return;
  const q = (document.getElementById("packFilter").value || "").toLowerCase();
  const grid = document.getElementById("packsGrid");
  grid.innerHTML = "";
  const items = [
    ...(APP_STATE.manifest.packs || []).map(p => ({{ ...p, group: "pack" }})),
    ...(APP_STATE.manifest.domains || []).map(d => ({{ ...d, group: "domain" }}))
  ].filter(it => !q || it.id.toLowerCase().includes(q) || (it.name || "").toLowerCase().includes(q));
  for (const it of items) {{
    const lbl = document.createElement("label");
    lbl.className = "pack-pill";
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.checked = it.group === "pack" ? SELECTED_PACKS.has(it.id) : SELECTED_DOMAINS.has(it.id);
    cb.onchange = () => {{
      const set = it.group === "pack" ? SELECTED_PACKS : SELECTED_DOMAINS;
      if (cb.checked) set.add(it.id); else set.delete(it.id);
    }};
    const txt = document.createElement("span");
    txt.textContent = (it.group === "pack" ? "[stack] " : "[domain] ") + it.id;
    lbl.append(cb, txt);
    grid.appendChild(lbl);
  }}
}}

function renderWaves(orch) {{
  const board = document.getElementById("wavesBoard");
  board.innerHTML = "";
  if (!orch) return;
  const cols = [
    ["Wave 0 · Contracts", orch.waves.wave0 || []],
    ["Wave 1 · Parallel Workers", orch.waves.wave1 || []],
    ["Wave 2 · Blind Verifier", orch.waves.wave2 || []]
  ];
  for (const [title, list] of cols) {{
    const col = document.createElement("div");
    const h = document.createElement("div");
    h.style.cssText = "font-weight:700;font-size:0.84rem;margin-bottom:8px;color:var(--muted);";
    h.textContent = title + " (" + list.length + ")";
    col.appendChild(h);
    for (const t of list) {{
      const card = document.createElement("div");
      card.className = "task-item";
      const top = document.createElement("div");
      top.textContent = "[" + t.status + "] " + t.id + (t.owner ? " @" + t.owner : "");
      top.style.fontWeight = "600";
      const sub = document.createElement("div");
      sub.style.color = "var(--muted)";
      sub.textContent = (t.files && t.files.length) ? ("Lease: " + t.files.join(", ")) : t.title;
      card.append(top, sub);
      if (t.status !== "done") {{
        const b = document.createElement("button");
        b.className = "btn secondary";
        b.style.marginTop = "6px";
        b.textContent = "Mark Done";
        b.onclick = () => completeTask(t.id);
        card.appendChild(b);
      }}
      col.appendChild(card);
    }}
    board.appendChild(col);
  }}
}}

async function refresh() {{
  const st = await api("GET", "/api/state");
  APP_STATE = st;
  document.getElementById("verBadge").textContent = "v" + (st.lock.interlinkedVersion || st.manifest.version);
  document.getElementById("targetBadge").textContent = st.target;
  document.getElementById("bootstrapBanner").hidden = st.installed;
  if (!st.installed && st.inspect) {{
    document.getElementById("inspectSummary").textContent =
      "Detected stacks: " + (st.inspect.packs.join(", ") || "greenfield") +
      " | Domains: " + (st.inspect.domains.join(", ") || "core");
  }}
  SELECTED_PACKS = new Set(st.installed ? st.lock.packs : (st.inspect ? st.inspect.packs : []));
  SELECTED_DOMAINS = new Set(st.installed ? st.lock.domains : (st.inspect ? st.inspect.domains : []));

  const circ = 226.2;
  const score = st.doctor ? st.doctor.score : 0;
  document.getElementById("gaugeArc").setAttribute("stroke-dasharray", ((score / 100) * circ).toFixed(1) + " " + circ);
  document.getElementById("gaugeText").textContent = st.doctor ? String(score) : "--";
  document.getElementById("gradeLabel").textContent = st.doctor ? ("Grade " + st.doctor.grade + " (" + score + "/100)") : "Unbootstrapped";
  document.getElementById("remSummary").textContent = st.doctor
    ? (st.doctor.remediations.length ? st.doctor.remediations[0].action : "Zero remediations — 100% healthy.")
    : "Bootstrap to activate deterministic sensors.";

  const floor = st.budget.summary.alwaysLoadedFloor.estimatedTokens;
  document.getElementById("tokFloor").textContent = "~" + floor + " tok";
  document.getElementById("tokBar").style.width = Math.min(100, (floor / 2500) * 100).toFixed(1) + "%";
  document.getElementById("tokBreakdown").textContent =
    "Conditional: ~" + st.budget.summary.conditionalAndSharded.estimatedTokens + " tok · " +
    "Rules: ~" + st.budget.summary.onDemandRules.estimatedTokens + " tok · " +
    "Skills: ~" + st.budget.summary.onDemandSkillBodies.estimatedTokens + " tok";

  document.querySelectorAll("[data-posture]").forEach(b => {{
    b.classList.toggle("active", b.dataset.posture === st.lock.posture);
  }});
  document.querySelectorAll("[data-auto]").forEach(b => {{
    b.classList.toggle("active", st.autonomy && String(st.autonomy.level) === b.dataset.auto);
  }});
  if (st.autonomy) {{
    document.getElementById("autonomySummary").textContent =
      "Profile: L" + st.autonomy.level + " (" + st.autonomy.profile + ") · Custom Allow: " +
      (st.autonomy.customAllow.join(", ") || "none") + " · Custom Deny: " + (st.autonomy.customDeny.join(", ") || "none");
  }}
  if (st.receipt) {{
    document.getElementById("receiptFooter").textContent =
      "[" + st.receipt.status + " · " + st.receipt.totalInvocations + " runs] " + st.receipt.footer;
  }}
  document.getElementById("maOn").classList.toggle("active", !!st.lock.multiAgentDefault);
  document.getElementById("maOff").classList.toggle("active", !st.lock.multiAgentDefault);
  renderPacks();
  renderWaves(st.orchestrate);
}}

async function setAutonomy(level) {{
  await api("POST", "/api/autonomy", {{ level }});
  toast("Autonomy -> L" + level);
  await refresh();
}}
async function addAllowCmd() {{
  const cmd = document.getElementById("allowCmdInput").value.trim();
  if (!cmd) return;
  await api("POST", "/api/autonomy", {{ allowCommand: cmd }});
  document.getElementById("allowCmdInput").value = "";
  toast("Always allowed family: " + cmd);
  await refresh();
}}

async function runInit(stealth) {{
  await api("POST", "/api/init", {{ stealth, multiAgentDefault: false }});
  toast("Bootstrapped repository");
  await refresh();
}}
async function setPosture(posture) {{
  await api("POST", "/api/posture", {{ posture }});
  toast("Posture -> " + posture);
  await refresh();
}}
async function setMultiAgent(val) {{
  await api("POST", "/api/multi-agent", {{ multiAgentDefault: val }});
  toast("Multi-Agent -> " + (val ? "ON" : "OFF"));
  await refresh();
}}
async function savePacks() {{
  const r = await api("POST", "/api/packs", {{ packs: [...SELECTED_PACKS], domains: [...SELECTED_DOMAINS] }});
  toast("Synced packs (+" + r.added.length + "/-" + r.removed.length + ")");
  await refresh();
}}
async function setHooks(agent, uninstall) {{
  await api("POST", "/api/hooks", {{ agent, uninstall }});
  toast("Installed " + agent + " hooks");
}}
async function planOrchestration() {{
  const goal = document.getElementById("goalInput").value.trim();
  const workers = parseInt(document.getElementById("workersInput").value || "3", 10);
  if (!goal) {{ toast("Enter a goal first"); return; }}
  const res = await api("POST", "/api/orchestrate", {{ goal, workers, writeTasks: true }});
  const box = document.getElementById("briefsBox");
  box.innerHTML = "";
  for (const wb of (res.workerBriefs || [])) {{
    const pre = document.createElement("pre");
    pre.className = "brief";
    pre.textContent = wb.brief;
    box.appendChild(pre);
  }}
  if (res.verifierBrief) {{
    const vpre = document.createElement("pre");
    vpre.className = "brief";
    vpre.textContent = res.verifierBrief;
    box.appendChild(vpre);
  }}
  toast("Seeded " + res.workerCount + " disjoint worker shards");
  await refresh();
}}
async function completeTask(id) {{
  await api("POST", "/api/orchestrate", {{ completeTaskId: id, evidence: "Completed via Control Center" }});
  toast("Marked " + id + " done");
  await refresh();
}}
document.getElementById("themeBtn").onclick = () => {{
  const root = document.documentElement;
  root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
}};
refresh().catch(e => toast(e.message));
</script>
</body>
</html>
"""


def _create_ui_server(
    kit_root: Path,
    target: Path,
    host: str = "127.0.0.1",
    port: int = 8765,
    allow_remote: bool = False,
    csrf_token: str | None = None,
) -> tuple[http.server.ThreadingHTTPServer, str]:
    if not _is_loopback_host(host) and not allow_remote:
        raise ValueError(
            f"Refusing to bind non-loopback host {host!r} without --allow-remote."
        )
    kit_root_res = kit_root.resolve()
    target_res = target.resolve()
    token = csrf_token or secrets.token_urlsafe(24)
    html_bytes = _render_ui_html(token).encode("utf-8")

    class _Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
            return

        def _send_bytes(self, code: int, content_type: str, body: bytes) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:",
            )
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, code: int, obj: dict[str, Any]) -> None:
            self._send_bytes(code, "application/json; charset=utf-8", json.dumps(obj).encode("utf-8"))

        def do_GET(self) -> None:  # noqa: N802
            clean_p = self.path.split("?", 1)[0]
            if clean_p in ("/", "/index.html"):
                self._send_bytes(200, "text/html; charset=utf-8", html_bytes)
                return
            if clean_p.startswith("/api/"):
                code, res = _ui_handle_api(kit_root_res, target_res, "GET", clean_p, {})
                self._send_json(code, res)
                return
            self._send_json(404, {"ok": False, "error": "Not found"})

        def do_POST(self) -> None:  # noqa: N802
            clean_p = self.path.split("?", 1)[0]
            if not clean_p.startswith("/api/"):
                self._send_json(404, {"ok": False, "error": "Not found"})
                return
            provided = self.headers.get("X-Interlinked-Token", "")
            if not provided or not secrets.compare_digest(provided, token):
                self._send_json(
                    403,
                    {"ok": False, "error": "Forbidden: missing or invalid X-Interlinked-Token CSRF header."},
                )
                return
            raw_len = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_len)
            except ValueError:
                self._send_json(400, {"ok": False, "error": "Invalid Content-Length"})
                return
            if length < 0 or length > 1_048_576:
                self._send_json(413, {"ok": False, "error": "Request payload too large"})
                return
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            try:
                payload = json.loads(raw_body.decode("utf-8")) if raw_body.strip() else {}
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(400, {"ok": False, "error": f"Invalid JSON body: {exc}"})
                return
            if not isinstance(payload, dict):
                self._send_json(400, {"ok": False, "error": "JSON payload must be an object"})
                return
            code, res = _ui_handle_api(kit_root_res, target_res, "POST", clean_p, payload)
            self._send_json(code, res)

    bind_host = "::1" if host.strip() in ("::1", "[::1]") else host.strip()
    if ":" in bind_host:
        class _V6Server(http.server.ThreadingHTTPServer):
            address_family = socket.AF_INET6

        srv: http.server.ThreadingHTTPServer = _V6Server((bind_host, int(port)), _Handler)
    else:
        srv = http.server.ThreadingHTTPServer((bind_host, int(port)), _Handler)
    return srv, token


def cmd_ui(args: argparse.Namespace) -> int:
    host = str(args.host).strip()
    if not _is_loopback_host(host) and not args.allow_remote:
        print(f"[ERR] Refusing to bind non-loopback host '{host}' without --allow-remote.")
        return 1
    srv, _ = _create_ui_server(
        Path(args.kit_root),
        Path(args.target),
        host=host,
        port=int(args.port),
        allow_remote=bool(args.allow_remote),
    )
    actual_port = srv.server_address[1]
    disp_host = f"[{host}]" if (":" in host and not host.startswith("[")) else host
    url = f"http://{disp_host}:{actual_port}"
    print(f"interlinked Visual Control Center listening at {url} (Ctrl+C to stop)")
    if not args.no_open:
        try:
            threading.Timer(0.15, lambda: webbrowser.open(url)).start()
        except OSError:
            pass
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0
