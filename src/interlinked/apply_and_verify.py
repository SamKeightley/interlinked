"""Apply engine, check/verify fitness gates, cochange radar, and pack validator."""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import stat
from pathlib import Path
from typing import Any

from .core import (
    COMMAND_SHIM_SPECS,
    DEFAULT_UPSTREAM_MANIFEST_URL,
    DEFAULT_UPSTREAM_REPO,
    EMBED_CLI_REL,
    FENCE_RE,
    FITNESS_REL,
    FITNESS_SKIP_DIRS,
    INDEX_LINK_RE,
    INDEX_REL,
    INLINE_CODE_RE,
    ISO_DATE_RE,
    LEDGER_REL,
    LINK_RE,
    LOCK_REL,
    MANAGED_BLOCK_ID_RE,
    MANAGED_SHA_RE,
    META_PLACEHOLDER_TOKENS,
    PACKS_HEADING,
    PACK_ALLOWED_KEYS,
    PACK_ID_RE,
    PLACEHOLDER_RE,
    PROTECTED_FILES,
    RETIRE_WHEN_RE,
    SHARDED_AGENTS_SKIP_DIRS,
    SHA_CELL_RE,
    SKIP_WALK_DIRS,
    STEALTH_END,
    STEALTH_START,
    TARGET_RULE_RE,
    TARGET_SKILL_ASSET_RE,
    TARGET_SKILL_RE,
    THIN_ROOT_SHIMS,
    VALID_POSTURES,
    _canonical_block_sha,
    _dedup,
    _detect_newline,
    _did_you_mean,
    _format_managed_block,
    _git,
    _git_changed_files,
    _git_head,
    _glob_match,
    _inject_or_replace_managed_block,
    _is_skipped,
    _load_manifest,
    _load_pack,
    _merge_overlay_manifest,
    _posix,
    _read_source,
    _resolve_overlay_dir,
    _scan_managed_blocks,
    _sha256,
    _write_text,
)
from .run_and_scan import _scan_file_for_skill_threats


def _merge_index(index_text: str, entries: list[str]) -> str:
    existing = {ln.strip() for ln in index_text.splitlines()}
    to_add = [e for e in _dedup(entries) if e.strip() and e.strip() not in existing]
    if not to_add:
        return index_text
    comment = "<!-- Appended during bootstrap or incremental pack installation. -->"
    lines = [ln for ln in index_text.replace("\r\n", "\n").splitlines() if ln.strip() != comment]
    if PACKS_HEADING not in [ln.strip() for ln in lines]:
        if lines and lines[-1].strip():
            lines.append("")
        lines.extend([PACKS_HEADING, ""])
    elif lines and lines[-1].strip() == PACKS_HEADING:
        lines.append("")
    lines.extend(to_add)
    return "\n".join(lines) + "\n"


def _merge_gitignore(target: Path, entries: list[str], newline: str, dry_run: bool) -> bool:
    gi = target / ".gitignore"
    existing = gi.read_text(encoding="utf-8", errors="ignore") if gi.is_file() else ""
    have = {ln.strip() for ln in existing.splitlines()}
    missing = [e for e in entries if e.strip() and e.strip() not in have]
    if not missing:
        return False
    body = existing.replace("\r\n", "\n")
    if body and not body.endswith("\n"):
        body += "\n"
    _write_text(gi, body + "\n".join(missing) + "\n", newline, dry_run)
    return True


def _git_dir(target: Path) -> Path:
    dot_git = target / ".git"
    if dot_git.is_file():
        text = dot_git.read_text(encoding="utf-8", errors="ignore").strip()
        if text.lower().startswith("gitdir:"):
            raw = text.split(":", 1)[1].strip()
            gdir = Path(raw)
            if not gdir.is_absolute():
                gdir = (target / gdir).resolve()
            return gdir
    return dot_git


def _git_info_exclude_path(target: Path) -> Path:
    return _git_dir(target) / "info" / "exclude"


def _collect_stealth_entries(
    target: Path, active_targets: list[str]
) -> list[str]:
    active_set = {_posix(t) for t in active_targets}
    entries: list[str] = []
    if "AGENTS.md" in active_set:
        entries.append("AGENTS.md")
    entries.append(".agents/")

    doc_targets = sorted(t for t in active_set if t.startswith("docs/"))
    if doc_targets:
        docs_dir = target / "docs"
        has_foreign_docs = False
        if docs_dir.is_dir():
            for root, dirs, files in os.walk(docs_dir):
                dirs[:] = [d for d in dirs if d not in SKIP_WALK_DIRS]
                for fn in files:
                    rel = _posix((Path(root) / fn).relative_to(target))
                    if rel not in active_set:
                        has_foreign_docs = True
                        break
                if has_foreign_docs:
                    break
        if has_foreign_docs:
            entries.extend(doc_targets)
        else:
            entries.append("docs/")

    others = sorted(
        t
        for t in active_set
        if t != "AGENTS.md" and not t.startswith(".agents/") and not t.startswith("docs/")
    )
    entries.extend(others)
    return _dedup(entries)


def _update_stealth_exclude(
    target: Path, entries: list[str], newline: str, dry_run: bool
) -> bool:
    exclude_path = _git_info_exclude_path(target)
    existing = exclude_path.read_text(encoding="utf-8", errors="ignore") if exclude_path.is_file() else ""
    existing_norm = existing.replace("\r\n", "\n").replace("\r", "\n")
    block = "\n".join([STEALTH_START, *entries, STEALTH_END])
    block_re = re.compile(
        rf"^{re.escape(STEALTH_START)}\n.*?^{re.escape(STEALTH_END)}$",
        re.M | re.S,
    )
    if block_re.search(existing_norm):
        updated = block_re.sub(block, existing_norm, count=1)
        if not updated.endswith("\n"):
            updated += "\n"
    else:
        prefix = existing_norm
        if prefix and not prefix.endswith("\n"):
            prefix += "\n"
        updated = prefix + block + "\n"
    if updated == existing_norm and exclude_path.is_file():
        return False
    _write_text(exclude_path, updated, newline, dry_run)
    return True


def _build_glob_shims(shims: list[str], packs: list[dict[str, Any]]) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    for pack in packs:
        globs = pack.get("globs") or []
        globs = [globs] if isinstance(globs, str) else globs
        rules = [f["target"] for f in pack.get("files", []) if f["target"].startswith(".agents/rules/")]
        if not globs or not rules:
            continue
        pid, pname = pack["id"], pack.get("name", pack["id"])
        refs = ", ".join(f"`{r}`" for r in rules)
        body = (
            f"Read and follow {refs} when editing files in this scope.\n"
            f"Do not duplicate rules here; `.agents/` is the single source of truth.\n"
        )
        if "cursor" in shims:
            out.append(
                (
                    f".cursor/rules/interlinked-{pid}.mdc",
                    f"generated:glob-shim:cursor:{pid}",
                    f"---\ndescription: Load {pname} conventions from {rules[0]}.\nglobs: {', '.join(globs)}\nalwaysApply: false\n---\n\n{body}",
                )
            )
        if "claude" in shims:
            paths = "\n".join(f'  - "{g}"' for g in globs)
            out.append(
                (
                    f".claude/rules/interlinked-{pid}.md",
                    f"generated:glob-shim:claude:{pid}",
                    f"---\npaths:\n{paths}\n---\n\n{body}",
                )
            )
        if "copilot" in shims:
            out.append(
                (
                    f".github/instructions/interlinked-{pid}.instructions.md",
                    f"generated:glob-shim:copilot:{pid}",
                    f'---\napplyTo: "{",".join(globs)}"\n---\n\n{body}',
                )
            )
    return out


def _build_command_shims(shims: list[str]) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    for cmd_name, skill_name, cli_args, desc in COMMAND_SHIM_SPECS:
        skill_ref = f"`.agents/skills/{skill_name}/SKILL.md`"
        cli_ref = f"`python .agents/interlinked.py {cli_args}`"
        if "claude" in shims:
            out.append(
                (
                    f".claude/commands/{cmd_name}.md",
                    f"generated:command-shim:claude:{cmd_name}",
                    (
                        f"---\ndescription: {desc}\n---\n\n"
                        f"Read and follow {skill_ref} for `$ARGUMENTS`.\n"
                        f"Run {cli_ref} for deterministic checks.\n"
                        "Do not duplicate rules here; `AGENTS.md` and `.agents/` are authoritative.\n"
                    ),
                )
            )
        if "windsurf" in shims:
            out.append(
                (
                    f".windsurf/workflows/{cmd_name}.md",
                    f"generated:command-shim:windsurf:{cmd_name}",
                    (
                        f"---\ndescription: {desc}\n---\n\n"
                        f"1. Read and follow {skill_ref}.\n"
                        f"2. Run {cli_ref} for deterministic checks.\n"
                        "3. Keep `AGENTS.md` and `.agents/` as the single source of truth.\n"
                    ),
                )
            )
        if "copilot" in shims:
            out.append(
                (
                    f".github/prompts/{cmd_name}.prompt.md",
                    f"generated:command-shim:copilot:{cmd_name}",
                    (
                        f"---\ndescription: {desc}\n---\n\n"
                        f"Read and follow {skill_ref}.\n"
                        f"Run {cli_ref} for deterministic checks.\n"
                        "Do not duplicate rules here; `AGENTS.md` and `.agents/` are authoritative.\n"
                    ),
                )
            )
    return out


def _build_agent_role_shims(shims: list[str]) -> list[tuple[str, str, str]]:
    if "claude" not in shims:
        return []
    return [
        (
            ".claude/agents/interlinked-explorer.md",
            "generated:agent-shim:claude:interlinked-explorer",
            (
                "---\n"
                "name: interlinked-explorer\n"
                "description: Read-only blast-radius and codebase scout mapping structure and impact before edits.\n"
                "tools: Read, Grep, Glob, Bash\n"
                "---\n\n"
                "Operate strictly read-only; never create, edit, or delete files.\n"
                "Follow `AGENTS.md` and `.agents/skills/orient-codebase/SKILL.md`.\n"
                "Run `python .agents/interlinked.py map --target .` and `python .agents/interlinked.py impact --target .`.\n"
                "Return affected files, public contracts, co-change partners, and targeted tests concisely.\n"
            ),
        ),
        (
            ".claude/agents/interlinked-worker.md",
            "generated:agent-shim:claude:interlinked-worker",
            (
                "---\n"
                "name: interlinked-worker\n"
                "description: Disjoint file-lease implementation worker executing scoped slices under backpressure.\n"
                "tools: Read, Edit, Write, MultiEdit, Grep, Glob, Bash\n"
                "---\n\n"
                "Edit strictly inside your assigned file-lease globs; never touch `AGENTS.md`, `.agents/`, or sibling shards.\n"
                "Follow `AGENTS.md`, `.agents/INDEX.md`, and `.agents/skills/agent-orchestration/SKILL.md`.\n"
                "Execute leased steps continuously without pausing between subtasks; log `[ASSUMPTION]` for reversible ambiguities and keep going.\n"
                "Run targeted tests via `python .agents/interlinked.py run --target . -- <test_cmd>`.\n"
                "Record task completion evidence and report modified files, `[ASSUMPTION]` defaults, and observed test results.\n"
            ),
        ),
        (
            ".claude/agents/interlinked-verifier.md",
            "generated:agent-shim:claude:interlinked-verifier",
            (
                "---\n"
                "name: interlinked-verifier\n"
                "description: Fresh-context Two-Stage Gatekeeper verifier auditing spec compliance and quality read-only.\n"
                "tools: Read, Grep, Glob, Bash\n"
                "---\n\n"
                "Never edit source files; audit with zero builder confirmation bias.\n"
                "Follow `.agents/skills/agent-orchestration/SKILL.md` and `.agents/skills/convergent-audit/SKILL.md`.\n"
                "Stage 1 (Spec Compliance): verify each requirement binary PASS/FAIL against diff and tests.\n"
                "Stage 2 (Quality & Gates): audit security/architecture and run `python .agents/interlinked.py orchestrate verify --target .`.\n"
            ),
        ),
    ]


def _seed_fitness_json(base_text: str, pack_defs: list[dict[str, Any]]) -> str:
    try:
        doc = json.loads(base_text)
    except json.JSONDecodeError:
        return base_text
    if not isinstance(doc, dict):
        return base_text

    changed = False
    for section in ("importRules", "bannedPatterns", "maxFileLines"):
        existing = list(doc.get(section, [])) if isinstance(doc.get(section), list) else []
        seen = {
            str(r["name"])
            for r in existing
            if isinstance(r, dict) and isinstance(r.get("name"), str) and r["name"].strip()
        }
        for pdef in pack_defs:
            fd = pdef.get("fitnessDefaults")
            if not isinstance(fd, dict):
                continue
            rules = fd.get(section)
            if not isinstance(rules, list):
                continue
            for rule in rules:
                if not isinstance(rule, dict):
                    continue
                rname = rule.get("name")
                if not isinstance(rname, str) or not rname.strip() or rname in seen:
                    continue
                seen.add(rname)
                existing.append(rule)
                changed = True
        if section in doc or existing:
            doc[section] = existing

    if not changed:
        return base_text
    return json.dumps(doc, indent=2) + "\n"


def _collect_spokes(
    kit_root: Path,
    manifest: dict[str, Any],
    packs: list[str],
    domains: list[str],
    shims: list[str],
    emit_glob: bool,
    skip_patterns: list[str],
    skip_github: bool,
    seed_fitness: bool = True,
    emit_commands: bool = False,
    emit_agents: bool = False,
) -> tuple[dict[str, tuple[str, str]], list[str], list[str]]:
    """Return (rel -> (source_id, text), index_entries, skipped_rels) for managed spoke files."""
    pack_defs = [_load_pack(kit_root, manifest, "packs", p) for p in packs]
    domain_defs = [_load_pack(kit_root, manifest, "domains", d) for d in domains]
    shim_map = {s["id"]: s for s in manifest.get("shims", [])}
    for sid in shims:
        if sid not in shim_map:
            hint = _did_you_mean(sid, shim_map.keys())
            raise SystemExit(f"Error: unknown shim '{sid}' in manifest.json{hint}")

    spokes: dict[str, tuple[str, str]] = {}
    skipped: list[str] = []
    index_entries: list[str] = []

    def add(rel: str, src_id: str, content: str) -> None:
        r = _posix(rel)
        if _is_skipped(r, skip_patterns, skip_github):
            skipped.append(r)
        else:
            spokes[r] = (src_id, content)

    for item in manifest["core"]:
        r = _posix(item["target"])
        if r not in PROTECTED_FILES and r != INDEX_REL:
            item_root = Path(item.get("_root", kit_root))
            add(r, item["source"], _read_source(item["source"], item_root, kit_root))
    for sid in shims:
        sitem = shim_map[sid]
        sroot = Path(sitem.get("_root", kit_root))
        add(sitem["target"], sitem["source"], _read_source(sitem["source"], sroot, kit_root))
    for pdef in pack_defs + domain_defs:
        index_entries.extend(pdef.get("indexEntries", []))
        proot = Path(pdef.get("_root", kit_root))
        pdir = Path(pdef.get("_packDir", proot))
        for fitem in pdef.get("files", []):
            add(fitem["target"], fitem["source"], _read_source(fitem["source"], proot, kit_root, pdir))
    if emit_glob:
        for rel, src_id, content in _build_glob_shims(shims, pack_defs + domain_defs):
            add(rel, src_id, content)
    if emit_commands:
        for rel, src_id, content in _build_command_shims(shims):
            add(rel, src_id, content)
    if emit_agents:
        for rel, src_id, content in _build_agent_role_shims(shims):
            add(rel, src_id, content)
    for ov_item in manifest.get("_overlayFiles", []):
        ov_root = Path(ov_item.get("_root", kit_root))
        add(
            ov_item["target"],
            f"overlay:{ov_item['source']}",
            _read_source(ov_item["source"], ov_root, kit_root),
        )
    index_entries.extend(manifest.get("_overlayIndexEntries", []))
    if seed_fitness and FITNESS_REL in spokes:
        f_src, f_text = spokes[FITNESS_REL]
        spokes[FITNESS_REL] = (f_src, _seed_fitness_json(f_text, pack_defs + domain_defs))
    return spokes, index_entries, skipped


def _apply_overlay_blocks_to_text(
    t_rel: str,
    text_in: str,
    blocks_by_target: dict[str, list[dict[str, Any]]],
    kit_root: Path,
) -> str:
    out_txt = text_in
    for mb in blocks_by_target.get(t_rel, []):
        mb_body = _read_source(mb["source"], Path(mb["_root"]), kit_root)
        formatted = _format_managed_block(mb["id"], mb_body, source=mb["source"])
        out_txt = _inject_or_replace_managed_block(out_txt, mb["id"], formatted, position=mb["position"])
    return out_txt


def _apply_resolve_options(
    kit_root: Path,
    target: Path,
    cfg: dict[str, Any],
    *,
    overlay_arg: str | None,
    vars_path: Path | None,
    posture_arg: str | None,
    stealth_arg: bool,
    dry_run: bool,
    emit_glob_arg: bool,
    single_agent_arg: bool,
    emit_commands_arg: bool,
    emit_agents_arg: bool,
    no_emit_agents_arg: bool,
    no_embed_cli: bool,
    no_seed_fitness: bool,
    force_arg: bool,
    log: Any,
) -> dict[str, Any]:
    kit_root, target = kit_root.resolve(), target.resolve()
    overlay_root = _resolve_overlay_dir(overlay_arg, cfg.get("extends"), vars_path)
    manifest = _merge_overlay_manifest(kit_root, _load_manifest(kit_root), overlay_root)
    newline = _detect_newline(target)
    force = force_arg or bool(cfg.get("overwriteExisting", False))
    emit_glob = emit_glob_arg or bool(cfg.get("emitGlobShims", False))
    emit_commands = emit_commands_arg or bool(cfg.get("emitCommands", False))
    if single_agent_arg:
        multi_agent_default = False
    elif cfg.get("multiAgentDefault") is False:
        multi_agent_default = False
    else:
        multi_agent_default = bool(cfg.get("multiAgentDefault", False))
    if no_emit_agents_arg:
        emit_agents = False
    elif emit_agents_arg:
        emit_agents = True
    else:
        emit_agents = bool(cfg.get("emitAgents", False))
    stealth = stealth_arg or bool(cfg.get("stealth", False))
    embed_cli = (not no_embed_cli) and bool(cfg.get("embedCli", False) or cfg.get("vendorFallback", False))
    seed_fitness = not no_seed_fitness and bool(cfg.get("seedFitness", True))
    posture = (posture_arg or cfg.get("posture") or "standard").strip().lower()
    if posture not in VALID_POSTURES:
        raise SystemExit(f"Error: invalid posture '{posture}' (expected one of {', '.join(VALID_POSTURES)})")

    preset_name = cfg.get("preset") or None
    preset_domains: list[str] = []
    if preset_name:
        presets_map = manifest.get("presets", {})
        if preset_name not in presets_map:
            hint = _did_you_mean(preset_name, presets_map.keys())
            raise SystemExit(f"Error: unknown preset '{preset_name}'{hint}")
        preset_domains = list(presets_map[preset_name].get("domains", []))

    skip_github = (target / ".github" / ".git").exists() and not (target / ".git").exists() and not force_arg
    if skip_github:
        log("GUARDRAIL: detected .github/.git without root .git; skipping .github/*")

    return {
        "kit_root": kit_root,
        "target": target,
        "overlay_root": overlay_root,
        "manifest": manifest,
        "newline": newline,
        "dry_run": dry_run,
        "verb": "WOULD WRITE" if dry_run else "WRITE",
        "force": force,
        "emit_glob": emit_glob,
        "emit_commands": emit_commands,
        "multi_agent_default": multi_agent_default,
        "emit_agents": emit_agents,
        "stealth": stealth,
        "embed_cli": embed_cli,
        "seed_fitness": seed_fitness,
        "posture": posture,
        "preset_name": preset_name,
        "packs": _dedup(list(cfg.get("packs", []))),
        "domains": _dedup(preset_domains + list(cfg.get("domains", []))),
        "shims": _dedup(list(cfg.get("shims", []))),
        "skip_patterns": list(cfg.get("skipPaths", [])),
        "placeholders": dict(cfg.get("placeholders", {})),
        "skip_github": skip_github,
    }


def _apply_prepare_target_plan(plan: dict[str, Any]) -> None:
    kit_root: Path = plan["kit_root"]
    target: Path = plan["target"]
    manifest: dict[str, Any] = plan["manifest"]
    skip_patterns: list[str] = plan["skip_patterns"]
    skip_github: bool = plan["skip_github"]

    spokes, index_entries, skipped_spokes = _collect_spokes(
        kit_root,
        manifest,
        plan["packs"],
        plan["domains"],
        plan["shims"],
        plan["emit_glob"],
        skip_patterns,
        skip_github,
        seed_fitness=plan["seed_fitness"],
        emit_commands=plan["emit_commands"],
        emit_agents=plan["emit_agents"],
    )
    if plan["embed_cli"]:
        cli_src = kit_root / "interlinked.py"
        if not cli_src.is_file():
            cli_src = Path(__file__).resolve()
        if _is_skipped(EMBED_CLI_REL, skip_patterns, skip_github):
            skipped_spokes.append(EMBED_CLI_REL)
        elif cli_src.is_file():
            spokes[EMBED_CLI_REL] = ("interlinked.py", cli_src.read_text(encoding="utf-8"))

    skipped_set = set(skipped_spokes)
    active_core_targets: list[str] = []
    for item in manifest["core"]:
        r = _posix(item["target"])
        if r in PROTECTED_FILES or r == INDEX_REL:
            if _is_skipped(r, skip_patterns, skip_github):
                skipped_set.add(r)
            else:
                active_core_targets.append(r)

    blocks_by_target: dict[str, list[dict[str, Any]]] = {}
    for mb in manifest.get("_overlayManagedBlocks", []):
        blocks_by_target.setdefault(_posix(mb["target"]), []).append(mb)

    for s_rel in list(spokes.keys()):
        if s_rel in blocks_by_target and s_rel != EMBED_CLI_REL:
            s_src, s_txt = spokes[s_rel]
            spokes[s_rel] = (s_src, _apply_overlay_blocks_to_text(s_rel, s_txt, blocks_by_target, kit_root))

    plan["spokes"] = spokes
    plan["index_entries"] = index_entries
    plan["skipped_spokes"] = skipped_spokes
    plan["skipped_set"] = skipped_set
    plan["active_core_targets"] = active_core_targets
    plan["blocks_by_target"] = blocks_by_target
    plan["stealth_entries"] = (
        _collect_stealth_entries(target, active_core_targets + list(spokes.keys())) if plan["stealth"] else []
    )


def _apply_write_core_and_overlay(plan: dict[str, Any], log: Any) -> list[str]:
    kit_root: Path = plan["kit_root"]
    target: Path = plan["target"]
    manifest: dict[str, Any] = plan["manifest"]
    skipped_set: set[str] = plan["skipped_set"]
    blocks_by_target: dict[str, list[dict[str, Any]]] = plan["blocks_by_target"]
    placeholders: dict[str, Any] = plan["placeholders"]
    newline: str = plan["newline"]
    dry_run: bool = plan["dry_run"]
    verb: str = plan["verb"]
    written_files: list[str] = []

    for item in manifest["core"]:
        rel = _posix(item["target"])
        if rel not in PROTECTED_FILES and rel != INDEX_REL:
            continue
        if rel in skipped_set:
            log(f"SKIP (guardrail/skipPaths): {rel}")
            continue
        dest = target / rel
        if rel in PROTECTED_FILES and dest.exists() and not plan["force"]:
            log(f"SKIP (exists): {rel}")
            continue
        item_root = Path(item.get("_root", kit_root))
        rendered = _read_source(item["source"], item_root, kit_root)
        for k, v in placeholders.items():
            rendered = rendered.replace(f"{{{{{k}}}}}", str(v))
        if rel == "AGENTS.md" and skipped_set:
            for srel in skipped_set:
                esc = re.escape(srel)
                rendered = re.sub(rf"\s*·\s*\[[^\]]+\]\(\./{esc}\)", "", rendered)
                rendered = re.sub(rf"\[[^\]]+\]\(\./{esc}\)\s*·\s*", "", rendered)
        if rel == INDEX_REL:
            rendered = _merge_index(rendered, plan["index_entries"])
            if "docs/decisions/TOMBSTONES.md" in skipped_set:
                rendered = rendered.replace(
                    "[`docs/decisions/TOMBSTONES.md`](../docs/decisions/TOMBSTONES.md)",
                    "`docs/decisions/TOMBSTONES.md`",
                )
            if ".agents/fitness.json" in skipped_set:
                rendered = rendered.replace(
                    "[`.agents/fitness.json`](./fitness.json)",
                    "`.agents/fitness.json`",
                )
        if rel in blocks_by_target:
            rendered = _apply_overlay_blocks_to_text(rel, rendered, blocks_by_target, kit_root)
        _write_text(dest, rendered, newline, dry_run)
        written_files.append(rel)
        log(f"{verb}: {rel}")

    for extra_rel in sorted(blocks_by_target):
        if extra_rel in plan["active_core_targets"] or extra_rel in plan["spokes"] or extra_rel in skipped_set:
            continue
        if _is_skipped(extra_rel, plan["skip_patterns"], plan["skip_github"]):
            continue
        extra_dest = target / extra_rel
        if extra_dest.is_file():
            orig_extra = extra_dest.read_text(encoding="utf-8", errors="ignore")
            updated_extra = _apply_overlay_blocks_to_text(extra_rel, orig_extra, blocks_by_target, kit_root)
            if updated_extra != orig_extra.replace("\r\n", "\n").replace("\r", "\n"):
                _write_text(extra_dest, updated_extra, newline, dry_run)
                written_files.append(extra_rel)
                log(f"{verb}: {extra_rel}")

    return written_files


def _apply_finalize_lock_and_extras(
    plan: dict[str, Any],
    written_files: list[str],
    log: Any,
) -> dict[str, Any]:
    kit_root: Path = plan["kit_root"]
    target: Path = plan["target"]
    manifest: dict[str, Any] = plan["manifest"]
    newline: str = plan["newline"]
    dry_run: bool = plan["dry_run"]
    verb: str = plan["verb"]

    for srel in plan["skipped_spokes"]:
        log(f"SKIP (guardrail/skipPaths): {srel}")

    managed: dict[str, dict[str, str]] = {}
    for rel, (src_id, content) in sorted(plan["spokes"].items()):
        dest = target / rel
        data = _write_text(dest, content, newline, dry_run)
        if rel == EMBED_CLI_REL and not dry_run:
            try:
                mode = dest.stat().st_mode
                dest.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            except OSError:
                pass
        managed[rel] = {"source": src_id, "sha256": _sha256(data)}
        written_files.append(rel)
        log(f"{verb}: {rel}")

    if plan["stealth"]:
        if _update_stealth_exclude(target, plan["stealth_entries"], newline, dry_run):
            log(f"{'WOULD UPDATE' if dry_run else 'UPDATE'}: .git/info/exclude")
    else:
        if _merge_gitignore(target, manifest.get("gitignoreRecommended", [".agents/handoff.md"]), newline, dry_run):
            log(f"{'WOULD UPDATE' if dry_run else 'UPDATE'}: .gitignore")

    lock: dict[str, Any] = {
        "schemaVersion": manifest.get("schemaVersion", "1.0.0"),
        "interlinkedVersion": manifest["version"],
        "interlinkedCommit": _git_head(kit_root),
        "upstreamRepo": manifest.get("upstreamRepo", DEFAULT_UPSTREAM_REPO),
        "upstreamManifestUrl": manifest.get("upstreamManifestUrl", DEFAULT_UPSTREAM_MANIFEST_URL),
        "posture": plan["posture"],
        "multiAgentDefault": plan["multi_agent_default"],
        "preset": plan["preset_name"],
        "packs": plan["packs"],
        "domains": plan["domains"],
        "shims": plan["shims"],
        "emitGlobShims": plan["emit_glob"],
        "emitCommands": plan["emit_commands"],
        "emitAgents": plan["emit_agents"],
        "embedCli": plan["embed_cli"],
        "engine": "python-fallback" if plan["embed_cli"] else "native",
        "seedFitness": plan["seed_fitness"],
        "stealth": plan["stealth"],
        "skipPaths": plan["skip_patterns"],
        "managedFiles": managed,
    }
    if plan["overlay_root"] is not None:
        lock["overlay"] = str(plan["overlay_root"])
    _write_text(target / LOCK_REL, json.dumps(lock, indent=2) + "\n", newline, dry_run)
    written_files.append(LOCK_REL)
    log(f"{verb}: {LOCK_REL}")
    return lock


def _apply_from_config(
    kit_root: Path,
    target: Path,
    cfg: dict[str, Any],
    *,
    overlay_arg: str | None = None,
    vars_path: Path | None = None,
    posture_arg: str | None = None,
    stealth_arg: bool = False,
    dry_run: bool = False,
    emit_glob_arg: bool = False,
    single_agent_arg: bool = False,
    emit_commands_arg: bool = False,
    emit_agents_arg: bool = False,
    no_emit_agents_arg: bool = False,
    no_embed_cli: bool = False,
    no_seed_fitness: bool = False,
    force_arg: bool = False,
    quiet: bool = False,
) -> tuple[int, dict[str, Any]]:
    def log(msg: str) -> None:
        if not quiet:
            print(msg)

    plan = _apply_resolve_options(
        kit_root,
        target,
        cfg,
        overlay_arg=overlay_arg,
        vars_path=vars_path,
        posture_arg=posture_arg,
        stealth_arg=stealth_arg,
        dry_run=dry_run,
        emit_glob_arg=emit_glob_arg,
        single_agent_arg=single_agent_arg,
        emit_commands_arg=emit_commands_arg,
        emit_agents_arg=emit_agents_arg,
        no_emit_agents_arg=no_emit_agents_arg,
        no_embed_cli=no_embed_cli,
        no_seed_fitness=no_seed_fitness,
        force_arg=force_arg,
        log=log,
    )
    _apply_prepare_target_plan(plan)
    written_files = _apply_write_core_and_overlay(plan, log)
    lock = _apply_finalize_lock_and_extras(plan, written_files, log)

    resolved_target: Path = plan["target"]
    if dry_run:
        return 0, {"ok": True, "dryRun": True, "writtenFiles": written_files, "lock": lock, "check": None}
    if quiet:
        chk = _evaluate_check(resolved_target, strict_ledger=False)
        return (0 if chk["ok"] else 1), {"ok": bool(chk["ok"]), "dryRun": False, "writtenFiles": written_files, "lock": lock, "check": chk}
    rc = run_check(resolved_target, strict_ledger=False, as_json=False)
    return rc, {"ok": rc == 0, "dryRun": False, "writtenFiles": written_files, "lock": lock}


def cmd_apply(args: argparse.Namespace) -> int:
    kit_root, target = Path(args.kit_root).resolve(), Path(args.target).resolve()
    vars_path = Path(args.vars)
    cfg = json.loads(vars_path.read_text(encoding="utf-8"))
    if bool(getattr(args, "vendor_fallback", False)):
        cfg["embedCli"] = True
        cfg["vendorFallback"] = True
    rc, _ = _apply_from_config(
        kit_root,
        target,
        cfg,
        overlay_arg=getattr(args, "overlay", None),
        vars_path=vars_path,
        posture_arg=getattr(args, "posture", None),
        stealth_arg=bool(getattr(args, "stealth", False)),
        dry_run=bool(args.dry_run),
        emit_glob_arg=bool(args.emit_glob_shims),
        single_agent_arg=bool(getattr(args, "single_agent", False)),
        emit_commands_arg=bool(getattr(args, "emit_commands", False)),
        emit_agents_arg=bool(getattr(args, "emit_agents", False)),
        no_emit_agents_arg=bool(getattr(args, "no_emit_agents", False)),
        no_embed_cli=bool(getattr(args, "no_embed_cli", False)) and not bool(getattr(args, "vendor_fallback", False)),
        no_seed_fitness=bool(getattr(args, "no_seed_fitness", False)),
        force_arg=bool(args.force),
        quiet=False,
    )
    return rc


def _exists_exact_case(base_dir: Path, rel_str: str, cache: dict[Path, set[str]]) -> tuple[bool, bool]:
    cur = base_dir.resolve()
    exact_so_far = True
    for part in Path(rel_str).parts:
        if part in ("", "."):
            continue
        if part == "..":
            cur = cur.parent
            continue
        if cur not in cache:
            try:
                cache[cur] = set(os.listdir(cur))
            except OSError:
                cache[cur] = set()
        if part in cache[cur]:
            cur = cur / part
            continue
        lower_matches = [name for name in cache[cur] if name.lower() == part.lower()]
        if lower_matches:
            exact_so_far = False
            cur = cur / lower_matches[0]
            continue
        return False, False
    return True, exact_so_far


def _check_ledger_staleness(target: Path) -> list[str]:
    ledger = target / LEDGER_REL
    if not ledger.is_file():
        return []
    loc_idx = sha_idx = -1
    rows: list[tuple[str, str, str]] = []
    for line in ledger.read_text(encoding="utf-8", errors="ignore").splitlines():
        if not line.strip().startswith("|"):
            loc_idx = sha_idx = -1
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if all(re.fullmatch(r":?-{2,}:?", c) for c in cells if c):
            continue
        lower = [c.lower() for c in cells]
        if "location" in lower and "verified commit" in lower:
            loc_idx, sha_idx = lower.index("location"), lower.index("verified commit")
        elif loc_idx >= 0 and sha_idx >= 0 and len(cells) > max(loc_idx, sha_idx):
            m = SHA_CELL_RE.search(cells[sha_idx])
            if m:
                rows.append((cells[0], cells[loc_idx], m.group(1)))
    if not rows:
        return []
    chk = _git(target, "rev-parse", "--is-inside-work-tree")
    if not chk or chk.returncode != 0:
        return []

    diff_cache: dict[str, list[str] | None] = {}
    warnings: list[str] = []
    for surface, loc_cell, sha in rows:
        if sha not in diff_cache:
            res = _git(target, "diff", "--name-only", f"{sha}..HEAD")
            diff_cache[sha] = (
                [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
                if (res and res.returncode == 0)
                else None
            )
        changed = diff_cache[sha]
        if changed is None:
            warnings.append(f"[STALE] {surface}: commit {sha} not found in git history")
            continue
        locs = [
            re.sub(r"^\./+", "", re.sub(r"[:#].*$", "", tok.strip().strip("`"))).rstrip("/")
            for tok in re.split(r"[,;]", loc_cell)
            if tok.strip() and tok.strip() not in ("—", "_TBD_", "TBD")
        ]
        hits: list[str] = []
        for loc in locs:
            parent = Path(loc).parent.as_posix()
            for cf in changed:
                if (
                    cf == loc
                    or cf.startswith(loc + "/")
                    or loc.startswith(cf + "/")
                    or (parent not in ("", ".") and cf.startswith(parent + "/"))
                ):
                    hits.append(cf)
        if hits:
            warnings.append(f"[STALE] {surface} ({loc_cell}) changed since {sha}: {', '.join(_dedup(hits)[:3])}")
    return warnings


def _evaluate_check(
    target: Path, strict_ledger: bool = False, max_agent_lines: int = 100
) -> dict[str, Any]:
    target = target.resolve()
    errors: list[str] = []
    dir_cache: dict[Path, set[str]] = {}

    agents_root = target / "AGENTS.md"
    agents_lines = (
        len(agents_root.read_text(encoding="utf-8", errors="ignore").splitlines())
        if agents_root.is_file()
        else 0
    )
    if not agents_root.is_file():
        errors.append("Missing root AGENTS.md")
    elif agents_lines >= max_agent_lines:
        errors.append(f"AGENTS.md exceeds {max_agent_lines}-line budget ({agents_lines} lines)")

    shims = [
        p
        for p in (
            [target / rel for rel in THIN_ROOT_SHIMS]
            + sorted((target / ".cursor/rules").glob("*.mdc"))
            + sorted((target / ".claude/rules").glob("*.md"))
            + sorted((target / ".claude/commands").glob("*.md"))
            + sorted((target / ".claude/agents").glob("*.md"))
            + sorted((target / ".windsurf/rules").glob("*.md"))
            + sorted((target / ".windsurf/workflows").glob("*.md"))
            + sorted((target / ".github/instructions").glob("*.instructions.md"))
            + sorted((target / ".github/prompts").glob("*.prompt.md"))
        )
        if p.is_file()
    ]
    for sp in shims:
        nlines = len(sp.read_text(encoding="utf-8", errors="ignore").splitlines())
        if nlines > 15:
            errors.append(f"Shim exceeds 15-line limit ({nlines} lines): {sp.relative_to(target).as_posix()}")

    sharded: list[Path] = []
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SHARDED_AGENTS_SKIP_DIRS]
        if "AGENTS.md" in files:
            sharded.append(Path(root) / "AGENTS.md")
    rule_files = sorted((target / ".agents/rules").glob("*.md")) if (target / ".agents/rules").is_dir() else []
    skill_files = sorted((target / ".agents/skills").glob("*/SKILL.md")) if (target / ".agents/skills").is_dir() else []
    doc_files = sorted((target / "docs").rglob("*.md")) if (target / "docs").is_dir() else []
    index_file = target / INDEX_REL
    pr_tpl = target / ".github/pull_request_template.md"

    link_scope = [
        Path(s)
        for s in _dedup(
            [str(p) for p in sorted(sharded) + rule_files + skill_files + doc_files]
            + ([str(index_file)] if index_file.is_file() else [])
        )
    ]
    ph_scope = [
        Path(s)
        for s in _dedup(
            [str(p) for p in link_scope + shims] + ([str(pr_tpl)] if pr_tpl.is_file() else [])
        )
    ]
    for p in ph_scope:
        raw_text = p.read_text(encoding="utf-8", errors="ignore")
        un_fenced = FENCE_RE.sub("", raw_text)
        outside_inline = set(PLACEHOLDER_RE.findall(INLINE_CODE_RE.sub("", un_fenced)))
        inside_inline = {
            tok
            for span in INLINE_CODE_RE.findall(un_fenced)
            for tok in PLACEHOLDER_RE.findall(span)
            if tok not in META_PLACEHOLDER_TOKENS
        }
        found = sorted(outside_inline | inside_inline)
        if found:
            errors.append(f"Leftover placeholder(s) in {p.relative_to(target).as_posix()}: {', '.join(found)}")

    managed_blocks_count = 0
    for mf in link_scope:
        raw_mf = mf.read_text(encoding="utf-8", errors="ignore")
        src_rel = mf.relative_to(target).as_posix()
        text = FENCE_RE.sub("", raw_mf)
        for m in LINK_RE.finditer(text):
            raw = m.group(1).strip().split()[0]
            if not raw or raw.startswith(("#", "/", "<", "mailto:")) or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", raw):
                continue
            rel_link = raw.split("#", 1)[0].split("?", 1)[0]
            if not rel_link:
                continue
            exists_ci, exact = _exists_exact_case(mf.parent, rel_link, dir_cache)
            if not exists_ci:
                errors.append(f"Broken link in {src_rel}: {raw}")
            elif not exact:
                errors.append(f"Wrong filename casing in {src_rel}: {raw}")

        mblocks, mb_parse_errs = _scan_managed_blocks(raw_mf)
        for pe in mb_parse_errs:
            errors.append(f"Managed block error in {src_rel}: {pe}")
        seen_mb_ids: set[str] = set()
        for blk in mblocks:
            managed_blocks_count += 1
            bid = (blk.get("id") or "").strip()
            pinned_sha = (blk.get("sha256") or "").strip().lower()
            if not bid or not MANAGED_BLOCK_ID_RE.match(bid):
                errors.append(f"Managed block in {src_rel}:{blk['line']} has missing or invalid id ({bid!r})")
                continue
            if bid in seen_mb_ids:
                errors.append(f"Duplicate managed block '{bid}' in {src_rel}:{blk['line']}")
            seen_mb_ids.add(bid)
            if not pinned_sha or not MANAGED_SHA_RE.match(pinned_sha):
                errors.append(
                    f"Managed block '{bid}' in {src_rel} has missing or invalid sha256 ({blk.get('sha256')!r})"
                )
                continue
            actual_sha = _canonical_block_sha(blk["inner"])
            if actual_sha != pinned_sha:
                errors.append(
                    f"Managed block '{bid}' in {src_rel} drifted from pinned sha256 "
                    f"(expected {pinned_sha[:12]}..., actual {actual_sha[:12]}...)"
                )

    if index_file.is_file():
        indexed = {
            Path(os.path.normpath(str(Path(".agents") / m.group(1).strip().split("#", 1)[0].split("?", 1)[0]))).as_posix()
            for m in LINK_RE.finditer(FENCE_RE.sub("", index_file.read_text(encoding="utf-8", errors="ignore")))
            if m.group(1).strip() and not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", m.group(1).strip())
        }
        for rf in rule_files + skill_files:
            rel = rf.relative_to(target).as_posix()
            if rel not in indexed:
                errors.append(f"Unregistered in .agents/INDEX.md: {rel}")
    elif rule_files or skill_files:
        errors.append("Missing .agents/INDEX.md while rules/skills exist")

    warnings = _check_ledger_staleness(target)

    # Check [retire-when: ...] metabolism tags across repo governance files (excluding skill manuals & inline code examples).
    today = datetime.date.today()
    retire_tags = 0
    expired_retire_tags = 0
    retire_scope = sorted(sharded) + rule_files + doc_files
    for mf in retire_scope:
        src_rel = mf.relative_to(target).as_posix()
        text = FENCE_RE.sub("", mf.read_text(encoding="utf-8", errors="ignore"))
        for idx, line in enumerate(text.splitlines(), start=1):
            active_line = INLINE_CODE_RE.sub("", line)
            for m in RETIRE_WHEN_RE.finditer(active_line):
                cond = m.group(1).strip()
                retire_tags += 1
                dm = ISO_DATE_RE.search(cond)
                if dm:
                    try:
                        due = datetime.date.fromisoformat(dm.group(1))
                        if due <= today:
                            expired_retire_tags += 1
                            warnings.append(
                                f"[EXPIRED] {src_rel}:{idx}: [retire-when: {cond}] reached retirement date ({due.isoformat()})"
                            )
                    except ValueError:
                        pass

    posture = "standard"
    lock_file = target / LOCK_REL
    if lock_file.is_file():
        try:
            lock_data = json.loads(lock_file.read_text(encoding="utf-8"))
            raw_posture = lock_data.get("posture", "standard")
            if raw_posture not in VALID_POSTURES:
                errors.append(
                    f"Invalid posture '{raw_posture}' in {LOCK_REL} (expected one of {', '.join(VALID_POSTURES)})"
                )
            else:
                posture = raw_posture
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"Invalid JSON in {LOCK_REL}: {exc}")

    ok = not errors and (not strict_ledger or not warnings)
    return {
        "ok": ok,
        "target": str(target),
        "errors": errors,
        "warnings": warnings,
        "stats": {
            "agentsLines": agents_lines,
            "rules": len(rule_files),
            "skills": len(skill_files),
            "shims": len(shims),
            "checkedMarkdownFiles": len(link_scope),
            "posture": posture,
            "retireTags": retire_tags,
            "expiredRetireTags": expired_retire_tags,
            "managedBlocks": managed_blocks_count,
        },
    }


def run_check(target: Path, strict_ledger: bool = False, as_json: bool = False) -> int:
    payload = _evaluate_check(target, strict_ledger=strict_ledger)
    ok = bool(payload["ok"])
    stats = payload["stats"]
    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        for line in payload["warnings"] + [f"[ERR] {e}" for e in payload["errors"]]:
            print(line)
        print(
            f"interlinked check {'PASS' if ok else 'FAIL'} "
            f"(AGENTS.md={stats['agentsLines']}L, rules={stats['rules']}, skills={stats['skills']}, "
            f"errors={len(payload['errors'])}, warnings={len(payload['warnings'])})"
        )
    return 0 if ok else 1


def _read_text_lines_if_text(path: Path) -> list[str] | None:
    try:
        raw = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in raw[:8192]:
        return None
    return raw.decode("utf-8", errors="ignore").splitlines()


def _evaluate_verify(
    target: Path,
    config_arg: str | None = None,
    strict_ledger: bool = False,
    changed: bool = False,
    base: str | None = None,
) -> dict[str, Any]:
    target = target.resolve()
    explicit_config = config_arg is not None and _posix(config_arg) != FITNESS_REL
    cfg_rel_or_abs = Path(config_arg) if config_arg else Path(FITNESS_REL)
    config_path = cfg_rel_or_abs.resolve() if cfg_rel_or_abs.is_absolute() else (target / cfg_rel_or_abs).resolve()

    config_errors: list[str] = []
    fitness_cfg: dict[str, Any] = {}
    if config_path.is_file():
        try:
            loaded = json.loads(config_path.read_text(encoding="utf-8"))
            if not isinstance(loaded, dict):
                config_errors.append(f"Fitness config must be a JSON object: {config_path}")
            else:
                fitness_cfg = loaded
        except (OSError, json.JSONDecodeError) as exc:
            config_errors.append(f"Failed to parse fitness config {config_path}: {exc}")
    elif explicit_config:
        config_errors.append(f"Fitness config not found: {config_path}")

    max_agent_lines = int(fitness_cfg.get("maxAgentLines", 100))
    payload = _evaluate_check(target, strict_ledger=strict_ledger, max_agent_lines=max_agent_lines)
    payload["errors"] = config_errors + payload["errors"]

    workspace_files: list[tuple[str, Path]] = []
    import_rules = list(fitness_cfg.get("importRules", []))
    banned_rules = list(fitness_cfg.get("bannedPatterns", []))
    max_line_rules = list(fitness_cfg.get("maxFileLines", []))
    fitness_violations: list[dict[str, Any]] = []

    if import_rules or banned_rules or max_line_rules:
        if changed:
            for rel in _git_changed_files(target, base=base):
                if any(part in FITNESS_SKIP_DIRS for part in Path(rel).parts):
                    continue
                fpath = target / rel
                if fpath.is_file():
                    workspace_files.append((rel, fpath))
        else:
            for root, dirs, files in os.walk(target):
                dirs[:] = sorted(d for d in dirs if d not in FITNESS_SKIP_DIRS)
                for fn in sorted(files):
                    fpath = Path(root) / fn
                    rel = _posix(fpath.relative_to(target))
                    workspace_files.append((rel, fpath))

        lines_cache: dict[str, list[str] | None] = {}

        def get_lines(rel: str, fpath: Path) -> list[str] | None:
            if rel not in lines_cache:
                lines_cache[rel] = _read_text_lines_if_text(fpath)
            return lines_cache[rel]

        def matches_any(rel: str, globs: list[str]) -> bool:
            return any(_glob_match(rel, g) for g in globs)

        for rule in import_rules:
            rname = str(rule.get("name", "unnamed-import-rule"))
            from_glob = str(rule.get("fromGlob", ""))
            pat_str = str(rule.get("forbidImportPattern", ""))
            excl = list(rule.get("excludeGlobs", []))
            if not from_glob or not pat_str:
                continue
            try:
                pat = re.compile(pat_str)
            except re.error as exc:
                payload["errors"].append(f"Invalid regex in importRule '{rname}': {exc}")
                continue
            for rel, fpath in workspace_files:
                if not _glob_match(rel, from_glob) or matches_any(rel, excl):
                    continue
                lines = get_lines(rel, fpath)
                if lines is None:
                    continue
                for idx, line in enumerate(lines, start=1):
                    if pat.search(line):
                        fitness_violations.append(
                            {
                                "kind": "importRule",
                                "rule": rname,
                                "file": rel,
                                "line": idx,
                                "message": f"[importRule:{rname}] {rel}:{idx}: forbidden import matches /{pat_str}/",
                            }
                        )

        for rule in banned_rules:
            rname = str(rule.get("name", "unnamed-banned-pattern"))
            glob_pat = str(rule.get("glob", ""))
            pat_str = str(rule.get("pattern", ""))
            excl = list(rule.get("excludeGlobs", []))
            if not glob_pat or not pat_str:
                continue
            try:
                pat = re.compile(pat_str)
            except re.error as exc:
                payload["errors"].append(f"Invalid regex in bannedPattern '{rname}': {exc}")
                continue
            for rel, fpath in workspace_files:
                if not _glob_match(rel, glob_pat) or matches_any(rel, excl):
                    continue
                lines = get_lines(rel, fpath)
                if lines is None:
                    continue
                for idx, line in enumerate(lines, start=1):
                    if pat.search(line):
                        fitness_violations.append(
                            {
                                "kind": "bannedPattern",
                                "rule": rname,
                                "file": rel,
                                "line": idx,
                                "message": f"[bannedPattern:{rname}] {rel}:{idx}: banned pattern matches /{pat_str}/",
                            }
                        )

        for rule in max_line_rules:
            rname = str(rule.get("name", "unnamed-max-file-lines"))
            glob_pat = str(rule.get("glob", ""))
            max_lines = int(rule.get("maxLines", 0))
            excl = list(rule.get("excludeGlobs", []))
            if not glob_pat or max_lines <= 0:
                continue
            for rel, fpath in workspace_files:
                if not _glob_match(rel, glob_pat) or matches_any(rel, excl):
                    continue
                lines = get_lines(rel, fpath)
                if lines is None:
                    continue
                if len(lines) > max_lines:
                    fitness_violations.append(
                        {
                            "kind": "maxFileLines",
                            "rule": rname,
                            "file": rel,
                            "line": len(lines),
                            "maxLines": max_lines,
                            "message": f"[maxFileLines:{rname}] {rel}: {len(lines)} lines exceeds maxLines={max_lines}",
                        }
                    )

    payload["config"] = str(config_path) if config_path.is_file() else None
    payload["fitnessViolations"] = fitness_violations
    payload["stats"]["fitnessViolations"] = len(fitness_violations)
    payload["stats"]["scannedFiles"] = len(workspace_files)
    payload["stats"]["changedOnly"] = bool(changed)
    payload["ok"] = (
        not payload["errors"]
        and not fitness_violations
        and (not strict_ledger or not payload["warnings"])
    )
    return payload


def cmd_verify(args: argparse.Namespace) -> int:
    payload = _evaluate_verify(
        Path(args.target),
        config_arg=args.config,
        strict_ledger=getattr(args, "strict_ledger", False),
        changed=bool(getattr(args, "changed", False)),
        base=getattr(args, "base", None),
    )
    ok = bool(payload["ok"])
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        for line in payload["warnings"]:
            print(line)
        for err in payload["errors"]:
            print(f"[ERR] {err}")
        for fv in payload["fitnessViolations"]:
            print(f"[FITNESS] {fv['message']}")
        stats = payload["stats"]
        print(
            f"interlinked verify {'PASS' if ok else 'FAIL'} "
            f"(AGENTS.md={stats['agentsLines']}L, errors={len(payload['errors'])}, "
            f"fitnessViolations={len(payload['fitnessViolations'])}, warnings={len(payload['warnings'])})"
        )
    return 0 if ok else 1


def _evaluate_cochange(
    target: Path,
    base: str | None = None,
    min_commits: int = 2,
    min_confidence: float = 0.6,
    max_commits: int = 200,
    files_override: list[str] | None = None,
) -> dict[str, Any]:
    target = target.resolve()
    chk = _git(target, "rev-parse", "--is-inside-work-tree")
    if not chk or chk.returncode != 0:
        return {
            "ok": False,
            "target": str(target),
            "error": f"Not a git repository: {target}",
            "changedFiles": [],
            "warnings": [],
        }

    log_res = _git(
        target,
        "log",
        "-n",
        str(max_commits),
        "--name-only",
        "--pretty=format:---COMMIT---",
        timeout=15,
    )
    if not log_res or log_res.returncode != 0:
        return {
            "ok": False,
            "target": str(target),
            "error": "Failed to read git log (repository may have no commits).",
            "changedFiles": [],
            "warnings": [],
        }

    file_counts: dict[str, int] = {}
    co_counts: dict[str, dict[str, int]] = {}
    analyzed_commits = 0
    skipped_mega = 0

    for block in log_res.stdout.split("---COMMIT---"):
        files = _dedup([_posix(ln.strip()) for ln in block.splitlines() if ln.strip()])
        if not files:
            continue
        if len(files) > 30:
            skipped_mega += 1
            continue
        analyzed_commits += 1
        for f in files:
            file_counts[f] = file_counts.get(f, 0) + 1
        for i, a in enumerate(files):
            bucket_a = co_counts.setdefault(a, {})
            for b in files[i + 1 :]:
                bucket_a[b] = bucket_a.get(b, 0) + 1
                bucket_b = co_counts.setdefault(b, {})
                bucket_b[a] = bucket_b.get(a, 0) + 1

    changed_files: list[str] = []
    effective_base = base
    if files_override:
        changed_files = sorted({_posix(f.strip()) for f in files_override if f.strip()})
    else:
        wt: set[str] = set()
        for git_args in (("diff", "--name-only"), ("diff", "--cached", "--name-only")):
            r = _git(target, *git_args)
            if r and r.returncode == 0:
                wt.update(_posix(ln.strip()) for ln in r.stdout.splitlines() if ln.strip())

        if base is not None:
            combined = set(wt)
            r_base = _git(target, "diff", "--name-only", base)
            if r_base and r_base.returncode == 0:
                combined.update(_posix(ln.strip()) for ln in r_base.stdout.splitlines() if ln.strip())
            changed_files = sorted(combined)
        elif wt:
            effective_base = "HEAD"
            changed_files = sorted(wt)
        else:
            effective_base = "HEAD~1"
            r_base = _git(target, "diff", "--name-only", "HEAD~1")
            if r_base and r_base.returncode == 0:
                changed_files = sorted(
                    {_posix(ln.strip()) for ln in r_base.stdout.splitlines() if ln.strip()}
                )

    changed_set = set(changed_files)
    warnings: list[dict[str, Any]] = []
    for cf in changed_files:
        total = file_counts.get(cf, 0)
        if total == 0:
            continue
        for partner, co in co_counts.get(cf, {}).items():
            if partner in changed_set or co < min_commits:
                continue
            conf = co / total
            if conf < min_confidence:
                continue
            if not (target / partner).is_file():
                continue
            warnings.append(
                {
                    "changedFile": cf,
                    "partnerFile": partner,
                    "coChanges": co,
                    "changedFileCommits": total,
                    "confidence": round(conf, 3),
                }
            )

    warnings.sort(key=lambda w: (-w["confidence"], -w["coChanges"], w["changedFile"], w["partnerFile"]))
    return {
        "ok": True,
        "target": str(target),
        "base": effective_base,
        "analyzedCommits": analyzed_commits,
        "skippedMegaCommits": skipped_mega,
        "changedFiles": changed_files,
        "warnings": warnings,
    }


def cmd_cochange(args: argparse.Namespace) -> int:
    files_override = [f.strip() for f in args.files.split(",") if f.strip()] if args.files else None
    payload = _evaluate_cochange(
        Path(args.target),
        base=args.base,
        min_commits=args.min_commits,
        min_confidence=args.min_confidence,
        max_commits=args.max_commits,
        files_override=files_override,
    )
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        if not payload["ok"]:
            print(f"[ERR] {payload.get('error', 'cochange failed')}")
            return 1
        for w in payload["warnings"]:
            pct = int(round(w["confidence"] * 100))
            print(
                f"[COCHANGE] {w['changedFile']} -> missing partner {w['partnerFile']} "
                f"({w['coChanges']}/{w['changedFileCommits']} commits, {pct}% confidence)"
            )
        print(
            f"interlinked cochange: analyzed={payload['analyzedCommits']} commits, "
            f"changed={len(payload['changedFiles'])}, missing_partners={len(payload['warnings'])}"
        )
    if not payload["ok"]:
        return 1
    if getattr(args, "strict", False) and payload["warnings"]:
        return 1
    return 0


def _parse_frontmatter(text: str) -> dict[str, str] | None:
    lines = text.replace("\r\n", "\n").replace("\r", "\n").splitlines()
    if len(lines) < 3 or lines[0].strip() != "---":
        return None
    end_idx = -1
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end_idx = i
            break
    if end_idx == -1:
        return None

    data: dict[str, str] = {}
    i = 1
    while i < end_idx:
        ln = lines[i]
        if not ln.strip() or ln.lstrip().startswith("#"):
            i += 1
            continue
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*)$", ln)
        if not m:
            return None
        key, raw_val = m.group(1), m.group(2).strip()
        if raw_val in ("", ">", ">-", "|", "|-"):
            block: list[str] = []
            i += 1
            while i < end_idx:
                nxt = lines[i]
                if nxt.startswith((" ", "\t")):
                    block.append(nxt.strip())
                    i += 1
                elif not nxt.strip():
                    i += 1
                else:
                    break
            data[key] = " ".join(part for part in block if part).strip()
        else:
            if len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("'", '"'):
                raw_val = raw_val[1:-1]
            data[key] = raw_val.strip()
            i += 1
    return data


def _vpack_validate_schema_fields(data: dict[str, Any], errors: list[str]) -> None:
    unknown_keys = sorted(set(data.keys()) - PACK_ALLOWED_KEYS)
    if unknown_keys:
        errors.append(f"Unknown key(s) in pack.json: {', '.join(unknown_keys)}")

    for req in ("id", "name", "description", "files", "indexEntries"):
        if req not in data:
            errors.append(f"Missing required key: '{req}'")

    pid = data.get("id")
    if "id" in data:
        if not isinstance(pid, str) or not PACK_ID_RE.match(pid):
            errors.append(f"Invalid 'id' (must be lowercase hyphenated): {pid!r}")

    for field in ("name", "description"):
        if field in data and (not isinstance(data[field], str) or not data[field].strip()):
            errors.append(f"'{field}' must be a non-empty string")

    for opt_list in ("detectFiles", "globs"):
        if opt_list in data:
            val = data[opt_list]
            if not isinstance(val, list) or not all(isinstance(x, str) and x.strip() for x in val):
                errors.append(f"'{opt_list}' must be a list of non-empty strings")

    if "recommendedCommands" in data:
        rc = data["recommendedCommands"]
        if not isinstance(rc, dict) or not all(
            isinstance(k, str) and k.strip() and isinstance(v, str) and v.strip() for k, v in rc.items()
        ):
            errors.append("'recommendedCommands' must be an object mapping strings to non-empty strings")


def _vpack_check_regex_field(ritem: dict[str, Any], field: str, loc: str, errors: list[str]) -> None:
    pat = ritem.get(field)
    if not isinstance(pat, str) or not pat.strip():
        errors.append(f"{loc}.{field} must be a non-empty string")
        return
    try:
        re.compile(pat)
    except re.error as exc:
        errors.append(f"{loc}.{field} has invalid regex: {exc}")


def _vpack_validate_fitness_rule(section: str, ridx: int, ritem: Any, errors: list[str]) -> None:
    loc = f"fitnessDefaults.{section}[{ridx}]"
    if not isinstance(ritem, dict):
        errors.append(f"{loc} must be an object")
        return
    rname = ritem.get("name")
    if not isinstance(rname, str) or not rname.strip():
        errors.append(f"{loc}.name must be a non-empty string")
    excl = ritem.get("excludeGlobs")
    if excl is not None and (
        not isinstance(excl, list)
        or not all(isinstance(x, str) and x.strip() for x in excl)
    ):
        errors.append(f"{loc}.excludeGlobs must be a list of non-empty strings")
    if section == "importRules":
        fg = ritem.get("fromGlob")
        if not isinstance(fg, str) or not fg.strip():
            errors.append(f"{loc}.fromGlob must be a non-empty string")
        _vpack_check_regex_field(ritem, "forbidImportPattern", loc, errors)
    elif section == "bannedPatterns":
        gp = ritem.get("glob")
        if not isinstance(gp, str) or not gp.strip():
            errors.append(f"{loc}.glob must be a non-empty string")
        _vpack_check_regex_field(ritem, "pattern", loc, errors)
    elif section == "maxFileLines":
        gp = ritem.get("glob")
        if not isinstance(gp, str) or not gp.strip():
            errors.append(f"{loc}.glob must be a non-empty string")
        ml = ritem.get("maxLines")
        if isinstance(ml, bool) or not isinstance(ml, int) or ml <= 0:
            errors.append(f"{loc}.maxLines must be a positive integer")


def _vpack_validate_fitness_defaults(data: dict[str, Any], errors: list[str]) -> None:
    if "fitnessDefaults" not in data:
        return
    fd = data["fitnessDefaults"]
    allowed_fd_keys = {"importRules", "bannedPatterns", "maxFileLines"}
    if not isinstance(fd, dict):
        errors.append("'fitnessDefaults' must be a JSON object")
        return
    extra_fd = sorted(set(fd.keys()) - allowed_fd_keys)
    if extra_fd:
        errors.append(f"Unknown key(s) in fitnessDefaults: {', '.join(extra_fd)}")
    for section in ("importRules", "bannedPatterns", "maxFileLines"):
        if section not in fd:
            continue
        rules_val = fd[section]
        if not isinstance(rules_val, list):
            errors.append(f"fitnessDefaults.{section} must be a list")
            continue
        for ridx, ritem in enumerate(rules_val):
            _vpack_validate_fitness_rule(section, ridx, ritem, errors)


def _vpack_validate_frontmatter(
    src: str,
    content: str,
    skill_m: re.Match[str] | None,
    errors: list[str],
) -> None:
    fm = _parse_frontmatter(content)
    if fm is None:
        errors.append(f"Missing or invalid YAML frontmatter in {src}")
        return
    if not fm.get("description", "").strip():
        errors.append(f"Missing non-empty 'description' in frontmatter of {src}")
    if skill_m:
        expected_folder = skill_m.group(1)
        sname = fm.get("name", "").strip()
        if not sname:
            errors.append(f"Missing 'name' in skill frontmatter of {src}")
        elif not PACK_ID_RE.match(sname):
            errors.append(f"Invalid skill frontmatter 'name' (must be lowercase hyphenated) in {src}: {sname!r}")
        elif sname != expected_folder:
            errors.append(
                f"Skill frontmatter 'name' ({sname!r}) does not match target folder ({expected_folder!r}) in {src}"
            )
        compat = fm.get("compatibility")
        if compat is not None and len(compat) > 500:
            errors.append(
                f"Skill frontmatter 'compatibility' exceeds 500 chars ({len(compat)}) in {src}"
            )


def _vpack_validate_single_file(
    idx: int,
    item: Any,
    pack_path: Path,
    kit_root: Path | None,
    all_file_targets: set[str],
    file_targets: set[str],
    errors: list[str],
) -> None:
    if not isinstance(item, dict):
        errors.append(f"files[{idx}] must be an object")
        return
    src = item.get("source")
    tgt = item.get("target")
    if not isinstance(src, str) or not src.strip():
        errors.append(f"files[{idx}].source must be a non-empty string")
        return
    if not isinstance(tgt, str) or not tgt.strip():
        errors.append(f"files[{idx}].target must be a non-empty string")
        return
    tgt_p = _posix(tgt)
    if tgt_p in all_file_targets:
        errors.append(f"Duplicate files target: {tgt_p}")
    all_file_targets.add(tgt_p)

    rule_m = TARGET_RULE_RE.match(tgt_p)
    skill_m = TARGET_SKILL_RE.match(tgt_p)
    asset_m = TARGET_SKILL_ASSET_RE.match(tgt_p)
    if not rule_m and not skill_m and not asset_m:
        errors.append(
            f"files[{idx}].target must be under .agents/rules/*.md, .agents/skills/<name>/SKILL.md, "
            f"or .agents/skills/<name>/(scripts|references|assets)/*: {tgt_p}"
        )
    if rule_m or skill_m:
        file_targets.add(tgt_p)

    resolved: Path | None = None
    for base_dir in ([kit_root] if kit_root else []) + [pack_path.parent]:
        cand = (base_dir / src).resolve()
        if cand.is_file():
            resolved = cand
            break
    if resolved is None:
        errors.append(f"Missing source file for files[{idx}]: {src}")
        return

    raw_bytes = resolved.read_bytes()
    is_binary = b"\x00" in raw_bytes[:8192]
    if not is_binary:
        content = raw_bytes.decode("utf-8", errors="ignore")
        leaks = sorted(set(PLACEHOLDER_RE.findall(content)))
        if leaks:
            errors.append(f"Placeholder leak(s) in {src}: {', '.join(leaks)}")
        for threat in _scan_file_for_skill_threats(resolved, tgt_p):
            errors.append(
                f"[SECURITY:{threat['severity']}:{threat['rule']}] {src}:{threat['line']}: {threat['message']}"
            )
    else:
        content = ""

    if not asset_m:
        _vpack_validate_frontmatter(src, content, skill_m, errors)


def _vpack_validate_files(
    data: dict[str, Any],
    pack_path: Path,
    kit_root: Path | None,
    errors: list[str],
) -> set[str]:
    all_file_targets: set[str] = set()
    file_targets: set[str] = set()
    files_val = data.get("files")
    if "files" not in data:
        return file_targets
    if not isinstance(files_val, list) or not files_val:
        errors.append("'files' must be a non-empty list")
        return file_targets
    for idx, item in enumerate(files_val):
        _vpack_validate_single_file(idx, item, pack_path, kit_root, all_file_targets, file_targets, errors)
    return file_targets


def _vpack_validate_index_entries(
    data: dict[str, Any],
    file_targets: set[str],
    errors: list[str],
) -> None:
    index_targets: set[str] = set()
    idx_val = data.get("indexEntries")
    if "indexEntries" in data:
        if not isinstance(idx_val, list) or not idx_val:
            errors.append("'indexEntries' must be a non-empty list")
        else:
            for idx, entry in enumerate(idx_val):
                if not isinstance(entry, str) or not entry.strip():
                    errors.append(f"indexEntries[{idx}] must be a non-empty string")
                    continue
                links = [m.group(1).strip() for m in LINK_RE.finditer(entry)]
                valid_links = [lk for lk in links if INDEX_LINK_RE.match(lk)]
                if not valid_links:
                    errors.append(
                        f"indexEntries[{idx}] must link to ./rules/... or ./skills/.../SKILL.md: {entry}"
                    )
                    continue
                for lk in valid_links:
                    norm_target = ".agents/" + lk[2:]
                    if norm_target in index_targets:
                        errors.append(f"Duplicate indexEntries target: {lk}")
                    index_targets.add(norm_target)

    if file_targets or index_targets:
        for missing in sorted(file_targets - index_targets):
            errors.append(f"Target in 'files' missing from 'indexEntries': {missing}")
        for extra in sorted(index_targets - file_targets):
            errors.append(f"Entry in 'indexEntries' has no matching target in 'files': {extra}")


def _evaluate_validate_pack(pack_path: Path, kit_root: Path | None = None) -> dict[str, Any]:
    pack_path = pack_path.resolve()
    errors: list[str] = []
    if not pack_path.is_file():
        return {"ok": False, "pack": str(pack_path), "id": None, "errors": [f"Pack file not found: {pack_path}"]}

    try:
        data = json.loads(pack_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "pack": str(pack_path), "id": None, "errors": [f"Invalid JSON: {exc}"]}

    if not isinstance(data, dict):
        return {"ok": False, "pack": str(pack_path), "id": None, "errors": ["pack.json root must be a JSON object"]}

    pid = data.get("id")
    _vpack_validate_schema_fields(data, errors)
    _vpack_validate_fitness_defaults(data, errors)
    file_targets = _vpack_validate_files(data, pack_path, kit_root, errors)
    _vpack_validate_index_entries(data, file_targets, errors)

    return {"ok": not errors, "pack": str(pack_path), "id": pid if isinstance(pid, str) else None, "errors": errors}


def cmd_validate_pack(args: argparse.Namespace) -> int:
    kit_root = Path(args.kit_root).resolve() if args.kit_root else None
    payload = _evaluate_validate_pack(Path(args.pack), kit_root=kit_root)
    ok = bool(payload["ok"])
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        for err in payload["errors"]:
            print(f"[ERR] {err}")
        print(
            f"interlinked validate-pack {'PASS' if ok else 'FAIL'} "
            f"(pack={payload['id'] or payload['pack']}, errors={len(payload['errors'])})"
        )
    return 0 if ok else 1
