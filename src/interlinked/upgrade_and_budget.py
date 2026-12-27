"""Non-destructive Mode 3 upgrade, upstream check-update, secret redaction, and context token budget."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import stat
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .core import (
    DEFAULT_UPSTREAM_MANIFEST_URL,
    DEFAULT_UPSTREAM_REPO,
    EMBED_CLI_REL,
    INDEX_REL,
    LOCK_REL,
    MANAGED_SHA_RE,
    PLACEHOLDER_SECRET_MARKERS,
    PROTECTED_FILES,
    SHARDED_AGENTS_SKIP_DIRS,
    STEALTH_END,
    STEALTH_START,
    THIN_ROOT_SHIMS,
    VALID_POSTURES,
    _canonical_block_sha,
    _detect_newline,
    _encode,
    _format_managed_block,
    _git_head,
    _inject_or_replace_managed_block,
    _is_skipped,
    _load_manifest,
    _merge_overlay_manifest,
    _posix,
    _read_source,
    _resolve_overlay_dir,
    _scan_managed_blocks,
    _secret_patterns,
    _sha256,
    _write_text,
)
from .apply_and_verify import (
    _collect_spokes,
    _collect_stealth_entries,
    _git_info_exclude_path,
    _merge_gitignore,
    _merge_index,
    _parse_frontmatter,
    _update_stealth_exclude,
    run_check,
)


def cmd_upgrade(args: argparse.Namespace) -> int:
    kit_root, target = Path(args.kit_root).resolve(), Path(args.target).resolve()
    lock_path = target / LOCK_REL
    if not lock_path.is_file():
        raise SystemExit(f"Error: lockfile not found at {lock_path}")
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    overlay_root = _resolve_overlay_dir(getattr(args, "overlay", None), lock.get("overlay"))
    if overlay_root is not None and not (overlay_root / "manifest.json").is_file():
        overlay_root = None
    manifest = _merge_overlay_manifest(kit_root, _load_manifest(kit_root), overlay_root)
    newline, dry_run = _detect_newline(target), args.dry_run
    skip_github = (target / ".github" / ".git").exists() and not (target / ".git").exists()
    skip_patterns = list(lock.get("skipPaths", []))
    embed_cli = bool(lock.get("embedCli", False))
    seed_fitness = bool(lock.get("seedFitness", True))

    upstream, index_entries, _ = _collect_spokes(
        kit_root,
        manifest,
        lock.get("packs", []),
        lock.get("domains", []),
        lock.get("shims", []),
        bool(lock.get("emitGlobShims")),
        skip_patterns,
        skip_github,
        seed_fitness=seed_fitness,
        emit_commands=bool(lock.get("emitCommands", False)),
        emit_agents=bool(lock.get("emitAgents", False)),
    )
    cli_src = kit_root / "interlinked.py"
    if embed_cli and cli_src.is_file() and not _is_skipped(EMBED_CLI_REL, skip_patterns, skip_github):
        upstream[EMBED_CLI_REL] = ("interlinked.py", cli_src.read_text(encoding="utf-8"))

    blocks_by_target_up: dict[str, list[dict[str, Any]]] = {}
    for mb in manifest.get("_overlayManagedBlocks", []):
        t_rel = _posix(mb["target"])
        if not _is_skipped(t_rel, skip_patterns, skip_github):
            blocks_by_target_up.setdefault(t_rel, []).append(mb)

    for s_rel in list(upstream.keys()):
        if s_rel in blocks_by_target_up and s_rel != EMBED_CLI_REL:
            s_src, s_txt = upstream[s_rel]
            for mb in blocks_by_target_up[s_rel]:
                mb_body = _read_source(mb["source"], Path(mb["_root"]), kit_root)
                formatted = _format_managed_block(mb["id"], mb_body, source=mb["source"])
                s_txt = _inject_or_replace_managed_block(s_txt, mb["id"], formatted, position=mb["position"])
            upstream[s_rel] = (s_src, s_txt)

    managed: dict[str, dict[str, str]] = dict(lock.get("managedFiles", {}))
    updated = skipped_custom = added = 0
    for rel, (src_id, content) in sorted(upstream.items()):
        dest, up_sha, prev = target / rel, _sha256(_encode(content, newline)), managed.get(rel)
        if prev is not None:
            if not dest.is_file():
                print(f"SKIP (removed locally): {rel}")
                continue
            raw_cur = dest.read_bytes()
            cur_sha = _sha256(raw_cur)
            cur_lf_sha = _sha256(raw_cur.replace(b"\r\n", b"\n"))
            up_lf_sha = _sha256(_encode(content, "\n"))
            if cur_sha == up_sha or cur_lf_sha == up_lf_sha:
                managed[rel] = {"source": src_id, "sha256": up_sha}
            elif cur_sha == prev["sha256"] or cur_lf_sha == prev["sha256"]:
                _write_text(dest, content, newline, dry_run)
                if rel == EMBED_CLI_REL and not dry_run:
                    try:
                        mode = dest.stat().st_mode
                        dest.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                    except OSError:
                        pass
                managed[rel] = {"source": src_id, "sha256": up_sha}
                updated += 1
                print(f"{'WOULD UPDATE' if dry_run else 'UPDATE'}: {rel}")
            else:
                skipped_custom += 1
                print(f"SKIP (customized): {rel}")
        elif dest.is_file():
            skipped_custom += 1
            print(f"SKIP (customized): {rel}")
        else:
            _write_text(dest, content, newline, dry_run)
            if rel == EMBED_CLI_REL and not dry_run:
                try:
                    mode = dest.stat().st_mode
                    dest.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                except OSError:
                    pass
            managed[rel] = {"source": src_id, "sha256": up_sha}
            added += 1
            print(f"{'WOULD ADD' if dry_run else 'ADD'}: {rel}")

    idx_path = target / INDEX_REL
    if idx_path.is_file() and index_entries:
        old_idx = idx_path.read_text(encoding="utf-8")
        new_idx = _merge_index(old_idx, index_entries)
        if new_idx != old_idx:
            _write_text(idx_path, new_idx, newline, dry_run)
            print(f"{'WOULD UPDATE' if dry_run else 'UPDATE'}: {INDEX_REL}")

    for t_rel, mbs in sorted(blocks_by_target_up.items()):
        if t_rel in upstream:
            continue
        dest = target / t_rel
        if not dest.is_file():
            for mb in mbs:
                print(f"SKIP (missing target): {t_rel}#{mb['id']}")
            continue
        cur_text = dest.read_text(encoding="utf-8", errors="ignore").replace("\r\n", "\n").replace("\r", "\n")
        file_changed = False
        for mb in mbs:
            bid = mb["id"]
            new_body = _read_source(mb["source"], Path(mb["_root"]), kit_root)
            new_formatted = _format_managed_block(bid, new_body, source=mb["source"])
            blocks, _ = _scan_managed_blocks(cur_text)
            existing_blk = next((b for b in blocks if b.get("id") == bid), None)
            if existing_blk is None:
                cur_text = _inject_or_replace_managed_block(cur_text, bid, new_formatted, position=mb["position"])
                file_changed = True
                added += 1
                print(f"{'WOULD ADD' if dry_run else 'ADD'}: {t_rel}#{bid}")
            else:
                prev_sha = (existing_blk.get("sha256") or "").strip().lower()
                cur_inner_sha = _canonical_block_sha(existing_blk["inner"])
                if not prev_sha or not MANAGED_SHA_RE.match(prev_sha) or cur_inner_sha != prev_sha:
                    skipped_custom += 1
                    print(f"SKIP (drifted managed block): {t_rel}#{bid}")
                else:
                    old_slice = cur_text[existing_blk["start"] : existing_blk["end"]]
                    if old_slice != new_formatted:
                        cur_text = (
                            cur_text[: existing_blk["start"]]
                            + new_formatted
                            + cur_text[existing_blk["end"] :]
                        )
                        file_changed = True
                        updated += 1
                        print(f"{'WOULD UPDATE' if dry_run else 'UPDATE'}: {t_rel}#{bid}")
        if file_changed:
            data = _write_text(dest, cur_text, newline, dry_run)
            if t_rel in managed:
                managed[t_rel]["sha256"] = _sha256(data)

    if overlay_root is not None:
        lock["overlay"] = str(overlay_root)

    if lock.get("stealth"):
        active = ["AGENTS.md"] + list(managed.keys())
        if (target / "docs").is_dir():
            for p in PROTECTED_FILES:
                if p.startswith("docs/") and (target / p).is_file():
                    active.append(p)
        stealth_entries = _collect_stealth_entries(target, active)
        if _update_stealth_exclude(target, stealth_entries, newline, dry_run):
            print(f"{'WOULD UPDATE' if dry_run else 'UPDATE'}: .git/info/exclude")
    elif _merge_gitignore(target, manifest.get("gitignoreRecommended", []), newline, dry_run):
        print(f"{'WOULD UPDATE' if dry_run else 'UPDATE'}: .gitignore")

    lock.update(
        {
            "interlinkedVersion": manifest["version"],
            "interlinkedCommit": _git_head(kit_root),
            "upstreamRepo": manifest.get("upstreamRepo", lock.get("upstreamRepo", DEFAULT_UPSTREAM_REPO)),
            "upstreamManifestUrl": manifest.get(
                "upstreamManifestUrl", lock.get("upstreamManifestUrl", DEFAULT_UPSTREAM_MANIFEST_URL)
            ),
            "posture": lock.get("posture", "standard"),
            "multiAgentDefault": bool(lock.get("multiAgentDefault", False)),
            "emitCommands": bool(lock.get("emitCommands", False)),
            "emitAgents": bool(lock.get("emitAgents", False)),
            "embedCli": embed_cli,
            "seedFitness": seed_fitness,
            "managedFiles": dict(sorted(managed.items())),
        }
    )
    _write_text(lock_path, json.dumps(lock, indent=2) + "\n", newline, dry_run)
    print(f"Upgrade summary: updated={updated}, added={added}, skipped_customized={skipped_custom}, version={manifest['version']}")
    return 0 if dry_run else run_check(target, strict_ledger=False, as_json=False)


def _parse_semver(version: str | None) -> tuple[int, int, int] | None:
    if not isinstance(version, str):
        return None
    m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)", version.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def _evaluate_check_update(
    target: Path,
    upstream_url: str | None = None,
    kit_root: Path | None = None,
    timeout: float = 3.0,
) -> dict[str, Any]:
    target = target.resolve()
    lock_path = target / LOCK_REL
    lock: dict[str, Any] | None = None
    installed_version: str | None = None
    installed_commit: str | None = None
    if lock_path.is_file():
        try:
            lock = json.loads(lock_path.read_text(encoding="utf-8"))
            installed_version = lock.get("interlinkedVersion")
            installed_commit = lock.get("interlinkedCommit")
        except (OSError, json.JSONDecodeError) as exc:
            return {
                "ok": False,
                "status": "INVALID_LOCKFILE",
                "target": str(target),
                "error": f"Could not parse {LOCK_REL}: {exc}",
            }
    elif not (target / ".agents").is_dir():
        return {
            "ok": True,
            "status": "NOT_INSTALLED",
            "target": str(target),
            "installedVersion": None,
            "upstreamVersion": None,
            "updateAvailable": False,
        }

    eff_url = (
        upstream_url
        or (lock.get("upstreamManifestUrl") if lock else None)
        or DEFAULT_UPSTREAM_MANIFEST_URL
    )
    eff_repo = (lock.get("upstreamRepo") if lock else None) or DEFAULT_UPSTREAM_REPO

    upstream_manifest: dict[str, Any] | None = None
    source_desc = eff_url
    if kit_root is not None:
        mpath = kit_root.resolve() / "manifest.json"
        source_desc = str(mpath)
        try:
            upstream_manifest = json.loads(mpath.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return {
                "ok": False,
                "status": "ERROR",
                "target": str(target),
                "installedVersion": installed_version,
                "error": f"Could not read local upstream manifest at {mpath}: {exc}",
            }
    else:
        parsed = urllib.parse.urlparse(eff_url)
        if parsed.scheme not in ("https", "http"):
            return {
                "ok": False,
                "status": "ERROR",
                "target": str(target),
                "installedVersion": installed_version,
                "error": f"Unsupported upstream URL scheme (must be http/https): {eff_url}",
            }
        req = urllib.request.Request(eff_url, headers={"User-Agent": "interlinked-check-update"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                upstream_manifest = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            return {
                "ok": True,
                "status": "OFFLINE",
                "target": str(target),
                "installedVersion": installed_version,
                "installedCommit": installed_commit,
                "upstreamVersion": None,
                "upstreamSource": source_desc,
                "updateAvailable": False,
                "note": f"Could not reach upstream ({exc}); skipped non-blockingly.",
            }

    upstream_version = upstream_manifest.get("version")
    inst_sv = _parse_semver(installed_version)
    up_sv = _parse_semver(upstream_version)

    if lock is None:
        status = "UPDATE_AVAILABLE"
        update_available = True
        note = "Pre-lockfile .agents/ installation detected; re-bootstrap or adopt lockfile to track upgrades."
    elif inst_sv is not None and up_sv is not None:
        if inst_sv < up_sv:
            status = "UPDATE_AVAILABLE"
            update_available = True
            note = f"Run Mode 3 upgrade: clone {eff_repo} to OS temp and execute `python <tmp>/interlinked/interlinked.py upgrade --target . --dry-run`."
        else:
            status = "UP_TO_DATE"
            update_available = False
            note = "Installed interlinked baseline matches or exceeds upstream."
    elif installed_version != upstream_version:
        status = "UPDATE_AVAILABLE"
        update_available = True
        note = f"Version string differs ({installed_version} vs {upstream_version})."
    else:
        status = "UP_TO_DATE"
        update_available = False
        note = "Installed interlinked baseline matches upstream."

    return {
        "ok": True,
        "status": status,
        "target": str(target),
        "installedVersion": installed_version,
        "installedCommit": installed_commit,
        "upstreamVersion": upstream_version,
        "upstreamRepo": eff_repo,
        "upstreamSource": source_desc,
        "updateAvailable": update_available,
        "note": note,
    }


def cmd_check_update(args: argparse.Namespace) -> int:
    kit_root = Path(args.kit_root) if args.kit_root else None
    payload = _evaluate_check_update(
        Path(args.target),
        upstream_url=args.upstream_url,
        kit_root=kit_root,
        timeout=args.timeout,
    )
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        st = payload["status"]
        inst = payload.get("installedVersion") or "untracked"
        up = payload.get("upstreamVersion") or "unreachable"
        print(f"interlinked check-update: {st} (installed={inst}, upstream={up})")
        if payload.get("note"):
            print(f"  {payload['note']}")
        if payload.get("error"):
            print(f"  [ERR] {payload['error']}")
    if not payload.get("ok", False):
        return 1
    if args.strict and payload.get("status") in ("UPDATE_AVAILABLE", "OFFLINE"):
        return 1
    return 0


def _estimate_tokens(byte_count: int) -> int:
    return math.ceil(byte_count / 4) if byte_count > 0 else 0


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _is_placeholder_secret(val: str) -> bool:
    low = val.lower()
    if any(m in low for m in PLACEHOLDER_SECRET_MARKERS):
        return True
    if len(set(low)) <= 4:
        return True
    return False


def _mask_secret(raw: str) -> str:
    if len(raw) <= 10:
        return "[REDACTED]"
    return f"{raw[:4]}...{raw[-4:]}"


def _scan_text_for_secrets(text: str) -> list[dict[str, Any]]:
    secret_pats, generic_re = _secret_patterns()
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        for kind, pat in secret_pats:
            for m in pat.finditer(line):
                val = m.group(0)
                if not _is_placeholder_secret(val):
                    findings.append(
                        {"kind": kind, "line": idx, "preview": _mask_secret(val)}
                    )
        for m in generic_re.finditer(line):
            val = m.group(2)
            if not _is_placeholder_secret(val) and _shannon_entropy(val) >= 3.8:
                findings.append(
                    {"kind": "high-entropy-secret", "line": idx, "preview": _mask_secret(val)}
                )
    return findings


def _redact_text(text: str) -> tuple[str, int]:
    secret_pats, generic_re = _secret_patterns()
    count = 0
    out = text
    for kind, pat in secret_pats:
        def _repl(m: re.Match[str], k: str = kind) -> str:
            nonlocal count
            if _is_placeholder_secret(m.group(0)):
                return m.group(0)
            count += 1
            return f"[REDACTED:{k}]"
        out = pat.sub(_repl, out)

    def _repl_generic(m: re.Match[str]) -> str:
        nonlocal count
        val = m.group(2)
        if _is_placeholder_secret(val) or _shannon_entropy(val) < 3.8:
            return m.group(0)
        count += 1
        quote = m.group(1)
        prefix = m.group(0)[: m.start(2) - m.start(0)]
        return f"{prefix}[REDACTED:secret]{quote}"

    out = generic_re.sub(_repl_generic, out)
    return out, count


def _load_posture(target: Path) -> str:
    lock_path = target / LOCK_REL
    if not lock_path.is_file():
        return "standard"
    try:
        data = json.loads(lock_path.read_text(encoding="utf-8"))
        val = str(data.get("posture", "standard")).strip().lower()
        return val if val in VALID_POSTURES else "standard"
    except (OSError, json.JSONDecodeError):
        return "standard"


def _read_stealth_entries(target: Path) -> list[str]:
    excl = _git_info_exclude_path(target)
    if not excl.is_file():
        return []
    text = excl.read_text(encoding="utf-8", errors="ignore").replace("\r\n", "\n")
    m = re.search(
        rf"^{re.escape(STEALTH_START)}\n(.*?)^{re.escape(STEALTH_END)}$",
        text,
        re.M | re.S,
    )
    if not m:
        return []
    return [ln.strip() for ln in m.group(1).splitlines() if ln.strip() and not ln.strip().startswith("#")]


def _evaluate_budget(
    target: Path,
    max_always_tokens: int = 6000,
    max_skill_desc_chars: int = 160,
    max_sharded_lines: int = 40,
) -> dict[str, Any]:
    target = target.resolve()
    warnings: list[str] = []

    def measure_file(path: Path) -> dict[str, Any]:
        raw = path.read_bytes()
        text = raw.decode("utf-8", errors="ignore")
        lines = len(text.splitlines())
        b = len(raw)
        return {
            "path": _posix(path.relative_to(target)),
            "lines": lines,
            "bytes": b,
            "estimatedTokens": _estimate_tokens(b),
        }

    always_items: list[dict[str, Any]] = []
    conditional_items: list[dict[str, Any]] = []
    on_demand_rules: list[dict[str, Any]] = []
    on_demand_skills: list[dict[str, Any]] = []

    agents_root = target / "AGENTS.md"
    if agents_root.is_file():
        always_items.append({**measure_file(agents_root), "category": "root-hub"})

    idx_path = target / INDEX_REL
    if idx_path.is_file():
        always_items.append({**measure_file(idx_path), "category": "index-catalog"})

    always_shim_candidates = [target / rel for rel in THIN_ROOT_SHIMS]
    for sp in always_shim_candidates:
        if sp.is_file():
            always_items.append({**measure_file(sp), "category": "always-shim"})

    if (target / ".cursor/rules").is_dir():
        for mdc in sorted((target / ".cursor/rules").glob("*.mdc")):
            fm = _parse_frontmatter(mdc.read_text(encoding="utf-8", errors="ignore")) or {}
            is_always = fm.get("alwaysApply", "").lower() == "true"
            rec = measure_file(mdc)
            if is_always:
                always_items.append({**rec, "category": "always-shim"})
            else:
                conditional_items.append({**rec, "category": "glob-shim"})

    if (target / ".windsurf/rules").is_dir():
        for wf in sorted((target / ".windsurf/rules").glob("*.md")):
            always_items.append({**measure_file(wf), "category": "always-shim"})

    for cond_dir, pat, cat in (
        (target / ".claude/rules", "*.md", "glob-shim"),
        (target / ".claude/commands", "*.md", "command-shim"),
        (target / ".claude/agents", "*.md", "agent-role-shim"),
        (target / ".windsurf/workflows", "*.md", "command-shim"),
        (target / ".github/instructions", "*.instructions.md", "glob-shim"),
        (target / ".github/prompts", "*.prompt.md", "command-shim"),
    ):
        if cond_dir.is_dir():
            for cf in sorted(cond_dir.glob(pat)):
                conditional_items.append({**measure_file(cf), "category": cat})

    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in SHARDED_AGENTS_SKIP_DIRS)
        if "AGENTS.md" in files:
            p = Path(root) / "AGENTS.md"
            if p.resolve() != agents_root.resolve():
                rec = {**measure_file(p), "category": "sharded-agents"}
                conditional_items.append(rec)
                if rec["lines"] > max_sharded_lines:
                    warnings.append(
                        f"Sharded {rec['path']} has {rec['lines']} lines (recommended <= {max_sharded_lines})"
                    )

    if (target / ".agents/rules").is_dir():
        for rf in sorted((target / ".agents/rules").glob("*.md")):
            on_demand_rules.append({**measure_file(rf), "category": "rule"})

    skill_meta_bytes = 0
    skill_meta_count = 0
    if (target / ".agents/skills").is_dir():
        for sf in sorted((target / ".agents/skills").glob("*/SKILL.md")):
            text = sf.read_text(encoding="utf-8", errors="ignore")
            fm = _parse_frontmatter(text) or {}
            sname = fm.get("name", sf.parent.name)
            sdesc = fm.get("description", "")
            meta_bytes = len(f"{sname}: {sdesc}\n".encode("utf-8"))
            skill_meta_bytes += meta_bytes
            skill_meta_count += 1
            if len(sdesc) > max_skill_desc_chars:
                warnings.append(
                    f"Verbose SKILL.md description ({len(sdesc)} chars > {max_skill_desc_chars}): "
                    f"{_posix(sf.relative_to(target))}"
                )
            on_demand_skills.append(
                {**measure_file(sf), "category": "skill", "descriptionChars": len(sdesc)}
            )

    if skill_meta_count > 0:
        always_items.append(
            {
                "path": f".agents/skills/*/SKILL.md (frontmatter x{skill_meta_count})",
                "lines": skill_meta_count,
                "bytes": skill_meta_bytes,
                "estimatedTokens": _estimate_tokens(skill_meta_bytes),
                "category": "skill-frontmatter-tax",
            }
        )

    def summarize(items: list[dict[str, Any]]) -> dict[str, int]:
        total_bytes = sum(i["bytes"] for i in items)
        return {
            "files": len(items),
            "lines": sum(i["lines"] for i in items),
            "bytes": total_bytes,
            "estimatedTokens": _estimate_tokens(total_bytes),
        }

    always_sum = summarize(always_items)
    cond_sum = summarize(conditional_items)
    rules_sum = summarize(on_demand_rules)
    skills_sum = summarize(on_demand_skills)

    if always_sum["estimatedTokens"] > max_always_tokens:
        warnings.append(
            f"Always-loaded context floor is ~{always_sum['estimatedTokens']} tokens "
            f"(budget <= {max_always_tokens})"
        )

    all_files = sorted(
        [i for i in always_items + conditional_items + on_demand_rules + on_demand_skills],
        key=lambda x: (-x["bytes"], x["path"]),
    )
    return {
        "ok": not warnings,
        "target": str(target),
        "thresholds": {
            "maxAlwaysTokens": max_always_tokens,
            "maxSkillDescChars": max_skill_desc_chars,
            "maxShardedLines": max_sharded_lines,
        },
        "summary": {
            "alwaysLoadedFloor": always_sum,
            "conditionalAndSharded": cond_sum,
            "onDemandRules": rules_sum,
            "onDemandSkillBodies": skills_sum,
        },
        "alwaysLoadedItems": always_items,
        "topOffenders": all_files[:5],
        "warnings": warnings,
    }


def cmd_budget(args: argparse.Namespace) -> int:
    payload = _evaluate_budget(
        Path(args.target),
        max_always_tokens=args.max_always_tokens,
        max_skill_desc_chars=args.max_skill_desc_chars,
    )
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        s = payload["summary"]
        print(
            f"interlinked budget: always_floor=~{s['alwaysLoadedFloor']['estimatedTokens']} tok "
            f"({s['alwaysLoadedFloor']['bytes']}B), "
            f"conditional=~{s['conditionalAndSharded']['estimatedTokens']} tok, "
            f"rules=~{s['onDemandRules']['estimatedTokens']} tok, "
            f"skills=~{s['onDemandSkillBodies']['estimatedTokens']} tok"
        )
        for item in payload["alwaysLoadedItems"]:
            print(f"  [FLOOR] {item['path']}: ~{item['estimatedTokens']} tok ({item['bytes']}B)")
        for w in payload["warnings"]:
            print(f"  [WARN] {w}")
    if args.strict and payload["warnings"]:
        return 1
    return 0
