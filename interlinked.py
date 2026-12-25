#!/usr/bin/env python3
"""interlinked CLI: deterministic apply, check, and non-destructive upgrade."""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

LOCK_REL = ".agents/interlinked.lock.json"
INDEX_REL = ".agents/INDEX.md"
LEDGER_REL = "docs/assurance-ledger.md"
PACKS_HEADING = "## Installed Stack & Domain Packs"
PROTECTED_FILES = {"AGENTS.md", "docs/architecture.md", "docs/assurance-ledger.md"}
PLACEHOLDER_RE = re.compile(r"\{\{[A-Z][A-Z0-9_]*\}\}")
LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")
FENCE_RE = re.compile(r"```.*?```", re.S)
SHA_CELL_RE = re.compile(r"`([0-9a-fA-F]{7,40})`")
SKIP_WALK_DIRS = {".git", "node_modules", ".venv", "venv", "target", "dist", "build", "__pycache__"}


def _posix(path: str | Path) -> str:
    s = Path(path).as_posix()
    while s.startswith("./"):
        s = s[2:]
    return s


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _dedup(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def _detect_newline(target: Path) -> str:
    ec = target / ".editorconfig"
    if ec.is_file():
        text = ec.read_text(encoding="utf-8", errors="ignore").lower()
        if re.search(r"^\s*end_of_line\s*=\s*crlf\s*$", text, re.M):
            return "\r\n"
        if re.search(r"^\s*end_of_line\s*=\s*lf\s*$", text, re.M):
            return "\n"
    ga = target / ".gitattributes"
    if ga.is_file():
        text = ga.read_text(encoding="utf-8", errors="ignore").lower()
        if "eol=crlf" in text and "eol=lf" not in text:
            return "\r\n"
    return "\n"


def _encode(text: str, newline: str) -> bytes:
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    return (norm.replace("\n", newline) if newline != "\n" else norm).encode("utf-8")


def _write_text(path: Path, text: str, newline: str, dry_run: bool) -> bytes:
    data = _encode(text, newline)
    if not dry_run:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return data


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=False, timeout=5)
    except (OSError, subprocess.SubprocessError):
        return None


def _git_head(repo: Path) -> str:
    res = _git(repo, "rev-parse", "HEAD")
    return res.stdout.strip() if res and res.returncode == 0 and res.stdout.strip() else "unknown"


def _load_manifest(kit_root: Path) -> dict[str, Any]:
    mpath = kit_root / "manifest.json"
    if not mpath.is_file():
        raise SystemExit(f"Error: manifest.json not found in {kit_root}")
    return json.loads(mpath.read_text(encoding="utf-8"))


def _load_pack(kit_root: Path, manifest: dict[str, Any], group: str, pack_id: str) -> dict[str, Any]:
    for entry in manifest.get(group, []):
        if entry["id"] == pack_id:
            return json.loads((kit_root / entry["manifest"]).read_text(encoding="utf-8"))
    raise SystemExit(f"Error: unknown {group[:-1]} '{pack_id}' in manifest.json")


def _is_skipped(rel: str, skip_patterns: list[str], skip_github: bool) -> bool:
    rel_p = _posix(rel)
    if skip_github and (rel_p == ".github" or rel_p.startswith(".github/")):
        return True
    for pat in skip_patterns:
        pat_p = _posix(pat).rstrip("/")
        if rel_p == pat_p or rel_p.startswith(pat_p + "/") or fnmatch.fnmatch(rel_p, pat_p):
            return True
    return False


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
        body = f"Read and follow {refs} when editing files in this scope.\nDo not duplicate rules here; `.agents/` is the single source of truth.\n"
        if "cursor" in shims:
            out.append((f".cursor/rules/interlinked-{pid}.mdc", f"generated:glob-shim:cursor:{pid}",
                        f"---\ndescription: Load {pname} conventions from {rules[0]}.\nglobs: {', '.join(globs)}\nalwaysApply: false\n---\n\n{body}"))
        if "claude" in shims:
            paths = "\n".join(f'  - "{g}"' for g in globs)
            out.append((f".claude/rules/interlinked-{pid}.md", f"generated:glob-shim:claude:{pid}", f"---\npaths:\n{paths}\n---\n\n{body}"))
        if "copilot" in shims:
            out.append((f".github/instructions/interlinked-{pid}.instructions.md", f"generated:glob-shim:copilot:{pid}",
                        f'---\napplyTo: "{",".join(globs)}"\n---\n\n{body}'))
    return out


def _collect_spokes(
    kit_root: Path, manifest: dict[str, Any], packs: list[str], domains: list[str],
    shims: list[str], emit_glob: bool, skip_patterns: list[str], skip_github: bool,
) -> tuple[dict[str, tuple[str, str]], list[str], list[str]]:
    """Return (rel -> (source_id, text), index_entries, skipped_rels) for managed spoke files."""
    pack_defs = [_load_pack(kit_root, manifest, "packs", p) for p in packs]
    domain_defs = [_load_pack(kit_root, manifest, "domains", d) for d in domains]
    shim_map = {s["id"]: s for s in manifest.get("shims", [])}
    for sid in shims:
        if sid not in shim_map:
            raise SystemExit(f"Error: unknown shim '{sid}' in manifest.json")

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
            add(r, item["source"], (kit_root / item["source"]).read_text(encoding="utf-8"))
    for sid in shims:
        sitem = shim_map[sid]
        add(sitem["target"], sitem["source"], (kit_root / sitem["source"]).read_text(encoding="utf-8"))
    for pdef in pack_defs + domain_defs:
        index_entries.extend(pdef.get("indexEntries", []))
        for fitem in pdef.get("files", []):
            add(fitem["target"], fitem["source"], (kit_root / fitem["source"]).read_text(encoding="utf-8"))
    if emit_glob:
        for rel, src_id, content in _build_glob_shims(shims, pack_defs + domain_defs):
            add(rel, src_id, content)
    return spokes, index_entries, skipped


def cmd_apply(args: argparse.Namespace) -> int:
    kit_root, target = Path(args.kit_root).resolve(), Path(args.target).resolve()
    manifest = _load_manifest(kit_root)
    cfg = json.loads(Path(args.vars).read_text(encoding="utf-8"))
    newline, dry_run = _detect_newline(target), args.dry_run
    force = args.force or bool(cfg.get("overwriteExisting", False))
    emit_glob = args.emit_glob_shims or bool(cfg.get("emitGlobShims", False))

    preset_name = cfg.get("preset") or None
    preset_domains: list[str] = []
    if preset_name:
        if preset_name not in manifest.get("presets", {}):
            raise SystemExit(f"Error: unknown preset '{preset_name}'")
        preset_domains = list(manifest["presets"][preset_name].get("domains", []))

    packs = _dedup(list(cfg.get("packs", [])))
    domains = _dedup(preset_domains + list(cfg.get("domains", [])))
    shims = _dedup(list(cfg.get("shims", [])))
    skip_patterns = list(cfg.get("skipPaths", []))
    placeholders = dict(cfg.get("placeholders", {}))
    skip_github = (target / ".github" / ".git").exists() and not (target / ".git").exists() and not args.force
    if skip_github:
        print("GUARDRAIL: detected .github/.git without root .git; skipping .github/*")

    spokes, index_entries, skipped_spokes = _collect_spokes(
        kit_root, manifest, packs, domains, shims, emit_glob, skip_patterns, skip_github
    )
    skipped_set = set(skipped_spokes)
    for item in manifest["core"]:
        r = _posix(item["target"])
        if r in PROTECTED_FILES or r == INDEX_REL:
            if _is_skipped(r, skip_patterns, skip_github):
                skipped_set.add(r)

    verb = "WOULD WRITE" if dry_run else "WRITE"
    for item in manifest["core"]:
        rel = _posix(item["target"])
        if rel not in PROTECTED_FILES and rel != INDEX_REL:
            continue
        if rel in skipped_set:
            print(f"SKIP (guardrail/skipPaths): {rel}")
            continue
        dest = target / rel
        if rel in PROTECTED_FILES and dest.exists() and not force:
            print(f"SKIP (exists): {rel}")
            continue
        rendered = (kit_root / item["source"]).read_text(encoding="utf-8")
        for k, v in placeholders.items():
            rendered = rendered.replace(f"{{{{{k}}}}}", str(v))
        if rel == "AGENTS.md" and skipped_set:
            for srel in skipped_set:
                esc = re.escape(srel)
                rendered = re.sub(rf"\s*·\s*\[[^\]]+\]\(\./{esc}\)", "", rendered)
                rendered = re.sub(rf"\[[^\]]+\]\(\./{esc}\)\s*·\s*", "", rendered)
        if rel == INDEX_REL:
            rendered = _merge_index(rendered, index_entries)
        _write_text(dest, rendered, newline, dry_run)
        print(f"{verb}: {rel}")

    for srel in skipped_spokes:
        print(f"SKIP (guardrail/skipPaths): {srel}")

    managed: dict[str, dict[str, str]] = {}
    for rel, (src_id, content) in sorted(spokes.items()):
        data = _write_text(target / rel, content, newline, dry_run)
        managed[rel] = {"source": src_id, "sha256": _sha256(data)}
        print(f"{verb}: {rel}")

    if _merge_gitignore(target, manifest.get("gitignoreRecommended", [".agents/handoff.md"]), newline, dry_run):
        print(f"{'WOULD UPDATE' if dry_run else 'UPDATE'}: .gitignore")

    lock = {
        "schemaVersion": manifest.get("schemaVersion", "1.0.0"),
        "interlinkedVersion": manifest["version"],
        "interlinkedCommit": _git_head(kit_root),
        "preset": preset_name,
        "packs": packs,
        "domains": domains,
        "shims": shims,
        "emitGlobShims": emit_glob,
        "skipPaths": skip_patterns,
        "managedFiles": managed,
    }
    _write_text(target / LOCK_REL, json.dumps(lock, indent=2) + "\n", newline, dry_run)
    print(f"{verb}: {LOCK_REL}")
    return 0 if dry_run else run_check(target, strict_ledger=False, as_json=False)


def _exists_exact_case(base_dir: Path, rel_str: str, cache: dict[Path, set[str]]) -> tuple[bool, bool]:
    cur = base_dir.resolve()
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
        nxt = cur / part
        if not nxt.exists():
            return False, False
        if part not in cache[cur]:
            return True, False
        cur = nxt
    return True, True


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
            diff_cache[sha] = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()] if (res and res.returncode == 0) else None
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
                if cf == loc or cf.startswith(loc + "/") or loc.startswith(cf + "/") or (parent not in ("", ".") and cf.startswith(parent + "/")):
                    hits.append(cf)
        if hits:
            warnings.append(f"[STALE] {surface} ({loc_cell}) changed since {sha}: {', '.join(_dedup(hits)[:3])}")
    return warnings


def run_check(target: Path, strict_ledger: bool = False, as_json: bool = False) -> int:
    target = target.resolve()
    errors: list[str] = []
    dir_cache: dict[Path, set[str]] = {}

    agents_root = target / "AGENTS.md"
    agents_lines = len(agents_root.read_text(encoding="utf-8", errors="ignore").splitlines()) if agents_root.is_file() else 0
    if not agents_root.is_file():
        errors.append("Missing root AGENTS.md")
    elif agents_lines >= 100:
        errors.append(f"AGENTS.md exceeds 100-line budget ({agents_lines} lines)")

    shims = [p for p in (
        [target / "CLAUDE.md", target / "GEMINI.md", target / "CONVENTIONS.md", target / ".github/copilot-instructions.md"]
        + sorted((target / ".cursor/rules").glob("*.mdc"))
        + sorted((target / ".claude/rules").glob("*.md"))
        + sorted((target / ".windsurf/rules").glob("*.md"))
        + sorted((target / ".github/instructions").glob("*.instructions.md"))
    ) if p.is_file()]
    for sp in shims:
        nlines = len(sp.read_text(encoding="utf-8", errors="ignore").splitlines())
        if nlines > 15:
            errors.append(f"Shim exceeds 15-line limit ({nlines} lines): {sp.relative_to(target).as_posix()}")

    sharded: list[Path] = []
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_WALK_DIRS]
        if "AGENTS.md" in files:
            sharded.append(Path(root) / "AGENTS.md")
    rule_files = sorted((target / ".agents/rules").glob("*.md")) if (target / ".agents/rules").is_dir() else []
    skill_files = sorted((target / ".agents/skills").glob("*/SKILL.md")) if (target / ".agents/skills").is_dir() else []
    doc_files = sorted((target / "docs").rglob("*.md")) if (target / "docs").is_dir() else []
    index_file = target / INDEX_REL
    pr_tpl = target / ".github/pull_request_template.md"

    link_scope = [Path(s) for s in _dedup([str(p) for p in sorted(sharded) + rule_files + skill_files + doc_files] + ([str(index_file)] if index_file.is_file() else []))]
    ph_scope = [Path(s) for s in _dedup([str(p) for p in link_scope + shims] + ([str(pr_tpl)] if pr_tpl.is_file() else []))]
    for p in ph_scope:
        found = sorted(set(PLACEHOLDER_RE.findall(p.read_text(encoding="utf-8", errors="ignore"))))
        if found:
            errors.append(f"Leftover placeholder(s) in {p.relative_to(target).as_posix()}: {', '.join(found)}")

    for mf in link_scope:
        text = FENCE_RE.sub("", mf.read_text(encoding="utf-8", errors="ignore"))
        for m in LINK_RE.finditer(text):
            raw = m.group(1).strip().split()[0]
            if not raw or raw.startswith(("#", "/", "<", "mailto:")) or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", raw):
                continue
            rel_link = raw.split("#", 1)[0].split("?", 1)[0]
            if not rel_link:
                continue
            exists_ci, exact = _exists_exact_case(mf.parent, rel_link, dir_cache)
            src_rel = mf.relative_to(target).as_posix()
            if not exists_ci:
                errors.append(f"Broken link in {src_rel}: {raw}")
            elif not exact:
                errors.append(f"Wrong filename casing in {src_rel}: {raw}")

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
    ok = not errors and (not strict_ledger or not warnings)
    payload = {
        "ok": ok, "target": str(target), "errors": errors, "warnings": warnings,
        "stats": {"agentsLines": agents_lines, "rules": len(rule_files), "skills": len(skill_files), "shims": len(shims), "checkedMarkdownFiles": len(link_scope)},
    }
    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        for line in warnings + [f"[ERR] {e}" for e in errors]:
            print(line)
        print(f"interlinked check {'PASS' if ok else 'FAIL'} (AGENTS.md={agents_lines}L, rules={len(rule_files)}, skills={len(skill_files)}, errors={len(errors)}, warnings={len(warnings)})")
    return 0 if ok else 1


def cmd_upgrade(args: argparse.Namespace) -> int:
    kit_root, target = Path(args.kit_root).resolve(), Path(args.target).resolve()
    lock_path = target / LOCK_REL
    if not lock_path.is_file():
        raise SystemExit(f"Error: lockfile not found at {lock_path}")
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    manifest = _load_manifest(kit_root)
    newline, dry_run = _detect_newline(target), args.dry_run
    skip_github = (target / ".github" / ".git").exists() and not (target / ".git").exists()

    upstream, index_entries, _ = _collect_spokes(
        kit_root, manifest, lock.get("packs", []), lock.get("domains", []),
        lock.get("shims", []), bool(lock.get("emitGlobShims")), list(lock.get("skipPaths", [])), skip_github,
    )
    managed: dict[str, dict[str, str]] = dict(lock.get("managedFiles", {}))
    updated = skipped_custom = added = 0
    for rel, (src_id, content) in sorted(upstream.items()):
        dest, up_sha, prev = target / rel, _sha256(_encode(content, newline)), managed.get(rel)
        if prev is not None:
            if not dest.is_file():
                print(f"SKIP (removed locally): {rel}")
                continue
            cur_sha = _sha256(dest.read_bytes())
            if cur_sha == up_sha:
                managed[rel] = {"source": src_id, "sha256": up_sha}
            elif cur_sha == prev["sha256"]:
                _write_text(dest, content, newline, dry_run)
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

    lock.update({"interlinkedVersion": manifest["version"], "interlinkedCommit": _git_head(kit_root), "managedFiles": dict(sorted(managed.items()))})
    _write_text(lock_path, json.dumps(lock, indent=2) + "\n", newline, dry_run)
    print(f"Upgrade summary: updated={updated}, added={added}, skipped_customized={skipped_custom}, version={manifest['version']}")
    return 0 if dry_run else run_check(target, strict_ledger=False, as_json=False)


def main(argv: list[str] | None = None) -> int:
    default_kit = str(Path(__file__).resolve().parent)
    p = argparse.ArgumentParser(prog="interlinked", description="interlinked bootstrap, check, and upgrade CLI")
    sub = p.add_subparsers(dest="command", required=True)

    pa = sub.add_parser("apply", help="Apply core templates, shims, packs, and lockfile")
    pa.add_argument("--vars", required=True)
    pa.add_argument("--target", required=True)
    pa.add_argument("--kit-root", default=default_kit)
    pa.add_argument("--dry-run", action="store_true")
    pa.add_argument("--emit-glob-shims", action="store_true")
    pa.add_argument("--force", action="store_true")
    pa.set_defaults(func=cmd_apply)

    pc = sub.add_parser("check", help="Deterministically validate an interlinked repository")
    pc.add_argument("--target", required=True)
    pc.add_argument("--strict-ledger", action="store_true")
    pc.add_argument("--json", action="store_true")
    pc.set_defaults(func=lambda a: run_check(Path(a.target), a.strict_ledger, a.json))

    pu = sub.add_parser("upgrade", help="Non-destructively upgrade managed spoke files from kit")
    pu.add_argument("--target", required=True)
    pu.add_argument("--kit-root", default=default_kit)
    pu.add_argument("--dry-run", action="store_true")
    pu.set_defaults(func=cmd_upgrade)

    ns = p.parse_args(argv)
    return int(ns.func(ns))


if __name__ == "__main__":
    sys.exit(main())
