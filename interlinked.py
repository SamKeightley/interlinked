#!/usr/bin/env python3
"""interlinked CLI: deterministic apply, check, check-update, verify, budget, guard, posture, install-hooks, cochange, validate-pack, upgrade, and read-only MCP server."""

from __future__ import annotations

import argparse
import datetime
import fnmatch
import hashlib
import json
import math
import os
import re
import stat
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, BinaryIO

DEFAULT_UPSTREAM_REPO = "https://github.com/SamKeightley/interlinked"
DEFAULT_UPSTREAM_MANIFEST_URL = "https://raw.githubusercontent.com/SamKeightley/interlinked/main/manifest.json"
LOCK_REL = ".agents/interlinked.lock.json"
INDEX_REL = ".agents/INDEX.md"
FITNESS_REL = ".agents/fitness.json"
LEDGER_REL = "docs/assurance-ledger.md"
PACKS_HEADING = "## Installed Stack & Domain Packs"
STEALTH_START = "# >>> interlinked stealth >>>"
STEALTH_END = "# <<< interlinked stealth <<<"
HOOK_START = "# >>> interlinked hook >>>"
HOOK_END = "# <<< interlinked hook <<<"
VALID_POSTURES = ("standard", "raised", "locked")
PROTECTED_FILES = {"AGENTS.md", "docs/architecture.md", "docs/assurance-ledger.md"}
PLACEHOLDER_RE = re.compile(r"\{\{[A-Z][A-Z0-9_]*\}\}")
LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")
FENCE_RE = re.compile(r"```.*?```", re.S)
INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
SHA_CELL_RE = re.compile(r"`([0-9a-fA-F]{7,40})`")
RETIRE_WHEN_RE = re.compile(r"\[retire-when\s*:\s*([^\]]+)\]", re.I)
ISO_DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")
PACK_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
INDEX_LINK_RE = re.compile(r"^\./(rules/[^)\s]+\.md|skills/[a-z][a-z0-9-]*/SKILL\.md)$")
TARGET_RULE_RE = re.compile(r"^\.agents/rules/[^\s/]+\.md$")
TARGET_SKILL_RE = re.compile(r"^\.agents/skills/([a-z][a-z0-9-]*)/SKILL\.md$")
SKIP_WALK_DIRS = {".git", "node_modules", ".venv", "venv", "target", "dist", "build", "__pycache__"}
FITNESS_SKIP_DIRS = SKIP_WALK_DIRS | {".agents"}
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe-live-key", re.compile(r"\bsk_live_[0-9A-Za-z]{24,}\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
]
GENERIC_SECRET_RE = re.compile(
    r"""(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|password|passwd)\b\s*[:=]\s*(['"])([^'"\r\n]{16,})\1"""
)
PLACEHOLDER_SECRET_MARKERS = (
    "example",
    "sample",
    "placeholder",
    "changeme",
    "your_",
    "your-",
    "replace_me",
    "dummy",
    "fake",
    "test_",
    "xxxx",
    "00000000",
    "12345678",
    "<",
    "{{",
)
AI_TRAILER_RE = re.compile(
    r"(?im)^(?:co-authored-by|authored-by|signed-off-by)\s*:\s*.*(?:claude|anthropic|openai|chatgpt|copilot|cursor|gemini|antigravity|devin|aider|noreply@anthropic\.com).*$|^.*generated\s+(?:with|by)\s+(?:claude|chatgpt|copilot|cursor|ai\b).*$"
)
BLOCKED_STAGED_NAMES = {".env", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"}
ALLOWED_ENV_SUFFIXES = (".example", ".sample", ".template", ".dist")
PACK_ALLOWED_KEYS = {
    "$schema",
    "id",
    "name",
    "description",
    "detectFiles",
    "globs",
    "recommendedCommands",
    "files",
    "indexEntries",
}
MCP_MAX_OUTPUT_BYTES = 16 * 1024
MCP_PROTOCOL_VERSION = "2024-11-05"


def _posix(path: str | Path) -> str:
    s = Path(path).as_posix()
    while s.startswith("./"):
        s = s[2:]
    return s


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _dedup(items: list[str]) -> list[str]:
    return list(dict.fromkeys(items))


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    pat = _posix(pattern)
    out: list[str] = ["^"]
    i, n = 0, len(pat)
    while i < n:
        if pat[i : i + 3] == "**/":
            out.append("(?:.*/)?")
            i += 3
        elif pat[i : i + 2] == "**":
            out.append(".*")
            i += 2
        elif pat[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pat[i] == "?":
            out.append("[^/]")
            i += 1
        elif pat[i] == "[":
            j = pat.find("]", i + 1)
            if j == -1:
                out.append(r"\[")
                i += 1
            else:
                cls = pat[i + 1 : j]
                if cls.startswith("!"):
                    cls = "^" + cls[1:]
                out.append(f"[{cls}]")
                i = j + 1
        else:
            out.append(re.escape(pat[i]))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def _glob_match(rel_posix: str, pattern: str) -> bool:
    return _glob_to_regex(pattern).match(_posix(rel_posix)) is not None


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


def _git(repo: Path, *args: str, timeout: int = 10) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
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


def _resolve_overlay_dir(
    overlay_arg: str | None, extends_val: str | None, vars_path: Path | None = None
) -> Path | None:
    raw = overlay_arg or extends_val
    if not raw:
        return None
    p = Path(raw)
    if p.is_absolute() or overlay_arg:
        return p.resolve()
    if vars_path is not None:
        cand = (vars_path.resolve().parent / p).resolve()
        if cand.exists():
            return cand
    return p.resolve()


def _merge_overlay_manifest(
    kit_root: Path, base_manifest: dict[str, Any], overlay_root: Path | None
) -> dict[str, Any]:
    merged: dict[str, Any] = {
        **base_manifest,
        "core": [{**item, "_root": kit_root} for item in base_manifest.get("core", [])],
        "shims": [{**item, "_root": kit_root} for item in base_manifest.get("shims", [])],
        "packs": [{**item, "_root": kit_root} for item in base_manifest.get("packs", [])],
        "domains": [{**item, "_root": kit_root} for item in base_manifest.get("domains", [])],
        "presets": dict(base_manifest.get("presets", {})),
        "gitignoreRecommended": list(base_manifest.get("gitignoreRecommended", [".agents/handoff.md"])),
        "_overlayFiles": [],
        "_overlayIndexEntries": [],
        "_overlayRoot": overlay_root,
    }
    if overlay_root is None:
        return merged

    ov_path = overlay_root / "manifest.json"
    if not ov_path.is_file():
        raise SystemExit(f"Error: overlay manifest.json not found in {overlay_root}")
    ov = json.loads(ov_path.read_text(encoding="utf-8"))

    for group in ("packs", "domains", "shims"):
        by_id = {e["id"]: idx for idx, e in enumerate(merged[group])}
        for entry in ov.get(group, []):
            tagged = {**entry, "_root": overlay_root}
            if entry["id"] in by_id:
                merged[group][by_id[entry["id"]]] = tagged
            else:
                by_id[entry["id"]] = len(merged[group])
                merged[group].append(tagged)

    if isinstance(ov.get("presets"), dict):
        merged["presets"].update(ov["presets"])

    core_by_target = {_posix(e["target"]): idx for idx, e in enumerate(merged["core"])}
    for entry in ov.get("core", []):
        tagged = {**entry, "_root": overlay_root}
        t = _posix(entry["target"])
        if t in core_by_target:
            merged["core"][core_by_target[t]] = tagged
        else:
            core_by_target[t] = len(merged["core"])
            merged["core"].append(tagged)

    for fitem in ov.get("files", []):
        t = _posix(fitem["target"])
        tagged = {**fitem, "_root": overlay_root}
        if t in PROTECTED_FILES or t == INDEX_REL:
            if t in core_by_target:
                merged["core"][core_by_target[t]] = {**merged["core"][core_by_target[t]], **tagged}
            else:
                core_by_target[t] = len(merged["core"])
                merged["core"].append(tagged)
        else:
            merged["_overlayFiles"].append(tagged)
        if fitem.get("indexEntry"):
            merged["_overlayIndexEntries"].append(str(fitem["indexEntry"]))

    merged["_overlayIndexEntries"].extend(ov.get("indexEntries", []))
    merged["gitignoreRecommended"] = _dedup(
        merged["gitignoreRecommended"] + list(ov.get("gitignoreRecommended", []))
    )
    return merged


def _read_source(
    src_rel: str,
    primary_root: Path,
    fallback_root: Path | None = None,
    pack_dir: Path | None = None,
) -> str:
    candidates: list[Path] = [primary_root / src_rel]
    if pack_dir is not None:
        candidates.append(pack_dir / src_rel)
    if fallback_root is not None:
        candidates.append(fallback_root / src_rel)
    for cand in candidates:
        if cand.is_file():
            return cand.read_text(encoding="utf-8")
    raise SystemExit(f"Error: template source not found: {src_rel}")


def _load_pack(kit_root: Path, manifest: dict[str, Any], group: str, pack_id: str) -> dict[str, Any]:
    for entry in manifest.get(group, []):
        if entry["id"] == pack_id:
            entry_root = Path(entry.get("_root", kit_root))
            mpath = entry_root / entry["manifest"]
            if not mpath.is_file():
                mpath = kit_root / entry["manifest"]
            if not mpath.is_file():
                raise SystemExit(f"Error: pack manifest not found: {entry['manifest']}")
            data = json.loads(mpath.read_text(encoding="utf-8"))
            data["_root"] = entry_root
            data["_packDir"] = mpath.parent
            return data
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


def _collect_spokes(
    kit_root: Path,
    manifest: dict[str, Any],
    packs: list[str],
    domains: list[str],
    shims: list[str],
    emit_glob: bool,
    skip_patterns: list[str],
    skip_github: bool,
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
    for ov_item in manifest.get("_overlayFiles", []):
        ov_root = Path(ov_item.get("_root", kit_root))
        add(
            ov_item["target"],
            f"overlay:{ov_item['source']}",
            _read_source(ov_item["source"], ov_root, kit_root),
        )
    index_entries.extend(manifest.get("_overlayIndexEntries", []))
    return spokes, index_entries, skipped


def cmd_apply(args: argparse.Namespace) -> int:
    kit_root, target = Path(args.kit_root).resolve(), Path(args.target).resolve()
    vars_path = Path(args.vars)
    cfg = json.loads(vars_path.read_text(encoding="utf-8"))
    overlay_root = _resolve_overlay_dir(getattr(args, "overlay", None), cfg.get("extends"), vars_path)
    manifest = _merge_overlay_manifest(kit_root, _load_manifest(kit_root), overlay_root)
    newline, dry_run = _detect_newline(target), args.dry_run
    force = args.force or bool(cfg.get("overwriteExisting", False))
    emit_glob = args.emit_glob_shims or bool(cfg.get("emitGlobShims", False))
    stealth = getattr(args, "stealth", False) or bool(cfg.get("stealth", False))
    posture = (getattr(args, "posture", None) or cfg.get("posture") or "standard").strip().lower()
    if posture not in VALID_POSTURES:
        raise SystemExit(f"Error: invalid posture '{posture}' (expected one of {', '.join(VALID_POSTURES)})")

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
    active_core_targets: list[str] = []
    for item in manifest["core"]:
        r = _posix(item["target"])
        if r in PROTECTED_FILES or r == INDEX_REL:
            if _is_skipped(r, skip_patterns, skip_github):
                skipped_set.add(r)
            else:
                active_core_targets.append(r)

    stealth_entries = (
        _collect_stealth_entries(target, active_core_targets + list(spokes.keys())) if stealth else []
    )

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

    if stealth:
        if _update_stealth_exclude(target, stealth_entries, newline, dry_run):
            print(f"{'WOULD UPDATE' if dry_run else 'UPDATE'}: .git/info/exclude")
    else:
        if _merge_gitignore(target, manifest.get("gitignoreRecommended", [".agents/handoff.md"]), newline, dry_run):
            print(f"{'WOULD UPDATE' if dry_run else 'UPDATE'}: .gitignore")

    lock: dict[str, Any] = {
        "schemaVersion": manifest.get("schemaVersion", "1.0.0"),
        "interlinkedVersion": manifest["version"],
        "interlinkedCommit": _git_head(kit_root),
        "upstreamRepo": manifest.get("upstreamRepo", DEFAULT_UPSTREAM_REPO),
        "upstreamManifestUrl": manifest.get("upstreamManifestUrl", DEFAULT_UPSTREAM_MANIFEST_URL),
        "posture": posture,
        "preset": preset_name,
        "packs": packs,
        "domains": domains,
        "shims": shims,
        "emitGlobShims": emit_glob,
        "stealth": stealth,
        "skipPaths": skip_patterns,
        "managedFiles": managed,
    }
    if overlay_root is not None:
        lock["overlay"] = str(overlay_root)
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
            [target / "CLAUDE.md", target / "GEMINI.md", target / "CONVENTIONS.md", target / ".github/copilot-instructions.md"]
            + sorted((target / ".cursor/rules").glob("*.mdc"))
            + sorted((target / ".claude/rules").glob("*.md"))
            + sorted((target / ".windsurf/rules").glob("*.md"))
            + sorted((target / ".github/instructions").glob("*.instructions.md"))
        )
        if p.is_file()
    ]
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
    target: Path, config_arg: str | None = None, strict_ledger: bool = False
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

    file_targets: set[str] = set()
    files_val = data.get("files")
    if "files" in data:
        if not isinstance(files_val, list) or not files_val:
            errors.append("'files' must be a non-empty list")
        else:
            for idx, item in enumerate(files_val):
                if not isinstance(item, dict):
                    errors.append(f"files[{idx}] must be an object")
                    continue
                src = item.get("source")
                tgt = item.get("target")
                if not isinstance(src, str) or not src.strip():
                    errors.append(f"files[{idx}].source must be a non-empty string")
                    continue
                if not isinstance(tgt, str) or not tgt.strip():
                    errors.append(f"files[{idx}].target must be a non-empty string")
                    continue
                tgt_p = _posix(tgt)
                if tgt_p in file_targets:
                    errors.append(f"Duplicate files target: {tgt_p}")
                file_targets.add(tgt_p)

                rule_m = TARGET_RULE_RE.match(tgt_p)
                skill_m = TARGET_SKILL_RE.match(tgt_p)
                if not rule_m and not skill_m:
                    errors.append(
                        f"files[{idx}].target must be under .agents/rules/*.md or .agents/skills/<name>/SKILL.md: {tgt_p}"
                    )

                resolved: Path | None = None
                for base_dir in ([kit_root] if kit_root else []) + [pack_path.parent]:
                    cand = (base_dir / src).resolve()
                    if cand.is_file():
                        resolved = cand
                        break
                if resolved is None:
                    errors.append(f"Missing source file for files[{idx}]: {src}")
                    continue

                content = resolved.read_text(encoding="utf-8", errors="ignore")
                leaks = sorted(set(PLACEHOLDER_RE.findall(content)))
                if leaks:
                    errors.append(f"Placeholder leak(s) in {src}: {', '.join(leaks)}")

                fm = _parse_frontmatter(content)
                if fm is None:
                    errors.append(f"Missing or invalid YAML frontmatter in {src}")
                    continue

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
            "description": "Run read-only secret, blocked-file, stealth-leak, and posture hygiene scan on staged git changes or explicit paths.",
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
                },
                "additionalProperties": False,
            },
            "annotations": ro_hints,
        },
    ]


def _mcp_call_tool(
    kit_root: Path,
    default_target: Path,
    manifest: dict[str, Any],
    name: str,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    def ok_result(text: str) -> dict[str, Any]:
        return {"content": [{"type": "text", "text": _cap_mcp_text(text)}], "isError": False}

    def err_result(text: str) -> dict[str, Any]:
        return {"content": [{"type": "text", "text": _cap_mcp_text(text)}], "isError": True}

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
        return ok_result(json.dumps(summary, indent=2))

    if name == "read_rule":
        rname = str(arguments.get("name", "")).strip()
        if not rname or "/" in rname or "\\" in rname or ".." in rname:
            return err_result(f"Invalid rule name: {rname!r}")
        rules, _ = _mcp_collect_catalog(kit_root, manifest)
        path = rules.get(rname) or rules.get(rname.removesuffix(".md"))
        if path is None:
            avail = sorted({k for k in rules if not k.endswith(".md")})
            return err_result(f"Unknown rule {rname!r}. Available rules: {', '.join(avail)}")
        return ok_result(path.read_text(encoding="utf-8", errors="ignore"))

    if name == "read_skill":
        sname = str(arguments.get("name", "")).strip()
        if not sname or "/" in sname or "\\" in sname or ".." in sname:
            return err_result(f"Invalid skill name: {sname!r}")
        _, skills = _mcp_collect_catalog(kit_root, manifest)
        path = skills.get(sname)
        if path is None:
            return err_result(f"Unknown skill {sname!r}. Available skills: {', '.join(sorted(skills))}")
        return ok_result(path.read_text(encoding="utf-8", errors="ignore"))

    if name == "run_check":
        tgt = Path(arguments["target"]).resolve() if arguments.get("target") else default_target
        cfg_arg = arguments.get("config")
        strict_ledger = bool(arguments.get("strictLedger", False))
        payload = _evaluate_verify(tgt, config_arg=cfg_arg, strict_ledger=strict_ledger)
        return ok_result(json.dumps(payload, indent=2))

    if name == "run_cochange":
        tgt = Path(arguments["target"]).resolve() if arguments.get("target") else default_target
        raw_files = arguments.get("files")
        files_override: list[str] | None = None
        if isinstance(raw_files, str):
            files_override = [f.strip() for f in raw_files.split(",") if f.strip()]
        elif isinstance(raw_files, list):
            files_override = [str(f).strip() for f in raw_files if str(f).strip()]
        payload = _evaluate_cochange(
            tgt,
            base=arguments.get("base"),
            min_commits=int(arguments.get("minCommits", 2)),
            min_confidence=float(arguments.get("minConfidence", 0.6)),
            max_commits=int(arguments.get("maxCommits", 200)),
            files_override=files_override,
        )
        return ok_result(json.dumps(payload, indent=2))

    if name == "check_update":
        tgt = Path(arguments["target"]).resolve() if arguments.get("target") else default_target
        payload = _evaluate_check_update(
            tgt,
            upstream_url=arguments.get("upstreamUrl"),
            kit_root=kit_root if not arguments.get("upstreamUrl") else None,
            timeout=float(arguments.get("timeout", 3.0)),
        )
        return ok_result(json.dumps(payload, indent=2))

    if name == "context_budget":
        tgt = Path(arguments["target"]).resolve() if arguments.get("target") else default_target
        payload = _evaluate_budget(
            tgt,
            max_always_tokens=int(arguments.get("maxAlwaysTokens", 2500)),
            max_skill_desc_chars=int(arguments.get("maxSkillDescChars", 300)),
        )
        return ok_result(json.dumps(payload, indent=2))

    if name == "run_guard":
        tgt = Path(arguments["target"]).resolve() if arguments.get("target") else default_target
        raw_paths = arguments.get("scanPaths")
        scan_paths = [str(p) for p in raw_paths] if isinstance(raw_paths, list) else None
        staged = bool(arguments.get("staged", scan_paths is None))
        payload = _evaluate_guard(
            tgt,
            staged=staged,
            scan_paths=scan_paths,
            allow_main=bool(arguments.get("allowMain", False)),
        )
        return ok_result(json.dumps(payload, indent=2))

    return err_result(f"Unknown tool: {name}")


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

    upstream, index_entries, _ = _collect_spokes(
        kit_root,
        manifest,
        lock.get("packs", []),
        lock.get("domains", []),
        lock.get("shims", []),
        bool(lock.get("emitGlobShims")),
        list(lock.get("skipPaths", [])),
        skip_github,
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

    if lock.get("stealth"):
        active = ["AGENTS.md"] + list(managed.keys())
        if (target / "docs").is_dir():
            for p in PROTECTED_FILES:
                if p.startswith("docs/") and (target / p).is_file():
                    active.append(p)
        stealth_entries = _collect_stealth_entries(target, active)
        if _update_stealth_exclude(target, stealth_entries, newline, dry_run):
            print(f"{'WOULD UPDATE' if dry_run else 'UPDATE'}: .git/info/exclude")

    lock.update(
        {
            "interlinkedVersion": manifest["version"],
            "interlinkedCommit": _git_head(kit_root),
            "upstreamRepo": manifest.get("upstreamRepo", lock.get("upstreamRepo", DEFAULT_UPSTREAM_REPO)),
            "upstreamManifestUrl": manifest.get(
                "upstreamManifestUrl", lock.get("upstreamManifestUrl", DEFAULT_UPSTREAM_MANIFEST_URL)
            ),
            "posture": lock.get("posture", "standard"),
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
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(text.splitlines(), start=1):
        for kind, pat in SECRET_PATTERNS:
            for m in pat.finditer(line):
                val = m.group(0)
                if not _is_placeholder_secret(val):
                    findings.append(
                        {"kind": kind, "line": idx, "preview": _mask_secret(val)}
                    )
        for m in GENERIC_SECRET_RE.finditer(line):
            val = m.group(2)
            if not _is_placeholder_secret(val) and _shannon_entropy(val) >= 3.8:
                findings.append(
                    {"kind": "high-entropy-secret", "line": idx, "preview": _mask_secret(val)}
                )
    return findings


def _redact_text(text: str) -> tuple[str, int]:
    count = 0
    out = text
    for kind, pat in SECRET_PATTERNS:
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

    out = GENERIC_SECRET_RE.sub(_repl_generic, out)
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
    max_always_tokens: int = 2500,
    max_skill_desc_chars: int = 300,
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

    always_shim_candidates = [
        target / "CLAUDE.md",
        target / "GEMINI.md",
        target / "CONVENTIONS.md",
        target / ".clinerules",
        target / ".windsurfrules",
        target / ".github/copilot-instructions.md",
    ]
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

    for cond_dir, pat in (
        (target / ".claude/rules", "*.md"),
        (target / ".github/instructions", "*.instructions.md"),
    ):
        if cond_dir.is_dir():
            for cf in sorted(cond_dir.glob(pat)):
                conditional_items.append({**measure_file(cf), "category": "glob-shim"})

    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_WALK_DIRS)
        if "AGENTS.md" in files:
            p = Path(root) / "AGENTS.md"
            if p.resolve() != agents_root.resolve():
                rec = {**measure_file(p), "category": "sharded-agents"}
                conditional_items.append(rec)
                if rec["lines"] > max_sharded_lines:
                    warnings.append(
                        f"Sharded {rec['path']} has {rec['lines']} lines (recommended <= {max_sharded_lines})"
                    )

    idx_path = target / INDEX_REL
    if idx_path.is_file():
        on_demand_rules.append({**measure_file(idx_path), "category": "index"})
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
    for entry in stealth_entries:
        e = _posix(entry)
        if e.endswith("/"):
            if rel.startswith(e):
                return f"stealth-excluded path '{rel}' (Mode 4)"
        elif rel == e or _glob_match(rel, e):
            return f"stealth-excluded path '{rel}' (Mode 4)"
    return None


def _evaluate_guard(
    target: Path,
    staged: bool = True,
    commit_msg: Path | None = None,
    scan_paths: list[str] | None = None,
    allow_main: bool = False,
    allow_ai_trailers: bool = False,
) -> dict[str, Any]:
    target = target.resolve()
    posture = _load_posture(target)
    violations: list[dict[str, Any]] = []
    scanned_files = 0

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
            br = _git(target, "symbolic-ref", "--short", "HEAD")
            branch = br.stdout.strip() if (br and br.returncode == 0) else ""
            env_allow = os.environ.get("INTERLINKED_ALLOW_MAIN") == "1"
            if branch in ("main", "master") and not allow_main and not env_allow:
                violations.append(
                    {
                        "kind": "protected-branch",
                        "file": ".git/HEAD",
                        "message": f"Direct commit on protected branch '{branch}' blocked (use a feature branch or --allow-main).",
                    }
                )
            stealth_entries = _read_stealth_entries(target)
            diff_res = _git(target, "diff", "--cached", "--name-only", "--diff-filter=ACMR")
            staged_files = (
                [_posix(ln.strip()) for ln in diff_res.stdout.splitlines() if ln.strip()]
                if (diff_res and diff_res.returncode == 0)
                else []
            )
            for rel in staged_files:
                scanned_files += 1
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

    if commit_msg is not None:
        if not commit_msg.is_file():
            violations.append(
                {
                    "kind": "commit-msg-missing",
                    "file": str(commit_msg),
                    "message": f"Commit message file not found: {commit_msg}",
                }
            )
        else:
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
                for idx, ln in enumerate(active_lines, start=1):
                    if AI_TRAILER_RE.search(ln):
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

    if scan_paths:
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
            scanned_files += 1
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

    return {
        "ok": not violations,
        "target": str(target),
        "posture": posture,
        "scannedFiles": scanned_files,
        "violations": violations,
    }


MUTATING_CLAUDE_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}
DANGEROUS_GIT_RE = re.compile(
    r"(?i)\bgit\b.*\s(?:--no-verify|-n\b.*commit|push\b.*(?:--force|-f)\b.*\b(?:main|master)\b)"
)
GIT_COMMIT_CMD_RE = re.compile(r"(?i)\bgit\s+(?:-C\s+\S+\s+)?commit\b")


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
        if tool_name == "Bash":
            cmd = str(tool_input.get("command", "") or "")
            if DANGEROUS_GIT_RE.search(cmd):
                return (
                    2,
                    "[interlinked:guard] Blocked dangerous git flag (--no-verify or force-push to main/master).",
                )
            if posture == "locked" and GIT_COMMIT_CMD_RE.search(cmd):
                return (
                    2,
                    "[interlinked:locked] Blocked git commit: repository posture is 'locked' (read-only audit mode).",
                )
            if GIT_COMMIT_CMD_RE.search(cmd):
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

    hook_specs = {
        "pre-commit": (
            f'INTERLINKED_SCRIPT="{script_posix}"\n'
            'if [ -f "$INTERLINKED_SCRIPT" ]; then\n'
            '  if command -v python3 >/dev/null 2>&1; then\n'
            '    python3 "$INTERLINKED_SCRIPT" guard --target . --staged || exit 1\n'
            '  elif command -v python >/dev/null 2>&1; then\n'
            '    python "$INTERLINKED_SCRIPT" guard --target . --staged || exit 1\n'
            '  fi\n'
            'fi'
        ),
        "commit-msg": (
            f'INTERLINKED_SCRIPT="{script_posix}"\n'
            'if [ -f "$INTERLINKED_SCRIPT" ]; then\n'
            '  if command -v python3 >/dev/null 2>&1; then\n'
            '    python3 "$INTERLINKED_SCRIPT" guard --target . --commit-msg "$1" || exit 1\n'
            '  elif command -v python >/dev/null 2>&1; then\n'
            '    python "$INTERLINKED_SCRIPT" guard --target . --commit-msg "$1" || exit 1\n'
            '  fi\n'
            'fi'
        ),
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


def _install_claude_hooks(target: Path, script_path: Path, dry_run: bool, uninstall: bool) -> list[str]:
    settings_path = target / ".claude" / "settings.json"
    data: dict[str, Any] = {}
    if settings_path.is_file():
        try:
            loaded = json.loads(settings_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                data = loaded
        except (OSError, json.JSONDecodeError) as exc:
            raise SystemExit(f"Error: invalid JSON in {settings_path}: {exc}")

    script_posix = script_path.resolve().as_posix()
    marker = "interlinked-managed-hook"
    hooks_obj = data.setdefault("hooks", {})
    if not isinstance(hooks_obj, dict):
        raise SystemExit(f"Error: 'hooks' in {settings_path} must be a JSON object")

    pre_list = hooks_obj.get("PreToolUse", [])
    if not isinstance(pre_list, list):
        pre_list = []

    def is_managed(entry: Any) -> bool:
        if not isinstance(entry, dict):
            return False
        if entry.get("_managedBy") == marker:
            return True
        for h in entry.get("hooks", []):
            if isinstance(h, dict) and "interlinked.py" in str(h.get("command", "")) and "guard" in str(h.get("command", "")):
                return True
        return False

    cleaned = [e for e in pre_list if not is_managed(e)]
    if not uninstall:
        cleaned.append(
            {
                "_managedBy": marker,
                "matcher": "Bash|Edit|Write|MultiEdit|NotebookEdit",
                "hooks": [
                    {
                        "type": "command",
                        "command": f'python "{script_posix}" guard --target . --claude-hook',
                    }
                ],
            }
        )

    if cleaned:
        hooks_obj["PreToolUse"] = cleaned
    else:
        hooks_obj.pop("PreToolUse", None)
    if not hooks_obj:
        data.pop("hooks", None)

    _write_text(settings_path, json.dumps(data, indent=2) + "\n", _detect_newline(target), dry_run)
    verb = "UNINSTALL" if uninstall else "INSTALL"
    return [f"{'WOULD ' + verb if dry_run else verb}: {_posix(settings_path.relative_to(target))}"]


def cmd_install_hooks(args: argparse.Namespace) -> int:
    target = Path(args.target).resolve()
    script_path = Path(args.kit_root).resolve() / "interlinked.py"
    if not script_path.is_file():
        script_path = Path(__file__).resolve()
    agents = ["git", "claude"] if args.agent == "all" else [args.agent]
    actions: list[str] = []
    if "git" in agents:
        actions.extend(_install_git_hooks(target, script_path, args.dry_run, args.uninstall))
    if "claude" in agents:
        actions.extend(_install_claude_hooks(target, script_path, args.dry_run, args.uninstall))
    for act in actions:
        print(act)
    return 0


def main(argv: list[str] | None = None) -> int:
    default_kit = str(Path(__file__).resolve().parent)
    p = argparse.ArgumentParser(
        prog="interlinked",
        description="interlinked bootstrap, check, check-update, verify, budget, guard, posture, install-hooks, cochange, validate-pack, upgrade, and read-only MCP CLI",
    )
    sub = p.add_subparsers(dest="command", required=True)

    pa = sub.add_parser("apply", help="Apply core templates, shims, packs, overlays, and lockfile")
    pa.add_argument("--vars", required=True)
    pa.add_argument("--target", required=True)
    pa.add_argument("--kit-root", default=default_kit)
    pa.add_argument("--overlay", default=None, help="Optional organization overlay directory containing manifest.json")
    pa.add_argument("--posture", choices=VALID_POSTURES, default=None, help="Security posture tier: standard, raised, or locked")
    pa.add_argument("--stealth", action="store_true", help="Mode 4 Stealth: exclude managed paths via .git/info/exclude without touching .gitignore")
    pa.add_argument("--dry-run", action="store_true")
    pa.add_argument("--emit-glob-shims", action="store_true")
    pa.add_argument("--force", action="store_true")
    pa.set_defaults(func=cmd_apply)

    pc = sub.add_parser("check", help="Deterministically validate an interlinked repository")
    pc.add_argument("--target", required=True)
    pc.add_argument("--strict-ledger", action="store_true")
    pc.add_argument("--json", action="store_true")
    pc.set_defaults(func=lambda a: run_check(Path(a.target), a.strict_ledger, a.json))

    pv = sub.add_parser("verify", help="Run check assertions plus declarative .agents/fitness.json rules")
    pv.add_argument("--target", required=True)
    pv.add_argument("--config", default=FITNESS_REL, help="Path to fitness.json (default: .agents/fitness.json)")
    pv.add_argument("--strict-ledger", action="store_true")
    pv.add_argument("--json", action="store_true")
    pv.set_defaults(func=cmd_verify)

    pb = sub.add_parser("budget", help="Measure always-loaded vs. on-demand context token rent")
    pb.add_argument("--target", required=True)
    pb.add_argument("--max-always-tokens", type=int, default=2500)
    pb.add_argument("--max-skill-desc-chars", type=int, default=300)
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
    pg.add_argument("--json", action="store_true")
    pg.set_defaults(func=cmd_guard)

    pp = sub.add_parser("posture", help="Inspect or switch defensive security posture (standard|raised|locked)")
    pp.add_argument("--target", required=True)
    pp.add_argument("--set", dest="set_posture", choices=VALID_POSTURES, default=None)
    pp.add_argument("--json", action="store_true")
    pp.set_defaults(func=cmd_posture)

    pih = sub.add_parser("install-hooks", help="Opt-in non-destructive installation of git or project-local Claude runtime hooks")
    pih.add_argument("--target", required=True)
    pih.add_argument("--agent", choices=("git", "claude", "all"), default="git")
    pih.add_argument("--kit-root", default=default_kit)
    pih.add_argument("--dry-run", action="store_true")
    pih.add_argument("--uninstall", action="store_true")
    pih.set_defaults(func=cmd_install_hooks)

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

    pmcp = sub.add_parser("mcp", help="Run strictly read-only JSON-RPC 2.0 MCP server over stdio")
    pmcp.add_argument("--kit-root", default=default_kit)
    pmcp.add_argument("--target", default=".")
    pmcp.set_defaults(func=cmd_mcp)

    pu = sub.add_parser("upgrade", help="Non-destructively upgrade managed spoke files from kit")
    pu.add_argument("--target", required=True)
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

    ns = p.parse_args(argv)
    return int(ns.func(ns))


if __name__ == "__main__":
    sys.exit(main())
