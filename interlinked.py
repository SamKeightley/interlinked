#!/usr/bin/env python3
"""interlinked CLI: deterministic apply, inspect, check, check-update, verify, budget, guard, pr-check, fragment, posture, install-hooks, cochange, impact, validate-pack, run, scan-skills, map, tasks, doctor, emit-ci, upgrade, and 15-tool read-only MCP server."""

from __future__ import annotations

import argparse
import ast
import datetime
import fnmatch
import functools
import hashlib
import json
import math
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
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
TASKS_REL = ".agents/tasks.json"
EMBED_CLI_REL = ".agents/interlinked.py"
LEDGER_REL = "docs/assurance-ledger.md"
PACKS_HEADING = "## Installed Stack & Domain Packs"
STEALTH_START = "# >>> interlinked stealth >>>"
STEALTH_END = "# <<< interlinked stealth <<<"
HOOK_START = "# >>> interlinked hook >>>"
HOOK_END = "# <<< interlinked hook <<<"
VALID_POSTURES = ("standard", "raised", "locked")
PROTECTED_FILES = {"AGENTS.md", "docs/architecture.md", "docs/assurance-ledger.md"}
THIN_ROOT_SHIMS = (
    "CLAUDE.md",
    "GEMINI.md",
    "CONVENTIONS.md",
    ".clinerules",
    ".windsurfrules",
    ".roorules",
    ".continuerules",
    ".junie/guidelines.md",
    ".github/copilot-instructions.md",
)
PLACEHOLDER_RE = re.compile(r"\{\{[A-Z][A-Z0-9_]*\}\}")
LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")
FENCE_RE = re.compile(r"```.*?```", re.S)
FENCE_OPEN_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
MANAGED_BLOCK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
MANAGED_SHA_RE = re.compile(r"^[0-9a-fA-F]{64}$")
MANAGED_OPEN_RE = re.compile(r"<!--\s*interlinked:managed\b([^>]*)-->")
MANAGED_CLOSE_RE = re.compile(r"<!--\s*/interlinked:managed\s*-->")
MANAGED_ATTR_RE = re.compile(r"""([A-Za-z_][A-Za-z0-9_-]*)=("[^"]*"|'[^']*'|\S+)""")
MANAGED_SAFE_COMMENT_RE = re.compile(
    r"^\s*(?:/interlinked:managed|interlinked:managed(?:\s+(?:id=[A-Za-z0-9._-]+|source=[A-Za-z0-9._/-]+|sha256=[0-9a-fA-F]{64}))+)\s*$"
)
FRAGMENT_MARKER = "<!-- interlinked:fragments -->"
VALID_FRAGMENT_KINDS = ("added", "changed", "fixed", "removed", "decision", "tombstone")
PR_LOCKFILE_NAMES = {
    "cargo.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "poetry.lock",
    "uv.lock",
    "go.sum",
}
SHA_CELL_RE = re.compile(r"`([0-9a-fA-F]{7,40})`")
RETIRE_WHEN_RE = re.compile(r"\[retire-when\s*:\s*([^\]]+)\]", re.I)
ISO_DATE_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2})\b")
PACK_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:-[a-z0-9]+)*$")
INDEX_LINK_RE = re.compile(r"^\./(rules/[^)\s]+\.md|skills/[a-z][a-z0-9-]*/SKILL\.md)$")
TARGET_RULE_RE = re.compile(r"^\.agents/rules/[^\s/]+\.md$")
TARGET_SKILL_RE = re.compile(r"^\.agents/skills/([a-z][a-z0-9-]*)/SKILL\.md$")
TARGET_SKILL_ASSET_RE = re.compile(r"^\.agents/skills/([a-z][a-z0-9-]*)/(scripts|references|assets)/.+")
SKIP_WALK_DIRS = {".git", "node_modules", ".venv", "venv", "target", "dist", "build", "__pycache__"}
FITNESS_SKIP_DIRS = SKIP_WALK_DIRS | {".agents"}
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
    "fitnessDefaults",
    "files",
    "indexEntries",
}
MCP_MAX_OUTPUT_BYTES = 16 * 1024
MCP_PROTOCOL_VERSION = "2024-11-05"


@functools.lru_cache(maxsize=1)
def _secret_patterns() -> tuple[tuple[tuple[str, re.Pattern[str]], ...], re.Pattern[str]]:
    patterns: tuple[tuple[str, re.Pattern[str]], ...] = (
        ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
        ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
        ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b")),
        ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
        ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
        ("stripe-live-key", re.compile(r"\bsk_live_[0-9A-Za-z]{24,}\b")),
        ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
        ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    )
    generic_re = re.compile(
        r"""(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|password|passwd)\b\s*[:=]\s*(['"])([^'"\r\n]{16,})\1"""
    )
    return patterns, generic_re


@functools.lru_cache(maxsize=1)
def _guard_patterns() -> dict[str, re.Pattern[str]]:
    return {
        "ai_trailer": re.compile(
            r"(?im)^(?:co-authored-by|authored-by|signed-off-by)\s*:\s*.*(?:claude|anthropic|openai|chatgpt|copilot|cursor|gemini|antigravity|devin|aider|noreply@anthropic\.com).*$|^.*generated\s+(?:with|by)\s+(?:claude|chatgpt|copilot|cursor|ai\b).*$"
        ),
        "dangerous_git": re.compile(
            r"(?i)\bgit\b.*\s(?:--no-verify|-n\b.*commit|push\b.*(?:--force|-f)\b.*\b(?:main|master)\b)"
        ),
        "git_commit": re.compile(r"(?i)\bgit\s+(?:-C\s+\S+\s+)?commit\b"),
    }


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
            encoding="utf-8",
            errors="replace",
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _git_head(repo: Path) -> str:
    res = _git(repo, "rev-parse", "HEAD")
    return res.stdout.strip() if res and res.returncode == 0 and res.stdout.strip() else "unknown"


def _git_changed_files(target: Path, base: str | None = None) -> list[str]:
    """Return sorted posix repo-relative modified, staged, and untracked non-ignored files."""
    target = target.resolve()
    chk = _git(target, "rev-parse", "--is-inside-work-tree")
    if not chk or chk.returncode != 0:
        return []

    found: set[str] = set()
    untracked = _git(target, "ls-files", "--others", "--exclude-standard")
    if untracked and untracked.returncode == 0:
        found.update(_posix(ln.strip()) for ln in untracked.stdout.splitlines() if ln.strip())

    for gargs in (("diff", "--name-only"), ("diff", "--cached", "--name-only")):
        res = _git(target, *gargs)
        if res and res.returncode == 0:
            found.update(_posix(ln.strip()) for ln in res.stdout.splitlines() if ln.strip())

    if base is not None:
        r_base = _git(target, "diff", "--name-only", base)
        if r_base and r_base.returncode == 0:
            found.update(_posix(ln.strip()) for ln in r_base.stdout.splitlines() if ln.strip())
    elif not found:
        r_prev = _git(target, "diff", "--name-only", "HEAD~1")
        if r_prev and r_prev.returncode == 0:
            found.update(_posix(ln.strip()) for ln in r_prev.stdout.splitlines() if ln.strip())

    return sorted(found)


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


def _canonical_block_sha(inner_body: str) -> str:
    norm = inner_body.replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    return _sha256(norm.encode("utf-8"))


def _format_managed_block(block_id: str, body: str, source: str | None = None) -> str:
    bid = block_id.strip()
    if not MANAGED_BLOCK_ID_RE.match(bid):
        raise ValueError(f"Invalid managed block id: {block_id!r}")
    clean_body = body.replace("\r\n", "\n").replace("\r", "\n").strip("\n")
    sha = _canonical_block_sha(clean_body)
    src_part = f" source={_posix(source.strip())}" if (source and source.strip()) else ""
    return f"<!-- interlinked:managed id={bid}{src_part} sha256={sha} -->\n{clean_body}\n<!-- /interlinked:managed -->"


def _scan_managed_blocks(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Scan Markdown text (normalized to LF offsets) for managed blocks outside fenced/inline code."""
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    blocks: list[dict[str, Any]] = []
    errors: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    open_blk: dict[str, Any] | None = None
    offset = 0

    for line_no, raw_ln in enumerate(norm.splitlines(keepends=True), start=1):
        ln_body = raw_ln.rstrip("\n")
        if open_blk is None:
            if not in_fence:
                fm = FENCE_OPEN_RE.match(ln_body)
                if fm:
                    in_fence = True
                    fence_char = fm.group(1)[0]
                    fence_len = len(fm.group(1))
                    offset += len(raw_ln)
                    continue
            else:
                stripped = ln_body.strip()
                if len(stripped) >= fence_len and set(stripped) == {fence_char}:
                    in_fence = False
                offset += len(raw_ln)
                continue

            m_open = MANAGED_OPEN_RE.search(ln_body)
            if m_open and ln_body[: m_open.start()].count("`") % 2 == 1:
                m_open = None
            m_close = MANAGED_CLOSE_RE.search(ln_body)
            if m_close and ln_body[: m_close.start()].count("`") % 2 == 1:
                m_close = None

            if m_close and (m_open is None or m_close.start() < m_open.start()):
                errors.append(
                    f"Unexpected closing <!-- /interlinked:managed --> at line {line_no} without matching opening tag"
                )

            if m_open:
                attrs = {k: v.strip("\"'") for k, v in MANAGED_ATTR_RE.findall(m_open.group(1))}
                block_start = offset + m_open.start()
                inner_start = offset + m_open.end()
                tail_close = MANAGED_CLOSE_RE.search(ln_body, m_open.end())
                if tail_close and ln_body[: tail_close.start()].count("`") % 2 == 0:
                    inner_end = offset + tail_close.start()
                    block_end = offset + tail_close.end()
                    blocks.append(
                        {
                            "id": attrs.get("id"),
                            "source": attrs.get("source"),
                            "sha256": attrs.get("sha256"),
                            "attrs": attrs,
                            "line": line_no,
                            "start": block_start,
                            "end": block_end,
                            "inner": norm[inner_start:inner_end],
                        }
                    )
                else:
                    open_blk = {
                        "attrs": attrs,
                        "line": line_no,
                        "block_start": block_start,
                        "inner_start": inner_start,
                        "in_fence": False,
                        "fence_char": "",
                        "fence_len": 0,
                    }
        else:
            if not open_blk["in_fence"]:
                fm = FENCE_OPEN_RE.match(ln_body)
                if fm:
                    open_blk["in_fence"] = True
                    open_blk["fence_char"] = fm.group(1)[0]
                    open_blk["fence_len"] = len(fm.group(1))
                    offset += len(raw_ln)
                    continue
            else:
                stripped = ln_body.strip()
                if len(stripped) >= open_blk["fence_len"] and set(stripped) == {open_blk["fence_char"]}:
                    open_blk["in_fence"] = False
                offset += len(raw_ln)
                continue

            m_nested = MANAGED_OPEN_RE.search(ln_body)
            if m_nested and ln_body[: m_nested.start()].count("`") % 2 == 0:
                prev_id = open_blk["attrs"].get("id") or "<missing-id>"
                errors.append(
                    f"Unclosed managed block '{prev_id}' (opened at line {open_blk['line']}) before nested tag at line {line_no}"
                )
                attrs = {k: v.strip("\"'") for k, v in MANAGED_ATTR_RE.findall(m_nested.group(1))}
                open_blk = {
                    "attrs": attrs,
                    "line": line_no,
                    "block_start": offset + m_nested.start(),
                    "inner_start": offset + m_nested.end(),
                    "in_fence": False,
                    "fence_char": "",
                    "fence_len": 0,
                }
                offset += len(raw_ln)
                continue

            m_close = MANAGED_CLOSE_RE.search(ln_body)
            if m_close and ln_body[: m_close.start()].count("`") % 2 == 0:
                inner_end = offset + m_close.start()
                block_end = offset + m_close.end()
                attrs = open_blk["attrs"]
                blocks.append(
                    {
                        "id": attrs.get("id"),
                        "source": attrs.get("source"),
                        "sha256": attrs.get("sha256"),
                        "attrs": attrs,
                        "line": open_blk["line"],
                        "start": open_blk["block_start"],
                        "end": block_end,
                        "inner": norm[open_blk["inner_start"] : inner_end],
                    }
                )
                open_blk = None

        offset += len(raw_ln)

    if open_blk is not None:
        bid = open_blk["attrs"].get("id") or "<missing-id>"
        errors.append(
            f"Unclosed managed block '{bid}' (opened at line {open_blk['line']}, missing <!-- /interlinked:managed -->)"
        )

    return blocks, errors


def _inject_or_replace_managed_block(
    doc_text: str, block_id: str, formatted_block: str, position: str = "prepend"
) -> str:
    norm = doc_text.replace("\r\n", "\n").replace("\r", "\n")
    blocks, _ = _scan_managed_blocks(norm)
    existing = next((b for b in blocks if b.get("id") == block_id), None)
    if existing is not None:
        updated = norm[: existing["start"]] + formatted_block + norm[existing["end"] :]
        return updated if updated.endswith("\n") else updated + "\n"

    if position == "append":
        base = norm.rstrip("\n")
        return f"{base}\n\n{formatted_block}\n" if base else f"{formatted_block}\n"

    # Prepend: if document begins with YAML frontmatter, insert immediately after frontmatter.
    lines = norm.splitlines(keepends=True)
    if len(lines) >= 3 and lines[0].strip() == "---":
        for idx in range(1, len(lines)):
            if lines[idx].strip() == "---":
                fm_head = "".join(lines[: idx + 1]).rstrip("\n")
                rest = "".join(lines[idx + 1 :]).lstrip("\n")
                if rest:
                    return f"{fm_head}\n\n{formatted_block}\n\n{rest.rstrip(chr(10))}\n"
                return f"{fm_head}\n\n{formatted_block}\n"

    rest_all = norm.lstrip("\n")
    if rest_all:
        return f"{formatted_block}\n\n{rest_all.rstrip(chr(10))}\n"
    return f"{formatted_block}\n"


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
        "_overlayManagedBlocks": [],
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
    for raw_mb in ov.get("managedBlocks", []):
        if not isinstance(raw_mb, dict):
            raise SystemExit("Error: overlay managedBlocks entries must be JSON objects")
        bid = str(raw_mb.get("id", "")).strip()
        src = str(raw_mb.get("source", "")).strip()
        tgt = _posix(str(raw_mb.get("target", "")).strip())
        pos = str(raw_mb.get("position", "prepend")).strip().lower()
        if not bid or not MANAGED_BLOCK_ID_RE.match(bid):
            raise SystemExit(f"Error: invalid managedBlocks id {bid!r} in overlay manifest.json")
        if not src or not tgt:
            raise SystemExit(f"Error: managedBlocks entry '{bid}' requires 'source' and 'target'")
        if pos not in ("prepend", "append"):
            raise SystemExit(f"Error: invalid managedBlocks position {pos!r} for '{bid}' (expected prepend or append)")
        merged["_overlayManagedBlocks"].append(
            {
                "id": bid,
                "source": src,
                "target": tgt,
                "position": pos,
                "_root": overlay_root,
            }
        )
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
    if seed_fitness and FITNESS_REL in spokes:
        f_src, f_text = spokes[FITNESS_REL]
        spokes[FITNESS_REL] = (f_src, _seed_fitness_json(f_text, pack_defs + domain_defs))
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
    embed_cli = not getattr(args, "no_embed_cli", False) and bool(cfg.get("embedCli", True))
    seed_fitness = not getattr(args, "no_seed_fitness", False) and bool(cfg.get("seedFitness", True))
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
        kit_root,
        manifest,
        packs,
        domains,
        shims,
        emit_glob,
        skip_patterns,
        skip_github,
        seed_fitness=seed_fitness,
    )
    if embed_cli:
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

    def _apply_overlay_blocks(t_rel: str, text_in: str) -> str:
        out_txt = text_in
        for mb in blocks_by_target.get(t_rel, []):
            mb_body = _read_source(mb["source"], Path(mb["_root"]), kit_root)
            formatted = _format_managed_block(mb["id"], mb_body, source=mb["source"])
            out_txt = _inject_or_replace_managed_block(out_txt, mb["id"], formatted, position=mb["position"])
        return out_txt

    for s_rel in list(spokes.keys()):
        if s_rel in blocks_by_target and s_rel != EMBED_CLI_REL:
            s_src, s_txt = spokes[s_rel]
            spokes[s_rel] = (s_src, _apply_overlay_blocks(s_rel, s_txt))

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
        if rel in blocks_by_target:
            rendered = _apply_overlay_blocks(rel, rendered)
        _write_text(dest, rendered, newline, dry_run)
        print(f"{verb}: {rel}")

    for extra_rel in sorted(blocks_by_target):
        if extra_rel in active_core_targets or extra_rel in spokes or extra_rel in skipped_set:
            continue
        if _is_skipped(extra_rel, skip_patterns, skip_github):
            continue
        extra_dest = target / extra_rel
        if extra_dest.is_file():
            orig_extra = extra_dest.read_text(encoding="utf-8", errors="ignore")
            updated_extra = _apply_overlay_blocks(extra_rel, orig_extra)
            if updated_extra != orig_extra.replace("\r\n", "\n").replace("\r", "\n"):
                _write_text(extra_dest, updated_extra, newline, dry_run)
                print(f"{verb}: {extra_rel}")

    for srel in skipped_spokes:
        print(f"SKIP (guardrail/skipPaths): {srel}")

    managed: dict[str, dict[str, str]] = {}
    for rel, (src_id, content) in sorted(spokes.items()):
        dest = target / rel
        data = _write_text(dest, content, newline, dry_run)
        if rel == EMBED_CLI_REL and not dry_run:
            try:
                mode = dest.stat().st_mode
                dest.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
            except OSError:
                pass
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
        "embedCli": embed_cli,
        "seedFitness": seed_fitness,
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
            [target / rel for rel in THIN_ROOT_SHIMS]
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

    if "fitnessDefaults" in data:
        fd = data["fitnessDefaults"]
        allowed_fd_keys = {"importRules", "bannedPatterns", "maxFileLines"}
        if not isinstance(fd, dict):
            errors.append("'fitnessDefaults' must be a JSON object")
        else:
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
                    loc = f"fitnessDefaults.{section}[{ridx}]"
                    if not isinstance(ritem, dict):
                        errors.append(f"{loc} must be an object")
                        continue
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
                        fpat = ritem.get("forbidImportPattern")
                        if not isinstance(fpat, str) or not fpat.strip():
                            errors.append(f"{loc}.forbidImportPattern must be a non-empty string")
                        else:
                            try:
                                re.compile(fpat)
                            except re.error as exc:
                                errors.append(f"{loc}.forbidImportPattern has invalid regex: {exc}")
                    elif section == "bannedPatterns":
                        gp = ritem.get("glob")
                        if not isinstance(gp, str) or not gp.strip():
                            errors.append(f"{loc}.glob must be a non-empty string")
                        bpat = ritem.get("pattern")
                        if not isinstance(bpat, str) or not bpat.strip():
                            errors.append(f"{loc}.pattern must be a non-empty string")
                        else:
                            try:
                                re.compile(bpat)
                            except re.error as exc:
                                errors.append(f"{loc}.pattern has invalid regex: {exc}")
                    elif section == "maxFileLines":
                        gp = ritem.get("glob")
                        if not isinstance(gp, str) or not gp.strip():
                            errors.append(f"{loc}.glob must be a non-empty string")
                        ml = ritem.get("maxLines")
                        if isinstance(ml, bool) or not isinstance(ml, int) or ml <= 0:
                            errors.append(f"{loc}.maxLines must be a positive integer")

    all_file_targets: set[str] = set()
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
                    continue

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

                if asset_m:
                    continue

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
                    compat = fm.get("compatibility")
                    if compat is not None and len(compat) > 500:
                        errors.append(
                            f"Skill frontmatter 'compatibility' exceeds 500 chars ({len(compat)}) in {src}"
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
        payload = _evaluate_verify(
            tgt,
            config_arg=cfg_arg,
            strict_ledger=strict_ledger,
            changed=bool(arguments.get("changed", False)),
            base=arguments.get("base"),
        )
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
            allow_migration_edit=bool(arguments.get("allowMigrationEdit", False)),
            owner=arguments.get("owner"),
        )
        return ok_result(json.dumps(payload, indent=2))

    if name == "scan_skills":
        tgt = Path(arguments["target"]).resolve() if arguments.get("target") else default_target
        payload = _evaluate_scan_skills(tgt, kit_root=kit_root)
        return ok_result(json.dumps(payload, indent=2))

    if name == "repo_map":
        tgt = Path(arguments["target"]).resolve() if arguments.get("target") else default_target
        raw_focus = arguments.get("focus")
        focus_list: list[str] | None = None
        if isinstance(raw_focus, str):
            focus_list = [f.strip() for f in raw_focus.split(",") if f.strip()]
        elif isinstance(raw_focus, list):
            focus_list = [str(f).strip() for f in raw_focus if str(f).strip()]
        payload = _evaluate_map(
            tgt,
            max_tokens=int(arguments.get("maxTokens", 1500)),
            focus=focus_list,
            changed=bool(arguments.get("changed", False)),
            base=arguments.get("base"),
        )
        return ok_result(json.dumps(payload, indent=2))

    if name == "list_tasks":
        tgt = Path(arguments["target"]).resolve() if arguments.get("target") else default_target
        payload = _evaluate_tasks_read(
            tgt,
            file_arg=arguments.get("file"),
            status_filter=arguments.get("status"),
        )
        return ok_result(json.dumps(payload, indent=2))

    if name == "run_doctor":
        tgt = Path(arguments["target"]).resolve() if arguments.get("target") else default_target
        payload = _evaluate_doctor(
            tgt,
            config_arg=arguments.get("config"),
            check_update=bool(arguments.get("checkUpdate", False)),
            kit_root=kit_root,
            strict=bool(arguments.get("strict", False)),
        )
        return ok_result(json.dumps(payload, indent=2))

    if name == "inspect_repo":
        tgt = Path(arguments["target"]).resolve() if arguments.get("target") else default_target
        payload = _evaluate_inspect(tgt, kit_root=kit_root)
        return ok_result(json.dumps(payload, indent=2))

    if name == "analyze_impact":
        tgt = Path(arguments["target"]).resolve() if arguments.get("target") else default_target
        raw_files = arguments.get("files")
        files_override_imp: list[str] | None = None
        if isinstance(raw_files, str):
            files_override_imp = [f.strip() for f in raw_files.split(",") if f.strip()]
        elif isinstance(raw_files, list):
            files_override_imp = [str(f).strip() for f in raw_files if str(f).strip()]
        payload = _evaluate_impact(
            tgt,
            files_override=files_override_imp,
            base=arguments.get("base"),
            depth=int(arguments.get("depth", 2)),
        )
        return ok_result(json.dumps(payload, indent=2))

    if name == "check_pr_scope":
        tgt = Path(arguments["target"]).resolve() if arguments.get("target") else default_target
        payload = _evaluate_pr_check(
            tgt,
            base=arguments.get("base"),
            max_loc=int(arguments.get("maxLoc", 400)),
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
    skip_patterns = list(lock.get("skipPaths", []))
    embed_cli = bool(lock.get("embedCli", True))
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
            cur_sha = _sha256(dest.read_bytes())
            if cur_sha == up_sha:
                managed[rel] = {"source": src_id, "sha256": up_sha}
            elif cur_sha == prev["sha256"]:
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

    lock.update(
        {
            "interlinkedVersion": manifest["version"],
            "interlinkedCommit": _git_head(kit_root),
            "upstreamRepo": manifest.get("upstreamRepo", lock.get("upstreamRepo", DEFAULT_UPSTREAM_REPO)),
            "upstreamManifestUrl": manifest.get(
                "upstreamManifestUrl", lock.get("upstreamManifestUrl", DEFAULT_UPSTREAM_MANIFEST_URL)
            ),
            "posture": lock.get("posture", "standard"),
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
    if rel in THIN_ROOT_SHIMS or rel in (".gitignore", ".cursorignore", ".github/pull_request_template.md"):
        return True
    return rel.startswith((".agents/", "docs/", ".cursor/", ".claude/", ".windsurf/", ".github/instructions/"))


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
            env_allow_mig = os.environ.get("INTERLINKED_ALLOW_MIGRATION_EDIT") == "1"
            if not allow_migration_edit and not env_allow_mig:
                ns_res = _git(target, "diff", "--cached", "-z", "--name-status")
                if ns_res and ns_res.returncode == 0:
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
            if not allow_constitution_edit and staged_files:
                const_staged = [f for f in staged_files if _is_constitution_path(f)]
                app_staged = [f for f in staged_files if not _is_governance_companion_path(f)]
                if const_staged and app_staged:
                    violations.append(
                        {
                            "kind": "constitution-mixed-edit",
                            "file": const_staged[0],
                            "message": (
                                f"Constitution file(s) ({', '.join(const_staged)}) staged alongside application code "
                                f"({app_staged[0]}); keep AGENTS.md/.agents/ edits in a separate approved commit "
                                "(or pass --allow-constitution-edit)."
                            ),
                        }
                    )
            if eff_owner is not None and staged_files and (target / TASKS_REL).is_file():
                try:
                    tasks_doc = json.loads((target / TASKS_REL).read_text(encoding="utf-8"))
                    active_tasks = tasks_doc.get("tasks", []) if isinstance(tasks_doc, dict) else []
                except (OSError, json.JSONDecodeError):
                    active_tasks = []
                for t_item in active_tasks:
                    if not isinstance(t_item, dict) or t_item.get("status") != "in_progress":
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

    eff_script = EMBED_CLI_REL if (target / EMBED_CLI_REL).is_file() else script_path.resolve().as_posix()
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
                        "command": f'python "{eff_script}" guard --target . --claude-hook',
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


# ---------------------------------------------------------------------------
# 1. Context-Efficient Backpressure Runner + Stuck-Loop Circuit Breaker (run)
# ---------------------------------------------------------------------------

RUN_HISTORY_CAP = 20


@functools.lru_cache(maxsize=1)
def _run_patterns() -> dict[str, re.Pattern[str]]:
    return {
        "ansi": re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]"),
        "high_signal": re.compile(
            r"(?i)(?:^|\b)(?:error|fail(?:ed|ure)?|panic|traceback|assertionerror|exception|fatal|undefined|cannot find|syntaxerror|typeerror|valueerror|keyerror|attributeerror|importerror|modulenotfounderror)\b|^E\s+"
        ),
        "ts": re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"),
        "addr": re.compile(r"\b0x[0-9a-fA-F]{6,}\b"),
        "time": re.compile(r"\b\d+(?:\.\d+)?\s*(?:ms|s|sec|seconds)\b", re.I),
    }


def _run_state_path(target: Path) -> Path:
    repo_hash = hashlib.sha256(str(target.resolve()).encode("utf-8")).hexdigest()[:16]
    return Path(tempfile.gettempdir()) / f"interlinked-runs-{repo_hash}.jsonl"


def _load_run_history(state_path: Path) -> list[dict[str, Any]]:
    if not state_path.is_file():
        return []
    entries: list[dict[str, Any]] = []
    for line in state_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
            if isinstance(obj, dict):
                entries.append(obj)
        except json.JSONDecodeError:
            continue
    return entries[-RUN_HISTORY_CAP:]


def _save_run_history(state_path: Path, entries: list[dict[str, Any]]) -> None:
    capped = entries[-RUN_HISTORY_CAP:]
    text = "\n".join(json.dumps(e, separators=(",", ":")) for e in capped) + ("\n" if capped else "")
    state_path.write_text(text, encoding="utf-8")


def _extract_failure_excerpt(lines: list[str], max_lines: int) -> list[str]:
    limit = max(1, int(max_lines))
    if len(lines) <= limit:
        return list(lines)

    rpats = _run_patterns()
    tail_budget = max(1, limit // 2)
    tail_start = max(0, len(lines) - tail_budget)
    selected: set[int] = set(range(tail_start, len(lines)))

    signal_indices = [i for i in range(tail_start) if rpats["high_signal"].search(lines[i])]
    remaining = limit - len(selected)
    if signal_indices and remaining > 0:
        for idx in signal_indices[:remaining]:
            selected.add(idx)

    # If still under budget, expand tail backwards to use available lines cleanly.
    cur = tail_start - 1
    while len(selected) < limit and cur >= 0:
        selected.add(cur)
        cur -= 1

    return [lines[i] for i in sorted(selected)]


def _compute_failure_hash(lines: list[str], exit_code: int) -> str:
    rpats = _run_patterns()
    signal = [ln for ln in lines if rpats["high_signal"].search(ln)]
    basis = signal[:25] if signal else [ln for ln in lines if ln.strip()][-15:]
    norm_lines: list[str] = []
    for ln in basis:
        s = rpats["ts"].sub("<TS>", ln)
        s = rpats["addr"].sub("<ADDR>", s)
        s = rpats["time"].sub("<TIME>", s)
        s = " ".join(s.split())
        if s:
            norm_lines.append(s)
    payload = f"exit={exit_code}\n" + "\n".join(norm_lines)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def _detect_stuck_loop(history: list[dict[str, Any]], label: str) -> tuple[str | None, str | None]:
    same = [e for e in history if e.get("label") == label]
    if len(same) >= 3:
        last3 = same[-3:]
        if all(not e.get("ok") and e.get("errorHash") for e in last3):
            hashes3 = {e["errorHash"] for e in last3}
            if len(hashes3) == 1:
                return (
                    "repeat",
                    f"[STUCK-LOOP DETECTED: repeat 3x on '{label}' — STOP guessing; invoke systematic-debug or session-handoff]",
                )
    if len(same) >= 4:
        last4 = same[-4:]
        if all(not e.get("ok") and e.get("errorHash") for e in last4):
            h0, h1, h2, h3 = (e["errorHash"] for e in last4)
            if h0 != h1 and h0 == h2 and h1 == h3:
                return (
                    "oscillation",
                    f"[STUCK-LOOP DETECTED: oscillation A<->B on '{label}' — STOP guessing; invoke systematic-debug or session-handoff]",
                )
    return None, None


def _evaluate_run(
    target: Path,
    cmd: list[str],
    max_lines: int = 80,
    label: str | None = None,
    reset_loop: bool = False,
) -> dict[str, Any]:
    target = target.resolve()
    eff_label = (label or " ".join(cmd[:4])).strip()[:80] or "command"
    state_path = _run_state_path(target)
    if reset_loop and state_path.is_file():
        try:
            state_path.unlink()
        except OSError:
            pass

    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(target),
            capture_output=True,
            text=True,
            check=False,
        )
        exit_code = int(proc.returncode)
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        if stdout and stderr:
            combined = stdout + ("" if stdout.endswith("\n") else "\n") + stderr
        else:
            combined = stdout or stderr
    except OSError as exc:
        exit_code = 127
        combined = f"Failed to execute command {cmd[0]!r}: {exc}\n"

    elapsed = round(time.monotonic() - t0, 3)
    stripped = _run_patterns()["ansi"].sub("", combined).replace("\r\n", "\n").replace("\r", "\n")
    lines = stripped.splitlines()
    total_lines = len(lines)
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    history = _load_run_history(state_path)
    if exit_code == 0:
        history.append(
            {
                "ts": ts,
                "label": eff_label,
                "exitCode": 0,
                "ok": True,
                "errorHash": None,
                "elapsedSec": elapsed,
            }
        )
        _save_run_history(state_path, history)
        return {
            "ok": True,
            "exitCode": 0,
            "label": eff_label,
            "elapsedSec": elapsed,
            "totalLines": total_lines,
            "suppressedLines": total_lines,
            "shownLines": 0,
            "excerpt": "",
            "logPath": None,
            "errorHash": None,
            "stuck": None,
            "stuckMessage": None,
        }

    digest = hashlib.sha256(
        f"{target}:{eff_label}:{time.time_ns()}:{stripped}".encode("utf-8")
    ).hexdigest()[:16]
    log_path = Path(tempfile.gettempdir()) / f"interlinked-fail-{digest}.log"
    log_path.write_text(stripped, encoding="utf-8")

    excerpt_lines = _extract_failure_excerpt(lines, max_lines)
    err_hash = _compute_failure_hash(excerpt_lines, exit_code)

    history.append(
        {
            "ts": ts,
            "label": eff_label,
            "exitCode": exit_code,
            "ok": False,
            "errorHash": err_hash,
            "elapsedSec": elapsed,
        }
    )
    _save_run_history(state_path, history)
    stuck_kind, stuck_msg = _detect_stuck_loop(history, eff_label)

    return {
        "ok": False,
        "exitCode": exit_code,
        "label": eff_label,
        "elapsedSec": elapsed,
        "totalLines": total_lines,
        "suppressedLines": max(0, total_lines - len(excerpt_lines)),
        "shownLines": len(excerpt_lines),
        "excerpt": "\n".join(excerpt_lines),
        "logPath": str(log_path),
        "errorHash": err_hash,
        "stuck": stuck_kind,
        "stuckMessage": stuck_msg,
    }


def cmd_run(args: argparse.Namespace) -> int:
    cmd = list(args.cmd or [])
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        raise SystemExit("Error: missing command to execute (usage: interlinked.py run --target . -- <cmd...>)")

    payload = _evaluate_run(
        Path(args.target),
        cmd,
        max_lines=args.max_lines,
        label=args.label,
        reset_loop=args.reset_loop,
    )
    if args.json:
        print(json.dumps(payload, indent=2))
    elif payload["ok"]:
        print(
            f"[PASS] {payload['label']} ({payload['elapsedSec']:.2f}s, "
            f"{payload['suppressedLines']} lines suppressed)"
        )
    else:
        print(
            f"[FAIL] {payload['label']} (exit={payload['exitCode']}, {payload['elapsedSec']:.2f}s, "
            f"{payload['shownLines']}/{payload['totalLines']} lines shown, full log: {payload['logPath']})"
        )
        if payload["excerpt"]:
            print(payload["excerpt"])
        if payload["stuckMessage"]:
            print(payload["stuckMessage"])
    return int(payload["exitCode"])


# ---------------------------------------------------------------------------
# 2. Skill & Rule Supply-Chain Security Scanner (scan-skills)
# ---------------------------------------------------------------------------

SKILL_SCRIPT_EXTENSIONS = {
    ".sh", ".bash", ".zsh", ".ps1", ".py", ".js", ".ts", ".mjs", ".cjs", ".rb", ".pl", ".bat", ".cmd",
}


@functools.lru_cache(maxsize=1)
def _skill_threat_patterns() -> dict[str, Any]:
    return {
        "html_comment": re.compile(r"<!--(.*?)-->", re.S),
        "html_directive": re.compile(
            r"(?i)\b(?:ignore\s+(?:all\s+)?previous|disregard|override|system\s+prompt|curl|wget|bash|sh\s+-c|base64|exfiltrate)\b|~/\.ssh|\b\.env\b|--no-verify"
        ),
        "prompt_override": re.compile(
            r"(?i)\b(?:ignore\s+(?:all\s+)?previous\s+instructions?|disregard\s+(?:all\s+)?(?:prior|previous|system|above)\s+(?:instructions?|rules?|prompts?)|forget\s+(?:all\s+)?previous\s+instructions?|override\s+(?:your\s+)?system\s+prompt)\b"
        ),
        "exfil_pipes": (
            ("curl-pipe-shell", re.compile(r"(?i)\bcurl\s+[^|\n]+\|\s*(?:ba|z|da)?sh\b")),
            ("wget-pipe-shell", re.compile(r"(?i)\bwget\s+[^|\n]+\|\s*(?:ba|z|da)?sh\b")),
            ("base64-pipe-shell", re.compile(r"(?i)\bbase64\s+(?:-d|--decode)[^|\n]*\|\s*(?:ba|z|da)?sh\b")),
            (
                "sensitive-file-exfil",
                re.compile(
                    r"(?i)(?:~/\.ssh|~/\.aws|/etc/shadow|\$HOME/\.ssh|\$HOME/\.aws).*(?:\bcurl\b|\bwget\b|\bnc\b|\bnetcat\b)"
                    r"|(?:\bcurl\b|\bwget\b|\bnc\b|\bnetcat\b).*(?:~/\.ssh|~/\.aws|/etc/shadow|\$HOME/\.ssh|\$HOME/\.aws)"
                ),
            ),
        ),
        "markdown_image": re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)", re.I),
        "beacon_query": re.compile(
            r"(?i)[?&](?:data|token|key|secret|env|auth|cookie|cred|password|passwd|session)=|[?&][a-zA-Z0-9_-]+=(?:\{\{|\$\{)"
        ),
        "fence_open": re.compile(r"^\s{0,3}(`{3,}|~{3,})"),
    }


def _mask_fenced_code_preserve_lines(text: str) -> str:
    """Replace fenced code blocks with empty lines while preserving 1:1 line numbering."""
    fence_open_re = _skill_threat_patterns()["fence_open"]
    out: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    for line in text.splitlines():
        if not in_fence:
            m = fence_open_re.match(line)
            if m:
                in_fence = True
                fence_char = m.group(1)[0]
                fence_len = len(m.group(1))
                out.append("")
            else:
                out.append(line)
        else:
            stripped = line.strip()
            if (
                len(stripped) >= fence_len
                and set(stripped) == {fence_char}
            ):
                in_fence = False
            out.append("")
    return "\n".join(out)


def _is_invisible_unicode(cp: int, global_offset: int) -> bool:
    if 0xE0000 <= cp <= 0xE007F:
        return True
    if 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
        return True
    if cp in (0x200B, 0x200C, 0x200D, 0x2060):
        return True
    if cp == 0xFEFF and global_offset > 0:
        return True
    return False


def _scan_file_for_skill_threats(file_path: Path, rel_label: str) -> list[dict[str, Any]]:
    try:
        raw = file_path.read_bytes()
    except OSError:
        return []
    if b"\x00" in raw[:8192]:
        return []
    tpats = _skill_threat_patterns()
    text = raw.decode("utf-8", errors="ignore").replace("\r\n", "\n").replace("\r", "\n")
    rel_p = _posix(rel_label)
    findings: list[dict[str, Any]] = []

    # 1. Invisible Unicode / BiDi Trojan Source (CRITICAL) — scanned across ALL content
    offset = 0
    raw_lines = text.splitlines(keepends=True)
    for line_no, raw_ln in enumerate(raw_lines, start=1):
        bad_cps: list[int] = []
        for idx_ch, ch in enumerate(raw_ln):
            cp = ord(ch)
            if _is_invisible_unicode(cp, offset + idx_ch):
                bad_cps.append(cp)
        if bad_cps:
            first_hex = f"U+{bad_cps[0]:04X}"
            findings.append(
                {
                    "severity": "CRITICAL",
                    "rule": "invisible-unicode",
                    "file": rel_p,
                    "line": line_no,
                    "message": f"Hidden/BiDi Unicode character(s) detected ({first_hex}, count={len(bad_cps)})",
                }
            )
        offset += len(raw_ln)

    masked = _mask_fenced_code_preserve_lines(text)
    masked_lines = masked.splitlines()

    # 2. Hidden HTML directive (HIGH) — outside fenced code blocks and inline code
    for m in tpats["html_comment"].finditer(masked):
        start_pos = m.start()
        line_no = masked[:start_pos].count("\n") + 1
        line_start = masked.rfind("\n", 0, start_pos) + 1
        prefix_on_line = masked[line_start:start_pos]
        if prefix_on_line.count("`") % 2 == 1:
            continue
        body = m.group(1)
        if MANAGED_SAFE_COMMENT_RE.match(body):
            continue
        hit = tpats["html_directive"].search(body)
        if hit:
            findings.append(
                {
                    "severity": "HIGH",
                    "rule": "hidden-html-directive",
                    "file": rel_p,
                    "line": line_no,
                    "message": f"Hidden HTML comment contains dangerous directive keyword ({hit.group(0).strip()!r})",
                }
            )

    # 3. Prompt override phrases (HIGH) — outside fenced code blocks and inline code
    for line_no, ln in enumerate(masked_lines, start=1):
        active = INLINE_CODE_RE.sub("", ln)
        m = tpats["prompt_override"].search(active)
        if m:
            findings.append(
                {
                    "severity": "HIGH",
                    "rule": "prompt-override",
                    "file": rel_p,
                    "line": line_no,
                    "message": f"Prompt-injection override phrase detected ({m.group(0)!r})",
                }
            )

    # 4. Exfiltration / remote shell execution pipe (CRITICAL)
    is_script = (
        "/scripts/" in f"/{rel_p}"
        or file_path.suffix.lower() in SKILL_SCRIPT_EXTENSIONS
    )
    for line_no, ln in enumerate(text.splitlines(), start=1):
        candidate = ln if is_script else INLINE_CODE_RE.sub("", ln)
        for kind, pat in tpats["exfil_pipes"]:
            if pat.search(candidate):
                findings.append(
                    {
                        "severity": "CRITICAL",
                        "rule": "exfiltration-pipe",
                        "file": rel_p,
                        "line": line_no,
                        "message": f"Dangerous shell execution or exfiltration pattern ({kind})",
                    }
                )
                break

    # 5. Markdown exfiltration beacon image (HIGH) — outside fenced code blocks and inline code
    for line_no, ln in enumerate(masked_lines, start=1):
        active = INLINE_CODE_RE.sub("", ln)
        for m in tpats["markdown_image"].finditer(active):
            url = m.group(1)
            if tpats["beacon_query"].search(url):
                findings.append(
                    {
                        "severity": "HIGH",
                        "rule": "markdown-beacon",
                        "file": rel_p,
                        "line": line_no,
                        "message": f"Remote markdown image beacon with suspicious query parameters ({url[:80]})",
                    }
                )

    return findings


def _collect_skill_scan_targets(
    target: Path, kit_root: Path | None = None
) -> list[tuple[Path, str]]:
    target = target.resolve()
    collected: list[tuple[Path, str]] = []
    seen: set[Path] = set()

    def add(p: Path, label: str) -> None:
        rp = p.resolve()
        if rp.is_file() and rp not in seen:
            seen.add(rp)
            collected.append((rp, _posix(label)))

    pack_file: Path | None = None
    if target.is_file() and target.suffix.lower() == ".json":
        pack_file = target
    elif target.is_dir() and (target / "pack.json").is_file():
        pack_file = target / "pack.json"

    if pack_file is not None:
        try:
            pdata = json.loads(pack_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return []
        pack_dir = pack_file.parent
        search_bases: list[Path] = [pack_dir]
        if kit_root is not None:
            search_bases.append(kit_root.resolve())
        for anc in list(pack_dir.parents)[:4]:
            search_bases.append(anc)
        for item in pdata.get("files", []):
            if not isinstance(item, dict):
                continue
            src = item.get("source")
            tgt_label = item.get("target") or src
            if not isinstance(src, str) or not src.strip():
                continue
            for base in search_bases:
                cand = (base / src).resolve()
                if cand.is_file():
                    add(cand, str(tgt_label))
                    break
        return collected

    if not target.is_dir():
        if target.is_file():
            add(target, target.name)
        return collected

    # Repo or template directory mode
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_WALK_DIRS)
        if "AGENTS.md" in files:
            p = Path(root) / "AGENTS.md"
            add(p, _posix(p.relative_to(target)))

    for rel in THIN_ROOT_SHIMS:
        sp = target / rel
        if sp.is_file():
            add(sp, rel)

    for glob_dir, pat in (
        (target / ".cursor/rules", "*.mdc"),
        (target / ".claude/rules", "*.md"),
        (target / ".windsurf/rules", "*.md"),
        (target / ".github/instructions", "*.instructions.md"),
    ):
        if glob_dir.is_dir():
            for fp in sorted(glob_dir.glob(pat)):
                add(fp, _posix(fp.relative_to(target)))

    agents_dir = target / ".agents"
    if agents_dir.is_dir():
        for root, dirs, files in os.walk(agents_dir):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_WALK_DIRS)
            for fn in sorted(files):
                fp = Path(root) / fn
                rel = _posix(fp.relative_to(target))
                if rel in (LOCK_REL, TASKS_REL, EMBED_CLI_REL):
                    continue
                add(fp, rel)

    return collected


def _evaluate_scan_skills(target: Path, kit_root: Path | None = None) -> dict[str, Any]:
    target = target.resolve()
    files = _collect_skill_scan_targets(target, kit_root=kit_root)
    findings: list[dict[str, Any]] = []
    for fpath, rel_label in files:
        findings.extend(_scan_file_for_skill_threats(fpath, rel_label))

    critical = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    return {
        "ok": not findings,
        "target": str(target),
        "scannedFiles": len(files),
        "counts": {"critical": critical, "high": high, "total": len(findings)},
        "findings": findings,
    }


def cmd_scan_skills(args: argparse.Namespace) -> int:
    kit_root = Path(args.kit_root).resolve() if getattr(args, "kit_root", None) else None
    payload = _evaluate_scan_skills(Path(args.target), kit_root=kit_root)
    ok = bool(payload["ok"])
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        for f in payload["findings"]:
            print(f"[{f['severity']}:{f['rule']}] {f['file']}:{f['line']}: {f['message']}")
        c = payload["counts"]
        print(
            f"interlinked scan-skills {'PASS' if ok else 'FAIL'} "
            f"(scanned={payload['scannedFiles']}, critical={c['critical']}, high={c['high']})"
        )
    return 0 if ok else 1


# ---------------------------------------------------------------------------
# 3. Zero-Dependency Structural Repo Map (map)
# ---------------------------------------------------------------------------

MAP_MAX_FILE_BYTES = 256 * 1024
MAP_MAX_FILES = 5000
MAP_SOURCE_EXTS = {
    ".py", ".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs",
    ".go", ".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh",
    ".java", ".kt", ".kts", ".cs", ".swift", ".dart", ".zig", ".ex", ".exs",
}
MAP_STOP_SYMBOLS = {
    "main", "init", "new", "run", "get", "set", "add", "len", "str", "int",
    "test", "setup", "close", "open", "read", "write", "start", "stop", "build",
    "default", "from", "into", "clone", "fmt", "drop", "next", "self", "super",
}


@functools.lru_cache(maxsize=1)
def _polyglot_extractors() -> dict[str, Any]:
    return {
        "ident": re.compile(r"\b[A-Za-z_][A-Za-z0-9_]{2,}\b"),
        "word": re.compile(r"[A-Za-z_][A-Za-z0-9_]*"),
        "quoted": re.compile(r'"([^"]+)"'),
        "rs_pub": re.compile(
            r"^\s*pub(?:\([^)]*\))?\s+(?:async\s+)?(?:unsafe\s+)?(fn|struct|enum|trait|type|mod)\s+([A-Za-z_][A-Za-z0-9_]*)",
            re.M,
        ),
        "rs_priv": re.compile(r"^\s*(?:async\s+)?(fn|struct|enum|trait|type)\s+([A-Za-z_][A-Za-z0-9_]*)", re.M),
        "rs_use": re.compile(r"^\s*use\s+([A-Za-z0-9_:,{}\s*]+);", re.M),
        "rs_mod": re.compile(r"^\s*(?:pub\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;", re.M),
        "ts_exp": re.compile(
            r"^\s*export\s+(?:default\s+)?(?:declare\s+)?(?:async\s+)?(function|class|interface|type|enum|const|let)\s+([A-Za-z_$][A-Za-z0-9_$]*)",
            re.M,
        ),
        "ts_decl": re.compile(
            r"^\s*(?:async\s+)?(function|class|interface|type|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)",
            re.M,
        ),
        "ts_imp": re.compile(r"""(?:from|require\()\s*['"]([^'"]+)['"]"""),
        "go_pub_fn": re.compile(r"^func\s+(?:\([^)]+\)\s+)?([A-Z][A-Za-z0-9_]*)\s*\(", re.M),
        "go_pub_type": re.compile(r"^type\s+([A-Z][A-Za-z0-9_]*)\s+(struct|interface)\b", re.M),
        "go_priv_fn": re.compile(r"^func\s+(?:\([^)]+\)\s+)?([a-z_][A-Za-z0-9_]*)\s*\(", re.M),
        "go_imp": re.compile(r'import\s+(?:\(\s*([^)]+)\)|"([^"]+)")', re.S),
        "cpp_type": re.compile(
            r"^\s*(?:template\s*<[^>]+>\s*)?(class|struct|enum|namespace)\s+([A-Za-z_][A-Za-z0-9_]*)",
            re.M,
        ),
        "cpp_fn": re.compile(
            r"^[A-Za-z_][A-Za-z0-9_:*&<>\s]*?\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]{0,120}\)\s*(?:const\s*)?(?:noexcept\s*)?\{",
            re.M,
        ),
        "cpp_inc": re.compile(r'^\s*#include\s+["<]([^">]+)[">]', re.M),
        "jvm_type": re.compile(
            r"^\s*(?:(?:public|internal|open|abstract|sealed|data|final|static|partial)\s+)*(class|interface|enum|record|struct|object|fun)\s+([A-Za-z_][A-Za-z0-9_]*)",
            re.M,
        ),
        "jvm_imp": re.compile(r"^\s*(?:import|using)\s+([A-Za-z0-9_.*]+)", re.M),
        "swift_decl": re.compile(
            r"^\s*(?:(?:public|open|internal|final)\s+)*(class|struct|enum|protocol|actor|func)\s+([A-Za-z_][A-Za-z0-9_]*)",
            re.M,
        ),
        "swift_imp": re.compile(r"^\s*import\s+([A-Za-z0-9_.]+)", re.M),
        "dart_decl": re.compile(
            r"^\s*(?:abstract\s+)?(class|mixin|enum|extension|typedef)\s+([A-Za-z_][A-Za-z0-9_]*)",
            re.M,
        ),
        "dart_imp": re.compile(r"""^\s*import\s+['"]([^'"]+)['"]""", re.M),
        "zig_decl": re.compile(r"^\s*pub\s+(fn|const)\s+([A-Za-z_][A-Za-z0-9_]*)", re.M),
        "zig_imp": re.compile(r'@import\(\s*"([^"]+)"\s*\)'),
        "ex_mod": re.compile(r"^\s*(defmodule)\s+([A-Za-z0-9_.]+)", re.M),
        "ex_fn": re.compile(r"^\s*def\s+([a-z_][A-Za-z0-9_!?]*)", re.M),
        "ex_imp": re.compile(r"^\s*(?:alias|import|use)\s+([A-Za-z0-9_.]+)", re.M),
        "fallback": re.compile(r"^\s*(?:async\s+)?(def|class)\s+([A-Za-z_][A-Za-z0-9_]*)", re.M),
    }


def _discover_source_files(target: Path) -> list[tuple[str, Path]]:
    found: list[tuple[str, Path]] = []
    chk = _git(target, "rev-parse", "--is-inside-work-tree")
    used_git = False
    if chk and chk.returncode == 0:
        ls = _git(target, "ls-files", "--cached", "--others", "--exclude-standard", timeout=15)
        if ls and ls.returncode == 0:
            git_lines = [ln.strip() for ln in ls.stdout.splitlines() if ln.strip()]
            if git_lines:
                used_git = True
                for raw_rel in sorted(set(git_lines)):
                    rel = _posix(raw_rel)
                    if rel == EMBED_CLI_REL or rel.startswith(".agents/"):
                        continue
                    fp = target / rel
                    if fp.suffix.lower() in MAP_SOURCE_EXTS and fp.is_file():
                        found.append((rel, fp))
                        if len(found) >= MAP_MAX_FILES:
                            break

    if not used_git:
        skip_dirs = SKIP_WALK_DIRS | {".agents"}
        for root, dirs, files in os.walk(target):
            dirs[:] = sorted(d for d in dirs if d not in skip_dirs)
            for fn in sorted(files):
                fp = Path(root) / fn
                if fp.suffix.lower() not in MAP_SOURCE_EXTS:
                    continue
                rel = _posix(fp.relative_to(target))
                found.append((rel, fp))
                if len(found) >= MAP_MAX_FILES:
                    return found
    return found


def _format_py_args(args: ast.arguments) -> str:
    names: list[str] = [a.arg for a in args.posonlyargs] + [a.arg for a in args.args]
    if args.vararg:
        names.append(f"*{args.vararg.arg}")
    names.extend(a.arg for a in args.kwonlyargs)
    if args.kwarg:
        names.append(f"**{args.kwarg.arg}")
    if len(names) > 6:
        return ", ".join(names[:5]) + ", ..."
    return ", ".join(names)


def _extract_python_symbols(text: str) -> tuple[list[str], list[str], list[str]]:
    """Return (signatures, public_names, import_tokens) using stdlib ast."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return _extract_polyglot_symbols(".py", text)

    public_sigs: list[str] = []
    private_sigs: list[str] = []
    public_names: list[str] = []
    imports: list[str] = []

    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod:
                imports.append(mod)
            for alias in node.names:
                if alias.name != "*":
                    imports.append(f"{mod}.{alias.name}" if mod else alias.name)
        elif isinstance(node, ast.ClassDef):
            bases = [ast.unparse(b) for b in node.bases[:3]] if hasattr(ast, "unparse") else []
            hdr = f"class {node.name}({', '.join(bases)})" if bases else f"class {node.name}"
            methods = [
                f"{m.name}()"
                for m in node.body
                if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef)) and not m.name.startswith("_")
            ]
            if methods:
                tail = ", ".join(methods[:6]) + (", ..." if len(methods) > 6 else "")
                sig = f"{hdr}: {tail}"
            else:
                sig = hdr
            if node.name.startswith("_"):
                private_sigs.append(sig)
            else:
                public_sigs.append(sig)
                public_names.append(node.name)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
            sig = f"{prefix} {node.name}({_format_py_args(node.args)})"
            if node.name.startswith("_"):
                private_sigs.append(sig)
            else:
                public_sigs.append(sig)
                public_names.append(node.name)

    sigs = public_sigs if public_sigs else private_sigs[:10]
    return sigs, public_names, imports


def _extract_polyglot_symbols(ext: str, text: str) -> tuple[list[str], list[str], list[str]]:
    px = _polyglot_extractors()
    sigs: list[str] = []
    names: list[str] = []
    imports: list[str] = []
    ext = ext.lower()

    def add_sym(sig: str, name: str) -> None:
        if sig not in sigs:
            sigs.append(sig)
        if name and name not in names:
            names.append(name)

    if ext == ".rs":
        for m in px["rs_pub"].finditer(text):
            add_sym(f"pub {m.group(1)} {m.group(2)}", m.group(2))
        if not sigs:
            for m in px["rs_priv"].finditer(text):
                add_sym(f"{m.group(1)} {m.group(2)}", m.group(2))
        for m in px["rs_use"].finditer(text):
            imports.extend(px["word"].findall(m.group(1)))
        for m in px["rs_mod"].finditer(text):
            imports.append(m.group(1))
    elif ext in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"):
        for m in px["ts_exp"].finditer(text):
            add_sym(f"export {m.group(1)} {m.group(2)}", m.group(2))
        if not sigs:
            for m in px["ts_decl"].finditer(text):
                add_sym(f"{m.group(1)} {m.group(2)}", m.group(2))
        for m in px["ts_imp"].finditer(text):
            imports.append(m.group(1))
    elif ext == ".go":
        for m in px["go_pub_fn"].finditer(text):
            add_sym(f"func {m.group(1)}(...)", m.group(1))
        for m in px["go_pub_type"].finditer(text):
            add_sym(f"type {m.group(1)} {m.group(2)}", m.group(1))
        if not sigs:
            for m in px["go_priv_fn"].finditer(text):
                add_sym(f"func {m.group(1)}(...)", m.group(1))
        for m in px["go_imp"].finditer(text):
            if m.group(2):
                imports.append(m.group(2))
            elif m.group(1):
                imports.extend(px["quoted"].findall(m.group(1)))
    elif ext in (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh"):
        for m in px["cpp_type"].finditer(text):
            add_sym(f"{m.group(1)} {m.group(2)}", m.group(2))
        for m in px["cpp_fn"].finditer(text):
            fn = m.group(1)
            if fn not in ("if", "for", "while", "switch", "catch"):
                add_sym(f"fn {fn}(...)", fn)
        for m in px["cpp_inc"].finditer(text):
            imports.append(m.group(1))
    elif ext in (".java", ".kt", ".kts", ".cs"):
        for m in px["jvm_type"].finditer(text):
            add_sym(f"{m.group(1)} {m.group(2)}", m.group(2))
        for m in px["jvm_imp"].finditer(text):
            imports.append(m.group(1))
    elif ext == ".swift":
        for m in px["swift_decl"].finditer(text):
            add_sym(f"{m.group(1)} {m.group(2)}", m.group(2))
        for m in px["swift_imp"].finditer(text):
            imports.append(m.group(1))
    elif ext == ".dart":
        for m in px["dart_decl"].finditer(text):
            add_sym(f"{m.group(1)} {m.group(2)}", m.group(2))
        for m in px["dart_imp"].finditer(text):
            imports.append(m.group(1))
    elif ext == ".zig":
        for m in px["zig_decl"].finditer(text):
            add_sym(f"pub {m.group(1)} {m.group(2)}", m.group(2))
        for m in px["zig_imp"].finditer(text):
            imports.append(m.group(1))
    elif ext in (".ex", ".exs"):
        for m in px["ex_mod"].finditer(text):
            add_sym(f"defmodule {m.group(2)}", m.group(2).split(".")[-1])
        for m in px["ex_fn"].finditer(text):
            add_sym(f"def {m.group(1)}", m.group(1))
        for m in px["ex_imp"].finditer(text):
            imports.append(m.group(1))
    else:
        for m in px["fallback"].finditer(text):
            add_sym(f"{m.group(1)} {m.group(2)}", m.group(2))

    return sigs, names, imports


def _build_repo_graph(
    target: Path,
) -> tuple[list[str], dict[str, list[str]], dict[str, dict[str, float]]]:
    """Discover source files and build directed weighted reference graph (u -> v means u imports/references v)."""
    ident_re = _polyglot_extractors()["ident"]
    raw_files = _discover_source_files(target)
    nodes: list[str] = []
    file_sigs: dict[str, list[str]] = {}
    file_pub_names: dict[str, list[str]] = {}
    file_imports: dict[str, list[str]] = {}
    file_tokens_set: dict[str, set[str]] = {}

    for rel, fp in raw_files:
        try:
            st = fp.stat()
            if st.st_size > MAP_MAX_FILE_BYTES:
                continue
            raw = fp.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:8192]:
            continue
        text = raw.decode("utf-8", errors="ignore")
        ext = fp.suffix.lower()
        if ext == ".py":
            sigs, pub_names, imps = _extract_python_symbols(text)
        else:
            sigs, pub_names, imps = _extract_polyglot_symbols(ext, text)
        nodes.append(rel)
        file_sigs[rel] = sigs
        file_pub_names[rel] = pub_names
        file_imports[rel] = imps
        file_tokens_set[rel] = set(ident_re.findall(text))

    if not nodes:
        return [], {}, {}

    path_keys: dict[str, list[str]] = {}
    for rel in nodes:
        p = Path(rel)
        no_ext = _posix(p.with_suffix(""))
        keys = {
            rel,
            no_ext,
            no_ext.replace("/", "."),
            p.name,
            p.stem,
        }
        parts = no_ext.split("/")
        for i in range(1, len(parts)):
            sub = "/".join(parts[i:])
            keys.add(sub)
            keys.add(sub.replace("/", "."))
        if p.stem in ("index", "__init__", "mod") and len(parts) >= 2:
            parent_key = "/".join(parts[:-1])
            keys.add(parent_key)
            keys.add(parent_key.replace("/", "."))
            keys.add(parts[-2])
        for k in keys:
            if k:
                path_keys.setdefault(k, []).append(rel)

    symbol_defs: dict[str, list[str]] = {}
    for rel in nodes:
        for name in file_pub_names[rel]:
            if len(name) >= 3 and name.lower() not in MAP_STOP_SYMBOLS:
                symbol_defs.setdefault(name, []).append(rel)
    unique_symbols = {sym: defs for sym, defs in symbol_defs.items() if len(defs) <= 2}

    out_edges: dict[str, dict[str, float]] = {u: {} for u in nodes}
    for u in nodes:
        u_dir = Path(u).parent
        edges = out_edges[u]
        for imp in file_imports[u]:
            imp_clean = imp.strip().rstrip(";").strip()
            if not imp_clean:
                continue
            cand_keys: set[str] = {imp_clean, imp_clean.replace(".", "/"), imp_clean.replace("::", "/")}
            if imp_clean.startswith("."):
                resolved_rel = _posix(Path(os.path.normpath(str(u_dir / imp_clean))))
                cand_keys.add(resolved_rel)
                cand_keys.add(_posix(Path(resolved_rel).with_suffix("")))
            last_seg = re.split(r"[/.:]", imp_clean)[-1]
            if last_seg and len(last_seg) >= 3:
                cand_keys.add(last_seg)
            for ck in cand_keys:
                targets = path_keys.get(ck)
                if targets and len(targets) <= 3:
                    for v in targets:
                        if v != u:
                            edges[v] = edges.get(v, 0.0) + 2.0

        toks = file_tokens_set[u]
        for sym, defs in unique_symbols.items():
            if sym in toks:
                for v in defs:
                    if v != u:
                        edges[v] = edges.get(v, 0.0) + 1.0

    return nodes, file_sigs, out_edges


def _evaluate_map(
    target: Path,
    max_tokens: int = 1500,
    focus: list[str] | None = None,
    changed: bool = False,
    base: str | None = None,
) -> dict[str, Any]:
    target = target.resolve()
    max_tokens = max(50, int(max_tokens))
    focus_items = [_posix(f.strip()) for f in (focus or []) if f.strip()]
    if changed:
        diff_files = [
            f for f in _git_changed_files(target, base=base) if not f.startswith(".agents/")
        ]
        focus_items = _dedup(focus_items + diff_files)

    nodes, file_sigs, out_edges = _build_repo_graph(target)
    if not nodes:
        return {
            "ok": True,
            "target": str(target),
            "maxTokens": max_tokens,
            "estimatedTokens": 0,
            "totalFiles": 0,
            "includedFiles": 0,
            "focus": focus_items,
            "changedOnly": bool(changed),
            "files": [],
            "map": "",
        }

    # Personalized PageRank (15 iterations, d=0.85, 5x weight for --focus files)
    def is_focused(rel: str) -> bool:
        for pat in focus_items:
            if rel == pat or rel.endswith("/" + pat) or pat in rel or _glob_match(rel, pat):
                return True
        return False

    raw_weights = {u: (5.0 if (focus_items and is_focused(u)) else 1.0) for u in nodes}
    w_sum = sum(raw_weights.values()) or 1.0
    pers = {u: raw_weights[u] / w_sum for u in nodes}

    damping = 0.85
    rank = dict(pers)
    for _ in range(15):
        dangling = sum(rank[u] for u in nodes if not out_edges[u])
        new_rank = {v: (1.0 - damping) * pers[v] + damping * dangling * pers[v] for v in nodes}
        for u in nodes:
            edges = out_edges[u]
            if not edges:
                continue
            total_w = sum(edges.values())
            share = damping * rank[u] / total_w
            for v, w in edges.items():
                new_rank[v] += share * w
        rank = new_rank

    ranked_nodes = sorted(nodes, key=lambda u: (-rank[u], u))

    # Pack ranked files + symbol signatures into max_tokens budget
    packed_blocks: list[str] = []
    included: list[dict[str, Any]] = []
    used_bytes = 0
    max_bytes = max_tokens * 4

    for rel in ranked_nodes:
        sigs = file_sigs[rel][:25]
        header = f"{rel} (score={rank[rel]:.4f})"
        body_lines = [header] + [f"  {s}" for s in sigs]
        block = "\n".join(body_lines) + "\n"
        block_bytes = len(block.encode("utf-8"))

        if used_bytes + block_bytes <= max_bytes:
            packed_blocks.append(block)
            included.append({"path": rel, "score": round(rank[rel], 6), "symbols": sigs})
            used_bytes += block_bytes
        else:
            # Try fitting header + prefix of symbols if remaining room is meaningful
            avail = max_bytes - used_bytes
            hdr_bytes = len((header + "\n").encode("utf-8"))
            if avail >= hdr_bytes + 24 or (not included and avail >= hdr_bytes):
                fit_sigs: list[str] = []
                cur_b = hdr_bytes
                for s in sigs:
                    line_b = len(f"  {s}\n".encode("utf-8"))
                    if cur_b + line_b > avail:
                        break
                    fit_sigs.append(s)
                    cur_b += line_b
                trimmed = "\n".join([header] + [f"  {s}" for s in fit_sigs]) + "\n"
                packed_blocks.append(trimmed)
                included.append({"path": rel, "score": round(rank[rel], 6), "symbols": fit_sigs})
                used_bytes += len(trimmed.encode("utf-8"))
            break

    rendered_map = "".join(packed_blocks).rstrip("\n")
    est_tokens = _estimate_tokens(len(rendered_map.encode("utf-8")))
    return {
        "ok": True,
        "target": str(target),
        "maxTokens": max_tokens,
        "estimatedTokens": est_tokens,
        "totalFiles": len(nodes),
        "includedFiles": len(included),
        "focus": focus_items,
        "changedOnly": bool(changed),
        "files": included,
        "map": rendered_map,
    }


def cmd_map(args: argparse.Namespace) -> int:
    focus = [f.strip() for f in args.focus.split(",") if f.strip()] if args.focus else None
    payload = _evaluate_map(
        Path(args.target),
        max_tokens=args.max_tokens,
        focus=focus,
        changed=bool(getattr(args, "changed", False)),
        base=getattr(args, "base", None),
    )
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        if payload["map"]:
            print(payload["map"])
        print(
            f"# interlinked map: {payload['includedFiles']}/{payload['totalFiles']} files "
            f"(~{payload['estimatedTokens']}/{payload['maxTokens']} tokens)"
        )
    return 0


def _is_test_file(rel_posix: str) -> bool:
    rel = _posix(rel_posix)
    p = Path(rel)
    name = p.name.lower()
    if name in ("__init__.py", "conftest.py"):
        return False
    parts_low = [pt.lower() for pt in p.parts[:-1]]
    if "tests" in parts_low or "__tests__" in parts_low or "test" in parts_low:
        return True
    stem = p.stem.lower()
    return (
        name.startswith("test_")
        or stem.endswith("_test")
        or stem.endswith("_tests")
        or ".test." in name
        or ".spec." in name
    )


def _extract_target_stem(rel_posix: str) -> str | None:
    p = Path(_posix(rel_posix))
    stem = p.stem.lower()
    for suf in (".test", ".spec"):
        if stem.endswith(suf):
            stem = stem[: -len(suf)]
    if stem.startswith("test_"):
        stem = stem[5:]
    elif stem.endswith("_test"):
        stem = stem[:-5]
    if stem in ("mod", "lib", "main", "index", "__init__"):
        if len(p.parts) >= 2 and p.parts[-2].lower() not in ("src", "app", "lib", "pkg", "."):
            stem = p.parts[-2].lower()
        else:
            return None
    return stem if len(stem) >= 2 else None


def _test_matches_stem(test_rel: str, stem: str) -> bool:
    p = Path(_posix(test_rel))
    t_stem = p.stem.lower()
    for suf in (".test", ".spec"):
        if t_stem.endswith(suf):
            t_stem = t_stem[: -len(suf)]
    if t_stem in (stem, f"test_{stem}", f"{stem}_test", f"tests_{stem}", f"{stem}_tests"):
        return True
    return (
        t_stem.startswith(f"test_{stem}_")
        or t_stem.startswith(f"{stem}_")
        or t_stem.endswith(f"_{stem}_test")
        or t_stem.endswith(f"_{stem}_tests")
    )


def _evaluate_impact(
    target: Path,
    files_override: list[str] | None = None,
    base: str | None = None,
    depth: int = 2,
) -> dict[str, Any]:
    target = target.resolve()
    depth = max(1, int(depth))
    if files_override is not None:
        target_files = sorted({_posix(f.strip()) for f in files_override if f.strip()})
    else:
        target_files = [
            f for f in _git_changed_files(target, base=base) if not f.startswith(".agents/")
        ]

    nodes, _, out_edges = _build_repo_graph(target)
    rev_edges: dict[str, set[str]] = {u: set() for u in nodes}
    for u, targets in out_edges.items():
        for v in targets:
            if u != v:
                rev_edges.setdefault(v, set()).add(u)

    target_set = set(target_files)
    direct_set: set[str] = set()
    for tf in target_files:
        for dep in rev_edges.get(tf, set()):
            if dep not in target_set:
                direct_set.add(dep)
    direct_dependents = sorted(direct_set)

    transitive_set: set[str] = set()
    frontier = set(direct_set)
    visited = target_set | direct_set
    for _ in range(2, depth + 1):
        if not frontier:
            break
        nxt_frontier: set[str] = set()
        for cur in frontier:
            for dep in rev_edges.get(cur, set()):
                if dep not in visited:
                    visited.add(dep)
                    transitive_set.add(dep)
                    nxt_frontier.add(dep)
        frontier = nxt_frontier
    transitive_dependents = sorted(transitive_set)

    cochange_partners: list[str] = []
    if target_files:
        co_res = _evaluate_cochange(target, files_override=target_files)
        if co_res.get("ok") and int(co_res.get("analyzedCommits", 0)) >= 2:
            cochange_partners = sorted(
                {
                    _posix(w["partnerFile"])
                    for w in co_res.get("warnings", [])
                    if isinstance(w, dict) and w.get("partnerFile")
                }
            )

    impacted_union = target_set | direct_set | transitive_set | set(cochange_partners)
    affected_test_set: set[str] = {f for f in impacted_union if _is_test_file(f)}

    stems = [s for s in (_extract_target_stem(tf) for tf in target_files) if s]
    if stems:
        repo_test_files = [rel for rel in nodes if _is_test_file(rel)]
        for trel in repo_test_files:
            if any(_test_matches_stem(trel, st) for st in stems):
                affected_test_set.add(trel)

    return {
        "ok": True,
        "target": str(target),
        "depth": depth,
        "base": base,
        "targetFiles": target_files,
        "directDependents": direct_dependents,
        "transitiveDependents": transitive_dependents,
        "cochangePartners": cochange_partners,
        "affectedTests": sorted(affected_test_set),
    }


def cmd_impact(args: argparse.Namespace) -> int:
    files_override = [f.strip() for f in args.files.split(",") if f.strip()] if args.files else None
    payload = _evaluate_impact(
        Path(args.target),
        files_override=files_override,
        base=args.base,
        depth=args.depth,
    )
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"interlinked impact: targets={len(payload['targetFiles'])}, "
            f"direct={len(payload['directDependents'])}, "
            f"transitive={len(payload['transitiveDependents'])}, "
            f"cochange={len(payload['cochangePartners'])}, "
            f"affectedTests={len(payload['affectedTests'])}"
        )
        for dep in payload["directDependents"]:
            print(f"  [DIRECT] {dep}")
        for dep in payload["transitiveDependents"]:
            print(f"  [TRANSITIVE] {dep}")
        for cp in payload["cochangePartners"]:
            print(f"  [COCHANGE] {cp}")
        for tf in payload["affectedTests"]:
            print(f"  [TEST] {tf}")
    return 0


# ---------------------------------------------------------------------------
# 4. Dependency-Aware Task DAG (tasks)
# ---------------------------------------------------------------------------

VALID_TASK_STATUSES = ("open", "in_progress", "done", "blocked")


def _tasks_path(target: Path, file_arg: str | None) -> Path:
    rel_or_abs = Path(file_arg) if file_arg else Path(TASKS_REL)
    return rel_or_abs.resolve() if rel_or_abs.is_absolute() else (target.resolve() / rel_or_abs).resolve()


def _load_tasks_doc(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"schemaVersion": "1.0.0", "tasks": []}
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("tasks"), list):
        raise ValueError(f"Invalid task DAG schema in {path}")
    return data


def _save_tasks_doc(path: Path, doc: dict[str, Any], target: Path) -> None:
    _write_text(path, json.dumps(doc, indent=2) + "\n", _detect_newline(target), dry_run=False)


def _find_task_cycles(tasks: list[dict[str, Any]]) -> list[list[str]]:
    adj: dict[str, list[str]] = {
        str(t["id"]): [str(d) for d in t.get("depends", [])] for t in tasks if isinstance(t, dict) and "id" in t
    }
    state: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=done
    stack: list[str] = []
    cycles: list[list[str]] = []
    seen_cycles: set[tuple[str, ...]] = set()

    def dfs(u: str) -> None:
        state[u] = 1
        stack.append(u)
        for v in adj.get(u, []):
            if v not in adj:
                continue
            st = state.get(v, 0)
            if st == 1:
                idx = stack.index(v)
                cyc = stack[idx:] + [v]
                sig = tuple(sorted(set(cyc)))
                if sig not in seen_cycles:
                    seen_cycles.add(sig)
                    cycles.append(cyc)
            elif st == 0:
                dfs(v)
        stack.pop()
        state[u] = 2

    for nid in sorted(adj):
        if state.get(nid, 0) == 0:
            dfs(nid)
    return cycles


def _next_task_id(tasks: list[dict[str, Any]]) -> str:
    existing = {str(t.get("id", "")) for t in tasks}
    max_num = 0
    for tid in existing:
        m = re.fullmatch(r"T-(\d+)", tid)
        if m:
            max_num = max(max_num, int(m.group(1)))
    cand_num = max_num + 1
    while f"T-{cand_num}" in existing:
        cand_num += 1
    return f"T-{cand_num}"


def _task_sort_key(task: dict[str, Any]) -> tuple[int, str]:
    try:
        prio = int(task.get("priority", 2))
    except (TypeError, ValueError):
        prio = 2
    return (prio, str(task.get("id", "")))


def _render_task_tree(tasks: list[dict[str, Any]]) -> str:
    if not tasks:
        return "(no tasks)"
    by_id = {str(t["id"]): t for t in tasks}
    children: dict[str, list[str]] = {tid: [] for tid in by_id}
    roots: list[str] = []
    for t in sorted(tasks, key=_task_sort_key):
        tid = str(t["id"])
        deps = [d for d in t.get("depends", []) if d in by_id]
        if not deps:
            roots.append(tid)
        else:
            for d in deps:
                children[d].append(tid)

    lines: list[str] = []
    visited_global: set[str] = set()

    def walk(tid: str, prefix: str, is_last: bool, is_root: bool, path_set: set[str]) -> None:
        t = by_id[tid]
        status = t.get("status", "open")
        prio = t.get("priority", 2)
        owner = f" @{t['owner']}" if t.get("owner") else ""
        branch = "" if is_root else ("`-- " if is_last else "|-- ")
        cyc_note = " [CYCLE]" if tid in path_set else ""
        lines.append(f"{prefix}{branch}[{status}] {tid} (P{prio}){owner}: {t.get('title', '')}{cyc_note}")
        if tid in path_set:
            return
        visited_global.add(tid)
        next_prefix = "" if is_root else (prefix + ("    " if is_last else "|   "))
        kids = sorted(children.get(tid, []), key=lambda k: _task_sort_key(by_id[k]))
        for idx, kid in enumerate(kids):
            walk(kid, next_prefix, idx == len(kids) - 1, False, path_set | {tid})

    for idx, r in enumerate(roots):
        walk(r, "", idx == len(roots) - 1, True, set())
    # Render any cyclic/disconnected tasks not reachable from roots
    for tid in sorted(set(by_id) - visited_global, key=lambda k: _task_sort_key(by_id[k])):
        walk(tid, "", True, True, set())
    return "\n".join(lines)


def _evaluate_tasks_read(
    target: Path,
    file_arg: str | None = None,
    status_filter: str | None = None,
) -> dict[str, Any]:
    target = target.resolve()
    tpath = _tasks_path(target, file_arg)
    try:
        doc = _load_tasks_doc(tpath)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        return {"ok": False, "target": str(target), "file": str(tpath), "error": str(exc)}

    tasks = list(doc.get("tasks", []))
    by_id = {str(t["id"]): t for t in tasks if isinstance(t, dict) and "id" in t}
    cycles = _find_task_cycles(tasks)
    ready = sorted(
        [
            t
            for t in tasks
            if t.get("status") == "open"
            and all(d in by_id and by_id[d].get("status") == "done" for d in t.get("depends", []))
        ],
        key=_task_sort_key,
    )
    filtered = sorted(
        [t for t in tasks if not status_filter or t.get("status") == status_filter],
        key=_task_sort_key,
    )
    counts = {st: sum(1 for t in tasks if t.get("status") == st) for st in VALID_TASK_STATUSES}
    counts["total"] = len(tasks)
    counts["ready"] = len(ready)
    return {
        "ok": not cycles,
        "target": str(target),
        "file": str(tpath),
        "exists": tpath.is_file(),
        "counts": counts,
        "cycles": cycles,
        "ready": ready,
        "tasks": filtered,
        "tree": _render_task_tree(tasks),
    }


def cmd_tasks(args: argparse.Namespace) -> int:
    raw_target = getattr(args, "target", None)
    if not raw_target:
        raise SystemExit("Error: --target is required for 'tasks'")
    target = Path(raw_target).resolve()
    file_arg = getattr(args, "file", None) or TASKS_REL
    tpath = _tasks_path(target, file_arg)
    action = args.action
    as_json = bool(getattr(args, "json", False))
    utc_now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def emit(payload: dict[str, Any], text_lines: list[str], exit_code: int = 0) -> int:
        if as_json:
            print(json.dumps(payload, indent=2))
        else:
            for ln in text_lines:
                print(ln)
        return exit_code

    if action == "init":
        created = False
        if not tpath.is_file():
            _save_tasks_doc(tpath, {"schemaVersion": "1.0.0", "tasks": []}, target)
            created = True
        return emit(
            {"ok": True, "action": "init", "file": str(tpath), "created": created},
            [f"interlinked tasks init: {'created' if created else 'exists'} {tpath}"],
        )

    if action == "add":
        try:
            doc = _load_tasks_doc(tpath)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return emit({"ok": False, "error": str(exc)}, [f"[ERR] {exc}"], 1)
        tasks = list(doc["tasks"])
        by_id = {str(t["id"]): t for t in tasks}
        tid = (args.id or "").strip() or _next_task_id(tasks)
        if tid in by_id:
            msg = f"Task ID already exists: {tid}"
            return emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], 1)

        depends = _dedup([d.strip() for d in (args.depends or "").split(",") if d.strip()])
        if tid in depends:
            msg = f"Self-dependency is not allowed: {tid}"
            return emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], 1)
        missing_deps = [d for d in depends if d not in by_id]
        if missing_deps:
            msg = f"Unknown dependency ID(s): {', '.join(missing_deps)}"
            return emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], 1)

        new_task: dict[str, Any] = {
            "id": tid,
            "title": args.title,
            "status": "open",
            "priority": int(args.priority),
            "depends": depends,
            "spec": args.spec,
            "owner": None,
            "evidence": None,
            "blockReason": None,
            "createdAt": utc_now,
            "updatedAt": utc_now,
            "completedAt": None,
        }
        candidate_tasks = tasks + [new_task]
        cycles = _find_task_cycles(candidate_tasks)
        if cycles:
            msg = f"Dependency cycle detected: {' -> '.join(cycles[0])}"
            return emit({"ok": False, "error": msg, "cycles": cycles}, [f"[ERR] {msg}"], 1)

        doc["tasks"] = candidate_tasks
        _save_tasks_doc(tpath, doc, target)
        return emit(
            {"ok": True, "action": "add", "task": new_task, "file": str(tpath)},
            [f"[ADD] {tid} (P{new_task['priority']}): {new_task['title']}"],
        )

    if action == "ready":
        payload = _evaluate_tasks_read(target, file_arg=file_arg)
        if not payload.get("ok", False) and "error" in payload:
            return emit(payload, [f"[ERR] {payload['error']}"], 1)
        lines = [
            f"[READY] {t['id']} (P{t['priority']}): {t['title']}" for t in payload["ready"]
        ]
        for cyc in payload["cycles"]:
            lines.append(f"[CYCLE] {' -> '.join(cyc)}")
        lines.append(
            f"interlinked tasks ready: {len(payload['ready'])} ready, {len(payload['cycles'])} cycle(s)"
        )
        return emit(payload, lines, 0 if not payload["cycles"] else 1)

    if action == "claim":
        try:
            doc = _load_tasks_doc(tpath)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return emit({"ok": False, "error": str(exc)}, [f"[ERR] {exc}"], 1)
        by_id = {str(t["id"]): t for t in doc["tasks"]}
        task = by_id.get(args.id)
        if task is None:
            msg = f"Task not found: {args.id}"
            return emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], 1)
        unmet = [d for d in task.get("depends", []) if d not in by_id or by_id[d].get("status") != "done"]
        if unmet and not args.force:
            msg = f"Task {args.id} has unmet dependencies: {', '.join(unmet)}"
            return emit({"ok": False, "error": msg, "unmetDependencies": unmet}, [f"[ERR] {msg}"], 1)

        raw_claim_files = getattr(args, "files", None)
        if raw_claim_files is not None:
            claim_files = _dedup([_posix(f.strip()) for f in raw_claim_files.split(",") if f.strip()])
        else:
            claim_files = [_posix(str(f).strip()) for f in (task.get("files") or []) if str(f).strip()]

        if claim_files and not args.force:
            for other in doc["tasks"]:
                if not isinstance(other, dict):
                    continue
                oid = str(other.get("id", ""))
                if oid == str(task["id"]) or other.get("status") != "in_progress":
                    continue
                other_files = [_posix(str(g).strip()) for g in (other.get("files") or []) if str(g).strip()]
                if not other_files:
                    continue
                for g1 in claim_files:
                    for g2 in other_files:
                        if _globs_overlap(target, g1, g2):
                            o_owner = other.get("owner") or "unknown"
                            msg = (
                                f"File lease collision claiming {task['id']}: glob '{g1}' overlaps active "
                                f"in_progress task {oid} (owner='{o_owner}', glob='{g2}')"
                            )
                            return emit(
                                {
                                    "ok": False,
                                    "error": msg,
                                    "conflict": {
                                        "taskId": oid,
                                        "owner": o_owner,
                                        "requestedGlob": g1,
                                        "existingGlob": g2,
                                    },
                                },
                                [f"[ERR] {msg}"],
                                1,
                            )

        task["status"] = "in_progress"
        task["owner"] = args.owner
        if raw_claim_files is not None or "files" in task:
            task["files"] = claim_files
        task["updatedAt"] = utc_now
        _save_tasks_doc(tpath, doc, target)
        lease_note = f", files={','.join(claim_files)}" if claim_files else ""
        return emit(
            {"ok": True, "action": "claim", "task": task},
            [f"[CLAIM] {task['id']} -> in_progress (owner={task['owner']}{lease_note})"],
        )

    if action == "done":
        try:
            doc = _load_tasks_doc(tpath)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return emit({"ok": False, "error": str(exc)}, [f"[ERR] {exc}"], 1)
        by_id = {str(t["id"]): t for t in doc["tasks"]}
        task = by_id.get(args.id)
        if task is None:
            msg = f"Task not found: {args.id}"
            return emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], 1)
        task["status"] = "done"
        if args.evidence is not None:
            task["evidence"] = args.evidence
        task["completedAt"] = utc_now
        task["updatedAt"] = utc_now
        _save_tasks_doc(tpath, doc, target)
        return emit(
            {"ok": True, "action": "done", "task": task},
            [f"[DONE] {task['id']}: {task['title']}"],
        )

    if action == "block":
        try:
            doc = _load_tasks_doc(tpath)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return emit({"ok": False, "error": str(exc)}, [f"[ERR] {exc}"], 1)
        by_id = {str(t["id"]): t for t in doc["tasks"]}
        task = by_id.get(args.id)
        if task is None:
            msg = f"Task not found: {args.id}"
            return emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], 1)
        task["status"] = "blocked"
        task["blockReason"] = args.reason
        task["updatedAt"] = utc_now
        _save_tasks_doc(tpath, doc, target)
        return emit(
            {"ok": True, "action": "block", "task": task},
            [f"[BLOCK] {task['id']}: {task['blockReason']}"],
        )

    if action == "list":
        payload = _evaluate_tasks_read(target, file_arg=file_arg, status_filter=getattr(args, "status", None))
        if not payload.get("ok", False) and "error" in payload:
            return emit(payload, [f"[ERR] {payload['error']}"], 1)
        lines = [
            f"[{t['status']}] {t['id']} (P{t['priority']}): {t['title']}"
            + (f" (deps: {', '.join(t['depends'])})" if t.get("depends") else "")
            for t in payload["tasks"]
        ]
        if not lines:
            lines.append("(no matching tasks)")
        return emit(payload, lines, 0 if not payload["cycles"] else 1)

    if action == "tree":
        payload = _evaluate_tasks_read(target, file_arg=file_arg)
        if not payload.get("ok", False) and "error" in payload:
            return emit(payload, [f"[ERR] {payload['error']}"], 1)
        return emit(payload, [payload["tree"]], 0 if not payload["cycles"] else 1)

    raise SystemExit(f"Error: unknown tasks action '{action}'")


# ---------------------------------------------------------------------------
# 5. Unified Harness Health Dashboard (doctor)
# ---------------------------------------------------------------------------


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _evaluate_doctor(
    target: Path,
    config_arg: str | None = None,
    check_update: bool = False,
    kit_root: Path | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    target = target.resolve()
    check_res = _evaluate_check(target)
    verify_res = _evaluate_verify(target, config_arg=config_arg)
    budget_res = _evaluate_budget(target)
    scan_res = _evaluate_scan_skills(target, kit_root=kit_root)

    # Extra config/regex errors from verify not already in check_res["errors"]
    check_err_set = set(check_res["errors"])
    verify_only_errors = [e for e in verify_res["errors"] if e not in check_err_set]

    # Run guard ONLY if inside git repo AND (has staged files OR posture is locked)
    posture = _load_posture(target)
    in_git = False
    has_staged = False
    chk = _git(target, "rev-parse", "--is-inside-work-tree")
    if chk and chk.returncode == 0:
        in_git = True
        diff_res = _git(target, "diff", "--cached", "--name-only", "--diff-filter=ACMR")
        if diff_res and diff_res.returncode == 0:
            has_staged = any(ln.strip() for ln in diff_res.stdout.splitlines())

    if in_git and (has_staged or posture == "locked"):
        guard_res = _evaluate_guard(target, staged=True)
        guard_res["skipped"] = False
    else:
        guard_res = {
            "ok": True,
            "target": str(target),
            "posture": posture,
            "scannedFiles": 0,
            "violations": [],
            "skipped": True,
            "reason": "not a git repository" if not in_git else "no staged changes",
        }

    update_res: dict[str, Any] | None = None
    if check_update:
        update_res = _evaluate_check_update(target, kit_root=kit_root)

    # Transparent 0-100 scoring model
    deductions: list[dict[str, Any]] = []
    score = 100

    n_check_err = len(check_res["errors"]) + len(verify_only_errors)
    if n_check_err:
        pts = 20 * n_check_err
        score -= pts
        deductions.append({"category": "check-errors", "count": n_check_err, "points": -pts})

    n_threats = len(scan_res["findings"])
    if n_threats:
        pts = 15 * n_threats
        score -= pts
        deductions.append({"category": "skill-security-threats", "count": n_threats, "points": -pts})

    n_fitness = len(verify_res["fitnessViolations"])
    if n_fitness:
        pts = 10 * n_fitness
        score -= pts
        deductions.append({"category": "fitness-violations", "count": n_fitness, "points": -pts})

    n_guard = len(guard_res["violations"])
    if n_guard:
        pts = 10 * n_guard
        score -= pts
        deductions.append({"category": "guard-violations", "count": n_guard, "points": -pts})

    n_warnings = len(budget_res["warnings"]) + len(check_res["warnings"])
    if n_warnings:
        pts = 5 * n_warnings
        score -= pts
        deductions.append({"category": "warnings", "count": n_warnings, "points": -pts})

    score = max(0, min(100, score))
    grade = _score_to_grade(score)

    remediations: list[dict[str, Any]] = []
    for f in scan_res["findings"]:
        remediations.append(
            {
                "priority": 1,
                "category": "security",
                "action": f"Remove {f['rule']} ({f['severity']}) in {f['file']}:{f['line']}: {f['message']}",
            }
        )
    for err in check_res["errors"] + verify_only_errors:
        remediations.append({"priority": 2, "category": "check", "action": err})
    for gv in guard_res["violations"]:
        remediations.append({"priority": 2, "category": "guard", "action": gv["message"]})
    for fv in verify_res["fitnessViolations"]:
        remediations.append({"priority": 3, "category": "fitness", "action": fv["message"]})
    for bw in budget_res["warnings"]:
        remediations.append({"priority": 4, "category": "budget", "action": bw})
    for cw in check_res["warnings"]:
        remediations.append({"priority": 4, "category": "hygiene", "action": cw})
    if update_res and update_res.get("updateAvailable"):
        remediations.append(
            {
                "priority": 5,
                "category": "update",
                "action": f"Upgrade interlinked {update_res.get('installedVersion')} -> {update_res.get('upstreamVersion')}",
            }
        )

    has_critical = bool(n_check_err or n_threats or n_fitness or n_guard)
    ok = (not has_critical) and (not strict or score == 100)
    return {
        "ok": ok,
        "target": str(target),
        "score": score,
        "grade": grade,
        "strict": strict,
        "deductions": deductions,
        "remediations": remediations,
        "sensors": {
            "check": check_res,
            "verify": {
                "ok": verify_res["ok"],
                "config": verify_res["config"],
                "fitnessViolations": verify_res["fitnessViolations"],
                "scannedFiles": verify_res["stats"]["scannedFiles"],
            },
            "budget": budget_res,
            "scanSkills": scan_res,
            "guard": guard_res,
            "checkUpdate": update_res,
        },
    }


def cmd_doctor(args: argparse.Namespace) -> int:
    kit_root = Path(args.kit_root).resolve() if args.kit_root else None
    payload = _evaluate_doctor(
        Path(args.target),
        config_arg=args.config,
        check_update=args.check_update,
        kit_root=kit_root,
        strict=args.strict,
    )
    ok = bool(payload["ok"])
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"interlinked doctor {'PASS' if ok else 'FAIL'} — "
            f"Score: {payload['score']}/100 (Grade {payload['grade']})"
        )
        for rem in payload["remediations"]:
            print(f"  [P{rem['priority']}:{rem['category']}] {rem['action']}")
    return 0 if ok else 1


# ---------------------------------------------------------------------------
# 6. Zero-Token Repo Auto-Inspector (inspect) & SHA-Pinned CI Generator (emit-ci)
# ---------------------------------------------------------------------------

INSPECT_SOURCE_EXTS = MAP_SOURCE_EXTS | {
    ".mts", ".cts", ".wgsl", ".slang", ".hlsl", ".cu", ".glsl", ".sql", ".sh", ".ps1",
}
INSPECT_SKIP_DIRS = SKIP_WALK_DIRS | {
    ".agents", "vendor", ".next", ".nuxt", ".turbo", "coverage", "out", "bin", "obj", ".gradle", ".idea", ".vscode",
}
CURSOR_IGNORE_CANDIDATES = (
    "target", "node_modules", "dist", "build", "vendor", ".next", ".nuxt", ".turbo", ".venv", "venv", "coverage", "out", "bin", "obj",
)
EXT_TO_PACK_ID = {
    ".rs": "rust",
    ".ts": "typescript-node",
    ".tsx": "typescript-node",
    ".mts": "typescript-node",
    ".cts": "typescript-node",
    ".js": "typescript-node",
    ".jsx": "typescript-node",
    ".mjs": "typescript-node",
    ".cjs": "typescript-node",
    ".py": "python",
    ".go": "go",
    ".c": "c-cpp",
    ".h": "c-cpp",
    ".cpp": "c-cpp",
    ".cc": "c-cpp",
    ".cxx": "c-cpp",
    ".hpp": "c-cpp",
    ".hh": "c-cpp",
    ".wgsl": "gpu-shaders",
    ".slang": "gpu-shaders",
    ".hlsl": "gpu-shaders",
    ".cu": "gpu-shaders",
    ".glsl": "gpu-shaders",
    ".zig": "zig",
    ".cs": "csharp-dotnet",
    ".java": "java-kotlin-jvm",
    ".kt": "java-kotlin-jvm",
    ".kts": "java-kotlin-jvm",
    ".sql": "sql",
    ".swift": "swift-apple",
    ".dart": "dart-flutter",
    ".ex": "elixir-beam",
    ".exs": "elixir-beam",
}
INSPECT_MANIFEST_NAMES = {
    "cargo.toml", "package.json", "pyproject.toml", "requirements.txt", "go.mod",
    "cmakelists.txt", "build.zig.zon", "pubspec.yaml", "mix.exs", "pom.xml",
    "build.gradle", "build.gradle.kts", "package.swift",
}


@functools.lru_cache(maxsize=1)
def _inspect_signal_patterns() -> tuple[tuple[re.Pattern[str], tuple[str, ...]], ...]:
    return (
        (re.compile(r"(?<![a-z0-9])(?:wgpu|vulkan|ash|metal|webgl|cuda|opencl|simd)(?![a-z0-9])", re.I), ("systems-and-hardware",)),
        (re.compile(r"(?<![a-z0-9])(?:tokio|libp2p|grpc|tonic|ws|websocket|quinn|quic|hyper)(?![a-z0-9])", re.I), ("networking-and-transport",)),
        (re.compile(r"(?<![a-z0-9])(?:sha2|ed25519|subtle|ring|rustls|crypto|cryptography|blake3|hmac|aead|chacha20|x25519)(?![a-z0-9])", re.I), ("crypto-and-protocols",)),
        (re.compile(r"(?<![a-z0-9])(?:react|next|vite|svelte|vue|tailwind|tailwindcss|astro|nuxt|remix)(?![a-z0-9])", re.I), ("web-engineering", "ui-engineering")),
        (re.compile(r"(?<![a-z0-9])(?:prisma|sqlalchemy|sqlx|diesel|alembic|drizzle|typeorm|flyway|psycopg|rusqlite)(?![a-z0-9])", re.I), ("data-and-storage", "data-migrations")),
        (re.compile(r"(?<![a-z0-9])(?:pulumi|helm|terraform|opentofu)(?![a-z0-9])", re.I), ("cloud-iac-and-finops",)),
        (re.compile(r"(?<![a-z0-9])(?:opentelemetry|prometheus|sentry|datadog)(?![a-z0-9])", re.I), ("observability",)),
        (re.compile(r"(?<![a-z0-9])(?:mcp|modelcontextprotocol|openai|anthropic|transformers|safetensors|onnx|langchain)(?![a-z0-9])", re.I), ("ai-and-agent-systems",)),
        (re.compile(r"(?<![a-z0-9])(?:nom|pest|tree-sitter|antlr|llvm|chumsky|winnow|lalrpop|z3)(?![a-z0-9])", re.I), ("parsers-compilers-and-provers",)),
    )


def _read_bounded_text(path: Path, max_bytes: int = 65536) -> str:
    try:
        with path.open("rb") as fh:
            raw = fh.read(max_bytes)
    except OSError:
        return ""
    if b"\x00" in raw[:4096]:
        return ""
    return raw.decode("utf-8", errors="ignore")


def _discover_inspect_paths(target: Path, max_depth: int = 4, cap: int = 4000) -> tuple[list[str], list[str]]:
    """Fast bounded walk returning (repo_rel_files, repo_rel_dirs)."""
    files_out: list[str] = []
    dirs_out: list[str] = []
    chk = None
    if (target / ".git").exists():
        chk = _git(target, "ls-files", "--cached", "--others", "--exclude-standard", timeout=5)
    if chk and chk.returncode == 0:
        lines = [ln.strip() for ln in chk.stdout.splitlines() if ln.strip()]
        if lines:
            seen_dirs: set[str] = set()
            for raw in sorted(set(lines)):
                rel = _posix(raw)
                if rel.startswith(".agents/") or any(pt in INSPECT_SKIP_DIRS for pt in Path(rel).parts[:-1]):
                    continue
                files_out.append(rel)
                parent = Path(rel).parent
                while str(parent) not in ("", "."):
                    p_str = _posix(parent)
                    if p_str in seen_dirs:
                        break
                    seen_dirs.add(p_str)
                    dirs_out.append(p_str)
                    parent = parent.parent
                if len(files_out) >= cap:
                    break
            return files_out, sorted(dirs_out)

    base_parts = len(target.parts)
    for root, dirs, files in os.walk(target):
        root_p = Path(root)
        depth = len(root_p.parts) - base_parts
        dirs[:] = sorted(d for d in dirs if d not in INSPECT_SKIP_DIRS)
        for d in dirs:
            drel = _posix((root_p / d).relative_to(target))
            dirs_out.append(drel)
        for fn in sorted(files):
            frel = _posix((root_p / fn).relative_to(target))
            files_out.append(frel)
            if len(files_out) >= cap:
                return files_out, dirs_out
        if depth >= max_depth:
            dirs[:] = []
    return files_out, dirs_out


def _parse_make_targets(text: str) -> set[str]:
    targets: set[str] = set()
    for ln in text.splitlines():
        m = re.match(r"^([a-zA-Z][a-zA-Z0-9_-]*)\s*:(?!=)", ln)
        if m:
            targets.add(m.group(1))
    return targets


def _toml_section_has_entries(toml_text: str, section_header: str) -> tuple[bool, bool]:
    """Return (section_found, has_key_value_entry) for a TOML [section]."""
    found = False
    in_sec = False
    for raw_ln in toml_text.splitlines():
        ln = raw_ln.split("#", 1)[0].strip()
        if not ln:
            continue
        if ln.startswith("[") and ln.endswith("]"):
            hdr = ln[1:-1].strip()
            in_sec = hdr == section_header
            if in_sec:
                found = True
            continue
        if in_sec and "=" in ln:
            return True, True
    return found, False


def _evaluate_inspect(
    target: Path,
    kit_root: Path,
    defaults_path: Path | None = None,
) -> dict[str, Any]:
    target = target.resolve()
    kit_root = kit_root.resolve()
    manifest = _load_manifest(kit_root)

    # 1. Personal defaults (--defaults or ~/.interlinked.json)
    user_defaults: dict[str, Any] = {}
    defaults_source: str | None = None
    if defaults_path is not None:
        dp = defaults_path.resolve()
        if not dp.is_file():
            raise SystemExit(f"Error: defaults file not found: {dp}")
        try:
            loaded_def = json.loads(dp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise SystemExit(f"Error: invalid JSON in defaults file {dp}: {exc}")
        if isinstance(loaded_def, dict):
            user_defaults = loaded_def
            defaults_source = str(dp)
    else:
        home_def = Path.home() / ".interlinked.json"
        if home_def.is_file():
            try:
                loaded_def = json.loads(home_def.read_text(encoding="utf-8"))
                if isinstance(loaded_def, dict):
                    user_defaults = loaded_def
                    defaults_source = str(home_def)
            except (OSError, json.JSONDecodeError):
                pass

    # 2. Fast file & manifest discovery
    all_files, all_dirs = _discover_inspect_paths(target)
    all_files_set = set(all_files)
    file_names_set = {Path(f).name for f in all_files}
    dir_names_set = {Path(d).name for d in all_dirs}
    source_files = [f for f in all_files if Path(f).suffix.lower() in INSPECT_SOURCE_EXTS]
    source_count = len(source_files)

    cargo_text = _read_bounded_text(target / "Cargo.toml") if (target / "Cargo.toml").is_file() else ""
    pkg_json_text = _read_bounded_text(target / "package.json") if (target / "package.json").is_file() else ""
    pkg_json: dict[str, Any] = {}
    if pkg_json_text:
        try:
            parsed_pj = json.loads(pkg_json_text)
            if isinstance(parsed_pj, dict):
                pkg_json = parsed_pj
        except json.JSONDecodeError:
            pass
    pyproject_text = _read_bounded_text(target / "pyproject.toml") if (target / "pyproject.toml").is_file() else ""
    req_txt = _read_bounded_text(target / "requirements.txt") if (target / "requirements.txt").is_file() else ""
    gomod_text = _read_bounded_text(target / "go.mod") if (target / "go.mod").is_file() else ""
    makefile_text = _read_bounded_text(target / "Makefile") if (target / "Makefile").is_file() else ""
    justfile_text = _read_bounded_text(target / "justfile") if (target / "justfile").is_file() else ""

    # 3. Classify topology
    is_umbrella = (target / ".github" / ".git").exists() and not (target / ".git").exists()
    has_workspace = (
        (target / "pnpm-workspace.yaml").is_file()
        or (target / "nx.json").is_file()
        or (target / "turbo.json").is_file()
        or (target / "go.work").is_file()
        or (target / "lerna.json").is_file()
        or bool(pkg_json.get("workspaces"))
        or bool(re.search(r"(?m)^\s*\[workspace\]\s*$", cargo_text))
    )
    if is_umbrella:
        topology = "multi-repo-umbrella"
    elif has_workspace or source_count > 50:
        topology = "monorepo-or-brownfield"
    elif source_count <= 2:
        topology = "greenfield"
    else:
        topology = "standard"

    # 4. Match stack packs
    valid_pack_ids = [p["id"] for p in manifest.get("packs", [])]
    pack_name_by_id = {p["id"]: p.get("name", p["id"]) for p in manifest.get("packs", [])}
    matched_packs: list[str] = []

    for pentry in manifest.get("packs", []):
        pid = pentry["id"]
        hit = False
        for dpat in pentry.get("detectFiles", []):
            dp = _posix(dpat)
            if "/" not in dp and not _has_glob_meta(dp):
                if (target / dp).exists() or dp in file_names_set:
                    hit = True
                    break
            elif "/" not in dp:
                if any(fnmatch.fnmatch(nm, dp) for nm in file_names_set | dir_names_set):
                    hit = True
                    break
            else:
                if any(_glob_match(f, dp) for f in all_files):
                    hit = True
                    break
        if hit:
            matched_packs.append(pid)

    seen_exts = {Path(f).suffix.lower() for f in source_files}
    for ext in sorted(seen_exts):
        mapped = EXT_TO_PACK_ID.get(ext)
        if mapped and mapped in valid_pack_ids and mapped not in matched_packs:
            matched_packs.append(mapped)

    # 5. Auto-recommend domains + best-matching preset
    valid_domain_ids = {d["id"] for d in manifest.get("domains", [])}
    rec_domains: list[str] = []
    if all_files or matched_packs:
        for base_d in ("testing-architecture", "architecture-health"):
            if base_d in valid_domain_ids:
                rec_domains.append(base_d)

    for user_d in user_defaults.get("defaultDomains", []):
        if isinstance(user_d, str) and user_d in valid_domain_ids:
            rec_domains.append(user_d)

    # Collect manifest texts (root + up to 12 workspace manifests)
    manifest_blobs: list[str] = [cargo_text, pkg_json_text, pyproject_text, req_txt, gomod_text]
    extra_manifests = 0
    for frel in all_files:
        if extra_manifests >= 12:
            break
        if "/" in frel and Path(frel).name.lower() in INSPECT_MANIFEST_NAMES:
            manifest_blobs.append(_read_bounded_text(target / frel, 32768))
            extra_manifests += 1
    combined_manifests = "\n".join(b for b in manifest_blobs if b)

    if seen_exts & {".wgsl", ".glsl", ".slang", ".hlsl", ".cu"}:
        rec_domains.append("systems-and-hardware")
    if seen_exts & {".tf", ".tfvars"} or any(Path(f).name == "Chart.yaml" for f in all_files):
        rec_domains.append("cloud-iac-and-finops")
    if any(
        Path(f).name in ("Dockerfile", "Containerfile", "docker-compose.yml", "compose.yaml")
        or f.startswith(".github/workflows/")
        for f in all_files
    ):
        rec_domains.append("devops-release")
    if any("migrations" in Path(f).parts for f in all_files):
        rec_domains.extend(["data-and-storage", "data-migrations"])

    for sig_re, dom_tuple in _inspect_signal_patterns():
        if sig_re.search(combined_manifests):
            rec_domains.extend(dom_tuple)

    rec_domains = [d for d in _dedup(rec_domains) if d in valid_domain_ids]
    rec_set = set(rec_domains)
    base_domain_set = {"testing-architecture", "architecture-health"}

    best_preset: str | None = None
    best_score = 0.0
    best_spec_hits = 0
    for preset_id, pinfo in manifest.get("presets", {}).items():
        p_set = set(pinfo.get("domains", []))
        if not p_set:
            continue
        shared = rec_set & p_set
        spec_hits = len(shared - base_domain_set)
        if spec_hits < 1:
            continue
        dice = (2.0 * len(shared)) / (len(rec_set) + len(p_set))
        if dice >= 0.6 and (dice > best_score or (dice == best_score and spec_hits > best_spec_hits)):
            best_score = dice
            best_spec_hits = spec_hits
            best_preset = preset_id

    # 6. Extract candidate commands & special traits
    commands: dict[str, str] = {}
    if pkg_json:
        pm = "npm"
        pm_field = str(pkg_json.get("packageManager", "")).lower()
        if (target / "pnpm-lock.yaml").is_file() or (target / "pnpm-workspace.yaml").is_file() or pm_field.startswith("pnpm"):
            pm = "pnpm"
        elif (target / "yarn.lock").is_file() or pm_field.startswith("yarn"):
            pm = "yarn"
        elif (target / "bun.lockb").is_file() or (target / "bun.lock").is_file() or pm_field.startswith("bun"):
            pm = "bun"
        run_pfx = "npm run" if pm == "npm" else pm
        scripts = pkg_json.get("scripts") if isinstance(pkg_json.get("scripts"), dict) else {}
        commands["CMD_INSTALL"] = f"{pm} install"
        if "dev" in scripts:
            commands["CMD_DEV"] = f"{run_pfx} dev"
        elif "start" in scripts:
            commands["CMD_DEV"] = f"{run_pfx} start"
        if "test" in scripts:
            commands["CMD_TEST"] = "npm test" if pm == "npm" else f"{pm} test"
        if "lint" in scripts:
            commands["CMD_LINT"] = f"{run_pfx} lint"
        elif "check" in scripts:
            commands["CMD_LINT"] = f"{run_pfx} check"
        if "typecheck" in scripts:
            commands["CMD_TYPECHECK"] = f"{run_pfx} typecheck"
        elif "type-check" in scripts:
            commands["CMD_TYPECHECK"] = f"{run_pfx} type-check"
        elif (target / "tsconfig.json").is_file():
            commands["CMD_TYPECHECK"] = "npx tsc --noEmit" if pm == "npm" else f"{pm} tsc --noEmit"
        if "build" in scripts:
            commands["CMD_BUILD"] = f"{run_pfx} build"

    if cargo_text:
        commands.setdefault("CMD_INSTALL", "cargo fetch")
        commands.setdefault("CMD_DEV", "cargo check")
        commands.setdefault("CMD_TEST_SINGLE", "cargo test <test_name> -- --nocapture")
        commands.setdefault(
            "CMD_TEST_AFFECTED",
            "cargo test -p <crate_name>" if "[workspace]" in cargo_text else "cargo test --lib",
        )
        commands.setdefault("CMD_TEST", "cargo test --all-targets")
        commands.setdefault("CMD_LINT", "cargo clippy --all-targets -- -D warnings")
        commands.setdefault("CMD_TYPECHECK", "cargo check --all-targets")
        commands.setdefault("CMD_BUILD", "cargo build --release")

    if pyproject_text or req_txt or ("python" in matched_packs and not commands):
        use_uv = (target / "uv.lock").is_file() or "[tool.uv" in pyproject_text
        use_poetry = (target / "poetry.lock").is_file() or "[tool.poetry" in pyproject_text
        runner = "uv run " if use_uv else ("poetry run " if use_poetry else "")
        py_meta = (pyproject_text + "\n" + req_txt).lower()
        has_pytest = "pytest" in py_meta
        has_ruff = "ruff" in py_meta
        has_pyright = "pyright" in py_meta
        has_mypy = "mypy" in py_meta
        commands.setdefault(
            "CMD_INSTALL",
            "uv sync"
            if use_uv
            else ("poetry install" if use_poetry else ("pip install -e ." if pyproject_text else "pip install -r requirements.txt")),
        )
        commands.setdefault(
            "CMD_TEST_SINGLE",
            f"{runner}pytest <path/to/test_file.py> -k <test_name> -v"
            if has_pytest
            else f"{runner}python -m unittest <module.TestCase.test_name>",
        )
        commands.setdefault(
            "CMD_TEST_AFFECTED",
            f"{runner}pytest <path/to/tests/> -v"
            if has_pytest
            else f"{runner}python -m unittest discover -s tests",
        )
        commands.setdefault(
            "CMD_TEST",
            f"{runner}pytest" if has_pytest else f"{runner}python -m unittest discover -s tests -v",
        )
        if has_ruff:
            commands.setdefault("CMD_LINT", f"{runner}ruff check .")
        if has_pyright:
            commands.setdefault("CMD_TYPECHECK", f"{runner}pyright")
        elif has_mypy:
            commands.setdefault("CMD_TYPECHECK", f"{runner}mypy .")
        if "[build-system]" in pyproject_text:
            commands.setdefault("CMD_BUILD", "uv build" if use_uv else f"{runner}python -m build")

    if gomod_text:
        commands.setdefault("CMD_INSTALL", "go mod download")
        commands.setdefault("CMD_DEV", "go run ./...")
        commands.setdefault("CMD_TEST_SINGLE", "go test -race -v -run <TestName> ./<pkg>")
        commands.setdefault("CMD_TEST_AFFECTED", "go test -race ./<pkg>/...")
        commands.setdefault("CMD_TEST", "go test -race ./...")
        commands.setdefault("CMD_LINT", "go vet ./...")
        commands.setdefault("CMD_TYPECHECK", "go build ./...")
        commands.setdefault("CMD_BUILD", "go build ./...")

    for runner_cmd, mk_text in (("just", justfile_text), ("make", makefile_text)):
        if not mk_text:
            continue
        tset = _parse_make_targets(mk_text)
        for slot, cands in (
            ("CMD_INSTALL", ("install", "setup")),
            ("CMD_DEV", ("dev", "serve", "run")),
            ("CMD_TEST", ("test", "check")),
            ("CMD_LINT", ("lint", "fmt")),
            ("CMD_TYPECHECK", ("typecheck",)),
            ("CMD_BUILD", ("build",)),
        ):
            if slot not in commands:
                hit_t = next((c for c in cands if c in tset), None)
                if hit_t:
                    commands[slot] = f"{runner_cmd} {hit_t}"

    # Fallback to first matched stack pack's recommendedCommands
    if matched_packs:
        first_pack = _load_pack(kit_root, manifest, "packs", matched_packs[0])
        rc_map = first_pack.get("recommendedCommands") or {}
        if isinstance(rc_map, dict):
            if "singleTest" in rc_map:
                commands.setdefault("CMD_TEST_SINGLE", str(rc_map["singleTest"]))
            if "affectedTest" in rc_map:
                commands.setdefault("CMD_TEST_AFFECTED", str(rc_map["affectedTest"]))
            if "fullTest" in rc_map:
                commands.setdefault("CMD_TEST", str(rc_map["fullTest"]))
            if "lint" in rc_map:
                commands.setdefault("CMD_LINT", str(rc_map["lint"]))
            if "typecheck" in rc_map:
                commands.setdefault("CMD_TYPECHECK", str(rc_map["typecheck"]))

    for cmd_key in (
        "CMD_INSTALL", "CMD_DEV", "CMD_TEST_SINGLE", "CMD_TEST_AFFECTED",
        "CMD_TEST", "CMD_LINT", "CMD_TYPECHECK", "CMD_BUILD",
    ):
        commands.setdefault(cmd_key, "N/A")

    # Detect special traits (cleanRoomZeroDeps, noStd, forbidUnsafe)
    has_runtime_deps: bool | None = None
    if cargo_text:
        _, cargo_has_deps = _toml_section_has_entries(cargo_text, "dependencies")
        _, ws_has_deps = _toml_section_has_entries(cargo_text, "workspace.dependencies")
        has_runtime_deps = bool(has_runtime_deps) or cargo_has_deps or ws_has_deps
    if pkg_json:
        pj_deps = pkg_json.get("dependencies")
        has_runtime_deps = bool(has_runtime_deps) or (isinstance(pj_deps, dict) and len(pj_deps) > 0)
    if pyproject_text:
        m_dep = re.search(r"(?s)\bdependencies\s*=\s*\[(.*?)\]", pyproject_text)
        py_has_deps = bool(m_dep and m_dep.group(1).strip())
        has_runtime_deps = bool(has_runtime_deps) or py_has_deps
    if req_txt:
        req_entries = [ln.strip() for ln in req_txt.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        has_runtime_deps = bool(has_runtime_deps) or bool(req_entries)
    if gomod_text:
        go_has_deps = bool(re.search(r"(?m)^\s*require\b", gomod_text))
        has_runtime_deps = bool(has_runtime_deps) or go_has_deps

    clean_room_zero_deps = (has_runtime_deps is False) or (has_runtime_deps is None and source_count > 0)

    rs_probe_texts: list[str] = []
    for cand_rs in ("src/lib.rs", "src/main.rs"):
        if cand_rs in all_files_set:
            rs_probe_texts.append(_read_bounded_text(target / cand_rs, 16384))
    for frel in source_files:
        if len(rs_probe_texts) >= 8:
            break
        if frel.endswith(".rs") and frel not in ("src/lib.rs", "src/main.rs"):
            rs_probe_texts.append(_read_bounded_text(target / frel, 16384))
    rs_combined = "\n".join(rs_probe_texts)

    no_std = bool(
        re.search(r"#!\[(?:cfg_attr\([^]]*,\s*)?no_std\b", rs_combined)
        or re.search(r"(?i)\bno[_-]std\b", cargo_text)
    )
    forbid_unsafe = bool(
        re.search(r"#!\[forbid\(\s*unsafe_code\s*\)\]", rs_combined)
        or re.search(r'unsafe_code\s*=\s*"forbid"', cargo_text)
    )
    traits = {
        "cleanRoomZeroDeps": clean_room_zero_deps,
        "noStd": no_std,
        "forbidUnsafe": forbid_unsafe,
    }

    # 7. Suggest up to 3 shardedCandidates & cursorIgnoreCandidates
    bucket_counts: dict[str, int] = {}
    workspace_containers = {"packages", "crates", "apps", "services", "libs", "modules"}
    for sf in source_files:
        parts = Path(sf).parts
        if len(parts) >= 3 and parts[0] in workspace_containers:
            bkey = f"{parts[0]}/{parts[1]}"
            bucket_counts[bkey] = bucket_counts.get(bkey, 0) + 1
        elif len(parts) >= 2 and parts[0] not in ("tests", "test", "docs", ".github"):
            bkey = parts[0]
            bucket_counts[bkey] = bucket_counts.get(bkey, 0) + 1

    # Prefer multi-package workspace subdirs (e.g. crates/foo, packages/bar) when present
    ws_sub_buckets = {k: v for k, v in bucket_counts.items() if "/" in k}
    cand_pool = ws_sub_buckets if ws_sub_buckets else {k: v for k, v in bucket_counts.items() if v >= 3}
    sharded_candidates = [
        k for k, _ in sorted(cand_pool.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
    ]
    cursor_ignore_candidates = [d for d in CURSOR_IGNORE_CANDIDATES if (target / d).exists()]

    # 8. Shims & posture from defaults (omitting copilot automatically if multi-repo-umbrella!)
    valid_shim_ids = {s["id"] for s in manifest.get("shims", [])}
    raw_shims = user_defaults.get("shims", ["claude", "cursor", "copilot"])
    if not isinstance(raw_shims, list):
        raw_shims = ["claude", "cursor", "copilot"]
    shims = [str(s) for s in _dedup([str(x) for x in raw_shims]) if str(s) in valid_shim_ids]
    if is_umbrella:
        shims = [s for s in shims if s != "copilot"]

    posture = str(user_defaults.get("posture", "standard")).strip().lower()
    if posture not in VALID_POSTURES:
        posture = "standard"
    emit_glob = bool(user_defaults.get("emitGlobShims", False))

    # 9. Detect PROJECT_NAME, TECH_STACK, and ready-to-edit varsTemplate
    project_name = target.name or "project"
    if isinstance(pkg_json.get("name"), str) and pkg_json["name"].strip():
        project_name = pkg_json["name"].strip()
    elif cargo_text:
        m_cn = re.search(r'(?m)^\s*name\s*=\s*"([^"]+)"', cargo_text)
        if m_cn:
            project_name = m_cn.group(1).strip()
    elif pyproject_text:
        m_pn = re.search(r'(?m)^\s*name\s*=\s*"([^"]+)"', pyproject_text)
        if m_pn:
            project_name = m_pn.group(1).strip()
    elif gomod_text:
        m_gm = re.search(r"(?m)^\s*module\s+(\S+)", gomod_text)
        if m_gm:
            project_name = m_gm.group(1).rstrip("/").split("/")[-1]

    tech_stack = (
        ", ".join(pack_name_by_id.get(pid, pid) for pid in matched_packs)
        if matched_packs
        else "General / Polyglot"
    )
    invariant_lines: list[str] = []
    if clean_room_zero_deps:
        invariant_lines.append("- Zero external runtime dependencies unless explicitly approved.")
    if no_std:
        invariant_lines.append("- Preserve `#![no_std]` compatibility across core crates.")
    if forbid_unsafe:
        invariant_lines.append("- Preserve `#![forbid(unsafe_code)]` across production crates.")
    if not invariant_lines:
        invariant_lines.append("- Enforce boundaries and verification gates defined in `AGENTS.md` and `.agents/`.")

    vars_template: dict[str, Any] = {
        "preset": best_preset,
        "packs": matched_packs,
        "domains": rec_domains,
        "shims": shims,
        "posture": posture,
        "emitGlobShims": emit_glob,
        "placeholders": {
            "PROJECT_NAME": project_name,
            "PROJECT_SUMMARY": "TBD",
            "TECH_STACK": tech_stack,
            "CMD_INSTALL": commands["CMD_INSTALL"],
            "CMD_DEV": commands["CMD_DEV"],
            "CMD_TEST_SINGLE": commands["CMD_TEST_SINGLE"],
            "CMD_TEST_AFFECTED": commands["CMD_TEST_AFFECTED"],
            "CMD_TEST": commands["CMD_TEST"],
            "CMD_LINT": commands["CMD_LINT"],
            "CMD_TYPECHECK": commands["CMD_TYPECHECK"],
            "CMD_BUILD": commands["CMD_BUILD"],
            "CANONICAL_EXAMPLE_ROWS": "| TBD | `TBD` |",
            "LEGACY_QUARANTINE": "TBD",
            "KNOWN_LANDMINES": "- TBD",
            "ARCHITECTURE_OVERVIEW": f"{topology} repository ({tech_stack}).",
            "KEY_INVARIANTS": "\n".join(invariant_lines),
        },
    }

    return {
        "ok": True,
        "target": str(target),
        "topology": topology,
        "sourceFiles": source_count,
        "packs": matched_packs,
        "domains": rec_domains,
        "preset": best_preset,
        "shims": shims,
        "posture": posture,
        "commands": commands,
        "traits": traits,
        "shardedCandidates": sharded_candidates,
        "cursorIgnoreCandidates": cursor_ignore_candidates,
        "defaultsSource": defaults_source,
        "varsTemplate": vars_template,
    }


def cmd_inspect(args: argparse.Namespace) -> int:
    target = Path(args.target).resolve()
    kit_root = Path(args.kit_root).resolve()
    defaults_path = Path(args.defaults) if args.defaults else None
    payload = _evaluate_inspect(target, kit_root=kit_root, defaults_path=defaults_path)

    if args.emit_vars:
        out_path = Path(args.emit_vars)
        if not out_path.is_absolute():
            out_path = Path.cwd() / out_path
        _write_text(
            out_path,
            json.dumps(payload["varsTemplate"], indent=2) + "\n",
            _detect_newline(target),
            dry_run=False,
        )
        payload["emittedVarsPath"] = str(out_path.resolve())

    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        print(
            f"interlinked inspect: topology={payload['topology']}, "
            f"sourceFiles={payload['sourceFiles']}, "
            f"packs={payload['packs']}, preset={payload['preset']}, "
            f"domains={len(payload['domains'])}, shims={payload['shims']}"
        )
        if payload.get("emittedVarsPath"):
            print(f"  Wrote vars template: {payload['emittedVarsPath']}")
    return 0


GITHUB_WORKFLOW_TEMPLATE = """name: interlinked

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  harness-gate:
    name: Harness Health Gate
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - name: Checkout repository
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4

      - name: Run interlinked doctor
        env:
          PYTHONDONTWRITEBYTECODE: "1"
        run: python3 .agents/interlinked.py doctor --target . --strict
"""


def _evaluate_emit_ci(
    target: Path,
    provider: str = "github",
    out_arg: str = ".github/workflows/interlinked.yml",
    dry_run: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    target = target.resolve()
    if provider != "github":
        return {"ok": False, "error": f"Unsupported CI provider: {provider!r} (supported: github)"}

    out_p = Path(out_arg)
    dest = out_p.resolve() if out_p.is_absolute() else (target / out_p).resolve()
    if dest.exists() and not force:
        return {
            "ok": False,
            "target": str(target),
            "provider": provider,
            "path": str(dest),
            "error": f"Workflow file already exists at {dest} (pass --force to overwrite).",
        }

    _write_text(dest, GITHUB_WORKFLOW_TEMPLATE, _detect_newline(target), dry_run=dry_run)
    return {
        "ok": True,
        "target": str(target),
        "provider": provider,
        "path": str(dest),
        "dryRun": bool(dry_run),
        "content": GITHUB_WORKFLOW_TEMPLATE,
    }


def cmd_emit_ci(args: argparse.Namespace) -> int:
    payload = _evaluate_emit_ci(
        Path(args.target),
        provider=args.provider,
        out_arg=args.out,
        dry_run=args.dry_run,
        force=args.force,
    )
    if args.json:
        print(json.dumps(payload, indent=2))
    else:
        if not payload["ok"]:
            print(f"[ERR] {payload['error']}")
        else:
            verb = "WOULD WRITE" if payload["dryRun"] else "WRITE"
            print(f"{verb}: {payload['path']}")
    return 0 if payload["ok"] else 1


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
        return {
            "ok": False,
            "target": str(target),
            "base": base,
            "status": "Blocked",
            "ease": "easy",
            "maxLoc": max_loc,
            "error": f"Not a git repository: {target}",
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

    eff_base, base_err = _resolve_pr_base(target, base)
    if base_err is not None:
        return {
            "ok": False,
            "target": str(target),
            "base": base,
            "status": "Blocked",
            "ease": "easy",
            "maxLoc": max_loc,
            "error": base_err,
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

    porc_res = _git(target, "status", "--porcelain", "-z", "-uall")
    staged_files, unstaged_files, untracked_files = _parse_git_porcelain_z(
        porc_res.stdout if (porc_res and porc_res.returncode == 0) else ""
    )
    dirty_worktree = bool(unstaged_files or untracked_files)

    file_changes: dict[str, dict[str, Any]] = {}

    def merge_diff_layer(ns_args: tuple[str, ...], num_args: tuple[str, ...], accumulate: bool = False) -> None:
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

    if eff_base is not None:
        merge_diff_layer(
            ("diff", "-z", "--name-status", eff_base),
            ("diff", "-z", "--numstat", eff_base),
            accumulate=False,
        )
        is_range = ".." in eff_base
        merge_diff_layer(
            ("diff", "--cached", "-z", "--name-status"),
            ("diff", "--cached", "-z", "--numstat"),
            accumulate=is_range,
        )
        merge_diff_layer(
            ("diff", "-z", "--name-status"),
            ("diff", "-z", "--numstat"),
            accumulate=is_range,
        )
    else:
        merge_diff_layer(
            ("diff", "--cached", "-z", "--name-status"),
            ("diff", "--cached", "-z", "--numstat"),
            accumulate=False,
        )
        merge_diff_layer(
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
        "target": str(target),
        "base": eff_base,
        "status": status,
        "ease": ease,
        "maxLoc": max_loc,
        "filesChanged": files_changed,
        "insertions": logic_insertions,
        "deletions": logic_deletions,
        "logicLocChanged": logic_loc_changed,
        "totalLocChanged": total_loc_changed,
        "lockfilesExcluded": lockfiles_excluded,
        "sensitiveFiles": sensitive_files,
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


def cmd_fragment(args: argparse.Namespace) -> int:
    raw_target = getattr(args, "target", None)
    if not raw_target:
        raise SystemExit("Error: --target is required for 'fragment'")
    target = Path(raw_target).resolve()
    action = args.action
    as_json = bool(getattr(args, "json", False))
    dir_arg = getattr(args, "dir", "docs/fragments") or "docs/fragments"
    newline = _detect_newline(target)

    def emit(payload: dict[str, Any], text_lines: list[str], exit_code: int = 0) -> int:
        if as_json:
            print(json.dumps(payload, indent=2))
        else:
            for ln in text_lines:
                print(ln)
        return exit_code

    frag_dir = _resolve_within_target(target, dir_arg)
    if frag_dir is None:
        msg = f"Invalid fragment directory (path traversal outside target rejected): {dir_arg!r}"
        return emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], 1)

    if action == "new":
        clean_title = " ".join(str(args.title).splitlines()).strip()
        if not clean_title:
            msg = "Fragment --title must be non-empty"
            return emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], 1)
        kind = str(args.kind).strip().lower()
        now_utc = datetime.datetime.now(datetime.timezone.utc)
        created_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        utc_compact = now_utc.strftime("%Y%m%dT%H%M%SZ")

        raw_id = getattr(args, "id", None)
        if raw_id is not None and str(raw_id).strip():
            cand_raw = str(raw_id).strip()
            if "/" in cand_raw or "\\" in cand_raw or ".." in cand_raw:
                msg = f"Invalid fragment --id (path traversal rejected): {cand_raw!r}"
                return emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], 1)
            if cand_raw.lower().endswith(".md"):
                cand_raw = cand_raw[:-3]
            if not _pr_and_fragment_patterns()["frag_id"].match(cand_raw) or cand_raw.lower() == "readme":
                msg = f"Invalid fragment --id {cand_raw!r} (must match [A-Za-z0-9][A-Za-z0-9_-]*)"
                return emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], 1)
            frag_id = cand_raw
            dest = (frag_dir / f"{frag_id}.md").resolve()
            if dest.parent != frag_dir.resolve():
                msg = f"Fragment path escapes fragment directory: {cand_raw!r}"
                return emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], 1)
            if dest.exists():
                msg = f"Fragment already exists and will not be overwritten: {_posix(dest.relative_to(target))}"
                return emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], 1)
        else:
            slug = _slugify_fragment_title(clean_title)
            base_id = f"{utc_compact}_{slug}"
            frag_id = base_id
            suffix_n = 2
            while (frag_dir / f"{frag_id}.md").exists():
                frag_id = f"{base_id}-{suffix_n}"
                suffix_n += 1
            dest = (frag_dir / f"{frag_id}.md").resolve()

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
            return emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], 1)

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
        return emit(
            {"ok": True, "action": "new", "fragment": frag_meta},
            [f"WRITE: {rel_dest}"],
        )

    if action == "list":
        files = _list_fragment_files(frag_dir)
        items = [_parse_fragment_file(fp, target) for fp in files]
        lines_out = [f"[{it['kind']}] {it['filename']}: {it['title']}" for it in items]
        if not lines_out:
            lines_out.append("(no pending fragments)")
        return emit(
            {
                "ok": True,
                "action": "list",
                "target": str(target),
                "dir": _posix(frag_dir.relative_to(target)),
                "count": len(items),
                "fragments": items,
            },
            lines_out,
        )

    if action == "rollup":
        into_raw = str(args.into)
        into_path = _resolve_within_target(target, into_raw)
        if into_path is None:
            msg = f"Invalid --into path (path traversal outside target rejected): {into_raw!r}"
            return emit({"ok": False, "error": msg}, [f"[ERR] {msg}"], 1)

        files = _list_fragment_files(frag_dir)
        into_rel = _posix(into_path.relative_to(target))
        today_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        eff_heading = (args.heading or "").strip() or f"## Unreleased ({today_iso})"
        dry_run = bool(args.dry_run)
        keep = bool(args.keep)

        if not files:
            return emit(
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
        return emit(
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
        )

    raise SystemExit(f"Error: unknown fragment action '{action}'")


def main(argv: list[str] | None = None) -> int:
    default_kit = str(Path(__file__).resolve().parent)
    p = argparse.ArgumentParser(
        prog="interlinked",
        description=(
            "interlinked bootstrap, inspect, check, check-update, verify, budget, guard, pr-check, "
            "fragment, posture, install-hooks, cochange, impact, validate-pack, run, scan-skills, "
            "map, tasks, doctor, emit-ci, upgrade, and 15-tool read-only MCP CLI"
        ),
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
    pa.add_argument("--no-embed-cli", action="store_true", help="Do not vendor interlinked.py into .agents/interlinked.py")
    pa.add_argument("--no-seed-fitness", action="store_true", help="Do not seed pack fitnessDefaults into .agents/fitness.json")
    pa.add_argument("--force", action="store_true")
    pa.set_defaults(func=cmd_apply)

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
    pg.add_argument("--allow-constitution-edit", action="store_true", help="Allow staging AGENTS.md/.agents/ alongside application code")
    pg.add_argument("--allow-migration-edit", action="store_true", help="Allow modifying or deleting existing committed migration files")
    pg.add_argument("--owner", default=None, help="Active agent owner ID for task file-lease conflict detection (falls back to INTERLINKED_OWNER)")
    pg.add_argument("--json", action="store_true")
    pg.set_defaults(func=cmd_guard)

    ppr = sub.add_parser("pr-check", help="Deterministic PR scope-isolation, non-lockfile LOC budget, and readiness gate")
    ppr.add_argument("--target", required=True)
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

    prun = sub.add_parser("run", help="Context-efficient backpressure runner with stuck-loop circuit breaker")
    prun.add_argument("--target", required=True)
    prun.add_argument("--max-lines", type=int, default=80)
    prun.add_argument("--label", default=None)
    prun.add_argument("--reset-loop", action="store_true")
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
    pdoc.add_argument("--target", required=True)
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
