"""Core constants, manifest/pack loaders, file/JSON/newline/git/YAML helpers, managed blocks, and process liveness."""

from __future__ import annotations

import difflib
import fnmatch
import functools
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any, Iterable


CLI_FALLBACK_VERSION = "19.1.0"
SUBCOMMAND_ALIASES: dict[str, str] = {
    "status": "doctor",
    "health": "doctor",
    "ship": "pr-check",
    "pr": "pr-check",
    "sync": "upgrade",
    "update": "upgrade",
    "setup": "init",
    "web": "ui",
    "dashboard": "ui",
    "team": "orchestrate",
    "swarm": "orchestrate",
    "permissions": "autonomy",
    "perms": "autonomy",
    "proof": "receipt",
    "telemetry": "receipt",
}
COMMAND_SHIM_SPECS: tuple[tuple[str, str, str, str], ...] = (
    (
        "orchestrate",
        "agent-orchestration",
        'orchestrate plan --target . --goal "<goal>" --write-tasks',
        "Plan disjoint multi-agent worker shards, task leases, and blind verifier gate.",
    ),
    (
        "doctor",
        "audit-context",
        "doctor --target .",
        "Run unified 0-100 harness health dashboard and prioritized remediations.",
    ),
    (
        "ship",
        "git-pr-workflow",
        "pr-check --target .",
        "Evaluate PR scope isolation, LOC budget, and Draft PR readiness.",
    ),
    (
        "audit",
        "convergent-audit",
        "verify --target .",
        "Run bounded convergent security, architecture, and fitness audit.",
    ),
    (
        "spec",
        "spec-feature",
        "impact --target .",
        "Author lean Given/When/Then acceptance spec and map blast radius.",
    ),
    (
        "gc",
        "garbage-collect",
        "doctor --target . --check-update",
        "Sweep stale assurance SHAs, expired retire-when tags, and context entropy.",
    ),
    (
        "handoff",
        "session-handoff",
        "tasks --target . list",
        "Write concise gitignored .agents/handoff.md before switching sessions or agents.",
    ),
)

DEFAULT_UPSTREAM_REPO = "https://github.com/SamKeightley/interlinked"
DEFAULT_UPSTREAM_MANIFEST_URL = "https://raw.githubusercontent.com/SamKeightley/interlinked/main/manifest.json"
LOCK_REL = ".agents/interlinked.lock.json"
INDEX_REL = ".agents/INDEX.md"
FITNESS_REL = ".agents/fitness.json"
AUTONOMY_REL = ".agents/autonomy.json"
HOOKS_REL = ".agents/hooks.json"
CURSOR_HOOKS_REL = ".cursor/hooks.json"
OPENCODE_PLUGIN_REL = ".opencode/plugins/interlinked/index.js"
GEMINI_SETTINGS_REL = ".gemini/settings.json"
CODEX_HOOKS_REL = ".codex/hooks.json"
COPILOT_HOOKS_REL = ".github/hooks/interlinked.json"
WINDSURF_HOOKS_REL = ".windsurf/hooks.json"
RECEIPT_REL = ".agents/.receipt.json"
MCP_REL = ".mcp.json"
HOOK_RUNTIMES: tuple[str, ...] = (
    "antigravity",
    "claude",
    "cursor",
    "opencode",
    "gemini",
    "codex",
    "copilot",
    "windsurf",
)
INSTALL_HOOK_AGENTS: tuple[str, ...] = ("git",) + HOOK_RUNTIMES
TASKS_REL = ".agents/tasks.json"
EMBED_CLI_REL = ".agents/interlinked.py"
LEDGER_REL = "docs/assurance-ledger.md"
PACKS_HEADING = "## Installed Stack & Domain Packs"
STEALTH_START = "# >>> interlinked stealth >>>"
STEALTH_END = "# <<< interlinked stealth <<<"
HOOK_START = "# >>> interlinked hook >>>"
HOOK_END = "# <<< interlinked hook <<<"
VALID_POSTURES = ("standard", "raised", "locked")
AUTONOMY_PROFILES: dict[int, str] = {
    0: "supervised",
    1: "readonly-verify",
    2: "standard",
    3: "branch-autonomous",
    4: "full-autonomous",
}
AUTONOMY_NAME_TO_LEVEL: dict[str, int] = {
    **{name: lvl for lvl, name in AUTONOMY_PROFILES.items()},
    **{str(lvl): lvl for lvl in AUTONOMY_PROFILES},
}
RECEIPT_HISTORY_CAP = 100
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
VALID_FRAGMENT_KINDS = ("breaking", "added", "changed", "fixed", "removed", "note", "decision", "tombstone")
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
SHARDED_AGENTS_SKIP_DIRS = SKIP_WALK_DIRS | {"templates"}
META_PLACEHOLDER_TOKENS = {"{{UPPER_SNAKE_CASE}}", "{{PLACEHOLDERS}}", "{{PLACEHOLDER}}"}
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


def _did_you_mean(bad: str, choices: Iterable[str]) -> str:
    matches = difflib.get_close_matches(str(bad), [str(c) for c in choices], n=2, cutoff=0.5)
    if not matches:
        return ""
    joined = " or ".join(f"'{m}'" for m in matches)
    return f" (did you mean {joined}?)"


def _load_pack(kit_root: Path, manifest: dict[str, Any], group: str, pack_id: str) -> dict[str, Any]:
    entries = manifest.get(group, [])
    for entry in entries:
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
    hint = _did_you_mean(pack_id, [e["id"] for e in entries if isinstance(e, dict) and "id" in e])
    raise SystemExit(f"Error: unknown {group[:-1]} '{pack_id}' in manifest.json{hint}")


def _is_skipped(rel: str, skip_patterns: list[str], skip_github: bool) -> bool:
    rel_p = _posix(rel)
    if skip_github and (rel_p == ".github" or rel_p.startswith(".github/")):
        return True
    for pat in skip_patterns:
        pat_p = _posix(pat).rstrip("/")
        if rel_p == pat_p or rel_p.startswith(pat_p + "/") or fnmatch.fnmatch(rel_p, pat_p):
            return True
    return False


def _pid_is_alive(pid: int) -> bool:
    """Cross-platform process liveness check (Windows kernel32 OpenProcess+GetExitCodeProcess; POSIX os.kill(pid, 0))."""
    max_pid = 0xFFFFFFFF if os.name == "nt" else 0x7FFFFFFF
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0 or pid > max_pid:
        return False
    if os.name == "nt":
        try:
            import ctypes
            import ctypes.wintypes

            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            ERROR_ACCESS_DENIED = 5
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.OpenProcess.argtypes = [ctypes.wintypes.DWORD, ctypes.wintypes.BOOL, ctypes.wintypes.DWORD]
            kernel32.OpenProcess.restype = ctypes.wintypes.HANDLE
            kernel32.GetExitCodeProcess.argtypes = [ctypes.wintypes.HANDLE, ctypes.POINTER(ctypes.wintypes.DWORD)]
            kernel32.GetExitCodeProcess.restype = ctypes.wintypes.BOOL
            kernel32.CloseHandle.argtypes = [ctypes.wintypes.HANDLE]
            kernel32.CloseHandle.restype = ctypes.wintypes.BOOL

            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle:
                return ctypes.get_last_error() == ERROR_ACCESS_DENIED
            try:
                exit_code = ctypes.wintypes.DWORD(0)
                ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
                return bool(ok) and exit_code.value == STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        except (OSError, OverflowError, AttributeError, ValueError):
            return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except (OSError, OverflowError):
        return False


def _is_task_lease_stale(task: dict[str, Any]) -> bool:
    if not isinstance(task, dict) or task.get("status") != "in_progress":
        return False
    raw_pid = task.get("ownerPid")
    if raw_pid is None or isinstance(raw_pid, bool):
        return False
    try:
        pid_int = int(raw_pid)
    except (TypeError, ValueError):
        return False
    return not _pid_is_alive(pid_int)
