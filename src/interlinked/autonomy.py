"""Per-repo autonomy engine (L0-L4), command-family registry, Unicode homograph/control-plane guards, and autonomy CLI."""

from __future__ import annotations

import argparse
import functools
import json
import re
import unicodedata
from pathlib import Path
from typing import Any

from .core import (
    AUTONOMY_NAME_TO_LEVEL,
    AUTONOMY_PROFILES,
    AUTONOMY_REL,
    LOCK_REL,
    CODEX_HOOKS_REL,
    COPILOT_HOOKS_REL,
    CURSOR_HOOKS_REL,
    GEMINI_SETTINGS_REL,
    HOOKS_REL,
    HOOK_START,
    OPENCODE_PLUGIN_REL,
    WINDSURF_HOOKS_REL,
    _dedup,
    _detect_newline,
    _glob_match,
    _guard_patterns,
    _write_text,
)
from .apply_and_verify import _git_dir
from .upgrade_and_budget import _load_posture
from .guard_and_hooks_install import _install_antigravity_hooks


# ---------------------------------------------------------------------------
# Per-Repo Autonomy Policy, Command-Family Registry, Receipts & Antigravity Hooks (v17.0.0)
# ---------------------------------------------------------------------------

AUTONOMY_L0_FAMILIES: tuple[str, ...] = (
    "git status",
    "git diff",
    "git log",
    "git show",
    "git rev-parse",
    "git rev-list",
    "git merge-base",
    "git remote",
    "ls",
    "dir",
    "cat",
    "head",
    "tail",
    "rg",
    "grep",
    "find",
    "pwd",
    "which",
    "where",
    "echo",
    "python .agents/interlinked.py",
)
AUTONOMY_L1_FAMILIES: tuple[str, ...] = AUTONOMY_L0_FAMILIES + (
    "cargo test",
    "cargo check",
    "cargo clippy",
    "cargo fmt",
    "cargo doc",
    "cargo build",
    "cargo fetch",
    "cargo metadata",
    "pytest",
    "python -m unittest",
    "python -m pytest",
    "ruff",
    "ruff check",
    "mypy",
    "pyright",
    "npm test",
    "npm run",
    "pnpm test",
    "pnpm run",
    "yarn test",
    "bun test",
    "tsc",
    "eslint",
    "prettier",
    "go test",
    "go vet",
    "go build",
    "zig build",
    "zig test",
    "cmake",
    "ctest",
    "make",
    "just",
    "dotnet test",
    "dotnet build",
    "swift test",
    "flutter test",
    "mix test",
    "dekker0 check",
    "dekker0 prove",
    "dekker0 fmt",
    "dekker0 build",
)
AUTONOMY_L2_FAMILIES: tuple[str, ...] = AUTONOMY_L1_FAMILIES + (
    "python",
    "git fetch",
    "git pull",
    "git add",
    "git commit",
    "git checkout",
    "git switch",
    "git branch",
    "git stash",
    "git worktree",
    "git restore",
    "gh pr list",
    "gh pr view",
    "gh pr status",
    "gh pr checks",
    "gh issue list",
    "gh issue view",
    "gh run list",
    "gh run view",
    "gh repo view",
)
AUTONOMY_L3_FAMILIES: tuple[str, ...] = AUTONOMY_L2_FAMILIES + (
    "git merge",
    "git rebase",
    "git cherry-pick",
    "git tag",
    "git push",
    "gh pr create",
    "gh pr edit",
    "gh pr comment",
    "gh pr checkout",
    "gh issue create",
)
AUTONOMY_LEVEL_FAMILIES: dict[int, tuple[str, ...]] = {
    0: AUTONOMY_L0_FAMILIES,
    1: AUTONOMY_L1_FAMILIES,
    2: AUTONOMY_L2_FAMILIES,
    3: AUTONOMY_L3_FAMILIES,
    4: AUTONOMY_L3_FAMILIES,
}
_EXE_ALIASES: dict[str, str] = {
    "git.exe": "git",
    "cargo.exe": "cargo",
    "gh.exe": "gh",
    "python3": "python",
    "python.exe": "python",
    "python3.exe": "python",
    "py": "python",
    "py.exe": "python",
    "npm.cmd": "npm",
    "pnpm.cmd": "pnpm",
    "yarn.cmd": "yarn",
    "go.exe": "go",
    "pytest.exe": "pytest",
    "ruff.exe": "ruff",
    "dekker0.exe": "dekker0",
}
_MULTI_WORD_BINS = {
    "git",
    "cargo",
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "go",
    "zig",
    "dotnet",
    "mix",
    "flutter",
    "dart",
    "swift",
    "uv",
    "poetry",
    "ruff",
    "dekker0",
}
_GIT_FLAGS_WITH_ARG = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env"}
_CARGO_FLAGS_WITH_ARG = {"--manifest-path", "--color", "--config", "-Z"}


@functools.lru_cache(maxsize=1)
def _autonomy_hard_deny_patterns() -> tuple[tuple[str, re.Pattern[str]], ...]:
    return (
        ("no-verify", re.compile(r"(?i)\bgit\b.*\s(?:--no-verify\b|-n\b(?=.*\bcommit\b))")),
        ("git-exec-flag", re.compile(r"(?i)\bgit\b.*(?:--upload-pack|--receive-pack|--exec-path|\bext::)")),
        ("force-push-main", re.compile(r"(?i)\bgit\b.*\bpush\b.*(?:--force(?:-with-lease)?|-f)\b.*\b(?:main|master)\b")),
        ("hard-reset", re.compile(r"(?i)\bgit\b.*\breset\b.*--hard\b")),
        ("destructive-rm-root", re.compile(r"(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:/(?:\s|$)|~(?:\s|$)|\*(?:\s|$))")),
        ("destructive-sql", re.compile(r"(?i)\b(?:drop\s+(?:table|database|schema)|truncate\s+table)\b")),
    )


def _unwrap_shell_wrapper(cmd_line: str) -> str:
    text = cmd_line.strip()
    m = re.match(
        r"""(?is)^(?:bash|sh|zsh|dash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)\s+(?:-c|/c|-Command)\s+(['"]?)(.+)\1$""",
        text,
    )
    if not m:
        return text
    inner = m.group(2).strip()
    if len(inner) >= 2 and inner[0] == inner[-1] and inner[0] in ("'", '"'):
        inner = inner[1:-1]
    return inner


def _split_shell_segments(cmd_line: str) -> tuple[list[str], bool]:
    """Split a shell command string on &&, ||, ;, |, newline while respecting quotes.

    Returns (segments, has_shell_smuggling) where smuggling flags $(), backticks,
    process substitution, or eval/subshell wrappers.
    """
    smuggling = False
    in_sq = False
    in_dq = False
    i = 0
    n = len(cmd_line)
    buf: list[str] = []
    segs: list[str] = []
    while i < n:
        ch = cmd_line[i]
        if ch == "\\" and not in_sq and i + 1 < n:
            buf.append(ch)
            buf.append(cmd_line[i + 1])
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            buf.append(ch)
            i += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            buf.append(ch)
            i += 1
            continue
        if not in_sq:
            if ch == "`":
                smuggling = True
            elif ch == "$" and i + 1 < n and cmd_line[i + 1] == "(":
                smuggling = True
            elif ch in ("<", ">") and i + 1 < n and cmd_line[i + 1] == "(":
                smuggling = True
        if not in_sq and not in_dq:
            if ch in (";", "\n"):
                s = "".join(buf).strip()
                if s:
                    segs.append(s)
                buf = []
                i += 1
                continue
            if ch in ("&", "|"):
                s = "".join(buf).strip()
                if s:
                    segs.append(s)
                buf = []
                i += 2 if (i + 1 < n and cmd_line[i + 1] == ch) else 1
                continue
        buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        segs.append(tail)
    return segs, smuggling


def _tokenize_simple(segment: str) -> list[str]:
    tokens: list[str] = []
    cur: list[str] = []
    in_sq = False
    in_dq = False
    i = 0
    n = len(segment)
    while i < n:
        ch = segment[i]
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            i += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            i += 1
            continue
        if ch.isspace() and not in_sq and not in_dq:
            if cur:
                tokens.append("".join(cur))
                cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    if cur:
        tokens.append("".join(cur))
    return tokens


def _normalize_command_family(segment: str) -> tuple[str, bool]:
    """Normalize a single shell segment to its canonical command family.

    Returns (family, is_wrapper_or_unsafe).
    """
    toks = _tokenize_simple(segment)
    while toks and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", toks[0]):
        toks.pop(0)
    if not toks:
        return "", False

    raw_bin = Path(toks[0].replace("\\", "/")).name.lower()
    exe = _EXE_ALIASES.get(raw_bin, raw_bin)
    rest = toks[1:]

    if exe in ("eval", "exec", "sudo", "xargs"):
        return exe, True
    if exe in ("sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe"):
        return exe, True

    if exe == "python":
        if rest and rest[0] == "-c":
            return "python -c", True
        if len(rest) >= 2 and rest[0] == "-m":
            return f"python -m {rest[1].lower()}", False
        if rest:
            p0 = rest[0].replace("\\", "/")
            if p0.endswith("/interlinked.py") or p0 == "interlinked.py" or p0 == ".agents/interlinked.py":
                return "python .agents/interlinked.py", False
        return "python", False

    if exe == "git":
        idx = 0
        while idx < len(rest):
            t = rest[idx]
            if t in _GIT_FLAGS_WITH_ARG:
                idx += 2
                continue
            if t.startswith("--git-dir=") or t.startswith("--work-tree=") or t.startswith("-C") or t.startswith("--no-pager"):
                idx += 1
                continue
            if t.startswith("-"):
                idx += 1
                continue
            return f"git {t.lower()}", False
        return "git", False

    if exe == "cargo":
        idx = 0
        while idx < len(rest):
            t = rest[idx]
            if t.startswith("+"):
                idx += 1
                continue
            if t in _CARGO_FLAGS_WITH_ARG:
                idx += 2
                continue
            if t.startswith("-"):
                idx += 1
                continue
            return f"cargo {t.lower()}", False
        return "cargo", False

    if exe == "gh":
        subs = [t.lower() for t in rest if not t.startswith("-")]
        if len(subs) >= 2 and subs[0] in ("pr", "issue", "run", "repo", "workflow", "release"):
            return f"gh {subs[0]} {subs[1]}", False
        if subs:
            return f"gh {subs[0]}", False
        return "gh", False

    if exe in _MULTI_WORD_BINS:
        for t in rest:
            if not t.startswith("-"):
                return f"{exe} {t.lower()}", False
        return exe, False

    return exe, False


def _default_autonomy_doc() -> dict[str, Any]:
    return {
        "schemaVersion": "1.0.0",
        "level": 2,
        "profile": AUTONOMY_PROFILES[2],
        "allow": [],
        "deny": [],
        "stopGate": "warn",
    }


def _fail_closed_autonomy_doc(err_msg: str) -> dict[str, Any]:
    return {
        "schemaVersion": "1.0.0",
        "level": 0,
        "profile": AUTONOMY_PROFILES[0],
        "allow": [],
        "deny": [],
        "stopGate": "enforce",
        "configError": err_msg,
    }


def _load_autonomy_config(target: Path) -> dict[str, Any]:
    path = target / AUTONOMY_REL
    if not path.is_file():
        bootstrapped = (target / LOCK_REL).is_file() or (target / ".agents" / "interlinked.toml").is_file()
        if bootstrapped:
            return _fail_closed_autonomy_doc("Missing .agents/autonomy.json after bootstrap")
        return _default_autonomy_doc()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return _fail_closed_autonomy_doc(f"Invalid JSON or encoding: {exc}")
    if not isinstance(raw, dict):
        return _fail_closed_autonomy_doc("Root value must be a JSON object")

    lvl = raw.get("level", 2)
    if isinstance(lvl, bool) or not isinstance(lvl, int) or lvl not in AUTONOMY_PROFILES:
        return _fail_closed_autonomy_doc(f"Invalid 'level': {lvl!r} (expected integer 0-4)")

    raw_allow = raw.get("allow", [])
    if not isinstance(raw_allow, list) or not all(isinstance(x, str) for x in raw_allow):
        return _fail_closed_autonomy_doc("Invalid 'allow': expected array of strings")
    raw_deny = raw.get("deny", [])
    if not isinstance(raw_deny, list) or not all(isinstance(x, str) for x in raw_deny):
        return _fail_closed_autonomy_doc("Invalid 'deny': expected array of strings")

    raw_sg = raw.get("stopGate", "warn")
    if not isinstance(raw_sg, str) or raw_sg.strip().lower() not in ("off", "warn", "enforce"):
        return _fail_closed_autonomy_doc(f"Invalid 'stopGate': {raw_sg!r} (expected off|warn|enforce)")

    allow = _dedup([x.strip().lower() for x in raw_allow if x.strip()])
    deny = _dedup([x.strip().lower() for x in raw_deny if x.strip()])
    sg = raw_sg.strip().lower()
    return {
        "schemaVersion": "1.0.0",
        "level": lvl,
        "profile": AUTONOMY_PROFILES[lvl],
        "allow": allow,
        "deny": deny,
        "stopGate": sg,
    }


load_autonomy_config = _load_autonomy_config


def _save_autonomy_config(target: Path, doc: dict[str, Any]) -> None:
    lvl = int(doc.get("level", 2))
    out = {
        "schemaVersion": "1.0.0",
        "level": lvl,
        "profile": AUTONOMY_PROFILES[lvl],
        "allow": _dedup([str(x).strip().lower() for x in doc.get("allow", []) if str(x).strip()]),
        "deny": _dedup([str(x).strip().lower() for x in doc.get("deny", []) if str(x).strip()]),
        "stopGate": str(doc.get("stopGate", "warn")).strip().lower(),
    }
    _write_text(target / AUTONOMY_REL, json.dumps(out, indent=2) + "\n", _detect_newline(target), dry_run=False)


def _family_matches(family: str, rule: str) -> bool:
    f = family.strip().lower()
    r = rule.strip().lower()
    if not f or not r:
        return False
    if r == "*" or f == r:
        return True
    if f.startswith(r + " "):
        return True
    return _glob_match(f, r)


_CONFUSABLE_WITH_LATIN = frozenset({"CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE"})
_SUBTOKEN_SPLIT_RE = re.compile(r"[\s/\\:=@?&;#|()\[\]{},]+")


def _char_script_family(ch: str) -> str | None:
    if ord(ch) == 0x00B5:  # MICRO SIGN 'µ' (common unit symbol, e.g. 10µs)
        return None
    if not unicodedata.category(ch).startswith("L"):
        return None
    name = unicodedata.name(ch, "")
    if "FULLWIDTH" in name:
        return "FULLWIDTH"
    if "CJK" in name or "HAN" in name:
        return "CJK"
    for script in ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE", "HEBREW", "ARABIC", "HIRAGANA", "KATAKANA", "HANGUL"):
        if script in name:
            return script
    return name.split(" ", 1)[0] if name else "UNKNOWN"


def _is_confusable_invisible(cp: int, idx: int) -> bool:
    if 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069:
        return True
    if 0x200B <= cp <= 0x200F or cp == 0x2060:
        return True
    if 0xE0000 <= cp <= 0xE007F:
        return True
    if cp == 0xFEFF and idx > 0:
        return True
    return False


_URL_OR_HOST_TOKEN_RE = re.compile(
    r"(?i)(?:^[a-z][a-z0-9+.-]*://|^[^\s@]+@[^\s@]+\.[^\s@]+|^[^\s/\\]+\.(?:com|org|net|io|dev|sh|app|edu|gov|co|ai|gg|xyz|ru|cn|uk|de|fr)(?:[:/]|$))"
)


def _detect_homograph_or_confusable(text: str) -> dict[str, Any] | None:
    """Detect BiDi/invisible format chars, mixed-script confusable tokens, or non-ASCII in command/URL/host tokens."""
    if not text:
        return None

    # 1. Invisible / BiDi override / tag format characters anywhere in text
    bad_invis: list[str] = []
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if _is_confusable_invisible(cp, idx):
            bad_invis.append(f"U+{cp:04X}")
    if bad_invis:
        unique_cps = _dedup(bad_invis)
        return {
            "kind": "invisible-or-bidi",
            "message": f"Invisible or BiDi override character(s) detected: {', '.join(unique_cps[:6])}",
            "codepoints": unique_cps[:12],
            "token": "",
        }

    # 2. Per-segment inspection: command-position non-ASCII, URL/hostname non-ASCII, and confusable mixed-script sub-tokens
    segs, _ = _split_shell_segments(text)
    for seg in segs:
        toks = _tokenize_simple(seg)
        cmd_idx = 0
        while cmd_idx < len(toks) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", toks[cmd_idx]):
            cmd_idx += 1

        for tidx, tok in enumerate(toks):
            non_ascii_cps = _dedup([f"U+{ord(ch):04X}" for ch in tok if ord(ch) > 127])
            if not non_ascii_cps:
                continue

            # Inspect per whitespace/path/delimiter sub-token so quoted prose isn't fused into one token
            for sub in _SUBTOKEN_SPLIT_RE.split(tok):
                if not sub:
                    continue
                sub_non_ascii = _dedup([f"U+{ord(ch):04X}" for ch in sub if ord(ch) > 127])
                if not sub_non_ascii:
                    continue
                sub_scripts = sorted({s for ch in sub if (s := _char_script_family(ch)) is not None})
                if "FULLWIDTH" in sub_scripts:
                    return {
                        "kind": "fullwidth-confusable",
                        "message": f"Fullwidth confusable character(s) in token {sub!r} ({', '.join(sub_non_ascii[:6])})",
                        "codepoints": sub_non_ascii[:12],
                        "token": sub,
                    }
                if "LATIN" in sub_scripts and any(s in _CONFUSABLE_WITH_LATIN for s in sub_scripts):
                    return {
                        "kind": "mixed-script",
                        "message": (
                            f"Mixed confusable Unicode scripts ({', '.join(sub_scripts)}) in token {sub!r} "
                            f"({', '.join(sub_non_ascii[:6])})"
                        ),
                        "codepoints": sub_non_ascii[:12],
                        "token": sub,
                    }

            # Non-ASCII inside executable/command token
            if tidx == cmd_idx:
                return {
                    "kind": "non-ascii-command",
                    "message": f"Non-ASCII character(s) in command token {tok!r} ({', '.join(non_ascii_cps[:6])})",
                    "codepoints": non_ascii_cps[:12],
                    "token": tok,
                }

            # Non-ASCII inside URL or hostname token
            if _URL_OR_HOST_TOKEN_RE.search(tok):
                return {
                    "kind": "non-ascii-url",
                    "message": f"Non-ASCII character(s) in URL/hostname token {tok!r} ({', '.join(non_ascii_cps[:6])})",
                    "codepoints": non_ascii_cps[:12],
                    "token": tok,
                }

    return None


_CONTROL_PLANE_PATH_RE = re.compile(
    r"""(?i)(?:^|[\s"'=><;|&~])(?:[^\s"'=><;|&]*[/\\])?(\.git[/\\](?:hooks(?:[/\\][^\s"'=><;|&]*)?|config)|\.(?:bashrc|bash_profile|zshrc|zprofile|zshenv|profile)|(?:Microsoft\.PowerShell_)?profile\.ps1)(?=$|[\s"'=><;|&:])"""
)
_READONLY_INSPECT_FAMILIES = frozenset(
    {"cat", "head", "tail", "ls", "dir", "rg", "grep", "find", "wc", "file", "stat", "less", "more"}
)
_SHELL_REDIRECT_RE = re.compile(r"(?:>>?|>\|)")


def _has_unquoted_redirect(cmd_line: str) -> bool:
    in_sq = False
    in_dq = False
    buf: list[str] = []
    i, n = 0, len(cmd_line)
    while i < n:
        ch = cmd_line[i]
        if ch == "\\" and not in_sq and i + 1 < n:
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
            i += 1
            continue
        if ch == '"' and not in_sq:
            in_dq = not in_dq
            i += 1
            continue
        if not in_sq and not in_dq:
            buf.append(ch)
        else:
            buf.append(" ")
        i += 1
    return _SHELL_REDIRECT_RE.search("".join(buf)) is not None


def _detect_control_plane_mutation(cmd_line: str, families: list[str]) -> str | None:
    """Return protected control-plane/auto-exec target if cmd_line appears to mutate it."""
    m = _CONTROL_PLANE_PATH_RE.search(cmd_line)
    if not m:
        return None
    target_hit = m.group(1).replace("\\", "/")
    if _has_unquoted_redirect(cmd_line):
        return target_hit
    if not families:
        return target_hit
    if all(f in _READONLY_INSPECT_FAMILIES for f in families):
        return None
    if families == ["echo"]:
        return None
    return target_hit


def _evaluate_autonomy_command(target: Path, cmd_line: str) -> dict[str, Any]:
    target = target.resolve()
    cfg = _load_autonomy_config(target)
    if cfg.get("configError"):
        err = str(cfg["configError"])
        return {
            "ok": False,
            "decision": "deny",
            "reason": f"Malformed .agents/autonomy.json (fail-closed): {err}",
            "configError": err,
            "homographWarning": None,
            "matchedRule": "config-error",
            "level": 0,
            "profile": AUTONOMY_PROFILES[0],
            "families": [],
            "permissionOverrides": [],
        }

    posture = _load_posture(target)
    lvl = int(cfg["level"])
    preset_families = AUTONOMY_LEVEL_FAMILIES[lvl]

    homograph = _detect_homograph_or_confusable(cmd_line)
    if homograph is not None:
        return {
            "ok": True,
            "decision": "deny",
            "reason": f"[interlinked:autonomy] Blocked homograph/confusable command ({homograph['kind']}): {homograph['message']}",
            "homographWarning": homograph["message"],
            "homographDetail": homograph,
            "configError": None,
            "matchedRule": f"homograph:{homograph['kind']}",
            "level": lvl,
            "profile": cfg["profile"],
            "families": [],
            "permissionOverrides": [],
        }

    hard_deny_targets = [cmd_line]
    unwrapped = _unwrap_shell_wrapper(cmd_line)
    if unwrapped and unwrapped != cmd_line:
        hard_deny_targets.append(unwrapped)
    for rule_name, pat in _autonomy_hard_deny_patterns():
        if any(pat.search(candidate) for candidate in hard_deny_targets):
            return {
                "ok": True,
                "decision": "deny",
                "reason": f"[interlinked:autonomy] Hard-denied dangerous command ({rule_name}).",
                "homographWarning": None,
                "configError": None,
                "matchedRule": f"hard-deny:{rule_name}",
                "level": lvl,
                "profile": cfg["profile"],
                "families": [],
                "permissionOverrides": [],
            }

    if posture == "locked" and _guard_patterns()["git_commit"].search(cmd_line):
        return {
            "ok": True,
            "decision": "deny",
            "reason": "[interlinked:locked] Blocked git commit: repository posture is 'locked'.",
            "homographWarning": None,
            "configError": None,
            "matchedRule": "posture:locked",
            "level": lvl,
            "profile": cfg["profile"],
            "families": ["git commit"],
            "permissionOverrides": [],
        }

    segs, has_smuggling = _split_shell_segments(cmd_line)
    if not segs:
        return {
            "ok": True,
            "decision": "ask",
            "reason": "Empty command line.",
            "homographWarning": None,
            "configError": None,
            "matchedRule": "empty-command",
            "level": lvl,
            "profile": cfg["profile"],
            "families": [],
            "permissionOverrides": [],
        }

    families: list[str] = []
    has_wrapper = False
    for seg in segs:
        fam, is_wrap = _normalize_command_family(seg)
        if fam:
            families.append(fam)
        if is_wrap:
            has_wrapper = True
    families = _dedup(families)

    # Custom deny beats everything
    for fam in families:
        for dr in cfg["deny"]:
            if _family_matches(fam, dr):
                return {
                    "ok": True,
                    "decision": "deny",
                    "reason": f"[interlinked:autonomy] Denied by repo rule '{dr}' (matched '{fam}').",
                    "homographWarning": None,
                    "configError": None,
                    "matchedRule": f"custom-deny:{dr}",
                    "level": lvl,
                    "profile": cfg["profile"],
                    "families": families,
                    "permissionOverrides": [],
                }

    if has_smuggling or has_wrapper:
        return {
            "ok": True,
            "decision": "ask",
            "reason": (
                f"[interlinked:autonomy] Command uses shell substitution or wrapper ({', '.join(families) or 'shell'}); "
                "requires approval."
            ),
            "homographWarning": None,
            "configError": None,
            "matchedRule": "shell-wrapper-or-smuggling",
            "level": lvl,
            "profile": cfg["profile"],
            "families": families,
            "permissionOverrides": [],
        }

    # Control-plane & auto-exec protection (.git/hooks, .git/config, shell rc/profile files)
    if lvl < 4:
        cp_target = _detect_control_plane_mutation(cmd_line, families)
        if cp_target is not None:
            explicitly_allowed = any(ar == "control-plane" for ar in cfg["allow"])
            if not explicitly_allowed:
                return {
                    "ok": True,
                    "decision": "ask",
                    "reason": (
                        f"[interlinked:autonomy L{lvl}] Control-plane/auto-exec mutation targeting "
                        f"'{cp_target}' requires explicit approval (never auto-allowed at L0-L3)."
                    ),
                    "homographWarning": None,
                    "configError": None,
                    "controlPlaneTarget": cp_target,
                    "matchedRule": "control-plane-protection",
                    "level": lvl,
                    "profile": cfg["profile"],
                    "families": families,
                    "permissionOverrides": [],
                }

    # Guard direct push to main/master unless explicitly allowed or Level 4
    if "git push" in families and lvl < 4:
        if re.search(r"(?i)\bpush\b.*\b(?:main|master)\b", cmd_line):
            explicit_main = any(_family_matches("git push main", ar) for ar in cfg["allow"])
            if not explicit_main:
                return {
                    "ok": True,
                    "decision": "ask",
                    "reason": (
                        "[interlinked:autonomy] Direct push to main/master requires approval at "
                        f"L{lvl} ({cfg['profile']})."
                    ),
                    "homographWarning": None,
                    "configError": None,
                    "matchedRule": "main-push-guard",
                    "level": lvl,
                    "profile": cfg["profile"],
                    "families": families,
                    "permissionOverrides": [],
                }

    unapproved: list[str] = []
    matched_rules: list[str] = []
    if lvl < 4:
        for fam in families:
            custom_hit = next((ar for ar in cfg["allow"] if _family_matches(fam, ar)), None)
            preset_hit = next((pr for pr in preset_families if _family_matches(fam, pr)), None)
            if custom_hit is not None:
                matched_rules.append(f"custom-allow:{custom_hit}")
            elif preset_hit is not None:
                matched_rules.append(f"preset:L{lvl}:{preset_hit}")
            else:
                unapproved.append(fam)
    else:
        matched_rules.append("level:L4")

    if unapproved:
        first = unapproved[0]
        return {
            "ok": True,
            "decision": "ask",
            "reason": (
                f"[interlinked:autonomy L{lvl}] '{first}' is outside '{cfg['profile']}' allowlist. "
                f"To always allow all '{first}' commands in this repo: "
                f'python .agents/interlinked.py autonomy allow "{first}"'
            ),
            "homographWarning": None,
            "configError": None,
            "matchedRule": f"unapproved:{first}",
            "level": lvl,
            "profile": cfg["profile"],
            "families": families,
            "unapprovedFamilies": unapproved,
            "permissionOverrides": [],
        }

    overrides = [f"command({fam})" for fam in families]
    return {
        "ok": True,
        "decision": "allow",
        "reason": f"[interlinked:autonomy L{lvl} ({cfg['profile']})] Allowed command family: {', '.join(families)}.",
        "homographWarning": None,
        "configError": None,
        "matchedRule": _dedup(matched_rules)[0] if matched_rules else f"preset:L{lvl}",
        "level": lvl,
        "profile": cfg["profile"],
        "families": families,
        "permissionOverrides": overrides,
    }


evaluate_command_autonomy = _evaluate_autonomy_command


def _evaluate_autonomy_show(target: Path) -> dict[str, Any]:
    target = target.resolve()
    cfg = _load_autonomy_config(target)
    lvl = int(cfg["level"])
    cfg_err = cfg.get("configError")
    effective_allow = [] if cfg_err else _dedup(list(AUTONOMY_LEVEL_FAMILIES[lvl]) + list(cfg["allow"]))
    return {
        "ok": not bool(cfg_err),
        "target": str(target),
        "configPath": AUTONOMY_REL,
        "exists": (target / AUTONOMY_REL).is_file(),
        "level": lvl,
        "profile": cfg["profile"],
        "stopGate": cfg["stopGate"],
        "configError": cfg_err,
        "customAllow": cfg["allow"],
        "customDeny": cfg["deny"],
        "effectiveAllow": [] if cfg_err else (["*"] if lvl == 4 else effective_allow),
        "hardDenies": [name for name, _ in _autonomy_hard_deny_patterns()],
        "hooksInstalled": {
            "antigravity": (target / HOOKS_REL).is_file() and "interlinked" in (target / HOOKS_REL).read_text(encoding="utf-8", errors="ignore"),
            "claude": (target / ".claude/settings.json").is_file() and "interlinked" in (target / ".claude/settings.json").read_text(encoding="utf-8", errors="ignore"),
            "cursor": (target / CURSOR_HOOKS_REL).is_file() and "interlinked" in (target / CURSOR_HOOKS_REL).read_text(encoding="utf-8", errors="ignore"),
            "opencode": (target / OPENCODE_PLUGIN_REL).is_file() and "interlinked" in (target / OPENCODE_PLUGIN_REL).read_text(encoding="utf-8", errors="ignore"),
            "gemini": (target / GEMINI_SETTINGS_REL).is_file() and "interlinked" in (target / GEMINI_SETTINGS_REL).read_text(encoding="utf-8", errors="ignore"),
            "codex": (target / CODEX_HOOKS_REL).is_file() and "interlinked" in (target / CODEX_HOOKS_REL).read_text(encoding="utf-8", errors="ignore"),
            "copilot": (target / COPILOT_HOOKS_REL).is_file() and "interlinked" in (target / COPILOT_HOOKS_REL).read_text(encoding="utf-8", errors="ignore"),
            "windsurf": (target / WINDSURF_HOOKS_REL).is_file() and "interlinked" in (target / WINDSURF_HOOKS_REL).read_text(encoding="utf-8", errors="ignore"),
            "git": _git_dir(target).is_dir() and (_git_dir(target) / "hooks/pre-commit").is_file() and HOOK_START in (_git_dir(target) / "hooks/pre-commit").read_text(encoding="utf-8", errors="ignore"),
        },
    }


def _export_autonomy_configs(target: Path, agent: str = "all", write: bool = False) -> dict[str, Any]:
    target = target.resolve()
    show = _evaluate_autonomy_show(target)
    eff = show["effectiveAllow"]
    denies = show["customDeny"]

    claude_allow = [f"Bash({fam}:*)" if fam != "*" else "Bash(*)" for fam in eff]
    claude_deny = [
        "Bash(git push --force:*)",
        "Bash(git push -f:*)",
        "Bash(git commit --no-verify:*)",
        "Bash(git reset --hard:*)",
    ] + [f"Bash({d}:*)" for d in denies]
    antigravity_rules = {
        "allow": [f"command({fam})" for fam in eff],
        "deny": [
            "command(git push --force)",
            "command(git reset --hard)",
        ] + [f"command({d})" for d in denies],
    }

    written: list[str] = []
    if write and agent in ("claude", "all"):
        settings_path = target / ".claude" / "settings.json"
        data: dict[str, Any] = {}
        if settings_path.is_file():
            try:
                loaded = json.loads(settings_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    data = loaded
            except (OSError, json.JSONDecodeError):
                pass
        perms = data.setdefault("permissions", {})
        if not isinstance(perms, dict):
            perms = {}
            data["permissions"] = perms
        perms["allow"] = _dedup(list(perms.get("allow", [])) + claude_allow)
        perms["deny"] = _dedup(list(perms.get("deny", [])) + claude_deny)
        _write_text(settings_path, json.dumps(data, indent=2) + "\n", _detect_newline(target), dry_run=False)
        written.append(".claude/settings.json")
    if write and agent in ("antigravity", "all"):
        _install_antigravity_hooks(target, dry_run=False, uninstall=False)
        written.append(HOOKS_REL)

    return {
        "ok": True,
        "target": str(target),
        "level": show["level"],
        "profile": show["profile"],
        "claudePermissions": {"allow": claude_allow, "deny": claude_deny},
        "antigravityRules": antigravity_rules,
        "written": written,
    }


def cmd_autonomy(args: argparse.Namespace) -> int:
    target = Path(args.target or ".").resolve()
    action = args.action
    if action == "show":
        payload = _evaluate_autonomy_show(target)
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"interlinked autonomy: L{payload['level']} ({payload['profile']}) | stopGate={payload['stopGate']}")
            if payload.get("configError"):
                print(f"  configError:  {payload['configError']} (fail-closed)")
            print(f"  custom allow: {', '.join(payload['customAllow']) or '(none)'}")
            print(f"  custom deny:  {', '.join(payload['customDeny']) or '(none)'}")
            hk = [k for k, v in payload["hooksInstalled"].items() if v]
            print(f"  active hooks: {', '.join(hk) or '(none)'}")
        return 0 if payload["ok"] else 1

    if action == "set":
        raw_val = str(args.level).strip().lower()
        if raw_val not in AUTONOMY_NAME_TO_LEVEL:
            raise SystemExit(
                f"Error: invalid autonomy level '{args.level}' (expected 0-4 or {', '.join(AUTONOMY_PROFILES.values())})"
            )
        cfg = _load_autonomy_config(target)
        if cfg.get("configError"):
            cfg = _default_autonomy_doc()
        prev = cfg["level"]
        cfg["level"] = AUTONOMY_NAME_TO_LEVEL[raw_val]
        cfg["profile"] = AUTONOMY_PROFILES[cfg["level"]]
        if getattr(args, "stop_gate", None):
            cfg["stopGate"] = args.stop_gate
        _save_autonomy_config(target, cfg)
        payload = {"ok": True, "previous": prev, "level": cfg["level"], "profile": cfg["profile"], "stopGate": cfg["stopGate"]}
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"interlinked autonomy: L{prev} -> L{cfg['level']} ({cfg['profile']})")
        return 0

    if action in ("allow", "deny", "remove"):
        fam, _ = _normalize_command_family(args.command)
        norm = (fam or args.command).strip().lower()
        cfg = _load_autonomy_config(target)
        if cfg.get("configError"):
            msg = f"Malformed .agents/autonomy.json (fail-closed): {cfg['configError']}"
            if args.json:
                print(json.dumps({"ok": False, "error": msg, "configError": cfg["configError"]}, indent=2))
            else:
                print(f"[ERR] {msg}")
            return 1
        cfg["allow"] = [x for x in cfg["allow"] if x != norm]
        cfg["deny"] = [x for x in cfg["deny"] if x != norm]
        if action == "allow":
            cfg["allow"].append(norm)
        elif action == "deny":
            cfg["deny"].append(norm)
        _save_autonomy_config(target, cfg)
        payload = {"ok": True, "action": action, "family": norm, "allow": cfg["allow"], "deny": cfg["deny"]}
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"interlinked autonomy {action}: '{norm}' (allow={len(cfg['allow'])}, deny={len(cfg['deny'])})")
        return 0

    if action in ("test", "simulate"):
        payload = _evaluate_autonomy_command(target, args.command)
        if action == "simulate":
            payload = {**payload, "simulated": True, "command": args.command}
        if args.json:
            print(json.dumps(payload, indent=2))
        elif action == "simulate":
            fam_str = ", ".join(payload["families"]) if payload["families"] else "(none)"
            print(
                f"decision={payload['decision']} | level=L{payload['level']} ({payload['profile']}) | "
                f"families=[{fam_str}] | matchedRule={payload.get('matchedRule') or '(none)'}"
            )
            if payload.get("homographWarning"):
                print(f"  homographWarning: {payload['homographWarning']}")
            if payload.get("configError"):
                print(f"  configError: {payload['configError']}")
            print(f"  reason: {payload['reason']}")
        else:
            print(f"decision={payload['decision']} | families={payload['families']} | {payload['reason']}")
        return 0 if payload["decision"] != "deny" else 1

    if action == "export":
        payload = _export_autonomy_configs(target, agent=args.agent, write=bool(args.write))
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"interlinked autonomy export (L{payload['level']} {payload['profile']}): written={payload['written'] or '(dry-run; pass --write)'}")
            print(f"  Antigravity allow ({len(payload['antigravityRules']['allow'])}): {', '.join(payload['antigravityRules']['allow'][:8])}...")
            print(f"  Claude allow      ({len(payload['claudePermissions']['allow'])}): {', '.join(payload['claudePermissions']['allow'][:8])}...")
        return 0

    return 1
