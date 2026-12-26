"""Backpressure command runner with timeout/stuck-loop breaker and skill supply-chain threat scanner."""

from __future__ import annotations

import argparse
import datetime
import functools
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from .core import (
    EMBED_CLI_REL,
    INLINE_CODE_RE,
    LOCK_REL,
    MANAGED_SAFE_COMMENT_RE,
    SHARDED_AGENTS_SKIP_DIRS,
    SKIP_WALK_DIRS,
    TASKS_REL,
    THIN_ROOT_SHIMS,
    _posix,
)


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
    timeout: int | None = 300,
) -> dict[str, Any]:
    target = target.resolve()
    if timeout is not None and int(timeout) < 0:
        raise SystemExit("Error: --timeout must be >= 0")
    eff_timeout: int | None = None if (timeout is None or int(timeout) == 0) else int(timeout)
    eff_label = (label or " ".join(cmd[:4])).strip()[:80] or "command"
    state_path = _run_state_path(target)
    if reset_loop and state_path.is_file():
        try:
            state_path.unlink()
        except OSError:
            pass

    t0 = time.monotonic()
    timed_out = False
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(target),
            capture_output=True,
            text=True,
            check=False,
            timeout=eff_timeout,
        )
        exit_code = int(proc.returncode)
        stdout = proc.stdout or ""
        stderr = proc.stderr or ""
        if stdout and stderr:
            combined = stdout + ("" if stdout.endswith("\n") else "\n") + stderr
        else:
            combined = stdout or stderr
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        exit_code = 124
        raw_out = exc.stdout or ""
        raw_err = exc.stderr or ""
        if isinstance(raw_out, bytes):
            raw_out = raw_out.decode("utf-8", errors="replace")
        if isinstance(raw_err, bytes):
            raw_err = raw_err.decode("utf-8", errors="replace")
        parts = [p.rstrip("\n") for p in (raw_out, raw_err) if p]
        partial = "\n".join(parts)
        diag = f"Command timed out after {eff_timeout}s"
        combined = f"{partial}\n{diag}\n" if partial else f"{diag}\n"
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
            "timedOut": False,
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
        "timedOut": timed_out,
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
        timeout=args.timeout,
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
        dirs[:] = sorted(d for d in dirs if d not in SHARDED_AGENTS_SKIP_DIRS)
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
        (target / ".claude/commands", "*.md"),
        (target / ".claude/agents", "*.md"),
        (target / ".windsurf/rules", "*.md"),
        (target / ".windsurf/workflows", "*.md"),
        (target / ".github/instructions", "*.instructions.md"),
        (target / ".github/prompts", "*.prompt.md"),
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
    else:
        # Direct skills directory (e.g., templates/core/.agents/skills) or standalone skill folder
        for root, dirs, files in os.walk(target):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_WALK_DIRS)
            if "SKILL.md" in files:
                skill_root = Path(root)
                skill_md = skill_root / "SKILL.md"
                add(skill_md, _posix(skill_md.relative_to(target)))
                for sub_name in ("scripts", "references", "assets"):
                    sub_dir = skill_root / sub_name
                    if sub_dir.is_dir():
                        for sroot, sdirs, sfiles in os.walk(sub_dir):
                            sdirs[:] = sorted(d for d in sdirs if d not in SKIP_WALK_DIRS)
                            for sfn in sorted(sfiles):
                                sfp = Path(sroot) / sfn
                                add(sfp, _posix(sfp.relative_to(target)))

    return collected


def _parse_skill_frontmatter_flags(file_path: Path, rel_label: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Validate optional boolean frontmatter keys `disable-model-invocation` and `user-invocable` on SKILL.md."""
    rel_p = _posix(rel_label)
    try:
        text = file_path.read_text(encoding="utf-8", errors="ignore").replace("\r\n", "\n").replace("\r", "\n")
    except OSError:
        return (
            {
                "file": rel_p,
                "name": file_path.parent.name,
                "disableModelInvocation": False,
                "userInvocable": True,
                "valid": True,
            },
            [],
        )

    lines = text.splitlines()
    fm_name = file_path.parent.name
    disable_model_inv: bool | None = False
    user_invocable: bool | None = True
    findings: list[dict[str, Any]] = []

    if len(lines) >= 3 and lines[0].strip() == "---":
        end_idx = -1
        for i in range(1, len(lines)):
            if lines[i].strip() == "---":
                end_idx = i
                break
        if end_idx != -1:
            for idx in range(1, end_idx):
                ln = lines[idx]
                if not ln.strip() or ln.lstrip().startswith("#"):
                    continue
                m = re.match(r"^([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*)$", ln)
                if not m:
                    continue
                key = m.group(1)
                raw_val = m.group(2).strip()
                if key == "name" and raw_val:
                    unq = raw_val[1:-1] if (len(raw_val) >= 2 and raw_val[0] == raw_val[-1] and raw_val[0] in ("'", '"')) else raw_val
                    if unq.strip():
                        fm_name = unq.strip()
                elif key in ("disable-model-invocation", "user-invocable"):
                    # Strip trailing inline YAML comment if unquoted
                    clean_raw = re.sub(r"\s+#.*$", "", raw_val).strip()
                    if clean_raw == "true":
                        parsed_bool: bool | None = True
                    elif clean_raw == "false":
                        parsed_bool = False
                    else:
                        parsed_bool = None
                        findings.append(
                            {
                                "severity": "HIGH",
                                "rule": "invalid-skill-frontmatter-bool",
                                "file": rel_p,
                                "line": idx + 1,
                                "key": key,
                                "value": raw_val,
                                "message": (
                                    f"Frontmatter key '{key}' must be a YAML boolean (true or false), "
                                    f"got {raw_val!r}"
                                ),
                            }
                        )
                    if key == "disable-model-invocation":
                        disable_model_inv = parsed_bool
                    else:
                        user_invocable = parsed_bool

    meta = {
        "file": rel_p,
        "name": fm_name,
        "disableModelInvocation": disable_model_inv,
        "userInvocable": user_invocable,
        "valid": not findings,
    }
    return meta, findings


def _evaluate_scan_skills(target: Path, kit_root: Path | None = None) -> dict[str, Any]:
    target = target.resolve()
    files = _collect_skill_scan_targets(target, kit_root=kit_root)
    findings: list[dict[str, Any]] = []
    skills_meta: list[dict[str, Any]] = []
    for fpath, rel_label in files:
        findings.extend(_scan_file_for_skill_threats(fpath, rel_label))
        if fpath.name == "SKILL.md":
            smeta, sfindings = _parse_skill_frontmatter_flags(fpath, rel_label)
            skills_meta.append(smeta)
            findings.extend(sfindings)

    critical = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    return {
        "ok": not findings,
        "target": str(target),
        "scannedFiles": len(files),
        "counts": {"critical": critical, "high": high, "total": len(findings)},
        "skills": skills_meta,
        "findings": findings,
    }


scan_skills_dir = _evaluate_scan_skills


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
