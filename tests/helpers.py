"""Shared test helpers, fixtures, and constants for the interlinked unittest suite."""

from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
KIT_ROOT = ROOT
SCRIPT = ROOT / "interlinked.py"
SUBPROCESS_TIMEOUT = 60

if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import interlinked  # noqa: E402


def sample_placeholders() -> dict[str, str]:
    return {
        "PROJECT_NAME": "Acme Core",
        "PROJECT_SUMMARY": "Deterministic high-assurance protocol library.",
        "TECH_STACK": "Rust 1.84, Python 3.12",
        "CMD_INSTALL": "cargo fetch",
        "CMD_DEV": "cargo check",
        "CMD_TEST_SINGLE": "cargo test test_parse -- --nocapture",
        "CMD_TEST_AFFECTED": "cargo test -p acme-core",
        "CMD_TEST": "cargo test --all-targets",
        "CMD_LINT": "cargo clippy --all-targets -- -D warnings",
        "CMD_TYPECHECK": "cargo check --all-targets",
        "CMD_BUILD": "cargo build --release",
        "CANONICAL_EXAMPLE_ROWS": "| Parser | `src/parser.rs` |",
        "LEGACY_QUARANTINE": "None (greenfield)",
        "KNOWN_LANDMINES": "- Never panic on untrusted input frames.",
        "ARCHITECTURE_OVERVIEW": "Pure functional core with thin I/O adapter.",
        "KEY_INVARIANTS": "- Bounded allocation per frame (<= 64 KiB).",
    }


def run_cli(*argv: str) -> tuple[int, str]:
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = interlinked.main(list(argv))
    return rc, buf.getvalue()


def write_vars(path: Path, payload: dict[str, Any]) -> Path:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def run_git(
    repo: Path,
    *args: str,
    text: bool = True,
    check: bool = True,
    timeout: int = SUBPROCESS_TIMEOUT,
) -> subprocess.CompletedProcess[Any]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=text,
        check=check,
        timeout=timeout,
    )


def make_git_repo(
    repo: Path,
    *,
    branch: str = "main",
    email: str = "test@example.com",
    name: str = "Test User",
) -> Path:
    repo.mkdir(parents=True, exist_ok=True)
    run_git(repo, "init", "-b", branch)
    run_git(repo, "config", "user.email", email)
    run_git(repo, "config", "user.name", name)
    run_git(repo, "config", "commit.gpgsign", "false")
    run_git(repo, "config", "core.autocrlf", "false")
    return repo


def init_repo(
    repo: Path,
    *,
    kit_root: Path = KIT_ROOT,
    extra_args: list[str] | None = None,
) -> tuple[int, str]:
    argv = ["init", "--target", str(repo), "--kit-root", str(kit_root), "--json"]
    if extra_args:
        argv.extend(extra_args)
    return run_cli(*argv)


# Backwards-compatible aliases used by migrated test methods
_sample_placeholders = sample_placeholders
_run_cli = run_cli
_write_vars = write_vars
