#!/usr/bin/env python3
"""Deterministic zero-dependency single-file bundler for src/interlinked/ -> interlinked.py.

Usage:
    python scripts/build_bundle.py          # Rebuild interlinked.py from src/interlinked/*.py
    python scripts/build_bundle.py --check  # Verify interlinked.py matches src/interlinked/*.py (exit 1 on drift)
"""

from __future__ import annotations

import argparse
import ast
import sys
from pathlib import Path

MODULE_ORDER: tuple[str, ...] = (
    "core.py",
    "apply_and_verify.py",
    "mcp_server.py",
    "upgrade_and_budget.py",
    "guard_and_hooks_install.py",
    "autonomy.py",
    "runtime_hooks.py",
    "run_and_scan.py",
    "map_and_impact.py",
    "tasks_and_doctor.py",
    "inspect_and_ci.py",
    "pr_and_fragments.py",
    "init_and_orchestrate.py",
    "ui_and_tui.py",
    "cli.py",
)

BUNDLE_DOCSTRING = (
    '"""interlinked CLI: deterministic init, apply, inspect, orchestrate, autonomy '
    "(incl. simulate, homograph guard, fail-closed config), hook, receipt, emit-mcp, "
    "schema, ui, TUI wizard, check, check-update, verify, budget, guard, pr-check, "
    "fragment (incl. preview), posture, install-hooks, cochange, impact, validate-pack, "
    "run, scan-skills, map, tasks (with --owner-pid lease liveness), doctor, emit-ci, "
    'upgrade, and 18-tool read-only MCP server."""'
)


def _is_main_guard(node: ast.stmt) -> bool:
    """Return True if node is `if __name__ == "__main__":`."""
    if not isinstance(node, ast.If):
        return False
    test = node.test
    if not isinstance(test, ast.Compare) or len(test.ops) != 1 or len(test.comparators) != 1:
        return False
    if not isinstance(test.ops[0], ast.Eq):
        return False
    left, right = test.left, test.comparators[0]
    pair = (left, right)
    has_name = any(isinstance(x, ast.Name) and x.id == "__name__" for x in pair)
    has_main = any(isinstance(x, ast.Constant) and x.value == "__main__" for x in pair)
    return has_name and has_main


def _extract_module(
    path: Path,
    future_names: list[str],
    plain_imports: set[tuple[str, str | None]],
    from_imports: dict[str, set[tuple[str, str | None]]],
) -> str:
    """Parse one source module, collect top-level stdlib imports, and return stripped body."""
    raw = path.read_text(encoding="utf-8").replace("\r\n", "\n").replace("\r", "\n")
    lines = raw.split("\n")
    tree = ast.parse(raw, filename=str(path))

    skip_lines: set[int] = set()
    for idx, node in enumerate(tree.body):
        is_docstring = (
            idx == 0
            and isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        )
        if is_docstring:
            skip_lines.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
            continue

        if isinstance(node, ast.Import):
            for alias in node.names:
                plain_imports.add((alias.name, alias.asname))
            skip_lines.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
            continue

        if isinstance(node, ast.ImportFrom):
            if node.module == "__future__":
                for alias in node.names:
                    if alias.name not in future_names:
                        future_names.append(alias.name)
                skip_lines.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
                continue
            if node.level > 0:
                skip_lines.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
                continue
            if node.module:
                bucket = from_imports.setdefault(node.module, set())
                for alias in node.names:
                    bucket.add((alias.name, alias.asname))
                skip_lines.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
                continue

        if _is_main_guard(node):
            skip_lines.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
            continue

    kept = [line for lineno, line in enumerate(lines, start=1) if lineno not in skip_lines]
    while kept and not kept[0].strip():
        kept.pop(0)
    while kept and not kept[-1].strip():
        kept.pop()
    return "\n".join(kept)


def build_bundle_text(repo_root: Path) -> tuple[str, list[tuple[str, int]]]:
    """Assemble deterministic LF bundle text from src/interlinked/ modules."""
    pkg_dir = repo_root / "src" / "interlinked"
    future_names: list[str] = []
    plain_imports: set[tuple[str, str | None]] = set()
    from_imports: dict[str, set[tuple[str, str | None]]] = {}
    bodies: list[tuple[str, str]] = []
    stats: list[tuple[str, int]] = []

    for mod_name in MODULE_ORDER:
        mod_path = pkg_dir / mod_name
        if not mod_path.is_file():
            raise FileNotFoundError(f"Missing required source module: {mod_path}")
        body = _extract_module(mod_path, future_names, plain_imports, from_imports)
        bodies.append((mod_name, body))
        stats.append((mod_name, len(mod_path.read_text(encoding="utf-8").splitlines())))

    # Ensure `annotations` is always first in __future__ imports
    ordered_futures = ["annotations"] + sorted(n for n in future_names if n != "annotations")

    parts: list[str] = [
        "#!/usr/bin/env python3",
        BUNDLE_DOCSTRING,
        "# Auto-generated by scripts/build_bundle.py from src/interlinked/*.py; do not edit directly.",
        "",
        f"from __future__ import {', '.join(ordered_futures)}",
        "",
    ]

    for mod_name, asname in sorted(plain_imports, key=lambda item: (item[0], item[1] or "")):
        if asname:
            parts.append(f"import {mod_name} as {asname}")
        else:
            parts.append(f"import {mod_name}")

    for mod_name in sorted(from_imports):
        specs = sorted(from_imports[mod_name], key=lambda item: (item[0], item[1] or ""))
        rendered = [f"{name} as {asname}" if asname else name for name, asname in specs]
        parts.append(f"from {mod_name} import {', '.join(rendered)}")

    for mod_name, body in bodies:
        parts.append("")
        parts.append("")
        parts.append(f"# === MODULE: src/interlinked/{mod_name} ===")
        parts.append("")
        parts.append(body)

    parts.append("")
    parts.append("")
    parts.append('if __name__ == "__main__":')
    parts.append("    raise SystemExit(main())")
    parts.append("")

    return "\n".join(parts), stats


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build or verify single-file interlinked.py bundle from src/interlinked/*.py"
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Check whether interlinked.py matches src/interlinked/*.py without writing",
    )
    parser.add_argument(
        "--repo-root",
        default=str(Path(__file__).resolve().parent.parent),
        help="Repository root containing src/interlinked/ and interlinked.py",
    )
    args = parser.parse_args(argv)

    repo_root = Path(args.repo_root).resolve()
    bundle_path = repo_root / "interlinked.py"
    generated_text, stats = build_bundle_text(repo_root)
    generated_bytes = generated_text.encode("utf-8")

    if args.check:
        if not bundle_path.is_file():
            print(
                "interlinked.py is out of sync with src/interlinked/; run python scripts/build_bundle.py",
                file=sys.stderr,
            )
            return 1
        existing_norm = bundle_path.read_bytes().replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        if existing_norm != generated_bytes:
            print(
                "interlinked.py is out of sync with src/interlinked/; run python scripts/build_bundle.py",
                file=sys.stderr,
            )
            return 1
        print(
            f"OK: interlinked.py is in sync with src/interlinked/ "
            f"({len(stats)} modules, {len(generated_text.splitlines())} lines)."
        )
        return 0

    bundle_path.write_bytes(generated_bytes)
    print(
        f"Built {bundle_path.name} from {len(stats)} modules "
        f"({len(generated_text.splitlines())} lines, {len(generated_bytes)} bytes, LF)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
