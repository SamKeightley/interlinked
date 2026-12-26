"""Zero-dependency Personalized PageRank structural repo map and blast-radius/test impact analyzer."""

from __future__ import annotations

import argparse
import ast
import functools
import json
import os
import re
from pathlib import Path
from typing import Any

from .core import (
    EMBED_CLI_REL,
    SKIP_WALK_DIRS,
    _dedup,
    _git,
    _git_changed_files,
    _glob_match,
    _posix,
)
from .apply_and_verify import _evaluate_cochange
from .upgrade_and_budget import _estimate_tokens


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
