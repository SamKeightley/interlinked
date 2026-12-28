"""Zero-token repository auto-inspector and SHA-pinned GitHub Actions CI workflow generator."""

from __future__ import annotations

import argparse
import fnmatch
import functools
import json
import os
import re
from pathlib import Path
from typing import Any

from .core import (
    SKIP_WALK_DIRS,
    VALID_POSTURES,
    _dedup,
    _detect_newline,
    _git,
    _glob_match,
    _load_manifest,
    _load_pack,
    _posix,
    _write_text,
)
from .guard_and_hooks_install import _has_glob_meta
from .map_and_impact import MAP_SOURCE_EXTS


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
    ".wit": "wasm-wasi",
    ".nix": "nix-and-hermetic-builds",
    ".ml": "functional-typed",
    ".mli": "functional-typed",
    ".hs": "functional-typed",
    ".gleam": "functional-typed",
    ".fs": "functional-typed",
    ".scala": "functional-typed",
}
INSPECT_MANIFEST_NAMES = {
    "cargo.toml", "package.json", "pyproject.toml", "requirements.txt", "go.mod",
    "cmakelists.txt", "build.zig.zon", "pubspec.yaml", "mix.exs", "pom.xml",
    "build.gradle", "build.gradle.kts", "package.swift",
}


@functools.lru_cache(maxsize=1)
def _inspect_signal_patterns() -> tuple[tuple[re.Pattern[str], tuple[str, ...]], ...]:
    return (
        (re.compile(r"(?<![a-z0-9])(?:wgpu|ash|webgl|cuda|opencl|simd)(?![a-z0-9])", re.I), ("systems-and-hardware",)),
        (re.compile(r"(?<![a-z0-9])(?:vulkan|directx|metal|shader|renderer)(?![a-z0-9])", re.I), ("graphics-rendering", "systems-and-hardware")),
        (re.compile(r"(?<![a-z0-9])(?:unity|unreal|godot|bevy|pygame|monogame)(?![a-z0-9])", re.I), ("game-engineering",)),
        (re.compile(r"(?<![a-z0-9])(?:tokio|libp2p|grpc|tonic|ws|websocket|quinn|quic|hyper)(?![a-z0-9])", re.I), ("networking-and-transport",)),
        (re.compile(r"(?<![a-z0-9])(?:sha2|ed25519|subtle|ring|rustls|crypto|cryptography|blake3|hmac|aead|chacha20|x25519)(?![a-z0-9])", re.I), ("crypto-and-protocols",)),
        (re.compile(r"(?<![a-z0-9])(?:react|next|vite|svelte|vue|tailwind|tailwindcss|astro|nuxt|remix)(?![a-z0-9])", re.I), ("web-engineering", "ui-engineering")),
        (re.compile(r"(?<![a-z0-9])(?:prisma|sqlalchemy|sqlx|diesel|alembic|drizzle|typeorm|flyway|psycopg|rusqlite)(?![a-z0-9])", re.I), ("data-and-storage", "data-migrations")),
        (re.compile(r"(?<![a-z0-9])(?:pulumi|helm|terraform|opentofu)(?![a-z0-9])", re.I), ("cloud-iac-and-finops",)),
        (re.compile(r"(?<![a-z0-9])(?:opentelemetry|prometheus|sentry|datadog)(?![a-z0-9])", re.I), ("observability",)),
        (re.compile(r"(?<![a-z0-9])(?:mcp|modelcontextprotocol|openai|anthropic|transformers|safetensors|onnx|langchain)(?![a-z0-9])", re.I), ("ai-and-agent-systems",)),
        (re.compile(r"(?<![a-z0-9])(?:nom|pest|tree-sitter|antlr|llvm|chumsky|winnow|lalrpop|z3)(?![a-z0-9])", re.I), ("parsers-compilers-and-provers",)),
        (re.compile(r"(?<![a-z0-9])(?:i18n|locale|unicode|grapheme|timezone|iso-?4217|currency)(?![a-z0-9])", re.I), ("i18n-time-and-text",)),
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


def _inspect_load_user_defaults(defaults_path: Path | None) -> tuple[dict[str, Any], str | None]:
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
    return user_defaults, defaults_source


def _inspect_read_manifests(target: Path) -> dict[str, Any]:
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
    return {
        "cargo_text": cargo_text,
        "pkg_json_text": pkg_json_text,
        "pkg_json": pkg_json,
        "pyproject_text": _read_bounded_text(target / "pyproject.toml") if (target / "pyproject.toml").is_file() else "",
        "req_txt": _read_bounded_text(target / "requirements.txt") if (target / "requirements.txt").is_file() else "",
        "gomod_text": _read_bounded_text(target / "go.mod") if (target / "go.mod").is_file() else "",
        "makefile_text": _read_bounded_text(target / "Makefile") if (target / "Makefile").is_file() else "",
        "justfile_text": _read_bounded_text(target / "justfile") if (target / "justfile").is_file() else "",
    }


def _inspect_classify_topology(
    target: Path,
    manifests: dict[str, Any],
    source_count: int,
) -> tuple[str, bool]:
    is_umbrella = (target / ".github" / ".git").exists() and not (target / ".git").exists()
    pkg_json = manifests["pkg_json"]
    cargo_text = manifests["cargo_text"]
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
    return topology, is_umbrella


def _inspect_detect_stacks(
    target: Path,
    manifest: dict[str, Any],
    all_files: list[str],
    file_names_set: set[str],
    dir_names_set: set[str],
    seen_exts: set[str],
) -> tuple[list[str], dict[str, str]]:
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

    for ext in sorted(seen_exts):
        mapped = EXT_TO_PACK_ID.get(ext)
        if mapped and mapped in valid_pack_ids and mapped not in matched_packs:
            matched_packs.append(mapped)

    return matched_packs, pack_name_by_id


def _inspect_collect_manifest_blobs(
    target: Path,
    manifests: dict[str, Any],
    all_files: list[str],
) -> str:
    manifest_blobs: list[str] = [
        manifests["cargo_text"],
        manifests["pkg_json_text"],
        manifests["pyproject_text"],
        manifests["req_txt"],
        manifests["gomod_text"],
    ]
    extra_manifests = 0
    for frel in all_files:
        if extra_manifests >= 12:
            break
        if "/" in frel and Path(frel).name.lower() in INSPECT_MANIFEST_NAMES:
            manifest_blobs.append(_read_bounded_text(target / frel, 32768))
            extra_manifests += 1
    return "\n".join(b for b in manifest_blobs if b)


def _inspect_detect_path_domain_signals(
    all_files: list[str],
    file_names_set: set[str],
    dir_names_set: set[str],
    seen_exts: set[str],
) -> tuple[list[str], bool, bool]:
    domains: list[str] = []
    shader_exts = {".wgsl", ".glsl", ".slang", ".hlsl", ".cu"}
    if seen_exts & shader_exts:
        domains.append("systems-and-hardware")
    if seen_exts & {".wgsl", ".glsl", ".slang", ".hlsl"}:
        domains.append("graphics-rendering")
    game_names = {"project.godot"}
    game_exts = {".unity", ".godot", ".uproject", ".tscn", ".pck"}
    if (
        seen_exts & game_exts
        or any(Path(f).name.lower() in game_names for f in all_files)
        or bool(dir_names_set & {"godot", "unity", "unreal"})
    ):
        domains.append("game-engineering")
    has_cloud_iac = bool(seen_exts & {".tf", ".tfvars"}) or any(
        Path(f).name in ("Chart.yaml", "Pulumi.yaml", "Pulumi.yml")
        or bool(set(Path(f).parts[:-1]) & {"k8s", "kubernetes", "helm", "terraform"})
        for f in all_files
    )
    if has_cloud_iac:
        domains.append("cloud-iac-and-finops")
    has_container_files = any(
        Path(f).name in ("Dockerfile", "Containerfile", "docker-compose.yml", "compose.yaml")
        for f in all_files
    )
    if has_container_files or any(f.startswith(".github/workflows/") for f in all_files):
        domains.append("devops-release")
    if any("migrations" in Path(f).parts for f in all_files):
        domains.extend(["data-and-storage", "data-migrations"])
    has_agent_harness = (
        "pack.schema.json" in file_names_set
        or ".mcp.json" in file_names_set
        or "evals" in dir_names_set
        or any(
            f.startswith("evals/")
            or Path(f).name in ("mcp_server.py", "mcp.py", "mcp_config.json")
            for f in all_files
        )
    )
    if has_agent_harness:
        domains.append("ai-and-agent-systems")
    return domains, has_cloud_iac, has_container_files


def _inspect_detect_domains(
    target: Path,
    manifest: dict[str, Any],
    user_defaults: dict[str, Any],
    all_files: list[str],
    file_names_set: set[str],
    dir_names_set: set[str],
    seen_exts: set[str],
    matched_packs: list[str],
    manifests: dict[str, Any],
) -> tuple[list[str], bool, bool]:
    valid_domain_ids = {d["id"] for d in manifest.get("domains", [])}
    rec_domains: list[str] = []
    if all_files or matched_packs:
        for base_d in ("testing-architecture", "architecture-health"):
            if base_d in valid_domain_ids:
                rec_domains.append(base_d)

    for user_d in user_defaults.get("defaultDomains", []):
        if isinstance(user_d, str) and user_d in valid_domain_ids:
            rec_domains.append(user_d)

    combined_manifests = _inspect_collect_manifest_blobs(target, manifests, all_files)
    path_domains, has_cloud_iac, has_container_files = _inspect_detect_path_domain_signals(
        all_files, file_names_set, dir_names_set, seen_exts
    )
    rec_domains.extend(path_domains)

    for sig_re, dom_tuple in _inspect_signal_patterns():
        if sig_re.search(combined_manifests):
            rec_domains.extend(dom_tuple)

    rec_domains = [d for d in _dedup(rec_domains) if d in valid_domain_ids]
    return rec_domains, has_cloud_iac, has_container_files


def _inspect_match_preset(
    manifest: dict[str, Any],
    rec_domains: list[str],
    has_cloud_iac: bool,
    has_container_files: bool,
) -> str | None:
    rec_set = set(rec_domains)
    base_domain_set = {"testing-architecture", "architecture-health"}
    generic_preset_domains = set(base_domain_set)
    if not (has_cloud_iac or has_container_files):
        generic_preset_domains.add("devops-release")

    best_preset: str | None = None
    best_score = 0.0
    best_spec_hits = 0
    for preset_id, pinfo in manifest.get("presets", {}).items():
        p_set = set(pinfo.get("domains", []))
        if not p_set:
            continue
        if preset_id == "cloud-infra-platform" and not (
            has_cloud_iac or has_container_files or "cloud-iac-and-finops" in rec_set
        ):
            continue
        shared = rec_set & p_set
        spec_hits = len(shared - generic_preset_domains)
        if spec_hits < 1:
            continue
        dice = (2.0 * len(shared)) / (len(rec_set) + len(p_set))
        if dice >= 0.6 and (dice > best_score or (dice == best_score and spec_hits > best_spec_hits)):
            best_score = dice
            best_spec_hits = spec_hits
            best_preset = preset_id
    return best_preset


def _inspect_commands_from_pkg_json(target: Path, pkg_json: dict[str, Any]) -> dict[str, str]:
    commands: dict[str, str] = {}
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
    return commands


def _inspect_commands_from_python(
    target: Path,
    pyproject_text: str,
    req_txt: str,
    commands: dict[str, str],
) -> None:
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


def _inspect_commands_from_make_and_pack(
    kit_root: Path,
    manifest: dict[str, Any],
    manifests: dict[str, Any],
    matched_packs: list[str],
    commands: dict[str, str],
) -> None:
    for runner_cmd, mk_text in (("just", manifests["justfile_text"]), ("make", manifests["makefile_text"])):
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

    if matched_packs:
        first_pack = _load_pack(kit_root, manifest, "packs", matched_packs[0])
        rc_map = first_pack.get("recommendedCommands") or {}
        if isinstance(rc_map, dict):
            for rc_key, cmd_slot in (
                ("singleTest", "CMD_TEST_SINGLE"),
                ("affectedTest", "CMD_TEST_AFFECTED"),
                ("fullTest", "CMD_TEST"),
                ("lint", "CMD_LINT"),
                ("typecheck", "CMD_TYPECHECK"),
            ):
                if rc_key in rc_map:
                    commands.setdefault(cmd_slot, str(rc_map[rc_key]))


def _inspect_extract_commands(
    target: Path,
    kit_root: Path,
    manifest: dict[str, Any],
    manifests: dict[str, Any],
    matched_packs: list[str],
) -> dict[str, str]:
    commands: dict[str, str] = {}
    pkg_json = manifests["pkg_json"]
    cargo_text = manifests["cargo_text"]
    pyproject_text = manifests["pyproject_text"]
    req_txt = manifests["req_txt"]
    gomod_text = manifests["gomod_text"]

    if pkg_json:
        commands.update(_inspect_commands_from_pkg_json(target, pkg_json))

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
        _inspect_commands_from_python(target, pyproject_text, req_txt, commands)

    if gomod_text:
        commands.setdefault("CMD_INSTALL", "go mod download")
        commands.setdefault("CMD_DEV", "go run ./...")
        commands.setdefault("CMD_TEST_SINGLE", "go test -race -v -run <TestName> ./<pkg>")
        commands.setdefault("CMD_TEST_AFFECTED", "go test -race ./<pkg>/...")
        commands.setdefault("CMD_TEST", "go test -race ./...")
        commands.setdefault("CMD_LINT", "go vet ./...")
        commands.setdefault("CMD_TYPECHECK", "go build ./...")
        commands.setdefault("CMD_BUILD", "go build ./...")

    _inspect_commands_from_make_and_pack(kit_root, manifest, manifests, matched_packs, commands)

    for cmd_key in (
        "CMD_INSTALL", "CMD_DEV", "CMD_TEST_SINGLE", "CMD_TEST_AFFECTED",
        "CMD_TEST", "CMD_LINT", "CMD_TYPECHECK", "CMD_BUILD",
    ):
        commands.setdefault(cmd_key, "TBD — populate after first module/test is added")
    return commands


def _inspect_detect_traits(
    target: Path,
    manifests: dict[str, Any],
    all_files_set: set[str],
    source_files: list[str],
    source_count: int,
) -> dict[str, bool]:
    cargo_text = manifests["cargo_text"]
    pkg_json = manifests["pkg_json"]
    pyproject_text = manifests["pyproject_text"]
    req_txt = manifests["req_txt"]
    gomod_text = manifests["gomod_text"]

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
    return {
        "cleanRoomZeroDeps": clean_room_zero_deps,
        "noStd": no_std,
        "forbidUnsafe": forbid_unsafe,
    }


def _inspect_detect_candidates(target: Path, source_files: list[str]) -> tuple[list[str], list[str]]:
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

    ws_sub_buckets = {k: v for k, v in bucket_counts.items() if "/" in k}
    cand_pool = ws_sub_buckets if ws_sub_buckets else {k: v for k, v in bucket_counts.items() if v >= 3}
    sharded_candidates = [
        k for k, _ in sorted(cand_pool.items(), key=lambda kv: (-kv[1], kv[0]))[:3]
    ]
    cursor_ignore_candidates = [d for d in CURSOR_IGNORE_CANDIDATES if (target / d).exists()]
    return sharded_candidates, cursor_ignore_candidates


def _inspect_resolve_shims_and_options(
    manifest: dict[str, Any],
    user_defaults: dict[str, Any],
    is_umbrella: bool,
) -> dict[str, Any]:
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
    return {
        "shims": shims,
        "posture": posture,
        "emit_glob": bool(user_defaults.get("emitGlobShims", False)),
        "multi_agent_default": True if user_defaults.get("multiAgentDefault") is True else False,
        "emit_commands": bool(user_defaults.get("emitCommands", False)),
        "emit_agents": bool(user_defaults.get("emitAgents", False)),
    }


def _inspect_detect_project_name(target: Path, manifests: dict[str, Any]) -> str:
    pkg_json = manifests["pkg_json"]
    cargo_text = manifests["cargo_text"]
    pyproject_text = manifests["pyproject_text"]
    gomod_text = manifests["gomod_text"]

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
    return project_name


def _inspect_build_summary(
    target: Path,
    topology: str,
    source_count: int,
    matched_packs: list[str],
    pack_name_by_id: dict[str, str],
    rec_domains: list[str],
    best_preset: str | None,
    options: dict[str, Any],
    commands: dict[str, str],
    traits: dict[str, bool],
    sharded_candidates: list[str],
    cursor_ignore_candidates: list[str],
    defaults_source: str | None,
    project_name: str,
) -> dict[str, Any]:
    tech_stack = (
        ", ".join(pack_name_by_id.get(pid, pid) for pid in matched_packs)
        if matched_packs
        else "General / Polyglot"
    )
    invariant_lines: list[str] = []
    if traits["cleanRoomZeroDeps"]:
        invariant_lines.append("- Zero external runtime dependencies unless explicitly approved.")
    if traits["noStd"]:
        invariant_lines.append("- Preserve `#![no_std]` compatibility across core crates.")
    if traits["forbidUnsafe"]:
        invariant_lines.append("- Preserve `#![forbid(unsafe_code)]` across production crates.")
    if not invariant_lines:
        invariant_lines.append("- Enforce boundaries and verification gates defined in `AGENTS.md` and `.agents/`.")

    vars_template: dict[str, Any] = {
        "preset": best_preset,
        "packs": matched_packs,
        "domains": rec_domains,
        "shims": options["shims"],
        "posture": options["posture"],
        "multiAgentDefault": options["multi_agent_default"],
        "emitGlobShims": options["emit_glob"],
        "emitCommands": options["emit_commands"],
        "emitAgents": options["emit_agents"],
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
        "shims": options["shims"],
        "posture": options["posture"],
        "multiAgentDefault": options["multi_agent_default"],
        "emitCommands": options["emit_commands"],
        "emitAgents": options["emit_agents"],
        "commands": commands,
        "traits": traits,
        "shardedCandidates": sharded_candidates,
        "cursorIgnoreCandidates": cursor_ignore_candidates,
        "defaultsSource": defaults_source,
        "varsTemplate": vars_template,
    }


def _evaluate_inspect(
    target: Path,
    kit_root: Path,
    defaults_path: Path | None = None,
) -> dict[str, Any]:
    target = target.resolve()
    kit_root = kit_root.resolve()
    manifest = _load_manifest(kit_root)

    user_defaults, defaults_source = _inspect_load_user_defaults(defaults_path)

    all_files, all_dirs = _discover_inspect_paths(target)
    all_files_set = set(all_files)
    file_names_set = {Path(f).name for f in all_files}
    dir_names_set = {Path(d).name for d in all_dirs}
    source_files = [f for f in all_files if Path(f).suffix.lower() in INSPECT_SOURCE_EXTS]
    source_count = len(source_files)
    seen_exts = {Path(f).suffix.lower() for f in source_files}

    manifests = _inspect_read_manifests(target)
    topology, is_umbrella = _inspect_classify_topology(target, manifests, source_count)
    matched_packs, pack_name_by_id = _inspect_detect_stacks(
        target, manifest, all_files, file_names_set, dir_names_set, seen_exts
    )
    rec_domains, has_cloud_iac, has_container_files = _inspect_detect_domains(
        target, manifest, user_defaults, all_files, file_names_set, dir_names_set, seen_exts, matched_packs, manifests
    )
    best_preset = _inspect_match_preset(manifest, rec_domains, has_cloud_iac, has_container_files)
    commands = _inspect_extract_commands(target, kit_root, manifest, manifests, matched_packs)
    traits = _inspect_detect_traits(target, manifests, all_files_set, source_files, source_count)
    sharded_candidates, cursor_ignore_candidates = _inspect_detect_candidates(target, source_files)
    options = _inspect_resolve_shims_and_options(manifest, user_defaults, is_umbrella)
    project_name = _inspect_detect_project_name(target, manifests)

    return _inspect_build_summary(
        target,
        topology,
        source_count,
        matched_packs,
        pack_name_by_id,
        rec_domains,
        best_preset,
        options,
        commands,
        traits,
        sharded_candidates,
        cursor_ignore_candidates,
        defaults_source,
        project_name,
    )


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
