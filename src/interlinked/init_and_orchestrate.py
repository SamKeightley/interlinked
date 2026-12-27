"""Zero-JSON one-command bootstrap (init) and multi-agent disjoint shard orchestrator."""

from __future__ import annotations

import argparse
import datetime
import json
import re
from pathlib import Path
from typing import Any

from .core import (
    FENCE_RE,
    LOCK_REL,
    PLACEHOLDER_RE,
    TASKS_REL,
    VALID_POSTURES,
    _dedup,
    _detect_newline,
    _did_you_mean,
    _git,
    _git_changed_files,
    _load_manifest,
    _posix,
    _write_text,
)
from .apply_and_verify import _apply_from_config, _evaluate_cochange, _evaluate_verify
from .upgrade_and_budget import _load_posture
from .guard_and_hooks_install import (
    _globs_overlap,
    _has_glob_meta,
    _is_constitution_path,
    _is_governance_companion_path,
    _lease_matches_file,
    _norm_lease_glob,
)
from .map_and_impact import (
    _build_repo_graph,
    _discover_source_files,
    _evaluate_impact,
    _extract_target_stem,
    _is_test_file,
    _test_matches_stem,
)
from .tasks_and_doctor import (
    VALID_TASK_STATUSES,
    _evaluate_tasks_read,
    _find_task_cycles,
    _load_tasks_doc,
    _save_tasks_doc,
    _tasks_path,
)
from .inspect_and_ci import (
    INSPECT_SOURCE_EXTS,
    _discover_inspect_paths,
    _evaluate_inspect,
    _read_bounded_text,
)
from .pr_and_fragments import _evaluate_pr_check


# ---------------------------------------------------------------------------
# 8. Zero-JSON One-Command Bootstrap (init) & Global Defaults Saver
# ---------------------------------------------------------------------------


def _scrub_placeholder_tokens(text: str) -> str:
    return PLACEHOLDER_RE.sub(lambda m: m.group(0).strip("{}"), text)


def _extract_project_summary(target: Path) -> str:
    fallback = "Repository governed by interlinked engineering baseline."
    for rname in ("README.md", "readme.md", "Readme.md"):
        rp = target / rname
        if not rp.is_file():
            continue
        raw = _read_bounded_text(rp, 16384)
        if not raw:
            continue
        cleaned = FENCE_RE.sub("", raw)
        cleaned = re.sub(r"<!--.*?-->", "", cleaned, flags=re.S)
        paragraphs: list[list[str]] = []
        quote_paragraphs: list[list[str]] = []
        cur: list[str] = []
        cur_q: list[str] = []
        for raw_ln in cleaned.splitlines():
            s = raw_ln.strip()
            if not s:
                if cur:
                    paragraphs.append(cur)
                    cur = []
                if cur_q:
                    quote_paragraphs.append(cur_q)
                    cur_q = []
                continue
            if s.startswith(("#", "|", "---", "***", "===", "<p", "</p", "<div", "</div", "<img", "<a ", "![", "[![")):
                if cur:
                    paragraphs.append(cur)
                    cur = []
                continue
            if re.fullmatch(r"(?:\[!\[[^\]]*\]\([^)]*\)\]\([^)]*\)|!\[[^\]]*\]\([^)]*\)|\s)+", s):
                continue
            if s.startswith(">"):
                q_body = s.lstrip(">").strip()
                if q_body and not q_body.startswith("[!"):
                    cur_q.append(q_body)
                continue
            if s.startswith(("- ", "* ")) and len(cur) == 0:
                continue
            cur.append(s)
        if cur:
            paragraphs.append(cur)
        if cur_q:
            quote_paragraphs.append(cur_q)

        for cand_list in (paragraphs, quote_paragraphs):
            for para in cand_list:
                joined = " ".join(para)
                joined = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", joined)
                joined = " ".join(joined.split()).strip()
                joined = _scrub_placeholder_tokens(joined)
                if len(joined) >= 12:
                    return (joined[:217].rstrip() + "...") if len(joined) > 220 else joined

    pkg_path = target / "package.json"
    if pkg_path.is_file():
        try:
            pj = json.loads(_read_bounded_text(pkg_path, 32768))
            if isinstance(pj, dict) and isinstance(pj.get("description"), str) and pj["description"].strip():
                desc = _scrub_placeholder_tokens(" ".join(pj["description"].split()))
                if desc:
                    return desc[:220]
        except json.JSONDecodeError:
            pass

    for toml_name in ("Cargo.toml", "pyproject.toml"):
        tp = target / toml_name
        if tp.is_file():
            txt = _read_bounded_text(tp, 32768)
            m = re.search(r'(?m)^\s*description\s*=\s*"([^"\r\n]+)"', txt)
            if m and m.group(1).strip():
                desc = _scrub_placeholder_tokens(" ".join(m.group(1).split()))
                if desc:
                    return desc[:220]

    return fallback


def _build_canonical_example_rows(target: Path) -> str:
    all_files, _ = _discover_inspect_paths(target)
    src_files = [
        f
        for f in all_files
        if Path(f).suffix.lower() in INSPECT_SOURCE_EXTS
        and not _is_governance_companion_path(f)
    ]
    if not src_files:
        return "| Core Module | `src/` (populate as first module lands) |"

    non_tests = [f for f in src_files if not _is_test_file(f)]
    tests = [f for f in src_files if _is_test_file(f)]

    def _rank_source(rel: str) -> tuple[int, int, str]:
        parts = Path(rel).parts
        preferred_top = 0 if (parts and parts[0] in ("src", "crates", "packages", "lib", "app", "pkg")) else 1
        return (preferred_top, len(parts), rel)

    non_tests.sort(key=_rank_source)
    tests.sort(key=lambda r: (len(Path(r).parts), r))

    rows: list[str] = []
    if non_tests:
        f0 = non_tests[0]
        stem0 = Path(f0).stem.lower()
        lbl0 = "Entrypoint" if stem0 in ("main", "lib", "mod", "index", "app", "cli") else "Core Module"
        rows.append(f"| {lbl0} | `{f0}` |")
    if tests:
        rows.append(f"| Test Suite | `{tests[0]}` |")
    elif len(non_tests) >= 2:
        f1 = non_tests[1]
        stem1 = _scrub_placeholder_tokens(Path(f1).stem.replace("_", " ").replace("-", " ").title()) or "Module"
        rows.append(f"| {stem1} | `{f1}` |")

    return "\n".join(rows) if rows else "| Core Module | `src/` (populate as first module lands) |"


def _evaluate_init(
    target: Path,
    kit_root: Path,
    *,
    preset_override: str | None = None,
    packs_override: list[str] | None = None,
    domains_override: list[str] | None = None,
    shims_override: list[str] | None = None,
    posture_override: str | None = None,
    single_agent: bool = False,
    multi_agent_override: bool | None = None,
    emit_commands: bool = False,
    emit_agents: bool = False,
    no_emit_agents: bool = False,
    emit_glob_shims: bool = False,
    stealth: bool = False,
    save_defaults: bool = False,
    defaults_path: Path | None = None,
    dry_run: bool = False,
    force: bool = False,
    quiet: bool = False,
    vendor_fallback: bool = False,
) -> tuple[int, dict[str, Any]]:
    target = target.resolve()
    kit_root = kit_root.resolve()
    manifest = _load_manifest(kit_root)

    inspect_defaults: Path | None = None
    if defaults_path is not None:
        dp = defaults_path.expanduser().resolve()
        if dp.is_file():
            inspect_defaults = dp
        elif not save_defaults:
            raise SystemExit(f"Error: defaults file not found: {dp}")

    ins = _evaluate_inspect(target, kit_root=kit_root, defaults_path=inspect_defaults)
    vtpl = dict(ins["varsTemplate"])
    placeholders = dict(vtpl["placeholders"])

    valid_packs = [p["id"] for p in manifest.get("packs", [])]
    valid_domains = [d["id"] for d in manifest.get("domains", [])]
    valid_presets = manifest.get("presets", {})
    valid_shims = [s["id"] for s in manifest.get("shims", [])]
    pack_name_by_id = {p["id"]: p.get("name", p["id"]) for p in manifest.get("packs", [])}

    preset_name = preset_override if preset_override is not None else vtpl.get("preset")
    if preset_name:
        if preset_name not in valid_presets:
            hint = _did_you_mean(preset_name, valid_presets.keys())
            raise SystemExit(f"Error: unknown preset '{preset_name}'{hint}")

    if packs_override is not None:
        for pid in packs_override:
            if pid not in valid_packs:
                hint = _did_you_mean(pid, valid_packs)
                raise SystemExit(f"Error: unknown pack '{pid}' in manifest.json{hint}")
        packs = _dedup(list(packs_override))
        placeholders["TECH_STACK"] = (
            ", ".join(pack_name_by_id.get(pid, pid) for pid in packs) if packs else "General / Polyglot"
        )
    else:
        packs = list(vtpl.get("packs", []))

    if domains_override is not None:
        for did in domains_override:
            if did not in valid_domains:
                hint = _did_you_mean(did, valid_domains)
                raise SystemExit(f"Error: unknown domain '{did}' in manifest.json{hint}")
        domains = _dedup(list(domains_override))
    else:
        domains = list(vtpl.get("domains", []))

    if preset_name:
        domains = _dedup(list(valid_presets[preset_name].get("domains", [])) + domains)

    if shims_override is not None:
        for sid in shims_override:
            if sid not in valid_shims:
                hint = _did_you_mean(sid, valid_shims)
                raise SystemExit(f"Error: unknown shim '{sid}' in manifest.json{hint}")
        shims = _dedup(list(shims_override))
    else:
        shims = list(vtpl.get("shims", ["claude", "cursor", "copilot"]))

    posture = (posture_override or vtpl.get("posture") or "standard").strip().lower()
    if posture not in VALID_POSTURES:
        raise SystemExit(f"Error: invalid posture '{posture}' (expected one of {', '.join(VALID_POSTURES)})")

    if single_agent:
        multi_agent = False
    elif multi_agent_override is not None:
        multi_agent = bool(multi_agent_override)
    else:
        multi_agent = bool(vtpl.get("multiAgentDefault", False))

    eff_emit_commands = bool(emit_commands or vtpl.get("emitCommands", False))
    if no_emit_agents:
        eff_emit_agents = False
    elif emit_agents:
        eff_emit_agents = True
    else:
        eff_emit_agents = bool(vtpl.get("emitAgents", False))
    eff_emit_glob = bool(emit_glob_shims or vtpl.get("emitGlobShims", False))
    eff_stealth = bool(stealth or vtpl.get("stealth", False))

    placeholders["PROJECT_NAME"] = _scrub_placeholder_tokens(str(placeholders.get("PROJECT_NAME") or target.name or "project"))
    placeholders["PROJECT_SUMMARY"] = _extract_project_summary(target)
    placeholders["CANONICAL_EXAMPLE_ROWS"] = _build_canonical_example_rows(target)

    legacy_dirs = [d for d in ("legacy", "deprecated", "old", "archive") if (target / d).is_dir()]
    if legacy_dirs:
        placeholders["LEGACY_QUARANTINE"] = (
            ", ".join(f"`{d}/`" for d in legacy_dirs) + " — legacy surface; do not imitate in new modules."
        )
    else:
        placeholders["LEGACY_QUARANTINE"] = "None (greenfield / no quarantined legacy directories)."

    landmines: list[str] = []
    traits = ins.get("traits", {})
    if traits.get("noStd"):
        landmines.append("- Core crates enforce `#![no_std]`; avoid `std` imports in core paths.")
    if traits.get("forbidUnsafe"):
        landmines.append("- Production code enforces `#![forbid(unsafe_code)]`.")
    if ins.get("topology") == "multi-repo-umbrella":
        landmines.append("- `.github/` is a separate git repository; keep root commits outside `.github/`.")
    cmd_vals = [
        str(placeholders.get(k, ""))
        for k in (
            "CMD_INSTALL",
            "CMD_DEV",
            "CMD_TEST_SINGLE",
            "CMD_TEST_AFFECTED",
            "CMD_TEST",
            "CMD_LINT",
            "CMD_TYPECHECK",
            "CMD_BUILD",
        )
    ]
    if any(v.startswith("TBD") or v == "N/A" for v in cmd_vals):
        landmines.append("- Project test/lint commands are TBD; populate `AGENTS.md` Commands after the first module lands.")
    if not landmines:
        landmines.append("- None recorded yet.")
    placeholders["KNOWN_LANDMINES"] = "\n".join(landmines)

    for ph_k, ph_v in list(placeholders.items()):
        placeholders[ph_k] = _scrub_placeholder_tokens(str(ph_v))

    cfg: dict[str, Any] = {
        "preset": preset_name,
        "packs": packs,
        "domains": domains,
        "shims": shims,
        "posture": posture,
        "multiAgentDefault": multi_agent,
        "emitCommands": eff_emit_commands,
        "emitAgents": eff_emit_agents,
        "emitGlobShims": eff_emit_glob,
        "stealth": eff_stealth,
        "placeholders": placeholders,
        "embedCli": bool(vendor_fallback),
        "vendorFallback": bool(vendor_fallback),
    }

    saved_defaults_str: str | None = None
    if save_defaults:
        save_p = (
            defaults_path.expanduser().resolve()
            if defaults_path is not None
            else (Path.home() / ".interlinked.json")
        )
        existing_def: dict[str, Any] = {}
        if save_p.is_file():
            try:
                loaded_d = json.loads(save_p.read_text(encoding="utf-8"))
                if isinstance(loaded_d, dict):
                    existing_def = loaded_d
            except (OSError, json.JSONDecodeError):
                pass
        existing_def.update(
            {
                "shims": shims,
                "posture": posture,
                "multiAgentDefault": multi_agent,
                "emitCommands": eff_emit_commands,
                "emitAgents": eff_emit_agents,
                "emitGlobShims": eff_emit_glob,
                "defaultDomains": domains,
            }
        )
        _write_text(save_p, json.dumps(existing_def, indent=2) + "\n", _detect_newline(target), dry_run=dry_run)
        saved_defaults_str = str(save_p)
        if not quiet:
            print(f"{'WOULD WRITE' if dry_run else 'WRITE'}: {save_p}")

    rc, apply_res = _apply_from_config(
        kit_root,
        target,
        cfg,
        posture_arg=posture,
        stealth_arg=eff_stealth,
        dry_run=dry_run,
        emit_glob_arg=eff_emit_glob,
        single_agent_arg=not multi_agent,
        emit_commands_arg=eff_emit_commands,
        emit_agents_arg=eff_emit_agents,
        no_emit_agents_arg=not eff_emit_agents,
        force_arg=force,
        quiet=quiet,
    )
    summary_payload: dict[str, Any] = {
        "ok": rc == 0,
        "target": str(target),
        "topology": ins["topology"],
        "preset": preset_name,
        "packs": packs,
        "domains": domains,
        "shims": shims,
        "posture": posture,
        "multiAgentDefault": multi_agent,
        "emitCommands": eff_emit_commands,
        "emitAgents": eff_emit_agents,
        "emitGlobShims": eff_emit_glob,
        "stealth": eff_stealth,
        "dryRun": dry_run,
        "savedDefaultsPath": saved_defaults_str,
        "placeholders": placeholders,
        "writtenFiles": apply_res.get("writtenFiles", []),
    }
    return rc, summary_payload


def cmd_init(args: argparse.Namespace) -> int:
    packs_ov = [x.strip() for x in args.packs.split(",") if x.strip()] if args.packs is not None else None
    domains_ov = [x.strip() for x in args.domains.split(",") if x.strip()] if args.domains is not None else None
    shims_ov = [x.strip() for x in args.shims.split(",") if x.strip()] if args.shims is not None else None
    def_path = Path(args.defaults_path) if args.defaults_path else None
    rc, payload = _evaluate_init(
        Path(args.target),
        Path(args.kit_root),
        preset_override=args.preset,
        packs_override=packs_ov,
        domains_override=domains_ov,
        shims_override=shims_ov,
        posture_override=args.posture,
        single_agent=bool(args.single_agent),
        emit_commands=bool(args.emit_commands),
        emit_agents=bool(args.emit_agents),
        no_emit_agents=bool(args.no_emit_agents),
        emit_glob_shims=bool(args.emit_glob_shims),
        stealth=bool(args.stealth),
        save_defaults=bool(args.save_defaults),
        defaults_path=def_path,
        dry_run=bool(args.dry_run),
        force=bool(args.force),
        quiet=bool(args.json),
        vendor_fallback=bool(getattr(args, "vendor_fallback", False)),
    )
    if args.json:
        print(json.dumps(payload, indent=2))
    return rc


# ---------------------------------------------------------------------------
# 9. Deterministic Multi-Agent Orchestrator (orchestrate plan | verify | status)
# ---------------------------------------------------------------------------

CONTRACT_EXTS = {".h", ".hpp", ".hh", ".proto", ".graphql", ".gql", ".avsc", ".fbs", ".capnp"}
CONTRACT_STEMS = {
    "types", "type", "schema", "schemas", "contract", "contracts",
    "interface", "interfaces", "protocol", "protocols", "openapi",
}


def _is_contract_or_schema_file(rel_posix: str) -> bool:
    rel = _posix(rel_posix)
    name_low = Path(rel).name.lower()
    if name_low.endswith(".d.ts"):
        return True
    p = Path(name_low)
    if p.suffix in CONTRACT_EXTS:
        return True
    stem = p.stem
    if stem in CONTRACT_STEMS:
        return True
    return stem.endswith(("_types", "_schema", "_schemas", "_contract", "_contracts", ".schema", ".types"))


def _mine_cochange_couplings(
    target: Path,
    min_commits: int = 2,
    min_confidence: float = 0.6,
    max_commits: int = 200,
) -> list[dict[str, Any]]:
    chk = _git(target, "rev-parse", "--is-inside-work-tree")
    if not chk or chk.returncode != 0:
        return []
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
        return []

    file_counts: dict[str, int] = {}
    co_counts: dict[tuple[str, str], int] = {}
    for block in log_res.stdout.split("---COMMIT---"):
        files = sorted(set(_posix(ln.strip()) for ln in block.splitlines() if ln.strip()))
        if not files or len(files) > 30:
            continue
        for f in files:
            file_counts[f] = file_counts.get(f, 0) + 1
        for i, a in enumerate(files):
            for b in files[i + 1 :]:
                co_counts[(a, b)] = co_counts.get((a, b), 0) + 1

    couplings: list[dict[str, Any]] = []
    for (a, b), co in sorted(co_counts.items()):
        if co < min_commits:
            continue
        ca, cb = file_counts.get(a, 0), file_counts.get(b, 0)
        if ca == 0 or cb == 0:
            continue
        conf_a = co / ca
        conf_b = co / cb
        max_conf = max(conf_a, conf_b)
        if max_conf < min_confidence:
            continue
        if not (target / a).is_file() or not (target / b).is_file():
            continue
        if _is_governance_companion_path(a) or _is_governance_companion_path(b):
            continue
        couplings.append(
            {
                "fileA": a,
                "fileB": b,
                "coChanges": co,
                "confidence": round(max_conf, 3),
                "confidenceAtoB": round(conf_a, 3),
                "confidenceBtoA": round(conf_b, 3),
            }
        )
    couplings.sort(key=lambda c: (-c["confidence"], -c["coChanges"], c["fileA"], c["fileB"]))
    return couplings


def _parse_shards_spec(
    target: Path, shards_spec: str
) -> tuple[list[tuple[str, list[str]]], list[dict[str, Any]], str | None]:
    entries = [seg.strip() for seg in shards_spec.split(";") if seg.strip()]
    if not entries:
        return [], [], "Empty --shards specification."

    shards: list[tuple[str, list[str]]] = []
    seen_ids: set[str] = set()
    for idx, seg in enumerate(entries, start=1):
        if ":" in seg:
            raw_id, raw_globs = seg.split(":", 1)
            wid = raw_id.strip()
        else:
            wid = f"worker-{idx}"
            raw_globs = seg
        if not wid:
            return [], [], f"Empty worker ID in --shards segment {seg!r}."
        if wid in seen_ids:
            return [], [], f"Duplicate worker ID '{wid}' in --shards."
        globs = _dedup([_posix(g.strip()) for g in raw_globs.split(",") if g.strip()])
        if not globs:
            return [], [], f"Worker '{wid}' in --shards has no file globs."
        seen_ids.add(wid)
        shards.append((wid, globs))

    overlaps: list[dict[str, Any]] = []
    for i in range(len(shards)):
        w1, globs1 = shards[i]
        for j in range(i + 1, len(shards)):
            w2, globs2 = shards[j]
            for g1 in globs1:
                for g2 in globs2:
                    if _globs_overlap(target, g1, g2):
                        overlaps.append(
                            {"workerA": w1, "globA": g1, "workerB": w2, "globB": g2}
                        )
    if overlaps:
        ov0 = overlaps[0]
        err = (
            f"Overlapping shard globs rejected: {ov0['workerA']} ('{ov0['globA']}') overlaps "
            f"{ov0['workerB']} ('{ov0['globB']}'). Worker file leases must be provably disjoint."
        )
        return shards, overlaps, err
    return shards, [], None


def _module_bucket_for_file(rel_posix: str) -> str:
    parts = Path(_posix(rel_posix)).parts
    if len(parts) >= 3 and parts[0] in ("crates", "packages", "apps", "services", "libs", "modules", "src", "pkg", "lib"):
        return f"{parts[0]}/{parts[1]}"
    if len(parts) >= 2:
        return parts[0]
    return _posix(rel_posix)


def _auto_partition_shards(
    target: Path,
    candidate_files: list[str],
    couplings: list[dict[str, Any]],
    out_edges: dict[str, dict[str, float]],
    workers: int,
    all_repo_files: list[str],
) -> list[tuple[str, list[str], list[str]]]:
    cands = sorted({f for f in candidate_files if f and not _is_governance_companion_path(f)})
    cand_set = set(cands)
    # Pull in high-confidence co-change partners so coupled files are kept together in the same shard!
    added_partners = True
    while added_partners:
        added_partners = False
        for cp in couplings:
            a, b = cp["fileA"], cp["fileB"]
            if a in cand_set and b not in cand_set:
                cand_set.add(b)
                added_partners = True
            elif b in cand_set and a not in cand_set:
                cand_set.add(a)
                added_partners = True
    cands = sorted(cand_set)

    if not cands:
        default_glob = ["src/**"] if not (target / "lib").is_dir() else ["lib/**"]
        return [("worker-1", default_glob, [])]

    parent: dict[str, str] = {f: f for f in cands}

    def find(x: str) -> str:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

    # 1. Hard constraint: historically co-change coupled files (>= 0.6) MUST stay in the same shard.
    for cp in couplings:
        a, b = cp["fileA"], cp["fileB"]
        if a in parent and b in parent:
            union(a, b)

    # 2. Keep dedicated unit tests with their corresponding source module when both are in scope.
    non_tests = [f for f in cands if not _is_test_file(f)]
    tests = [f for f in cands if _is_test_file(f)]
    for sf in non_tests:
        st = _extract_target_stem(sf)
        if not st:
            continue
        for tf in tests:
            if _test_matches_stem(tf, st):
                union(sf, tf)

    def current_groups() -> list[list[str]]:
        buckets: dict[str, list[str]] = {}
        for f in cands:
            buckets.setdefault(find(f), []).append(f)
        return [sorted(v) for _, v in sorted(buckets.items(), key=lambda kv: kv[0])]

    groups = current_groups()

    # 3. If more groups than requested workers, merge groups sharing module directory first, then balance sizes.
    if len(groups) > workers:
        by_mod: dict[str, list[str]] = {}
        for g in groups:
            mods = {_module_bucket_for_file(f) for f in g}
            if len(mods) == 1:
                mod = next(iter(mods))
                by_mod.setdefault(mod, []).append(g[0])
        for _, reps in sorted(by_mod.items()):
            for r in reps[1:]:
                if len(current_groups()) <= workers:
                    break
                union(reps[0], r)
        groups = current_groups()

    while len(groups) > workers:
        groups.sort(key=lambda g: (len(g), g[0]))
        smallest = groups[0]
        best_idx = 1
        best_affinity = -1.0
        for idx in range(1, len(groups)):
            other = groups[idx]
            aff = 0.0
            for u in smallest:
                for v in other:
                    aff += out_edges.get(u, {}).get(v, 0.0) + out_edges.get(v, {}).get(u, 0.0)
            if _module_bucket_for_file(smallest[0]) == _module_bucket_for_file(other[0]):
                aff += 5.0
            # Prefer higher affinity, then smaller target group for balanced load
            score = aff * 100.0 - len(other)
            if idx == 1 or score > best_affinity:
                best_affinity = score
                best_idx = idx
        union(smallest[0], groups[best_idx][0])
        groups = current_groups()

    # Order groups deterministically (largest / primary first)
    groups.sort(key=lambda g: (-len(g), g[0]))

    # 4. Compress each group's file list into compact, provably disjoint globs
    non_gov_repo = [f for f in all_repo_files if not _is_governance_companion_path(f)]
    assigned_union = set(cands)
    unassigned_repo = [f for f in non_gov_repo if f not in assigned_union]

    result_shards: list[tuple[str, list[str], list[str]]] = []
    for idx, gfiles in enumerate(groups, start=1):
        wid = f"worker-{idx}"
        gset = set(gfiles)
        other_assigned = assigned_union - gset

        # Try clean directory prefixes owned exclusively by this worker
        cand_dirs: set[str] = set()
        for f in gfiles:
            parts = Path(f).parts
            for depth in range(1, len(parts)):
                d_str = "/".join(parts[:depth])
                cand_dirs.add(d_str)

        chosen_dirs: list[str] = []
        # Sort shallower directories first so `src/core/**` subsumes `src/core/sub/**`
        for d_str in sorted(cand_dirs, key=lambda s: (s.count("/"), s)):
            pfx = d_str + "/"
            if any(d_str.startswith(prev + "/") for prev in chosen_dirs):
                continue
            if any(of.startswith(pfx) for of in other_assigned):
                continue
            if any(uf.startswith(pfx) for uf in unassigned_repo):
                continue
            owned_in_dir = [f for f in gfiles if f.startswith(pfx)]
            if owned_in_dir:
                chosen_dirs.append(d_str)

        globs: list[str] = [f"{d}/**" for d in chosen_dirs]
        for f in gfiles:
            if not any(f.startswith(d + "/") for d in chosen_dirs):
                globs.append(f)
        result_shards.append((wid, _dedup(globs), gfiles))

    # Final mathematical disjointness guard across all emitted worker globs
    has_overlap = False
    for i in range(len(result_shards)):
        for j in range(i + 1, len(result_shards)):
            for g1 in result_shards[i][1]:
                for g2 in result_shards[j][1]:
                    if _globs_overlap(target, g1, g2):
                        has_overlap = True
                        break
    if has_overlap:
        result_shards = [(wid, list(gfiles), gfiles) for wid, _, gfiles in result_shards]

    return result_shards


def _detect_default_test_cmd(target: Path) -> str:
    if (target / "Cargo.toml").is_file():
        return "cargo test"
    if (target / "package.json").is_file():
        return "npm test"
    if (target / "go.mod").is_file():
        return "go test ./..."
    if (target / "pyproject.toml").is_file() or (target / "pytest.ini").is_file():
        txt = _read_bounded_text(target / "pyproject.toml", 16384) if (target / "pyproject.toml").is_file() else ""
        if "pytest" in txt.lower() or (target / "pytest.ini").is_file():
            return "pytest -q"
    return "python -m unittest discover -s tests -v"


def _git_worktree_changed_files(target: Path) -> list[str]:
    """Return sorted repo-relative uncommitted/staged/untracked files without HEAD~1 fallback."""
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
    return sorted(found)


def _evaluate_orchestrate_plan(
    target: Path,
    goal: str,
    files_override: list[str] | None = None,
    shards_spec: str | None = None,
    workers: int = 3,
    write_tasks: bool = False,
) -> dict[str, Any]:
    target = target.resolve()
    clean_goal = " ".join(str(goal or "").splitlines()).strip()
    if not clean_goal:
        return {"ok": False, "target": str(target), "error": "Orchestration --goal must be non-empty."}
    if workers < 1 or workers > 8:
        return {
            "ok": False,
            "target": str(target),
            "error": f"--workers must be between 1 and 8 (got {workers}).",
        }

    all_repo_files, _ = _discover_inspect_paths(target)
    source_pairs = _discover_source_files(target)
    source_rels = [rel for rel, _ in source_pairs]
    all_known_files = sorted(set(all_repo_files) | set(source_rels))
    repo_module_files = sorted(
        f
        for f in all_known_files
        if Path(f).suffix.lower() in INSPECT_SOURCE_EXTS and not _is_governance_companion_path(f)
    )
    nodes, _, out_edges = _build_repo_graph(target)
    couplings = _mine_cochange_couplings(target, min_commits=2, min_confidence=0.6)

    shards_data: list[tuple[str, list[str], list[str]]] = []
    if shards_spec is not None and str(shards_spec).strip():
        parsed_shards, overlaps, err_msg = _parse_shards_spec(target, str(shards_spec))
        if err_msg is not None:
            return {
                "ok": False,
                "target": str(target),
                "goal": clean_goal,
                "error": err_msg,
                "overlaps": overlaps,
            }
        for wid, globs in parsed_shards:
            matched = sorted(
                f
                for f in all_known_files
                if not _is_governance_companion_path(f)
                and any(_lease_matches_file(f, g, target) for g in globs)
            )
            shards_data.append((wid, globs, matched))
    else:
        cand_files: list[str] = []
        if files_override:
            for raw_f in files_override:
                pat = _posix(raw_f.strip())
                if not pat:
                    continue
                if _has_glob_meta(pat) or (target / pat).is_dir():
                    norm_g = _norm_lease_glob(target, pat)
                    hits = [f for f in all_known_files if _lease_matches_file(f, norm_g, target)]
                    cand_files.extend(hits)
                else:
                    cand_files.append(pat)
        else:
            wt_chg = [
                f for f in _git_worktree_changed_files(target) if not _is_governance_companion_path(f)
            ]
            cand_files = wt_chg if wt_chg else (repo_module_files or list(source_rels))

        shards_data = _auto_partition_shards(
            target,
            cand_files,
            couplings,
            out_edges,
            workers=workers,
            all_repo_files=all_known_files,
        )

    # Map every matched file to its owning worker shard
    file_to_owner: dict[str, str] = {}
    for wid, globs, matched in shards_data:
        for mf in matched:
            file_to_owner[mf] = wid

    def _owner_of(rel_f: str) -> str | None:
        if rel_f in file_to_owner:
            return file_to_owner[rel_f]
        for wid, globs, _ in shards_data:
            if any(_lease_matches_file(rel_f, g, target) for g in globs):
                return wid
        return None

    # Co-change coupling warnings (e.g. when explicit --shards splits coupled files across workers)
    coupling_warnings: list[dict[str, Any]] = []
    for cp in couplings:
        a, b = cp["fileA"], cp["fileB"]
        oa, ob = _owner_of(a), _owner_of(b)
        if oa is None and ob is None:
            continue
        if oa != ob:
            pct = int(round(cp["confidence"] * 100))
            coupling_warnings.append(
                {
                    "fileA": a,
                    "ownerA": oa,
                    "fileB": b,
                    "ownerB": ob,
                    "coChanges": cp["coChanges"],
                    "confidence": cp["confidence"],
                    "message": (
                        f"Co-change coupling ({pct}%, {cp['coChanges']} commits): '{a}' ({oa or 'unleased'}) "
                        f"and '{b}' ({ob or 'unleased'}) are not in the same worker shard."
                    ),
                }
            )

    # Detect shared boundary / Wave 0 contract candidates:
    # (1) files imported by >= 2 distinct worker shards, OR (2) header/schema/types files in scope
    importers_by_target: dict[str, set[str]] = {}
    scoped_files: set[str] = set()
    for wid, _, matched in shards_data:
        for u in matched:
            scoped_files.add(u)
            for v in out_edges.get(u, {}):
                scoped_files.add(v)
                importers_by_target.setdefault(v, set()).add(wid)

    wave0_set: set[str] = set()
    for v, imp_workers in importers_by_target.items():
        if len(imp_workers) >= 2:
            wave0_set.add(v)
    for f in scoped_files:
        if _is_contract_or_schema_file(f):
            wave0_set.add(f)
    wave0_files = sorted(f for f in wave0_set if not _is_governance_companion_path(f))

    # Build <25-line Worker Briefs & Fresh-Context Two-Stage Gatekeeper Verifier Brief
    base_test_cmd = _detect_default_test_cmd(target)
    worker_briefs: list[dict[str, Any]] = []
    shards_summary_out: list[dict[str, Any]] = []

    for idx, (wid, globs, matched) in enumerate(shards_data, start=1):
        tid = f"O-W{idx}"
        impact_res = _evaluate_impact(target, files_override=matched[:25]) if matched else {"affectedTests": []}
        aff_tests = list(impact_res.get("affectedTests", []))
        if aff_tests and "pytest" in base_test_cmd:
            test_cmd = f"pytest -q {' '.join(aff_tests[:3])}"
        elif aff_tests and "unittest" in base_test_cmd:
            test_cmd = f"python -m unittest {' '.join(aff_tests[:3])}"
        else:
            test_cmd = base_test_cmd

        sibling_globs = [
            g for other_id, oglobs, _ in shards_data if other_id != wid for g in oglobs
        ]
        forb_parts = ["`AGENTS.md`", "`.agents/**`"] + [f"`{sg}`" for sg in sibling_globs[:6]]
        if len(sibling_globs) > 6:
            forb_parts.append(f"(+{len(sibling_globs) - 6} sibling globs)")
        lease_fmt = ", ".join(f"`{g}`" for g in globs)
        w0_note = (
            f"- **Wave 0 Frozen Contracts (Read-Only):** {', '.join(f'`{w}`' for w in wave0_files[:4])}\n"
            if wave0_files
            else ""
        )
        wbrief = (
            f"# Worker Brief: {wid} ({tid})\n\n"
            f"- **Goal:** {clean_goal}\n"
            f"- **Exclusive File Lease:** {lease_fmt}\n"
            f"- **Forbidden Paths:** {', '.join(forb_parts)}\n"
            f"{w0_note}\n"
            "## Execution Steps\n"
            "1. Read `AGENTS.md` and `.agents/INDEX.md`; edit strictly inside your Exclusive File Lease.\n"
            "2. Execute all leased subtasks continuously without pausing to ask between steps; for reversible ambiguities, isolate a recommended `[ASSUMPTION]` default and keep going.\n"
            f"3. Run targeted verification: `python .agents/interlinked.py run --target . -- {test_cmd}`\n"
            f"4. Verify lease hygiene: `python .agents/interlinked.py guard --target . --staged --owner {wid}`\n"
            f'5. Record completion: `python .agents/interlinked.py tasks --target . done --id {tid} --evidence "<cmd + pass>"`\n\n'
            "## Return Summary\n"
            "Report modified files, exact test command executed, observed pass/fail output, any `[ASSUMPTION]` defaults open to user override, and residual risks."
        )
        worker_briefs.append(
            {
                "workerId": wid,
                "taskId": tid,
                "files": globs,
                "matchedFiles": matched,
                "affectedTests": aff_tests,
                "brief": wbrief,
            }
        )
        shards_summary_out.append(
            {
                "workerId": wid,
                "taskId": tid,
                "files": globs,
                "matchedFiles": matched,
                "affectedTests": aff_tests,
            }
        )

    shards_inline = "; ".join(f"{wb['workerId']} ({', '.join(wb['files'])})" for wb in worker_briefs)
    verifier_brief = (
        "# Fresh-Context Two-Stage Gatekeeper Brief (O-VERIFY)\n\n"
        f"- **Goal Under Audit:** {clean_goal}\n"
        "- **Role:** Read-only Fresh-Context Gatekeeper (NEVER edit source files; zero builder confirmation bias).\n"
        f"- **Worker Shards:** {shards_inline}\n\n"
        "## Stage 1 — Binary Spec Compliance (PASS / FAIL)\n"
        "1. Inspect `git diff` and test assertions against every requirement of the Goal.\n"
        "2. Grade each requirement strictly `PASS` or `FAIL` with `file:line` evidence; reject tautological tests.\n\n"
        "## Stage 2 — Security, Architecture, Fitness & Test Oracle Quality\n"
        "1. Execute deterministic fan-in gate: `python .agents/interlinked.py orchestrate verify --target .`\n"
        "2. Audit trust boundaries, `.agents/fitness.json` invariants, co-change completeness, and negative/edge-case tests.\n\n"
        "## Verdict Output\n"
        "Return `VERIFIED_PASS` or `FAN_IN_BLOCKED` with Stage 1 table, Stage 2 findings, and worker-attributed remediations."
    )

    wave0_brief: str | None = None
    if wave0_files:
        w0_list = ", ".join(f"`{f}`" for f in wave0_files)
        wave0_brief = (
            "# Wave 0 Contract-Freeze Brief (O-0)\n\n"
            f"- **Goal:** {clean_goal}\n"
            f"- **Shared Contract Files:** {w0_list}\n"
            "1. Freeze public types, traits, schemas, and error contracts before parallel Wave 1 workers start.\n"
            "2. Land atomic contract definitions and close `O-0` via `python .agents/interlinked.py tasks --target . done --id O-0`."
        )

    tasks_written = False
    seeded_task_ids: list[str] = []
    if write_tasks:
        tpath = _tasks_path(target, None)
        try:
            doc = _load_tasks_doc(tpath)
        except (OSError, ValueError, json.JSONDecodeError):
            doc = {"schemaVersion": "1.0.0", "tasks": []}
        utc_now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        preserved = [
            t
            for t in doc.get("tasks", [])
            if isinstance(t, dict)
            and str(t.get("id", "")) not in ("O-0", "O-VERIFY")
            and not re.fullmatch(r"O-W\d+", str(t.get("id", "")))
        ]
        new_orch_tasks: list[dict[str, Any]] = []
        if wave0_files:
            new_orch_tasks.append(
                {
                    "id": "O-0",
                    "title": f"Wave 0 (Contract Freeze): {clean_goal}",
                    "status": "open",
                    "priority": 1,
                    "depends": [],
                    "files": wave0_files,
                    "role": "architect",
                    "wave": 0,
                    "owner": "architect",
                    "spec": None,
                    "evidence": None,
                    "blockReason": None,
                    "createdAt": utc_now,
                    "updatedAt": utc_now,
                    "completedAt": None,
                }
            )
            seeded_task_ids.append("O-0")

        worker_deps = ["O-0"] if wave0_files else []
        worker_init_status = "open" if wave0_files else "in_progress"
        worker_ids_list: list[str] = []
        for wb in worker_briefs:
            wtid = wb["taskId"]
            worker_ids_list.append(wtid)
            seeded_task_ids.append(wtid)
            new_orch_tasks.append(
                {
                    "id": wtid,
                    "title": f"Wave 1 ({wb['workerId']}): {clean_goal}",
                    "status": worker_init_status,
                    "priority": 1,
                    "depends": list(worker_deps),
                    "files": list(wb["files"]),
                    "role": wb["workerId"],
                    "wave": 1,
                    "owner": wb["workerId"],
                    "spec": None,
                    "evidence": None,
                    "blockReason": None,
                    "createdAt": utc_now,
                    "updatedAt": utc_now,
                    "completedAt": None,
                }
            )

        new_orch_tasks.append(
            {
                "id": "O-VERIFY",
                "title": f"Wave 2 (Gatekeeper Verifier): {clean_goal}",
                "status": "open",
                "priority": 1,
                "depends": worker_ids_list,
                "files": [],
                "role": "verifier",
                "wave": 2,
                "owner": "verifier",
                "spec": None,
                "evidence": None,
                "blockReason": None,
                "createdAt": utc_now,
                "updatedAt": utc_now,
                "completedAt": None,
            }
        )
        seeded_task_ids.append("O-VERIFY")
        doc["tasks"] = preserved + new_orch_tasks
        _save_tasks_doc(tpath, doc, target)
        tasks_written = True

    return {
        "ok": True,
        "target": str(target),
        "goal": clean_goal,
        "workerCount": len(shards_summary_out),
        "shards": shards_summary_out,
        "wave0ContractFiles": wave0_files,
        "couplingWarnings": coupling_warnings,
        "tasksWritten": tasks_written,
        "seededTaskIds": seeded_task_ids,
        "briefs": {
            "wave0Brief": wave0_brief,
            "workerBriefs": worker_briefs,
            "verifierBrief": verifier_brief,
        },
        "workerBriefs": worker_briefs,
        "verifierBrief": verifier_brief,
    }


def _is_worker_task(t: dict[str, Any]) -> bool:
    tid = str(t.get("id", ""))
    role = str(t.get("role", ""))
    if tid.startswith("O-W") or role.startswith("worker") or t.get("wave") == 1:
        return True
    files = t.get("files")
    if isinstance(files, list) and files and role not in ("architect", "verifier") and tid not in ("O-0", "O-VERIFY"):
        return True
    return False


def _evaluate_orchestrate_verify(
    target: Path,
    base: str | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    target = target.resolve()
    tpath = _tasks_path(target, None)
    tasks_list: list[dict[str, Any]] = []
    task_dag_errors: list[str] = []
    if tpath.is_file():
        try:
            doc = _load_tasks_doc(tpath)
            tasks_list = [t for t in doc.get("tasks", []) if isinstance(t, dict)]
            for cyc in _find_task_cycles(tasks_list):
                task_dag_errors.append(f"Task DAG dependency cycle: {' -> '.join(cyc)}")
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            task_dag_errors.append(f"Invalid {TASKS_REL}: {exc}")

    worker_tasks = [t for t in tasks_list if _is_worker_task(t)]
    wave0_tasks = [t for t in tasks_list if str(t.get("id", "")) == "O-0" or t.get("wave") == 0 or t.get("role") == "architect"]

    incomplete_workers: list[dict[str, Any]] = []
    for wt in wave0_tasks + worker_tasks:
        st = str(wt.get("status", "open"))
        if st != "done":
            incomplete_workers.append(
                {
                    "id": str(wt.get("id", "")),
                    "owner": wt.get("owner") or wt.get("role") or "unassigned",
                    "status": st,
                    "files": list(wt.get("files") or []),
                    "blockReason": wt.get("blockReason"),
                }
            )

    active_or_done_leases: list[tuple[str, list[str]]] = []
    all_worker_leases: list[tuple[str, list[str]]] = []
    for t in tasks_list:
        raw_fl = [str(g).strip() for g in (t.get("files") or []) if isinstance(g, str) and g.strip()]
        if not raw_fl:
            continue
        who = str(t.get("owner") or t.get("role") or t.get("id") or "worker")
        all_worker_leases.append((who, raw_fl))
        if t.get("status") in ("in_progress", "done"):
            active_or_done_leases.append((who, raw_fl))

    changed_files = _git_changed_files(target, base=base)
    constitution_edits: list[str] = []
    lease_escapes: list[str] = []

    has_any_leased_tasks = bool(all_worker_leases)
    for cf in changed_files:
        if cf == TASKS_REL or cf.startswith("docs/fragments/"):
            continue
        if _is_constitution_path(cf):
            constitution_edits.append(cf)
            continue
        if has_any_leased_tasks:
            covered = any(
                _lease_matches_file(cf, g, target)
                for _, globs in active_or_done_leases
                for g in globs
            )
            if not covered:
                lease_escapes.append(cf)

    def attribute_worker(rel_f: str) -> str:
        for who, globs in active_or_done_leases + all_worker_leases:
            if any(_lease_matches_file(rel_f, g, target) for g in globs):
                return who
        return "coordinator"

    verify_res = _evaluate_verify(target, changed=True, base=base)
    cochange_res = _evaluate_cochange(target, base=base)
    pr_res = _evaluate_pr_check(target, base=base)

    remediations: list[dict[str, Any]] = []
    for iw in incomplete_workers:
        reason_sfx = f" ({iw['blockReason']})" if iw.get("blockReason") else ""
        remediations.append(
            {
                "worker": str(iw["owner"]),
                "severity": "BLOCKING",
                "category": "incomplete-task",
                "file": TASKS_REL,
                "action": f"Complete task {iw['id']} (current status='{iw['status']}'{reason_sfx}) and record test evidence.",
            }
        )
    for ce in constitution_edits:
        remediations.append(
            {
                "worker": "coordinator",
                "severity": "BLOCKING",
                "category": "constitution-edit",
                "file": ce,
                "action": f"Unapproved constitution edit '{ce}' detected during worker fan-in; revert or isolate in an approved governance commit.",
            }
        )
    for le in lease_escapes:
        remediations.append(
            {
                "worker": attribute_worker(le),
                "severity": "BLOCKING",
                "category": "lease-escape",
                "file": le,
                "action": f"Modified file '{le}' falls outside active/completed worker file leases.",
            }
        )
    for derr in task_dag_errors:
        remediations.append(
            {
                "worker": "coordinator",
                "severity": "BLOCKING",
                "category": "task-dag",
                "file": TASKS_REL,
                "action": derr,
            }
        )
    for verr in verify_res.get("errors", []):
        remediations.append(
            {
                "worker": "coordinator",
                "severity": "BLOCKING",
                "category": "verify-error",
                "file": "AGENTS.md",
                "action": verr,
            }
        )
    for fv in verify_res.get("fitnessViolations", []):
        f_rel = str(fv.get("file", ""))
        remediations.append(
            {
                "worker": attribute_worker(f_rel),
                "severity": "BLOCKING",
                "category": "fitness",
                "file": f_rel,
                "action": fv.get("message", "Fitness violation"),
            }
        )
    for gv in pr_res.get("sensors", {}).get("guard", {}).get("blockingViolations", []):
        g_rel = str(gv.get("file", ""))
        remediations.append(
            {
                "worker": attribute_worker(g_rel),
                "severity": "BLOCKING",
                "category": "guard",
                "file": g_rel,
                "action": gv.get("message", "Guard violation"),
            }
        )
    for cw in cochange_res.get("warnings", []):
        cf_rel = str(cw.get("changedFile", ""))
        pct = int(round(float(cw.get("confidence", 0.0)) * 100))
        remediations.append(
            {
                "worker": attribute_worker(cf_rel),
                "severity": "WARNING",
                "category": "cochange",
                "file": cf_rel,
                "action": f"Missing historical co-change partner '{cw.get('partnerFile')}' for '{cf_rel}' ({pct}% confidence).",
            }
        )
    for sw in pr_res.get("scopeWarnings", []):
        s_files = sw.get("files") or []
        f0 = str(s_files[0]) if s_files else ""
        remediations.append(
            {
                "worker": attribute_worker(f0) if f0 else "coordinator",
                "severity": "WARNING",
                "category": f"pr-scope:{sw.get('kind', 'warning')}",
                "file": f0,
                "action": sw.get("message", "PR scope warning"),
            }
        )

    has_blocking = bool(
        incomplete_workers
        or lease_escapes
        or constitution_edits
        or task_dag_errors
        or not verify_res.get("ok", False)
        or pr_res.get("status") == "Blocked"
    )
    has_warnings = bool(
        cochange_res.get("warnings")
        or pr_res.get("scopeWarnings")
        or verify_res.get("warnings")
    )

    if has_blocking:
        verdict = "FAN_IN_BLOCKED"
    elif has_warnings:
        verdict = "NEEDS_VERIFIER_REVIEW"
    else:
        verdict = "VERIFIED_PASS"

    ok = (verdict == "VERIFIED_PASS") if strict else (verdict != "FAN_IN_BLOCKED")
    return {
        "ok": ok,
        "target": str(target),
        "base": base,
        "strict": strict,
        "verdict": verdict,
        "changedFiles": changed_files,
        "incompleteWorkers": incomplete_workers,
        "leaseEscapes": lease_escapes,
        "constitutionEdits": constitution_edits,
        "remediations": remediations,
        "sensors": {
            "verify": verify_res,
            "cochange": cochange_res,
            "prCheck": pr_res,
        },
    }


def _evaluate_orchestrate_status(target: Path) -> dict[str, Any]:
    target = target.resolve()
    lock_path = target / LOCK_REL
    lock: dict[str, Any] = {}
    if lock_path.is_file():
        try:
            loaded = json.loads(lock_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                lock = loaded
        except (OSError, json.JSONDecodeError):
            pass

    installed = (target / "AGENTS.md").is_file() or lock_path.is_file()
    multi_agent = True if lock.get("multiAgentDefault") is True else False
    posture = _load_posture(target)

    tasks_info = _evaluate_tasks_read(target)
    tasks_all = list(tasks_info.get("tasks", [])) if tasks_info.get("ok", False) or "tasks" in tasks_info else []

    waves: dict[str, list[dict[str, Any]]] = {"wave0": [], "wave1": [], "wave2": [], "other": []}
    active_leases: list[dict[str, Any]] = []
    leases_by_owner: dict[str, list[str]] = {}

    for t in tasks_all:
        tid = str(t.get("id", ""))
        role = str(t.get("role", ""))
        w_num = t.get("wave")
        if w_num == 0 or tid == "O-0" or role == "architect":
            waves["wave0"].append(t)
        elif w_num == 2 or tid == "O-VERIFY" or role == "verifier":
            waves["wave2"].append(t)
        elif _is_worker_task(t):
            waves["wave1"].append(t)
        else:
            waves["other"].append(t)

        t_files = [str(g).strip() for g in (t.get("files") or []) if isinstance(g, str) and g.strip()]
        st = str(t.get("status", "open"))
        if t_files and st in ("in_progress", "open"):
            owner = str(t.get("owner") or role or tid)
            active_leases.append({"taskId": tid, "owner": owner, "status": st, "files": t_files})
            if st == "in_progress":
                leases_by_owner[owner] = _dedup(leases_by_owner.get(owner, []) + t_files)

    counts = tasks_info.get("counts", {st: 0 for st in VALID_TASK_STATUSES})
    if not tasks_all:
        readiness = "idle"
    elif tasks_info.get("cycles") or counts.get("blocked", 0) > 0:
        readiness = "blocked"
    elif any(t.get("status") != "done" for t in waves["wave0"]):
        readiness = "wave-0-contracts"
    elif waves["wave1"] and any(t.get("status") != "done" for t in waves["wave1"]):
        readiness = "wave-1-workers"
    elif waves["wave2"] and any(t.get("status") != "done" for t in waves["wave2"]):
        readiness = "ready-for-verifier"
    elif all(t.get("status") == "done" for t in tasks_all):
        readiness = "complete"
    else:
        readiness = "active"

    return {
        "ok": bool(tasks_info.get("ok", True)),
        "target": str(target),
        "installed": installed,
        "multiAgentDefault": multi_agent,
        "posture": posture,
        "readiness": readiness,
        "counts": counts,
        "waves": {
            k: [
                {
                    "id": t.get("id"),
                    "title": t.get("title"),
                    "status": t.get("status"),
                    "owner": t.get("owner"),
                    "role": t.get("role"),
                    "files": t.get("files", []),
                    "depends": t.get("depends", []),
                    "evidence": t.get("evidence"),
                }
                for t in v
            ]
            for k, v in waves.items()
        },
        "activeLeases": active_leases,
        "leasesByOwner": leases_by_owner,
    }


def cmd_orchestrate(args: argparse.Namespace) -> int:
    target = Path(getattr(args, "target", ".") or ".").resolve()
    action = args.action
    as_json = bool(getattr(args, "json", False))

    if action == "plan":
        files_ov = [f.strip() for f in args.files.split(",") if f.strip()] if getattr(args, "files", None) else None
        payload = _evaluate_orchestrate_plan(
            target,
            goal=args.goal,
            files_override=files_ov,
            shards_spec=getattr(args, "shards", None),
            workers=int(getattr(args, "workers", 3)),
            write_tasks=bool(getattr(args, "write_tasks", False)),
        )
        if as_json:
            print(json.dumps(payload, indent=2))
        elif not payload["ok"]:
            print(f"[ERR] {payload.get('error', 'orchestrate plan failed')}")
        else:
            print(
                f"interlinked orchestrate plan: workers={payload['workerCount']}, "
                f"wave0Contracts={len(payload['wave0ContractFiles'])}, "
                f"couplingWarnings={len(payload['couplingWarnings'])}, "
                f"tasksWritten={payload['tasksWritten']}"
            )
            if payload["wave0ContractFiles"]:
                print(f"  [WAVE-0] Freeze contracts: {', '.join(payload['wave0ContractFiles'])}")
            for sh in payload["shards"]:
                print(f"  [SHARD] {sh['workerId']} ({sh['taskId']}): {', '.join(sh['files'])}")
            for cw in payload["couplingWarnings"]:
                print(f"  [COUPLING-WARN] {cw['message']}")
        return 0 if payload["ok"] else 1

    if action == "verify":
        payload = _evaluate_orchestrate_verify(
            target,
            base=getattr(args, "base", None),
            strict=bool(getattr(args, "strict", False)),
        )
        if as_json:
            print(json.dumps(payload, indent=2))
        else:
            print(
                f"interlinked orchestrate verify: verdict={payload['verdict']} "
                f"(incompleteWorkers={len(payload['incompleteWorkers'])}, "
                f"leaseEscapes={len(payload['leaseEscapes'])}, "
                f"remediations={len(payload['remediations'])})"
            )
            for rem in payload["remediations"]:
                print(f"  [{rem['severity']}:{rem['worker']}:{rem['category']}] {rem['action']}")
        return 0 if payload["ok"] else 1

    if action == "status":
        payload = _evaluate_orchestrate_status(target)
        if as_json:
            print(json.dumps(payload, indent=2))
        else:
            c = payload["counts"]
            print(
                f"interlinked orchestrate status: multiAgentDefault={'ON' if payload['multiAgentDefault'] else 'OFF'}, "
                f"posture={payload['posture']}, readiness={payload['readiness']}, "
                f"tasks={c.get('total', 0)} (open={c.get('open', 0)}, in_progress={c.get('in_progress', 0)}, "
                f"done={c.get('done', 0)}, blocked={c.get('blocked', 0)})"
            )
            for al in payload["activeLeases"]:
                print(f"  [LEASE:{al['status']}] {al['owner']} ({al['taskId']}): {', '.join(al['files'])}")
        return 0 if payload["ok"] else 1

    raise SystemExit(f"Error: unknown orchestrate action '{action}'")
