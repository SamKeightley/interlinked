#![forbid(unsafe_code)]
//! Persisted Drongo layer/OpLog state, CST worktree parsing, and CAS/Git symbiotic snapshot helpers.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use drongo_cas::{CasStore, GitOid20, ObjectId};
use drongo_fs::{WorkspaceMode, atomic_write_preserving_cache};
use drongo_git::{BridgeMap, OdbReader, save_symbiotic_commit};
use drongo_graph::{
    LayerTrack, MergeOutcome, OpLog, SuperpositionFork, SymbolDelta, compose_layers,
};
use drongo_syntax::{ParsedFile, SymbolId, parse_source, reconstruct};
use interlinked_core::fs_walk::{list_repo_files, read_utf8_bounded_single_open};
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::util::atomic_write_lf;
use interlinked_crypto::blake3_hash;

const MAX_DRONGO_FILE_BYTES: u64 = 2 * 1024 * 1024;
const SKIP_DIRS: &[&str] = &[
    ".git",
    ".drongo",
    ".agents",
    "target",
    "node_modules",
    "dist",
    "build",
];

pub(super) type WorktreeSnap = (ObjectId, usize, usize, Vec<(String, Vec<u8>)>);

pub(super) fn j_obj<const N: usize>(entries: [(&str, JsonValue); N]) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        map.insert(k.to_string(), v);
    }
    JsonValue::Object(map)
}

pub(super) fn j_usize(n: usize) -> JsonValue {
    JsonValue::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

pub(super) fn make_empty_track(name: &str) -> LayerTrack {
    LayerTrack {
        id: blake3_hash(name.as_bytes()),
        name: name.to_string(),
        muted: false,
        solo: false,
        deltas: BTreeMap::<SymbolId, SymbolDelta>::new(),
    }
}

pub(super) fn active_layer_names(tracks: &[LayerTrack]) -> Vec<String> {
    let any_solo = tracks.iter().any(|t| t.solo);
    tracks
        .iter()
        .filter(|t| {
            if any_solo {
                t.solo && !t.muted
            } else {
                !t.muted
            }
        })
        .map(|t| t.name.clone())
        .collect()
}

pub(super) fn read_layers_readonly(drongo_dir: &Path) -> Vec<LayerTrack> {
    let path = drongo_dir.join("layers.json");
    let Ok(raw) = fs::read_to_string(path) else {
        return vec![make_empty_track("index")];
    };
    let Ok(val) = parse_json(&raw) else {
        return vec![make_empty_track("index")];
    };
    let Some(arr) = val.get("layers").and_then(JsonValue::as_array) else {
        return vec![make_empty_track("index")];
    };
    let mut out = Vec::new();
    for item in arr {
        if let Some(tr) = decode_layer_track(item) {
            out.push(tr);
        }
    }
    if out.is_empty() {
        vec![make_empty_track("index")]
    } else {
        out
    }
}

fn decode_layer_track(item: &JsonValue) -> Option<LayerTrack> {
    let name = item.get("name").and_then(JsonValue::as_str)?;
    let mut tr = make_empty_track(name);
    tr.muted = item
        .get("muted")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    tr.solo = item
        .get("solo")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    if let Some(deltas_arr) = item.get("deltas").and_then(JsonValue::as_array) {
        for d_val in deltas_arr {
            if let Some(delta) = decode_symbol_delta(d_val) {
                tr.deltas.insert(delta.symbol_id, delta);
            }
        }
    }
    Some(tr)
}

fn decode_symbol_delta(val: &JsonValue) -> Option<SymbolDelta> {
    let sym_hex = val.get("symbolId").and_then(JsonValue::as_str)?;
    let symbol_id = SymbolId::from_hex(sym_hex)?;
    let location_path = val
        .get("locationPath")
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    let new_contract_hash = val
        .get("newContractHash")
        .and_then(JsonValue::as_str)
        .and_then(ObjectId::from_hex)
        .map(|oid| oid.0);
    let new_body = val
        .get("newBody")
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    let new_trivia = val
        .get("newTrivia")
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    let callees = val
        .get("callees")
        .and_then(JsonValue::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().and_then(SymbolId::from_hex))
                .collect()
        })
        .unwrap_or_default();

    Some(SymbolDelta {
        symbol_id,
        location_path,
        new_contract_hash,
        new_body,
        new_trivia,
        callees,
    })
}

pub(super) fn write_layers_state(drongo_dir: &Path, tracks: &[LayerTrack]) -> Result<(), String> {
    fs::create_dir_all(drongo_dir).map_err(|e| e.to_string())?;
    let items: Vec<JsonValue> = tracks
        .iter()
        .map(|t| {
            let deltas: Vec<JsonValue> = t.deltas.values().map(encode_symbol_delta).collect();
            j_obj([
                ("name", JsonValue::Str(t.name.clone())),
                ("muted", JsonValue::Bool(t.muted)),
                ("solo", JsonValue::Bool(t.solo)),
                ("deltas", JsonValue::Array(deltas)),
            ])
        })
        .collect();
    let root = j_obj([("layers", JsonValue::Array(items))]);
    atomic_write_lf(&drongo_dir.join("layers.json"), &root.to_pretty_string())
        .map_err(|e| e.to_string())
}

fn encode_symbol_delta(delta: &SymbolDelta) -> JsonValue {
    let callees: Vec<JsonValue> = delta
        .callees
        .iter()
        .map(|id| JsonValue::Str(id.to_hex()))
        .collect();
    j_obj([
        ("symbolId", JsonValue::Str(delta.symbol_id.to_hex())),
        (
            "locationPath",
            delta
                .location_path
                .as_ref()
                .map_or(JsonValue::Null, |s| JsonValue::Str(s.clone())),
        ),
        (
            "newContractHash",
            delta
                .new_contract_hash
                .as_ref()
                .map_or(JsonValue::Null, |h| JsonValue::Str(hex_encode(h))),
        ),
        (
            "newBody",
            delta
                .new_body
                .as_ref()
                .map_or(JsonValue::Null, |s| JsonValue::Str(s.clone())),
        ),
        (
            "newTrivia",
            delta
                .new_trivia
                .as_ref()
                .map_or(JsonValue::Null, |s| JsonValue::Str(s.clone())),
        ),
        ("callees", JsonValue::Array(callees)),
    ])
}

pub(super) fn capture_worktree_into_track(worktree: &Path, track: &mut LayerTrack) -> usize {
    let parsed_files = collect_parsed_files(worktree, None);
    let mut captured = 0usize;
    for (rel, _, parsed) in parsed_files {
        for sym in parsed.symbols {
            track.deltas.insert(
                sym.id,
                SymbolDelta {
                    symbol_id: sym.id,
                    location_path: Some(rel.clone()),
                    new_contract_hash: Some(sym.contract_hash),
                    new_body: Some(sym.raw_source),
                    new_trivia: None,
                    callees: Vec::new(),
                },
            );
            captured += 1;
        }
    }
    captured
}

pub(super) struct MixProjectionReport {
    pub(super) status: &'static str,
    pub(super) merged_deltas: usize,
    pub(super) fork_count: usize,
    pub(super) materialized_files: usize,
    pub(super) materialized_dir: PathBuf,
}

/// Composes active [`LayerTrack`]s and materializes marker-free projected files (including all
/// [`SuperpositionFork`] variants) onto disk under `<drongo_dir>/mix/` via
/// [`atomic_write_preserving_cache`] (`DRG-04`).
pub(super) fn materialize_mix_projection(
    drongo_dir: &Path,
    worktree: Option<&Path>,
    tracks: &[LayerTrack],
) -> Result<MixProjectionReport, String> {
    let mix_dir = drongo_dir.join("mix");
    fs::create_dir_all(&mix_dir).map_err(|e| e.to_string())?;

    let (status, clean, forks) = match compose_layers(tracks) {
        MergeOutcome::Clean(c) => ("clean", c, Vec::new()),
        MergeOutcome::Superposition { clean: c, forks: f } => ("superposition", c, f),
    };

    let base_files = worktree
        .map(|wt| collect_parsed_files(wt, None))
        .unwrap_or_default();
    let mut materialized_files = 0usize;

    if !clean.is_empty() {
        materialized_files += write_clean_projections(&mix_dir.join("clean"), &base_files, &clean)?;
    }
    if !forks.is_empty() {
        materialized_files += write_superposition_fork_projections(
            &mix_dir.join("forks"),
            &base_files,
            tracks,
            &clean,
            &forks,
        )?;
    }

    Ok(MixProjectionReport {
        status,
        merged_deltas: clean.len(),
        fork_count: forks.len(),
        materialized_files,
        materialized_dir: mix_dir,
    })
}

fn write_clean_projections(
    clean_root: &Path,
    base_files: &[(String, String, ParsedFile)],
    clean: &BTreeMap<SymbolId, SymbolDelta>,
) -> Result<usize, String> {
    let mut matched_ids = std::collections::BTreeSet::new();
    let mut files_written = 0usize;

    for (rel, _, parsed) in base_files {
        if let Some(projected) = project_clean_base_file(parsed, clean, &mut matched_ids) {
            write_marker_free_projection(&clean_root.join(sanitize_rel_path(rel)), &projected)?;
            files_written += 1;
        }
    }
    files_written += write_unmatched_clean_deltas(clean_root, clean, &matched_ids)?;
    Ok(files_written)
}

fn project_clean_base_file(
    parsed: &ParsedFile,
    clean: &BTreeMap<SymbolId, SymbolDelta>,
    matched_ids: &mut std::collections::BTreeSet<SymbolId>,
) -> Option<String> {
    if !parsed.symbols.iter().any(|s| clean.contains_key(&s.id)) {
        return None;
    }
    let mut patched = parsed.clone();
    for sym in &mut patched.symbols {
        if let Some(delta) = clean.get(&sym.id) {
            matched_ids.insert(sym.id);
            apply_delta_to_symbol(sym, delta);
        }
    }
    Some(reconstruct(&patched))
}

fn write_unmatched_clean_deltas(
    clean_root: &Path,
    clean: &BTreeMap<SymbolId, SymbolDelta>,
    matched_ids: &std::collections::BTreeSet<SymbolId>,
) -> Result<usize, String> {
    let mut count = 0usize;
    for (&sym_id, delta) in clean {
        if matched_ids.contains(&sym_id) {
            continue;
        }
        if let Some(ref body) = delta.new_body {
            let rel = delta
                .location_path
                .as_deref()
                .map(sanitize_rel_path)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("sym_{}.rs", sym_id.to_hex()));
            write_marker_free_projection(&clean_root.join(rel), &ensure_trailing_lf(body))?;
            count += 1;
        }
    }
    Ok(count)
}

fn write_superposition_fork_projections(
    forks_root: &Path,
    base_files: &[(String, String, ParsedFile)],
    tracks: &[LayerTrack],
    clean: &BTreeMap<SymbolId, SymbolDelta>,
    forks: &[SuperpositionFork],
) -> Result<usize, String> {
    let mut per_layer: BTreeMap<String, BTreeMap<SymbolId, String>> = BTreeMap::new();
    for fork in forks {
        for (layer_name, body) in &fork.variants {
            per_layer
                .entry(layer_name.clone())
                .or_default()
                .insert(fork.symbol_id, body.clone());
        }
    }

    let mut files_written = 0usize;
    for (layer_name, overrides) in &per_layer {
        let layer_dir = forks_root.join(sanitize_slug(layer_name));
        files_written +=
            write_single_layer_fork_files(&layer_dir, base_files, tracks, clean, overrides)?;
    }
    Ok(files_written)
}

fn write_single_layer_fork_files(
    layer_dir: &Path,
    base_files: &[(String, String, ParsedFile)],
    tracks: &[LayerTrack],
    clean: &BTreeMap<SymbolId, SymbolDelta>,
    overrides: &BTreeMap<SymbolId, String>,
) -> Result<usize, String> {
    let mut matched_ids = std::collections::BTreeSet::new();
    let mut count = 0usize;

    for (rel, _, parsed) in base_files {
        if let Some(projected) = project_fork_base_file(parsed, clean, overrides, &mut matched_ids)
        {
            write_marker_free_projection(&layer_dir.join(sanitize_rel_path(rel)), &projected)?;
            count += 1;
        }
    }

    for (&sym_id, fork_body) in overrides {
        if matched_ids.contains(&sym_id) {
            continue;
        }
        let rel = find_symbol_location_hint(tracks, sym_id)
            .unwrap_or_else(|| format!("sym_{}.rs", sym_id.to_hex()));
        write_marker_free_projection(
            &layer_dir.join(sanitize_rel_path(&rel)),
            &ensure_trailing_lf(fork_body),
        )?;
        count += 1;
    }
    Ok(count)
}

fn project_fork_base_file(
    parsed: &ParsedFile,
    clean: &BTreeMap<SymbolId, SymbolDelta>,
    overrides: &BTreeMap<SymbolId, String>,
    matched_ids: &mut std::collections::BTreeSet<SymbolId>,
) -> Option<String> {
    if !parsed.symbols.iter().any(|s| overrides.contains_key(&s.id)) {
        return None;
    }
    let mut patched = parsed.clone();
    for sym in &mut patched.symbols {
        if let Some(delta) = clean.get(&sym.id) {
            apply_delta_to_symbol(sym, delta);
        }
        if let Some(fork_body) = overrides.get(&sym.id) {
            matched_ids.insert(sym.id);
            sym.raw_source =
                strip_matching_trailing_newline(fork_body, &sym.trailing_trivia).to_string();
        }
    }
    Some(reconstruct(&patched))
}

fn apply_delta_to_symbol(sym: &mut drongo_syntax::SymbolNode, delta: &SymbolDelta) {
    if let Some(ref trivia) = delta.new_trivia {
        sym.trailing_trivia.clone_from(trivia);
    }
    if let Some(ref body) = delta.new_body {
        sym.raw_source = strip_matching_trailing_newline(body, &sym.trailing_trivia).to_string();
    }
}

fn strip_matching_trailing_newline<'a>(body: &'a str, trailing_trivia: &str) -> &'a str {
    if (trailing_trivia.starts_with('\n') || trailing_trivia.starts_with("\r\n"))
        && let Some(stripped) = body.strip_suffix('\n')
    {
        return stripped.strip_suffix('\r').unwrap_or(stripped);
    }
    body
}

fn ensure_trailing_lf(body: &str) -> String {
    if body.ends_with('\n') {
        body.to_string()
    } else {
        format!("{body}\n")
    }
}

fn find_symbol_location_hint(tracks: &[LayerTrack], sym_id: SymbolId) -> Option<String> {
    for track in tracks {
        if let Some(loc) = track
            .deltas
            .get(&sym_id)
            .and_then(|d| d.location_path.as_deref())
        {
            let cleaned = sanitize_rel_path(loc);
            if !cleaned.is_empty() {
                return Some(cleaned);
            }
        }
    }
    None
}

fn sanitize_slug(raw: &str) -> String {
    let mut slug = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            slug.push(ch);
        } else {
            slug.push('_');
        }
    }
    let trimmed = slug.trim_matches('.').trim_matches('_');
    if trimmed.is_empty() {
        "layer".to_string()
    } else {
        trimmed.to_string()
    }
}

fn sanitize_rel_path(raw: &str) -> String {
    let norm = raw.replace('\\', "/");
    let mut parts = Vec::new();
    for comp in Path::new(&norm).components() {
        if let Component::Normal(seg) = comp {
            let s = seg.to_string_lossy();
            if !s.is_empty() {
                parts.push(s.into_owned());
            }
        }
    }
    if parts.is_empty() {
        "projected.rs".to_string()
    } else {
        parts.join("/")
    }
}

fn has_git_conflict_markers(src: &str) -> bool {
    src.lines().any(|line| {
        line.starts_with("<<<<<<<") || line.starts_with("=======") || line.starts_with(">>>>>>>")
    })
}

fn write_marker_free_projection(dest: &Path, projected: &str) -> Result<(), String> {
    if has_git_conflict_markers(projected) {
        return Err(format!(
            "DRG-04 violation: conflict markers forbidden in materialized projection '{}'",
            dest.display()
        ));
    }
    let _ = atomic_write_preserving_cache(dest, projected.as_bytes()).map_err(|e| e.to_string())?;
    Ok(())
}

/// Verifies `DRG-01` lossless CST parse/reconstruct bijection and `DRG-04` marker-free
/// invariants across all materialized `SuperpositionFork` / `mix` files under `<drongo_dir>/mix/`.
pub(super) fn verify_materialized_forks(
    drongo_dir: &Path,
    worktree: Option<&Path>,
    tracks: &[LayerTrack],
) -> Result<usize, String> {
    if tracks.iter().any(|t| !t.deltas.is_empty()) {
        let _ = materialize_mix_projection(drongo_dir, worktree, tracks)?;
    }
    let mix_dir = drongo_dir.join("mix");
    if !mix_dir.is_dir() {
        return Ok(0);
    }
    let files = collect_mix_files_direct(&mix_dir);
    let mut verified = 0usize;
    for (rel, src) in files {
        if has_git_conflict_markers(&src) {
            return Err(format!(
                "DRG-04 conflict markers found in materialized fork '{rel}'"
            ));
        }
        let parsed = parse_source(&rel, &src);
        if reconstruct(&parsed) != src {
            return Err(format!(
                "DRG-01 lossless CST reconstruction failed on materialized fork '{rel}'"
            ));
        }
        verified += 1;
    }
    Ok(verified)
}

fn collect_mix_files_direct(mix_dir: &Path) -> Vec<(String, String)> {
    let mut stack = vec![mix_dir.to_path_buf()];
    let mut rels = Vec::new();
    while let Some(dir) = stack.pop() {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                visit_mix_dir_entry(mix_dir, &entry, &mut stack, &mut rels);
            }
        }
    }
    rels.sort_by(|a, b| a.0.cmp(&b.0));
    rels.into_iter()
        .filter_map(|(rel, full)| {
            read_utf8_bounded_single_open(&full, MAX_DRONGO_FILE_BYTES).map(|src| (rel, src))
        })
        .collect()
}

fn visit_mix_dir_entry(
    mix_dir: &Path,
    entry: &fs::DirEntry,
    stack: &mut Vec<PathBuf>,
    rels: &mut Vec<(String, PathBuf)>,
) {
    let Ok(ft) = entry.file_type() else {
        return;
    };
    if ft.is_symlink() {
        return;
    }
    let p = entry.path();
    if ft.is_dir() {
        stack.push(p);
        return;
    }
    if ft.is_file()
        && let Ok(rel_path) = p.strip_prefix(mix_dir)
    {
        let rel = rel_path.to_string_lossy().replace('\\', "/");
        if is_parseable_source(&rel) {
            rels.push((rel, p));
        }
    }
}

pub(super) fn read_oplog_readonly(drongo_dir: &Path) -> OpLog {
    let mut log = OpLog::new();
    let Ok(raw) = fs::read_to_string(drongo_dir.join("oplog.json")) else {
        return log;
    };
    let Ok(val) = parse_json(&raw) else {
        return log;
    };
    let Some(arr) = val.get("entries").and_then(JsonValue::as_array) else {
        return log;
    };
    for item in arr {
        let desc = item
            .get("description")
            .and_then(JsonValue::as_str)
            .unwrap_or("op");
        let is_green = item
            .get("isGreen")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        if let Some(hex) = item.get("root").and_then(JsonValue::as_str)
            && let Some(obj_id) = ObjectId::from_hex(hex)
        {
            log.record_op(desc, obj_id);
            if is_green {
                log.record_green(obj_id);
            }
        }
    }
    log
}

pub(super) fn write_oplog_state(drongo_dir: &Path, log: &OpLog) -> Result<(), String> {
    fs::create_dir_all(drongo_dir).map_err(|e| e.to_string())?;
    let items: Vec<JsonValue> = log
        .entries()
        .iter()
        .map(|e| {
            let seq = i64::try_from(e.seq).unwrap_or(0);
            j_obj([
                ("seq", JsonValue::Int(seq)),
                ("description", JsonValue::Str(e.description.clone())),
                ("root", JsonValue::Str(e.root.to_hex())),
                ("isGreen", JsonValue::Bool(e.is_green)),
            ])
        })
        .collect();
    let root = j_obj([("entries", JsonValue::Array(items))]);
    atomic_write_lf(&drongo_dir.join("oplog.json"), &root.to_pretty_string())
        .map_err(|e| e.to_string())
}

pub(super) fn collect_parsed_files(
    worktree: &Path,
    only_rel: Option<&[String]>,
) -> Vec<(String, String, ParsedFile)> {
    let candidates: Vec<String> = match only_rel {
        Some(explicit) => explicit.to_vec(),
        None => list_repo_files(worktree, SKIP_DIRS),
    };
    let mut out = Vec::new();
    for rel in candidates {
        if !is_parseable_source(&rel) {
            continue;
        }
        let full = worktree.join(&rel);
        let Some(src) = read_utf8_bounded_single_open(&full, MAX_DRONGO_FILE_BYTES) else {
            continue;
        };
        let parsed = parse_source(&rel, &src);
        out.push((rel, src, parsed));
    }
    out
}

fn is_parseable_source(rel: &str) -> bool {
    [
        ".rs", ".ts", ".tsx", ".js", ".jsx", ".py", ".go", ".c", ".cpp", ".h", ".zig", ".sql",
    ]
    .iter()
    .any(|ext| rel.ends_with(ext))
}

pub(super) fn snapshot_worktree_to_cas(
    worktree: &Path,
    cas: &mut CasStore,
) -> Result<WorktreeSnap, String> {
    let rels = list_repo_files(worktree, SKIP_DIRS);
    let mut manifest = String::new();
    let mut symbols_count = 0usize;
    let mut raw_files = Vec::new();

    for rel in rels {
        let full = worktree.join(&rel);
        let Ok(bytes) = fs::read(&full) else {
            continue;
        };
        let (obj_id, _) = cas.put_blob_dual(&bytes).map_err(|e| e.to_string())?;
        if is_parseable_source(&rel)
            && let Ok(src) = std::str::from_utf8(&bytes)
        {
            let parsed = parse_source(&rel, src);
            symbols_count += parsed.symbols.len();
        }
        manifest.push_str(&obj_id.to_hex());
        manifest.push(' ');
        manifest.push_str(&rel);
        manifest.push('\n');
        raw_files.push((rel, bytes));
    }

    let snap_id = cas
        .put_blob(manifest.as_bytes())
        .map_err(|e| e.to_string())?;
    let count = raw_files.len();
    Ok((snap_id, count, symbols_count, raw_files))
}

pub(super) fn maybe_record_symbiotic_bridge(
    mode: &WorkspaceMode,
    cas: &mut CasStore,
    raw_files: &[(String, Vec<u8>)],
    snap_id: ObjectId,
    message: &str,
) -> Result<(Option<String>, usize), String> {
    let WorkspaceMode::SymbioticGitDrongo {
        git_common_dir,
        drongo_dir,
        ..
    } = mode
    else {
        return Ok((None, 0));
    };

    let mut bridge = BridgeMap::open(&drongo_dir.join("bridge.map")).map_err(|e| e.to_string())?;
    if raw_files.is_empty() {
        let git_oid = GitOid20::from_git_blob(message.as_bytes());
        let _ = bridge.insert(snap_id, git_oid).map_err(|e| e.to_string())?;
        return Ok((Some(git_oid.to_hex()), bridge.len()));
    }

    let parents = read_main_parent_if_resolvable(git_common_dir);
    let author = "Drongo <drongo@interlinked.local> 1767000000 +0000";
    let commit_msg = format!("{}\n", message.trim());
    let (_, git_commit) = save_symbiotic_commit(
        git_common_dir,
        cas,
        &mut bridge,
        raw_files,
        &parents,
        author,
        &commit_msg,
    )
    .map_err(|e| e.to_string())?;
    Ok((Some(git_commit.to_hex()), bridge.len()))
}

fn read_main_parent_if_resolvable(git_dir: &Path) -> Vec<GitOid20> {
    let Ok(raw) = fs::read_to_string(git_dir.join("refs/heads/main")) else {
        return Vec::new();
    };
    let Some(oid) = GitOid20::from_hex(raw.trim()) else {
        return Vec::new();
    };
    let mut odb = match OdbReader::open(git_dir) {
        Ok(r) => r,
        Err(_) => return Vec::new(),
    };
    if odb.read_object(&oid).ok().flatten().is_some() {
        vec![oid]
    } else {
        Vec::new()
    }
}

pub(super) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX[usize::from(b >> 4)]));
        out.push(char::from(HEX[usize::from(b & 0x0F)]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_store_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "interlinked-drongo-store-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn layers_and_oplog_state_roundtrip_and_cas_worktree_snapshot() {
        let root = temp_store_dir("roundtrip");
        let drongo_dir = root.join(".drongo");

        let mut t1 = make_empty_track("index");
        let mut t2 = make_empty_track("experiment");
        t2.solo = true;
        t1.muted = false;
        write_layers_state(&drongo_dir, &[t1, t2]).unwrap();

        let loaded_tracks = read_layers_readonly(&drongo_dir);
        assert_eq!(loaded_tracks.len(), 2);
        assert_eq!(
            active_layer_names(&loaded_tracks),
            vec!["experiment".to_string()]
        );

        let mut log = OpLog::new();
        let milestone = ObjectId::from_bytes(b"green-checkpoint");
        log.record_op("save-1", milestone);
        log.record_green(milestone);
        write_oplog_state(&drongo_dir, &log).unwrap();

        let mut reloaded = read_oplog_readonly(&drongo_dir);
        assert_eq!(reloaded.rewind_green(), Some(milestone));

        let wt = root.join("wt");
        fs::create_dir_all(wt.join("src")).unwrap();
        fs::write(wt.join("src/main.rs"), "pub fn run() -> u8 { 3 }\n").unwrap();
        let mut cas = CasStore::open(&drongo_dir.join("cas")).unwrap();
        let (_, files_count, sym_count, _) = snapshot_worktree_to_cas(&wt, &mut cas).unwrap();
        assert_eq!(files_count, 1);
        assert_eq!(sym_count, 1);

        let _ = fs::remove_dir_all(&root);
    }
}
