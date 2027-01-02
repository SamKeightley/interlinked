#![forbid(unsafe_code)]
//! `interlinked drongo` — CST/CAS workspace, DAW layers, Tarjan SCC unbraid, and `OpLog` CLI.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use drongo_cas::{CasStore, ObjectId};
use drongo_fs::{DiscoveredWorkspace, WorkspaceMode, WorkspaceOpener};
use drongo_git::BridgeMap;
use drongo_graph::{LayerTrack, unbraid_dirty_edits, unbraid_with_loc_budget};
use drongo_mesh::{
    DEFAULT_STUN_ENDPOINT, GossipSketchTracker, LAN_MULTICAST_IPV4, LAN_MULTICAST_PORT,
    loopback_mesh_roundtrip,
};
use drongo_syntax::{SymbolId, SymbolNode, reconstruct};
use interlinked_core::fs_walk::git_dirty_rel_paths;
use interlinked_core::json::JsonValue;
use interlinked_core::util::atomic_write_lf;
use interlinked_cortex::CortexView;
use interlinked_crypto::blake3_hash;

use super::drongo_store::{
    MixProjectionReport, active_layer_names, capture_worktree_into_track, collect_parsed_files,
    hex_encode, j_obj, j_usize, make_empty_track, materialize_mix_projection,
    maybe_record_symbiotic_bridge, read_layers_readonly, read_oplog_readonly,
    snapshot_worktree_to_cas, verify_materialized_forks, write_layers_state, write_oplog_state,
};
use super::{fail_err, fail_usage, next_flag_val, resolve_target};

#[derive(Default)]
struct DrongoCliArgs {
    action: String,
    positional: Vec<String>,
    target: Option<String>,
    native: bool,
    green: bool,
    forks: bool,
    message: Option<String>,
    max_loc: Option<usize>,
    as_json: bool,
}

pub(crate) fn cmd_drongo(args: &[String]) -> i32 {
    let parsed = match parse_drongo_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    let root = resolve_target(parsed.target.as_deref());
    match dispatch_drongo_subcommand(&root, &parsed) {
        Ok(val) => {
            if parsed.as_json {
                println!("{}", val.to_pretty_string().trim_end());
            } else {
                let mode = val.get("mode").and_then(JsonValue::as_str).unwrap_or("-");
                println!("drongo {}: ok=true | mode={mode}", parsed.action);
            }
            0
        }
        Err(msg) => emit_drongo_err(&msg, parsed.as_json),
    }
}

fn parse_drongo_args(args: &[String]) -> Result<DrongoCliArgs, String> {
    let mut out = DrongoCliArgs::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => out.target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--native" => out.native = true,
            "--green" => out.green = true,
            "--forks" => out.forks = true,
            "--message" | "-m" => {
                let flag = args[i].as_str();
                out.message = Some(next_flag_val(args, &mut i, flag)?.to_string());
            }
            "--max-loc" => {
                let raw = next_flag_val(args, &mut i, "--max-loc")?;
                out.max_loc = Some(
                    raw.parse::<usize>()
                        .ok()
                        .filter(|&n| n >= 1)
                        .ok_or_else(|| format!("invalid --max-loc '{raw}'"))?,
                );
            }
            "--json" => out.as_json = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown option '{other}' for drongo"));
            }
            other if out.action.is_empty() => out.action = other.to_string(),
            other => out.positional.push(other.to_string()),
        }
        i += 1;
    }
    if out.action.is_empty() {
        return Err(
            "drongo requires subcommand: init|status|layer|unbraid|rewind|test|shadows|save|sync|detach-git|attach-git"
                .to_string(),
        );
    }
    Ok(out)
}

fn dispatch_drongo_subcommand(root: &Path, args: &DrongoCliArgs) -> Result<JsonValue, String> {
    match args.action.as_str() {
        "init" => drongo_init(root, args.native),
        "status" => drongo_status(root),
        "layer" => drongo_layer(root, &args.positional),
        "unbraid" => drongo_unbraid(root, args.max_loc),
        "rewind" => drongo_rewind(root, args.green),
        "save" => drongo_save(
            root,
            args.message.as_deref().unwrap_or("drongo: snapshot"),
            args.green,
        ),
        "test" => drongo_test(root, args.green, args.forks),
        "shadows" => drongo_shadows(root),
        "sync" => drongo_sync(root),
        "detach-git" => drongo_detach_git(root),
        "attach-git" => drongo_attach_git(root),
        other => Err(format!("unknown drongo subcommand '{other}'")),
    }
}

fn mode_label(mode: &WorkspaceMode) -> &'static str {
    match mode {
        WorkspaceMode::PureGitSidecar { .. } => "pure-git-sidecar",
        WorkspaceMode::SymbioticGitDrongo { .. } => "symbiotic-git-drongo",
        WorkspaceMode::BareGraphOnly {
            is_drongo_native: false,
            ..
        } => "bare-git",
        WorkspaceMode::BareGraphOnly {
            is_drongo_native: true,
            ..
        } => "bare-drongo",
        WorkspaceMode::StandaloneDrongo { .. } => "standalone-drongo",
    }
}

fn drongo_init(root: &Path, native: bool) -> Result<JsonValue, String> {
    fs::create_dir_all(root).map_err(|e| format!("failed creating {}: {e}", root.display()))?;
    let (drongo_dir, mode_str) = if native {
        init_standalone_drongo_dir(root)?
    } else if let Ok(ws) = WorkspaceOpener::discover(root) {
        init_from_discovered(&ws)?
    } else {
        init_standalone_drongo_dir(root)?
    };

    let cas = CasStore::open(&drongo_dir.join("cas")).map_err(|e| e.to_string())?;
    let tracks = read_layers_readonly(&drongo_dir);
    write_layers_state(&drongo_dir, &tracks)?;

    Ok(j_obj([
        ("ok", JsonValue::Bool(true)),
        ("mode", JsonValue::Str(mode_str.to_string())),
        ("native", JsonValue::Bool(native)),
        (
            "drongoDir",
            JsonValue::Str(drongo_dir.to_string_lossy().replace('\\', "/")),
        ),
        ("mmrRoot", JsonValue::Str(hex_encode(&cas.mmr_root()))),
    ]))
}

fn init_standalone_drongo_dir(root: &Path) -> Result<(PathBuf, &'static str), String> {
    let dir = root.join(".drongo");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let head = dir.join("HEAD");
    if !head.is_file() {
        atomic_write_lf(&head, "ref: refs/heads/main\n").map_err(|e| e.to_string())?;
    }
    Ok((dir, "standalone-drongo"))
}

fn init_from_discovered(ws: &DiscoveredWorkspace) -> Result<(PathBuf, &'static str), String> {
    match &ws.mode {
        WorkspaceMode::PureGitSidecar { git_common_dir, .. }
        | WorkspaceMode::SymbioticGitDrongo { git_common_dir, .. } => {
            let sym = git_common_dir.join("drongo");
            fs::create_dir_all(&sym).map_err(|e| e.to_string())?;
            let _ = BridgeMap::open(&sym.join("bridge.map")).map_err(|e| e.to_string())?;
            Ok((sym, "symbiotic-git-drongo"))
        }
        WorkspaceMode::StandaloneDrongo { drongo_dir, .. } => {
            Ok((drongo_dir.clone(), "standalone-drongo"))
        }
        WorkspaceMode::BareGraphOnly {
            repo_dir,
            is_drongo_native,
        } => {
            let sub = if *is_drongo_native {
                repo_dir.clone()
            } else {
                repo_dir.join("drongo")
            };
            fs::create_dir_all(&sub).map_err(|e| e.to_string())?;
            Ok((sub, "bare"))
        }
    }
}

/// Discovers workspace mode via `WorkspaceOpener` (writing ZERO files into `.git/` in Pure `.git`
/// mode `DRG-03`), counts CST symbols via `drongo_syntax`, and reports active layers & green milestone.
pub(crate) fn drongo_status(root: &Path) -> Result<JsonValue, String> {
    let ws = WorkspaceOpener::discover(root).map_err(|e| e.to_string())?;
    let drongo_dir = ws.effective_drongo_dir();

    let (parsed_files, symbol_count) = match ws.worktree() {
        Some(wt) => count_worktree_symbols(wt),
        None => (0, 0),
    };

    let tracks = read_layers_readonly(drongo_dir);
    let active_layers: Vec<JsonValue> = active_layer_names(&tracks)
        .into_iter()
        .map(JsonValue::Str)
        .collect();

    let mut oplog = read_oplog_readonly(drongo_dir);
    let green_hex = oplog.rewind_green().map(|id| id.to_hex());

    Ok(j_obj([
        ("ok", JsonValue::Bool(true)),
        ("mode", JsonValue::Str(mode_label(&ws.mode).to_string())),
        (
            "root",
            JsonValue::Str(ws.root.to_string_lossy().replace('\\', "/")),
        ),
        (
            "drongoDir",
            JsonValue::Str(drongo_dir.to_string_lossy().replace('\\', "/")),
        ),
        ("parsedFiles", j_usize(parsed_files)),
        ("symbolCount", j_usize(symbol_count)),
        ("activeLayers", JsonValue::Array(active_layers)),
        (
            "greenMilestone",
            green_hex.map_or(JsonValue::Null, JsonValue::Str),
        ),
    ]))
}

fn count_worktree_symbols(worktree: &Path) -> (usize, usize) {
    let parsed = collect_parsed_files(worktree, None);
    let files = parsed.len();
    let symbols = parsed.iter().map(|(_, _, p)| p.symbols.len()).sum();
    (files, symbols)
}

fn drongo_layer(root: &Path, pos: &[String]) -> Result<JsonValue, String> {
    let sub = pos.first().map_or("list", String::as_str);
    let ws = WorkspaceOpener::discover(root).map_err(|e| e.to_string())?;
    let drongo_dir = ws.effective_drongo_dir();
    let mut tracks = read_layers_readonly(drongo_dir);

    match sub {
        "list" => Ok(build_layers_json(&tracks, "list")),
        "new" => {
            let name = require_layer_arg(pos, "new")?;
            if !tracks.iter().any(|t| t.name == name) {
                tracks.push(make_empty_track(name));
                write_layers_state(drongo_dir, &tracks)?;
            }
            Ok(build_layers_json(&tracks, "new"))
        }
        "on" => {
            let name = require_layer_arg(pos, "on")?;
            mutate_named_track(&mut tracks, name, |t| t.muted = false)?;
            write_layers_state(drongo_dir, &tracks)?;
            Ok(build_layers_json(&tracks, "on"))
        }
        "off" => {
            let name = require_layer_arg(pos, "off")?;
            mutate_named_track(&mut tracks, name, |t| {
                t.muted = true;
                t.solo = false;
            })?;
            write_layers_state(drongo_dir, &tracks)?;
            Ok(build_layers_json(&tracks, "off"))
        }
        "solo" => {
            let name = require_layer_arg(pos, "solo")?;
            apply_solo_track(&mut tracks, name)?;
            write_layers_state(drongo_dir, &tracks)?;
            Ok(build_layers_json(&tracks, "solo"))
        }
        "capture" => {
            let name = require_layer_arg(pos, "capture")?;
            if !tracks.iter().any(|t| t.name == name) {
                tracks.push(make_empty_track(name));
            }
            if let Some(wt) = ws.worktree() {
                mutate_named_track(&mut tracks, name, |t| {
                    let _ = capture_worktree_into_track(wt, t);
                })?;
            }
            write_layers_state(drongo_dir, &tracks)?;
            Ok(build_layers_json(&tracks, "capture"))
        }
        "mix" => {
            let report = materialize_mix_projection(drongo_dir, ws.worktree(), &tracks)?;
            Ok(build_mix_json(&report))
        }
        other => Err(format!(
            "unknown drongo layer action '{other}' (expected list|new|on|off|solo|capture|mix)"
        )),
    }
}

fn require_layer_arg<'a>(pos: &'a [String], verb: &str) -> Result<&'a str, String> {
    pos.get(1)
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("drongo layer {verb} requires <name>"))
}

fn mutate_named_track<F: FnOnce(&mut LayerTrack)>(
    tracks: &mut [LayerTrack],
    name: &str,
    f: F,
) -> Result<(), String> {
    let Some(track) = tracks.iter_mut().find(|t| t.name == name) else {
        return Err(format!("layer '{name}' not found"));
    };
    f(track);
    Ok(())
}

fn apply_solo_track(tracks: &mut [LayerTrack], target_name: &str) -> Result<(), String> {
    if !tracks.iter().any(|t| t.name == target_name) {
        return Err(format!("layer '{target_name}' not found"));
    }
    for t in tracks {
        if t.name == target_name {
            t.solo = true;
            t.muted = false;
        } else {
            t.solo = false;
        }
    }
    Ok(())
}

fn build_layers_json(tracks: &[LayerTrack], action: &str) -> JsonValue {
    let active = active_layer_names(tracks);
    let items: Vec<JsonValue> = tracks
        .iter()
        .map(|t| {
            j_obj([
                ("name", JsonValue::Str(t.name.clone())),
                ("muted", JsonValue::Bool(t.muted)),
                ("solo", JsonValue::Bool(t.solo)),
                (
                    "active",
                    JsonValue::Bool(active.iter().any(|a| a == &t.name)),
                ),
            ])
        })
        .collect();
    j_obj([
        ("ok", JsonValue::Bool(true)),
        ("action", JsonValue::Str(action.to_string())),
        ("layers", JsonValue::Array(items)),
    ])
}

fn build_mix_json(report: &MixProjectionReport) -> JsonValue {
    j_obj([
        ("ok", JsonValue::Bool(true)),
        ("action", JsonValue::Str("mix".to_string())),
        ("status", JsonValue::Str(report.status.to_string())),
        ("mergedDeltas", j_usize(report.merged_deltas)),
        ("superpositionForks", j_usize(report.fork_count)),
        ("forkCount", j_usize(report.fork_count)),
        ("materializedFiles", j_usize(report.materialized_files)),
        (
            "materializedDir",
            JsonValue::Str(report.materialized_dir.to_string_lossy().replace('\\', "/")),
        ),
    ])
}

pub(crate) fn drongo_unbraid(root: &Path, max_loc: Option<usize>) -> Result<JsonValue, String> {
    let worktree = WorkspaceOpener::discover(root)
        .ok()
        .and_then(|ws| ws.worktree().map(Path::to_path_buf))
        .unwrap_or_else(|| root.to_path_buf());

    if !worktree.is_dir() {
        return Err(format!("worktree not found: {}", worktree.display()));
    }

    let dirty_opt = git_dirty_rel_paths(&worktree).filter(|d| !d.is_empty());
    let mut parsed_files = collect_parsed_files(&worktree, dirty_opt.as_deref());
    if parsed_files.is_empty() && dirty_opt.is_some() {
        parsed_files = collect_parsed_files(&worktree, None);
    }

    let mut nodes: Vec<SymbolNode> = Vec::new();
    let mut meta: BTreeMap<SymbolId, (String, String)> = BTreeMap::new();
    for (rel, _, pf) in parsed_files {
        for sym in pf.symbols {
            meta.insert(sym.id, (sym.name.clone(), rel.clone()));
            nodes.push(sym);
        }
    }

    let raw_slices = match max_loc {
        Some(budget) => unbraid_with_loc_budget(&nodes, budget),
        None => unbraid_dirty_edits(&nodes),
    };

    let slices_json: Vec<JsonValue> = raw_slices
        .iter()
        .enumerate()
        .map(|(idx, ids)| encode_unbraid_slice(idx + 1, ids, &meta))
        .collect();

    Ok(j_obj([
        ("ok", JsonValue::Bool(true)),
        ("totalSymbols", j_usize(nodes.len())),
        ("sliceCount", j_usize(slices_json.len())),
        ("slices", JsonValue::Array(slices_json)),
    ]))
}

fn encode_unbraid_slice(
    index: usize,
    ids: &[SymbolId],
    meta: &BTreeMap<SymbolId, (String, String)>,
) -> JsonValue {
    let symbols: Vec<JsonValue> = ids
        .iter()
        .map(|id| {
            let (name, file) = meta
                .get(id)
                .cloned()
                .unwrap_or_else(|| ("unknown".to_string(), String::new()));
            j_obj([
                ("id", JsonValue::Str(id.to_hex())),
                ("name", JsonValue::Str(name)),
                ("file", JsonValue::Str(file)),
            ])
        })
        .collect();
    j_obj([
        ("sliceIndex", j_usize(index)),
        ("symbols", JsonValue::Array(symbols)),
    ])
}

fn drongo_rewind(root: &Path, to_green: bool) -> Result<JsonValue, String> {
    let ws = WorkspaceOpener::discover(root).map_err(|e| e.to_string())?;
    let drongo_dir = ws.effective_drongo_dir();
    let mut oplog = read_oplog_readonly(drongo_dir);

    let target_root = if to_green {
        oplog.rewind_green()
    } else {
        oplog.undo()
    };

    if target_root.is_some() && drongo_dir.is_dir() {
        write_oplog_state(drongo_dir, &oplog)?;
    }

    Ok(j_obj([
        ("ok", JsonValue::Bool(true)),
        ("green", JsonValue::Bool(to_green)),
        ("restored", JsonValue::Bool(target_root.is_some())),
        (
            "milestone",
            target_root.map_or(JsonValue::Null, |id| JsonValue::Str(id.to_hex())),
        ),
    ]))
}

fn drongo_save(root: &Path, message: &str, mark_green: bool) -> Result<JsonValue, String> {
    let ws = WorkspaceOpener::discover(root).map_err(|e| e.to_string())?;
    let drongo_dir = ws.effective_drongo_dir().to_path_buf();
    fs::create_dir_all(&drongo_dir).map_err(|e| e.to_string())?;

    let mut cas = CasStore::open(&drongo_dir.join("cas")).map_err(|e| e.to_string())?;
    let (snap_id, files_saved, symbols_count, raw_files) = match ws.worktree() {
        Some(wt) => snapshot_worktree_to_cas(wt, &mut cas)?,
        None => (
            cas.put_blob(b"bare\n").map_err(|e| e.to_string())?,
            0,
            0,
            Vec::new(),
        ),
    };

    let mut oplog = read_oplog_readonly(&drongo_dir);
    oplog.record_op(message, snap_id);
    if mark_green {
        oplog.record_green(snap_id);
    }
    write_oplog_state(&drongo_dir, &oplog)?;

    let (symbiotic_git, bridge_entries) =
        maybe_record_symbiotic_bridge(&ws.mode, &mut cas, &raw_files, snap_id, message)?;

    Ok(j_obj([
        ("ok", JsonValue::Bool(true)),
        ("snapshotId", JsonValue::Str(snap_id.to_hex())),
        ("mmrRoot", JsonValue::Str(hex_encode(&cas.mmr_root()))),
        ("filesSaved", j_usize(files_saved)),
        ("symbolsIndexed", j_usize(symbols_count)),
        ("green", JsonValue::Bool(mark_green)),
        (
            "symbioticGitOid",
            symbiotic_git.map_or(JsonValue::Null, JsonValue::Str),
        ),
        ("bridgeEntries", j_usize(bridge_entries)),
    ]))
}

fn drongo_test(root: &Path, mark_green: bool, verify_forks: bool) -> Result<JsonValue, String> {
    let ws = WorkspaceOpener::discover(root).map_err(|e| e.to_string())?;
    let drongo_dir = ws.effective_drongo_dir();
    let mut verified = 0usize;
    if let Some(wt) = ws.worktree() {
        for (_, src, parsed) in collect_parsed_files(wt, None) {
            if reconstruct(&parsed) != src {
                return Err("DRG-01 lossless CST reconstruction invariant failed".to_string());
            }
            verified += 1;
        }
    }

    let fork_variants_verified = if verify_forks {
        let tracks = read_layers_readonly(drongo_dir);
        verify_materialized_forks(drongo_dir, ws.worktree(), &tracks)?
    } else {
        0
    };

    let mut green_hex = None;
    if mark_green {
        fs::create_dir_all(drongo_dir).map_err(|e| e.to_string())?;
        let mut oplog = read_oplog_readonly(drongo_dir);
        let root_id = oplog
            .current_root()
            .unwrap_or_else(|| ObjectId::from_bytes(b"drongo-green-test"));
        oplog.record_green(root_id);
        write_oplog_state(drongo_dir, &oplog)?;
        green_hex = Some(root_id.to_hex());
    }

    Ok(j_obj([
        ("ok", JsonValue::Bool(true)),
        ("filesVerified", j_usize(verified)),
        ("forksChecked", JsonValue::Bool(verify_forks)),
        ("forkVariantsVerified", j_usize(fork_variants_verified)),
        ("losslessRoundtrip", JsonValue::Bool(true)),
        (
            "greenMilestone",
            green_hex.map_or(JsonValue::Null, JsonValue::Str),
        ),
    ]))
}

fn drongo_shadows(root: &Path) -> Result<JsonValue, String> {
    let cortex_path = super::v22_cmds::resolve_cortex_bin_path(root);
    let mut count = 0usize;
    if cortex_path.is_file()
        && let Ok(bytes) = fs::read(&cortex_path)
        && let Ok(view) = CortexView::from_bytes(&bytes)
    {
        count = view.shadow_count();
    }
    Ok(j_obj([
        ("ok", JsonValue::Bool(true)),
        ("shadowCount", j_usize(count)),
    ]))
}

fn drongo_sync(root: &Path) -> Result<JsonValue, String> {
    let ws = WorkspaceOpener::discover(root).map_err(|e| e.to_string())?;
    let drongo_dir = ws.effective_drongo_dir();
    let peer_seed = blake3_hash(ws.root.to_string_lossy().as_bytes());
    let mut tracker = GossipSketchTracker::new(peer_seed);

    let cas_dir = drongo_dir.join("cas");
    let mmr_hex = if cas_dir.is_dir() {
        let cas = CasStore::open(&cas_dir).map_err(|e| e.to_string())?;
        let mmr = cas.mmr_root();
        let _ = tracker.insert_checkpoint(ObjectId(mmr));
        hex_encode(&mmr)
    } else {
        hex_encode(&[0u8; 32])
    };
    let hb = tracker.heartbeat();
    let (live_ok, live_detail) = match loopback_mesh_roundtrip() {
        Ok(_) => (true, "loopback-ok".to_string()),
        Err(err) => (false, err.to_string()),
    };
    Ok(j_obj([
        ("ok", JsonValue::Bool(live_ok)),
        ("mmrRoot", JsonValue::Str(mmr_hex)),
        (
            "checkpointsFp",
            JsonValue::Str(format!("0x{:016x}", hb.checkpoints_fp)),
        ),
        (
            "lanMulticast",
            JsonValue::Str(format!("{LAN_MULTICAST_IPV4}:{LAN_MULTICAST_PORT}")),
        ),
        (
            "stunEndpoint",
            JsonValue::Str(DEFAULT_STUN_ENDPOINT.to_string()),
        ),
        ("liveTransport", JsonValue::Str(live_detail)),
    ]))
}

fn drongo_detach_git(root: &Path) -> Result<JsonValue, String> {
    let (native_dir, _) = init_standalone_drongo_dir(root)?;
    let _ = CasStore::open(&native_dir.join("cas")).map_err(|e| e.to_string())?;
    if let Ok(ws) = WorkspaceOpener::discover(root)
        && let WorkspaceMode::SymbioticGitDrongo { drongo_dir, .. } = ws.mode
    {
        let _ = fs::remove_dir_all(&drongo_dir);
    }
    Ok(j_obj([
        ("ok", JsonValue::Bool(true)),
        ("mode", JsonValue::Str("standalone-drongo".to_string())),
        (
            "drongoDir",
            JsonValue::Str(native_dir.to_string_lossy().replace('\\', "/")),
        ),
    ]))
}

fn drongo_attach_git(root: &Path) -> Result<JsonValue, String> {
    let ws = WorkspaceOpener::discover(root).map_err(|e| e.to_string())?;
    let git_common = match &ws.mode {
        WorkspaceMode::PureGitSidecar { git_common_dir, .. }
        | WorkspaceMode::SymbioticGitDrongo { git_common_dir, .. } => git_common_dir.clone(),
        _ => return Err("attach-git requires an existing .git repository".to_string()),
    };
    let sym = git_common.join("drongo");
    fs::create_dir_all(&sym).map_err(|e| e.to_string())?;
    let _ = CasStore::open(&sym.join("cas")).map_err(|e| e.to_string())?;
    let _ = BridgeMap::open(&sym.join("bridge.map")).map_err(|e| e.to_string())?;

    Ok(j_obj([
        ("ok", JsonValue::Bool(true)),
        ("mode", JsonValue::Str("symbiotic-git-drongo".to_string())),
        (
            "drongoDir",
            JsonValue::Str(sym.to_string_lossy().replace('\\', "/")),
        ),
    ]))
}

fn emit_drongo_err(msg: &str, as_json: bool) -> i32 {
    if as_json {
        let out = j_obj([
            ("ok", JsonValue::Bool(false)),
            ("error", JsonValue::Str(msg.to_string())),
        ]);
        println!("{}", out.to_pretty_string().trim_end());
        1
    } else {
        fail_err(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_drongo_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "interlinked-cli-drongo-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn seed_fake_git_repo(root: &Path) {
        let gd = root.join(".git");
        fs::create_dir_all(gd.join("objects")).unwrap();
        fs::create_dir_all(gd.join("refs/heads")).unwrap();
        fs::write(gd.join("HEAD"), b"ref: refs/heads/main\n").unwrap();
        fs::write(
            gd.join("config"),
            b"[core]\n\trepositoryformatversion = 0\n\tbare = false\n",
        )
        .unwrap();
    }

    #[test]
    fn status_writes_zero_files_into_pure_dot_git_and_unbraids_scc_slices() {
        let repo = temp_drongo_dir("drg03-pure-git");
        seed_fake_git_repo(&repo);
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(
            repo.join("src/lib.rs"),
            "pub fn caller() -> u32 { helper() }\npub fn helper() -> u32 { 7 }\n",
        )
        .unwrap();

        let before: Vec<_> = fs::read_dir(repo.join(".git"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();

        let status = drongo_status(&repo).unwrap();
        assert_eq!(
            status.get("mode").and_then(JsonValue::as_str),
            Some("pure-git-sidecar")
        );
        assert_eq!(
            status.get("symbolCount").and_then(JsonValue::as_i64),
            Some(2)
        );

        let after: Vec<_> = fs::read_dir(repo.join(".git"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(before, after, "DRG-03: zero foreign files inside .git/");
        assert!(!repo.join(".git/drongo").exists());

        let unbraided = drongo_unbraid(&repo, None).unwrap();
        assert_eq!(
            unbraided.get("sliceCount").and_then(JsonValue::as_i64),
            Some(2)
        );
        let slices = unbraided
            .get("slices")
            .and_then(JsonValue::as_array)
            .unwrap();
        let first_name = slices[0]
            .get("symbols")
            .and_then(JsonValue::as_array)
            .and_then(|a| a.first())
            .and_then(|s| s.get("name"))
            .and_then(JsonValue::as_str);
        assert_eq!(first_name, Some("helper"));

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn symbiotic_init_layer_save_and_rewind_green_roundtrip() {
        let repo = temp_drongo_dir("symbiotic-flow");
        seed_fake_git_repo(&repo);
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/a.rs"), "pub fn alpha() -> i32 { 1 }\n").unwrap();

        let init_res = drongo_init(&repo, false).unwrap();
        assert_eq!(
            init_res.get("mode").and_then(JsonValue::as_str),
            Some("symbiotic-git-drongo")
        );

        let _ = drongo_layer(&repo, &["new".to_string(), "feat-x".to_string()]).unwrap();
        let _ = drongo_layer(&repo, &["solo".to_string(), "feat-x".to_string()]).unwrap();
        let mixed = drongo_layer(&repo, &["mix".to_string()]).unwrap();
        assert_eq!(
            mixed.get("status").and_then(JsonValue::as_str),
            Some("clean")
        );

        let saved = drongo_save(&repo, "feat: baseline green", true).unwrap();
        let snap_hex = saved
            .get("snapshotId")
            .and_then(JsonValue::as_str)
            .unwrap()
            .to_string();
        assert!(
            saved
                .get("bridgeEntries")
                .and_then(JsonValue::as_i64)
                .unwrap_or(0)
                >= 1
        );

        let rew = drongo_rewind(&repo, true).unwrap();
        assert_eq!(
            rew.get("milestone").and_then(JsonValue::as_str),
            Some(snap_hex.as_str())
        );

        let test_res = drongo_test(&repo, true, false).unwrap();
        assert_eq!(
            test_res
                .get("losslessRoundtrip")
                .and_then(JsonValue::as_bool),
            Some(true)
        );
        let sync_res = drongo_sync(&repo).unwrap();
        assert_eq!(sync_res.get("ok").and_then(JsonValue::as_bool), Some(true));

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn layer_mix_materializes_marker_free_superposition_forks_and_test_forks_verifies_cst() {
        let repo = temp_drongo_dir("drg04-mix-forks");
        let _ = drongo_init(&repo, true).unwrap();
        fs::create_dir_all(repo.join("src")).unwrap();

        fs::write(
            repo.join("src/calc.rs"),
            "pub fn compute(x: i32) -> i32 { x + 10 }\npub fn helper() -> i32 { 7 }\n",
        )
        .unwrap();
        let _ = drongo_layer(&repo, &["capture".to_string(), "feat-alpha".to_string()]).unwrap();

        fs::write(
            repo.join("src/calc.rs"),
            "pub fn compute(x: i32) -> i32 { x * 20 }\npub fn helper() -> i32 { 7 }\n",
        )
        .unwrap();
        let _ = drongo_layer(&repo, &["capture".to_string(), "feat-beta".to_string()]).unwrap();

        let mixed = drongo_layer(&repo, &["mix".to_string()]).unwrap();
        assert_eq!(
            mixed.get("status").and_then(JsonValue::as_str),
            Some("superposition")
        );
        assert_eq!(mixed.get("forkCount").and_then(JsonValue::as_i64), Some(1));
        let mix_dir_str = mixed
            .get("materializedDir")
            .and_then(JsonValue::as_str)
            .unwrap();
        let mix_dir = PathBuf::from(mix_dir_str);
        let alpha_file = mix_dir.join("forks/feat-alpha/src/calc.rs");
        let beta_file = mix_dir.join("forks/feat-beta/src/calc.rs");
        let alpha_src = fs::read_to_string(&alpha_file).unwrap();
        let beta_src = fs::read_to_string(&beta_file).unwrap();
        assert!(alpha_src.contains("x + 10") && !alpha_src.contains("<<<<<<<"));
        assert!(beta_src.contains("x * 20") && !beta_src.contains("<<<<<<<"));

        let parsed_cli = parse_drongo_args(&[
            "test".to_string(),
            "--forks".to_string(),
            "--green".to_string(),
        ])
        .unwrap();
        assert!(parsed_cli.forks && parsed_cli.green);

        let tested = dispatch_drongo_subcommand(&repo, &parsed_cli).unwrap();
        assert_eq!(
            tested.get("forksChecked").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert!(
            tested
                .get("forkVariantsVerified")
                .and_then(JsonValue::as_i64)
                .unwrap_or(0)
                >= 2
        );
        assert!(
            tested
                .get("greenMilestone")
                .and_then(JsonValue::as_str)
                .is_some()
        );

        let _ = fs::remove_dir_all(&repo);
    }
}
