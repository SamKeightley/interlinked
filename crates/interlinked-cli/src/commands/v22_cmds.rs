#![forbid(unsafe_code)]
//! v22 Cortex, Quotient, Hotspots, and CycloneDX 1.6 CBOM CLI subcommands.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use drongo_cas::GitOid20;
use interlinked_core::fs_walk::{list_repo_files, read_utf8_bounded_single_open};
use interlinked_core::hotspot_scanner::{FileHotspot, scan_repo_hotspots};
use interlinked_core::json::JsonValue;
use interlinked_core::util::resolve_git_common_dir;
use interlinked_cortex::{
    CORTEX_VERSION, CortexSnapshot, CortexView, DEFAULT_DREAM_MIN_HOURS,
    DEFAULT_DREAM_MIN_SESSIONS, DreamConsolidationLease, PEER_NOTE_MAGIC, PeerNoteEnvelope,
    PrimitivesDag, ReplayCommit, ReplayConfig, SpecializationsCatalog, audit_kit_catalog,
    decode_peer_note_binary, decode_peer_note_json, generate_cyclonedx_cbom, ingest_external_skill,
    replay_commit_stream,
};

use super::{fail_err, fail_usage, next_flag_val, parse_target_json, resolve_target};

const DEFAULT_HOTSPOT_DAYS: u32 = 90;
const DEFAULT_HOTSPOT_LIMIT: usize = 20;
const DEFAULT_REPLAY_WINDOW: usize = 16;
const MAX_SOURCE_READ_BYTES: u64 = 2 * 1024 * 1024;

fn j_obj<const N: usize>(entries: [(&str, JsonValue); N]) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        map.insert(k.to_string(), v);
    }
    JsonValue::Object(map)
}

fn j_usize(n: usize) -> JsonValue {
    JsonValue::Int(i64::try_from(n).unwrap_or(i64::MAX))
}

fn parse_pos_usize(raw: &str, flag: &str) -> Result<usize, String> {
    raw.parse::<usize>()
        .ok()
        .filter(|&n| n >= 1)
        .ok_or_else(|| format!("invalid {flag} '{raw}' (expected integer >= 1)"))
}

struct HotspotsCliArgs {
    target: Option<String>,
    days: u32,
    limit: usize,
    as_json: bool,
}

pub(crate) fn cmd_hotspots(args: &[String]) -> i32 {
    let parsed = match parse_hotspots_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    let root = resolve_target(parsed.target.as_deref());
    match scan_repo_hotspots(&root, parsed.days, parsed.limit) {
        Ok(hotspots) => {
            if parsed.as_json {
                let json = build_hotspots_json(&root, parsed.days, parsed.limit, &hotspots);
                println!("{}", json.to_pretty_string().trim_end());
            } else if hotspots.is_empty() {
                println!("(no hotspots in last {} days)", parsed.days);
            } else {
                for h in &hotspots {
                    println!(
                        "{:>8.2}  churn={:<4} bugfix={:<3} branches={:<4} {}",
                        h.score, h.churn_commits, h.bugfix_commits, h.branch_tokens, h.path
                    );
                }
            }
            0
        }
        Err(err) => emit_cmd_error(&err.to_string(), parsed.as_json),
    }
}

fn parse_hotspots_args(args: &[String]) -> Result<HotspotsCliArgs, String> {
    let mut out = HotspotsCliArgs {
        target: None,
        days: DEFAULT_HOTSPOT_DAYS,
        limit: DEFAULT_HOTSPOT_LIMIT,
        as_json: false,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => out.target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--days" => {
                let n = parse_pos_usize(next_flag_val(args, &mut i, "--days")?, "--days")?;
                out.days = u32::try_from(n).map_err(|_| "invalid --days".to_string())?;
            }
            "--limit" => {
                out.limit = parse_pos_usize(next_flag_val(args, &mut i, "--limit")?, "--limit")?;
            }
            "--json" => out.as_json = true,
            other => return Err(format!("unknown option '{other}' for hotspots")),
        }
        i += 1;
    }
    Ok(out)
}

fn build_hotspots_json(root: &Path, days: u32, limit: usize, items: &[FileHotspot]) -> JsonValue {
    j_obj([
        ("ok", JsonValue::Bool(true)),
        (
            "target",
            JsonValue::Str(root.to_string_lossy().replace('\\', "/")),
        ),
        ("days", JsonValue::Int(i64::from(days))),
        ("limit", j_usize(limit)),
        ("count", j_usize(items.len())),
        (
            "hotspots",
            JsonValue::Array(items.iter().map(FileHotspot::to_json).collect()),
        ),
    ])
}

#[derive(Default)]
struct QuotientCliArgs {
    target: Option<String>,
    audit: bool,
    ingest: Option<String>,
    as_json: bool,
}

pub(crate) fn cmd_quotient(args: &[String]) -> i32 {
    let parsed = match parse_quotient_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    let root = resolve_target(parsed.target.as_deref());
    match execute_quotient(&root, parsed.audit, parsed.ingest.as_deref()) {
        Ok(report) => {
            if parsed.as_json {
                println!("{}", report.to_pretty_string().trim_end());
            } else {
                print_quotient_human(&report);
            }
            0
        }
        Err(msg) => emit_cmd_error(&msg, parsed.as_json),
    }
}

fn parse_quotient_args(args: &[String]) -> Result<QuotientCliArgs, String> {
    let mut out = QuotientCliArgs::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => out.target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--audit" => out.audit = true,
            "--ingest" => out.ingest = Some(next_flag_val(args, &mut i, "--ingest")?.to_string()),
            "--json" => out.as_json = true,
            other => return Err(format!("unknown option '{other}' for quotient")),
        }
        i += 1;
    }
    if out.audit && out.ingest.is_some() {
        return Err("quotient accepts either --audit or --ingest <path>, not both".to_string());
    }
    Ok(out)
}

pub(crate) fn execute_quotient(
    root: &Path,
    force_audit: bool,
    ingest_opt: Option<&str>,
) -> Result<JsonValue, String> {
    let (dag, catalog) = load_dag_and_specializations(root)?;

    if let Some(ingest_raw) = ingest_opt {
        let skill_path = resolve_ingest_file(root, ingest_raw)?;
        let markdown = fs::read_to_string(&skill_path)
            .map_err(|e| format!("failed reading '{}': {e}", skill_path.display()))?;
        let mut obj = ingest_external_skill(&markdown, &dag)
            .to_json()
            .as_object()
            .cloned()
            .unwrap_or_default();
        obj.insert(
            "path".to_string(),
            JsonValue::Str(skill_path.to_string_lossy().replace('\\', "/")),
        );
        return Ok(finalize_quotient_obj(obj, "ingest", &dag, &catalog));
    }

    if force_audit || root.join("templates").is_dir() {
        let obj = audit_kit_catalog(root)
            .map_err(|e| e.to_string())?
            .to_json()
            .as_object()
            .cloned()
            .unwrap_or_default();
        return Ok(finalize_quotient_obj(obj, "audit", &dag, &catalog));
    }

    Ok(finalize_quotient_obj(
        BTreeMap::new(),
        "summary",
        &dag,
        &catalog,
    ))
}

fn finalize_quotient_obj(
    mut obj: BTreeMap<String, JsonValue>,
    mode: &str,
    dag: &PrimitivesDag,
    catalog: &SpecializationsCatalog,
) -> JsonValue {
    obj.insert("ok".to_string(), JsonValue::Bool(true));
    obj.insert("mode".to_string(), JsonValue::Str(mode.to_string()));
    obj.insert("dagPrimitives".to_string(), j_usize(dag.len()));
    obj.insert("pillarCount".to_string(), j_usize(catalog.pillars().len()));
    obj.insert(
        "specializationCount".to_string(),
        j_usize(catalog.specializations().len()),
    );
    JsonValue::Object(obj)
}

fn load_dag_and_specializations(
    root: &Path,
) -> Result<(PrimitivesDag, SpecializationsCatalog), String> {
    let prim_path = root.join("templates/primitives.json");
    let dag = if prim_path.is_file() {
        let raw = fs::read_to_string(&prim_path)
            .map_err(|e| format!("failed reading {}: {e}", prim_path.display()))?;
        PrimitivesDag::from_json_str(&raw).map_err(|e| e.to_string())?
    } else {
        PrimitivesDag::load_embedded().map_err(|e| e.to_string())?
    };

    let spec_path = root.join("templates/specializations.json");
    let catalog = if spec_path.is_file() {
        let raw = fs::read_to_string(&spec_path)
            .map_err(|e| format!("failed reading {}: {e}", spec_path.display()))?;
        SpecializationsCatalog::from_json_str(&raw, &dag).map_err(|e| e.to_string())?
    } else {
        SpecializationsCatalog::load_embedded(&dag).map_err(|e| e.to_string())?
    };
    Ok((dag, catalog))
}

fn resolve_ingest_file(root: &Path, raw: &str) -> Result<PathBuf, String> {
    let direct = Path::new(raw);
    if direct.is_file() {
        return Ok(direct.to_path_buf());
    }
    let joined = root.join(raw);
    if joined.is_file() {
        return Ok(joined);
    }
    Err(format!("skill file not found: {raw}"))
}

fn print_quotient_human(report: &JsonValue) {
    let mode = report.get("mode").and_then(JsonValue::as_str).unwrap_or("");
    let i64_field = |k: &str| report.get(k).and_then(JsonValue::as_i64).unwrap_or(0);
    let prims = i64_field("dagPrimitives");
    let pillars = i64_field("pillarCount");
    match mode {
        "ingest" => println!(
            "quotient ingest: tokens={}->{} | dag_primitives={prims} | pillars={pillars}",
            i64_field("originalTokens"),
            i64_field("survivingTokens")
        ),
        "audit" => println!(
            "quotient audit: files={} | covered={}/{prims} | pillars={pillars}",
            i64_field("scannedFiles"),
            i64_field("coveredPrimitives")
        ),
        _ => println!("quotient summary: dag_primitives={prims} | pillars={pillars}"),
    }
}

struct CortexCliArgs {
    action: String,
    target: Option<String>,
    window: usize,
    dream: bool,
    force: bool,
    session_id: String,
    peer_note: Option<String>,
    as_json: bool,
}

pub(crate) fn cmd_cortex(args: &[String]) -> i32 {
    let parsed = match parse_cortex_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    let root = resolve_target(parsed.target.as_deref());
    let res = match parsed.action.as_str() {
        "status" => cortex_status(&root),
        "replay" => cortex_replay(&root, parsed.window, parsed.dream),
        "dream" => cortex_dream(&root, parsed.window, &parsed.session_id, parsed.force),
        "sync" => cortex_sync(&root, parsed.peer_note.as_deref()),
        other => return fail_usage(&format!("unknown cortex subcommand '{other}'")),
    };

    match res {
        Ok(val) => {
            if parsed.as_json {
                println!("{}", val.to_pretty_string().trim_end());
            } else {
                let epoch = val
                    .get("commitEpoch")
                    .and_then(JsonValue::as_i64)
                    .unwrap_or(0);
                println!(
                    "cortex {}: ok=true | magic=ILCX | epoch={epoch}",
                    parsed.action
                );
            }
            0
        }
        Err(msg) => emit_cmd_error(&msg, parsed.as_json),
    }
}

fn parse_cortex_args(args: &[String]) -> Result<CortexCliArgs, String> {
    let mut action: Option<String> = None;
    let mut target: Option<String> = None;
    let mut window = DEFAULT_REPLAY_WINDOW;
    let mut dream = false;
    let mut force = false;
    let mut session_id = "cli-session".to_string();
    let mut peer_note: Option<String> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--window" => {
                window = parse_pos_usize(next_flag_val(args, &mut i, "--window")?, "--window")?;
            }
            "--dream" => dream = true,
            "--force" => force = true,
            "--session" => {
                session_id = next_flag_val(args, &mut i, "--session")?.to_string();
            }
            "--peer-note" => {
                peer_note = Some(next_flag_val(args, &mut i, "--peer-note")?.to_string());
            }
            "--json" => as_json = true,
            other if !other.starts_with('-') && action.is_none() => {
                action = Some(other.to_string());
            }
            other => return Err(format!("unknown option '{other}' for cortex")),
        }
        i += 1;
    }

    let Some(act) = action else {
        return Err("cortex requires subcommand: status|replay|dream|sync".to_string());
    };
    Ok(CortexCliArgs {
        action: act,
        target,
        window,
        dream,
        force,
        session_id,
        peer_note,
        as_json,
    })
}

pub(crate) fn resolve_cortex_bin_path(root: &Path) -> PathBuf {
    if let Some(git_common) = resolve_git_common_dir(root) {
        return git_common.join("interlinked/cortex.bin");
    }
    if root.join(".drongo").is_dir() {
        return root.join(".drongo/cortex.bin");
    }
    root.join(".agents/cortex.bin")
}

fn cortex_status(root: &Path) -> Result<JsonValue, String> {
    let path = resolve_cortex_bin_path(root);
    let exists = path.is_file();
    let bytes = if exists {
        fs::read(&path).map_err(|e| format!("failed reading {}: {e}", path.display()))?
    } else {
        CortexSnapshot::default().to_bytes()
    };

    let view = CortexView::from_bytes(&bytes).map_err(|e| e.to_string())?;
    let hdr = view.header();
    let magic_str = std::str::from_utf8(&hdr.magic).unwrap_or("ILCX");
    let epoch = i64::try_from(hdr.commit_epoch).unwrap_or(i64::MAX);

    Ok(j_obj([
        ("ok", JsonValue::Bool(true)),
        ("exists", JsonValue::Bool(exists)),
        ("magic", JsonValue::Str(magic_str.to_string())),
        ("version", JsonValue::Int(i64::from(CORTEX_VERSION))),
        ("commitEpoch", JsonValue::Int(epoch)),
        ("banditCount", j_usize(view.bandit_count())),
        ("connascenceCount", j_usize(view.connascence_count())),
        ("shadowCount", j_usize(view.shadow_count())),
        ("securityCount", j_usize(view.security_count())),
        (
            "path",
            JsonValue::Str(path.to_string_lossy().replace('\\', "/")),
        ),
    ]))
}

fn cortex_dream(
    root: &Path,
    window: usize,
    session_id: &str,
    force: bool,
) -> Result<JsonValue, String> {
    let cortex_path = resolve_cortex_bin_path(root);
    let cortex_dir = cortex_path.parent().unwrap_or_else(|| Path::new(".agents"));
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);

    let maybe_lease = DreamConsolidationLease::try_acquire_if_due(
        cortex_dir,
        session_id,
        now_ms,
        DEFAULT_DREAM_MIN_HOURS,
        DEFAULT_DREAM_MIN_SESSIONS,
        force,
    )
    .map_err(|e| e.to_string())?;

    let Some(lease) = maybe_lease else {
        return Ok(j_obj([
            ("ok", JsonValue::Bool(true)),
            ("consolidated", JsonValue::Bool(false)),
            (
                "reason",
                JsonValue::Str("throttled-by-24h-5session-gate".to_string()),
            ),
            ("magic", JsonValue::Str("ILCX".to_string())),
        ]));
    };

    let mut out = cortex_replay(root, window, true)?;
    lease.commit().map_err(|e| e.to_string())?;
    if let Some(obj) = out.as_object_mut() {
        obj.insert("consolidated".to_string(), JsonValue::Bool(true));
    }
    Ok(out)
}

fn cortex_replay(root: &Path, window: usize, dream: bool) -> Result<JsonValue, String> {
    let commits = collect_replay_commits(root);
    let cfg = ReplayConfig {
        hindsight_window: window,
        synthesize_dream_capsules: dream,
        max_dream_capsules: 32,
    };
    let outcome = replay_commit_stream(&commits, cfg);
    let cortex_path = resolve_cortex_bin_path(root);
    outcome
        .snapshot
        .save_to_path(&cortex_path)
        .map_err(|e| e.to_string())?;
    let epoch = i64::try_from(outcome.snapshot.commit_epoch).unwrap_or(0);
    let m = &outcome.metrics;

    Ok(j_obj([
        ("ok", JsonValue::Bool(true)),
        ("magic", JsonValue::Str("ILCX".to_string())),
        ("commitEpoch", JsonValue::Int(epoch)),
        ("totalCommits", j_usize(m.total_commits)),
        ("evaluatedCommits", j_usize(m.evaluated_commits)),
        ("skippedTriviaCommits", j_usize(m.skipped_trivia_commits)),
        (
            "szzFaultInducingCommits",
            j_usize(m.szz_fault_inducing_commits),
        ),
        ("prequentialLift", JsonValue::Float(m.prequential_lift)),
        ("liveHeadSymbols", j_usize(m.live_head_symbols)),
        ("dreamCapsules", j_usize(m.dream_capsules.len())),
        (
            "path",
            JsonValue::Str(cortex_path.to_string_lossy().replace('\\', "/")),
        ),
    ]))
}

fn collect_replay_commits(root: &Path) -> Vec<ReplayCommit> {
    if let Some(git_commits) = try_load_git_replay_commits(root)
        && !git_commits.is_empty()
    {
        return git_commits;
    }
    build_worktree_fallback_commit(root)
}

fn hermetic_git_cmd(root: &Path) -> Command {
    let mut cmd = Command::new("git");
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_EXTERNAL_DIFF",
        "GIT_SSH_COMMAND",
    ] {
        cmd.env_remove(var);
    }
    cmd.arg("-C")
        .arg(root)
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.quotepath=false",
        ])
        .stdin(Stdio::null());
    cmd
}

fn try_load_git_replay_commits(root: &Path) -> Option<Vec<ReplayCommit>> {
    let out = hermetic_git_cmd(root)
        .args([
            "log",
            "--reverse",
            "-n",
            "32",
            "--pretty=format:COMMIT:%H|%ae|%ct|%s",
            "--name-only",
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(parse_git_replay_stream(
        root,
        &String::from_utf8_lossy(&out.stdout),
    ))
}

fn parse_git_replay_stream(root: &Path, log_text: &str) -> Vec<ReplayCommit> {
    let mut commits: Vec<ReplayCommit> = Vec::new();
    let mut current_hex = String::new();
    for raw_line in log_text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(header) = line.strip_prefix("COMMIT:") {
            let (hex_oid, commit) = parse_commit_header(header);
            current_hex = hex_oid;
            commits.push(commit);
        } else if let Some(last) = commits.last_mut() {
            let src = read_git_blob_at_commit(root, &current_hex, line);
            last.changed_files.push((line.to_string(), src));
        }
    }
    commits
}

fn read_git_blob_at_commit(root: &Path, commit_hex: &str, rel_path: &str) -> Option<String> {
    if commit_hex.is_empty() || rel_path.contains("..") {
        return None;
    }
    let spec = format!("{commit_hex}:{rel_path}");
    let out = hermetic_git_cmd(root)
        .args(["cat-file", "-p", &spec])
        .output()
        .ok()?;
    if !out.status.success() || (out.stdout.len() as u64) > MAX_SOURCE_READ_BYTES {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

fn parse_commit_header(header: &str) -> (String, ReplayCommit) {
    let mut parts = header.splitn(4, '|');
    let hex_oid = parts.next().unwrap_or("").trim().to_string();
    let author = parts.next().unwrap_or("unknown").to_string();
    let secs = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let message = parts.next().unwrap_or("").to_string();
    let oid = GitOid20::from_hex(&hex_oid).map_or([0u8; 20], |g| g.0);
    let commit = ReplayCommit {
        oid,
        author,
        unix_ms: secs.saturating_mul(1_000),
        message,
        changed_files: Vec::new(),
    };
    (hex_oid, commit)
}

fn build_worktree_fallback_commit(root: &Path) -> Vec<ReplayCommit> {
    let skip = &[".git", ".drongo", ".agents", "target", "node_modules"];
    let mut changed = Vec::new();
    for rel in list_repo_files(root, skip).into_iter().take(64) {
        if let Some(src) = read_utf8_bounded_single_open(&root.join(&rel), MAX_SOURCE_READ_BYTES) {
            changed.push((rel, Some(src)));
        }
    }
    if changed.is_empty() {
        return Vec::new();
    }
    vec![ReplayCommit {
        oid: [1u8; 20],
        author: "workspace".to_string(),
        unix_ms: 0,
        message: "feat: workspace snapshot".to_string(),
        changed_files: changed,
    }]
}

fn cortex_sync(root: &Path, explicit_note: Option<&str>) -> Result<JsonValue, String> {
    let cortex_path = resolve_cortex_bin_path(root);
    let mut snapshot = if cortex_path.is_file() {
        CortexSnapshot::load_from_path(&cortex_path).map_err(|e| e.to_string())?
    } else {
        CortexSnapshot::default()
    };

    let note_paths = collect_peer_note_paths(&cortex_path, explicit_note)?;
    let mut merged_notes = 0usize;
    for np in &note_paths {
        let note = load_peer_note_file(np)?;
        snapshot.merge_peer_note(&note);
        merged_notes += 1;
    }
    for note in load_git_peer_notes(root) {
        snapshot.merge_peer_note(&note);
        merged_notes += 1;
    }

    snapshot
        .save_to_path(&cortex_path)
        .map_err(|e| e.to_string())?;
    let epoch = i64::try_from(snapshot.commit_epoch).unwrap_or(0);

    Ok(j_obj([
        ("ok", JsonValue::Bool(true)),
        ("magic", JsonValue::Str("ILCX".to_string())),
        ("mergedNotes", j_usize(merged_notes)),
        ("commitEpoch", JsonValue::Int(epoch)),
        ("banditCount", j_usize(snapshot.bandits.len())),
        ("connascenceCount", j_usize(snapshot.connascence.len())),
        ("shadowCount", j_usize(snapshot.shadows.len())),
        (
            "path",
            JsonValue::Str(cortex_path.to_string_lossy().replace('\\', "/")),
        ),
    ]))
}

fn load_git_peer_notes(root: &Path) -> Vec<PeerNoteEnvelope> {
    let Ok(out) = hermetic_git_cmd(root)
        .args([
            "for-each-ref",
            "--format=%(objecttype) %(objectname)",
            "refs/notes/interlinked/peers",
        ])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut notes = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let mut parts = line.split_whitespace();
        let (Some(obj_type), Some(oid)) = (parts.next(), parts.next()) else {
            continue;
        };
        if obj_type == "blob"
            && let Some(note) = read_git_peer_note_blob(root, oid)
        {
            notes.push(note);
        } else if obj_type == "commit" {
            collect_commit_tree_peer_notes(root, oid, &mut notes);
        }
    }
    notes
}

fn collect_commit_tree_peer_notes(
    root: &Path,
    commit_oid: &str,
    out_notes: &mut Vec<PeerNoteEnvelope>,
) {
    let Ok(ls) = hermetic_git_cmd(root)
        .args(["ls-tree", "-r", "--format=%(objectname)", commit_oid])
        .output()
    else {
        return;
    };
    if !ls.status.success() {
        return;
    }
    for blob_oid in String::from_utf8_lossy(&ls.stdout).lines().take(64) {
        let oid = blob_oid.trim();
        if !oid.is_empty()
            && let Some(note) = read_git_peer_note_blob(root, oid)
        {
            out_notes.push(note);
        }
    }
}

fn read_git_peer_note_blob(root: &Path, blob_oid: &str) -> Option<PeerNoteEnvelope> {
    let out = hermetic_git_cmd(root)
        .args(["cat-file", "blob", blob_oid])
        .output()
        .ok()?;
    if !out.status.success() || (out.stdout.len() as u64) > MAX_SOURCE_READ_BYTES {
        return None;
    }
    decode_peer_note_bytes(&out.stdout).ok()
}

fn decode_peer_note_bytes(bytes: &[u8]) -> Result<PeerNoteEnvelope, String> {
    if bytes.get(..4) == Some(&PEER_NOTE_MAGIC) {
        return decode_peer_note_binary(bytes).map_err(|e| e.to_string());
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "non-UTF8 peer note".to_string())?;
    decode_peer_note_json(text).map_err(|e| e.to_string())
}

fn collect_peer_note_paths(
    cortex_path: &Path,
    explicit_note: Option<&str>,
) -> Result<Vec<PathBuf>, String> {
    let mut paths = Vec::new();
    if let Some(raw) = explicit_note {
        let p = Path::new(raw);
        if !p.is_file() {
            return Err(format!("peer note file not found: {raw}"));
        }
        paths.push(p.to_path_buf());
    }
    if let Some(parent) = cortex_path.parent()
        && let Ok(entries) = fs::read_dir(parent.join("peers"))
    {
        for entry in entries.flatten() {
            if entry.path().is_file() {
                paths.push(entry.path());
            }
        }
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

fn load_peer_note_file(path: &Path) -> Result<PeerNoteEnvelope, String> {
    let bytes = fs::read(path).map_err(|e| format!("failed reading {}: {e}", path.display()))?;
    decode_peer_note_bytes(&bytes).map_err(|e| format!("failed decoding {}: {e}", path.display()))
}

pub(crate) fn cmd_cbom(args: &[String]) -> i32 {
    let (target, as_json) = match parse_target_json(args, "cbom") {
        Ok(v) => v,
        Err(msg) => return fail_usage(&msg),
    };
    let root = resolve_target(target.as_deref());
    match generate_cyclonedx_cbom(&root) {
        Ok(cbom) => {
            if as_json {
                println!("{}", cbom.to_pretty_string().trim_end());
            } else {
                print_cbom_human(&cbom);
            }
            0
        }
        Err(err) => emit_cmd_error(&err.to_string(), as_json),
    }
}

fn print_cbom_human(cbom: &JsonValue) {
    let comps = cbom
        .get("components")
        .and_then(JsonValue::as_array)
        .map_or(0, <[JsonValue]>::len);
    println!("CycloneDX 1.6 CBOM: {comps} cryptographic asset(s)");
    if let Some(arr) = cbom.get("components").and_then(JsonValue::as_array) {
        for item in arr {
            let name = item.get("name").and_then(JsonValue::as_str).unwrap_or("?");
            let oid = item.get("oid").and_then(JsonValue::as_str).unwrap_or("?");
            println!("  - {name:<22} ({oid})");
        }
    }
}

fn emit_cmd_error(msg: &str, as_json: bool) -> i32 {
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
    use interlinked_cortex::encode_peer_note_json;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    fn temp_test_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "interlinked-cli-v22-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn hotspots_cli_ranks_git_repository_files() {
        let run_git = |cwd: &Path, g_args: &[&str]| -> bool {
            Command::new("git")
                .arg("-C")
                .arg(cwd)
                .args(g_args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|st| st.success())
        };

        let dir = temp_test_dir("hotspots");
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("src/engine.rs"),
            "pub fn run(x: i32) -> i32 { if x > 0 && x < 9 { x } else { 0 } }\n",
        )
        .unwrap();

        if run_git(&dir, &["init", "-q"])
            && run_git(&dir, &["config", "user.email", "t@example.com"])
            && run_git(&dir, &["config", "user.name", "T"])
            && run_git(&dir, &["add", "."])
            && run_git(&dir, &["commit", "-q", "-m", "fix: guard engine bounds"])
        {
            let t = dir.to_string_lossy().to_string();
            let args = s(&["--target", &t, "--days", "30", "--limit", "5", "--json"]);
            assert_eq!(cmd_hotspots(&args), 0);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn quotient_audit_and_ingest_execute_cleanly() {
        let dir = temp_test_dir("quotient");
        fs::create_dir_all(dir.join("templates/stacks/demo/rules")).unwrap();
        fs::write(
            dir.join("templates/stacks/demo/rules/r.md"),
            "# Demo\n- Never call `RsaPrivateKey::new`; combine ML-KEM-768 with X25519.\n",
        )
        .unwrap();

        let audit_json = execute_quotient(&dir, true, None).unwrap();
        assert_eq!(
            audit_json.get("ok").and_then(JsonValue::as_bool),
            Some(true)
        );
        assert_eq!(
            audit_json.get("mode").and_then(JsonValue::as_str),
            Some("audit")
        );
        assert_eq!(
            audit_json.get("pillarCount").and_then(JsonValue::as_i64),
            Some(12)
        );

        fs::write(
            dir.join("external_skill.md"),
            "# Skill\n- Follow best practices.\n- Forbid `Ordering::Relaxed` across threads without fences.\n",
        )
        .unwrap();
        let ingest_json = execute_quotient(&dir, false, Some("external_skill.md")).unwrap();
        assert_eq!(
            ingest_json.get("mode").and_then(JsonValue::as_str),
            Some("ingest")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cortex_status_replay_sync_and_cbom_roundtrip() {
        let dir = temp_test_dir("cortex-cbom");
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(
            dir.join("src/crypto.rs"),
            "pub fn digest() { let _ = blake3_hash(b\"ilcx\"); }\n",
        )
        .unwrap();

        let status0 = cortex_status(&dir).unwrap();
        assert_eq!(
            status0.get("magic").and_then(JsonValue::as_str),
            Some("ILCX")
        );
        assert_eq!(
            status0.get("exists").and_then(JsonValue::as_bool),
            Some(false)
        );

        let rep = cortex_replay(&dir, 8, true).unwrap();
        assert_eq!(rep.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            cortex_status(&dir)
                .unwrap()
                .get("exists")
                .and_then(JsonValue::as_bool),
            Some(true)
        );

        let note_file = dir.join("peer.json");
        let note = PeerNoteEnvelope {
            peer_id: "peer-alpha".to_string(),
            epoch: 9,
            bandit_deltas: Vec::new(),
            connascence_edges: Vec::new(),
            shadows: Vec::new(),
        };
        fs::write(&note_file, encode_peer_note_json(&note)).unwrap();
        let synced = cortex_sync(&dir, Some(&note_file.to_string_lossy())).unwrap();
        assert_eq!(
            synced.get("mergedNotes").and_then(JsonValue::as_i64),
            Some(1)
        );
        assert_eq!(
            synced.get("commitEpoch").and_then(JsonValue::as_i64),
            Some(9)
        );

        let t = dir.to_string_lossy().to_string();
        assert_eq!(
            cmd_cortex(&s(&[
                "dream",
                "--target",
                &t,
                "--session",
                "sess-1",
                "--force",
                "--json"
            ])),
            0
        );
        let throttled = cortex_dream(&dir, 8, "sess-2", false).unwrap();
        assert_eq!(
            throttled.get("consolidated").and_then(JsonValue::as_bool),
            Some(false)
        );
        assert_eq!(cmd_cbom(&s(&["--target", &t, "--json"])), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cortex_replay_reads_historical_blobs_and_syncs_git_peer_notes() {
        let run_git = |cwd: &Path, g_args: &[&str]| -> bool {
            hermetic_git_cmd(cwd)
                .args(g_args)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|st| st.success())
        };

        let dir = temp_test_dir("cortex-git-blobs-notes");
        fs::create_dir_all(dir.join("src")).unwrap();
        let src_v1 = "pub fn calc(x: i32) -> i32 { x + 1 }\n";
        let src_v2 = "pub fn calc(x: i32) -> i32 { x.saturating_add(2) }\n";
        fs::write(dir.join("src/lib.rs"), src_v1).unwrap();

        if run_git(&dir, &["init", "-q"])
            && run_git(&dir, &["config", "user.email", "t@example.com"])
            && run_git(&dir, &["config", "user.name", "T"])
            && run_git(&dir, &["add", "."])
            && run_git(&dir, &["commit", "-q", "-m", "feat: add calc"])
        {
            fs::write(dir.join("src/lib.rs"), src_v2).unwrap();
            assert!(run_git(&dir, &["add", "."]));
            assert!(run_git(
                &dir,
                &["commit", "-q", "-m", "fix: prevent overflow in calc"]
            ));

            let commits = try_load_git_replay_commits(&dir).unwrap();
            assert_eq!(commits.len(), 2);
            assert_eq!(commits[0].changed_files[0].1.as_deref(), Some(src_v1));
            assert_eq!(commits[1].changed_files[0].1.as_deref(), Some(src_v2));

            let note = PeerNoteEnvelope {
                peer_id: "peer-git".to_string(),
                epoch: 14,
                bandit_deltas: Vec::new(),
                connascence_edges: Vec::new(),
                shadows: Vec::new(),
            };
            let note_path = dir.join("note.json");
            fs::write(&note_path, encode_peer_note_json(&note)).unwrap();
            let hash_out = hermetic_git_cmd(&dir)
                .args(["hash-object", "-w", note_path.to_str().unwrap()])
                .output()
                .unwrap();
            assert!(hash_out.status.success());
            let blob_oid = String::from_utf8_lossy(&hash_out.stdout).trim().to_string();
            assert!(run_git(
                &dir,
                &[
                    "update-ref",
                    "refs/notes/interlinked/peers/peer-git",
                    &blob_oid
                ]
            ));

            let synced = cortex_sync(&dir, None).unwrap();
            assert_eq!(
                synced.get("mergedNotes").and_then(JsonValue::as_i64),
                Some(1)
            );
            assert_eq!(
                synced.get("commitEpoch").and_then(JsonValue::as_i64),
                Some(14)
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
