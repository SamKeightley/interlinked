#![forbid(unsafe_code)]
//! `interlinked pm` — persistent `.agents/pm.json`, Ideon / Plane / Leantime / AppFlowy
//! `ProjectWorkspace`, and `FilterProxy` Kanban projection (plus `cmd_learn` re-export).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use interlinked_core::PrefixedId;
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::off_root::{AgentStoreMode, resolve_agent_data_dir};
use interlinked_core::util::atomic_write_lf;
use interlinked_cortex::WorkItemState;
use interlinked_crypto::sha256_bytes;
use interlinked_model::{FilterProxy, ItemModel, RoleSink, RoleValue, SortProxy};
use interlinked_pm::{
    BlockDoc, BlockKind, Cycle, GoalOkr, IdeaCluster, MAX_FOCUS_WIP, Module, ProjectWorkspace,
    ROLE_CYCLE, ROLE_MODULE, ROLE_PRIORITY, ROLE_STATE, ROLE_TITLE, SymbolLink, WorkItem,
    WorkItemModel,
};

pub(crate) use super::learn_cmd::cmd_learn;
use super::{fail_err, fail_usage, next_flag_val, parse_csv, resolve_target};

const PM_ID_EPOCH_BASE_MS: u64 = 1_700_000_000_000;
const PM_STORE_FILE: &str = "pm.json";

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

#[derive(Debug, Clone, PartialEq, Eq)]
enum PmSubcmd {
    Status,
    Demo,
    Idea {
        title: String,
        summary: String,
        tags: Vec<String>,
    },
    Promote {
        idea_id: String,
    },
    Focus {
        work_item_id: String,
    },
    Done {
        work_item_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PmCliArgs {
    subcmd: PmSubcmd,
    target: Option<String>,
    off_root: bool,
    as_json: bool,
}

#[derive(Debug, Clone)]
struct ProjectedRow {
    title: String,
    state: String,
    priority: i64,
    cycle: String,
    module: String,
}

#[derive(Debug, Clone)]
struct PmSnapshotReport {
    mode: &'static str,
    target: String,
    store_mode: &'static str,
    store_path: String,
    persisted: bool,
    idea_count: usize,
    idea_ids: Vec<String>,
    clusters: Vec<IdeaCluster>,
    cycles: Vec<(String, String)>,
    modules: Vec<(String, String)>,
    work_item_count: usize,
    work_items: Vec<(String, String, String)>,
    focus_items: Vec<String>,
    focus_full: bool,
    goals: Vec<(String, String, u16, u16)>,
    total_model_rows: usize,
    block_count: usize,
    projected: Vec<ProjectedRow>,
}

#[derive(Debug, Clone)]
struct PmStoreLoc {
    mode: &'static str,
    path: PathBuf,
}

fn resolve_pm_store(
    root: &Path,
    prefer_off_root: bool,
    home_override: Option<&Path>,
) -> PmStoreLoc {
    let (store_mode, data_dir) = resolve_agent_data_dir(root, prefer_off_root, home_override);
    let mode = match store_mode {
        AgentStoreMode::InRepo => "in-repo",
        AgentStoreMode::OffRoot => "off-root",
    };
    PmStoreLoc {
        mode,
        path: data_dir.join(PM_STORE_FILE),
    }
}

pub(crate) fn cmd_pm(args: &[String]) -> i32 {
    run_pm_with_home(args, None)
}

pub(crate) fn run_pm_with_home(args: &[String], home_override: Option<&Path>) -> i32 {
    let parsed = match parse_pm_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    let root = resolve_target(parsed.target.as_deref());
    let store = resolve_pm_store(&root, parsed.off_root, home_override);

    match parsed.subcmd {
        PmSubcmd::Status => execute_pm_status(&root, &store, parsed.as_json),
        PmSubcmd::Demo => execute_pm_demo(&root, &store, parsed.as_json),
        PmSubcmd::Idea {
            title,
            summary,
            tags,
        } => execute_pm_idea(&store, &title, &summary, tags, parsed.as_json),
        PmSubcmd::Promote { idea_id } => execute_pm_promote(&store, &idea_id, parsed.as_json),
        PmSubcmd::Focus { work_item_id } => execute_pm_focus(&store, &work_item_id, parsed.as_json),
        PmSubcmd::Done { work_item_id } => execute_pm_done(&store, &work_item_id, parsed.as_json),
    }
}

fn parse_pm_args(args: &[String]) -> Result<PmCliArgs, String> {
    let mut subcmd_name: Option<String> = None;
    let mut target = None;
    let mut off_root = false;
    let mut as_json = false;
    let mut title: Option<String> = None;
    let mut summary = String::new();
    let mut tags: Vec<String> = Vec::new();
    let mut id: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "status" | "demo" | "idea" | "promote" | "focus" | "done" if subcmd_name.is_none() => {
                subcmd_name = Some(args[i].clone());
            }
            "--target" => target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--off-root" => off_root = true,
            "--json" => as_json = true,
            "--title" => title = Some(next_flag_val(args, &mut i, "--title")?.to_string()),
            "--summary" => summary = next_flag_val(args, &mut i, "--summary")?.to_string(),
            "--tags" => tags.extend(parse_csv(next_flag_val(args, &mut i, "--tags")?)),
            "--id" => id = Some(next_flag_val(args, &mut i, "--id")?.to_string()),
            other => return Err(format!("unknown argument '{other}' for pm")),
        }
        i += 1;
    }

    let subcmd = build_pm_subcmd(subcmd_name.as_deref(), title, summary, tags, id)?;
    Ok(PmCliArgs {
        subcmd,
        target,
        off_root,
        as_json,
    })
}

fn build_pm_subcmd(
    name: Option<&str>,
    title: Option<String>,
    summary: String,
    tags: Vec<String>,
    id: Option<String>,
) -> Result<PmSubcmd, String> {
    match name {
        None | Some("status") => Ok(PmSubcmd::Status),
        Some("demo") => Ok(PmSubcmd::Demo),
        Some("idea") => {
            let raw_title = title.ok_or_else(|| "pm idea requires --title <title>".to_string())?;
            if raw_title.trim().is_empty() {
                return Err("pm idea --title must not be empty".to_string());
            }
            Ok(PmSubcmd::Idea {
                title: raw_title,
                summary,
                tags,
            })
        }
        Some("promote") => {
            let idea_id = id.ok_or_else(|| "pm promote requires --id <idea-id>".to_string())?;
            Ok(PmSubcmd::Promote { idea_id })
        }
        Some("focus") => {
            let work_item_id =
                id.ok_or_else(|| "pm focus requires --id <work-item-id>".to_string())?;
            Ok(PmSubcmd::Focus { work_item_id })
        }
        Some("done") => {
            let work_item_id =
                id.ok_or_else(|| "pm done requires --id <work-item-id>".to_string())?;
            Ok(PmSubcmd::Done { work_item_id })
        }
        Some(other) => Err(format!("unknown subcommand '{other}' for pm")),
    }
}

fn load_pm_workspace_at(path: &Path) -> Result<(ProjectWorkspace, bool), String> {
    if !path.is_file() {
        return Ok((ProjectWorkspace::new(), false));
    }
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed reading '{}': {e}", path.display()))?;
    let val = parse_json(&raw).map_err(|e| format!("invalid JSON in '{}': {e}", path.display()))?;
    let ws = ProjectWorkspace::from_json(&val)
        .map_err(|e| format!("invalid ProjectWorkspace in '{}': {e}", path.display()))?;
    Ok((ws, true))
}

fn save_pm_workspace_at(path: &Path, ws: &ProjectWorkspace) -> Result<(), String> {
    let text = ws.to_json().to_pretty_string();
    atomic_write_lf(path, &text).map_err(|e| format!("failed writing '{}': {e}", path.display()))
}

fn allocate_next_pm_id(ws: &ProjectWorkspace, prefix: &str) -> Result<PrefixedId, String> {
    let base = u64::try_from(ws.ideas.ideas().len() + ws.items.len()).unwrap_or(0) + 1;
    for offset in 0..10_000u64 {
        let seq = base.saturating_add(offset);
        let ts_ms = PM_ID_EPOCH_BASE_MS.saturating_add(seq.saturating_mul(1_000));
        let mut entropy = [0u8; 10];
        entropy[2..10].copy_from_slice(&seq.to_be_bytes());
        let id = PrefixedId::from_parts(prefix, ts_ms, entropy).map_err(|e| e.to_string())?;
        if !ws.ideas.ideas().contains_key(&id) && !ws.items.contains_key(&id) {
            return Ok(id);
        }
    }
    Err(format!("unable to allocate unique '{prefix}_' identifier"))
}

fn execute_pm_status(root: &Path, store: &PmStoreLoc, as_json: bool) -> i32 {
    let (ws, persisted) = match load_pm_workspace_at(&store.path) {
        Ok(pair) => pair,
        Err(msg) => return fail_err(&msg),
    };
    let report = snapshot_from_workspace(root, store, &ws, "status", persisted, 0);
    emit_pm_snapshot(&report, as_json);
    0
}

fn execute_pm_demo(root: &Path, store: &PmStoreLoc, as_json: bool) -> i32 {
    let report = match build_pm_demo_snapshot(root, store) {
        Ok(r) => r,
        Err(msg) => return fail_err(&msg),
    };
    emit_pm_snapshot(&report, as_json);
    0
}

fn execute_pm_idea(
    store: &PmStoreLoc,
    title: &str,
    summary: &str,
    tags: Vec<String>,
    as_json: bool,
) -> i32 {
    let (mut ws, _) = match load_pm_workspace_at(&store.path) {
        Ok(pair) => pair,
        Err(msg) => return fail_err(&msg),
    };
    let id = match allocate_next_pm_id(&ws, "idea") {
        Ok(id) => id,
        Err(msg) => return fail_err(&msg),
    };
    if let Err(err) = ws.ideas.capture_idea(id.clone(), title, summary, tags) {
        return fail_err(&err.to_string());
    }
    if let Err(msg) = save_pm_workspace_at(&store.path, &ws) {
        return fail_err(&msg);
    }
    let stored_tags = ws
        .ideas
        .ideas()
        .get(&id)
        .map(|c| c.tags.clone())
        .unwrap_or_default();

    if as_json {
        let out = j_obj([
            ("ok", JsonValue::Bool(true)),
            ("action", JsonValue::Str("idea".to_string())),
            ("id", JsonValue::Str(id.to_string())),
            ("title", JsonValue::Str(title.to_string())),
            ("summary", JsonValue::Str(summary.to_string())),
            (
                "tags",
                JsonValue::Array(stored_tags.into_iter().map(JsonValue::Str).collect()),
            ),
            ("storeMode", JsonValue::Str(store.mode.to_string())),
            (
                "storePath",
                JsonValue::Str(store.path.to_string_lossy().replace('\\', "/")),
            ),
            ("ideaCount", j_usize(ws.ideas.ideas().len())),
        ]);
        println!("{}", out.to_pretty_string().trim_end());
    } else {
        println!("pm idea captured: {id} — {title} ({})", store.mode);
    }
    0
}

fn execute_pm_promote(store: &PmStoreLoc, raw_idea_id: &str, as_json: bool) -> i32 {
    let idea_id = match PrefixedId::parse(raw_idea_id) {
        Ok(id) => id,
        Err(err) => return fail_usage(&format!("invalid idea id '{raw_idea_id}': {err}")),
    };
    let (mut ws, _) = match load_pm_workspace_at(&store.path) {
        Ok(pair) => pair,
        Err(msg) => return fail_err(&msg),
    };
    let wi_id = match allocate_next_pm_id(&ws, "wi") {
        Ok(id) => id,
        Err(msg) => return fail_err(&msg),
    };
    let title = match ws.promote_idea(&idea_id, wi_id.clone()) {
        Ok(item) => item.title.clone(),
        Err(err) => return fail_err(&err.to_string()),
    };
    if let Err(msg) = save_pm_workspace_at(&store.path, &ws) {
        return fail_err(&msg);
    }

    if as_json {
        let out = j_obj([
            ("ok", JsonValue::Bool(true)),
            ("action", JsonValue::Str("promote".to_string())),
            ("ideaId", JsonValue::Str(idea_id.to_string())),
            ("workItemId", JsonValue::Str(wi_id.to_string())),
            ("id", JsonValue::Str(wi_id.to_string())),
            ("title", JsonValue::Str(title)),
            ("storeMode", JsonValue::Str(store.mode.to_string())),
            (
                "storePath",
                JsonValue::Str(store.path.to_string_lossy().replace('\\', "/")),
            ),
            ("workItemCount", j_usize(ws.items.len())),
        ]);
        println!("{}", out.to_pretty_string().trim_end());
    } else {
        println!("pm promoted {idea_id} -> {wi_id} ({title})");
    }
    0
}

fn execute_pm_focus(store: &PmStoreLoc, raw_wi_id: &str, as_json: bool) -> i32 {
    let wi_id = match PrefixedId::parse(raw_wi_id) {
        Ok(id) => id,
        Err(err) => return fail_usage(&format!("invalid work item id '{raw_wi_id}': {err}")),
    };
    let (mut ws, _) = match load_pm_workspace_at(&store.path) {
        Ok(pair) => pair,
        Err(msg) => return fail_err(&msg),
    };
    let Some(existing_state) = ws.items.get(&wi_id).map(|item| item.state.clone()) else {
        return fail_err(&format!("work item '{wi_id}' not found"));
    };
    if let Err(err) = ws.focus.push(wi_id.clone()) {
        return fail_err(&err.to_string());
    }
    if existing_state == WorkItemState::NotStarted
        && let Err(err) = ws.transition_state(&wi_id, WorkItemState::Working)
    {
        return fail_err(&err.to_string());
    }
    if let Err(msg) = save_pm_workspace_at(&store.path, &ws) {
        return fail_err(&msg);
    }

    if as_json {
        let out = j_obj([
            ("ok", JsonValue::Bool(true)),
            ("action", JsonValue::Str("focus".to_string())),
            ("id", JsonValue::Str(wi_id.to_string())),
            ("focusWip", j_usize(ws.focus.len())),
            ("focusLimit", j_usize(MAX_FOCUS_WIP)),
            (
                "focusItems",
                JsonValue::Array(
                    ws.focus
                        .items()
                        .iter()
                        .map(|id| JsonValue::Str(id.to_string()))
                        .collect(),
                ),
            ),
            ("storeMode", JsonValue::Str(store.mode.to_string())),
            (
                "storePath",
                JsonValue::Str(store.path.to_string_lossy().replace('\\', "/")),
            ),
        ]);
        println!("{}", out.to_pretty_string().trim_end());
    } else {
        println!(
            "pm focus added: {wi_id} ({}/{MAX_FOCUS_WIP} WIP)",
            ws.focus.len()
        );
    }
    0
}

fn execute_pm_done(store: &PmStoreLoc, raw_wi_id: &str, as_json: bool) -> i32 {
    let wi_id = match PrefixedId::parse(raw_wi_id) {
        Ok(id) => id,
        Err(err) => return fail_usage(&format!("invalid work item id '{raw_wi_id}': {err}")),
    };
    let (mut ws, _) = match load_pm_workspace_at(&store.path) {
        Ok(pair) => pair,
        Err(msg) => return fail_err(&msg),
    };
    if let Err(err) = ws.transition_state(&wi_id, WorkItemState::Closed) {
        return fail_err(&err.to_string());
    }
    let removed_from_focus = ws.focus.complete(&wi_id);
    if let Err(msg) = save_pm_workspace_at(&store.path, &ws) {
        return fail_err(&msg);
    }

    if as_json {
        let out = j_obj([
            ("ok", JsonValue::Bool(true)),
            ("action", JsonValue::Str("done".to_string())),
            ("id", JsonValue::Str(wi_id.to_string())),
            ("state", JsonValue::Str("closed".to_string())),
            ("removedFromFocus", JsonValue::Bool(removed_from_focus)),
            ("focusWip", j_usize(ws.focus.len())),
            ("storeMode", JsonValue::Str(store.mode.to_string())),
            (
                "storePath",
                JsonValue::Str(store.path.to_string_lossy().replace('\\', "/")),
            ),
        ]);
        println!("{}", out.to_pretty_string().trim_end());
    } else {
        println!(
            "pm done: {wi_id} -> closed (removed_from_focus={removed_from_focus}, wip={}/{MAX_FOCUS_WIP})",
            ws.focus.len()
        );
    }
    0
}

fn make_pm_id(prefix: &str, ts: u64, byte: u8) -> Result<PrefixedId, String> {
    PrefixedId::from_parts(prefix, ts, [byte; 10]).map_err(|e| e.to_string())
}

fn work_item_state_str(state: &WorkItemState) -> &'static str {
    match state {
        WorkItemState::NotStarted => "not_started",
        WorkItemState::Working => "working",
        WorkItemState::Waiting { .. } => "waiting",
        WorkItemState::NeedsAnswer { .. } => "needs_answer",
        WorkItemState::OnHold => "on_hold",
        WorkItemState::Merged => "merged",
        WorkItemState::Closed => "closed",
    }
}

fn snapshot_from_workspace(
    root: &Path,
    store: &PmStoreLoc,
    ws: &ProjectWorkspace,
    mode: &'static str,
    persisted: bool,
    block_count: usize,
) -> PmSnapshotReport {
    let target_str = root.to_string_lossy().replace('\\', "/");
    let store_str = store.path.to_string_lossy().replace('\\', "/");
    let (total_model_rows, projected) = project_active_board(ws);
    let clusters = ws.ideas.cluster_by_shared_tags();
    let idea_ids = ws.ideas.ideas().keys().map(ToString::to_string).collect();
    let cycles = ws
        .cycles
        .values()
        .map(|c| (c.id.clone(), c.name.clone()))
        .collect();
    let modules = ws
        .modules
        .values()
        .map(|m| (m.id.clone(), m.name.clone()))
        .collect();
    let work_items = ws
        .items
        .values()
        .map(|item| {
            (
                item.id.to_string(),
                item.title.clone(),
                work_item_state_str(&item.state).to_string(),
            )
        })
        .collect();
    let goals = ws
        .goals
        .values()
        .map(|g| {
            (
                g.id.clone(),
                g.title.clone(),
                g.progress_permille(),
                ws.okr_rollup_permille(&g.id),
            )
        })
        .collect();
    let focus_items = ws.focus.items().iter().map(ToString::to_string).collect();

    PmSnapshotReport {
        mode,
        target: target_str,
        store_mode: store.mode,
        store_path: store_str,
        persisted,
        idea_count: ws.ideas.ideas().len(),
        idea_ids,
        clusters,
        cycles,
        modules,
        work_item_count: ws.items.len(),
        work_items,
        focus_items,
        focus_full: ws.focus.is_full(),
        goals,
        total_model_rows,
        block_count,
        projected,
    }
}

fn build_pm_demo_snapshot(root: &Path, store: &PmStoreLoc) -> Result<PmSnapshotReport, String> {
    let target_str = root.to_string_lossy().replace('\\', "/");
    let contract_hash = sha256_bytes(target_str.as_bytes());
    let mut ws = ProjectWorkspace::new();

    populate_demo_ideas(&mut ws)?;
    populate_demo_structure(&mut ws, contract_hash)?;
    let doc = build_pm_block_doc(contract_hash);
    Ok(snapshot_from_workspace(
        root,
        store,
        &ws,
        "demo",
        false,
        doc.blocks().len(),
    ))
}

fn populate_demo_ideas(ws: &mut ProjectWorkspace) -> Result<(), String> {
    let i1 = make_pm_id("idea", 1_700_001_000, 1)?;
    let i2 = make_pm_id("idea", 1_700_002_000, 2)?;
    let i3 = make_pm_id("idea", 1_700_003_000, 3)?;
    let i4 = make_pm_id("idea", 1_700_004_000, 4)?;

    ws.ideas
        .capture_idea(
            i1.clone(),
            "Zero-copy FilterProxy Kanban",
            "Project Plane work items through FilterProxy + SortProxy without copying rows",
            vec!["ui".to_string(), "perf".to_string()],
        )
        .map_err(|e| e.to_string())?;
    ws.ideas
        .capture_idea(
            i2.clone(),
            "Low-WIP Focus Queue Guard",
            "Enforce <= 3 neurodivergent active focus items in Leantime lane",
            vec!["ux".to_string(), "ui".to_string()],
        )
        .map_err(|e| e.to_string())?;
    ws.ideas
        .capture_idea(
            i3.clone(),
            "Merkle Symbol Contract Drift",
            "Anchor work items to SHA-256 source symbol contracts",
            vec!["perf".to_string(), "architecture".to_string()],
        )
        .map_err(|e| e.to_string())?;
    ws.ideas
        .capture_idea(
            i4.clone(),
            "Compact MCP Progressive Gateway",
            "Expose 4-tool meta-catalog with 80 KiB evidence spill store",
            vec!["perf".to_string(), "architecture".to_string()],
        )
        .map_err(|e| e.to_string())?;

    ws.ideas.upvote(&i1).map_err(|e| e.to_string())?;
    ws.ideas.upvote(&i1).map_err(|e| e.to_string())?;
    ws.ideas.upvote(&i2).map_err(|e| e.to_string())?;
    ws.ideas.upvote(&i3).map_err(|e| e.to_string())?;
    ws.ideas.upvote(&i4).map_err(|e| e.to_string())?;
    ws.ideas.upvote(&i4).map_err(|e| e.to_string())?;
    Ok(())
}

fn populate_demo_structure(
    ws: &mut ProjectWorkspace,
    contract_hash: [u8; 32],
) -> Result<(), String> {
    ws.add_cycle(Cycle {
        id: "cyc-active".to_string(),
        name: "Wave H Unified Delivery".to_string(),
        start_epoch: 1_700_000_000,
        end_epoch: 1_701_209_600,
    })
    .map_err(|e| e.to_string())?;
    ws.add_module(Module {
        id: "mod-cortex".to_string(),
        name: "Repo Learner & Cortex".to_string(),
    })
    .map_err(|e| e.to_string())?;
    ws.add_module(Module {
        id: "mod-pm".to_string(),
        name: "Ring-1 PM & Kanban".to_string(),
    })
    .map_err(|e| e.to_string())?;
    ws.add_goal(GoalOkr {
        id: "okr-delivery".to_string(),
        title: "Ship zero-dependency unified agent harness".to_string(),
        target_units: 10,
        completed_units: 6,
    })
    .map_err(|e| e.to_string())?;

    let w1 = make_pm_id("wi", 1_700_010_000, 11)?;
    let w2 = make_pm_id("wi", 1_700_011_000, 12)?;
    let w3 = make_pm_id("wi", 1_700_012_000, 13)?;
    let w4 = make_pm_id("wi", 1_700_013_000, 14)?;
    let demo_idea = make_pm_id("idea", 1_700_004_000, 4)?;

    ws.upsert_item(WorkItem {
        id: w1,
        title: "Wire compact progressive MCP stdio gateway".to_string(),
        state: WorkItemState::Merged,
        cycle_id: Some("cyc-active".to_string()),
        module_id: Some("mod-cortex".to_string()),
        goal_id: Some("okr-delivery".to_string()),
        priority: 1,
        symbol_links: vec![SymbolLink {
            path: "crates/interlinked-mcp/src/server/mod.rs".to_string(),
            symbol_name: "serve_stdio_compact".to_string(),
            contract_hash,
        }],
    })
    .map_err(|e| e.to_string())?;
    ws.upsert_item(WorkItem {
        id: w2.clone(),
        title: "Expose interlinked learn hybrid retrieval".to_string(),
        state: WorkItemState::Working,
        cycle_id: Some("cyc-active".to_string()),
        module_id: Some("mod-cortex".to_string()),
        goal_id: Some("okr-delivery".to_string()),
        priority: 1,
        symbol_links: Vec::new(),
    })
    .map_err(|e| e.to_string())?;
    ws.upsert_item(WorkItem {
        id: w3.clone(),
        title: "Project FilterProxy Kanban board in CLI".to_string(),
        state: WorkItemState::Working,
        cycle_id: Some("cyc-active".to_string()),
        module_id: Some("mod-pm".to_string()),
        goal_id: Some("okr-delivery".to_string()),
        priority: 2,
        symbol_links: Vec::new(),
    })
    .map_err(|e| e.to_string())?;

    ws.promote_idea(&demo_idea, w4.clone())
        .map_err(|e| e.to_string())?;
    if let Some(promoted) = ws.items.get_mut(&w4) {
        promoted.cycle_id = Some("cyc-active".to_string());
        promoted.module_id = Some("mod-pm".to_string());
        promoted.goal_id = Some("okr-delivery".to_string());
        promoted.priority = 3;
    }
    ws.transition_state(
        &w4,
        WorkItemState::NeedsAnswer {
            question: "Should compact mode become the default MCP stdio profile?".to_string(),
            recommendation: "Keep --compact opt-in until downstream harnesses verify meta-tools"
                .to_string(),
        },
    )
    .map_err(|e| e.to_string())?;

    ws.focus.push(w2).map_err(|e| e.to_string())?;
    ws.focus.push(w3).map_err(|e| e.to_string())?;
    ws.focus.push(w4).map_err(|e| e.to_string())?;
    Ok(())
}

fn build_pm_block_doc(contract_hash: [u8; 32]) -> BlockDoc {
    let mut doc = BlockDoc::new();
    doc.push_block(BlockKind::Heading {
        level: 1,
        text: "Project Workspace Specification".to_string(),
    });
    doc.push_block(BlockKind::Todo {
        text: "Maintain <= 3 WIP neurodivergent focus queue".to_string(),
        done: true,
    });
    doc.push_block(BlockKind::SymbolRef(SymbolLink {
        path: "crates/interlinked-pm/src/work.rs".to_string(),
        symbol_name: "ProjectWorkspace::okr_rollup_permille".to_string(),
        contract_hash,
    }));
    doc
}

fn project_active_board(ws: &ProjectWorkspace) -> (usize, Vec<ProjectedRow>) {
    let has_active_cycle = ws.cycles.contains_key("cyc-active");
    let model = WorkItemModel::from_workspace(ws);
    let total_rows = model.row_count();

    let filtered = FilterProxy::new(model, move |src, row| {
        let mut sink = RoleSink::new();
        src.fetch_roles(row, 0, ROLE_STATE | ROLE_CYCLE, &mut sink);
        let state = sink.get(ROLE_STATE).and_then(RoleValue::as_str);
        let cycle_ok = if has_active_cycle {
            sink.get(ROLE_CYCLE).and_then(RoleValue::as_str) == Some("cyc-active")
        } else {
            true
        };
        cycle_ok && !matches!(state, Some("merged" | "closed"))
    });

    let sorted = SortProxy::new(filtered, |src, a, b| {
        let mut sa = RoleSink::new();
        let mut sb = RoleSink::new();
        src.fetch_roles(a, 0, ROLE_PRIORITY, &mut sa);
        src.fetch_roles(b, 0, ROLE_PRIORITY, &mut sb);
        let pa = sa.get(ROLE_PRIORITY).and_then(RoleValue::as_int);
        let pb = sb.get(ROLE_PRIORITY).and_then(RoleValue::as_int);
        pa.cmp(&pb)
    });

    let mut rows = Vec::with_capacity(sorted.row_count());
    let mask = ROLE_TITLE | ROLE_STATE | ROLE_PRIORITY | ROLE_CYCLE | ROLE_MODULE;
    for row in 0..sorted.row_count() {
        let mut sink = RoleSink::new();
        sorted.fetch_roles(row, 0, mask, &mut sink);
        rows.push(ProjectedRow {
            title: sink
                .get(ROLE_TITLE)
                .and_then(RoleValue::as_str)
                .unwrap_or("")
                .to_string(),
            state: sink
                .get(ROLE_STATE)
                .and_then(RoleValue::as_str)
                .unwrap_or("")
                .to_string(),
            priority: sink
                .get(ROLE_PRIORITY)
                .and_then(RoleValue::as_int)
                .unwrap_or(0),
            cycle: sink
                .get(ROLE_CYCLE)
                .and_then(RoleValue::as_str)
                .unwrap_or("")
                .to_string(),
            module: sink
                .get(ROLE_MODULE)
                .and_then(RoleValue::as_str)
                .unwrap_or("")
                .to_string(),
        });
    }
    (total_rows, rows)
}

fn emit_pm_snapshot(report: &PmSnapshotReport, as_json: bool) {
    if as_json {
        println!(
            "{}",
            pm_report_to_json(report).to_pretty_string().trim_end()
        );
    } else {
        print_pm_human(report);
    }
}

fn pm_report_to_json(report: &PmSnapshotReport) -> JsonValue {
    let clusters_json: Vec<JsonValue> = report
        .clusters
        .iter()
        .map(|c| {
            j_obj([
                ("tag", JsonValue::Str(c.tag.clone())),
                ("totalVotes", JsonValue::Int(i64::from(c.total_votes))),
                ("ideaCount", j_usize(c.idea_ids.len())),
            ])
        })
        .collect();

    let cycles_json: Vec<JsonValue> = report
        .cycles
        .iter()
        .map(|(id, name)| {
            j_obj([
                ("id", JsonValue::Str(id.clone())),
                ("name", JsonValue::Str(name.clone())),
            ])
        })
        .collect();

    let modules_json: Vec<JsonValue> = report
        .modules
        .iter()
        .map(|(id, name)| {
            j_obj([
                ("id", JsonValue::Str(id.clone())),
                ("name", JsonValue::Str(name.clone())),
            ])
        })
        .collect();

    let items_json: Vec<JsonValue> = report
        .work_items
        .iter()
        .map(|(id, title, state)| {
            j_obj([
                ("id", JsonValue::Str(id.clone())),
                ("title", JsonValue::Str(title.clone())),
                ("state", JsonValue::Str(state.clone())),
            ])
        })
        .collect();

    let goals_json: Vec<JsonValue> = report
        .goals
        .iter()
        .map(|(id, title, direct, rollup)| {
            j_obj([
                ("id", JsonValue::Str(id.clone())),
                ("title", JsonValue::Str(title.clone())),
                ("directPermille", JsonValue::Int(i64::from(*direct))),
                ("rollupPermille", JsonValue::Int(i64::from(*rollup))),
            ])
        })
        .collect();

    let projected_json: Vec<JsonValue> = report
        .projected
        .iter()
        .map(|row| {
            j_obj([
                ("title", JsonValue::Str(row.title.clone())),
                ("state", JsonValue::Str(row.state.clone())),
                ("priority", JsonValue::Int(row.priority)),
                ("cycle", JsonValue::Str(row.cycle.clone())),
                ("module", JsonValue::Str(row.module.clone())),
            ])
        })
        .collect();

    j_obj([
        ("ok", JsonValue::Bool(true)),
        ("mode", JsonValue::Str(report.mode.to_string())),
        ("target", JsonValue::Str(report.target.clone())),
        ("storeMode", JsonValue::Str(report.store_mode.to_string())),
        ("storePath", JsonValue::Str(report.store_path.clone())),
        ("persisted", JsonValue::Bool(report.persisted)),
        (
            "ideas",
            j_obj([
                ("count", j_usize(report.idea_count)),
                (
                    "ids",
                    JsonValue::Array(
                        report
                            .idea_ids
                            .iter()
                            .cloned()
                            .map(JsonValue::Str)
                            .collect(),
                    ),
                ),
                ("clusters", JsonValue::Array(clusters_json)),
            ]),
        ),
        (
            "plane",
            j_obj([
                ("cycles", JsonValue::Array(cycles_json)),
                ("modules", JsonValue::Array(modules_json)),
                ("workItemCount", j_usize(report.work_item_count)),
                ("items", JsonValue::Array(items_json)),
            ]),
        ),
        (
            "leantime",
            j_obj([
                ("focusWip", j_usize(report.focus_items.len())),
                ("focusLimit", j_usize(MAX_FOCUS_WIP)),
                ("focusFull", JsonValue::Bool(report.focus_full)),
                (
                    "focusItems",
                    JsonValue::Array(
                        report
                            .focus_items
                            .iter()
                            .cloned()
                            .map(JsonValue::Str)
                            .collect(),
                    ),
                ),
                ("goals", JsonValue::Array(goals_json)),
            ]),
        ),
        (
            "projection",
            j_obj([
                ("totalRows", j_usize(report.total_model_rows)),
                ("filteredRows", j_usize(report.projected.len())),
                ("blockCount", j_usize(report.block_count)),
                ("items", JsonValue::Array(projected_json)),
            ]),
        ),
    ])
}

fn print_pm_human(report: &PmSnapshotReport) {
    println!(
        "pm ({}): target={} | store={} | persisted={} | ideas={} | items={} | focus={}/{} | projected={}/{} | blocks={}",
        report.mode,
        report.target,
        report.store_mode,
        report.persisted,
        report.idea_count,
        report.work_item_count,
        report.focus_items.len(),
        MAX_FOCUS_WIP,
        report.projected.len(),
        report.total_model_rows,
        report.block_count
    );
    if let Some(top) = report.clusters.first() {
        println!(
            "  top-idea-cluster: #{} ({} votes, {} ideas)",
            top.tag,
            top.total_votes,
            top.idea_ids.len()
        );
    }
    for (id, title, direct, rollup) in &report.goals {
        println!("  okr [{id}]: {title} (direct={direct}‰, rollup={rollup}‰)");
    }
    for row in &report.projected {
        println!(
            "  [P{} {:<12}] {} (cycle={}, module={})",
            row.priority, row.state, row.title, row.cycle, row.module
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    fn temp_fixture_dir(tag: &str) -> Result<PathBuf, String> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = env::temp_dir().join(format!(
            "interlinked-cli-learn-pm-{tag}-{}-{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src")).map_err(|e| e.to_string())?;
        fs::write(
            dir.join("README.md"),
            "# Fixture Repo\n\nDeterministic hybrid knowledge graph test.\n",
        )
        .map_err(|e| e.to_string())?;
        fs::write(
            dir.join("src/lib.rs"),
            "// TODO: harden token parser\n// FIXME: tighten budget check\npub fn compute_budget() -> usize { 42 }\npub fn verify_contract() -> bool { true }\n",
        )
        .map_err(|e| e.to_string())?;
        Ok(dir)
    }

    fn create_and_promote_pm_item(
        store_path: &Path,
        target: &str,
        title: &str,
    ) -> Result<String, String> {
        assert_eq!(
            cmd_pm(&s(&["idea", "--title", title, "--target", target])),
            0
        );
        let (ws_cur, _) = load_pm_workspace_at(store_path)?;
        let newest_idea = ws_cur
            .ideas
            .ideas()
            .keys()
            .next_back()
            .ok_or("missing idea")?
            .to_string();
        assert_eq!(
            cmd_pm(&s(&["promote", "--id", &newest_idea, "--target", target])),
            0
        );
        let (ws_after, _) = load_pm_workspace_at(store_path)?;
        let newest_wi = ws_after
            .items
            .keys()
            .next_back()
            .ok_or("missing wi")?
            .to_string();
        Ok(newest_wi)
    }

    #[test]
    fn cmd_pm_readonly_default_and_persistent_lifecycle_roundtrip() -> Result<(), String> {
        let dir = temp_fixture_dir("pm-persist")?;
        let target = dir.to_string_lossy().to_string();
        let store = dir.join(".agents").join(PM_STORE_FILE);

        assert_eq!(cmd_pm(&s(&["--target", &target, "--json"])), 0);
        assert!(!store.exists());
        assert_eq!(cmd_pm(&s(&["status", "--target", &target])), 0);
        assert!(!store.exists());

        assert_eq!(
            cmd_pm(&s(&[
                "--target",
                &target,
                "--json",
                "idea",
                "--title",
                "Persistent PM CLI",
                "--summary",
                "Save ProjectWorkspace atomically",
                "--tags",
                "cli,pm",
            ])),
            0
        );
        assert!(store.is_file());

        let (ws1, persisted) = load_pm_workspace_at(&store)?;
        assert!(persisted && ws1.ideas.ideas().len() == 1);
        let idea_id = ws1
            .ideas
            .ideas()
            .keys()
            .next()
            .ok_or("expected captured idea")?
            .to_string();

        assert_eq!(
            cmd_pm(&s(&[
                "promote", "--id", &idea_id, "--target", &target, "--json"
            ])),
            0
        );
        let (ws2, _) = load_pm_workspace_at(&store)?;
        let wi_id = ws2
            .items
            .keys()
            .next()
            .ok_or("expected promoted work item")?
            .to_string();

        assert_eq!(
            cmd_pm(&s(&[
                "focus", "--id", &wi_id, "--target", &target, "--json"
            ])),
            0
        );
        let (ws3, _) = load_pm_workspace_at(&store)?;
        assert_eq!(ws3.focus.len(), 1);
        assert_eq!(
            ws3.items.values().next().map(|i| &i.state),
            Some(&WorkItemState::Working)
        );

        assert_eq!(
            cmd_pm(&s(&["done", "--id", &wi_id, "--target", &target, "--json"])),
            0
        );
        let (ws4, _) = load_pm_workspace_at(&store)?;
        assert!(ws4.focus.is_empty());
        assert_eq!(
            ws4.items.values().next().map(|i| &i.state),
            Some(&WorkItemState::Closed)
        );
        assert_eq!(cmd_pm(&s(&["bogus"])), 2);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn cmd_pm_focus_enforces_max_wip_limit() -> Result<(), String> {
        let dir = temp_fixture_dir("pm-wip")?;
        let target = dir.to_string_lossy().to_string();
        let store = dir.join(".agents").join(PM_STORE_FILE);

        let mut focus_ids = Vec::new();
        for n in 1..=4 {
            focus_ids.push(create_and_promote_pm_item(
                &store,
                &target,
                &format!("Item {n}"),
            )?);
        }
        for wi in &focus_ids[..MAX_FOCUS_WIP] {
            assert_eq!(cmd_pm(&s(&["focus", "--id", wi, "--target", &target])), 0);
        }
        assert_eq!(
            cmd_pm(&s(&[
                "focus",
                "--id",
                &focus_ids[MAX_FOCUS_WIP],
                "--target",
                &target,
            ])),
            1
        );

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn cmd_pm_demo_promotes_idea_and_fills_focus_queue() -> Result<(), String> {
        let dir = temp_fixture_dir("pm-demo")?;
        let target = dir.to_string_lossy().to_string();
        let store = resolve_pm_store(&dir, false, None);

        let demo_report = build_pm_demo_snapshot(&dir, &store)?;
        assert_eq!(demo_report.idea_count, 4);
        assert_eq!(demo_report.work_item_count, 4);
        assert_eq!(demo_report.focus_items.len(), MAX_FOCUS_WIP);
        assert!(demo_report.focus_full);
        assert_eq!(demo_report.total_model_rows, 4);
        assert_eq!(demo_report.projected.len(), 3);
        assert_eq!(demo_report.projected[2].state, "needs_answer");

        let demo_json = pm_report_to_json(&demo_report);
        assert_eq!(demo_json.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            demo_json.get("mode").and_then(JsonValue::as_str),
            Some("demo")
        );
        assert_eq!(
            demo_json.get("storeMode").and_then(JsonValue::as_str),
            Some("in-repo")
        );

        assert_eq!(cmd_pm(&s(&["demo", "--target", &target, "--json"])), 0);
        assert!(!store.path.exists());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
