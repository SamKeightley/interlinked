#![forbid(unsafe_code)]
//! Unified `interlinked learn` (bi-temporal `RepoKnowledgeGraph` + hybrid retrieval +
//! skill distillation) and `interlinked pm` (Ideon / Plane / Leantime / AppFlowy
//! `ProjectWorkspace` + `FilterProxy` Kanban projection) read-only CLI commands.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use interlinked_core::PrefixedId;
use interlinked_core::fs_walk::{list_repo_files, read_utf8_bounded_single_open};
use interlinked_core::json::JsonValue;
use interlinked_cortex::{
    DistilledFactKind, RepoKnowledgeGraph, RetrievalHit, SkillDistillationCandidate, WorkItemState,
};
use interlinked_crypto::sha256_bytes;
use interlinked_mcp::map::{FileSymbols, build_repo_map};
use interlinked_model::{FilterProxy, ItemModel, RoleSink, RoleValue, SortProxy};
use interlinked_pm::{
    BlockDoc, BlockKind, Cycle, GoalOkr, IdeaCluster, MAX_FOCUS_WIP, Module, ProjectWorkspace,
    ROLE_CYCLE, ROLE_MODULE, ROLE_PRIORITY, ROLE_STATE, ROLE_TITLE, SymbolLink, WorkItem,
    WorkItemModel,
};

use super::{fail_err, fail_usage, next_flag_val, resolve_target};

const DEFAULT_LEARN_MAX_TOKENS: usize = 1_200;
const DEFAULT_LEARN_MIN_OCCURRENCES: u32 = 2;
const MAX_LEARN_DOC_FILES: usize = 24;
const MAX_LEARN_SYMBOL_FILES: usize = 24;
const MAX_LEARN_MAP_REPO_FILES: usize = 512;
const MAX_LEARN_FILE_BYTES: u64 = 64 * 1024;
const MAX_LEARN_QUERY_HITS: usize = 12;
const MAX_PATTERN_SCAN_LINES: usize = 300;
const SNAPSHOT_EPOCH: u64 = 1;

const LEARN_SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    "dist",
    "build",
    ".venv",
    "__pycache__",
    ".next",
    "coverage",
];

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

fn j_u64(n: u64) -> JsonValue {
    match i64::try_from(n) {
        Ok(v) => JsonValue::Int(v),
        Err(_) => JsonValue::Str(n.to_string()),
    }
}

fn parse_positive_usize(raw: &str, flag: &str) -> Result<usize, String> {
    raw.parse::<usize>()
        .ok()
        .filter(|&n| n >= 1)
        .ok_or_else(|| format!("invalid {flag} '{raw}' (expected integer >= 1)"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LearnCliArgs {
    target: Option<String>,
    query: Option<String>,
    max_tokens: usize,
    min_occurrences: u32,
    as_json: bool,
}

#[derive(Debug, Clone)]
struct LearnReport {
    target: String,
    scanned_files: usize,
    total_repo_files: usize,
    active_facts: usize,
    quarantined_facts: usize,
    max_tokens: usize,
    min_occurrences: u32,
    query: Option<String>,
    hit_tokens: usize,
    hits: Vec<RetrievalHit>,
    distillations: Vec<SkillDistillationCandidate>,
}

pub(crate) fn cmd_learn(args: &[String]) -> i32 {
    let parsed = match parse_learn_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    let root = resolve_target(parsed.target.as_deref());
    if !root.exists() {
        return fail_err(&format!("target path '{}' does not exist", root.display()));
    }

    let report = build_learn_report(&root, &parsed);
    if parsed.as_json {
        println!(
            "{}",
            learn_report_to_json(&report).to_pretty_string().trim_end()
        );
    } else {
        print_learn_human(&report);
    }
    0
}

fn parse_learn_args(args: &[String]) -> Result<LearnCliArgs, String> {
    let mut out = LearnCliArgs {
        target: None,
        query: None,
        max_tokens: DEFAULT_LEARN_MAX_TOKENS,
        min_occurrences: DEFAULT_LEARN_MIN_OCCURRENCES,
        as_json: false,
    };
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--target" => out.target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--query" => out.query = Some(next_flag_val(args, &mut i, "--query")?.to_string()),
            "--max-tokens" => {
                let raw = next_flag_val(args, &mut i, "--max-tokens")?;
                out.max_tokens = parse_positive_usize(raw, "--max-tokens")?;
            }
            "--min-occurrences" => {
                let raw = next_flag_val(args, &mut i, "--min-occurrences")?;
                let n = parse_positive_usize(raw, "--min-occurrences")?;
                out.min_occurrences =
                    u32::try_from(n).map_err(|_| format!("invalid --min-occurrences '{raw}'"))?;
            }
            "--json" => out.as_json = true,
            other => return Err(format!("unknown option '{other}' for learn")),
        }
        i += 1;
    }
    Ok(out)
}

fn build_learn_report(root: &Path, args: &LearnCliArgs) -> LearnReport {
    let all_files = list_repo_files(root, LEARN_SKIP_DIRS);
    let mut graph = RepoKnowledgeGraph::new();
    let mut scanned = BTreeSet::new();

    ingest_doc_and_config_facts(root, &all_files, &mut graph, &mut scanned);
    ingest_symbol_facts(root, &all_files, &mut graph, &mut scanned);

    let hits = match args.query.as_deref() {
        Some(q) => graph.query_hybrid(q, MAX_LEARN_QUERY_HITS, args.max_tokens),
        None => Vec::new(),
    };
    let hit_tokens = hits.iter().map(|h| h.token_estimate).sum();
    let distillations = graph.suggest_skill_distillations(args.min_occurrences);

    LearnReport {
        target: root.to_string_lossy().replace('\\', "/"),
        scanned_files: scanned.len(),
        total_repo_files: all_files.len(),
        active_facts: graph.active_count(),
        quarantined_facts: graph.quarantined_count(),
        max_tokens: args.max_tokens,
        min_occurrences: args.min_occurrences,
        query: args.query.clone(),
        hit_tokens,
        hits,
        distillations,
    }
}

fn ingest_doc_and_config_facts(
    root: &Path,
    all_files: &[String],
    graph: &mut RepoKnowledgeGraph,
    scanned: &mut BTreeSet<String>,
) {
    let mut candidates: Vec<(u8, &String)> = all_files
        .iter()
        .filter_map(|rel| doc_priority(rel).map(|prio| (prio, rel)))
        .collect();
    candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));

    for (_, rel) in candidates.into_iter().take(MAX_LEARN_DOC_FILES) {
        let full = root.join(rel);
        let Some(text) = read_utf8_bounded_single_open(&full, MAX_LEARN_FILE_BYTES) else {
            continue;
        };
        let merkle = sha256_bytes(text.as_bytes());
        scanned.insert(rel.clone());
        let summary = summarize_doc_file(rel, &text);
        graph.ingest_fact(
            DistilledFactKind::ArchitectureDecision,
            rel,
            merkle,
            SNAPSHOT_EPOCH,
            &summary,
        );
        scan_recurring_patterns(rel, &text, merkle, graph);
    }
}

fn doc_priority(rel: &str) -> Option<u8> {
    if matches!(
        rel,
        "AGENTS.md" | "README.md" | "Cargo.toml" | "package.json" | "manifest.json"
    ) {
        return Some(0);
    }
    if rel.starts_with(".agents/") && (rel.ends_with(".md") || rel.ends_with(".toml")) {
        return Some(1);
    }
    if rel.ends_with(".md") || rel.ends_with(".toml") {
        return Some(2);
    }
    None
}

fn summarize_doc_file(rel: &str, text: &str) -> String {
    let headline = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with("---") && !line.starts_with("<!--"))
        .unwrap_or("empty document");
    let clipped = truncate_chars(headline, 140);
    format!("Architecture/doc summary for {rel}: {clipped}")
}

fn ingest_symbol_facts(
    root: &Path,
    all_files: &[String],
    graph: &mut RepoKnowledgeGraph,
    scanned: &mut BTreeSet<String>,
) {
    if all_files.len() <= MAX_LEARN_MAP_REPO_FILES {
        let mapped = build_repo_map(root, MAX_LEARN_SYMBOL_FILES);
        if !mapped.is_empty() {
            for entry in &mapped {
                ingest_mapped_file(root, entry, graph, scanned);
            }
            return;
        }
    }

    for rel in all_files
        .iter()
        .filter(|p| is_code_path(p))
        .take(MAX_LEARN_SYMBOL_FILES)
    {
        let full = root.join(rel);
        let Some(text) = read_utf8_bounded_single_open(&full, MAX_LEARN_FILE_BYTES) else {
            continue;
        };
        let merkle = sha256_bytes(text.as_bytes());
        scanned.insert(rel.clone());
        let first_sig = text
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with('#'))
            .unwrap_or("source module");
        let summary = format!("Module {rel}: {}", truncate_chars(first_sig, 120));
        graph.ingest_fact(
            DistilledFactKind::SymbolContract,
            rel,
            merkle,
            SNAPSHOT_EPOCH,
            &summary,
        );
        scan_recurring_patterns(rel, &text, merkle, graph);
    }
}

fn ingest_mapped_file(
    root: &Path,
    entry: &FileSymbols,
    graph: &mut RepoKnowledgeGraph,
    scanned: &mut BTreeSet<String>,
) {
    let full = root.join(&entry.rel_path);
    let maybe_text = read_utf8_bounded_single_open(&full, MAX_LEARN_FILE_BYTES);
    let merkle = match maybe_text.as_deref() {
        Some(text) => sha256_bytes(text.as_bytes()),
        None => sha256_bytes(entry.rel_path.as_bytes()),
    };
    scanned.insert(entry.rel_path.clone());

    let sym_preview: Vec<&str> = entry.symbols.iter().take(8).map(String::as_str).collect();
    let summary = if sym_preview.is_empty() {
        format!(
            "Source module {} (score {:.4})",
            entry.rel_path, entry.score
        )
    } else {
        format!(
            "Symbols [{}] (total {}, score {:.4})",
            sym_preview.join(", "),
            entry.symbols.len(),
            entry.score
        )
    };
    graph.ingest_fact(
        DistilledFactKind::SymbolContract,
        &entry.rel_path,
        merkle,
        SNAPSHOT_EPOCH,
        &summary,
    );

    let density_repeats = (entry.symbols.len() / 10).min(4);
    for _ in 0..density_repeats {
        graph.ingest_fact(
            DistilledFactKind::HotFilePattern,
            &entry.rel_path,
            merkle,
            SNAPSHOT_EPOCH,
            "High symbol density module; verify modular boundaries",
        );
    }

    if let Some(text) = maybe_text.as_deref() {
        scan_recurring_patterns(&entry.rel_path, text, merkle, graph);
    }
}

fn scan_recurring_patterns(
    rel: &str,
    text: &str,
    merkle: [u8; 32],
    graph: &mut RepoKnowledgeGraph,
) {
    let mut todo_hits = 0usize;
    for line in text.lines().take(MAX_PATTERN_SCAN_LINES) {
        if (line.contains("TODO") || line.contains("FIXME")) && todo_hits < 6 {
            todo_hits += 1;
            graph.ingest_fact(
                DistilledFactKind::BugRootCause,
                rel,
                merkle,
                SNAPSHOT_EPOCH,
                "Deferred TODO/FIXME marker requires follow-up or regression test",
            );
        }
    }
}

fn is_code_path(rel: &str) -> bool {
    const EXTS: &[&str] = &[
        ".rs", ".ts", ".tsx", ".js", ".jsx", ".py", ".go", ".java", ".c", ".cpp", ".h",
    ];
    EXTS.iter().any(|ext| rel.ends_with(ext))
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (idx, ch) in text.chars().enumerate() {
        if idx >= max_chars {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

fn learn_report_to_json(report: &LearnReport) -> JsonValue {
    let hits_json: Vec<JsonValue> = report
        .hits
        .iter()
        .map(|h| {
            j_obj([
                ("factId", JsonValue::Str(h.fact_id.clone())),
                ("kind", JsonValue::Str(h.kind.as_str().to_string())),
                ("subjectPath", JsonValue::Str(h.subject_path.clone())),
                ("summary", JsonValue::Str(h.summary.clone())),
                ("score", j_u64(h.score)),
                ("tokenEstimate", j_usize(h.token_estimate)),
            ])
        })
        .collect();

    let distill_json: Vec<JsonValue> = report
        .distillations
        .iter()
        .map(|d| {
            j_obj([
                ("subjectPath", JsonValue::Str(d.subject_path.clone())),
                ("kind", JsonValue::Str(d.kind.as_str().to_string())),
                ("occurrences", JsonValue::Int(i64::from(d.occurrences))),
                ("distilledRule", JsonValue::Str(d.distilled_rule.clone())),
                ("estimatedTokens", j_usize(d.estimated_tokens)),
            ])
        })
        .collect();

    j_obj([
        ("ok", JsonValue::Bool(true)),
        ("target", JsonValue::Str(report.target.clone())),
        ("scannedFiles", j_usize(report.scanned_files)),
        ("totalRepoFiles", j_usize(report.total_repo_files)),
        ("activeFacts", j_usize(report.active_facts)),
        ("quarantinedFacts", j_usize(report.quarantined_facts)),
        ("maxTokens", j_usize(report.max_tokens)),
        (
            "minOccurrences",
            JsonValue::Int(i64::from(report.min_occurrences)),
        ),
        (
            "query",
            match &report.query {
                Some(q) => JsonValue::Str(q.clone()),
                None => JsonValue::Null,
            },
        ),
        ("hitTokens", j_usize(report.hit_tokens)),
        ("hits", JsonValue::Array(hits_json)),
        ("distillations", JsonValue::Array(distill_json)),
    ])
}

fn print_learn_human(report: &LearnReport) {
    println!(
        "learn: target={} | scanned={}/{} | active_facts={} | hits={} ({}/{} tok) | distillations={}",
        report.target,
        report.scanned_files,
        report.total_repo_files,
        report.active_facts,
        report.hits.len(),
        report.hit_tokens,
        report.max_tokens,
        report.distillations.len()
    );
    for hit in &report.hits {
        println!(
            "  [score={:<4} {:>3} tok] ({}) {} — {}",
            hit.score,
            hit.token_estimate,
            hit.kind.as_str(),
            hit.subject_path,
            hit.summary
        );
    }
    for cand in &report.distillations {
        println!(
            "  distill x{} ({}, {} tok): {}",
            cand.occurrences,
            cand.kind.as_str(),
            cand.estimated_tokens,
            cand.distilled_rule
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PmSubcmd {
    Status,
    Demo,
}

impl PmSubcmd {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Demo => "demo",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PmCliArgs {
    subcmd: PmSubcmd,
    target: Option<String>,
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
    mode: PmSubcmd,
    target: String,
    idea_count: usize,
    clusters: Vec<IdeaCluster>,
    cycles: Vec<(String, String)>,
    modules: Vec<(String, String)>,
    work_item_count: usize,
    focus_items: Vec<String>,
    focus_full: bool,
    goals: Vec<(String, String, u16, u16)>,
    total_model_rows: usize,
    block_count: usize,
    projected: Vec<ProjectedRow>,
}

pub(crate) fn cmd_pm(args: &[String]) -> i32 {
    let parsed = match parse_pm_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    let root = resolve_target(parsed.target.as_deref());
    let report = match build_pm_snapshot(&root, parsed.subcmd) {
        Ok(r) => r,
        Err(msg) => return fail_err(&msg),
    };

    if parsed.as_json {
        println!(
            "{}",
            pm_report_to_json(&report).to_pretty_string().trim_end()
        );
    } else {
        print_pm_human(&report);
    }
    0
}

fn parse_pm_args(args: &[String]) -> Result<PmCliArgs, String> {
    let mut subcmd = PmSubcmd::Status;
    let mut subcmd_seen = false;
    let mut target = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "status" if !subcmd_seen => {
                subcmd = PmSubcmd::Status;
                subcmd_seen = true;
            }
            "demo" if !subcmd_seen => {
                subcmd = PmSubcmd::Demo;
                subcmd_seen = true;
            }
            "--target" => target = Some(next_flag_val(args, &mut i, "--target")?.to_string()),
            "--json" => as_json = true,
            other => return Err(format!("unknown argument '{other}' for pm")),
        }
        i += 1;
    }

    Ok(PmCliArgs {
        subcmd,
        target,
        as_json,
    })
}

fn make_pm_id(prefix: &str, ts: u64, byte: u8) -> Result<PrefixedId, String> {
    PrefixedId::from_parts(prefix, ts, [byte; 10]).map_err(|e| e.to_string())
}

fn build_pm_snapshot(root: &Path, mode: PmSubcmd) -> Result<PmSnapshotReport, String> {
    let target_str = root.to_string_lossy().replace('\\', "/");
    let contract_hash = sha256_bytes(target_str.as_bytes());
    let mut ws = ProjectWorkspace::new();

    populate_pm_ideas(&mut ws, mode)?;
    populate_pm_structure(&mut ws, mode, contract_hash)?;

    let doc = build_pm_block_doc(contract_hash);
    let (total_model_rows, projected) = project_active_cycle_board(&ws);
    let clusters = ws.ideas.cluster_by_shared_tags();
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

    Ok(PmSnapshotReport {
        mode,
        target: target_str,
        idea_count: ws.ideas.ideas().len(),
        clusters,
        cycles,
        modules,
        work_item_count: ws.items.len(),
        focus_items,
        focus_full: ws.focus.is_full(),
        goals,
        total_model_rows,
        block_count: doc.blocks().len(),
        projected,
    })
}

fn populate_pm_ideas(ws: &mut ProjectWorkspace, mode: PmSubcmd) -> Result<(), String> {
    let i1 = make_pm_id("idea", 1_700_001_000, 1)?;
    let i2 = make_pm_id("idea", 1_700_002_000, 2)?;
    let i3 = make_pm_id("idea", 1_700_003_000, 3)?;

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

    ws.ideas.upvote(&i1).map_err(|e| e.to_string())?;
    ws.ideas.upvote(&i1).map_err(|e| e.to_string())?;
    ws.ideas.upvote(&i2).map_err(|e| e.to_string())?;
    ws.ideas.upvote(&i3).map_err(|e| e.to_string())?;

    if mode == PmSubcmd::Demo {
        let i4 = make_pm_id("idea", 1_700_004_000, 4)?;
        ws.ideas
            .capture_idea(
                i4.clone(),
                "Compact MCP Progressive Gateway",
                "Expose 4-tool meta-catalog with 80 KiB evidence spill store",
                vec!["perf".to_string(), "architecture".to_string()],
            )
            .map_err(|e| e.to_string())?;
        ws.ideas.upvote(&i4).map_err(|e| e.to_string())?;
        ws.ideas.upvote(&i4).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn populate_pm_structure(
    ws: &mut ProjectWorkspace,
    mode: PmSubcmd,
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

    ws.focus.push(w2).map_err(|e| e.to_string())?;
    ws.focus.push(w3).map_err(|e| e.to_string())?;

    if mode == PmSubcmd::Demo {
        let w4 = make_pm_id("wi", 1_700_013_000, 14)?;
        let demo_idea = make_pm_id("idea", 1_700_004_000, 4)?;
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
        ws.focus.push(w4).map_err(|e| e.to_string())?;
    }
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

fn project_active_cycle_board(ws: &ProjectWorkspace) -> (usize, Vec<ProjectedRow>) {
    let model = WorkItemModel::from_workspace(ws);
    let total_rows = model.row_count();

    let filtered = FilterProxy::new(model, |src, row| {
        let mut sink = RoleSink::new();
        src.fetch_roles(row, 0, ROLE_STATE | ROLE_CYCLE, &mut sink);
        let state = sink.get(ROLE_STATE).and_then(RoleValue::as_str);
        let in_cycle = sink.get(ROLE_CYCLE).and_then(RoleValue::as_str) == Some("cyc-active");
        in_cycle && !matches!(state, Some("merged" | "closed"))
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
        ("mode", JsonValue::Str(report.mode.as_str().to_string())),
        ("target", JsonValue::Str(report.target.clone())),
        (
            "ideas",
            j_obj([
                ("count", j_usize(report.idea_count)),
                ("clusters", JsonValue::Array(clusters_json)),
            ]),
        ),
        (
            "plane",
            j_obj([
                ("cycles", JsonValue::Array(cycles_json)),
                ("modules", JsonValue::Array(modules_json)),
                ("workItemCount", j_usize(report.work_item_count)),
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
        "pm ({}): target={} | ideas={} | items={} | focus={}/{} | projected={}/{} | blocks={}",
        report.mode.as_str(),
        report.target,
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
    use std::fs;
    use std::path::PathBuf;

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

    #[test]
    fn cmd_learn_runs_with_query_json_and_distillation() -> Result<(), String> {
        let dir = temp_fixture_dir("learn")?;
        let target = dir.to_string_lossy().to_string();

        let parsed = parse_learn_args(&s(&[
            "--target",
            &target,
            "--query",
            "compute_budget token",
            "--max-tokens",
            "600",
            "--min-occurrences",
            "2",
            "--json",
        ]))?;
        let report = build_learn_report(&dir, &parsed);
        assert!(report.scanned_files >= 2);
        assert!(report.active_facts >= 2);
        assert!(!report.hits.is_empty());
        assert!(report.hit_tokens <= 600);
        assert!(
            !report.distillations.is_empty(),
            "expected TODO/FIXME markers to surface a distillation candidate"
        );

        let json = learn_report_to_json(&report);
        assert_eq!(json.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            json.get("query").and_then(JsonValue::as_str),
            Some("compute_budget token")
        );

        assert_eq!(
            cmd_learn(&s(&[
                "--target",
                &target,
                "--query",
                "compute_budget",
                "--json"
            ])),
            0
        );
        assert_eq!(cmd_learn(&s(&["--target", &target])), 0);
        assert_eq!(cmd_learn(&s(&["--unknown-flag"])), 2);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn cmd_pm_status_projects_active_cycle_via_filter_proxy() -> Result<(), String> {
        let dir = temp_fixture_dir("pm-status")?;
        let target = dir.to_string_lossy().to_string();

        let status_report = build_pm_snapshot(&dir, PmSubcmd::Status)?;
        assert_eq!(status_report.idea_count, 3);
        assert_eq!(status_report.work_item_count, 3);
        assert_eq!(status_report.focus_items.len(), 2);
        assert!(!status_report.focus_full);
        assert_eq!(status_report.total_model_rows, 3);
        assert_eq!(status_report.projected.len(), 2);
        assert_eq!(status_report.projected[0].priority, 1);
        assert_eq!(status_report.projected[1].priority, 2);

        assert_eq!(cmd_pm(&s(&["status", "--target", &target, "--json"])), 0);
        assert_eq!(cmd_pm(&s(&["--target", &target])), 0);
        assert_eq!(cmd_pm(&s(&["bogus"])), 2);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn cmd_pm_demo_promotes_idea_and_fills_focus_queue() -> Result<(), String> {
        let dir = temp_fixture_dir("pm-demo")?;
        let target = dir.to_string_lossy().to_string();

        let demo_report = build_pm_snapshot(&dir, PmSubcmd::Demo)?;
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

        assert_eq!(cmd_pm(&s(&["demo", "--target", &target, "--json"])), 0);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
