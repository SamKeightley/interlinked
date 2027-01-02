#![forbid(unsafe_code)]
//! `interlinked learn` — Bi-temporal `RepoKnowledgeGraph`, incremental BLAKE3 file sync,
//! persistent `.agents/repo_knowledge.json`, hybrid retrieval, and condensed `SKILL.md`
//! distillation (read-only preview by default, confined atomic writes with `--write`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use interlinked_core::fs_walk::{list_repo_files, read_utf8_bounded_single_open};
use interlinked_core::json::{JsonValue, parse_json};
use interlinked_core::off_root::{AgentStoreMode, resolve_agent_data_dir};
use interlinked_core::util::{atomic_write_lf, canonicalize_confined};
use interlinked_cortex::{
    CondensedSkillArtifact, GitCommitInput, IncrementalSyncStats, RepoKnowledgeGraph, RetrievalHit,
    SkillDistillationCandidate,
};
use interlinked_crypto::blake3_hash;
use interlinked_mcp::map::build_repo_map;

use super::{fail_err, fail_usage, next_flag_val, resolve_target};

const DEFAULT_LEARN_MAX_TOKENS: usize = 1_200;
const DEFAULT_LEARN_MIN_OCCURRENCES: u32 = 2;
const DEFAULT_MAX_SKILL_TOKENS: usize = 350;
const DEFAULT_MAX_GIT_COMMITS: usize = 15;
const DEFAULT_NOTE_PATH: &str = "conversation/note.md";
const GIT_COMMIT_MARKER: &str = "===COMMIT===";
const MAX_LEARN_DOC_FILES: usize = 24;
const MAX_LEARN_SYMBOL_FILES: usize = 24;
const MAX_LEARN_MAP_REPO_FILES: usize = 512;
const MAX_LEARN_FILE_BYTES: u64 = 64 * 1024;
const MAX_LEARN_QUERY_HITS: usize = 12;
const SNAPSHOT_EPOCH: u64 = 1;

const REPO_KNOWLEDGE_FILE: &str = "repo_knowledge.json";
const DEFAULT_DISTILL_OUT_REL: &str = ".agents/skills/distilled";
const OFF_ROOT_DISTILL_OUT_REL: &str = "skills/distilled";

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
    distill_skills: bool,
    out_dir: Option<String>,
    max_skill_tokens: usize,
    from_git: bool,
    max_commits: usize,
    from_note: Option<String>,
    note_path: String,
    write: bool,
    off_root: bool,
    as_json: bool,
}

#[derive(Debug, Clone)]
struct LearnReport {
    target: String,
    store_mode: &'static str,
    store_path: String,
    loaded_from_disk: bool,
    wrote_graph: bool,
    drifted_facts: usize,
    sync_stats: IncrementalSyncStats,
    git_commits_ingested: usize,
    note_facts_ingested: usize,
    scanned_files: usize,
    total_repo_files: usize,
    active_facts: usize,
    quarantined_facts: usize,
    max_tokens: usize,
    min_occurrences: u32,
    max_skill_tokens: usize,
    distill_skills: bool,
    wrote_skills: bool,
    query: Option<String>,
    hit_tokens: usize,
    hits: Vec<RetrievalHit>,
    distillations: Vec<SkillDistillationCandidate>,
    condensed_skills: Vec<CondensedSkillArtifact>,
    written_skill_paths: Vec<String>,
}

pub(crate) fn cmd_learn(args: &[String]) -> i32 {
    run_learn_with_home(args, None)
}

pub(crate) fn run_learn_with_home(args: &[String], home_override: Option<&Path>) -> i32 {
    let parsed = match parse_learn_args(args) {
        Ok(p) => p,
        Err(msg) => return fail_usage(&msg),
    };
    let root = resolve_target(parsed.target.as_deref());
    if !root.exists() {
        return fail_err(&format!("target path '{}' does not exist", root.display()));
    }

    let report = match build_learn_report_with_home(&root, &parsed, home_override) {
        Ok(r) => r,
        Err(msg) => return fail_err(&msg),
    };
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
        distill_skills: false,
        out_dir: None,
        max_skill_tokens: DEFAULT_MAX_SKILL_TOKENS,
        from_git: false,
        max_commits: DEFAULT_MAX_GIT_COMMITS,
        from_note: None,
        note_path: DEFAULT_NOTE_PATH.to_string(),
        write: false,
        off_root: false,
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
            "--distill-skills" => out.distill_skills = true,
            "--out" => {
                let raw = next_flag_val(args, &mut i, "--out")?.trim();
                if raw.is_empty() {
                    return Err("--out requires a non-empty directory path".to_string());
                }
                out.out_dir = Some(raw.to_string());
            }
            "--max-skill-tokens" => {
                let raw = next_flag_val(args, &mut i, "--max-skill-tokens")?;
                out.max_skill_tokens = parse_positive_usize(raw, "--max-skill-tokens")?;
            }
            "--from-git" => out.from_git = true,
            "--max-commits" => {
                let raw = next_flag_val(args, &mut i, "--max-commits")?;
                out.max_commits = parse_positive_usize(raw, "--max-commits")?;
            }
            "--from-note" => {
                let raw = next_flag_val(args, &mut i, "--from-note")?;
                if raw.trim().is_empty() {
                    return Err("--from-note requires non-empty note text".to_string());
                }
                out.from_note = Some(raw.to_string());
            }
            "--note-path" => {
                let raw = next_flag_val(args, &mut i, "--note-path")?.trim();
                if raw.is_empty() {
                    return Err("--note-path requires a non-empty relative path".to_string());
                }
                out.note_path = raw.to_string();
            }
            "--write" => out.write = true,
            "--off-root" => out.off_root = true,
            "--json" => out.as_json = true,
            other => return Err(format!("unknown option '{other}' for learn")),
        }
        i += 1;
    }
    Ok(out)
}

fn load_knowledge_graph(store_path: &Path) -> Result<Option<RepoKnowledgeGraph>, String> {
    if !store_path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(store_path)
        .map_err(|e| format!("failed reading '{}': {e}", store_path.display()))?;
    let val =
        parse_json(&raw).map_err(|e| format!("invalid JSON in '{}': {e}", store_path.display()))?;
    let graph = RepoKnowledgeGraph::from_json(&val).map_err(|e| {
        format!(
            "invalid RepoKnowledgeGraph in '{}': {e}",
            store_path.display()
        )
    })?;
    Ok(Some(graph))
}

fn next_graph_epoch(graph: &RepoKnowledgeGraph) -> u64 {
    let max_seen = graph
        .facts()
        .iter()
        .map(|f| f.created_epoch.max(f.valid_until_epoch.unwrap_or(0)))
        .max()
        .unwrap_or(0);
    max_seen.saturating_add(1).max(SNAPSHOT_EPOCH)
}

fn active_subject_paths(graph: &RepoKnowledgeGraph) -> BTreeSet<String> {
    graph
        .facts()
        .iter()
        .filter(|f| f.valid_until_epoch.is_none())
        .map(|f| f.subject_path.clone())
        .collect()
}

fn store_mode_label(mode: AgentStoreMode) -> &'static str {
    match mode {
        AgentStoreMode::InRepo => "in-repo",
        AgentStoreMode::OffRoot => "off-root",
    }
}

fn parse_git_log_commits(stdout: &str) -> Vec<GitCommitInput> {
    let mut commits = Vec::new();
    for block in stdout.split(GIT_COMMIT_MARKER) {
        let mut lines = block.lines().map(str::trim).filter(|line| !line.is_empty());
        let Some(subject) = lines.next() else {
            continue;
        };
        let changed_paths: Vec<String> = lines.map(|p| p.replace('\\', "/")).collect();
        commits.push(GitCommitInput {
            subject: subject.to_string(),
            changed_paths,
            summary: String::new(),
        });
    }
    commits
}

fn collect_git_log_commits(root: &Path, max_commits: usize) -> Vec<GitCommitInput> {
    let limit = max_commits.to_string();
    let format_arg = format!("--pretty=format:{GIT_COMMIT_MARKER}%n%s");
    let Ok(output) = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["log", "-n", &limit, "--name-only", &format_arg])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_git_log_commits(&text)
}

fn ingest_optional_git_and_note(
    root: &Path,
    args: &LearnCliArgs,
    graph: &mut RepoKnowledgeGraph,
) -> (usize, usize) {
    let git_commits_ingested = if args.from_git {
        let commits = collect_git_log_commits(root, args.max_commits);
        let count = commits.len();
        if count > 0 {
            let epoch = next_graph_epoch(graph);
            let _ = graph.ingest_git_log_batch(epoch, &commits);
        }
        count
    } else {
        0
    };

    let note_facts_ingested = if let Some(ref note_text) = args.from_note {
        let epoch = next_graph_epoch(graph);
        let content_hash = blake3_hash(note_text.as_bytes());
        graph
            .ingest_conversation_turn(epoch, &args.note_path, content_hash, note_text)
            .len()
    } else {
        0
    };

    (git_commits_ingested, note_facts_ingested)
}

fn build_learn_report_with_home(
    root: &Path,
    args: &LearnCliArgs,
    home_override: Option<&Path>,
) -> Result<LearnReport, String> {
    let (store_mode, data_dir) = resolve_agent_data_dir(root, args.off_root, home_override);
    let store_path = data_dir.join(REPO_KNOWLEDGE_FILE);
    let all_files = list_repo_files(root, LEARN_SKIP_DIRS);
    let loaded = load_knowledge_graph(&store_path)?;
    let loaded_from_disk = loaded.is_some();

    let (mut graph, scanned_count, drifted_facts, sync_stats) = if args.write {
        let mut graph = loaded.unwrap_or_default();
        let epoch = next_graph_epoch(&graph);
        let quarantined_before = graph.quarantined_count();
        let snapshots = collect_learn_file_snapshots(root, &all_files);
        let scanned_len = snapshots.len();
        let stats = graph.incremental_sync_files(epoch, &snapshots);
        let drifted = graph.quarantined_count().saturating_sub(quarantined_before);
        (graph, scanned_len, drifted, stats)
    } else if let Some(graph) = loaded {
        let active_paths = active_subject_paths(&graph);
        (
            graph,
            active_paths.len(),
            0,
            IncrementalSyncStats::default(),
        )
    } else {
        let mut graph = RepoKnowledgeGraph::new();
        let snapshots = collect_learn_file_snapshots(root, &all_files);
        let scanned_len = snapshots.len();
        let stats = graph.incremental_sync_files(SNAPSHOT_EPOCH, &snapshots);
        (graph, scanned_len, 0, stats)
    };

    let (git_commits_ingested, note_facts_ingested) =
        ingest_optional_git_and_note(root, args, &mut graph);

    let wrote_graph = if args.write {
        let serialized = graph.to_json().to_pretty_string();
        atomic_write_lf(&store_path, &serialized)
            .map_err(|e| format!("failed writing '{}': {e}", store_path.display()))?;
        true
    } else {
        false
    };

    let hits = match args.query.as_deref() {
        Some(q) => graph.query_hybrid(q, MAX_LEARN_QUERY_HITS, args.max_tokens),
        None => Vec::new(),
    };
    let hit_tokens = hits.iter().map(|h| h.token_estimate).sum();
    let distillations = graph.suggest_skill_distillations(args.min_occurrences);
    let condensed_skills = if args.distill_skills {
        graph.distill_condensed_skills(args.min_occurrences, args.max_skill_tokens)
    } else {
        Vec::new()
    };

    let (wrote_skills, written_skill_paths) = if args.distill_skills && args.write {
        let written = if store_mode == AgentStoreMode::OffRoot && args.out_dir.is_none() {
            fs::create_dir_all(&data_dir)
                .map_err(|e| format!("failed creating '{}': {e}", data_dir.display()))?;
            write_condensed_skills_confined(
                &data_dir,
                Some(OFF_ROOT_DISTILL_OUT_REL),
                &condensed_skills,
            )?
        } else {
            write_condensed_skills_confined(root, args.out_dir.as_deref(), &condensed_skills)?
        };
        (true, written)
    } else {
        (false, Vec::new())
    };

    Ok(LearnReport {
        target: root.to_string_lossy().replace('\\', "/"),
        store_mode: store_mode_label(store_mode),
        store_path: store_path.to_string_lossy().replace('\\', "/"),
        loaded_from_disk,
        wrote_graph,
        drifted_facts,
        sync_stats,
        git_commits_ingested,
        note_facts_ingested,
        scanned_files: scanned_count,
        total_repo_files: all_files.len(),
        active_facts: graph.active_count(),
        quarantined_facts: graph.quarantined_count(),
        max_tokens: args.max_tokens,
        min_occurrences: args.min_occurrences,
        max_skill_tokens: args.max_skill_tokens,
        distill_skills: args.distill_skills,
        wrote_skills,
        query: args.query.clone(),
        hit_tokens,
        hits,
        distillations,
        condensed_skills,
        written_skill_paths,
    })
}

fn collect_learn_file_snapshots(root: &Path, all_files: &[String]) -> Vec<(String, String)> {
    let mut selected_paths = BTreeSet::new();

    let mut doc_candidates: Vec<(u8, &String)> = all_files
        .iter()
        .filter_map(|rel| doc_priority(rel).map(|prio| (prio, rel)))
        .collect();
    doc_candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    for (_, rel) in doc_candidates.into_iter().take(MAX_LEARN_DOC_FILES) {
        selected_paths.insert(rel.clone());
    }

    collect_symbol_candidate_paths(root, all_files, &mut selected_paths);

    let mut snapshots = Vec::with_capacity(selected_paths.len());
    for rel in selected_paths {
        let full = root.join(&rel);
        if let Some(text) = read_utf8_bounded_single_open(&full, MAX_LEARN_FILE_BYTES) {
            snapshots.push((rel, text));
        }
    }
    snapshots
}

fn collect_symbol_candidate_paths(root: &Path, all_files: &[String], out: &mut BTreeSet<String>) {
    if all_files.len() <= MAX_LEARN_MAP_REPO_FILES {
        let mapped = build_repo_map(root, MAX_LEARN_SYMBOL_FILES);
        if !mapped.is_empty() {
            for entry in mapped {
                out.insert(entry.rel_path);
            }
            return;
        }
    }
    for rel in all_files
        .iter()
        .filter(|p| is_code_path(p))
        .take(MAX_LEARN_SYMBOL_FILES)
    {
        out.insert(rel.clone());
    }
}

fn resolve_confined_out_rel(root: &Path, out_dir: Option<&str>) -> Result<PathBuf, String> {
    let Some(raw) = out_dir else {
        return Ok(PathBuf::from(DEFAULT_DISTILL_OUT_REL));
    };
    let candidate = Path::new(raw);
    let rel = if candidate.is_absolute() {
        let canon_root = root
            .canonicalize()
            .map_err(|e| format!("failed resolving target root '{}': {e}", root.display()))?;
        if let Ok(stripped) = candidate.strip_prefix(&canon_root) {
            stripped.to_path_buf()
        } else if let Ok(stripped) = candidate.strip_prefix(root) {
            stripped.to_path_buf()
        } else {
            return Err(format!(
                "--out path '{}' escapes target root '{}'",
                candidate.display(),
                root.display()
            ));
        }
    } else {
        candidate.to_path_buf()
    };
    let _ = canonicalize_confined(root, &rel)
        .map_err(|e| format!("--out path '{}' rejected: {e}", candidate.display()))?;
    Ok(rel)
}

fn validate_skill_slug(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(format!("invalid condensed skill name '{name}'"));
    }
    Ok(())
}

fn write_condensed_skills_confined(
    root: &Path,
    out_dir: Option<&str>,
    skills: &[CondensedSkillArtifact],
) -> Result<Vec<String>, String> {
    let out_rel = resolve_confined_out_rel(root, out_dir)?;
    let mut written = Vec::with_capacity(skills.len());
    for skill in skills {
        validate_skill_slug(&skill.name)?;
        let rel_file = out_rel.join(&skill.name).join("SKILL.md");
        let dest = canonicalize_confined(root, &rel_file)
            .map_err(|e| format!("skill output path '{}' rejected: {e}", rel_file.display()))?;
        atomic_write_lf(&dest, &skill.markdown)
            .map_err(|e| format!("failed writing condensed skill '{}': {e}", dest.display()))?;
        written.push(dest.to_string_lossy().replace('\\', "/"));
    }
    Ok(written)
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

fn is_code_path(rel: &str) -> bool {
    const EXTS: &[&str] = &[
        ".rs", ".ts", ".tsx", ".js", ".jsx", ".py", ".go", ".java", ".c", ".cpp", ".h",
    ];
    EXTS.iter().any(|ext| rel.ends_with(ext))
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

    let condensed_json: Vec<JsonValue> = report
        .condensed_skills
        .iter()
        .enumerate()
        .map(|(idx, skill)| {
            let written_path = report
                .written_skill_paths
                .get(idx)
                .map(|p| JsonValue::Str(p.clone()))
                .unwrap_or(JsonValue::Null);
            j_obj([
                ("name", JsonValue::Str(skill.name.clone())),
                ("title", JsonValue::Str(skill.title.clone())),
                ("description", JsonValue::Str(skill.description.clone())),
                ("estimated_tokens", j_usize(skill.estimated_tokens)),
                ("source_fact_count", j_usize(skill.source_fact_count)),
                ("markdown", JsonValue::Str(skill.markdown.clone())),
                ("written_path", written_path),
            ])
        })
        .collect();

    let written_paths_json: Vec<JsonValue> = report
        .written_skill_paths
        .iter()
        .cloned()
        .map(JsonValue::Str)
        .collect();

    j_obj([
        ("ok", JsonValue::Bool(true)),
        ("target", JsonValue::Str(report.target.clone())),
        ("storeMode", JsonValue::Str(report.store_mode.to_string())),
        ("storePath", JsonValue::Str(report.store_path.clone())),
        ("loadedFromDisk", JsonValue::Bool(report.loaded_from_disk)),
        ("wroteGraph", JsonValue::Bool(report.wrote_graph)),
        ("driftedFacts", j_usize(report.drifted_facts)),
        ("unchanged", j_usize(report.sync_stats.unchanged)),
        ("updated", j_usize(report.sync_stats.updated)),
        (
            "drifted_removed",
            j_usize(report.sync_stats.drifted_removed),
        ),
        ("gitCommitsIngested", j_usize(report.git_commits_ingested)),
        ("noteFactsIngested", j_usize(report.note_facts_ingested)),
        ("scannedFiles", j_usize(report.scanned_files)),
        ("totalRepoFiles", j_usize(report.total_repo_files)),
        ("activeFacts", j_usize(report.active_facts)),
        ("quarantinedFacts", j_usize(report.quarantined_facts)),
        ("maxTokens", j_usize(report.max_tokens)),
        (
            "minOccurrences",
            JsonValue::Int(i64::from(report.min_occurrences)),
        ),
        ("maxSkillTokens", j_usize(report.max_skill_tokens)),
        ("distillSkills", JsonValue::Bool(report.distill_skills)),
        ("wroteSkills", JsonValue::Bool(report.wrote_skills)),
        ("writtenSkillPaths", JsonValue::Array(written_paths_json)),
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
        ("condensed_skills", JsonValue::Array(condensed_json)),
    ])
}

fn print_learn_human(report: &LearnReport) {
    println!(
        "learn: target={} | store={} | scanned={}/{} | unchanged={} updated={} drifted_removed={} | git_commits={} note_facts={} | active_facts={} quarantined={} | wrote={} | hits={} ({}/{} tok) | distillations={} condensed={}",
        report.target,
        report.store_mode,
        report.scanned_files,
        report.total_repo_files,
        report.sync_stats.unchanged,
        report.sync_stats.updated,
        report.sync_stats.drifted_removed,
        report.git_commits_ingested,
        report.note_facts_ingested,
        report.active_facts,
        report.quarantined_facts,
        report.wrote_graph,
        report.hits.len(),
        report.hit_tokens,
        report.max_tokens,
        report.distillations.len(),
        report.condensed_skills.len()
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
    for (idx, skill) in report.condensed_skills.iter().enumerate() {
        let mode = report
            .written_skill_paths
            .get(idx)
            .map(String::as_str)
            .unwrap_or("preview");
        println!(
            "  condensed-skill {} ({} tok, {} facts, {}): {}",
            skill.name, skill.estimated_tokens, skill.source_fact_count, mode, skill.description
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::sync::atomic::{AtomicU64, Ordering};

    static LEARN_SEQ: AtomicU64 = AtomicU64::new(0);

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|x| (*x).to_string()).collect()
    }

    fn temp_fixture_dir(tag: &str) -> Result<PathBuf, String> {
        let seq = LEARN_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "interlinked-cli-learn-{tag}-{}-{seq}",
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
    fn cmd_learn_runs_read_only_skips_unchanged_and_tracks_drift() -> Result<(), String> {
        let dir = temp_fixture_dir("learn-incremental")?;
        let target = dir.to_string_lossy().to_string();
        let store = dir.join(".agents").join(REPO_KNOWLEDGE_FILE);

        let ro_parsed = parse_learn_args(&s(&[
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
        let ro_report = build_learn_report_with_home(&dir, &ro_parsed, None)?;
        assert!(!store.exists() && !ro_report.loaded_from_disk && !ro_report.wrote_graph);
        assert!(ro_report.scanned_files >= 2 && ro_report.active_facts >= 2);
        assert!(!ro_report.hits.is_empty() && ro_report.hit_tokens <= 600);
        assert!(!ro_report.distillations.is_empty());

        let write_parsed = parse_learn_args(&s(&["--target", &target, "--write", "--json"]))?;
        let w1 = build_learn_report_with_home(&dir, &write_parsed, None)?;
        assert!(store.is_file() && w1.wrote_graph && !w1.loaded_from_disk);
        assert_eq!(w1.sync_stats.unchanged, 0);
        assert!(w1.sync_stats.updated >= 2);
        assert_eq!(w1.sync_stats.drifted_removed, 0);
        assert_eq!(w1.quarantined_facts, 0);

        assert_incremental_skip_and_drift(
            &dir,
            &target,
            &ro_parsed,
            &write_parsed,
            w1.active_facts,
        )?;
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    fn assert_incremental_skip_and_drift(
        dir: &Path,
        target: &str,
        ro_parsed: &LearnCliArgs,
        write_parsed: &LearnCliArgs,
        initial_active_facts: usize,
    ) -> Result<(), String> {
        // Second `--write` with identical files must skip all unchanged files via BLAKE3 fingerprint.
        let w_skip = build_learn_report_with_home(dir, write_parsed, None)?;
        assert!(w_skip.loaded_from_disk && w_skip.wrote_graph);
        assert!(w_skip.sync_stats.unchanged >= 2);
        assert_eq!(w_skip.sync_stats.updated, 0);
        assert_eq!(w_skip.sync_stats.drifted_removed, 0);
        assert_eq!(w_skip.drifted_facts, 0);

        let skip_json = learn_report_to_json(&w_skip);
        assert_eq!(
            skip_json.get("unchanged").and_then(JsonValue::as_i64),
            Some(i64::try_from(w_skip.sync_stats.unchanged).unwrap_or(0))
        );
        assert_eq!(
            skip_json.get("updated").and_then(JsonValue::as_i64),
            Some(0)
        );
        assert_eq!(
            skip_json.get("drifted_removed").and_then(JsonValue::as_i64),
            Some(0)
        );

        let ro2 = build_learn_report_with_home(dir, ro_parsed, None)?;
        assert!(
            ro2.loaded_from_disk && !ro2.wrote_graph && ro2.active_facts == initial_active_facts
        );

        // Modify one file and delete one file -> incremental drift quarantine + re-ingest.
        fs::write(
            dir.join("src/lib.rs"),
            "pub fn compute_budget_v2() -> usize { 99 }\n",
        )
        .map_err(|e| e.to_string())?;
        fs::remove_file(dir.join("README.md")).map_err(|e| e.to_string())?;

        let w2 = build_learn_report_with_home(dir, write_parsed, None)?;
        assert!(w2.loaded_from_disk && w2.wrote_graph);
        assert_eq!(w2.sync_stats.updated, 1);
        assert_eq!(w2.sync_stats.drifted_removed, 1);
        assert!(w2.drifted_facts >= 2 && w2.quarantined_facts >= 2);

        assert_eq!(cmd_learn(&s(&["--target", target, "--json"])), 0);
        assert_eq!(cmd_learn(&s(&["--unknown-flag"])), 2);
        Ok(())
    }

    #[test]
    fn cmd_learn_distill_skills_is_readonly_preview_and_writes_confined_with_write()
    -> Result<(), String> {
        let dir = temp_fixture_dir("learn-distill")?;
        let target = dir.to_string_lossy().to_string();
        let default_distill_dir = dir.join(DEFAULT_DISTILL_OUT_REL);

        // Preview mode (--distill-skills without --write): strictly read-only.
        let preview_parsed = parse_learn_args(&s(&[
            "--target",
            &target,
            "--distill-skills",
            "--max-skill-tokens",
            "300",
            "--json",
        ]))?;
        let preview = build_learn_report_with_home(&dir, &preview_parsed, None)?;
        assert!(!preview.wrote_graph && !preview.wrote_skills);
        assert!(!preview.condensed_skills.is_empty());
        assert!(preview.written_skill_paths.is_empty());
        assert!(!dir.join(".agents").join(REPO_KNOWLEDGE_FILE).exists());
        assert!(!default_distill_dir.exists());

        let preview_json = learn_report_to_json(&preview);
        let skills_arr = preview_json
            .get("condensed_skills")
            .and_then(JsonValue::as_array)
            .ok_or("missing condensed_skills array")?;
        assert!(!skills_arr.is_empty());

        // Write mode (--distill-skills --write): writes valid <out>/<name>/SKILL.md files.
        let write_parsed = parse_learn_args(&s(&[
            "--target",
            &target,
            "--distill-skills",
            "--write",
            "--max-skill-tokens",
            "320",
            "--json",
        ]))?;
        let written = build_learn_report_with_home(&dir, &write_parsed, None)?;
        assert!(written.wrote_graph && written.wrote_skills);
        assert_eq!(
            written.written_skill_paths.len(),
            written.condensed_skills.len()
        );
        for (skill, path_str) in written
            .condensed_skills
            .iter()
            .zip(written.written_skill_paths.iter())
        {
            let skill_path = Path::new(path_str);
            assert!(skill_path.is_file(), "expected {}", skill_path.display());
            let content = fs::read_to_string(skill_path).map_err(|e| e.to_string())?;
            assert!(content.starts_with("---\n"));
            assert!(content.contains(&format!("name: {}", skill.name)));
            assert!(content.contains("description:"));
        }

        // Custom confined --out directory succeeds.
        assert_eq!(
            cmd_learn(&s(&[
                "--target",
                &target,
                "--distill-skills",
                "--write",
                "--out",
                ".agents/custom-distilled",
                "--json",
            ])),
            0
        );
        let first_name = &written.condensed_skills[0].name;
        assert!(
            dir.join(".agents/custom-distilled")
                .join(first_name)
                .join("SKILL.md")
                .is_file()
        );

        // Path traversal escape in --out is strictly rejected.
        let escape_parsed = parse_learn_args(&s(&[
            "--target",
            &target,
            "--distill-skills",
            "--write",
            "--out",
            "../escaped-skills",
        ]))?;
        assert!(build_learn_report_with_home(&dir, &escape_parsed, None).is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn learn_from_note_redacts_secrets_respects_readonly_write_and_off_root() -> Result<(), String>
    {
        let dir = temp_fixture_dir("learn-note")?;
        let fake_home = env::temp_dir().join(format!(
            "interlinked-cli-learn-home-{}-{}",
            std::process::id(),
            LEARN_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&fake_home);
        fs::create_dir_all(&fake_home).map_err(|e| e.to_string())?;

        let target = dir.to_string_lossy().to_string();
        let fake_token = format!("{}{}", "ghp_", "AbCdEfGhIjKlMnOpQrStUvWxYz123456");
        let note = format!(
            "Decision: always validate bearer tokens; leaked token {fake_token} must be scrubbed"
        );

        // 1. Read-only preview with --from-note + --off-root: ingests in memory, writes nothing.
        let preview_parsed = parse_learn_args(&s(&[
            "--target",
            &target,
            "--from-note",
            &note,
            "--note-path",
            "docs/security-note.md",
            "--query",
            "validate bearer tokens",
            "--off-root",
            "--json",
        ]))?;
        let preview = build_learn_report_with_home(&dir, &preview_parsed, Some(&fake_home))?;
        assert!(!preview.wrote_graph);
        assert_eq!(preview.store_mode, "off-root");
        assert!(preview.note_facts_ingested >= 1);
        assert!(!Path::new(&preview.store_path).exists());
        assert!(!dir.join(".agents").exists());
        assert!(
            preview
                .hits
                .iter()
                .all(|h| !h.summary.contains(&fake_token))
        );
        assert!(
            preview
                .hits
                .iter()
                .any(|h| h.summary.contains("[REDACTED_SECRET]"))
        );

        // 2. Write mode with --from-note + --off-root: persists under fake_home with secret redacted.
        let write_parsed = parse_learn_args(&s(&[
            "--target",
            &target,
            "--from-note",
            &note,
            "--note-path",
            "docs/security-note.md",
            "--off-root",
            "--write",
            "--json",
        ]))?;
        let written = build_learn_report_with_home(&dir, &write_parsed, Some(&fake_home))?;
        assert!(written.wrote_graph);
        assert!(written.note_facts_ingested >= 1);
        assert!(!dir.join(".agents").exists());
        let persisted_raw = fs::read_to_string(&written.store_path).map_err(|e| e.to_string())?;
        assert!(!persisted_raw.contains(&fake_token));
        assert!(persisted_raw.contains("[REDACTED_SECRET]"));
        assert!(persisted_raw.contains("docs/security-note.md"));

        let json = learn_report_to_json(&written);
        assert_eq!(
            json.get("noteFactsIngested").and_then(JsonValue::as_i64),
            Some(i64::try_from(written.note_facts_ingested).unwrap_or(0))
        );
        assert_eq!(
            json.get("gitCommitsIngested").and_then(JsonValue::as_i64),
            Some(0)
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&fake_home);
        Ok(())
    }

    #[test]
    fn learn_from_git_parses_commits_and_handles_non_git_and_git_repos() -> Result<(), String> {
        let sample_log = "\
===COMMIT===
fix: prevent nonce reuse in session rekey
crates/interlinked-mesh-auth/src/session.rs
crates/interlinked-crypto/src/lib.rs

===COMMIT===
feat: add off-root knowledge store
crates/interlinked-cli/src/commands/learn_cmd.rs
";
        let parsed_commits = parse_git_log_commits(sample_log);
        assert_eq!(parsed_commits.len(), 2);
        assert_eq!(
            parsed_commits[0].subject,
            "fix: prevent nonce reuse in session rekey"
        );
        assert_eq!(
            parsed_commits[0].changed_paths,
            vec![
                "crates/interlinked-mesh-auth/src/session.rs".to_string(),
                "crates/interlinked-crypto/src/lib.rs".to_string(),
            ]
        );

        let mut graph = RepoKnowledgeGraph::new();
        let recorded = graph.ingest_git_log_batch(1, &parsed_commits);
        assert_eq!(recorded, 3);
        let hits = graph.query_hybrid("nonce reuse session rekey", 4, 400);
        assert!(!hits.is_empty());

        // Non-git directory returns 0 commits cleanly without error.
        let dir = temp_fixture_dir("learn-git")?;
        let target = dir.to_string_lossy().to_string();
        let non_git_parsed = parse_learn_args(&s(&[
            "--target",
            &target,
            "--from-git",
            "--max-commits",
            "5",
            "--json",
        ]))?;
        let non_git_report = build_learn_report_with_home(&dir, &non_git_parsed, None)?;
        assert_eq!(non_git_report.git_commits_ingested, 0);
        assert!(!non_git_report.wrote_graph);

        // If git is available, seed a real commit and verify --from-git ingests it read-only.
        let run_git = |g_args: &[&str]| -> bool {
            Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(g_args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|st| st.success())
        };
        if run_git(&["init", "-q"])
            && run_git(&["config", "user.email", "learn@interlinked.local"])
            && run_git(&["config", "user.name", "Learner"])
            && run_git(&["add", "."])
            && run_git(&["commit", "-q", "-m", "fix: harden budget parser overflow"])
        {
            let git_parsed = parse_learn_args(&s(&[
                "--target",
                &target,
                "--from-git",
                "--max-commits",
                "10",
                "--query",
                "budget parser overflow",
                "--json",
            ]))?;
            let report = build_learn_report_with_home(&dir, &git_parsed, None)?;
            assert_eq!(report.git_commits_ingested, 1);
            assert!(!report.wrote_graph);
            assert!(!dir.join(".agents").join(REPO_KNOWLEDGE_FILE).exists());
            assert!(
                report
                    .hits
                    .iter()
                    .any(|h| h.summary.contains("budget parser overflow"))
            );
            let json = learn_report_to_json(&report);
            assert_eq!(
                json.get("gitCommitsIngested").and_then(JsonValue::as_i64),
                Some(1)
            );
        }

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
