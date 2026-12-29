//! `interlinked orchestrate` — Disjoint multi-agent shard planner, status, and fan-in verifier.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use interlinked_core::CoreError;
use interlinked_core::config::RepoConfig;
use interlinked_core::json::JsonValue;
use interlinked_core::pattern::{GlobMatcher, HOST_FS_CASE_INSENSITIVE, fold_fs_case};
use interlinked_core::util::atomic_write_lf;
use interlinked_mcp::tasks::{TASKS_REL_PATH, TaskItem, load_tasks};

use super::{
    collect_git_changed_files, emit_workflow_err, is_git_worktree,
    is_governance_companion_path_with_fs, is_orchestration_coordination_path_with_fs,
    normalize_rel_lease_key,
};

pub(crate) enum OrchestrateAction {
    Plan {
        goal: String,
        files: Vec<String>,
        workers: usize,
        write_tasks: bool,
    },
    Status,
    Verify {
        strict: bool,
        base: Option<String>,
    },
}

pub(crate) fn run_orchestrate_cmd(target: &Path, action: &OrchestrateAction, as_json: bool) -> i32 {
    match action {
        OrchestrateAction::Plan {
            goal,
            files,
            workers,
            write_tasks,
        } => orchestrate_plan(target, goal, files, *workers, *write_tasks, as_json),
        OrchestrateAction::Status => orchestrate_status(target, as_json),
        OrchestrateAction::Verify { strict, base } => {
            orchestrate_verify(target, *strict, base.as_deref(), as_json)
        }
    }
}

fn orchestrate_plan(
    target: &Path,
    goal: &str,
    explicit_files: &[String],
    workers: usize,
    write_tasks: bool,
    as_json: bool,
) -> i32 {
    let clean_goal = goal
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    if clean_goal.is_empty() {
        return emit_workflow_err("orchestrate plan requires non-empty --goal <goal>", as_json);
    }
    if !(1..=8).contains(&workers) {
        return emit_workflow_err(
            &format!("--workers must be between 1 and 8 (got {workers})"),
            as_json,
        );
    }

    let units = collect_partition_units(target, explicit_files);
    let shards = partition_into_disjoint_shards(&units, workers);
    let (shards_json, worker_briefs, worker_task_ids) = build_shard_briefs(&shards, &clean_goal);

    let seeded_ids = if write_tasks {
        match seed_orchestration_tasks(target, &clean_goal, &worker_task_ids) {
            Ok(ids) => ids,
            Err(err) => return emit_workflow_err(&err.to_string(), as_json),
        }
    } else {
        Vec::new()
    };

    if as_json {
        let mut root = BTreeMap::new();
        root.insert("ok".to_string(), JsonValue::Bool(true));
        root.insert(
            "target".to_string(),
            JsonValue::Str(target.to_string_lossy().replace('\\', "/")),
        );
        root.insert("goal".to_string(), JsonValue::Str(clean_goal));
        root.insert(
            "workerCount".to_string(),
            JsonValue::Int(i64::try_from(shards_json.len()).unwrap_or(0)),
        );
        root.insert("shards".to_string(), JsonValue::Array(shards_json));
        root.insert("workerBriefs".to_string(), JsonValue::Array(worker_briefs));
        root.insert("tasksWritten".to_string(), JsonValue::Bool(write_tasks));
        root.insert(
            "seededTaskIds".to_string(),
            JsonValue::Array(seeded_ids.into_iter().map(JsonValue::Str).collect()),
        );
        println!("{}", JsonValue::Object(root).to_pretty_string().trim_end());
    } else {
        println!(
            "interlinked orchestrate plan: workers={} | tasksWritten={write_tasks}",
            shards.len()
        );
        for (idx, globs) in shards.iter().enumerate() {
            println!(
                "  [SHARD] worker-{} (O-W{}): {}",
                idx + 1,
                idx + 1,
                globs.join(", ")
            );
        }
    }
    0
}

type WorkerShardSpec = (String, String, Vec<String>);

fn build_shard_briefs(
    shards: &[Vec<String>],
    clean_goal: &str,
) -> (Vec<JsonValue>, Vec<JsonValue>, Vec<WorkerShardSpec>) {
    let mut shards_json = Vec::new();
    let mut worker_briefs = Vec::new();
    let mut worker_task_ids = Vec::new();

    for (idx, globs) in shards.iter().enumerate() {
        let wid = format!("worker-{}", idx + 1);
        let tid = format!("O-W{}", idx + 1);
        worker_task_ids.push((tid.clone(), wid.clone(), globs.clone()));

        let sibling_globs: Vec<String> = shards
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != idx)
            .flat_map(|(_, gs)| gs.iter().cloned())
            .collect();
        let forbidden = if sibling_globs.is_empty() {
            "`AGENTS.md`, `.agents/**`".to_string()
        } else {
            let siblings = sibling_globs
                .iter()
                .map(|g| format!("`{g}`"))
                .collect::<Vec<_>>()
                .join(", ");
            format!("`AGENTS.md`, `.agents/**`, {siblings}")
        };
        let lease_fmt = globs
            .iter()
            .map(|g| format!("`{g}`"))
            .collect::<Vec<_>>()
            .join(", ");

        let brief = format!(
            "# Worker Brief: {wid} ({tid})\n\n\
             ### Goal-Ancestry Envelope\n\
             - **Root Goal:** {clean_goal}\n\
             - **Parent Task ID:** `{tid}`\n\
             - **Exclusive File Lease:** {lease_fmt}\n\
             - **Forbidden Paths:** {forbidden}\n\n\
             ### Execution & Verification Oracle\n\
             1. Claim lease: `interlinked tasks claim --id {tid} --owner {wid} --target .`\n\
             2. Edit strictly inside `{lease_fmt}` and run verification via `interlinked run --target . -- <test_cmd>`.\n\
             3. Complete lease: `interlinked tasks done --id {tid} --evidence \"...\" --target .`\n"
        );

        let mut shard_obj = BTreeMap::new();
        shard_obj.insert("workerId".to_string(), JsonValue::Str(wid));
        shard_obj.insert("taskId".to_string(), JsonValue::Str(tid));
        shard_obj.insert(
            "files".to_string(),
            JsonValue::Array(globs.iter().cloned().map(JsonValue::Str).collect()),
        );
        shards_json.push(JsonValue::Object(shard_obj.clone()));

        shard_obj.insert("brief".to_string(), JsonValue::Str(brief));
        worker_briefs.push(JsonValue::Object(shard_obj));
    }

    (shards_json, worker_briefs, worker_task_ids)
}

fn seed_orchestration_tasks(
    target: &Path,
    clean_goal: &str,
    worker_task_ids: &[WorkerShardSpec],
) -> Result<Vec<String>, CoreError> {
    let _guard =
        interlinked_core::util::acquire_advisory_lock(&target.join(".agents/.tasks.lock"))?;
    let mut tasks = load_tasks(target).unwrap_or_default();
    tasks.retain(|t| t.id != "O-VERIFY" && !t.id.starts_with("O-W"));

    let mut dep_ids = Vec::new();
    let mut seeded_ids = Vec::new();
    for (tid, wid, globs) in worker_task_ids {
        dep_ids.push(tid.clone());
        seeded_ids.push(tid.clone());
        tasks.push(TaskItem {
            id: tid.clone(),
            title: format!("Wave 1 ({wid}): {clean_goal}"),
            status: "pending".to_string(),
            owner: None,
            owner_pid: None,
            files: globs.clone(),
            depends_on: Vec::new(),
            evidence: None,
            stale_lease: false,
        });
    }
    seeded_ids.push("O-VERIFY".to_string());
    tasks.push(TaskItem {
        id: "O-VERIFY".to_string(),
        title: format!("Wave 2 (Gatekeeper Verifier): {clean_goal}"),
        status: "pending".to_string(),
        owner: None,
        owner_pid: None,
        files: Vec::new(),
        depends_on: dep_ids,
        evidence: None,
        stale_lease: false,
    });

    persist_tasks_file(target, &tasks)?;
    Ok(seeded_ids)
}

fn collect_partition_units(target: &Path, explicit_files: &[String]) -> Vec<String> {
    collect_partition_units_with_fs(target, explicit_files, HOST_FS_CASE_INSENSITIVE)
}

fn collect_partition_units_with_fs(
    target: &Path,
    explicit_files: &[String],
    case_insensitive: bool,
) -> Vec<String> {
    if !explicit_files.is_empty() {
        let mut by_key: BTreeMap<String, String> = BTreeMap::new();
        for raw in explicit_files {
            let clean = raw.trim().replace('\\', "/");
            let trimmed = clean.trim_start_matches("./").trim_matches('/');
            if trimmed.is_empty() || is_governance_companion_path_with_fs(trimmed, case_insensitive)
            {
                continue;
            }
            let unit = if target.join(trimmed).is_dir() {
                format!("{trimmed}/**")
            } else {
                trimmed.to_string()
            };
            let key = fold_fs_case(&unit, case_insensitive);
            by_key.entry(key).or_insert(unit);
        }
        if !by_key.is_empty() {
            return by_key.into_values().collect();
        }
    }

    discover_top_level_units(target)
}

fn discover_top_level_units(target: &Path) -> Vec<String> {
    let mut top_dirs = Vec::new();
    let Ok(entries) = fs::read_dir(target) else {
        return vec!["src/**".to_string()];
    };

    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if is_skipped_partition_dir(&p, &name) {
            continue;
        }
        let folded = fold_fs_case(&name, HOST_FS_CASE_INSENSITIVE);
        if matches!(folded.as_str(), "crates" | "packages" | "apps" | "services")
            && collect_workspace_member_units(&p, &name, &mut top_dirs)
        {
            continue;
        }
        top_dirs.push(format!("{name}/**"));
    }

    top_dirs.sort();
    if top_dirs.is_empty() {
        vec!["src/**".to_string()]
    } else {
        top_dirs
    }
}

fn is_skipped_partition_dir(path: &Path, name: &str) -> bool {
    let folded = fold_fs_case(name, HOST_FS_CASE_INSENSITIVE);
    !path.is_dir()
        || folded.starts_with('.')
        || matches!(
            folded.as_str(),
            "target" | "node_modules" | "dist" | "build" | "docs" | "vendor" | "__pycache__"
        )
}

fn collect_workspace_member_units(parent: &Path, prefix: &str, out: &mut Vec<String>) -> bool {
    let Ok(subs) = fs::read_dir(parent) else {
        return false;
    };
    let mut added = false;
    for sub in subs.flatten() {
        if sub.path().is_dir() {
            let sub_name = sub.file_name().to_string_lossy().to_string();
            if !sub_name.starts_with('.') {
                out.push(format!("{prefix}/{sub_name}/**"));
                added = true;
            }
        }
    }
    added
}

fn partition_into_disjoint_shards(units: &[String], workers: usize) -> Vec<Vec<String>> {
    partition_into_disjoint_shards_with_fs(units, workers, HOST_FS_CASE_INSENSITIVE)
}

fn partition_into_disjoint_shards_with_fs(
    units: &[String],
    workers: usize,
    case_insensitive: bool,
) -> Vec<Vec<String>> {
    let mut bucket_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for u in units {
        let prefix = module_prefix_key(u, case_insensitive);
        let key = fold_fs_case(&prefix, case_insensitive);
        bucket_map.entry(key).or_default().push(u.clone());
    }
    let groups: Vec<Vec<String>> = bucket_map.into_values().collect();
    let shard_count = workers.min(groups.len()).max(1);
    let mut shards: Vec<Vec<String>> = (0..shard_count).map(|_| Vec::new()).collect();
    for (idx, group) in groups.into_iter().enumerate() {
        if let Some(slot) = shards.get_mut(idx % shard_count) {
            slot.extend(group);
        }
    }
    shards.retain(|s| !s.is_empty());
    shards
}

fn module_prefix_key(path_or_glob: &str, case_insensitive: bool) -> String {
    let clean = path_or_glob.trim_end_matches("/**").trim_end_matches('/');
    let parts: Vec<&str> = clean.split('/').collect();
    let first_folded = fold_fs_case(parts.first().copied().unwrap_or(""), case_insensitive);
    let is_ws_container = matches!(
        first_folded.as_str(),
        "crates" | "packages" | "apps" | "services" | "libs" | "modules"
    );
    if parts.len() >= 2 && is_ws_container {
        format!("{}/{}", parts[0], parts[1])
    } else {
        parts.first().copied().unwrap_or(clean).to_string()
    }
}

fn persist_tasks_file(repo_root: &Path, tasks: &[TaskItem]) -> Result<(), CoreError> {
    let mut root = BTreeMap::new();
    root.insert(
        "version".to_string(),
        JsonValue::Str(interlinked_core::VERSION.to_string()),
    );
    root.insert(
        "tasks".to_string(),
        JsonValue::Array(tasks.iter().map(TaskItem::to_json).collect()),
    );
    atomic_write_lf(
        &repo_root.join(TASKS_REL_PATH),
        &JsonValue::Object(root).to_pretty_string(),
    )?;
    interlinked_core::util::ensure_git_exclude(repo_root, TASKS_REL_PATH);
    Ok(())
}

fn orchestrate_status(target: &Path, as_json: bool) -> i32 {
    let cfg_opt = RepoConfig::load_opt(target).ok().flatten();
    let tasks = match load_tasks(target) {
        Ok(t) => t,
        Err(err) => return emit_workflow_err(&err.to_string(), as_json),
    };

    let total = tasks.len();
    let pending = tasks.iter().filter(|t| t.status == "pending").count();
    let in_progress = tasks.iter().filter(|t| t.status == "in_progress").count();
    let done = tasks.iter().filter(|t| t.status == "done").count();
    let stale = tasks.iter().filter(|t| t.stale_lease).count();

    let readiness = if total == 0 {
        "idle"
    } else if done == total {
        "complete"
    } else if in_progress > 0 {
        "in-progress"
    } else {
        "ready"
    };

    let mut counts = BTreeMap::new();
    counts.insert(
        "total".to_string(),
        JsonValue::Int(i64::try_from(total).unwrap_or(0)),
    );
    counts.insert(
        "pending".to_string(),
        JsonValue::Int(i64::try_from(pending).unwrap_or(0)),
    );
    counts.insert(
        "inProgress".to_string(),
        JsonValue::Int(i64::try_from(in_progress).unwrap_or(0)),
    );
    counts.insert(
        "done".to_string(),
        JsonValue::Int(i64::try_from(done).unwrap_or(0)),
    );
    counts.insert(
        "staleLeases".to_string(),
        JsonValue::Int(i64::try_from(stale).unwrap_or(0)),
    );

    if as_json {
        let mut root = BTreeMap::new();
        root.insert("ok".to_string(), JsonValue::Bool(true));
        root.insert(
            "target".to_string(),
            JsonValue::Str(target.to_string_lossy().replace('\\', "/")),
        );
        root.insert("configured".to_string(), JsonValue::Bool(cfg_opt.is_some()));
        if let Some(cfg) = &cfg_opt {
            root.insert(
                "level".to_string(),
                JsonValue::Int(i64::from(cfg.level.as_u8())),
            );
        }
        root.insert(
            "readiness".to_string(),
            JsonValue::Str(readiness.to_string()),
        );
        root.insert("counts".to_string(), JsonValue::Object(counts));
        root.insert(
            "tasks".to_string(),
            JsonValue::Array(tasks.iter().map(TaskItem::to_json).collect()),
        );
        println!("{}", JsonValue::Object(root).to_pretty_string().trim_end());
    } else {
        println!(
            "interlinked orchestrate status: configured={} | readiness={readiness} | total={total} (pending={pending}, in_progress={in_progress}, done={done}, stale={stale})",
            cfg_opt.is_some()
        );
    }
    0
}

fn orchestrate_verify(target: &Path, strict: bool, base: Option<&str>, as_json: bool) -> i32 {
    let verify_report = match RepoConfig::load_or_default(target) {
        Ok(cfg) => interlinked_mcp::verify::run_verify(target, &cfg),
        Err(err) => interlinked_mcp::verify::VerifyReport {
            ok: false,
            agents_lines: 0,
            errors: vec![format!("Malformed config (fail-closed): {err}")],
            warnings: Vec::new(),
            scanned_files: 0,
        },
    };

    let tasks = match load_tasks(target) {
        Ok(t) => t,
        Err(err) => return emit_workflow_err(&err.to_string(), as_json),
    };

    let incomplete_leases: Vec<&TaskItem> = tasks
        .iter()
        .filter(|t| t.status == "in_progress" || (t.id.starts_with("O-W") && t.status != "done"))
        .collect();

    let missing_evidence: Vec<String> = tasks
        .iter()
        .filter(|t| {
            t.id.starts_with("O-W")
                && t.status == "done"
                && t.evidence.as_deref().is_none_or(|s| s.trim().is_empty())
        })
        .map(|t| t.id.clone())
        .collect();

    let lease_escapes = detect_git_lease_escapes(target, base, &tasks);

    let evidence_ok = !strict || missing_evidence.is_empty();
    let ok =
        verify_report.ok && incomplete_leases.is_empty() && lease_escapes.is_empty() && evidence_ok;
    let verdict = if ok {
        "VERIFIED_PASS"
    } else {
        "FAN_IN_BLOCKED"
    };

    emit_orchestrate_verify_report(
        ok,
        verdict,
        strict,
        &incomplete_leases,
        &lease_escapes,
        &missing_evidence,
        &verify_report,
        as_json,
    )
}

struct LeaseEscapeAcc {
    case_insensitive: bool,
    escapes: Vec<String>,
    seen_escape_keys: BTreeSet<String>,
    seen_wave_globs: BTreeMap<String, String>,
}

impl LeaseEscapeAcc {
    fn new(case_insensitive: bool) -> Self {
        Self {
            case_insensitive,
            escapes: Vec::new(),
            seen_escape_keys: BTreeSet::new(),
            seen_wave_globs: BTreeMap::new(),
        }
    }

    fn push_escape(&mut self, msg: String) {
        let key = fold_fs_case(&msg, self.case_insensitive);
        if self.seen_escape_keys.insert(key) {
            self.escapes.push(msg);
        }
    }

    fn compile_task_globs(
        &mut self,
        tid: &str,
        files: &[String],
        is_active_or_wave: bool,
    ) -> Vec<GlobMatcher> {
        let mut compiled = Vec::with_capacity(files.len());
        for g in files {
            if is_active_or_wave {
                let norm_glob = normalize_rel_lease_key(g, self.case_insensitive);
                if let Some(prev_tid) = self.seen_wave_globs.insert(norm_glob, tid.to_string())
                    && prev_tid != tid
                {
                    let msg = format!("{g} (duplicate lease across {prev_tid} and {tid})");
                    self.push_escape(msg);
                }
            }
            match GlobMatcher::compile_for_fs(g, self.case_insensitive) {
                Ok(m) => compiled.push(m),
                Err(_) => {
                    let msg = format!("{g} (malformed lease glob in {tid})");
                    self.push_escape(msg);
                }
            }
        }
        compiled
    }
}

fn collect_worker_leases_for_verify(
    tasks: &[TaskItem],
    acc: &mut LeaseEscapeAcc,
) -> Vec<(bool, Vec<GlobMatcher>)> {
    let has_orchestrated_wave = tasks.iter().any(|t| t.id.starts_with("O-W"));
    let mut worker_leases = Vec::new();
    for t in tasks {
        if !matches!(t.status.as_str(), "in_progress" | "done")
            || t.files.is_empty()
            || (has_orchestrated_wave && !t.id.starts_with("O-W"))
        {
            continue;
        }
        let is_active_or_wave = has_orchestrated_wave || t.status == "in_progress";
        let compiled = acc.compile_task_globs(&t.id, &t.files, is_active_or_wave);
        worker_leases.push((is_active_or_wave, compiled));
    }
    worker_leases
}

fn detect_git_lease_escapes(target: &Path, base: Option<&str>, tasks: &[TaskItem]) -> Vec<String> {
    if !is_git_worktree(target) {
        return Vec::new();
    }
    let has_leased_task = tasks
        .iter()
        .any(|t| matches!(t.status.as_str(), "in_progress" | "done") && !t.files.is_empty());
    if !has_leased_task {
        return Vec::new();
    }
    let changed = collect_git_changed_files(target, base);
    evaluate_lease_escapes_with_fs(&changed, tasks, HOST_FS_CASE_INSENSITIVE)
}

pub(crate) fn evaluate_lease_escapes_with_fs(
    changed: &[String],
    tasks: &[TaskItem],
    case_insensitive: bool,
) -> Vec<String> {
    let mut acc = LeaseEscapeAcc::new(case_insensitive);
    let worker_leases = collect_worker_leases_for_verify(tasks, &mut acc);
    if worker_leases.is_empty() {
        return acc.escapes;
    }

    let mut seen_changed = BTreeSet::new();
    for rel in changed {
        let changed_key = normalize_rel_lease_key(rel, case_insensitive);
        if changed_key.is_empty() || !seen_changed.insert(changed_key) {
            continue;
        }
        if is_orchestration_coordination_path_with_fs(rel, case_insensitive) {
            continue;
        }
        let matching_any = worker_leases
            .iter()
            .filter(|(_, globs)| globs.iter().any(|m| m.is_match(rel)))
            .count();
        let matching_disjoint = worker_leases
            .iter()
            .filter(|(check_disjoint, globs)| {
                *check_disjoint && globs.iter().any(|m| m.is_match(rel))
            })
            .count();
        if matching_any == 0 || matching_disjoint > 1 {
            acc.push_escape(rel.clone());
        }
    }
    acc.escapes
}

#[allow(clippy::too_many_arguments)]
fn emit_orchestrate_verify_report(
    ok: bool,
    verdict: &str,
    strict: bool,
    incomplete_leases: &[&TaskItem],
    lease_escapes: &[String],
    missing_evidence: &[String],
    verify_report: &interlinked_mcp::verify::VerifyReport,
    as_json: bool,
) -> i32 {
    if as_json {
        let mut root = BTreeMap::new();
        root.insert("ok".to_string(), JsonValue::Bool(ok));
        root.insert("verdict".to_string(), JsonValue::Str(verdict.to_string()));
        root.insert("strict".to_string(), JsonValue::Bool(strict));
        root.insert(
            "incompleteLeases".to_string(),
            JsonValue::Array(incomplete_leases.iter().map(|t| t.to_json()).collect()),
        );
        root.insert(
            "leaseEscapes".to_string(),
            JsonValue::Array(lease_escapes.iter().cloned().map(JsonValue::Str).collect()),
        );
        root.insert(
            "missingEvidence".to_string(),
            JsonValue::Array(
                missing_evidence
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        root.insert("verify".to_string(), verify_report.to_json());
        println!("{}", JsonValue::Object(root).to_pretty_string().trim_end());
    } else {
        println!(
            "interlinked orchestrate verify: verdict={verdict} | verify_ok={} | incomplete_leases={} | lease_escapes={} | missing_evidence={}",
            verify_report.ok,
            incomplete_leases.len(),
            lease_escapes.len(),
            missing_evidence.len()
        );
        for t in incomplete_leases {
            println!("  [INCOMPLETE] {} [{}] {}", t.id, t.status, t.title);
        }
        for esc in lease_escapes {
            println!("  [LEASE-ESCAPE] {esc}");
        }
        if strict {
            for tid in missing_evidence {
                println!("  [MISSING-EVIDENCE] {tid}");
            }
        }
        for err in &verify_report.errors {
            println!("  [VERIFY-ERR] {err}");
        }
    }
    if ok { 0 } else { 1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_wave_task(id: &str, status: &str, files: &[&str]) -> TaskItem {
        TaskItem {
            id: id.to_string(),
            title: format!("Task {id}"),
            status: status.to_string(),
            owner: Some("worker".to_string()),
            owner_pid: None,
            files: files.iter().map(|s| (*s).to_string()).collect(),
            depends_on: Vec::new(),
            evidence: Some("cargo test -> PASS".to_string()),
            stale_lease: false,
        }
    }

    #[test]
    fn evaluate_lease_escapes_handles_case_folding_vs_strict_posix() {
        let tasks = vec![make_wave_task("O-W1", "done", &["src/auth/**"])];
        let changed = vec![
            "Src/Auth/login.rs".to_string(),
            ".AGENTS/tasks.json".to_string(),
            ".agents/.tasks.lock".to_string(),
            "Docs/Fragments/001.md".to_string(),
        ];

        let ci_res = evaluate_lease_escapes_with_fs(&changed, &tasks, true);
        assert!(ci_res.is_empty());
        assert_eq!(
            evaluate_lease_escapes_with_fs(&changed, &tasks, false),
            vec![
                "Src/Auth/login.rs".to_string(),
                ".AGENTS/tasks.json".to_string(),
                "Docs/Fragments/001.md".to_string(),
            ]
        );
    }

    #[test]
    fn evaluate_lease_escapes_flags_case_aliased_overlaps_and_malformed_globs() {
        let dup_tasks = vec![
            make_wave_task("O-W1", "done", &["src/auth/**"]),
            make_wave_task("O-W2", "done", &["SRC/Auth/**"]),
        ];
        let changed = vec!["src/auth/login.rs".to_string()];

        let ci_escapes = evaluate_lease_escapes_with_fs(&changed, &dup_tasks, true);
        assert_eq!(ci_escapes.len(), 2);
        assert!(ci_escapes[0].contains("duplicate lease across O-W1 and O-W2"));
        assert_eq!(ci_escapes[1], "src/auth/login.rs");

        // On strict POSIX (`case_insensitive = false`), `src/auth` and `SRC/Auth` are disjoint
        let cs_escapes = evaluate_lease_escapes_with_fs(&changed, &dup_tasks, false);
        assert!(cs_escapes.is_empty());

        // Overlapping prefix vs child glob (`Secrets/**` vs `secrets/prod/**`)
        let overlap_tasks = vec![
            make_wave_task("O-W1", "in_progress", &["Secrets/**"]),
            make_wave_task("O-W2", "in_progress", &["secrets/prod/**"]),
        ];
        let secret_touch = vec!["secrets/prod/key.txt".to_string()];
        assert_eq!(
            evaluate_lease_escapes_with_fs(&secret_touch, &overlap_tasks, true),
            vec!["secrets/prod/key.txt".to_string()]
        );

        // Malformed lease glob fails closed instead of silently dropping
        let bad_glob_tasks = vec![make_wave_task("O-W1", "done", &["src/{unclosed"])];
        let bad_escapes = evaluate_lease_escapes_with_fs(&changed, &bad_glob_tasks, true);
        assert_eq!(bad_escapes.len(), 2);
        assert!(bad_escapes[0].contains("malformed lease glob in O-W1"));
        assert_eq!(bad_escapes[1], "src/auth/login.rs");
    }

    #[test]
    fn partition_units_and_shards_fold_governance_and_directory_casing() {
        let root = Path::new("/nonexistent-interlinked-orchestrate-test");
        let explicit = vec![
            "agents.md".to_string(),
            ".AGENTS/hooks.json".to_string(),
            "CLAUDE.md".to_string(),
            "claude.md".to_string(),
            "src/a.rs".to_string(),
            "SRC/a.rs".to_string(),
            "SRC/b.rs".to_string(),
            "crates/core/lib.rs".to_string(),
            "Crates/Core/mod.rs".to_string(),
        ];

        let ci_units = collect_partition_units_with_fs(root, &explicit, true);
        assert_eq!(
            ci_units,
            vec![
                "crates/core/lib.rs".to_string(),
                "Crates/Core/mod.rs".to_string(),
                "src/a.rs".to_string(),
                "SRC/b.rs".to_string(),
            ]
        );
        let ci_shards = partition_into_disjoint_shards_with_fs(&ci_units, 4, true);
        assert_eq!(ci_shards.len(), 2);
        assert_eq!(
            ci_shards[0],
            vec![
                "crates/core/lib.rs".to_string(),
                "Crates/Core/mod.rs".to_string(),
            ]
        );
        assert_eq!(
            ci_shards[1],
            vec!["src/a.rs".to_string(), "SRC/b.rs".to_string()]
        );

        let cs_units = collect_partition_units_with_fs(root, &explicit, false);
        assert!(cs_units.contains(&"agents.md".to_string()));
        assert!(cs_units.contains(&"claude.md".to_string()));
        assert!(cs_units.contains(&"SRC/a.rs".to_string()));
        let cs_shards = partition_into_disjoint_shards_with_fs(&ci_units, 4, false);
        assert_eq!(cs_shards.len(), 4);
    }

    #[test]
    fn strip_path_prefix_fs_handles_mixed_directory_casing() {
        let p = Path::new("Work/MyRepo/Src/Auth/login.rs");
        let base = Path::new("work/myrepo");
        assert_eq!(
            super::super::strip_path_prefix_fs(p, base, true),
            Some("Src/Auth/login.rs".to_string())
        );
        assert_eq!(super::super::strip_path_prefix_fs(p, base, false), None);
    }
}
