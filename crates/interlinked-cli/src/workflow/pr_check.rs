//! `interlinked pr-check` — Non-lockfile LOC & governance scope-isolation gate.

use std::collections::BTreeMap;
use std::path::Path;

use interlinked_core::json::JsonValue;

use super::{
    has_git_head, is_agents_governance_path, is_git_worktree, is_governance_companion_path,
    run_git_ok, run_git_stdout,
};

pub(crate) struct PrCheckOptions {
    pub(crate) base: Option<String>,
    pub(crate) max_loc: usize,
    pub(crate) strict: bool,
    pub(crate) as_json: bool,
}

struct DiffLocSummary {
    insertions: usize,
    deletions: usize,
    logic_loc: usize,
    total_loc: usize,
    lockfiles_excluded: Vec<String>,
    changed_files: Vec<String>,
}

pub(crate) fn run_pr_check_cmd(target: &Path, opts: &PrCheckOptions) -> i32 {
    let max_loc = opts.max_loc.max(1);
    if !is_git_worktree(target) {
        return emit_pr_blocked(
            target,
            opts.base.as_deref(),
            max_loc,
            &format!("Not a git repository: {}", target.display()),
            opts.as_json,
        );
    }

    let eff_base = match resolve_git_base(target, opts.base.as_deref()) {
        Ok(b) => b,
        Err(msg) => {
            return emit_pr_blocked(target, opts.base.as_deref(), max_loc, &msg, opts.as_json);
        }
    };

    let stats = collect_diff_numstats(target, eff_base.as_deref());
    let summary = summarize_loc(&stats);
    let scope_warnings = build_scope_warnings(&summary.changed_files, summary.logic_loc, max_loc);

    let status = if scope_warnings.is_empty() {
        "Ready-For-Draft-PR"
    } else {
        "Needs-Split"
    };
    let ok = !opts.strict || status == "Ready-For-Draft-PR";

    emit_pr_report(
        target,
        eff_base.as_deref(),
        status,
        ok,
        max_loc,
        summary,
        scope_warnings,
        opts.as_json,
    )
}

fn collect_diff_numstats(
    target: &Path,
    eff_base: Option<&str>,
) -> BTreeMap<String, (usize, usize)> {
    let mut file_stats = BTreeMap::new();
    if let Some(base_ref) = eff_base {
        merge_numstat_output(
            &mut file_stats,
            run_git_stdout(target, &["diff", "--numstat", base_ref]).as_deref(),
        );
    } else {
        merge_numstat_output(
            &mut file_stats,
            run_git_stdout(target, &["diff", "--cached", "--numstat"]).as_deref(),
        );
        merge_numstat_output(
            &mut file_stats,
            run_git_stdout(target, &["diff", "--numstat"]).as_deref(),
        );
    }
    file_stats
}

fn summarize_loc(file_stats: &BTreeMap<String, (usize, usize)>) -> DiffLocSummary {
    let mut insertions = 0usize;
    let mut deletions = 0usize;
    let mut total_loc = 0usize;
    let mut lockfiles_excluded = Vec::new();
    let mut changed_files = Vec::new();

    for (rel, &(adds, dels)) in file_stats {
        changed_files.push(rel.clone());
        total_loc += adds + dels;
        if is_lockfile_path(rel) {
            lockfiles_excluded.push(rel.clone());
            continue;
        }
        insertions += adds;
        deletions += dels;
    }

    DiffLocSummary {
        insertions,
        deletions,
        logic_loc: insertions + deletions,
        total_loc,
        lockfiles_excluded,
        changed_files,
    }
}

fn build_scope_warnings(
    changed_files: &[String],
    logic_loc: usize,
    max_loc: usize,
) -> Vec<JsonValue> {
    let mut warnings = Vec::new();

    let gov_edits: Vec<String> = changed_files
        .iter()
        .filter(|f| is_agents_governance_path(f))
        .cloned()
        .collect();
    let app_edits: Vec<String> = changed_files
        .iter()
        .filter(|f| !is_governance_companion_path(f))
        .cloned()
        .collect();
    if !gov_edits.is_empty() && !app_edits.is_empty() {
        warnings.push(make_scope_warning(
            "mixed-governance-edit",
            &gov_edits,
            format!(
                "AGENTS.md/.agents/ edits ({}) mixed with application source changes ({}); split into dedicated PRs.",
                gov_edits.join(", "),
                app_edits.first().map(String::as_str).unwrap_or("")
            ),
        ));
    }

    let ci_edits: Vec<String> = changed_files
        .iter()
        .filter(|f| f.starts_with(".github/workflows/"))
        .cloned()
        .collect();
    let non_ci_edits: Vec<String> = changed_files
        .iter()
        .filter(|f| !f.starts_with(".github/"))
        .cloned()
        .collect();
    if !ci_edits.is_empty() && !non_ci_edits.is_empty() {
        warnings.push(make_scope_warning(
            "mixed-ci-workflow",
            &ci_edits,
            format!(
                "CI workflow edits ({}) mixed with non-CI source changes.",
                ci_edits.join(", ")
            ),
        ));
    }

    if logic_loc > max_loc {
        let preview: Vec<String> = changed_files.iter().take(5).cloned().collect();
        warnings.push(make_scope_warning(
            "oversized-pr",
            &preview,
            format!("Non-lockfile LOC changed ({logic_loc}) exceeds --max-loc {max_loc}."),
        ));
    }

    warnings
}

fn make_scope_warning(kind: &str, files: &[String], message: String) -> JsonValue {
    let mut w = BTreeMap::new();
    w.insert("kind".to_string(), JsonValue::Str(kind.to_string()));
    w.insert(
        "files".to_string(),
        JsonValue::Array(files.iter().cloned().map(JsonValue::Str).collect()),
    );
    w.insert("message".to_string(), JsonValue::Str(message));
    JsonValue::Object(w)
}

#[allow(clippy::too_many_arguments)]
fn emit_pr_report(
    target: &Path,
    eff_base: Option<&str>,
    status: &str,
    ok: bool,
    max_loc: usize,
    summary: DiffLocSummary,
    scope_warnings: Vec<JsonValue>,
    as_json: bool,
) -> i32 {
    if as_json {
        let mut root = BTreeMap::new();
        root.insert("ok".to_string(), JsonValue::Bool(ok));
        root.insert(
            "target".to_string(),
            JsonValue::Str(target.to_string_lossy().replace('\\', "/")),
        );
        root.insert(
            "base".to_string(),
            eff_base.map_or(JsonValue::Null, |b| JsonValue::Str(b.to_string())),
        );
        root.insert("status".to_string(), JsonValue::Str(status.to_string()));
        root.insert(
            "maxLoc".to_string(),
            JsonValue::Int(i64::try_from(max_loc).unwrap_or(400)),
        );
        root.insert(
            "filesChanged".to_string(),
            JsonValue::Int(i64::try_from(summary.changed_files.len()).unwrap_or(0)),
        );
        root.insert(
            "insertions".to_string(),
            JsonValue::Int(i64::try_from(summary.insertions).unwrap_or(0)),
        );
        root.insert(
            "deletions".to_string(),
            JsonValue::Int(i64::try_from(summary.deletions).unwrap_or(0)),
        );
        root.insert(
            "logicLocChanged".to_string(),
            JsonValue::Int(i64::try_from(summary.logic_loc).unwrap_or(0)),
        );
        root.insert(
            "totalLocChanged".to_string(),
            JsonValue::Int(i64::try_from(summary.total_loc).unwrap_or(0)),
        );
        root.insert(
            "lockfilesExcluded".to_string(),
            JsonValue::Array(
                summary
                    .lockfiles_excluded
                    .into_iter()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        root.insert(
            "changedFiles".to_string(),
            JsonValue::Array(
                summary
                    .changed_files
                    .into_iter()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        root.insert(
            "scopeWarnings".to_string(),
            JsonValue::Array(scope_warnings),
        );
        println!("{}", JsonValue::Object(root).to_pretty_string().trim_end());
    } else {
        println!(
            "interlinked pr-check: status={status} | base={} | files={} | logicLOC={}/{max_loc} (+{}/-{})",
            eff_base.unwrap_or("unborn"),
            summary.changed_files.len(),
            summary.logic_loc,
            summary.insertions,
            summary.deletions
        );
        for sw in &scope_warnings {
            if let Some(msg) = sw.get("message").and_then(JsonValue::as_str) {
                println!("  [SCOPE] {msg}");
            }
        }
    }
    if ok { 0 } else { 1 }
}

fn emit_pr_blocked(
    target: &Path,
    base: Option<&str>,
    max_loc: usize,
    error: &str,
    as_json: bool,
) -> i32 {
    if as_json {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(false));
        m.insert(
            "target".to_string(),
            JsonValue::Str(target.to_string_lossy().replace('\\', "/")),
        );
        m.insert(
            "base".to_string(),
            base.map_or(JsonValue::Null, |b| JsonValue::Str(b.to_string())),
        );
        m.insert("status".to_string(), JsonValue::Str("Blocked".to_string()));
        m.insert(
            "maxLoc".to_string(),
            JsonValue::Int(i64::try_from(max_loc).unwrap_or(400)),
        );
        m.insert("error".to_string(), JsonValue::Str(error.to_string()));
        println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
    } else {
        eprintln!("interlinked pr-check: status=Blocked | {error}");
    }
    1
}

fn resolve_git_base(target: &Path, explicit: Option<&str>) -> Result<Option<String>, String> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        let probe = raw
            .split("..")
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("HEAD");
        if run_git_ok(
            target,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("{probe}^{{commit}}"),
            ],
        ) {
            return Ok(Some(raw.to_string()));
        }
        return Err(format!("Unknown or invalid git base ref: '{raw}'"));
    }
    if has_git_head(target) {
        return Ok(Some("HEAD".to_string()));
    }
    Ok(None)
}

fn merge_numstat_output(stats: &mut BTreeMap<String, (usize, usize)>, stdout: Option<&str>) {
    let Some(text) = stdout else {
        return;
    };
    for line in text.lines() {
        let mut parts = line.splitn(3, '\t');
        let (Some(add_s), Some(del_s), Some(path_s)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let adds = add_s.parse::<usize>().unwrap_or(0);
        let dels = del_s.parse::<usize>().unwrap_or(0);
        let clean_path = normalize_numstat_path(path_s);
        if !clean_path.is_empty() {
            let entry = stats.entry(clean_path).or_insert((0, 0));
            entry.0 += adds;
            entry.1 += dels;
        }
    }
}

fn normalize_numstat_path(raw: &str) -> String {
    let p = raw.trim().replace('\\', "/");
    if let Some((_, right)) = p.split_once(" => ") {
        return right.trim_matches(|c| c == '{' || c == '}').to_string();
    }
    p
}

fn is_lockfile_path(rel_posix: &str) -> bool {
    let base = Path::new(rel_posix)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(rel_posix)
        .to_ascii_lowercase();
    base.ends_with(".lock")
        || rel_posix == ".agents/interlinked.lock.json"
        || matches!(
            base.as_str(),
            "cargo.lock"
                | "package-lock.json"
                | "pnpm-lock.yaml"
                | "yarn.lock"
                | "bun.lock"
                | "bun.lockb"
                | "poetry.lock"
                | "uv.lock"
                | "go.sum"
        )
}
