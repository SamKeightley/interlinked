//! `interlinked guard` — Staged, path, lease, migration, constitution, & AI-trailer guard gate.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use interlinked_core::json::JsonValue;
use interlinked_core::pattern::GlobMatcher;
use interlinked_core::secrets::{is_blocked_secret_filename, scan_secrets};
use interlinked_mcp::tasks::load_tasks;

use super::{
    has_git_head, is_agents_governance_path, is_git_worktree, is_governance_companion_path,
    resolve_within_target, run_git_stdout, run_git_stdout_bytes, split_nul_paths,
};

#[derive(Debug, Clone, Default)]
pub(crate) struct GuardOptions {
    pub(crate) staged: bool,
    pub(crate) commit_msg: Option<String>,
    pub(crate) scan_paths: Vec<String>,
    pub(crate) allow_ai_trailers: bool,
    pub(crate) allow_main: bool,
    pub(crate) allow_constitution_edit: bool,
    pub(crate) allow_migration_edit: bool,
    pub(crate) owner: Option<String>,
    pub(crate) as_json: bool,
}

#[derive(Debug, Clone)]
struct GuardViolation {
    kind: String,
    file: String,
    line: Option<usize>,
    message: String,
}

impl GuardViolation {
    fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("kind".to_string(), JsonValue::Str(self.kind.clone()));
        m.insert("file".to_string(), JsonValue::Str(self.file.clone()));
        if let Some(ln) = self.line {
            m.insert(
                "line".to_string(),
                JsonValue::Int(i64::try_from(ln).unwrap_or(0)),
            );
        }
        m.insert("message".to_string(), JsonValue::Str(self.message.clone()));
        JsonValue::Object(m)
    }
}

pub(crate) fn run_guard_cmd(target: &Path, opts: &GuardOptions) -> i32 {
    let mut violations = Vec::new();
    let mut scanned_files = 0usize;
    let mut touched_paths = BTreeSet::new();

    let check_staged = opts.staged || (opts.commit_msg.is_none() && opts.scan_paths.is_empty());

    if let Some(msg_path_raw) = &opts.commit_msg {
        let msg_path = resolve_commit_msg_path(target, msg_path_raw);
        check_commit_message(&msg_path, opts.allow_ai_trailers, &mut violations);
    }

    if check_staged && is_git_worktree(target) {
        scanned_files += check_staged_changes(target, opts, &mut touched_paths, &mut violations);
    }

    if !opts.scan_paths.is_empty() {
        scanned_files += check_scan_paths(
            target,
            &opts.scan_paths,
            &mut touched_paths,
            &mut violations,
        );
    }

    if let Some(owner) = opts
        .owner
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        check_owner_leases(target, owner, &touched_paths, &mut violations);
    }

    emit_guard_report(target, scanned_files, &violations, opts.as_json)
}

fn resolve_commit_msg_path(target: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() || p.is_file() {
        p.to_path_buf()
    } else {
        target.join(p)
    }
}

fn emit_guard_report(
    target: &Path,
    scanned_files: usize,
    violations: &[GuardViolation],
    as_json: bool,
) -> i32 {
    let ok = violations.is_empty();
    if as_json {
        let mut root = BTreeMap::new();
        root.insert("ok".to_string(), JsonValue::Bool(ok));
        root.insert(
            "target".to_string(),
            JsonValue::Str(target.to_string_lossy().replace('\\', "/")),
        );
        root.insert(
            "scannedFiles".to_string(),
            JsonValue::Int(i64::try_from(scanned_files).unwrap_or(0)),
        );
        root.insert(
            "violations".to_string(),
            JsonValue::Array(violations.iter().map(GuardViolation::to_json).collect()),
        );
        println!("{}", JsonValue::Object(root).to_pretty_string().trim_end());
    } else {
        for v in violations {
            println!("[GUARD:{}] {}", v.kind, v.message);
        }
        println!(
            "interlinked guard {} (scanned={scanned_files}, violations={})",
            if ok { "PASS" } else { "FAIL" },
            violations.len()
        );
    }
    if ok { 0 } else { 1 }
}

fn check_commit_message(
    msg_path: &Path,
    allow_ai_trailers: bool,
    violations: &mut Vec<GuardViolation>,
) {
    let file_label = msg_path.to_string_lossy().replace('\\', "/");
    let Ok(raw) = fs::read_to_string(msg_path) else {
        violations.push(GuardViolation {
            kind: "commit-msg-missing".to_string(),
            file: file_label.clone(),
            line: None,
            message: format!("Commit message file not found: {file_label}"),
        });
        return;
    };

    let active_lines: Vec<(usize, &str)> = raw
        .lines()
        .enumerate()
        .filter(|(_, ln)| !ln.trim_start().starts_with('#'))
        .collect();
    let cleaned = active_lines
        .iter()
        .map(|(_, ln)| *ln)
        .collect::<Vec<_>>()
        .join("\n");
    if cleaned.trim().is_empty() {
        violations.push(GuardViolation {
            kind: "empty-commit-msg".to_string(),
            file: file_label.clone(),
            line: None,
            message: "Commit message is empty.".to_string(),
        });
    }

    if !allow_ai_trailers {
        for &(idx, ln) in &active_lines {
            if is_forbidden_ai_trailer(ln) {
                violations.push(GuardViolation {
                    kind: "ai-attribution-trailer".to_string(),
                    file: file_label.clone(),
                    line: Some(idx + 1),
                    message: format!(
                        "Forbidden AI attribution trailer on line {} (override with --allow-ai-trailers).",
                        idx + 1
                    ),
                });
            }
        }
    }

    for hit in scan_secrets(&cleaned) {
        violations.push(GuardViolation {
            kind: format!("secret:{}", hit.kind),
            file: file_label.clone(),
            line: Some(hit.line),
            message: format!("Hardcoded secret ({}) detected in commit message", hit.kind),
        });
    }
}

fn is_forbidden_ai_trailer(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.contains("Generated with Claude Code") || trimmed.contains("🤖 Generated with") {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("generated with claude")
        || lower.contains("generated by claude")
        || lower.contains("generated with chatgpt")
        || lower.contains("generated with copilot")
        || lower.contains("generated with cursor")
    {
        return true;
    }
    let is_trailer = lower.starts_with("co-authored-by:")
        || lower.starts_with("authored-by:")
        || lower.starts_with("signed-off-by:");
    is_trailer
        && [
            "anthropic",
            "claude",
            "openai",
            "chatgpt",
            "gemini",
            "cursor",
            "copilot",
            "antigravity",
            "devin",
            "aider",
            "noreply@",
        ]
        .iter()
        .any(|kw| lower.contains(kw))
}

fn blocked_path_reason(rel_posix: &str) -> Option<String> {
    let rel = rel_posix.trim_start_matches("./").replace('\\', "/");
    if rel == ".agents/handoff.md" || rel == ".agents/.receipt.json" {
        return Some(format!("ephemeral file '{rel}' must remain gitignored"));
    }
    if is_blocked_secret_filename(&rel) {
        return Some(format!("sensitive secret or key file '{rel}'"));
    }
    None
}

fn check_staged_changes(
    target: &Path,
    opts: &GuardOptions,
    touched_paths: &mut BTreeSet<String>,
    violations: &mut Vec<GuardViolation>,
) -> usize {
    // [F-08] Always pass `-z` and split on NUL so `core.quotePath` never quotes or skips paths.
    let status_entries = collect_staged_name_status_nul(target);
    for (_, path) in &status_entries {
        touched_paths.insert(path.clone());
    }

    if !status_entries.is_empty() {
        if !opts.allow_main {
            check_protected_main_branch(target, violations);
        }
        if !opts.allow_constitution_edit {
            check_mixed_constitution_staged(&status_entries, violations);
        }
        if !opts.allow_migration_edit {
            check_modified_committed_migrations(&status_entries, violations);
        }
    }

    let Some(acmr_bytes) = run_git_stdout_bytes(
        target,
        &[
            "diff",
            "--cached",
            "--name-only",
            "-z",
            "--diff-filter=ACMR",
        ],
    ) else {
        return 0;
    };
    let acmr_paths = split_nul_paths(&acmr_bytes);
    let mut scanned = 0usize;

    for rel in acmr_paths {
        touched_paths.insert(rel.clone());
        scanned += 1;
        if let Some(reason) = blocked_path_reason(&rel) {
            violations.push(GuardViolation {
                kind: "blocked-path".to_string(),
                file: rel.clone(),
                line: None,
                message: format!("Blocked staged file: {reason}"),
            });
        }
        let blob_opt = run_git_stdout_bytes(target, &["show", &format!(":{rel}")])
            .or_else(|| fs::read(target.join(&rel)).ok());
        if let Some(bytes) = blob_opt
            && !bytes.iter().take(8192).any(|&b| b == 0)
        {
            let text = String::from_utf8_lossy(&bytes);
            for hit in scan_secrets(&text) {
                violations.push(GuardViolation {
                    kind: format!("secret:{}", hit.kind),
                    file: rel.clone(),
                    line: Some(hit.line),
                    message: format!(
                        "Hardcoded secret ({}) in staged {rel}:{}",
                        hit.kind, hit.line
                    ),
                });
            }
        }
    }
    scanned
}

fn collect_staged_name_status_nul(target: &Path) -> Vec<(String, String)> {
    let Some(bytes) = run_git_stdout_bytes(target, &["diff", "--cached", "--name-status", "-z"])
    else {
        return Vec::new();
    };
    let fields: Vec<String> = bytes
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();

    let mut out = Vec::new();
    let mut i = 0usize;
    while i < fields.len() {
        let status = fields[i].clone();
        if (status.starts_with('R') || status.starts_with('C')) && i + 2 < fields.len() {
            let old_p = fields[i + 1].replace('\\', "/");
            let new_p = fields[i + 2].replace('\\', "/");
            out.push((status.clone(), old_p));
            out.push((status, new_p));
            i += 3;
        } else if i + 1 < fields.len() {
            let p = fields[i + 1].replace('\\', "/");
            out.push((status, p));
            i += 2;
        } else {
            break;
        }
    }
    out
}

fn check_protected_main_branch(target: &Path, violations: &mut Vec<GuardViolation>) {
    if !has_git_head(target) {
        return;
    }
    let Some(branch_raw) = run_git_stdout(target, &["symbolic-ref", "--quiet", "--short", "HEAD"])
    else {
        return;
    };
    let branch = branch_raw.trim();
    if matches!(branch, "main" | "master") {
        violations.push(GuardViolation {
            kind: "protected-branch".to_string(),
            file: branch.to_string(),
            line: None,
            message: format!(
                "Direct staged commit on protected branch '{branch}' is blocked (switch to a feature branch or pass --allow-main)."
            ),
        });
    }
}

fn check_mixed_constitution_staged(
    entries: &[(String, String)],
    violations: &mut Vec<GuardViolation>,
) {
    let gov: Vec<&str> = entries
        .iter()
        .map(|(_, p)| p.as_str())
        .filter(|p| is_agents_governance_path(p))
        .collect();
    let has_app = entries
        .iter()
        .any(|(_, p)| !is_governance_companion_path(p));

    if let Some(&first_gov) = gov.first()
        && has_app
    {
        violations.push(GuardViolation {
            kind: "mixed-constitution-edit".to_string(),
            file: first_gov.to_string(),
            line: None,
            message: format!(
                "Staged commit mixes constitution edits ({}) with application code (split commits or pass --allow-constitution-edit).",
                gov.join(", ")
            ),
        });
    }
}

fn check_modified_committed_migrations(
    entries: &[(String, String)],
    violations: &mut Vec<GuardViolation>,
) {
    let mut seen = BTreeSet::new();
    for (status, path) in entries {
        let is_mutated_existing =
            status.starts_with('M') || status.starts_with('D') || status.starts_with('R');
        if is_mutated_existing && is_sql_migration_path(path) && seen.insert(path.clone()) {
            violations.push(GuardViolation {
                kind: "immutable-migration-edit".to_string(),
                file: path.clone(),
                line: None,
                message: format!(
                    "Staged edit/deletion of committed SQL migration '{path}' is blocked (create a forward migration or pass --allow-migration-edit)."
                ),
            });
        }
    }
}

fn is_sql_migration_path(rel_posix: &str) -> bool {
    let lower = rel_posix.to_ascii_lowercase();
    lower.ends_with(".sql") && lower.split('/').any(|seg| seg.contains("migration"))
}

fn check_scan_paths(
    target: &Path,
    scan_paths: &[String],
    touched_paths: &mut BTreeSet<String>,
    violations: &mut Vec<GuardViolation>,
) -> usize {
    let mut files_to_scan = Vec::new();
    for raw in scan_paths {
        let Some(confined) = resolve_within_target(target, raw) else {
            violations.push(GuardViolation {
                kind: "path-outside-target".to_string(),
                file: raw.clone(),
                line: None,
                message: format!("Scan path escapes target directory: {raw}"),
            });
            continue;
        };
        if confined.is_dir() {
            collect_files_for_guard(&confined, &mut files_to_scan);
        } else if confined.is_file() {
            files_to_scan.push(confined);
        }
    }

    let canon_target = target
        .canonicalize()
        .unwrap_or_else(|_| target.to_path_buf());
    let mut scanned = 0usize;
    for path in files_to_scan {
        scanned += 1;
        let canon_p = path.canonicalize().unwrap_or_else(|_| path.clone());
        let rel = canon_p
            .strip_prefix(&canon_target)
            .or_else(|_| path.strip_prefix(target))
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        touched_paths.insert(rel.clone());

        if let Some(reason) = blocked_path_reason(&rel) {
            violations.push(GuardViolation {
                kind: "blocked-path".to_string(),
                file: rel.clone(),
                line: None,
                message: format!("Blocked file: {reason}"),
            });
        }
        if let Ok(bytes) = fs::read(&path)
            && !bytes.iter().take(8192).any(|&b| b == 0)
        {
            let text = String::from_utf8_lossy(&bytes);
            for hit in scan_secrets(&text) {
                violations.push(GuardViolation {
                    kind: format!("secret:{}", hit.kind),
                    file: rel.clone(),
                    line: Some(hit.line),
                    message: format!("Hardcoded secret ({}) in {rel}:{}", hit.kind, hit.line),
                });
            }
        }
    }
    scanned
}

fn check_owner_leases(
    target: &Path,
    owner: &str,
    touched_paths: &BTreeSet<String>,
    violations: &mut Vec<GuardViolation>,
) {
    if touched_paths.is_empty() {
        return;
    }
    let Ok(tasks) = load_tasks(target) else {
        return;
    };
    let mut own_matchers = Vec::new();
    let mut peer_leases: Vec<(String, String, Vec<GlobMatcher>)> = Vec::new();

    for t in tasks {
        if t.status != "in_progress" || t.stale_lease || t.files.is_empty() {
            continue;
        }
        let compiled: Vec<GlobMatcher> = t
            .files
            .iter()
            .filter_map(|pat| GlobMatcher::compile(pat).ok())
            .collect();
        if compiled.is_empty() {
            continue;
        }
        if t.owner.as_deref() == Some(owner) {
            own_matchers.extend(compiled);
        } else {
            let peer_name = t.owner.unwrap_or_else(|| "other".to_string());
            peer_leases.push((t.id, peer_name, compiled));
        }
    }

    for rel in touched_paths {
        if matches!(
            rel.as_str(),
            ".agents/tasks.json" | ".agents/.receipt.json" | ".agents/handoff.md"
        ) || rel.starts_with("docs/fragments/")
        {
            continue;
        }
        for (tid, peer_owner, matchers) in &peer_leases {
            if matchers.iter().any(|m| m.is_match(rel)) {
                violations.push(GuardViolation {
                    kind: "lease-conflict".to_string(),
                    file: rel.clone(),
                    line: None,
                    message: format!(
                        "File '{rel}' conflicts with active task lease '{tid}' owned by '{peer_owner}'."
                    ),
                });
            }
        }
        if !own_matchers.is_empty() && !own_matchers.iter().any(|m| m.is_match(rel)) {
            violations.push(GuardViolation {
                kind: "lease-escape".to_string(),
                file: rel.clone(),
                line: None,
                message: format!(
                    "File '{rel}' is outside active file-lease globs for owner '{owner}'."
                ),
            });
        }
    }
}

fn collect_files_for_guard(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if p.is_dir() {
            if matches!(name.as_str(), ".git" | "target" | "node_modules" | ".venv") {
                continue;
            }
            collect_files_for_guard(&p, out);
        } else if p.is_file() {
            out.push(p);
        }
    }
}
