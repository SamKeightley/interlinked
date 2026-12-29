//! `interlinked guard` — Staged, path, lease, migration, constitution, & AI-trailer guard gate.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use interlinked_core::json::JsonValue;
use interlinked_core::pattern::{GlobMatcher, HOST_FS_CASE_INSENSITIVE};
use interlinked_core::secrets::{is_blocked_secret_filename, scan_secrets};
use interlinked_mcp::tasks::{TaskItem, load_tasks};

use super::{
    has_git_head, is_agents_governance_path, is_git_worktree, is_governance_companion_path,
    is_orchestration_coordination_path_with_fs, normalize_rel_lease_key, resolve_within_target,
    run_git_stdout, run_git_stdout_bytes, split_nul_paths, strip_path_prefix_fs,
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
    blocked_path_reason_with_fs(rel_posix, HOST_FS_CASE_INSENSITIVE)
}

fn blocked_path_reason_with_fs(rel_posix: &str, case_insensitive: bool) -> Option<String> {
    let clean = rel_posix.replace('\\', "/");
    let rel = clean.trim_start_matches("./");
    let key = normalize_rel_lease_key(rel_posix, case_insensitive);
    if matches!(
        key.as_str(),
        ".agents/handoff.md" | ".agents/.receipt.json" | ".agents/.receipt.lock"
    ) {
        return Some(format!("ephemeral file '{rel}' must remain gitignored"));
    }
    if is_blocked_secret_filename(rel) {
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
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
            continue;
        }
        let canon_p = match path.canonicalize() {
            Ok(p) => p,
            Err(_) => continue,
        };
        let Some(rel) = strip_path_prefix_fs(&canon_p, &canon_target, HOST_FS_CASE_INSENSITIVE)
        else {
            let escaped = path.to_string_lossy().replace('\\', "/");
            violations.push(GuardViolation {
                kind: "path-outside-target".to_string(),
                file: escaped.clone(),
                line: None,
                message: format!("Resolved scan file escapes target directory: {escaped}"),
            });
            continue;
        };
        scanned += 1;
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

struct CompiledOwnerLeases {
    has_own_lease: bool,
    own_matchers: Vec<GlobMatcher>,
    peer_leases: Vec<(String, String, Vec<GlobMatcher>)>,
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
    check_owner_leases_with_fs(
        owner,
        touched_paths,
        &tasks,
        HOST_FS_CASE_INSENSITIVE,
        violations,
    );
}

fn check_owner_leases_with_fs(
    owner: &str,
    touched_paths: &BTreeSet<String>,
    tasks: &[TaskItem],
    case_insensitive: bool,
    violations: &mut Vec<GuardViolation>,
) {
    if touched_paths.is_empty() {
        return;
    }
    let leases = compile_active_owner_leases(owner, tasks, case_insensitive, violations);

    for rel in touched_paths {
        if is_orchestration_coordination_path_with_fs(rel, case_insensitive) {
            continue;
        }
        for (tid, peer_owner, matchers) in &leases.peer_leases {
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
        if leases.has_own_lease && !leases.own_matchers.iter().any(|m| m.is_match(rel)) {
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

fn compile_active_owner_leases(
    owner: &str,
    tasks: &[TaskItem],
    case_insensitive: bool,
    violations: &mut Vec<GuardViolation>,
) -> CompiledOwnerLeases {
    let mut has_own_lease = false;
    let mut own_matchers = Vec::new();
    let mut peer_leases = Vec::new();

    for t in tasks {
        if t.status != "in_progress" || t.stale_lease || t.files.is_empty() {
            continue;
        }
        let compiled = compile_guard_lease_globs(&t.id, &t.files, case_insensitive, violations);
        if t.owner.as_deref() == Some(owner) {
            has_own_lease = true;
            own_matchers.extend(compiled);
        } else if !compiled.is_empty() {
            let peer_name = t.owner.clone().unwrap_or_else(|| "other".to_string());
            peer_leases.push((t.id.clone(), peer_name, compiled));
        }
    }

    CompiledOwnerLeases {
        has_own_lease,
        own_matchers,
        peer_leases,
    }
}

fn compile_guard_lease_globs(
    tid: &str,
    files: &[String],
    case_insensitive: bool,
    violations: &mut Vec<GuardViolation>,
) -> Vec<GlobMatcher> {
    let mut compiled = Vec::with_capacity(files.len());
    for pat in files {
        match GlobMatcher::compile_for_fs(pat, case_insensitive) {
            Ok(m) => compiled.push(m),
            Err(err) => violations.push(GuardViolation {
                kind: "malformed-lease-glob".to_string(),
                file: pat.clone(),
                line: None,
                message: format!("Active task lease '{tid}' has malformed glob '{pat}': {err}"),
            }),
        }
    }
    compiled
}

fn collect_files_for_guard(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if ft.is_dir() {
            if matches!(name.as_str(), ".git" | "target" | "node_modules" | ".venv") {
                continue;
            }
            collect_files_for_guard(&p, out);
        } else if ft.is_file() {
            out.push(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn active_task(id: &str, owner: &str, files: &[&str]) -> TaskItem {
        TaskItem {
            id: id.to_string(),
            title: format!("Task {id}"),
            status: "in_progress".to_string(),
            owner: Some(owner.to_string()),
            owner_pid: None,
            files: files.iter().map(|s| (*s).to_string()).collect(),
            depends_on: Vec::new(),
            evidence: None,
            stale_lease: false,
        }
    }

    #[test]
    fn check_owner_leases_prevents_case_aliasing_bypass_and_fails_closed() {
        let tasks = vec![
            active_task("O-W1", "worker-1", &["src/auth/**", "secrets/**"]),
            active_task("O-W2", "worker-2", &["crates/cli/**"]),
        ];

        let mut touched = BTreeSet::new();
        touched.insert("SRC/auth/login.rs".to_string());
        touched.insert("Secrets/prod.cfg".to_string());
        touched.insert(".AGENTS/.tasks.lock".to_string());

        let mut ci_violations = Vec::new();
        check_owner_leases_with_fs("worker-2", &touched, &tasks, true, &mut ci_violations);
        let kinds: Vec<&str> = ci_violations.iter().map(|v| v.kind.as_str()).collect();
        assert_eq!(
            kinds,
            vec![
                "lease-conflict",
                "lease-escape",
                "lease-conflict",
                "lease-escape",
            ]
        );

        // Strict POSIX (`case_insensitive = false`): no peer conflict with `src/auth/**`
        let mut cs_violations = Vec::new();
        check_owner_leases_with_fs("worker-2", &touched, &tasks, false, &mut cs_violations);
        assert!(cs_violations.iter().all(|v| v.kind == "lease-escape"));

        // Owner touching mixed-case path within own lease succeeds on case-insensitive FS
        let mut own_touched = BTreeSet::new();
        own_touched.insert("Src/Auth/login.rs".to_string());
        let mut own_violations = Vec::new();
        check_owner_leases_with_fs("worker-1", &own_touched, &tasks, true, &mut own_violations);
        assert!(own_violations.is_empty());

        // Malformed lease glob fails closed
        let bad_tasks = vec![active_task("O-W1", "worker-1", &["src/{bad"])];
        check_owner_leases_with_fs(
            "worker-1",
            &own_touched,
            &bad_tasks,
            true,
            &mut own_violations,
        );
        assert_eq!(own_violations[0].kind, "malformed-lease-glob");
        assert_eq!(own_violations[1].kind, "lease-escape");
    }

    #[test]
    fn blocked_path_reason_folds_ephemeral_agent_files_by_fs_mode() {
        let ci_handoff = blocked_path_reason_with_fs(".AGENTS/Handoff.md", true);
        let ci_lock = blocked_path_reason_with_fs(".AGENTS/.receipt.lock", true);
        let cs_handoff = blocked_path_reason_with_fs(".AGENTS/Handoff.md", false);
        let cs_lock = blocked_path_reason_with_fs(".agents/.receipt.lock", false);
        assert!(ci_handoff.is_some());
        assert!(ci_lock.is_some());
        assert!(cs_handoff.is_none());
        assert!(cs_lock.is_some());
    }

    #[test]
    fn check_scan_paths_rejects_escaping_paths_fail_closed() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let root = std::env::temp_dir().join(format!(
            "interlinked_guard_confine_{}_{nanos}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(root.join("sub"));
        let _ = fs::write(root.join("sub/ok.txt"), "clean content\n");

        let mut touched = BTreeSet::new();
        let mut violations = Vec::new();
        let scanned = check_scan_paths(
            &root,
            &["sub/ok.txt".to_string(), "../outside.txt".to_string()],
            &mut touched,
            &mut violations,
        );
        let _ = fs::remove_dir_all(&root);

        assert_eq!(scanned, 1);
        assert!(touched.contains("sub/ok.txt"));
        assert_eq!(violations.len(), 1);
        assert_eq!(violations[0].kind, "path-outside-target");
    }
}
