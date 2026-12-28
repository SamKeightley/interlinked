//! Modular Day-2 engineering workflow subcommands:
//! `run`, `guard`, `pr-check`, `fragment`, and `orchestrate`.

pub(crate) mod fragment;
pub(crate) mod guard;
pub(crate) mod orchestrate;
pub(crate) mod pr_check;
pub(crate) mod run;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use interlinked_core::json::JsonValue;

pub(crate) use fragment::{FragmentAction, run_fragment_cmd};
pub(crate) use guard::{GuardOptions, run_guard_cmd};
pub(crate) use orchestrate::{OrchestrateAction, run_orchestrate_cmd};
pub(crate) use pr_check::{PrCheckOptions, run_pr_check_cmd};
pub(crate) use run::{RunOptions, run_backpressure_cmd};

pub(crate) fn is_git_worktree(target: &Path) -> bool {
    run_git_ok(target, &["rev-parse", "--is-inside-work-tree"])
}

pub(crate) fn has_git_head(target: &Path) -> bool {
    run_git_ok(
        target,
        &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"],
    )
}

pub(crate) fn run_git_ok(target: &Path, args: &[&str]) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(target)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub(crate) fn run_git_stdout(target: &Path, args: &[&str]) -> Option<String> {
    run_git_stdout_bytes(target, args).map(|b| String::from_utf8_lossy(&b).into_owned())
}

pub(crate) fn run_git_stdout_bytes(target: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(target)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if out.status.success() {
        Some(out.stdout)
    } else {
        None
    }
}

pub(crate) fn split_nul_paths(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|&b| b == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| {
            String::from_utf8_lossy(slice)
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_string()
        })
        .filter(|s| !s.is_empty())
        .collect()
}

/// Collects all git-changed and untracked non-ignored repo-relative POSIX file paths
/// using NUL-delimited (`-z`) output so non-ASCII paths are never escaped by `core.quotePath`.
pub(crate) fn collect_git_changed_files(target: &Path, base: Option<&str>) -> Vec<String> {
    let base_ref = base.map(str::trim).filter(|s| !s.is_empty());
    if base_ref.is_none()
        && let Some(dirty) = interlinked_core::fs_walk::git_dirty_rel_paths(target)
    {
        return dirty;
    }

    let mut paths = BTreeSet::new();
    if let Some(base_ref) = base_ref {
        if let Some(out) = run_git_stdout_bytes(target, &["diff", "--name-only", "-z", base_ref]) {
            paths.extend(split_nul_paths(&out));
        }
    } else if has_git_head(target) {
        if let Some(out) = run_git_stdout_bytes(target, &["diff", "--name-only", "-z", "HEAD"]) {
            paths.extend(split_nul_paths(&out));
        }
        if let Some(out) = run_git_stdout_bytes(target, &["diff", "--cached", "--name-only", "-z"])
        {
            paths.extend(split_nul_paths(&out));
        }
    } else {
        if let Some(out) = run_git_stdout_bytes(target, &["diff", "--cached", "--name-only", "-z"])
        {
            paths.extend(split_nul_paths(&out));
        }
        if let Some(out) = run_git_stdout_bytes(target, &["diff", "--name-only", "-z"]) {
            paths.extend(split_nul_paths(&out));
        }
    }

    if let Some(untracked) = run_git_stdout_bytes(
        target,
        &["ls-files", "--others", "--exclude-standard", "-z"],
    ) {
        paths.extend(split_nul_paths(&untracked));
    }

    paths.into_iter().collect()
}

pub(crate) fn is_agents_governance_path(rel_posix: &str) -> bool {
    rel_posix == "AGENTS.md"
        || rel_posix.ends_with("/AGENTS.md")
        || rel_posix.starts_with(".agents/")
}

pub(crate) fn is_governance_companion_path(rel_posix: &str) -> bool {
    is_agents_governance_path(rel_posix)
        || matches!(
            rel_posix,
            "CLAUDE.md"
                | "GEMINI.md"
                | "CONVENTIONS.md"
                | ".clinerules"
                | ".windsurfrules"
                | ".roorules"
                | ".continuerules"
                | ".junie/guidelines.md"
                | ".github/copilot-instructions.md"
                | ".gitignore"
                | ".cursorignore"
                | ".mcp.json"
        )
        || rel_posix.starts_with("docs/")
        || rel_posix.starts_with(".claude/")
        || rel_posix.starts_with(".cursor/")
        || rel_posix.starts_with(".gemini/")
        || rel_posix.starts_with(".codex/")
        || rel_posix.starts_with(".windsurf/")
}

pub(crate) fn resolve_within_target(target: &Path, raw_rel: &str) -> Option<PathBuf> {
    let trimmed = raw_rel.trim();
    if trimmed.is_empty() {
        return None;
    }
    let rel_path = Path::new(trimmed);
    for comp in rel_path.components() {
        if matches!(comp, Component::ParentDir) {
            return None;
        }
    }
    if rel_path.is_absolute() {
        let base = target
            .canonicalize()
            .unwrap_or_else(|_| target.to_path_buf());
        let candidate = rel_path.canonicalize().ok()?;
        candidate.starts_with(&base).then_some(candidate)
    } else {
        interlinked_core::util::canonicalize_confined(target, rel_path).ok()
    }
}

pub(crate) fn emit_workflow_err(msg: &str, as_json: bool) -> i32 {
    if as_json {
        let mut m = BTreeMap::new();
        m.insert("ok".to_string(), JsonValue::Bool(false));
        m.insert("error".to_string(), JsonValue::Str(msg.to_string()));
        println!("{}", JsonValue::Object(m).to_pretty_string().trim_end());
    } else {
        eprintln!("error: {msg}");
    }
    1
}
