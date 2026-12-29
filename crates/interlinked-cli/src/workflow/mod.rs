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
use interlinked_core::pattern::{HOST_FS_CASE_INSENSITIVE, fold_fs_case};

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

pub(crate) fn normalize_rel_lease_key(raw: &str, case_insensitive: bool) -> String {
    let slash_norm = raw.trim().replace('\\', "/");
    let collapsed = if slash_norm.contains("//") {
        slash_norm
            .split('/')
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("/")
    } else {
        slash_norm
    };
    let stripped = collapsed.trim_start_matches("./").trim_matches('/');
    fold_fs_case(stripped, case_insensitive)
}

pub(crate) fn is_agents_governance_path(rel_posix: &str) -> bool {
    is_agents_governance_path_with_fs(rel_posix, HOST_FS_CASE_INSENSITIVE)
}

pub(crate) fn is_agents_governance_path_with_fs(rel_posix: &str, case_insensitive: bool) -> bool {
    let key = normalize_rel_lease_key(rel_posix, case_insensitive);
    let (target_agents, suffix_agents) = if case_insensitive {
        ("agents.md", "/agents.md")
    } else {
        ("AGENTS.md", "/AGENTS.md")
    };
    key == target_agents
        || key.ends_with(suffix_agents)
        || key.starts_with(".agents/")
        || key == ".agents"
}

pub(crate) fn is_governance_companion_path(rel_posix: &str) -> bool {
    is_governance_companion_path_with_fs(rel_posix, HOST_FS_CASE_INSENSITIVE)
}

pub(crate) fn is_governance_companion_path_with_fs(
    rel_posix: &str,
    case_insensitive: bool,
) -> bool {
    if is_agents_governance_path_with_fs(rel_posix, case_insensitive) {
        return true;
    }
    let key = normalize_rel_lease_key(rel_posix, case_insensitive);
    let matches_doc = if case_insensitive {
        matches!(
            key.as_str(),
            "claude.md"
                | "gemini.md"
                | "conventions.md"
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
    } else {
        matches!(
            key.as_str(),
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
    };
    matches_doc
        || matches!(
            key.as_str(),
            "docs" | ".claude" | ".cursor" | ".gemini" | ".codex" | ".windsurf"
        )
        || key.starts_with("docs/")
        || key.starts_with(".claude/")
        || key.starts_with(".cursor/")
        || key.starts_with(".gemini/")
        || key.starts_with(".codex/")
        || key.starts_with(".windsurf/")
}

pub(crate) fn is_orchestration_coordination_path_with_fs(
    rel_posix: &str,
    case_insensitive: bool,
) -> bool {
    let key = normalize_rel_lease_key(rel_posix, case_insensitive);
    matches!(
        key.as_str(),
        ".agents/tasks.json"
            | ".agents/.tasks.lock"
            | ".agents/.receipt.json"
            | ".agents/.receipt.lock"
            | ".agents/handoff.md"
            | "docs/fragments"
    ) || key.starts_with("docs/fragments/")
}

/// Strips `base` from `path` component-by-component, folding case when `case_insensitive`.
pub(crate) fn strip_path_prefix_fs(
    path: &Path,
    base: &Path,
    case_insensitive: bool,
) -> Option<String> {
    if !case_insensitive {
        return path
            .strip_prefix(base)
            .ok()
            .map(|p| p.to_string_lossy().replace('\\', "/"));
    }
    let mut p_comps = path.components();
    for b_comp in base.components() {
        let p_comp = p_comps.next()?;
        let b_str = fold_fs_case(&b_comp.as_os_str().to_string_lossy(), true);
        let p_str = fold_fs_case(&p_comp.as_os_str().to_string_lossy(), true);
        if b_str != p_str {
            return None;
        }
    }
    let rem: PathBuf = p_comps.collect();
    Some(rem.to_string_lossy().replace('\\', "/"))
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
        strip_path_prefix_fs(&candidate, &base, HOST_FS_CASE_INSENSITIVE)
            .is_some()
            .then_some(candidate)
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
