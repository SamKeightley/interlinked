//! Control-plane & auto-exec mutation protection.
//!
//! Protects git hooks/config, shell RC/profile files, and `.agents/` policy manifests
//! from unapproved shell redirects or mutating commands while allowing read-only inspection.

use crate::shell::{
    normalize_exe_name, split_shell_segments, strip_command_wrappers, tokenize_segment,
};

const PROTECTED_DIR_PREFIXES: &[&str] = &[
    ".git/hooks",
    ".github/hooks",
    ".github/workflows",
    ".opencode/plugins",
];

const PROTECTED_EXACT_REL_PATHS: &[&str] = &[
    ".git/config",
    ".agents/interlinked.toml",
    ".agents/autonomy.json",
    ".agents/hooks.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".cursor/hooks.json",
    ".gemini/settings.json",
    ".codex/hooks.json",
    ".windsurf/hooks.json",
    ".mcp.json",
];

const PROTECTED_FILENAMES: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".profile",
    "microsoft.powershell_profile.ps1",
    "profile.ps1",
];

/// Returns the canonical protected control-plane path if `raw` targets a protected file/dir.
pub(crate) fn match_control_plane_path(raw: &str) -> Option<String> {
    let cleaned = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '\'' | '`' | ',' | ';'));
    if cleaned.is_empty() {
        return None;
    }

    let normalized = normalize_path_slashes(cleaned);
    let lower = normalized.to_ascii_lowercase();

    // Check directory prefixes (e.g. `.git/hooks` or `foo/.git/hooks/pre-commit`)
    for &prefix in PROTECTED_DIR_PREFIXES {
        if lower == prefix || lower.starts_with(&format!("{prefix}/")) {
            return Some(lower);
        }
        let needle = format!("/{prefix}");
        if let Some(pos) = lower.find(&needle) {
            let tail = &lower[pos + 1..];
            if tail == prefix || tail.starts_with(&format!("{prefix}/")) {
                return Some(tail.to_string());
            }
        }
    }

    // Check exact relative paths (e.g. `.git/config`, `.agents/interlinked.toml`)
    for &rel in PROTECTED_EXACT_REL_PATHS {
        if lower == rel || lower.ends_with(&format!("/{rel}")) {
            return Some(rel.to_string());
        }
    }

    // Check shell RC / PowerShell profile basenames
    let basename = lower.rsplit('/').next().unwrap_or(lower.as_str());
    for &fname in PROTECTED_FILENAMES {
        if basename == fname {
            return Some(fname.to_string());
        }
    }

    None
}

fn normalize_path_slashes(raw: &str) -> String {
    let slash_norm = raw.replace('\\', "/");
    let has_leading_slash = slash_norm.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();

    for part in slash_norm.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            if can_pop_component(&stack) {
                stack.pop();
            } else if !has_leading_slash {
                stack.push("..");
            }
            continue;
        }
        stack.push(part);
    }

    if has_leading_slash {
        format!("/{}", stack.join("/"))
    } else {
        stack.join("/")
    }
}

fn can_pop_component(stack: &[&str]) -> bool {
    stack
        .last()
        .is_some_and(|&last| last != ".." && !is_drive_or_home_root(last))
}

fn is_drive_or_home_root(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    segment == "~" || (bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

/// Detects shell redirects or mutating commands targeting protected control-plane paths.
///
/// Read-only inspection commands (e.g. `cat .git/config`, `git status`, `rg hooks .git/config`)
/// return `None`.
pub fn detect_control_plane_mutation(cmd: &str) -> Option<String> {
    if let Some(hit) = detect_unquoted_redirect_target(cmd) {
        return Some(hit);
    }

    for seg in split_shell_segments(cmd) {
        if let Some(hit) = detect_unquoted_redirect_target(&seg) {
            return Some(hit);
        }
        if let Some(hit) = detect_mutating_segment(&seg) {
            return Some(hit);
        }
    }

    None
}

/// Collects all unquoted file-output redirection targets (`>`, `>>`, `>|`, `&>`, `&>>`, `>&file`, `3>`, etc.),
/// excluding fd duplications/closes (`2>&1`, `1>&2`, `>&-`) and process substitutions `>(...)`.
pub(crate) fn collect_unquoted_output_redirects(input: &str) -> Vec<String> {
    let chars: Vec<char> = input.chars().collect();
    let mut targets = Vec::new();
    let mut in_sq = false;
    let mut in_dq = false;
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\\' && !in_sq && i + 1 < chars.len() {
            i += 2;
            continue;
        }
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
            i += 1;
            continue;
        }
        if ch == '"' && !in_sq {
            in_dq = !in_dq;
            i += 1;
            continue;
        }
        if !in_sq && !in_dq && ch == '>' {
            let (maybe_target, next_i) = parse_output_redirect_at(&chars, i);
            if let Some(target) = maybe_target {
                targets.push(target);
            }
            i = next_i;
            continue;
        }
        i += 1;
    }

    targets
}

fn parse_output_redirect_at(chars: &[char], i: usize) -> (Option<String>, usize) {
    // Process substitution `>(...)` is inspected as a subshell command, not a file path.
    if chars.get(i + 1).copied() == Some('(') {
        return (None, i + 1);
    }
    // Distinguish fd duplication/close (`2>&1`, `1>&2`, `>&-`) from bash `>& file`.
    if chars.get(i + 1).copied() == Some('&') {
        let (target, next_i) = read_redirect_target(chars, i + 2);
        if target.is_empty() || is_fd_dup_target(&target) {
            return (None, next_i);
        }
        return (Some(target), next_i);
    }

    let mut target_start = i + 1;
    if matches!(chars.get(target_start).copied(), Some('>' | '|')) {
        target_start += 1;
    }
    let (target, next_i) = read_redirect_target(chars, target_start);
    if target.is_empty() {
        (None, next_i)
    } else {
        (Some(target), next_i)
    }
}

fn is_fd_dup_target(target: &str) -> bool {
    target == "-" || (!target.is_empty() && target.chars().all(|c| c.is_ascii_digit()))
}

/// Scans `input` for unquoted shell output redirects and returns a hit if any redirect target
/// matches a protected control-plane path.
fn detect_unquoted_redirect_target(input: &str) -> Option<String> {
    collect_unquoted_output_redirects(input)
        .into_iter()
        .find_map(|target| match_control_plane_path(&target))
}

fn read_redirect_target(chars: &[char], mut i: usize) -> (String, usize) {
    while i < chars.len() && chars[i].is_whitespace() {
        i += 1;
    }
    let mut target = String::new();
    let mut in_sq = false;
    let mut in_dq = false;

    while i < chars.len() {
        let ch = chars[i];
        if ch == '\'' && !in_dq {
            in_sq = !in_sq;
            i += 1;
            continue;
        }
        if ch == '"' && !in_sq {
            in_dq = !in_dq;
            i += 1;
            continue;
        }
        if !in_sq
            && !in_dq
            && (ch.is_whitespace() || matches!(ch, ';' | '&' | '|' | '>' | '<' | '\n' | '\r'))
        {
            break;
        }
        target.push(ch);
        i += 1;
    }

    (target, i)
}

fn detect_mutating_segment(segment: &str) -> Option<String> {
    let tokens = tokenize_segment(segment);
    let effective = strip_command_wrappers(&tokens);
    let (first, rest) = effective.split_first()?;
    let exe = normalize_exe_name(first);

    match exe.as_str() {
        "tee" | "mv" | "rm" | "rmdir" | "unlink" | "shred" | "chmod" | "chown" | "chgrp"
        | "chattr" | "ln" | "truncate" | "install" | "touch" | "patch" | "ed" | "ex"
        | "set-content" | "add-content" | "out-file" | "remove-item" | "move-item" | "new-item"
        | "clear-content" => find_protected_arg(rest),
        "cp" | "copy-item" => find_cp_destination_hit(rest),
        "sed" => {
            if has_sed_inplace_flag(rest) {
                find_protected_arg(rest)
            } else {
                None
            }
        }
        "dd" => find_dd_output_hit(rest),
        "python" => find_python_write_hit(rest),
        "sh" | "bash" | "zsh" | "dash" | "pwsh" | "powershell" => find_nested_shell_hit(rest),
        "find" => {
            if rest.iter().any(|t| {
                matches!(
                    t.as_str(),
                    "-delete"
                        | "-exec"
                        | "-execdir"
                        | "-ok"
                        | "-okdir"
                        | "-fprint"
                        | "-fprint0"
                        | "-fprintf"
                        | "-fls"
                )
            }) {
                find_protected_arg(rest)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn find_protected_arg(args: &[String]) -> Option<String> {
    for arg in args {
        if let Some(hit) = match_control_plane_path(arg) {
            return Some(hit);
        }
        // Handle `--flag=path` or `-o=path` forms
        if let Some((_, val)) = arg.split_once('=')
            && let Some(hit) = match_control_plane_path(val)
        {
            return Some(hit);
        }
    }
    None
}

fn find_cp_destination_hit(args: &[String]) -> Option<String> {
    let mut positionals = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-t" || a == "--target-directory" {
            if let Some(target) = args.get(i + 1)
                && let Some(hit) = match_control_plane_path(target)
            {
                return Some(hit);
            }
            i += 2;
            continue;
        }
        if let Some(target) = a.strip_prefix("--target-directory=") {
            if let Some(hit) = match_control_plane_path(target) {
                return Some(hit);
            }
            i += 1;
            continue;
        }
        if a.starts_with('-') && a != "-" {
            i += 1;
            continue;
        }
        positionals.push(a);
        i += 1;
    }

    positionals
        .last()
        .and_then(|dest| match_control_plane_path(dest))
}

fn has_sed_inplace_flag(args: &[String]) -> bool {
    args.iter().any(|arg| {
        arg == "-i"
            || arg.starts_with("-i")
            || arg == "--in-place"
            || arg.starts_with("--in-place=")
    })
}

fn find_dd_output_hit(args: &[String]) -> Option<String> {
    for arg in args {
        if let Some(target) = arg.strip_prefix("of=")
            && let Some(hit) = match_control_plane_path(target)
        {
            return Some(hit);
        }
    }
    None
}

fn find_python_write_hit(args: &[String]) -> Option<String> {
    let code_idx = args.iter().position(|t| t == "-c")?;
    let code = args.get(code_idx + 1)?;
    let lower = code.to_ascii_lowercase();

    let has_write_op = [
        "write",
        "'w'",
        "\"w\"",
        "'w+",
        "\"w+",
        "'a'",
        "\"a\"",
        "'a+",
        "\"a+",
        "'x'",
        "\"x\"",
        "'r+",
        "\"r+",
        "wb",
        "ab",
        "unlink",
        "remove(",
        "rename(",
        "replace(",
        "chmod(",
        "truncate(",
        "symlink(",
        "shutil.",
    ]
    .iter()
    .any(|needle| lower.contains(needle));

    if !has_write_op {
        return None;
    }

    find_protected_in_code_literal(code)
}

fn find_nested_shell_hit(args: &[String]) -> Option<String> {
    let flag_idx = args
        .iter()
        .position(|t| matches!(t.to_ascii_lowercase().as_str(), "-c" | "-command"))?;
    let inner = args.get(flag_idx + 1)?;
    detect_control_plane_mutation(inner)
}

fn find_protected_in_code_literal(code: &str) -> Option<String> {
    for piece in code.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | ',' | ';' | '[' | ']')
    }) {
        if let Some(hit) = match_control_plane_path(piece) {
            return Some(hit);
        }
    }
    None
}
