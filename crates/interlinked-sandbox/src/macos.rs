//! macOS Seatbelt (`sandbox-exec`) SBPL profile generation and command builder.
//!
//! Uses zero `unsafe` code by invoking `/usr/bin/sandbox-exec -p <profile> -- <program>`.

use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(target_os = "macos")]
use interlinked_core::config::SandboxMode;

pub(crate) const SANDBOX_EXEC_PATH: &str = "/usr/bin/sandbox-exec";

#[cfg(target_os = "macos")]
pub(crate) fn seatbelt_available() -> bool {
    Path::new(SANDBOX_EXEC_PATH).is_file()
}

/// Escapes a string for safe inclusion inside a Seatbelt SBPL double-quoted literal.
fn escape_sbpl(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\0' => {}
            other => out.push(other),
        }
    }
    out
}

/// Resolves relative paths (such as `"."` or `"./sub"`) against `std::env::current_dir()`.
fn resolve_against_current_dir(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if raw.starts_with('/') || path.is_absolute() {
        return path.to_path_buf();
    }
    match std::env::current_dir() {
        Ok(cur) => cur.join(path),
        Err(_) => path.to_path_buf(),
    }
}

/// Normalizes a filesystem path into a clean POSIX SBPL path starting with `'/'`,
/// with interior `.` / `..` collapsed and trailing `'/'` stripped (unless literally `"/"`).
fn normalize_sbpl_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let slash = stripped.replace('\\', "/");

    let mut parts: Vec<&str> = Vec::new();
    for seg in slash.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            let _ = parts.pop();
            continue;
        }
        parts.push(seg);
    }

    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

fn join_sbpl_path(base: &str, child: &str) -> String {
    if base == "/" {
        format!("/{child}")
    } else {
        format!("{base}/{child}")
    }
}

/// Generates a macOS Seatbelt SBPL profile allowing default reads and confining
/// writes strictly to `cwd` and `/tmp`, while denying writes to `.git/hooks`,
/// `~/.ssh`, `~/.aws`, and common shell RC files.
///
/// When `strict_no_net` is `true`, all outbound and inbound network access is denied.
pub(crate) fn build_seatbelt_profile(
    cwd: &Path,
    home: Option<&Path>,
    strict_no_net: bool,
) -> String {
    let resolved_cwd = resolve_against_current_dir(cwd);
    let cwd_str = escape_sbpl(&normalize_sbpl_path(&resolved_cwd));
    let canonical_cwd = std::fs::canonicalize(&resolved_cwd)
        .ok()
        .map(|p| escape_sbpl(&normalize_sbpl_path(&p)))
        .filter(|canon| canon != &cwd_str);

    let mut profile = String::new();
    profile.push_str("(version 1)\n");
    profile.push_str("(allow default)\n");
    profile.push_str("(deny file-write*)\n");
    profile.push_str("(allow file-write*\n");
    profile.push_str(&format!("    (subpath \"{cwd_str}\")\n"));
    if let Some(ref canon) = canonical_cwd {
        profile.push_str(&format!("    (subpath \"{canon}\")\n"));
    }
    profile.push_str("    (subpath \"/tmp\")\n");
    profile.push_str("    (subpath \"/private/tmp\")\n");
    profile.push_str("    (literal \"/dev/null\")\n");
    profile.push_str("    (literal \"/dev/tty\")\n");
    profile.push_str("    (literal \"/dev/dtracehelper\"))\n");

    // In SBPL, later rules take precedence: explicitly deny sensitive write targets.
    let cwd_hooks = join_sbpl_path(&cwd_str, ".git/hooks");
    profile.push_str("(deny file-write*\n");
    profile.push_str(&format!("    (subpath \"{cwd_hooks}\")\n"));
    if let Some(ref canon) = canonical_cwd {
        let canon_hooks = join_sbpl_path(canon, ".git/hooks");
        profile.push_str(&format!("    (subpath \"{canon_hooks}\")\n"));
    }
    profile.push_str("    (regex #\"/[.]git/hooks(/|$)\")");

    if let Some(home_dir) = home {
        let resolved_home = resolve_against_current_dir(home_dir);
        let home_str = escape_sbpl(&normalize_sbpl_path(&resolved_home));
        let ssh_dir = join_sbpl_path(&home_str, ".ssh");
        let aws_dir = join_sbpl_path(&home_str, ".aws");
        profile.push_str(&format!("\n    (subpath \"{ssh_dir}\")"));
        profile.push_str(&format!("\n    (subpath \"{aws_dir}\")"));
        for rc in [
            ".bashrc",
            ".bash_profile",
            ".zshrc",
            ".zprofile",
            ".zshenv",
            ".profile",
        ] {
            let rc_path = join_sbpl_path(&home_str, rc);
            profile.push_str(&format!("\n    (literal \"{rc_path}\")"));
        }
    }
    profile.push_str(")\n");

    if strict_no_net {
        profile.push_str("(deny network*)\n");
    }

    profile
}

fn build_sandbox_exec_command(profile: &str, program: &str, args: &[String]) -> Command {
    let mut cmd = Command::new(SANDBOX_EXEC_PATH);
    cmd.arg("-p").arg(profile).arg("--").arg(program).args(args);
    cmd
}

/// Builds a `Command` wrapped in `/usr/bin/sandbox-exec` when Seatbelt isolation applies.
#[cfg(target_os = "macos")]
pub(crate) fn build_command(
    program: &str,
    args: &[String],
    cwd: &Path,
    mode: SandboxMode,
    scrub_secrets: bool,
) -> (Command, String) {
    match mode {
        SandboxMode::WorkspaceRw | SandboxMode::StrictNoNet => {
            if !seatbelt_available() {
                let mut cmd = Command::new(program);
                cmd.args(args);
                let enforcement = if scrub_secrets { "env-scrub" } else { "none" };
                return (cmd, enforcement.to_string());
            }
            let home = std::env::var_os("HOME").map(PathBuf::from);
            let strict_no_net = mode == SandboxMode::StrictNoNet;
            let profile = build_seatbelt_profile(cwd, home.as_deref(), strict_no_net);
            let cmd = build_sandbox_exec_command(&profile, program, args);
            (cmd, "macos-seatbelt".to_string())
        }
        SandboxMode::JobOnly => {
            let mut cmd = Command::new(program);
            cmd.args(args);
            let enforcement = if scrub_secrets { "env-scrub" } else { "none" };
            (cmd, enforcement.to_string())
        }
        SandboxMode::Off => {
            let mut cmd = Command::new(program);
            cmd.args(args);
            (cmd, "none".to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract_sbpl_paths(profile: &str) -> Vec<&str> {
        let mut paths = Vec::new();
        for prefix in ["(subpath \"", "(literal \""] {
            let mut start = 0usize;
            while let Some(rel) = profile[start..].find(prefix) {
                let val_start = start + rel + prefix.len();
                if let Some(end_rel) = profile[val_start..].find("\")") {
                    paths.push(&profile[val_start..val_start + end_rel]);
                    start = val_start + end_rel + 2;
                } else {
                    break;
                }
            }
        }
        paths
    }

    #[test]
    fn generates_workspace_rw_and_strict_no_net_profiles() {
        let cwd = PathBuf::from("/workspace/project");
        let home = PathBuf::from("/Users/tester");

        let rw = build_seatbelt_profile(&cwd, Some(&home), false);
        assert!(rw.contains("(version 1)"));
        assert!(rw.contains("(deny file-write*)"));
        assert!(rw.contains("(subpath \"/workspace/project\")"));
        assert!(rw.contains("(subpath \"/tmp\")"));
        assert!(rw.contains("(subpath \"/workspace/project/.git/hooks\")"));
        assert!(rw.contains("(subpath \"/Users/tester/.ssh\")"));
        assert!(rw.contains("(subpath \"/Users/tester/.aws\")"));
        assert!(rw.contains("(literal \"/Users/tester/.zshrc\")"));
        assert!(!rw.contains("(deny network*)"));

        let strict = build_seatbelt_profile(&cwd, Some(&home), true);
        assert!(strict.contains("(deny network*)"));
    }

    #[test]
    fn resolves_relative_dot_cwd_strips_trailing_home_slash_and_inserts_double_dash() {
        let profile =
            build_seatbelt_profile(Path::new("."), Some(Path::new("/Users/alice/")), true);
        assert!(!profile.contains("(subpath \".\")"), "profile: {profile}");
        assert!(profile.contains("(subpath \"/Users/alice/.ssh\")"));
        assert!(profile.contains("(subpath \"/Users/alice/.aws\")"));
        assert!(profile.contains("(literal \"/Users/alice/.zshrc\")"));

        let paths = extract_sbpl_paths(&profile);
        assert!(!paths.is_empty());
        for p in paths {
            assert!(
                p.starts_with('/'),
                "SBPL path must begin with '/': {p:?} in {profile}"
            );
            assert!(
                !p.contains("//"),
                "SBPL path must contain zero '//': {p:?} in {profile}"
            );
        }

        let cmd = build_sandbox_exec_command(&profile, "-malicious-prog", &["--flag".to_string()]);
        let argv: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(argv[0], "-p");
        assert_eq!(argv[1], profile);
        assert_eq!(argv[2], "--");
        assert_eq!(argv[3], "-malicious-prog");
        assert_eq!(argv[4], "--flag");
    }
}
