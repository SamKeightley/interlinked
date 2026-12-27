//! macOS Seatbelt (`sandbox-exec`) SBPL profile generation and command builder.
//!
//! Uses zero `unsafe` code by invoking `/usr/bin/sandbox-exec -p <profile>`.

use std::path::Path;
#[cfg(target_os = "macos")]
use std::process::Command;

#[cfg(target_os = "macos")]
use interlinked_core::config::SandboxMode;

#[cfg(target_os = "macos")]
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
    let cwd_str = escape_sbpl(&cwd.to_string_lossy());
    let canonical_cwd = std::fs::canonicalize(cwd)
        .ok()
        .map(|p| escape_sbpl(&p.to_string_lossy()))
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
    profile.push_str("(deny file-write*\n");
    profile.push_str(&format!("    (subpath \"{cwd_str}/.git/hooks\")\n"));
    if let Some(ref canon) = canonical_cwd {
        profile.push_str(&format!("    (subpath \"{canon}/.git/hooks\")\n"));
    }
    profile.push_str("    (regex #\"/[.]git/hooks(/|$)\")");

    if let Some(home_dir) = home {
        let home_str = escape_sbpl(&home_dir.to_string_lossy());
        profile.push_str(&format!("\n    (subpath \"{home_str}/.ssh\")"));
        profile.push_str(&format!("\n    (subpath \"{home_str}/.aws\")"));
        for rc in [
            ".bashrc",
            ".bash_profile",
            ".zshrc",
            ".zprofile",
            ".zshenv",
            ".profile",
        ] {
            profile.push_str(&format!("\n    (literal \"{home_str}/{rc}\")"));
        }
    }
    profile.push_str(")\n");

    if strict_no_net {
        profile.push_str("(deny network*)\n");
    }

    profile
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
            let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
            let strict_no_net = mode == SandboxMode::StrictNoNet;
            let profile = build_seatbelt_profile(cwd, home.as_deref(), strict_no_net);
            let mut cmd = Command::new(SANDBOX_EXEC_PATH);
            cmd.arg("-p").arg(&profile).arg(program).args(args);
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
    use std::path::PathBuf;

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
}
