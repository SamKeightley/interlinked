//! Environment variable secret scrubbing for sandboxed child processes.

use std::ffi::OsStr;
use std::process::Command;

/// Replacement value written to sensitive environment variables when scrubbing is enabled.
pub(crate) const REDACTED_MARKER: &str = "[REDACTED BY INTERLINKED SANDBOX]";

/// Case-insensitive substrings in environment variable names that trigger scrubbing.
const SENSITIVE_NAME_PATTERNS: &[&str] = &[
    "SECRET",
    "TOKEN",
    "API_KEY",
    "PASSWORD",
    "PRIVATE_KEY",
    "CREDENTIAL",
    "AUTH_KEY",
    "ACCESS_KEY",
];

/// Returns `true` if `name` matches any sensitive environment variable pattern (case-insensitive).
pub(crate) fn is_sensitive_env_name(name: &OsStr) -> bool {
    let upper = name.to_string_lossy().to_ascii_uppercase();
    SENSITIVE_NAME_PATTERNS
        .iter()
        .any(|pattern| upper.contains(pattern))
}

/// Applies secret environment variable scrubbing to `cmd` when `enabled` is `true`.
///
/// Replaces every inherited environment variable whose name contains a sensitive
/// marker with [`REDACTED_MARKER`] while preserving non-sensitive variables
/// (`PATH`, `HOME`, `USERPROFILE`, `CARGO_*`, etc.).
///
/// Returns the exact count of scrubbed environment variables.
pub(crate) fn apply_env_scrub(cmd: &mut Command, enabled: bool) -> usize {
    if !enabled {
        return 0;
    }
    apply_env_scrub_from(cmd, std::env::vars_os())
}

pub(crate) fn apply_env_scrub_from<I, K, V>(cmd: &mut Command, vars: I) -> usize
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<OsStr>,
{
    let mut scrubbed = 0usize;
    for (key, _val) in vars {
        if is_sensitive_env_name(key.as_ref()) {
            cmd.env(key.as_ref(), REDACTED_MARKER);
            scrubbed += 1;
        }
    }
    scrubbed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_sensitive_and_safe_env_names() {
        for sensitive in [
            "INTERLINKED_TEST_API_KEY",
            "aws_secret_access_key",
            "GITHUB_TOKEN",
            "db_password",
            "SSH_PRIVATE_KEY",
            "GOOGLE_APPLICATION_CREDENTIALS",
            "SERVICE_AUTH_KEY",
            "S3_ACCESS_KEY",
        ] {
            assert!(
                is_sensitive_env_name(OsStr::new(sensitive)),
                "expected '{sensitive}' to be scrubbed"
            );
        }

        for safe in [
            "PATH",
            "HOME",
            "USERPROFILE",
            "CARGO_HOME",
            "RUSTUP_HOME",
            "SYSTEMROOT",
            "TEMP",
            "INTERLINKED_TEST_SAFE_VAR",
        ] {
            assert!(
                !is_sensitive_env_name(OsStr::new(safe)),
                "expected '{safe}' to be preserved"
            );
        }
    }
}
