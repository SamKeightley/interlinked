//! Bounded worktree staging, unstaging, committing, and pure-Rust unified diff hunk parsing.
//!
//! All subprocess Git operations route through [`GitCliSandbox`] (enforcing
//! `interlinked_policy::command_guard`, `evaluate_command`, non-interactive stdin,
//! secret env scrubbing, and `--` path separation) while diff parsing runs 100% in pure Rust.

use std::io;
use std::path::{Component, Path};

use interlinked_core::config::RepoConfig;
use interlinked_sandbox::{ExecResult, NetworkMode};

use crate::GitError;
use crate::sigs::GitCliSandbox;

const MAX_HUNK_PREVIEW_LINES: usize = 16;
const MAX_COMMIT_MESSAGE_BYTES: usize = 4096;

/// Parsed unified diff hunk with bounded preview lines (`<= 16`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnifiedDiffHunk {
    pub file_path: String,
    pub old_start: u32,
    pub old_lines: u32,
    pub new_start: u32,
    pub new_lines: u32,
    pub added: usize,
    pub removed: usize,
    pub preview_lines: Vec<String>,
}

/// Fail-closed pure-Rust parser for unified Git diff output (`diff --git` / `+++ b/...` /
/// `@@ -a,b +c,d @@`). Zero subprocess calls; malformed headers are safely ignored.
#[must_use]
pub fn parse_unified_diff_hunks(diff_text: &str, max_hunks: usize) -> Vec<UnifiedDiffHunk> {
    if max_hunks == 0 {
        return Vec::new();
    }

    let mut parser = UnifiedDiffParser::new(max_hunks);
    for raw_line in diff_text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if parser.feed_line(line) {
            break;
        }
    }
    parser.finish()
}

struct ActiveHunk {
    hunk: UnifiedDiffHunk,
    old_seen: u32,
    new_seen: u32,
}

impl ActiveHunk {
    const fn is_complete(&self) -> bool {
        self.old_seen >= self.hunk.old_lines && self.new_seen >= self.hunk.new_lines
    }

    fn push_preview(&mut self, line: &str) {
        if self.hunk.preview_lines.len() < MAX_HUNK_PREVIEW_LINES {
            self.hunk.preview_lines.push(line.to_owned());
        }
    }
}

struct UnifiedDiffParser {
    max_hunks: usize,
    current_file: Option<String>,
    active: Option<ActiveHunk>,
    hunks: Vec<UnifiedDiffHunk>,
}

impl UnifiedDiffParser {
    fn new(max_hunks: usize) -> Self {
        Self {
            max_hunks,
            current_file: None,
            active: None,
            hunks: Vec::with_capacity(max_hunks.min(64)),
        }
    }

    fn flush_active(&mut self) -> bool {
        if let Some(active) = self.active.take()
            && self.hunks.len() < self.max_hunks
        {
            self.hunks.push(active.hunk);
        }
        self.hunks.len() >= self.max_hunks
    }

    /// Processes a single line; returns `true` when `max_hunks` has been reached.
    fn feed_line(&mut self, line: &str) -> bool {
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if self.flush_active() {
                return true;
            }
            self.current_file = extract_diff_git_path(rest);
            return false;
        }

        if line.starts_with("@@ ") {
            if self.flush_active() {
                return true;
            }
            self.try_begin_hunk(line);
            return false;
        }

        if let Some(active) = self.active.as_mut()
            && !active.is_complete()
        {
            return self.feed_hunk_body_line(line);
        }

        self.feed_file_header_line(line);
        false
    }

    fn try_begin_hunk(&mut self, line: &str) {
        let Some(file_path) = self.current_file.as_ref().filter(|p| !p.is_empty()) else {
            return;
        };
        let Some((old_start, old_lines, new_start, new_lines)) = parse_hunk_header(line) else {
            return;
        };
        self.active = Some(ActiveHunk {
            hunk: UnifiedDiffHunk {
                file_path: file_path.clone(),
                old_start,
                old_lines,
                new_start,
                new_lines,
                added: 0,
                removed: 0,
                preview_lines: Vec::new(),
            },
            old_seen: 0,
            new_seen: 0,
        });
    }

    fn feed_hunk_body_line(&mut self, line: &str) -> bool {
        let Some(active) = self.active.as_mut() else {
            return false;
        };
        if line.starts_with('+') {
            active.hunk.added = active.hunk.added.saturating_add(1);
            active.new_seen = active.new_seen.saturating_add(1);
            active.push_preview(line);
            return false;
        }
        if line.starts_with('-') {
            active.hunk.removed = active.hunk.removed.saturating_add(1);
            active.old_seen = active.old_seen.saturating_add(1);
            active.push_preview(line);
            return false;
        }
        if line.starts_with(' ') {
            active.old_seen = active.old_seen.saturating_add(1);
            active.new_seen = active.new_seen.saturating_add(1);
            active.push_preview(line);
            return false;
        }
        if line.starts_with('\\') {
            return false;
        }
        self.flush_active()
    }

    fn feed_file_header_line(&mut self, line: &str) {
        if let Some(rest) = line.strip_prefix("+++ ") {
            if let Some(path) = parse_header_path(rest, "b/") {
                self.current_file = Some(path);
            }
            return;
        }
        if let Some(rest) = line.strip_prefix("--- ")
            && self.current_file.is_none()
            && let Some(path) = parse_header_path(rest, "a/")
        {
            self.current_file = Some(path);
        }
    }

    fn finish(mut self) -> Vec<UnifiedDiffHunk> {
        let _ = self.flush_active();
        self.hunks
    }
}

fn extract_diff_git_path(rest: &str) -> Option<String> {
    if let Some((_, right)) = rest.rsplit_once(" b/") {
        let cleaned = right.trim().trim_matches('"');
        if !cleaned.is_empty() {
            return Some(cleaned.to_owned());
        }
    }
    if let Some((_, right)) = rest.rsplit_once(" \"b/") {
        let cleaned = right.trim().trim_end_matches('"');
        if !cleaned.is_empty() {
            return Some(cleaned.to_owned());
        }
    }
    None
}

fn parse_header_path(raw: &str, prefix: &str) -> Option<String> {
    let trimmed = raw.split('\t').next().unwrap_or(raw).trim();
    if trimmed.is_empty() || trimmed == "/dev/null" {
        return None;
    }
    let unquoted = trimmed.trim_matches('"');
    let stripped = unquoted.strip_prefix(prefix).unwrap_or(unquoted);
    (!stripped.is_empty()).then(|| stripped.to_owned())
}

fn parse_hunk_header(line: &str) -> Option<(u32, u32, u32, u32)> {
    let after_open = line.strip_prefix("@@ ")?;
    let (coords, _) = after_open.split_once(" @@")?;
    let mut parts = coords.split_whitespace();
    let old_tok = parts.next()?.strip_prefix('-')?;
    let new_tok = parts.next()?.strip_prefix('+')?;
    if parts.next().is_some() {
        return None;
    }
    let (old_start, old_lines) = parse_hunk_range(old_tok)?;
    let (new_start, new_lines) = parse_hunk_range(new_tok)?;
    Some((old_start, old_lines, new_start, new_lines))
}

fn parse_hunk_range(token: &str) -> Option<(u32, u32)> {
    if let Some((start_s, count_s)) = token.split_once(',') {
        let start = start_s.parse::<u32>().ok()?;
        let count = count_s.parse::<u32>().ok()?;
        Some((start, count))
    } else {
        let start = token.parse::<u32>().ok()?;
        Some((start, 1))
    }
}

/// Validates a repository-relative path before passing it to Git worktree operations.
///
/// Rejects empty or whitespace-only paths, NUL/control bytes, leading `-`, `..` traversal
/// components, leading `/` or `\`, and Windows drive prefixes such as `C:`.
pub fn validate_repo_relative_path(path: &str) -> Result<(), GitError> {
    if path.is_empty() || path.trim().is_empty() {
        return Err(GitError::PolicyDenied(
            "repository path must not be empty or whitespace-only".to_owned(),
        ));
    }
    if path.contains('\0') || path.chars().any(char::is_control) {
        return Err(GitError::PolicyDenied(
            "repository path must not contain NUL or control characters".to_owned(),
        ));
    }
    if path.starts_with('-') || path.trim_start().starts_with('-') {
        return Err(GitError::PolicyDenied(format!(
            "repository path '{path}' must not start with '-'"
        )));
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return Err(GitError::PolicyDenied(format!(
            "repository path '{path}' must be relative (no leading slash)"
        )));
    }
    if has_windows_drive_prefix(path) {
        return Err(GitError::PolicyDenied(format!(
            "repository path '{path}' must not include a Windows drive prefix"
        )));
    }
    if path.split(['/', '\\']).any(|seg| seg == "..") {
        return Err(GitError::PolicyDenied(format!(
            "repository path '{path}' must not contain '..' traversal components"
        )));
    }
    for comp in Path::new(path).components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(GitError::PolicyDenied(format!(
                "repository path '{path}' contains forbidden path component"
            )));
        }
    }
    Ok(())
}

fn has_windows_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Validates and trims a Git commit message.
///
/// Rejects empty messages, NUL bytes, payloads exceeding `4096` bytes, and
/// `Co-Authored-By:` AI attribution trailers.
pub fn validate_commit_message(message: &str) -> Result<String, GitError> {
    if message.contains('\0') {
        return Err(GitError::PolicyDenied(
            "commit message must not contain NUL bytes".to_owned(),
        ));
    }
    let trimmed = message.trim();
    if trimmed.is_empty() {
        return Err(GitError::PolicyDenied(
            "commit message must not be empty".to_owned(),
        ));
    }
    if trimmed.len() > MAX_COMMIT_MESSAGE_BYTES {
        return Err(GitError::PolicyDenied(format!(
            "commit message length {} exceeds {MAX_COMMIT_MESSAGE_BYTES}-byte limit",
            trimmed.len()
        )));
    }
    if trimmed.lines().any(|line| {
        line.trim_start()
            .to_ascii_lowercase()
            .starts_with("co-authored-by:")
    }) {
        return Err(GitError::PolicyDenied(
            "commit message must not include Co-Authored-By trailers".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Sandboxed Git worktree operations for interactive staging, unstaging, committing, and
/// unified diff hunk inspection.
#[derive(Debug, Clone, Copy, Default)]
pub struct GitWorktreeOps;

impl GitWorktreeOps {
    /// Stages a validated repository-relative path (`git add -- <rel_path>`).
    pub fn stage_path(repo_root: &Path, rel_path: &str) -> Result<(), GitError> {
        validate_repo_relative_path(rel_path)?;
        let _ = run_repo_git_ok(repo_root, &["add", "--", rel_path], "add")?;
        Ok(())
    }

    /// Unstages a validated repository-relative path using `git reset -q HEAD -- <rel_path>`,
    /// falling back to `git rm --cached -- <rel_path>` on an unborn `HEAD`.
    pub fn unstage_path(repo_root: &Path, rel_path: &str) -> Result<(), GitError> {
        validate_repo_relative_path(rel_path)?;
        if has_head_commit(repo_root)? {
            let _ = run_repo_git_ok(repo_root, &["reset", "-q", "HEAD", "--", rel_path], "reset")?;
        } else {
            let _ = run_repo_git_ok(
                repo_root,
                &["rm", "--cached", "--", rel_path],
                "rm --cached",
            )?;
        }
        Ok(())
    }

    /// Commits currently staged changes after [`validate_commit_message`] and returns the
    /// short commit hash of the resulting `HEAD`.
    pub fn commit_staged(repo_root: &Path, message: &str) -> Result<String, GitError> {
        let clean_msg = validate_commit_message(message)?;
        let _ = run_repo_git_ok(repo_root, &["commit", "-m", &clean_msg], "commit")?;
        let hash_out = run_repo_git_ok(repo_root, &["rev-parse", "--short", "HEAD"], "rev-parse")?;
        let short_hash = hash_out.trim().to_owned();
        if short_hash.is_empty() {
            return Err(GitError::CorruptObject(
                "git rev-parse --short HEAD returned empty hash".to_owned(),
            ));
        }
        Ok(short_hash)
    }

    /// Reads unstaged worktree diff hunks (`git diff --no-color -U2`) and parses up to
    /// `max_hunks` hunks in pure Rust.
    pub fn read_worktree_diff_hunks(
        repo_root: &Path,
        max_hunks: usize,
    ) -> Result<Vec<UnifiedDiffHunk>, GitError> {
        let stdout = run_repo_git_ok(repo_root, &["diff", "--no-color", "-U2"], "diff")?;
        Ok(parse_unified_diff_hunks(&stdout, max_hunks))
    }
}

fn run_repo_git(repo_root: &Path, args: &[&str]) -> Result<ExecResult, GitError> {
    if !repo_root.is_dir() {
        return Err(GitError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "git repository root does not exist: {}",
                repo_root.display()
            ),
        )));
    }
    let sandbox = GitCliSandbox::new(repo_root, RepoConfig::default())
        .with_network(NetworkMode::LoopbackOnly);
    let res = sandbox.run_git(args)?;
    if res.timed_out {
        return Err(GitError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("git {} timed out", args.first().copied().unwrap_or("")),
        )));
    }
    Ok(res)
}

fn run_repo_git_ok(repo_root: &Path, args: &[&str], label: &str) -> Result<String, GitError> {
    let res = run_repo_git(repo_root, args)?;
    if res.exit_code != 0 {
        let detail = if !res.stderr.trim().is_empty() {
            res.stderr.trim()
        } else {
            res.stdout.trim()
        };
        return Err(GitError::Io(io::Error::other(format!(
            "git {label} failed (exit {}): {detail}",
            res.exit_code
        ))));
    }
    Ok(res.stdout)
}

fn has_head_commit(repo_root: &Path) -> Result<bool, GitError> {
    let res = run_repo_git(repo_root, &["rev-parse", "--verify", "--quiet", "HEAD"])?;
    Ok(res.exit_code == 0)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn create(prefix: &str) -> Result<Self, io::Error> {
            let pid = std::process::id();
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let path = std::env::temp_dir().join(format!("{prefix}-{pid}-{nanos}-{seq}"));
            fs::create_dir_all(&path)?;
            Ok(Self { path })
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn sample_multi_file_diff() -> String {
        let mut diff = String::from(
            "\
diff --git a/src/alpha.rs b/src/alpha.rs
index 1111111..2222222 100644
--- a/src/alpha.rs
+++ b/src/alpha.rs
@@ -1,3 +1,22 @@
 line1
-old_line
+new_line
",
        );
        for i in 0..20 {
            diff.push_str(&format!("+extra_{i}\n"));
        }
        diff.push_str(
            "\
@@ -bad +header @@
+should_be_ignored
diff --git a/src/beta.rs b/src/beta.rs
--- a/src/beta.rs
+++ b/src/beta.rs
@@ -10 +10,2 @@
-beta_old
+beta_new_1
+beta_new_2
diff --git a/src/deleted.rs b/src/deleted.rs
--- a/src/deleted.rs
+++ /dev/null
@@ -1,2 +0,0 @@
-gone1
-gone2
",
        );
        diff
    }

    #[test]
    fn parse_unified_diff_hunks_extracts_counts_caps_preview_and_ignores_malformed() {
        let diff = sample_multi_file_diff();
        let all = parse_unified_diff_hunks(&diff, 10);
        assert_eq!(all.len(), 3);

        assert_eq!(
            (
                all[0].file_path.as_str(),
                all[0].old_start,
                all[0].old_lines,
                all[0].new_start,
                all[0].new_lines,
                all[0].added,
                all[0].removed,
                all[0].preview_lines.len(),
            ),
            ("src/alpha.rs", 1, 3, 1, 22, 21, 1, MAX_HUNK_PREVIEW_LINES)
        );
        assert_eq!(
            (
                all[1].file_path.as_str(),
                all[1].old_start,
                all[1].old_lines,
                all[1].new_start,
                all[1].new_lines,
                all[1].added,
                all[1].removed,
            ),
            ("src/beta.rs", 10, 1, 10, 2, 2, 1)
        );
        assert_eq!(
            (
                all[2].file_path.as_str(),
                all[2].old_lines,
                all[2].new_lines,
                all[2].added,
                all[2].removed,
            ),
            ("src/deleted.rs", 2, 0, 0, 2)
        );
        assert_eq!(parse_unified_diff_hunks(&diff, 2).len(), 2);
        assert!(parse_unified_diff_hunks(&diff, 0).is_empty());
    }

    #[test]
    fn validate_repo_relative_path_rejects_hostile_paths_and_allows_safe_paths() {
        for valid in [
            "README.md",
            "src/lib.rs",
            "crates/drongo-git/src/worktree_ops.rs",
            "my dir/sub-file_1.txt",
        ] {
            assert!(
                validate_repo_relative_path(valid).is_ok(),
                "expected valid path: {valid}"
            );
        }

        for hostile in [
            "",
            "   \t ",
            "-f",
            "--upload-pack=evil",
            " -flag",
            "../secret.txt",
            "src/../../etc/passwd",
            "src\\..\\secret.txt",
            "a\0b.txt",
            "line\nbreak.txt",
            "/etc/passwd",
            "\\Windows\\win.ini",
            "C:relative.txt",
            "C:\\Users\\test.txt",
            "d:/repo/file.rs",
        ] {
            assert!(
                matches!(
                    validate_repo_relative_path(hostile),
                    Err(GitError::PolicyDenied(_))
                ),
                "expected hostile path rejection: {hostile:?}"
            );
        }
    }

    #[test]
    fn validate_commit_message_rejects_hostile_and_attribution_inputs() {
        assert_eq!(
            validate_commit_message("  feat: clean snapshot  ").ok(),
            Some("feat: clean snapshot".to_owned())
        );

        let exact_limit = "a".repeat(MAX_COMMIT_MESSAGE_BYTES);
        assert!(validate_commit_message(&exact_limit).is_ok());

        let over_limit = "a".repeat(MAX_COMMIT_MESSAGE_BYTES + 1);
        for bad in [
            "",
            "   \n\t ",
            "feat: bad\0null",
            over_limit.as_str(),
            "feat: work\n\nCo-Authored-By: Bot <bot@example.com>",
            "fix: x\nco-authored-by: helper <h@example.com>",
        ] {
            assert!(
                matches!(validate_commit_message(bad), Err(GitError::PolicyDenied(_))),
                "expected commit message rejection for input len={}",
                bad.len()
            );
        }
    }

    #[test]
    fn worktree_ops_real_git_roundtrip_stage_unstage_commit_and_diff() -> Result<(), String> {
        let guard = TempDirGuard::create("drongo-worktree-ops").map_err(|e| e.to_string())?;
        let repo = guard.path();

        let _ = run_repo_git_ok(repo, &["init"], "init").map_err(|e| e.to_string())?;
        let _ = run_repo_git_ok(repo, &["config", "user.name", "Drongo Test"], "config")
            .map_err(|e| e.to_string())?;
        let _ = run_repo_git_ok(
            repo,
            &["config", "user.email", "drongo@example.com"],
            "config",
        )
        .map_err(|e| e.to_string())?;

        let sample = repo.join("hello.txt");
        fs::write(&sample, "alpha\nbeta\ngamma\n").map_err(|e| e.to_string())?;

        // Stage then unstage on unborn HEAD (exercises git rm --cached fallback).
        GitWorktreeOps::stage_path(repo, "hello.txt").map_err(|e| e.to_string())?;
        let staged_before =
            run_repo_git_ok(repo, &["diff", "--cached", "--name-only"], "diff --cached")
                .map_err(|e| e.to_string())?;
        assert_eq!(staged_before.trim(), "hello.txt");

        GitWorktreeOps::unstage_path(repo, "hello.txt").map_err(|e| e.to_string())?;
        assert!(sample.is_file());
        let staged_after_unborn =
            run_repo_git_ok(repo, &["diff", "--cached", "--name-only"], "diff --cached")
                .map_err(|e| e.to_string())?;
        assert!(staged_after_unborn.trim().is_empty());

        // Stage again and commit.
        GitWorktreeOps::stage_path(repo, "hello.txt").map_err(|e| e.to_string())?;
        let short_hash = GitWorktreeOps::commit_staged(repo, "  feat: initial snapshot  ")
            .map_err(|e| e.to_string())?;
        assert!(!short_hash.is_empty());
        assert!(short_hash.chars().all(|c| c.is_ascii_hexdigit()));

        // Modify working tree and inspect unified diff hunks.
        fs::write(&sample, "alpha\nbeta_modified\ngamma\ndelta\n").map_err(|e| e.to_string())?;
        let hunks = GitWorktreeOps::read_worktree_diff_hunks(repo, 8).map_err(|e| e.to_string())?;
        assert_eq!(hunks.len(), 1);
        assert_eq!(hunks[0].file_path, "hello.txt");
        assert_eq!(hunks[0].added, 2);
        assert_eq!(hunks[0].removed, 1);
        assert!(!hunks[0].preview_lines.is_empty());

        // Stage then unstage on born HEAD (exercises git reset -q HEAD -- <path>).
        GitWorktreeOps::stage_path(repo, "hello.txt").map_err(|e| e.to_string())?;
        GitWorktreeOps::unstage_path(repo, "hello.txt").map_err(|e| e.to_string())?;
        let staged_after_born =
            run_repo_git_ok(repo, &["diff", "--cached", "--name-only"], "diff --cached")
                .map_err(|e| e.to_string())?;
        assert!(staged_after_born.trim().is_empty());

        // Reject hostile path & Co-Authored-By commit message before invoking git.
        assert!(matches!(
            GitWorktreeOps::stage_path(repo, "../escape.txt"),
            Err(GitError::PolicyDenied(_))
        ));
        assert!(matches!(
            GitWorktreeOps::commit_staged(repo, "feat: bad\n\nCo-Authored-By: AI <a@b.c>"),
            Err(GitError::PolicyDenied(_))
        ));

        Ok(())
    }
}
