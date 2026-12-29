//! Sub-15ms CodeScene-inspired repository hotspot analyzer.
//!
//! Ranks files by combining commit churn, bugfix commit density, and logarithmic
//! lexical branch density:
//! `score(f) = churn_commits * (1.0 + 1.5 * bugfix_commits) * ln(1 + branch_tokens)`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path};
use std::process::{Command, Stdio};

use crate::CoreError;
use crate::fs_walk::{parallel_map_chunks, read_utf8_bounded_single_open};
use crate::json::JsonValue;
use crate::util::canonicalize_confined;

const MAX_HOTSPOT_FILE_BYTES: u64 = 2 * 1024 * 1024;
const HOTSPOT_PARALLEL_CHUNK_SIZE: usize = 32;

/// Ranked hotspot telemetry for a single repository file.
#[derive(Debug, Clone, PartialEq)]
pub struct FileHotspot {
    pub path: String,
    pub churn_commits: usize,
    pub bugfix_commits: usize,
    pub branch_tokens: usize,
    pub score: f64,
}

impl FileHotspot {
    /// Serializes this hotspot entry into deterministic JSON.
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut map = BTreeMap::new();
        map.insert("path".to_string(), JsonValue::Str(self.path.clone()));
        map.insert(
            "churnCommits".to_string(),
            JsonValue::Int(i64::try_from(self.churn_commits).unwrap_or(i64::MAX)),
        );
        map.insert(
            "bugfixCommits".to_string(),
            JsonValue::Int(i64::try_from(self.bugfix_commits).unwrap_or(i64::MAX)),
        );
        map.insert(
            "branchTokens".to_string(),
            JsonValue::Int(i64::try_from(self.branch_tokens).unwrap_or(i64::MAX)),
        );
        map.insert("score".to_string(), JsonValue::Float(self.score));
        JsonValue::Object(map)
    }
}

/// Computes the damped hotspot score:
/// `churn_commits * (1.0 + 1.5 * bugfix_commits) * ln(1 + branch_tokens)`.
#[must_use]
pub fn score_hotspot(churn_commits: usize, bugfix_commits: usize, branch_tokens: usize) -> f64 {
    if churn_commits == 0 || branch_tokens == 0 {
        return 0.0;
    }
    let churn = churn_commits as f64;
    let bug_weight = 1.0 + 1.5 * (bugfix_commits as f64);
    let damped_complexity = (branch_tokens as f64).ln_1p();
    churn * bug_weight * damped_complexity
}

/// Counts lexical control-flow branching tokens across `source`, skipping `//` and `#`
/// comment lines as well as trailing `//` inline comments and double-quoted string literals.
#[must_use]
pub fn lexical_branch_density(source: &str) -> usize {
    let mut total = 0usize;
    for line in source.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        total = total.saturating_add(scan_active_line_branches(trimmed.as_bytes()));
    }
    total
}

fn scan_active_line_branches(bytes: &[u8]) -> usize {
    let mut count = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            break;
        }
        if b == b'"' {
            i = skip_quoted_bytes(bytes, i + 1, b'"');
            continue;
        }
        if b.is_ascii_alphabetic() || b == b'_' {
            let end = consume_ident_bytes(bytes, i + 1);
            if let Some(ident) = bytes.get(i..end)
                && is_branch_keyword(ident)
            {
                count += 1;
            }
            i = end;
            continue;
        }
        let (matched, step) = match_branch_operator(bytes, i);
        if matched {
            count += 1;
        }
        i += step;
    }
    count
}

fn skip_quoted_bytes(bytes: &[u8], mut i: usize, quote: u8) -> usize {
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == quote {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn consume_ident_bytes(bytes: &[u8], mut i: usize) -> usize {
    while let Some(&b) = bytes.get(i) {
        if b.is_ascii_alphanumeric() || b == b'_' {
            i += 1;
        } else {
            break;
        }
    }
    i
}

fn is_branch_keyword(ident: &[u8]) -> bool {
    matches!(
        ident,
        b"if"
            | b"else"
            | b"elif"
            | b"match"
            | b"for"
            | b"while"
            | b"loop"
            | b"case"
            | b"catch"
            | b"except"
    )
}

fn match_branch_operator(bytes: &[u8], i: usize) -> (bool, usize) {
    match bytes.get(i).copied() {
        Some(b'&') if bytes.get(i + 1) == Some(&b'&') => (true, 2),
        Some(b'|') if bytes.get(i + 1) == Some(&b'|') => (true, 2),
        Some(b'?') => {
            let width = if bytes.get(i + 1) == Some(&b'?') {
                2
            } else {
                1
            };
            (true, width)
        }
        _ => (false, 1),
    }
}

/// Parses `git log` output formatted with `COMMIT:<subject>` headers followed by
/// `--name-only` or `--numstat` file lines into `path -> (churn_commits, bugfix_commits)`.
#[must_use]
pub fn parse_git_log_stats(log_output: &str) -> BTreeMap<String, (usize, usize)> {
    let mut stats: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    let mut in_commit = false;
    let mut current_bugfix = false;
    let mut seen_in_commit: BTreeSet<String> = BTreeSet::new();

    for raw_line in log_output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(subject) = line.strip_prefix("COMMIT:") {
            in_commit = true;
            current_bugfix = is_bugfix_subject(subject);
            seen_in_commit.clear();
            continue;
        }
        if !in_commit {
            continue;
        }
        if let Some(path) = extract_log_file_path(line)
            && seen_in_commit.insert(path.clone())
        {
            let entry = stats.entry(path).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(1);
            if current_bugfix {
                entry.1 = entry.1.saturating_add(1);
            }
        }
    }

    stats
}

fn is_bugfix_subject(subject: &str) -> bool {
    let lower = subject.trim().to_ascii_lowercase();
    if lower.starts_with("fix:")
        || lower.starts_with("fix(")
        || lower.starts_with("hotfix:")
        || lower.starts_with("hotfix(")
        || lower.starts_with("revert:")
        || lower.starts_with("revert(")
    {
        return true;
    }
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| {
            matches!(
                word,
                "fix"
                    | "fixed"
                    | "fixes"
                    | "hotfix"
                    | "revert"
                    | "reverted"
                    | "bug"
                    | "bugs"
                    | "bugfix"
            )
        })
}

fn extract_log_file_path(line: &str) -> Option<String> {
    let raw_path = strip_numstat_columns(line);
    let unquoted = raw_path.trim().trim_matches('"');
    let slash_norm = unquoted.replace('\\', "/");
    let resolved = resolve_rename_target(&slash_norm);
    let clean = resolved.trim().trim_start_matches("./");
    if !is_safe_relative_path(clean) {
        return None;
    }
    Some(clean.to_string())
}

fn strip_numstat_columns(line: &str) -> &str {
    let mut parts = line.splitn(3, '\t');
    if let (Some(add_col), Some(del_col), Some(path_col)) =
        (parts.next(), parts.next(), parts.next())
        && is_numstat_counter(add_col)
        && is_numstat_counter(del_col)
    {
        return path_col;
    }
    line
}

fn is_numstat_counter(col: &str) -> bool {
    let trimmed = col.trim();
    trimmed == "-" || (!trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()))
}

fn resolve_rename_target(path: &str) -> String {
    if let (Some(open), Some(close)) = (path.find('{'), path.find('}'))
        && open < close
        && let Some(inner) = path.get(open + 1..close)
        && let Some((_, new_part)) = inner.split_once(" => ")
    {
        let prefix = path.get(..open).unwrap_or("");
        let suffix = path.get(close + 1..).unwrap_or("");
        return format!("{prefix}{}{suffix}", new_part.trim());
    }
    if let Some((_, right)) = path.split_once(" => ") {
        return right.trim().to_string();
    }
    path.to_string()
}

fn is_safe_relative_path(rel: &str) -> bool {
    if rel.is_empty() {
        return false;
    }
    let path = Path::new(rel);
    if path.is_absolute() {
        return false;
    }
    !path.components().any(|comp| {
        matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        )
    })
}

/// Scans `repo_root` git history over the last `days` days (`git log --since=<days>.days
/// --pretty=format:COMMIT:%s --name-only`), performs confined bounded file reads to measure
/// lexical branch density, and returns up to `limit` hotspots sorted descending by score
/// with deterministic lexicographical path tie-breaking.
pub fn scan_repo_hotspots(
    repo_root: &Path,
    days: u32,
    limit: usize,
) -> Result<Vec<FileHotspot>, CoreError> {
    if !repo_root.exists() {
        return Err(CoreError::NotFound(format!(
            "repository root does not exist: {}",
            repo_root.display()
        )));
    }
    let canon_root = repo_root.canonicalize()?;

    let since_arg = format!("--since={days}.days");
    let output = Command::new("git")
        .arg("-C")
        .arg(&canon_root)
        .args([
            "-c",
            "core.quotepath=false",
            "log",
            &since_arg,
            "--pretty=format:COMMIT:%s",
            "--name-only",
        ])
        .stdin(Stdio::null())
        .output()?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.contains("does not have any commits yet") {
            return Ok(Vec::new());
        }
        return Err(CoreError::NotFound(format!(
            "git log failed in {}: {}",
            repo_root.display(),
            stderr.trim()
        )));
    }

    if limit == 0 {
        return Ok(Vec::new());
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stats: Vec<(String, (usize, usize))> = parse_git_log_stats(&stdout).into_iter().collect();
    if stats.is_empty() {
        return Ok(Vec::new());
    }

    let mut hotspots: Vec<FileHotspot> =
        parallel_map_chunks(&stats, HOTSPOT_PARALLEL_CHUNK_SIZE, |(rel, counts)| {
            build_file_hotspot(&canon_root, rel, counts.0, counts.1)
        })
        .into_iter()
        .flatten()
        .collect();

    hotspots.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.path.cmp(&b.path))
    });
    if hotspots.len() > limit {
        hotspots.truncate(limit);
    }
    Ok(hotspots)
}

fn build_file_hotspot(
    canon_root: &Path,
    rel_path: &str,
    churn_commits: usize,
    bugfix_commits: usize,
) -> Option<FileHotspot> {
    let confined = canonicalize_confined(canon_root, Path::new(rel_path)).ok()?;
    let source = read_utf8_bounded_single_open(&confined, MAX_HOTSPOT_FILE_BYTES)?;
    let branch_tokens = lexical_branch_density(&source);
    let score = score_hotspot(churn_commits, bugfix_commits, branch_tokens);
    Some(FileHotspot {
        path: rel_path.to_string(),
        churn_commits,
        bugfix_commits,
        branch_tokens,
        score,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempRepo {
        path: PathBuf,
    }

    impl TempRepo {
        fn new(label: &str) -> Self {
            let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "interlinked-core-hotspot-{label}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn score_hotspot_applies_logarithmic_damping_and_bugfix_multiplier() {
        assert_eq!(score_hotspot(0, 0, 50), 0.0);
        assert_eq!(score_hotspot(5, 2, 0), 0.0);

        let exact = score_hotspot(4, 2, 19);
        let expected = 4.0 * (1.0 + 1.5 * 2.0) * (19.0_f64).ln_1p();
        assert!((exact - expected).abs() < 1e-12);

        // Logarithmic damping: 10x increase in branch tokens yields < 2.2x score increase,
        // so high-churn bugfix modules outrank giant low-churn generated tables.
        let giant_generated = score_hotspot(1, 0, 500);
        let active_buggy_module = score_hotspot(5, 3, 20);
        assert!(
            active_buggy_module > giant_generated,
            "expected buggy hotspot ({active_buggy_module}) > giant low-churn file ({giant_generated})"
        );
    }

    #[test]
    fn lexical_branch_density_skips_comment_lines_inline_comments_and_strings() {
        let snippet = "\
// if a && b || c { match x { _ => {} } }
   # if py_cond and while loop:
pub fn evaluate(x: i32, flag: Option<bool>) -> Option<i32> {
    let msg = \"if match while for && || ?\"; // if trailing && comment
    let ok = flag?;
    if x > 0 && ok {
        for i in 0..x {
            if i == 3 || i == 5 {
                return Some(i);
            }
        }
    } else {
        match x {
            0 => return Some(0),
            _ => {}
        }
    }
    let _ = msg;
    None
}
";
        // Active branches:
        // `flag?` (1)
        // `if` + `&&` (2)
        // `for` (1)
        // `if` + `||` (2)
        // `else` (1)
        // `match` (1)
        // Total = 8
        assert_eq!(lexical_branch_density(snippet), 8);
    }

    #[test]
    fn parse_git_log_stats_handles_name_only_numstat_renames_and_subjects() {
        let log = "\
COMMIT:fix(auth): guard empty bearer token
src/auth.rs
src/lib.rs
src/auth.rs

COMMIT:hotfix: prevent panic on malformed header
12\t4\tsrc/auth.rs
-\t-\tassets/logo.png

COMMIT:revert: roll back experimental cache
3\t9\tsrc/{old_cache.rs => cache.rs}

COMMIT:Resolve race bug in worker pool
src/pool.rs
../escaped.rs

COMMIT:feat: add test fixtures and debug telemetry
src/auth.rs
src/telemetry.rs
";

        let stats = parse_git_log_stats(log);
        assert_eq!(stats.get("src/auth.rs"), Some(&(3, 2)));
        assert_eq!(stats.get("src/lib.rs"), Some(&(1, 1)));
        assert_eq!(stats.get("assets/logo.png"), Some(&(1, 1)));
        assert_eq!(stats.get("src/cache.rs"), Some(&(1, 1)));
        assert_eq!(stats.get("src/pool.rs"), Some(&(1, 1)));
        // `fixtures` and `debug` must NOT false-positive as `fix` or `bug`!
        assert_eq!(stats.get("src/telemetry.rs"), Some(&(1, 0)));
        assert!(!stats.contains_key("../escaped.rs"));
    }

    #[test]
    fn scan_repo_hotspots_ranks_and_tie_breaks_deterministically() {
        let git_available = Command::new("git")
            .arg("--version")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !git_available {
            return;
        }

        let repo = TempRepo::new("git-scan");
        let run_git = |args: &[&str]| -> bool {
            Command::new("git")
                .arg("-C")
                .arg(&repo.path)
                .args(args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
        };

        if !run_git(&["init", "-q"])
            || !run_git(&["config", "user.email", "test@example.com"])
            || !run_git(&["config", "user.name", "Test"])
        {
            return;
        }

        // Unborn repo with 0 commits returns empty Vec cleanly
        assert!(scan_repo_hotspots(&repo.path, 30, 10).unwrap().is_empty());

        fs::create_dir_all(repo.path.join("src")).unwrap();
        let branchy = "pub fn f(x: i32) -> i32 { if x > 0 && x < 10 { x } else { 0 } }\n";
        fs::write(repo.path.join("src/b_tie.rs"), branchy).unwrap();
        fs::write(repo.path.join("src/a_tie.rs"), branchy).unwrap();
        fs::write(repo.path.join("src/hot.rs"), branchy).unwrap();

        assert!(run_git(&["add", "."]));
        assert!(run_git(&["commit", "-q", "-m", "feat: initial modules"]));

        fs::write(
            repo.path.join("src/hot.rs"),
            "pub fn f(x: i32) -> i32 { if x > 0 && x < 10 || x == 42 { x } else { 0 } }\n",
        )
        .unwrap();
        assert!(run_git(&["add", "src/hot.rs"]));
        assert!(run_git(&["commit", "-q", "-m", "fix: handle 42 edge case"]));

        let all = scan_repo_hotspots(&repo.path, 30, 10).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].path, "src/hot.rs");
        assert_eq!(all[0].churn_commits, 2);
        assert_eq!(all[0].bugfix_commits, 1);
        // Deterministic ascending path tie-break on equal scores:
        assert_eq!(all[1].path, "src/a_tie.rs");
        assert_eq!(all[2].path, "src/b_tie.rs");

        let top1 = scan_repo_hotspots(&repo.path, 30, 1).unwrap();
        assert_eq!(top1.len(), 1);
        let json = top1[0].to_json();
        assert_eq!(
            json.get("path").and_then(JsonValue::as_str),
            Some("src/hot.rs")
        );
        assert_eq!(
            json.get("churnCommits").and_then(JsonValue::as_i64),
            Some(2)
        );
        assert_eq!(
            json.get("bugfixCommits").and_then(JsonValue::as_i64),
            Some(1)
        );
    }
}
