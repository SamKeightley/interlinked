//! High-throughput repository file discovery (`git ls-files -z` index fast-path with
//! iterative `file_type()` fallback), single-open zero-copy bounded UTF-8 file reader,
//! and USL-bounded lock-free `std::thread::scope` work-stealing parallel chunk mapper.

use std::collections::BTreeSet;
#[cfg(windows)]
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use crate::util::resolve_git_common_dir;

const BINARY_PROBE_BYTES: usize = 8192;
const MAX_USL_WORKER_THREADS: usize = 16;

/// Outcome of reading a bounded text file with a single OS handle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadTextOutcome {
    /// Decoded UTF-8 (or lossy Latin-1/ISO-8859-1 fallback) text with zero NUL bytes in first 8 KiB.
    Text(String),
    /// Non-binary regular file exceeding `max_bytes` (`actual_bytes`).
    Oversized(u64),
    /// Missing, directory, unreadable, or binary file (NUL byte within first 8 KiB).
    BinaryOrUnreadable,
}

/// Opens `path` with a single OS handle (`1` `CreateFileW` / `open` syscall), probes the first
/// 8 KiB for binary NUL bytes, reports `Oversized(len)` when a non-binary file exceeds `max_bytes`,
/// and decodes UTF-8 zero-copy (with `from_utf8_lossy` fallback for legacy ISO-8859-1 files).
#[must_use]
pub fn read_text_bounded_with_outcome(path: &Path, max_bytes: u64) -> ReadTextOutcome {
    let Ok(mut file) = File::open(path) else {
        return ReadTextOutcome::BinaryOrUnreadable;
    };
    let Ok(meta) = file.metadata() else {
        return ReadTextOutcome::BinaryOrUnreadable;
    };
    if !meta.is_file() {
        return ReadTextOutcome::BinaryOrUnreadable;
    }
    let file_len = meta.len();
    if file_len > max_bytes {
        let mut probe = [0u8; BINARY_PROBE_BYTES];
        let Ok(n) = (&mut file).take(BINARY_PROBE_BYTES as u64).read(&mut probe) else {
            return ReadTextOutcome::BinaryOrUnreadable;
        };
        if probe[..n].contains(&0) {
            return ReadTextOutcome::BinaryOrUnreadable;
        }
        return ReadTextOutcome::Oversized(file_len);
    }
    let Ok(cap) = usize::try_from(file_len) else {
        return ReadTextOutcome::Oversized(file_len);
    };
    let mut raw = Vec::with_capacity(cap.saturating_add(1));
    let limit = max_bytes.saturating_add(1);
    if file.take(limit).read_to_end(&mut raw).is_err() {
        return ReadTextOutcome::BinaryOrUnreadable;
    }
    let probe_end = raw.len().min(BINARY_PROBE_BYTES);
    if raw.get(..probe_end).is_some_and(|s| s.contains(&0)) {
        return ReadTextOutcome::BinaryOrUnreadable;
    }
    if u64::try_from(raw.len()).is_ok_and(|n| n > max_bytes) {
        return ReadTextOutcome::Oversized(raw.len() as u64);
    }
    let text = match String::from_utf8(raw) {
        Ok(s) => s,
        Err(err) => String::from_utf8_lossy(&err.into_bytes()).into_owned(),
    };
    ReadTextOutcome::Text(text)
}

/// Opens `path` with a single OS handle (`1` `CreateFileW` / `open` syscall), verifies it is
/// a regular file `<= max_bytes`, rejects binary NUL bytes in the first 8 KiB, and transfers
/// the buffer directly into `String::from_utf8` (with lossy ISO-8859-1 fallback).
#[must_use]
pub fn read_utf8_bounded_single_open(path: &Path, max_bytes: u64) -> Option<String> {
    match read_text_bounded_with_outcome(path, max_bytes) {
        ReadTextOutcome::Text(s) => Some(s),
        ReadTextOutcome::Oversized(_) | ReadTextOutcome::BinaryOrUnreadable => None,
    }
}

/// Normalizes, deduplicates, and filters `candidates` down to clean, non-symlink regular files
/// under `repo_root` in `$O(|candidates|)$` without enumerating the full repository tree.
#[must_use]
pub fn filter_existing_rel_paths(
    repo_root: &Path,
    candidates: &[String],
    skip_dirs: &[&str],
) -> Vec<String> {
    let is_kit_root = is_interlinked_kit_root(repo_root);
    let mut set = BTreeSet::new();
    for raw in candidates {
        let norm = raw.trim().replace('\\', "/");
        let rel = norm.trim_start_matches("./");
        if !is_clean_tracked_rel_path(rel, skip_dirs, is_kit_root) {
            continue;
        }
        let full = repo_root.join(rel);
        if let Ok(meta) = fs::symlink_metadata(&full)
            && !meta.file_type().is_symlink()
            && meta.is_file()
        {
            set.insert(rel.to_string());
        }
    }
    set.into_iter().collect()
}

fn is_interlinked_kit_root(repo_root: &Path) -> bool {
    repo_root.join("manifest.json").is_file()
        && repo_root.join("templates/core/AGENTS.md").is_file()
}

/// Lists non-symlink repository-relative POSIX file paths under `repo_root`, skipping any
/// directory component in `skip_dirs`.
///
/// Uses Git's memory-mapped `.git/index` (`git ls-files -z -s` + `--others --exclude-standard`)
/// whenever `repo_root` is a Git worktree so `.gitignore` rules, tracked symlinks (`120000`),
/// and submodules (`160000`) are filtered without per-directory `readdir` or per-file `stat`
/// storms on `80k–200k`-file monorepos (Linux kernel, LLVM, Nixpkgs). Falls back seamlessly
/// to an iterative stack-based filesystem walk when `git` is unavailable or outside a Git repo.
#[must_use]
pub fn list_repo_files(repo_root: &Path, skip_dirs: &[&str]) -> Vec<String> {
    if resolve_git_common_dir(repo_root).is_some()
        && let Some(files) = try_git_list_repo_files(repo_root, skip_dirs)
    {
        return files;
    }
    walk_repo_files_iterative(repo_root, skip_dirs)
}

fn try_git_list_repo_files(repo_root: &Path, skip_dirs: &[&str]) -> Option<Vec<String>> {
    let (staged_res, others_res) = std::thread::scope(|scope| {
        let staged_handle = scope.spawn(|| {
            Command::new("git")
                .arg("-C")
                .arg(repo_root)
                .args(["-c", "core.quotepath=false", "ls-files", "-z", "-s"])
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
                .ok()
                .filter(|out| out.status.success())
        });

        let others_handle = scope.spawn(|| {
            let mut others_cmd = Command::new("git");
            others_cmd.arg("-C").arg(repo_root).args([
                "-c",
                "core.quotepath=false",
                "ls-files",
                "-z",
                "--others",
                "--exclude-standard",
            ]);
            for d in skip_dirs {
                if !d.is_empty() && *d != ".git" {
                    others_cmd.arg(format!("--exclude={d}/"));
                }
            }
            others_cmd
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
                .ok()
                .filter(|out| out.status.success())
        });

        (
            staged_handle.join().ok().flatten(),
            others_handle.join().ok().flatten(),
        )
    });

    let staged_out = staged_res?;
    let others_out = others_res?;

    let is_kit_root = is_interlinked_kit_root(repo_root);
    let mut set = BTreeSet::new();
    parse_git_staged_nul(&staged_out.stdout, skip_dirs, is_kit_root, &mut set);
    parse_git_others_nul(repo_root, &others_out.stdout, skip_dirs, &mut set);
    Some(dedup_case_collisions_for_host(set))
}

#[cfg(windows)]
fn dedup_case_collisions_for_host(set: BTreeSet<String>) -> Vec<String> {
    let mut seen_lower = HashSet::with_capacity(set.len());
    let mut out = Vec::with_capacity(set.len());
    for p in set {
        if seen_lower.insert(p.to_ascii_lowercase()) {
            out.push(p);
        }
    }
    out
}

#[cfg(not(windows))]
fn dedup_case_collisions_for_host(set: BTreeSet<String>) -> Vec<String> {
    set.into_iter().collect()
}

fn parse_git_staged_nul(
    buf: &[u8],
    skip_dirs: &[&str],
    is_kit_root: bool,
    out: &mut BTreeSet<String>,
) {
    for rec in buf.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let Ok(text) = std::str::from_utf8(rec) else {
            continue;
        };
        // Format: "<mode> <sha> <stage>\t<path>"
        let Some((meta, rel_path)) = text.split_once('\t') else {
            continue;
        };
        let mode = meta.split_whitespace().next().unwrap_or("");
        // Only regular files (100644, 100755); skip tracked symlinks (120000) & gitlinks (160000).
        if !matches!(mode, "100644" | "100755") {
            continue;
        }
        if is_clean_tracked_rel_path(rel_path, skip_dirs, is_kit_root) {
            out.insert(rel_path.to_string());
        }
    }
}

fn is_ambiguous_root_only_skip_dir(seg: &str) -> bool {
    matches!(seg, "target" | "build" | "dist" | "coverage" | "out")
}

fn is_clean_tracked_rel_path(rel_posix: &str, skip_dirs: &[&str], is_kit_root: bool) -> bool {
    if rel_posix.is_empty() || rel_posix.starts_with('/') || rel_posix.contains('\\') {
        return false;
    }
    let mut seg_iter = rel_posix.split('/').peekable();
    let mut depth = 0usize;
    while let Some(seg) = seg_iter.next() {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
        let is_parent_dir = seg_iter.peek().is_some();
        if is_parent_dir && skip_dirs.contains(&seg) {
            if seg == "templates" {
                if is_kit_root && depth == 0 {
                    return false;
                }
            } else if depth == 0 || !is_ambiguous_root_only_skip_dir(seg) {
                return false;
            }
        }
        depth += 1;
    }
    true
}

fn parse_git_others_nul(
    repo_root: &Path,
    buf: &[u8],
    skip_dirs: &[&str],
    out: &mut BTreeSet<String>,
) {
    for rec in buf.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let Ok(rel_path) = std::str::from_utf8(rec) else {
            continue;
        };
        if !is_clean_non_skipped_rel_path(rel_path, skip_dirs) {
            continue;
        }
        let full = repo_root.join(rel_path);
        if let Ok(meta) = fs::symlink_metadata(&full)
            && !meta.file_type().is_symlink()
            && meta.is_file()
        {
            out.insert(rel_path.to_string());
        }
    }
}

fn is_clean_non_skipped_rel_path(rel_posix: &str, skip_dirs: &[&str]) -> bool {
    if rel_posix.is_empty() || rel_posix.starts_with('/') || rel_posix.contains('\\') {
        return false;
    }
    let mut seg_iter = rel_posix.split('/').peekable();
    while let Some(seg) = seg_iter.next() {
        if seg.is_empty() || seg == "." || seg == ".." {
            return false;
        }
        let is_parent_dir = seg_iter.peek().is_some();
        if is_parent_dir && skip_dirs.contains(&seg) {
            return false;
        }
    }
    true
}

fn walk_repo_files_iterative(repo_root: &Path, skip_dirs: &[&str]) -> Vec<String> {
    let mut files = Vec::new();
    let mut stack: Vec<PathBuf> = vec![repo_root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if ft.is_dir() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if !skip_dirs.contains(&name_str.as_ref()) {
                    stack.push(path);
                }
            } else if ft.is_file()
                && let Ok(rel) = path.strip_prefix(repo_root)
            {
                files.push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
    }

    files.sort();
    files
}

/// Returns modified, staged, renamed, or untracked relative POSIX paths from
/// `git status --porcelain=v1 -z -uall`, or `None` if `repo_root` is not a Git worktree.
#[must_use]
pub fn git_dirty_rel_paths(repo_root: &Path) -> Option<Vec<String>> {
    let _ = resolve_git_common_dir(repo_root)?;
    let out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .args([
            "-c",
            "core.quotepath=false",
            "status",
            "--porcelain=v1",
            "-z",
            "-uall",
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(parse_porcelain_v1_nul(&out.stdout))
}

fn parse_porcelain_v1_nul(buf: &[u8]) -> Vec<String> {
    let mut paths = BTreeSet::new();
    let mut fields = buf.split(|&b| b == 0);

    while let Some(raw) = fields.next() {
        if raw.len() < 4 {
            continue;
        }
        let Ok(entry) = std::str::from_utf8(raw) else {
            continue;
        };
        let status = entry.get(..2).unwrap_or("");
        let path_part = entry.get(3..).unwrap_or("");
        insert_safe_porcelain_path(path_part, &mut paths);

        // In porcelain v1 `-z`, rename (`R`) and copy (`C`) emit the origin path in the next NUL field.
        if (status.starts_with('R')
            || status.ends_with('R')
            || status.starts_with('C')
            || status.ends_with('C'))
            && let Some(orig_raw) = fields.next()
            && let Ok(orig) = std::str::from_utf8(orig_raw)
        {
            insert_safe_porcelain_path(orig, &mut paths);
        }
    }

    paths.into_iter().collect()
}

fn insert_safe_porcelain_path(raw: &str, out: &mut BTreeSet<String>) {
    let norm = raw.trim().replace('\\', "/");
    let clean = norm.trim_start_matches("./");
    if clean.is_empty() {
        return;
    }
    let p = Path::new(clean);
    if p.is_absolute() {
        return;
    }
    for comp in p.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return;
        }
    }
    out.insert(clean.to_string());
}

/// Computes USL-bounded worker thread count (`1..=16`) scaled to item volume and `chunk_size`.
#[must_use]
pub fn worker_thread_count(total_items: usize, chunk_size: usize) -> usize {
    let step = chunk_size.max(1);
    if total_items <= step {
        return 1;
    }
    let hw = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, MAX_USL_WORKER_THREADS);
    let max_useful = total_items.div_ceil(step);
    hw.min(max_useful).max(1)
}

/// Lock-free work-stealing parallel mapper over `items` in `chunk_size` batches.
///
/// Preserves exact `0..items.len()` deterministic input order regardless of thread scheduling,
/// and runs inline with zero thread-spawn overhead when `items.len() <= chunk_size`.
pub fn parallel_map_chunks<T, R, F>(items: &[T], chunk_size: usize, f: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    let step = chunk_size.max(1);
    let n_threads = worker_thread_count(items.len(), step);
    if n_threads <= 1 {
        return items.iter().map(&f).collect();
    }

    let cursor = AtomicUsize::new(0);
    let f_ref = &f;

    let mut all_batches: Vec<(usize, Vec<R>)> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(n_threads);
        for _ in 0..n_threads {
            let cursor_ref = &cursor;
            handles.push(scope.spawn(move || {
                let mut local_batches = Vec::new();
                loop {
                    let start = cursor_ref.fetch_add(step, Ordering::Relaxed);
                    if start >= items.len() {
                        break;
                    }
                    let end = (start + step).min(items.len());
                    let Some(slice) = items.get(start..end) else {
                        break;
                    };
                    let mut batch_out = Vec::with_capacity(slice.len());
                    for item in slice {
                        batch_out.push(f_ref(item));
                    }
                    local_batches.push((start, batch_out));
                }
                local_batches
            }));
        }

        let mut merged = Vec::new();
        for h in handles {
            if let Ok(mut worker_batches) = h.join() {
                merged.append(&mut worker_batches);
            }
        }
        merged
    });

    all_batches.sort_by_key(|(start, _)| *start);
    let mut out = Vec::with_capacity(items.len());
    for (_, mut batch) in all_batches {
        out.append(&mut batch);
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrd};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = SEQ.fetch_add(1, AtomicOrd::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "interlinked-core-fswalk-{label}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn parallel_map_chunks_preserves_exact_deterministic_order() {
        let items: Vec<usize> = (0..1000).collect();
        let mapped = parallel_map_chunks(&items, 17, |&x| x * 3 + 1);
        let expected: Vec<usize> = items.iter().map(|&x| x * 3 + 1).collect();
        assert_eq!(mapped, expected);
    }

    #[test]
    fn read_utf8_bounded_single_open_enforces_size_and_nul_guards() {
        let dir = TempDir::new("bounded-read");
        let ok_file = dir.path.join("hello.rs");
        fs::write(&ok_file, "pub fn answer() -> u32 { 42 }\n").unwrap();
        assert_eq!(
            read_utf8_bounded_single_open(&ok_file, 1024).as_deref(),
            Some("pub fn answer() -> u32 { 42 }\n")
        );
        assert!(read_utf8_bounded_single_open(&ok_file, 8).is_none());

        let bin_file = dir.path.join("blob.bin");
        fs::write(&bin_file, b"abc\0def").unwrap();
        assert!(read_utf8_bounded_single_open(&bin_file, 1024).is_none());

        // Legacy ISO-8859-1 / Latin-1 source text (no NUL bytes) decodes lossily instead of dropping
        let latin1_file = dir.path.join("legacy_driver.c");
        fs::write(
            &latin1_file,
            b"/* Copyright \xa9 1998 */\nint init_drv(void) { return 0; }\n",
        )
        .unwrap();
        let decoded = read_utf8_bounded_single_open(&latin1_file, 1024).unwrap();
        assert!(decoded.contains("int init_drv(void)"));
    }

    #[test]
    fn list_repo_files_and_porcelain_parser_handle_fallback_and_renames() {
        let dir = TempDir::new("walk");
        fs::create_dir_all(dir.path.join("src")).unwrap();
        fs::create_dir_all(dir.path.join("target")).unwrap();
        fs::write(dir.path.join("src/lib.rs"), "// lib").unwrap();
        fs::write(dir.path.join("target/ignored.rs"), "// skip").unwrap();

        let listed = list_repo_files(&dir.path, &["target", ".git"]);
        assert_eq!(listed, vec!["src/lib.rs".to_string()]);

        let sample_porcelain = b" M src/lib.rs\0R  src/new.rs\0src/old.rs\0?? docs/note.md\0";
        let dirty = parse_porcelain_v1_nul(sample_porcelain);
        assert_eq!(
            dirty,
            vec![
                "docs/note.md".to_string(),
                "src/lib.rs".to_string(),
                "src/new.rs".to_string(),
                "src/old.rs".to_string(),
            ]
        );
    }

    #[test]
    fn list_repo_files_git_fast_path_merges_tracked_and_untracked_while_pruning_skip_dirs() {
        let dir = TempDir::new("git-walk-fast-path");
        let init_ok = Command::new("git")
            .arg("-C")
            .arg(&dir.path)
            .args(["init", "-q"])
            .status()
            .is_ok_and(|s| s.success());
        if !init_ok {
            return;
        }
        fs::create_dir_all(dir.path.join("src")).unwrap();
        fs::create_dir_all(dir.path.join("drivers/target")).unwrap();
        fs::create_dir_all(dir.path.join("rustdoc")).unwrap();
        fs::create_dir_all(dir.path.join("target")).unwrap();
        fs::write(dir.path.join("src/keep.rs"), "pub fn keep() {}\n").unwrap();
        fs::write(
            dir.path.join("drivers/target/scsi.c"),
            "int scsi() { return 0; }\n",
        )
        .unwrap();
        fs::write(dir.path.join("rustdoc/tracked_doc.js"), "// tracked gen\n").unwrap();
        fs::write(
            dir.path.join("target/untracked_gen.rs"),
            "// untracked gen\n",
        )
        .unwrap();

        let add_ok = Command::new("git")
            .arg("-C")
            .arg(&dir.path)
            .args([
                "-c",
                "core.autocrlf=false",
                "add",
                "src/keep.rs",
                "drivers/target/scsi.c",
                "rustdoc/tracked_doc.js",
            ])
            .status()
            .is_ok_and(|s| s.success());
        assert!(add_ok);

        fs::write(dir.path.join("src/untracked.rs"), "pub fn extra() {}\n").unwrap();

        let listed = list_repo_files(&dir.path, &[".git", "rustdoc", "target"]);
        assert_eq!(
            listed,
            vec![
                "drivers/target/scsi.c".to_string(),
                "src/keep.rs".to_string(),
                "src/untracked.rs".to_string()
            ]
        );
    }
}
