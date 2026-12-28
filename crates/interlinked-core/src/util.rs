//! Path confinement, atomic LF file writes, advisory file locks, Git worktree discovery, and UTC timestamps.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::CoreError;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
const STALE_LOCK_SECS: u64 = 30;
const LOCK_BACKOFF_MS: &[u64] = &[
    2, 4, 8, 12, 16, 20, 25, 30, 40, 50, 60, 75, 90, 110, 130, 150, 175, 200, 250,
];

pub fn home_dir() -> Option<PathBuf> {
    if let Ok(home) = env::var("HOME")
        && !home.trim().is_empty()
    {
        return Some(PathBuf::from(home));
    }
    if let Ok(profile) = env::var("USERPROFILE")
        && !profile.trim().is_empty()
    {
        return Some(PathBuf::from(profile));
    }
    None
}

pub fn interlinked_home() -> PathBuf {
    if let Ok(custom) = env::var("INTERLINKED_HOME")
        && !custom.trim().is_empty()
    {
        return PathBuf::from(custom);
    }
    home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".interlinked")
}

/// Normalizes CRLF (`\r\n`) and lone CR (`\r`) line endings to LF (`\n`).
#[must_use]
pub fn normalize_lf(input: &str) -> String {
    if !input.contains('\r') {
        return input.to_string();
    }
    input.replace("\r\n", "\n").replace('\r', "\n")
}

/// Resolves `rel` strictly inside `root`, rejecting `..`, absolute escapes, and symlink escapes.
pub fn canonicalize_confined(root: &Path, rel: &Path) -> Result<PathBuf, CoreError> {
    if rel.is_absolute() {
        return Err(CoreError::PathEscape(format!(
            "absolute path not allowed: {}",
            rel.display()
        )));
    }
    for comp in rel.components() {
        if matches!(
            comp,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(CoreError::PathEscape(format!(
                "path traversal not allowed: {}",
                rel.display()
            )));
        }
    }
    let canon_root = root.canonicalize()?;
    let joined = canon_root.join(rel);
    if joined.exists() {
        let canon_target = joined.canonicalize()?;
        if !canon_target.starts_with(&canon_root) {
            return Err(CoreError::PathEscape(format!(
                "symlink escape outside root: {}",
                rel.display()
            )));
        }
        return Ok(canon_target);
    }
    // Verify nearest existing ancestor does not escape `canon_root` via symlink.
    let mut probe = joined.parent();
    while let Some(ancestor) = probe {
        if ancestor.exists() {
            let canon_anc = ancestor.canonicalize()?;
            if !canon_anc.starts_with(&canon_root) {
                return Err(CoreError::PathEscape(format!(
                    "symlink ancestor escape outside root: {}",
                    rel.display()
                )));
            }
            break;
        }
        probe = ancestor.parent();
    }
    Ok(joined)
}

pub fn atomic_write_lf(path: &Path, content: &str) -> Result<(), CoreError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let normalized = normalize_lf(content);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("interlinked");
    let tmp_name = format!(".{base_name}.{pid}.{nanos}.{seq}.tmp");
    let tmp_path = path.with_file_name(tmp_name);
    fs::write(&tmp_path, normalized.as_bytes())?;
    commit_atomic_rename(&tmp_path, path)
}

fn commit_atomic_rename(tmp_path: &Path, dest: &Path) -> Result<(), CoreError> {
    if fs::rename(tmp_path, dest).is_ok() {
        return Ok(());
    }
    for delay_ms in [2_u64, 5, 10, 20] {
        thread::sleep(Duration::from_millis(delay_ms));
        if fs::rename(tmp_path, dest).is_ok() {
            return Ok(());
        }
    }
    let _ = fs::remove_file(dest);
    if let Err(err) = fs::rename(tmp_path, dest) {
        let _ = fs::remove_file(tmp_path);
        return Err(CoreError::Io(err));
    }
    Ok(())
}

/// RAII advisory lockfile guard that removes `lock_path` on drop.
#[derive(Debug)]
pub struct FileLockGuard {
    lock_path: PathBuf,
}

impl FileLockGuard {
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.lock_path
    }
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let retired = self.lock_path.with_extension(format!("del.{pid}.{seq}"));
        if fs::rename(&self.lock_path, &retired).is_ok() {
            let _ = fs::remove_file(&retired);
        } else {
            let _ = fs::remove_file(&self.lock_path);
        }
    }
}

/// Acquires an exclusive advisory lockfile at `lock_path`, retrying for up to ~250ms
/// and reclaiming stale lockfiles older than 30 seconds.
pub fn acquire_advisory_lock(lock_path: &Path) -> Result<FileLockGuard, CoreError> {
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    for &delay_ms in LOCK_BACKOFF_MS {
        match try_create_lockfile(lock_path) {
            Ok(()) => {
                return Ok(FileLockGuard {
                    lock_path: lock_path.to_path_buf(),
                });
            }
            Err(err)
                if err.kind() == io::ErrorKind::AlreadyExists
                    || (cfg!(windows) && err.kind() == io::ErrorKind::PermissionDenied) =>
            {
                if is_stale_lockfile(lock_path, Duration::from_secs(STALE_LOCK_SECS)) {
                    let _ = fs::remove_file(lock_path);
                    if try_create_lockfile(lock_path).is_ok() {
                        return Ok(FileLockGuard {
                            lock_path: lock_path.to_path_buf(),
                        });
                    }
                }
                thread::sleep(Duration::from_millis(delay_ms));
            }
            Err(err) => return Err(CoreError::Io(err)),
        }
    }

    if is_stale_lockfile(lock_path, Duration::from_secs(STALE_LOCK_SECS)) {
        let _ = fs::remove_file(lock_path);
    }
    try_create_lockfile(lock_path)?;
    Ok(FileLockGuard {
        lock_path: lock_path.to_path_buf(),
    })
}

fn try_create_lockfile(lock_path: &Path) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(lock_path)?;
    let pid = std::process::id();
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let _ = writeln!(file, "pid={pid}\nts={ts}");
    Ok(())
}

fn is_stale_lockfile(lock_path: &Path, max_age: Duration) -> bool {
    let Ok(meta) = fs::metadata(lock_path) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    SystemTime::now()
        .duration_since(modified)
        .is_ok_and(|age| age > max_age)
}

/// Resolves the active Git directory for `repo_root`, supporting both standard `.git/`
/// directories and Git worktrees/submodules where `.git` is a `gitdir: <path>` pointer file.
#[must_use]
pub fn resolve_git_dir(repo_root: &Path) -> Option<PathBuf> {
    let dot_git = repo_root.join(".git");
    if dot_git.is_dir() {
        return Some(dot_git);
    }
    if !dot_git.is_file() {
        return None;
    }
    let raw = fs::read_to_string(&dot_git).ok()?;
    let target = raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())?
        .strip_prefix("gitdir:")?
        .trim();
    if target.is_empty() {
        return None;
    }
    let candidate = Path::new(target);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        repo_root.join(candidate)
    };
    let normalized = normalize_lexical_path(&joined);
    normalized.is_dir().then_some(normalized)
}

/// Resolves the shared Git common directory (`<gitdir>/commondir` in worktrees, or `.git/`).
#[must_use]
pub fn resolve_git_common_dir(repo_root: &Path) -> Option<PathBuf> {
    let git_dir = resolve_git_dir(repo_root)?;
    let commondir_file = git_dir.join("commondir");
    if commondir_file.is_file()
        && let Ok(raw) = fs::read_to_string(&commondir_file)
    {
        let rel_or_abs = raw.trim();
        if !rel_or_abs.is_empty() {
            let p = Path::new(rel_or_abs);
            let joined = if p.is_absolute() {
                p.to_path_buf()
            } else {
                git_dir.join(p)
            };
            let normalized = normalize_lexical_path(&joined);
            if normalized.is_dir() {
                return Some(normalized);
            }
        }
    }
    Some(git_dir)
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Ensures `rel_entry` is ignored via `<git-common-dir>/info/exclude` if `.gitignore` does not already list it.
pub fn ensure_git_exclude(repo_root: &Path, rel_entry: &str) {
    let gitignore = repo_root.join(".gitignore");
    if let Ok(text) = fs::read_to_string(&gitignore)
        && text.lines().any(|l| l.trim() == rel_entry)
    {
        return;
    }
    let Some(git_common_dir) = resolve_git_common_dir(repo_root) else {
        return;
    };
    let exclude = git_common_dir.join("info").join("exclude");
    let current = fs::read_to_string(&exclude).unwrap_or_default();
    if current.lines().any(|l| l.trim() == rel_entry) {
        return;
    }
    let mut updated = current;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(rel_entry);
    updated.push('\n');
    let _ = atomic_write_lf(&exclude, &updated);
}

/// Pure-std UTC ISO-8601 timestamp (`YYYY-MM-DDTHH:MM:SSZ`) using Howard Hinnant's civil algorithm.
pub fn utc_now_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_utc(secs)
}

pub fn format_unix_utc(secs: u64) -> String {
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = u64::try_from(z - era * 146_097).unwrap_or(0);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn make_temp_dir(label: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "interlinked-core-util-{label}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn formats_known_utc_epochs() {
        assert_eq!(format_unix_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_utc(1_704_067_200), "2024-01-01T00:00:00Z");
    }

    #[test]
    fn normalizes_crlf_and_lone_cr_and_writes_atomically() {
        assert_eq!(normalize_lf("a\r\nb\rc\n"), "a\nb\nc\n");
        let dir = make_temp_dir("atomic-lf");
        let target = dir.join("nested/sample.txt");
        atomic_write_lf(&target, "line1\r\nline2\rline3\r\n").unwrap();
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "line1\nline2\nline3\n"
        );
        atomic_write_lf(&target, "overwritten\r\n").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "overwritten\n");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn blocks_parent_dir_traversal() {
        let cwd = env::current_dir().unwrap();
        assert!(canonicalize_confined(&cwd, Path::new("../outside")).is_err());
    }

    #[test]
    fn advisory_lock_excludes_concurrent_acquire_and_releases_on_drop() {
        let dir = make_temp_dir("lock");
        let lock_path = dir.join("locks/state.lock");
        {
            let guard = acquire_advisory_lock(&lock_path).unwrap();
            assert!(guard.path().is_file());
            // Second acquire while fresh lock is held must time out with AlreadyExists
            let second = acquire_advisory_lock(&lock_path);
            assert!(second.is_err());
        }
        assert!(!lock_path.exists());
        let reacquired = acquire_advisory_lock(&lock_path).unwrap();
        assert!(reacquired.path().is_file());
        drop(reacquired);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolves_standard_git_dir_and_worktree_commondir() {
        let dir = make_temp_dir("worktree");
        let main_repo = dir.join("main");
        let main_git = main_repo.join(".git");
        let wt_gitdir = main_git.join("worktrees").join("feature-a");
        fs::create_dir_all(&wt_gitdir).unwrap();
        fs::write(wt_gitdir.join("commondir"), "../..\n").unwrap();

        // Standard repo
        assert_eq!(resolve_git_dir(&main_repo), Some(main_git.clone()));
        assert_eq!(resolve_git_common_dir(&main_repo), Some(main_git.clone()));

        // Linked worktree with relative `gitdir:` pointer file
        let wt_root = dir.join("wt-feature-a");
        fs::create_dir_all(&wt_root).unwrap();
        fs::write(
            wt_root.join(".git"),
            "gitdir: ../main/.git/worktrees/feature-a\n",
        )
        .unwrap();

        assert_eq!(resolve_git_dir(&wt_root), Some(wt_gitdir));
        assert_eq!(resolve_git_common_dir(&wt_root), Some(main_git.clone()));

        // ensure_git_exclude writes into `<common-dir>/info/exclude`
        ensure_git_exclude(&wt_root, ".agents/.receipt.json");
        let exclude_text = fs::read_to_string(main_git.join("info/exclude")).unwrap();
        assert!(exclude_text.contains(".agents/.receipt.json"));

        let _ = fs::remove_dir_all(&dir);
    }
}
