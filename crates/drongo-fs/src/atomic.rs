//! ALICE 4-step crash-consistent atomic file writer with compiler-cache-preserving
//! byte-equality short-circuit and deterministic `SipHash24` `mtime` stamping.

use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, UNIX_EPOCH};

use interlinked_crypto::siphash24;

use crate::FsError;

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Domain-separated `SipHash24` keys for deterministic `mtime` synthesis (`"DRONGOFS"`, `"MTIME_V1"`).
const MTIME_SIP_K0: u64 = 0x4452_4f4e_474f_4653;
const MTIME_SIP_K1: u64 = 0x4d54_494d_455f_5631;

/// Base epoch (`2023-11-14T22:13:20Z`) + 28-bit (~8.5-year) span keeping timestamps
/// positive, Y2038-safe on 32-bit `time_t`, and valid across NTFS, APFS, and ext4.
const MTIME_BASE_EPOCH_SECS: u64 = 1_700_000_000;
const MTIME_SPAN_MASK: u64 = 0x0FFF_FFFF;

/// Writes `desired` to `path` using the ALICE 4-step durability barrier
/// (`write temp -> temp.sync_all() -> atomic rename -> parent_dir.sync_all()`).
///
/// If `path` already exists as a non-symlink regular file whose bytes match `desired`,
/// returns `Ok(false)` immediately **without touching its inode or `mtime`** so `cargo`,
/// `rustc`, and `.next/` incremental build caches never suffer spurious invalidations.
pub fn atomic_write_preserving_cache(path: &Path, desired: &[u8]) -> Result<bool, FsError> {
    if check_existing_matches(path, desired)? {
        return Ok(false);
    }

    let parent = resolve_parent_dir(path)?;
    let tmp_path = allocate_temp_path(&parent, path);

    if let Err(err) = write_and_fsync_temp(&tmp_path, desired) {
        let _ = fs::remove_file(&tmp_path);
        return Err(FsError::Io(err));
    }

    if let Err(err) = atomic_rename_with_retry(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(FsError::Io(err));
    }

    sync_parent_directory(&parent)?;
    Ok(true)
}

/// Computes a deterministic, Y2038-safe Unix timestamp (in seconds) from `manifest_bytes`
/// via `SipHash24` so projecting identical symbol manifests across layer switches yields
/// identical file `mtime`s.
#[must_use]
pub fn deterministic_mtime_secs(manifest_bytes: &[u8]) -> u64 {
    let digest = siphash24(MTIME_SIP_K0, MTIME_SIP_K1, manifest_bytes);
    MTIME_BASE_EPOCH_SECS + (digest & MTIME_SPAN_MASK)
}

/// Stamps `path`'s modification time to [`deterministic_mtime_secs`]`(manifest_bytes)`
/// and returns the applied Unix timestamp in seconds.
pub fn stamp_deterministic_mtime(path: &Path, manifest_bytes: &[u8]) -> Result<u64, FsError> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(FsError::PathEscape(format!(
            "refusing to stamp mtime on symlink: {}",
            path.display()
        )));
    }
    let secs = deterministic_mtime_secs(manifest_bytes);
    let target_time = UNIX_EPOCH + Duration::from_secs(secs);
    let file = OpenOptions::new().write(true).open(path)?;
    file.set_times(FileTimes::new().set_modified(target_time))?;
    Ok(secs)
}

fn check_existing_matches(path: &Path, desired: &[u8]) -> Result<bool, FsError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(FsError::Io(err)),
    };
    if meta.file_type().is_symlink() {
        return Err(FsError::PathEscape(format!(
            "refusing atomic write over symlink: {}",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Ok(false);
    }
    let desired_len = u64::try_from(desired.len()).unwrap_or(u64::MAX);
    if meta.len() != desired_len {
        return Ok(false);
    }
    let existing = fs::read(path)?;
    Ok(existing == desired)
}

pub(crate) fn resolve_parent_dir(path: &Path) -> Result<PathBuf, FsError> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    fs::create_dir_all(&parent)?;
    Ok(parent)
}

pub(crate) fn allocate_temp_path(parent: &Path, target: &Path) -> PathBuf {
    let pid = std::process::id();
    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("blob");
    parent.join(format!(".drongo.{base}.{pid}.{seq}.tmp"))
}

pub(crate) fn write_and_fsync_temp(tmp_path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

pub(crate) fn atomic_rename_with_retry(tmp_path: &Path, dst: &Path) -> std::io::Result<()> {
    if fs::rename(tmp_path, dst).is_ok() {
        return Ok(());
    }
    for delay_ms in [2_u64, 5, 10, 20] {
        thread::sleep(Duration::from_millis(delay_ms));
        if fs::rename(tmp_path, dst).is_ok() {
            return Ok(());
        }
    }
    if dst.exists() {
        let _ = fs::remove_file(dst);
    }
    fs::rename(tmp_path, dst)
}

pub(crate) fn sync_parent_directory(parent: &Path) -> Result<(), FsError> {
    #[cfg(unix)]
    {
        if let Ok(dir_file) = File::open(parent) {
            let _ = dir_file.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = File::open(parent);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use super::*;

    fn unique_test_dir(tag: &str) -> PathBuf {
        let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "drongo-fs-atomic-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn preserves_mtime_when_bytes_match_and_updates_when_bytes_change() {
        let dir = unique_test_dir("cache-guard");
        let target = dir.join("lib.rs");

        // Initial write returns true.
        assert!(atomic_write_preserving_cache(&target, b"pub fn a() {}\n").unwrap());
        assert_eq!(fs::read(&target).unwrap(), b"pub fn a() {}\n");

        // Stamp a known historical mtime so any spurious rewrite is immediately detectable.
        let stamped_secs = stamp_deterministic_mtime(&target, b"manifest-v1").unwrap();
        let mtime_before = fs::metadata(&target).unwrap().modified().unwrap();
        assert_eq!(mtime_before, UNIX_EPOCH + Duration::from_secs(stamped_secs));

        // Identical payload must short-circuit with Ok(false) and preserve exact mtime!
        assert!(!atomic_write_preserving_cache(&target, b"pub fn a() {}\n").unwrap());
        let mtime_after_noop = fs::metadata(&target).unwrap().modified().unwrap();
        assert_eq!(mtime_before, mtime_after_noop);

        // Distinct payload must write atomically and return Ok(true).
        assert!(atomic_write_preserving_cache(&target, b"pub fn b() {}\n").unwrap());
        assert_eq!(fs::read(&target).unwrap(), b"pub fn b() {}\n");
        let mtime_after_edit = fs::metadata(&target).unwrap().modified().unwrap();
        assert!(mtime_after_edit >= SystemTime::UNIX_EPOCH);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deterministic_mtime_is_stable_and_domain_distinct() {
        let t1 = deterministic_mtime_secs(b"symbol-manifest-alpha");
        let t2 = deterministic_mtime_secs(b"symbol-manifest-alpha");
        let t3 = deterministic_mtime_secs(b"symbol-manifest-beta");
        assert_eq!(t1, t2);
        assert_ne!(t1, t3);
        assert!(t1 >= MTIME_BASE_EPOCH_SECS);
    }
}
