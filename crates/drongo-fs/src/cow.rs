//! Quarantined OS Copy-on-Write (`CoW`) file cloner:
//! - macOS APFS: `clonefile(src, tmp, CLONE_NOFOLLOW)` + atomic rename
//! - Linux Btrfs/XFS/bcachefs: `ioctl(dst_fd, FICLONE, src_fd)` + `fsync` + atomic rename
//! - Windows NTFS: `CreateHardLinkW` (for read-only immutable CAS blobs) and staged copy +
//!   `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` preserving mutation isolation.

use std::fs;
use std::path::Path;

use crate::FsError;
use crate::atomic::{
    allocate_temp_path, atomic_rename_with_retry, resolve_parent_dir, sync_parent_directory,
    write_and_fsync_temp,
};

/// Underlying filesystem strategy executed by [`clone_file_cow`] or [`hardlink_or_copy_immutable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CowStrategy {
    /// Zero-copy block-sharing filesystem clone (`clonefile` on macOS, `FICLONE` on Linux).
    Reflink,
    /// Zero-copy NTFS/POSIX directory hardlink for immutable read-only CAS blobs.
    Hardlink,
    /// Crash-consistent staged copy + `fsync` + atomic replacement fallback.
    AtomicCopy,
}

/// Clones `src` onto `dst` with Copy-on-Write isolation so subsequent in-place writes to `dst`
/// never corrupt `src`.
///
/// Rejects symlinks on both `src` and `dst`.
pub fn clone_file_cow(src: &Path, dst: &Path) -> Result<CowStrategy, FsError> {
    let src_meta = validate_cow_endpoints(src, dst)?;
    let parent = resolve_parent_dir(dst)?;
    let tmp_dst = allocate_temp_path(&parent, dst);

    let result = platform_clone_cow(src, &src_meta, &tmp_dst, dst);
    if result.is_err() {
        let _ = fs::remove_file(&tmp_dst);
    } else {
        sync_parent_directory(&parent)?;
    }
    result
}

/// Projects an immutable read-only CAS object `src` onto `dst`, preferring an atomic
/// staged hardlink before falling back to [`clone_file_cow`].
pub fn hardlink_or_copy_immutable(src: &Path, dst: &Path) -> Result<CowStrategy, FsError> {
    let _src_meta = validate_cow_endpoints(src, dst)?;
    let parent = resolve_parent_dir(dst)?;
    let tmp_dst = allocate_temp_path(&parent, dst);

    if try_stage_hardlink(src, &tmp_dst).is_ok() {
        if replace_staged_target(&tmp_dst, dst).is_ok() {
            sync_parent_directory(&parent)?;
            return Ok(CowStrategy::Hardlink);
        }
        let _ = fs::remove_file(&tmp_dst);
    }
    clone_file_cow(src, dst)
}

/// Default heavy dependency/build directories linked across worker sandboxes to avoid reinstalls.
pub const DEFAULT_SHARED_CACHE_DIRS: &[&str] =
    &["node_modules", ".venv", "venv", "target", "vendor"];

/// Summary returned by [`provision_cow_worktree_with_shared_caches`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorktreeCowReport {
    pub cloned_files: usize,
    pub linked_cache_dirs: Vec<String>,
}

/// Provisions an isolated worker directory at `dst_root` from `src_root` (`Track B.13`):
/// - Clones regular source files via [`clone_file_cow`] (`clonefile` / `FICLONE` / NTFS staged CoW)
///   so worker edits never mutate `src_root`.
/// - Links existing top-level `shared_cache_dirs` (`node_modules`, `.venv`, `target`, etc.) via OS
///   directory symlink (or junction/cmd `mklink /J` fallback on Windows without Developer Mode) so
///   parallel workers start in milliseconds without reinstalling dependencies.
pub fn provision_cow_worktree_with_shared_caches(
    src_root: &Path,
    dst_root: &Path,
    shared_cache_dirs: &[&str],
) -> Result<WorktreeCowReport, FsError> {
    if !src_root.is_dir() {
        return Err(FsError::NotFound(format!(
            "source workspace directory not found: {}",
            src_root.display()
        )));
    }
    fs::create_dir_all(dst_root)?;

    let mut report = WorktreeCowReport::default();
    for entry_res in fs::read_dir(src_root)? {
        let entry = entry_res?;
        let name_os = entry.file_name();
        let name = name_os.to_string_lossy();
        if name == ".git" {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst_root.join(&name_os);
        let ft = entry.file_type()?;

        if ft.is_dir() && shared_cache_dirs.iter().any(|&c| c == name) {
            if link_shared_directory(&src_path, &dst_path).is_ok() {
                report.linked_cache_dirs.push(name.to_string());
            }
            continue;
        }
        if ft.is_dir() {
            clone_directory_recursive(&src_path, &dst_path, &mut report.cloned_files)?;
        } else if ft.is_file() {
            let _ = clone_file_cow(&src_path, &dst_path)?;
            report.cloned_files += 1;
        }
    }
    Ok(report)
}

fn clone_directory_recursive(
    src_dir: &Path,
    dst_dir: &Path,
    cloned_files: &mut usize,
) -> Result<(), FsError> {
    fs::create_dir_all(dst_dir)?;
    for entry_res in fs::read_dir(src_dir)? {
        let entry = entry_res?;
        let ft = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst_dir.join(entry.file_name());
        if ft.is_dir() {
            clone_directory_recursive(&src_path, &dst_path, cloned_files)?;
        } else if ft.is_file() {
            let _ = clone_file_cow(&src_path, &dst_path)?;
            *cloned_files += 1;
        }
    }
    Ok(())
}

fn link_shared_directory(src_dir: &Path, dst_link: &Path) -> std::io::Result<()> {
    let abs_src = fs::canonicalize(src_dir)?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&abs_src, dst_link)
    }
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_dir(&abs_src, dst_link).is_ok() {
            return Ok(());
        }
        // NTFS directory junction fallback (`mklink /J`) requires zero admin/developer privileges!
        let status = std::process::Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(dst_link)
            .arg(&abs_src)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(std::io::Error::other("mklink /J failed"))
        }
    }
}

fn validate_cow_endpoints(src: &Path, dst: &Path) -> Result<fs::Metadata, FsError> {
    let src_meta = match fs::symlink_metadata(src) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(FsError::NotFound(src.display().to_string()));
        }
        Err(err) => return Err(FsError::Io(err)),
    };
    if src_meta.file_type().is_symlink() {
        return Err(FsError::PathEscape(format!(
            "refusing CoW clone from symlink source: {}",
            src.display()
        )));
    }
    if !src_meta.is_file() {
        return Err(FsError::NotFound(format!(
            "CoW source is not a regular file: {}",
            src.display()
        )));
    }
    if let Ok(dst_meta) = fs::symlink_metadata(dst)
        && dst_meta.file_type().is_symlink()
    {
        return Err(FsError::PathEscape(format!(
            "refusing CoW clone over symlink destination: {}",
            dst.display()
        )));
    }
    Ok(src_meta)
}

fn atomic_copy_staged(src: &Path, tmp_dst: &Path, dst: &Path) -> Result<CowStrategy, FsError> {
    let bytes = fs::read(src)?;
    write_and_fsync_temp(tmp_dst, &bytes)?;
    replace_staged_target(tmp_dst, dst)?;
    Ok(CowStrategy::AtomicCopy)
}

#[cfg(target_os = "macos")]
fn platform_clone_cow(
    src: &Path,
    _src_meta: &fs::Metadata,
    tmp_dst: &Path,
    dst: &Path,
) -> Result<CowStrategy, FsError> {
    if macos_sys::try_clonefile(src, tmp_dst).is_ok() {
        if replace_staged_target(tmp_dst, dst).is_ok() {
            return Ok(CowStrategy::Reflink);
        }
        let _ = fs::remove_file(tmp_dst);
    }
    atomic_copy_staged(src, tmp_dst, dst)
}

#[cfg(target_os = "linux")]
fn platform_clone_cow(
    src: &Path,
    _src_meta: &fs::Metadata,
    tmp_dst: &Path,
    dst: &Path,
) -> Result<CowStrategy, FsError> {
    if linux_sys::try_ficlone(src, tmp_dst).is_ok() {
        if replace_staged_target(tmp_dst, dst).is_ok() {
            return Ok(CowStrategy::Reflink);
        }
        let _ = fs::remove_file(tmp_dst);
    }
    atomic_copy_staged(src, tmp_dst, dst)
}

#[cfg(windows)]
fn platform_clone_cow(
    src: &Path,
    src_meta: &fs::Metadata,
    tmp_dst: &Path,
    dst: &Path,
) -> Result<CowStrategy, FsError> {
    // Only hardlink automatically when `src` is read-only (immutable CAS blob) so
    // writable `src` files preserve true Copy-on-Write mutation isolation on NTFS.
    if src_meta.permissions().readonly() && win_sys::create_hardlink_w(src, tmp_dst).is_ok() {
        if replace_staged_target(tmp_dst, dst).is_ok() {
            return Ok(CowStrategy::Hardlink);
        }
        let _ = fs::remove_file(tmp_dst);
    }
    atomic_copy_staged(src, tmp_dst, dst)
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn platform_clone_cow(
    src: &Path,
    _src_meta: &fs::Metadata,
    tmp_dst: &Path,
    dst: &Path,
) -> Result<CowStrategy, FsError> {
    atomic_copy_staged(src, tmp_dst, dst)
}

fn try_stage_hardlink(src: &Path, tmp_dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        win_sys::create_hardlink_w(src, tmp_dst)
    }
    #[cfg(not(windows))]
    {
        fs::hard_link(src, tmp_dst)
    }
}

fn replace_staged_target(tmp_dst: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        if win_sys::move_file_replace_w(tmp_dst, dst).is_ok() {
            return Ok(());
        }
    }
    atomic_rename_with_retry(tmp_dst, dst)
}

#[cfg(target_os = "macos")]
mod macos_sys {
    use std::ffi::{CString, c_char, c_int};
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    const CLONE_NOFOLLOW: u32 = 0x0001;

    // SAFETY: Matches Apple Darwin `sys/clonefile.h` C ABI (`int clonefile(const char*, const char*, uint32_t)`).
    #[allow(unsafe_code)]
    unsafe extern "C" {
        fn clonefile(src: *const c_char, dst: *const c_char, flags: u32) -> c_int;
    }

    #[allow(unsafe_code)]
    pub(super) fn try_clonefile(src: &Path, tmp_dst: &Path) -> io::Result<()> {
        let src_c = CString::new(src.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in src path"))?;
        let dst_c = CString::new(tmp_dst.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in dst path"))?;

        // SAFETY: `src_c` and `dst_c` are valid NUL-terminated C strings live across the call,
        // and `CLONE_NOFOLLOW` prevents following symlinks at the kernel boundary.
        let rc = unsafe { clonefile(src_c.as_ptr(), dst_c.as_ptr(), CLONE_NOFOLLOW) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_sys {
    use std::ffi::{c_int, c_ulong};
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::unix::io::AsRawFd;
    use std::path::Path;

    /// Linux `FICLONE` (`_IOW(0x94, 9, int)`) reflink ioctl code.
    const FICLONE: c_ulong = 0x4004_9409;

    // SAFETY: Matches Linux `sys/ioctl.h` C ABI (`int ioctl(int fd, unsigned long request, ...)`).
    #[allow(unsafe_code)]
    unsafe extern "C" {
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    }

    #[allow(unsafe_code)]
    pub(super) fn try_ficlone(src: &Path, tmp_dst: &Path) -> io::Result<()> {
        let src_file = File::open(src)?;
        let dst_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(tmp_dst)?;

        // SAFETY: Both `dst_file` and `src_file` own valid, live regular-file descriptors,
        // and `ioctl_ficlone(2)` expects the source file descriptor as a single `c_int` argument.
        let rc = unsafe { ioctl(dst_file.as_raw_fd(), FICLONE, src_file.as_raw_fd()) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            drop(dst_file);
            let _ = std::fs::remove_file(tmp_dst);
            return Err(err);
        }
        dst_file.sync_all()
    }
}

#[cfg(windows)]
mod win_sys {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;

    // SAFETY: Matches documented Win32 `kernel32.dll` (`winbase.h`) `CreateHardLinkW` and `MoveFileExW` ABIs.
    #[allow(unsafe_code)]
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreateHardLinkW(
            lp_file_name: *const u16,
            lp_existing_file_name: *const u16,
            lp_security_attributes: *const c_void,
        ) -> i32;
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }

    fn encode_wide_nul(path: &Path) -> io::Result<Vec<u16>> {
        let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
        if wide.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "interior NUL in Windows path",
            ));
        }
        wide.push(0);
        Ok(wide)
    }

    #[allow(unsafe_code)]
    pub(super) fn create_hardlink_w(existing: &Path, new_link: &Path) -> io::Result<()> {
        let existing_w = encode_wide_nul(existing)?;
        let link_w = encode_wide_nul(new_link)?;
        // SAFETY: `link_w` and `existing_w` are valid NUL-terminated UTF-16 buffers and
        // `lpSecurityAttributes` is documented as reserved (`NULL`).
        let ok = unsafe { CreateHardLinkW(link_w.as_ptr(), existing_w.as_ptr(), ptr::null()) };
        if ok != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn move_file_replace_w(src: &Path, dst: &Path) -> io::Result<()> {
        let src_w = encode_wide_nul(src)?;
        let dst_w = encode_wide_nul(dst)?;
        let flags = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
        // SAFETY: `src_w` and `dst_w` are valid NUL-terminated UTF-16 buffers alive for the call.
        let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), flags) };
        if ok != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static COW_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_cow_dir(tag: &str) -> std::path::PathBuf {
        let seq = COW_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("drongo-fs-cow-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn clone_file_cow_preserves_source_isolation_on_destination_mutation() {
        let dir = temp_cow_dir("isolation");
        let src = dir.join("source.bin");
        let dst = dir.join("sub/projected.bin");

        fs::write(&src, b"immutable-baseline-payload").unwrap();
        let _strategy = clone_file_cow(&src, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"immutable-baseline-payload");

        // Overwriting dst in-place must NEVER mutate src on any OS!
        fs::write(&dst, b"working-tree-edit").unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"working-tree-edit");
        assert_eq!(fs::read(&src).unwrap(), b"immutable-baseline-payload");

        // Cloning over an existing destination atomically replaces it.
        let _ = clone_file_cow(&src, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"immutable-baseline-payload");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hardlink_or_copy_immutable_projects_cas_blob() {
        let dir = temp_cow_dir("hardlink");
        let cas_blob = dir.join("cas_01");
        let out_file = dir.join("projected_01");

        fs::write(&cas_blob, b"cas-content-v1").unwrap();
        let strategy = hardlink_or_copy_immutable(&cas_blob, &out_file).unwrap();
        assert!(matches!(
            strategy,
            CowStrategy::Hardlink | CowStrategy::Reflink | CowStrategy::AtomicCopy
        ));
        assert_eq!(fs::read(&out_file).unwrap(), b"cas-content-v1");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn provision_cow_worktree_isolates_sources_and_links_shared_caches() {
        let dir = temp_cow_dir("worktree");
        let src_ws = dir.join("main_repo");
        let dst_ws = dir.join("worker_1");

        fs::create_dir_all(src_ws.join("src")).unwrap();
        fs::create_dir_all(src_ws.join("node_modules/pkg")).unwrap();
        fs::write(src_ws.join("src/lib.rs"), "pub fn v() -> i32 { 1 }\n").unwrap();
        fs::write(
            src_ws.join("node_modules/pkg/index.js"),
            "module.exports = 42;\n",
        )
        .unwrap();

        let rep =
            provision_cow_worktree_with_shared_caches(&src_ws, &dst_ws, DEFAULT_SHARED_CACHE_DIRS)
                .unwrap();
        assert_eq!(rep.cloned_files, 1);
        assert_eq!(rep.linked_cache_dirs, vec!["node_modules".to_string()]);
        assert!(dst_ws.join("node_modules/pkg/index.js").is_file());

        // Worker mutates its CoW copy -> main_repo remains untouched!
        fs::write(dst_ws.join("src/lib.rs"), "pub fn v() -> i32 { 2 }\n").unwrap();
        assert_eq!(
            fs::read_to_string(src_ws.join("src/lib.rs")).unwrap(),
            "pub fn v() -> i32 { 1 }\n"
        );

        #[cfg(windows)]
        let _ = fs::remove_dir(dst_ws.join("node_modules"));
        let _ = fs::remove_dir_all(&dir);
    }
}
