//! Linux `prctl(PR_SET_NO_NEW_PRIVS)` and Landlock LSM sandbox enforcement.
//!
//! All `unsafe` Linux syscalls are quarantined in this module with `// SAFETY:` proofs.
//! Every heap allocation and path conversion happens *before* `fork()` so the
//! `pre_exec` hook only invokes async-signal-safe syscalls.

use std::ffi::{CString, c_char, c_int, c_long, c_ulong, c_void};
use std::io;
use std::mem::size_of;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::ptr;

use interlinked_core::config::SandboxMode;

const PR_SET_NO_NEW_PRIVS: c_int = 38;
const CLONE_NEWNET: c_int = 0x4000_0000;
#[cfg(target_arch = "x86_64")]
const SYS_UNSHARE: c_long = 272;
#[cfg(target_arch = "aarch64")]
const SYS_UNSHARE: c_long = 97;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const SYS_UNSHARE: c_long = 272;

// Unified Linux asm-generic Landlock syscall numbers (Linux >= 5.13).
const SYS_LANDLOCK_CREATE_RULESET: c_long = 444;
const SYS_LANDLOCK_ADD_RULE: c_long = 445;
const SYS_LANDLOCK_RESTRICT_SELF: c_long = 446;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;

const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1 << 0;
const LANDLOCK_ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const LANDLOCK_ACCESS_FS_READ_FILE: u64 = 1 << 2;
const LANDLOCK_ACCESS_FS_READ_DIR: u64 = 1 << 3;
const LANDLOCK_ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const LANDLOCK_ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const LANDLOCK_ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const LANDLOCK_ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const LANDLOCK_ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const LANDLOCK_ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const LANDLOCK_ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const LANDLOCK_ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const LANDLOCK_ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
const LANDLOCK_ACCESS_FS_REFER: u64 = 1 << 13;
const LANDLOCK_ACCESS_FS_TRUNCATE: u64 = 1 << 14;

const LANDLOCK_READ_EXEC: u64 =
    LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;

const LANDLOCK_WRITE_V1: u64 = LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM;

const O_RDONLY: c_int = 0;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: c_int,
}

// SAFETY: These declarations match Linux libc / kernel variadic C ABI (`sys/prctl.h`, `unistd.h`, `fcntl.h`).
#[allow(unsafe_code)]
unsafe extern "C" {
    fn prctl(option: c_int, ...) -> c_int;
    fn syscall(num: c_long, ...) -> c_long;
    fn open(pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
}

/// Probes the running Linux kernel for Landlock ABI support.
///
/// Returns `Some(abi_version)` when Landlock ABI >= 1 is active, or `None` if unsupported.
#[allow(unsafe_code)]
pub(crate) fn landlock_abi_version() -> Option<i32> {
    // SAFETY: Calling `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`
    // is the documented read-only ABI version probe in `landlock_create_ruleset(2)`.
    let abi = unsafe {
        syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            ptr::null::<c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if abi >= 1 {
        i32::try_from(abi).ok()
    } else {
        None
    }
}

fn handled_fs_access_for_abi(abi: i32) -> u64 {
    let mut mask = LANDLOCK_READ_EXEC | LANDLOCK_WRITE_V1;
    if abi >= 2 {
        mask |= LANDLOCK_ACCESS_FS_REFER;
    }
    if abi >= 3 {
        mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
    }
    mask
}

/// Async-signal-safe helper that opens `path_cstr` read-only and adds a
/// `LANDLOCK_RULE_PATH_BENEATH` rule to `ruleset_fd`.
#[allow(unsafe_code)]
fn add_landlock_path_rule(ruleset_fd: c_int, path_cstr: &CString, allowed_access: u64) {
    // SAFETY: `path_cstr` is a valid NUL-terminated C string pre-allocated before `fork()`.
    let fd = unsafe { open(path_cstr.as_ptr(), O_RDONLY) };
    if fd < 0 {
        return;
    }
    let rule = LandlockPathBeneathAttr {
        allowed_access,
        parent_fd: fd,
    };
    // SAFETY: `ruleset_fd` is a valid Landlock ruleset fd, `rule` is a valid
    // packed `landlock_path_beneath_attr` struct, and `fd` is closed immediately after.
    unsafe {
        let _ = syscall(
            SYS_LANDLOCK_ADD_RULE,
            ruleset_fd,
            LANDLOCK_RULE_PATH_BENEATH,
            (&raw const rule).cast::<c_void>(),
            0u32,
        );
        let _ = close(fd);
    }
}

/// Async-signal-safe Landlock enforcement executed inside `pre_exec`.
#[allow(unsafe_code)]
fn apply_landlock_in_child(
    abi: i32,
    root_path: &CString,
    cwd_path: &CString,
    tmp_path: &CString,
    dev_null_path: &CString,
) -> io::Result<()> {
    let handled = handled_fs_access_for_abi(abi);
    let attr = LandlockRulesetAttr {
        handled_access_fs: handled,
    };

    // SAFETY: `attr` is a valid `LandlockRulesetAttr` with exact size passed to
    // `landlock_create_ruleset(2)`.
    let ruleset_fd_long = unsafe {
        syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            (&raw const attr).cast::<c_void>(),
            size_of::<LandlockRulesetAttr>(),
            0u32,
        )
    };
    if ruleset_fd_long < 0 {
        return Err(io::Error::last_os_error());
    }
    let Ok(ruleset_fd) = c_int::try_from(ruleset_fd_long) else {
        // EINVAL = 22; `from_raw_os_error` performs no heap allocation inside `pre_exec`.
        return Err(io::Error::from_raw_os_error(22));
    };

    add_landlock_path_rule(ruleset_fd, root_path, LANDLOCK_READ_EXEC);
    add_landlock_path_rule(ruleset_fd, cwd_path, handled);
    add_landlock_path_rule(ruleset_fd, tmp_path, handled);
    add_landlock_path_rule(
        ruleset_fd,
        dev_null_path,
        handled & (LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE),
    );

    // SAFETY: `PR_SET_NO_NEW_PRIVS` has already been enabled before this call,
    // and `ruleset_fd` is a valid Landlock ruleset file descriptor closed right after.
    let restrict_rc = unsafe { syscall(SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0u32) };
    // SAFETY: `ruleset_fd` is exclusively owned here and closed exactly once.
    unsafe {
        let _ = close(ruleset_fd);
    }
    if restrict_rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Configures `cmd` with Linux `PR_SET_NO_NEW_PRIVS` (+ Landlock if supported by the kernel)
/// and returns the resulting enforcement label.
#[allow(unsafe_code)]
pub(crate) fn configure_command(
    cmd: &mut Command,
    cwd: &Path,
    mode: SandboxMode,
    scrub_secrets: bool,
) -> io::Result<String> {
    match mode {
        SandboxMode::Off => Ok("none".to_string()),
        SandboxMode::JobOnly => {
            let label = if scrub_secrets { "env-scrub" } else { "none" };
            Ok(label.to_string())
        }
        SandboxMode::WorkspaceRw | SandboxMode::StrictNoNet => {
            let landlock_abi = landlock_abi_version();
            let deny_net = matches!(mode, SandboxMode::StrictNoNet);
            let resolved_cwd = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());

            let root_cstr = CString::new("/")
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let cwd_cstr = CString::new(resolved_cwd.as_os_str().as_bytes())
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let tmp_cstr = CString::new("/tmp")
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
            let dev_null_cstr = CString::new("/dev/null")
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;

            // SAFETY: The closure runs between `fork()` and `exec()` and calls only
            // async-signal-safe syscalls (`prctl`, `open`, `close`, `syscall`) using
            // pre-allocated `CString` buffers without allocating or acquiring locks.
            unsafe {
                cmd.pre_exec(move || {
                    let rc = prctl(
                        PR_SET_NO_NEW_PRIVS,
                        1 as c_ulong,
                        0 as c_ulong,
                        0 as c_ulong,
                        0 as c_ulong,
                    );
                    if rc != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if deny_net {
                        // SAFETY: `unshare(CLONE_NEWNET)` is async-signal-safe and takes only a flag argument.
                        let net_rc = unsafe { syscall(SYS_UNSHARE, CLONE_NEWNET) };
                        if net_rc != 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    if let Some(abi) = landlock_abi {
                        apply_landlock_in_child(
                            abi,
                            &root_cstr,
                            &cwd_cstr,
                            &tmp_cstr,
                            &dev_null_cstr,
                        )?;
                    }
                    Ok(())
                });
            }

            let fs_label = if landlock_abi.is_some() {
                "linux-landlock"
            } else {
                "linux-no-new-privs"
            };
            if deny_net {
                Ok(format!("{fs_label}+netns"))
            } else {
                Ok(fs_label.to_string())
            }
        }
    }
}
