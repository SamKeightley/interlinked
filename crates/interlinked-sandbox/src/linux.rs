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
const CLONE_NEWUSER: c_int = 0x1000_0000;
const CLONE_NEWNET: c_int = 0x4000_0000;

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

// Landlock ABI v4+ TCP network restrictions (Linux >= 6.7, works unprivileged).
const LANDLOCK_ACCESS_NET_BIND_TCP: u64 = 1 << 0;
const LANDLOCK_ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;
const LANDLOCK_NET_DENY_ALL_TCP: u64 =
    LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;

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
const O_CLOEXEC: c_int = 0o200_0000;
const O_PATH: c_int = 0o1000_0000;

#[repr(C)]
struct LandlockRulesetAttrV1 {
    handled_access_fs: u64,
}

#[repr(C)]
struct LandlockRulesetAttrV4 {
    handled_access_fs: u64,
    handled_access_net: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: c_int,
}

// SAFETY: These declarations match Linux libc / kernel C ABI (`sys/prctl.h`, `sched.h`, `unistd.h`, `fcntl.h`).
#[allow(unsafe_code)]
unsafe extern "C" {
    fn prctl(option: c_int, ...) -> c_int;
    fn unshare(flags: c_int) -> c_int;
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
    // Variadic arguments are widened to pointer / `c_ulong` to match LP64 `syscall(2)`.
    let abi = unsafe {
        syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            ptr::null::<c_void>(),
            0 as c_ulong,
            c_ulong::from(LANDLOCK_CREATE_RULESET_VERSION),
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

/// Async-signal-safe helper that opens `path_cstr` with `O_PATH | O_CLOEXEC`
/// (falling back to `O_RDONLY | O_CLOEXEC`) and adds a `LANDLOCK_RULE_PATH_BENEATH`
/// rule to `ruleset_fd`.
#[allow(unsafe_code)]
fn add_landlock_path_rule(ruleset_fd: c_int, path_cstr: &CString, allowed_access: u64) {
    // SAFETY: `path_cstr` is a valid NUL-terminated C string pre-allocated before `fork()`.
    let mut fd = unsafe { open(path_cstr.as_ptr(), O_PATH | O_CLOEXEC) };
    if fd < 0 {
        // SAFETY: Same valid `path_cstr`; fallback for filesystems/kernels rejecting `O_PATH`.
        fd = unsafe { open(path_cstr.as_ptr(), O_RDONLY | O_CLOEXEC) };
    }
    if fd < 0 {
        return;
    }
    let rule = LandlockPathBeneathAttr {
        allowed_access,
        parent_fd: fd,
    };
    // SAFETY: `ruleset_fd` is a valid Landlock ruleset fd, `rule` is a valid packed
    // `landlock_path_beneath_attr` struct, all variadic `syscall(2)` arguments are
    // `c_long`/`c_ulong`/pointer-sized, and `fd` is closed immediately after.
    unsafe {
        let _ = syscall(
            SYS_LANDLOCK_ADD_RULE,
            c_long::from(ruleset_fd),
            c_ulong::from(LANDLOCK_RULE_PATH_BENEATH),
            (&raw const rule).cast::<c_void>(),
            0 as c_ulong,
        );
        let _ = close(fd);
    }
}

/// Async-signal-safe Landlock enforcement executed inside `pre_exec`.
#[allow(unsafe_code)]
fn apply_landlock_in_child(
    abi: i32,
    deny_net_via_landlock: bool,
    root_path: &CString,
    cwd_path: &CString,
    tmp_path: &CString,
    dev_null_path: &CString,
) -> io::Result<()> {
    let handled = handled_fs_access_for_abi(abi);

    let ruleset_fd_long = if deny_net_via_landlock && abi >= 4 {
        let attr = LandlockRulesetAttrV4 {
            handled_access_fs: handled,
            handled_access_net: LANDLOCK_NET_DENY_ALL_TCP,
        };
        // SAFETY: `attr` matches kernel ABI v4+ `struct landlock_ruleset_attr` (16 bytes)
        // and all variadic `syscall(2)` arguments are pointer/`c_ulong` sized.
        unsafe {
            syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                (&raw const attr).cast::<c_void>(),
                size_of::<LandlockRulesetAttrV4>() as c_ulong,
                0 as c_ulong,
            )
        }
    } else {
        let attr = LandlockRulesetAttrV1 {
            handled_access_fs: handled,
        };
        // SAFETY: `attr` matches kernel ABI v1..v3 `struct landlock_ruleset_attr` (8 bytes)
        // and all variadic `syscall(2)` arguments are pointer/`c_ulong` sized.
        unsafe {
            syscall(
                SYS_LANDLOCK_CREATE_RULESET,
                (&raw const attr).cast::<c_void>(),
                size_of::<LandlockRulesetAttrV1>() as c_ulong,
                0 as c_ulong,
            )
        }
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
    // `ruleset_fd` is a valid Landlock ruleset file descriptor closed right after,
    // and all variadic `syscall(2)` arguments are `c_long`/`c_ulong` sized.
    let restrict_rc = unsafe {
        syscall(
            SYS_LANDLOCK_RESTRICT_SELF,
            c_long::from(ruleset_fd),
            0 as c_ulong,
        )
    };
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
            // Prefer unprivileged Landlock ABI v4+ TCP denial when available so unprivileged
            // users and CI runners work cleanly without CAP_SYS_ADMIN or overflowuid mapping issues.
            let deny_net_via_landlock = deny_net && landlock_abi.is_some_and(|abi| abi >= 4);
            let deny_net_via_netns = deny_net && !deny_net_via_landlock;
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
                    if deny_net_via_netns {
                        // SAFETY: Enclosing `pre_exec` block is already `unsafe`; `unshare(2)`
                        // is an async-signal-safe libc wrapper across all Linux architectures.
                        // Try privileged `CLONE_NEWNET` first, then unprivileged
                        // `CLONE_NEWUSER | CLONE_NEWNET`.
                        let mut net_rc = unshare(CLONE_NEWNET);
                        if net_rc != 0 {
                            net_rc = unshare(CLONE_NEWUSER | CLONE_NEWNET);
                        }
                        if net_rc != 0 {
                            return Err(io::Error::last_os_error());
                        }
                    }
                    if let Some(abi) = landlock_abi {
                        apply_landlock_in_child(
                            abi,
                            deny_net_via_landlock,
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
            if deny_net_via_landlock {
                Ok(format!("{fs_label}+net"))
            } else if deny_net_via_netns {
                Ok(format!("{fs_label}+netns"))
            } else {
                Ok(fs_label.to_string())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ExecRequest, run_sandboxed};

    #[test]
    fn strict_no_net_runs_unprivileged_when_kernel_supports_landlock_v4() {
        let Some(abi) = landlock_abi_version() else {
            return;
        };
        if abi < 4 {
            return;
        }
        let req = ExecRequest {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo strict-ok".to_string()],
            cwd: std::env::temp_dir(),
            sandbox: SandboxMode::StrictNoNet,
            timeout_secs: 10,
            scrub_secrets: true,
        };
        let res =
            run_sandboxed(&req).expect("StrictNoNet should work unprivileged on Landlock v4+");
        assert_eq!(res.exit_code, 0);
        assert!(res.stdout.contains("strict-ok"));
        assert_eq!(res.enforcement, "linux-landlock+net");
    }
}
