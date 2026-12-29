//! Linux `prctl(PR_SET_NO_NEW_PRIVS)` and Landlock LSM sandbox enforcement.
//!
//! All `unsafe` Linux syscalls are quarantined in this module with `// SAFETY:` proofs.
//! Every heap allocation and path conversion happens *before* `fork()` so the
//! `pre_exec` hook only invokes async-signal-safe syscalls.

use std::ffi::{CString, c_char, c_int, c_long, c_short, c_ulong, c_ushort, c_void};
use std::io;
use std::mem::size_of;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::ptr;

use interlinked_core::config::SandboxMode;

use crate::net_isolation::{NetworkMode, SeccompArch, SockFilter, build_network_seccomp_filter};

const PR_SET_SECCOMP: c_int = 22;
const PR_SET_NO_NEW_PRIVS: c_int = 38;
const SECCOMP_MODE_FILTER: c_ulong = 2;
const CLONE_NEWUSER: c_int = 0x1000_0000;
const CLONE_NEWNET: c_int = 0x4000_0000;

const AF_INET_C: c_int = 2;
const SOCK_DGRAM_C: c_int = 2;
const SIOCGIFFLAGS: c_ulong = 0x8913;
const SIOCSIFFLAGS: c_ulong = 0x8914;
const IFF_UP: c_short = 0x1;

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

#[repr(C)]
struct SockFprog {
    len: c_ushort,
    filter: *const SockFilter,
}

#[repr(C, align(8))]
struct IfReqFlags {
    ifr_name: [u8; 16],
    ifr_flags: c_short,
    _pad: [u8; 22],
}

// SAFETY: These declarations match Linux libc / kernel C ABI
// (`sys/prctl.h`, `sched.h`, `unistd.h`, `fcntl.h`, `sys/socket.h`, `sys/ioctl.h`).
#[allow(unsafe_code)]
unsafe extern "C" {
    fn prctl(option: c_int, ...) -> c_int;
    fn unshare(flags: c_int) -> c_int;
    fn syscall(num: c_long, ...) -> c_long;
    fn open(pathname: *const c_char, flags: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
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

#[allow(unsafe_code)]
fn enable_no_new_privs() -> io::Result<()> {
    // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` is an async-signal-safe
    // Linux syscall taking five `unsigned long` arguments after `option`.
    let rc = unsafe {
        prctl(
            PR_SET_NO_NEW_PRIVS,
            1 as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
            0 as c_ulong,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[allow(unsafe_code)]
fn unshare_netns() -> bool {
    // SAFETY: `unshare(2)` is an async-signal-safe Linux syscall wrapper.
    // Try privileged `CLONE_NEWNET` first, then unprivileged `CLONE_NEWUSER | CLONE_NEWNET`.
    unsafe { unshare(CLONE_NEWNET) == 0 || unshare(CLONE_NEWUSER | CLONE_NEWNET) == 0 }
}

#[allow(unsafe_code)]
fn bring_up_loopback_interface() -> bool {
    // SAFETY: `socket(AF_INET, SOCK_DGRAM | O_CLOEXEC, 0)` is async-signal-safe and opens
    // a short-lived control descriptor prior to installing the `seccomp-bpf` filter.
    let sock = unsafe { socket(AF_INET_C, SOCK_DGRAM_C | O_CLOEXEC, 0) };
    if sock < 0 {
        return false;
    }
    let mut ifr = IfReqFlags {
        ifr_name: [0u8; 16],
        ifr_flags: 0,
        _pad: [0u8; 22],
    };
    ifr.ifr_name[0] = b'l';
    ifr.ifr_name[1] = b'o';

    // SAFETY: `sock` is a valid socket descriptor and `ifr` matches the 40-byte, 8-byte-aligned
    // LP64 `struct ifreq` layout expected by `SIOCGIFFLAGS` and `SIOCSIFFLAGS`.
    let ok = unsafe {
        if ioctl(sock, SIOCGIFFLAGS, (&raw mut ifr).cast::<c_void>()) == 0 {
            ifr.ifr_flags |= IFF_UP;
            ioctl(sock, SIOCSIFFLAGS, (&raw const ifr).cast::<c_void>()) == 0
        } else {
            false
        }
    };
    // SAFETY: `sock` is exclusively owned here and closed once before returning.
    unsafe {
        let _ = close(sock);
    }
    ok
}

/// Installs a pre-synthesized cBPF `seccomp-bpf` program via
/// `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &SockFprog { ... })`.
#[allow(unsafe_code)]
fn apply_seccomp_filter(prog: &[SockFilter]) -> io::Result<()> {
    if prog.is_empty() {
        return Ok(());
    }
    let Ok(len) = c_ushort::try_from(prog.len()) else {
        return Err(io::Error::from_raw_os_error(22));
    };
    let fprog = SockFprog {
        len,
        filter: prog.as_ptr(),
    };
    // SAFETY: `PR_SET_NO_NEW_PRIVS` has already been enabled on the calling child thread,
    // `prog` points to a contiguous slice of `len` `#[repr(C)]` `SockFilter` instructions
    // pre-allocated before `fork()`, and `fprog` remains valid on the stack for the duration
    // of the synchronous `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog)` syscall.
    let rc = unsafe {
        prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            (&raw const fprog).cast::<c_void>(),
            0 as c_ulong,
            0 as c_ulong,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn prepare_seccomp_program(net_mode: NetworkMode) -> io::Result<Option<Vec<SockFilter>>> {
    match net_mode {
        NetworkMode::Full => Ok(None),
        NetworkMode::None | NetworkMode::LoopbackOnly => {
            let Some(arch) = SeccompArch::host() else {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "seccomp-bpf network filter requires x86_64 or aarch64 Linux",
                ));
            };
            Ok(Some(build_network_seccomp_filter(arch, net_mode)))
        }
    }
}

struct ChildLandlockPaths {
    root: CString,
    cwd: CString,
    tmp: CString,
    dev_null: CString,
}

impl ChildLandlockPaths {
    fn prepare(cwd: &Path) -> io::Result<Self> {
        let resolved_cwd = std::fs::canonicalize(cwd).unwrap_or_else(|_| cwd.to_path_buf());
        let to_io_err = |e: std::ffi::NulError| io::Error::new(io::ErrorKind::InvalidInput, e);
        Ok(Self {
            root: CString::new("/").map_err(to_io_err)?,
            cwd: CString::new(resolved_cwd.as_os_str().as_bytes()).map_err(to_io_err)?,
            tmp: CString::new("/tmp").map_err(to_io_err)?,
            dev_null: CString::new("/dev/null").map_err(to_io_err)?,
        })
    }
}

struct ChildSandboxPlan {
    landlock_abi: Option<i32>,
    net_mode: NetworkMode,
    deny_net_via_landlock: bool,
    seccomp_prog: Option<Vec<SockFilter>>,
    paths: Option<ChildLandlockPaths>,
}

impl ChildSandboxPlan {
    fn enforce_in_child(&self) -> io::Result<()> {
        enable_no_new_privs()?;
        match self.net_mode {
            NetworkMode::Full => {}
            NetworkMode::None => {
                if !self.deny_net_via_landlock {
                    let _ = unshare_netns();
                }
            }
            NetworkMode::LoopbackOnly => {
                if unshare_netns() {
                    let _ = bring_up_loopback_interface();
                }
            }
        }
        if let (Some(abi), Some(paths)) = (self.landlock_abi, &self.paths) {
            apply_landlock_in_child(
                abi,
                self.deny_net_via_landlock,
                &paths.root,
                &paths.cwd,
                &paths.tmp,
                &paths.dev_null,
            )?;
        }
        if let Some(ref prog) = self.seccomp_prog {
            apply_seccomp_filter(prog)?;
        }
        Ok(())
    }
}

#[allow(unsafe_code)]
fn install_pre_exec_plan(cmd: &mut Command, plan: ChildSandboxPlan) {
    // SAFETY: The closure runs between `fork()` and `exec()` and invokes only
    // async-signal-safe syscalls (`prctl`, `unshare`, `socket`, `ioctl`, `open`,
    // `close`, `syscall`) over pre-allocated buffers without heap allocation or locks.
    unsafe {
        cmd.pre_exec(move || plan.enforce_in_child());
    }
}

fn configure_job_only_command(
    cmd: &mut Command,
    net_mode: NetworkMode,
    scrub_secrets: bool,
) -> io::Result<String> {
    if matches!(net_mode, NetworkMode::Full) {
        let label = if scrub_secrets { "env-scrub" } else { "none" };
        return Ok(label.to_string());
    }
    let plan = ChildSandboxPlan {
        landlock_abi: None,
        net_mode,
        deny_net_via_landlock: false,
        seccomp_prog: prepare_seccomp_program(net_mode)?,
        paths: None,
    };
    install_pre_exec_plan(cmd, plan);
    let suffix = match net_mode {
        NetworkMode::None => "linux-no-new-privs+seccomp",
        NetworkMode::LoopbackOnly => "linux-no-new-privs+loopback",
        NetworkMode::Full => "none",
    };
    Ok(suffix.to_string())
}

fn configure_workspace_command(
    cmd: &mut Command,
    cwd: &Path,
    net_mode: NetworkMode,
) -> io::Result<String> {
    let landlock_abi = landlock_abi_version();
    let deny_net = matches!(net_mode, NetworkMode::None);
    // Prefer unprivileged Landlock ABI v4+ TCP denial under `NetworkMode::None`
    // (paired with cBPF `seccomp` socket/io_uring/clone3 denial). Under `LoopbackOnly`,
    // Landlock TCP denial is omitted so `127.0.0.1` / `::1` test servers can bind.
    let deny_net_via_landlock = deny_net && landlock_abi.is_some_and(|abi| abi >= 4);
    let seccomp_prog = prepare_seccomp_program(net_mode)?;
    let paths = ChildLandlockPaths::prepare(cwd)?;

    let plan = ChildSandboxPlan {
        landlock_abi,
        net_mode,
        deny_net_via_landlock,
        seccomp_prog,
        paths: Some(paths),
    };
    install_pre_exec_plan(cmd, plan);

    let fs_label = if landlock_abi.is_some() {
        "linux-landlock"
    } else {
        "linux-no-new-privs"
    };
    let label = match net_mode {
        NetworkMode::Full => fs_label.to_string(),
        NetworkMode::LoopbackOnly => format!("{fs_label}+loopback"),
        NetworkMode::None => {
            if deny_net_via_landlock {
                format!("{fs_label}+net")
            } else {
                format!("{fs_label}+netns")
            }
        }
    };
    Ok(label)
}

/// Configures `cmd` with Linux `PR_SET_NO_NEW_PRIVS`, Landlock LSM (when supported),
/// network namespace isolation, and cBPF `seccomp-bpf` (`io_uring`/`clone3`/socket filter).
pub(crate) fn configure_command(
    cmd: &mut Command,
    cwd: &Path,
    mode: SandboxMode,
    net_mode: NetworkMode,
    scrub_secrets: bool,
) -> io::Result<String> {
    match mode {
        SandboxMode::Off => Ok("none".to_string()),
        SandboxMode::JobOnly => configure_job_only_command(cmd, net_mode, scrub_secrets),
        SandboxMode::WorkspaceRw | SandboxMode::StrictNoNet => {
            configure_workspace_command(cmd, cwd, net_mode)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ExecRequest, run_sandboxed, run_sandboxed_with_network};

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

    #[test]
    fn seccomp_none_and_loopback_only_execute_cleanly_in_child() {
        if SeccompArch::host().is_none() {
            return;
        }
        let req = ExecRequest {
            program: "/bin/sh".to_string(),
            args: vec!["-c".to_string(), "echo seccomp-child-ok".to_string()],
            cwd: std::env::temp_dir(),
            sandbox: SandboxMode::WorkspaceRw,
            timeout_secs: 10,
            scrub_secrets: true,
        };

        let none_res = run_sandboxed_with_network(&req, NetworkMode::None).unwrap();
        assert_eq!(none_res.exit_code, 0);
        assert!(none_res.stdout.contains("seccomp-child-ok"));

        let lo_res = run_sandboxed_with_network(&req, NetworkMode::LoopbackOnly).unwrap();
        assert_eq!(lo_res.exit_code, 0);
        assert!(lo_res.stdout.contains("seccomp-child-ok"));
        assert!(lo_res.enforcement.ends_with("+loopback"));
    }
}
