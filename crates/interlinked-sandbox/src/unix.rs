//! Minimal `libc`-free Unix process liveness helper.

use std::io;

const EPERM: i32 = 1;
const SIGKILL: i32 = 9;

// SAFETY: `kill` is the standard POSIX signal/process-probe function in libc.
#[allow(unsafe_code)]
unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

/// Sends `SIGKILL` (`9`) to the dedicated process group led by `pgid`.
#[allow(unsafe_code)]
pub(crate) fn kill_process_group(pgid: u32) {
    if pgid <= 1 {
        return;
    }
    let Ok(pgid_i32) = i32::try_from(pgid) else {
        return;
    };
    let Some(neg_pgid) = pgid_i32.checked_neg() else {
        return;
    };
    // SAFETY: `pgid_i32 > 1` is the PID of a child placed into its own process group
    // via `CommandExt::process_group(0)`, so `neg_pgid <= -2` targets only that group
    // (never `-1`) and `SIGKILL` (`9`) is a valid POSIX signal number.
    unsafe {
        let _ = kill(neg_pgid, SIGKILL);
    }
}

/// Checks whether a Unix process ID is currently alive via `kill(pid, 0)`.
#[allow(unsafe_code)]
pub(crate) fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let Ok(pid_i32) = i32::try_from(pid) else {
        return false;
    };
    // SAFETY: `kill(pid_i32, 0)` with `pid_i32 > 0` sends no signal and only
    // queries whether the process exists and can be signaled.
    let rc = unsafe { kill(pid_i32, 0) };
    if rc == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() == Some(EPERM)
}
