//! Minimal `libc`-free Unix process liveness helper.

use std::io;

const EPERM: i32 = 1;

// SAFETY: `kill` is the standard POSIX signal/process-probe function in libc.
#[allow(unsafe_code)]
unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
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
