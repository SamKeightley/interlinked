//! Windows Win32 Job Object and process liveness helpers.
//!
//! All `unsafe` Win32 FFI calls are quarantined in this module and wrapped in
//! RAII handle guards so kernel handles are always closed on every exit path.

use std::ffi::c_void;
use std::io;
use std::mem::size_of;
use std::os::windows::io::RawHandle;
use std::ptr;

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const STILL_ACTIVE: u32 = 259;
const ERROR_ACCESS_DENIED: u32 = 5;

const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

#[repr(C)]
#[derive(Default)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
#[derive(Default)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
#[derive(Default)]
struct JobObjectExtendedLimitInformation {
    basic_limit_information: JobObjectBasicLimitInformation,
    io_info: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<JobObjectBasicLimitInformation>() == 64);
    assert!(size_of::<IoCounters>() == 48);
    assert!(size_of::<JobObjectExtendedLimitInformation>() == 144);
};

#[cfg(target_pointer_width = "32")]
const _: () = {
    assert!(size_of::<JobObjectBasicLimitInformation>() == 48);
    assert!(size_of::<IoCounters>() == 48);
    assert!(size_of::<JobObjectExtendedLimitInformation>() == 112);
};

// SAFETY: These declarations match the documented Windows `kernel32.dll` ABI
// (`jobapi2.h`, `processthreadsapi.h`, `handleapi.h`, `errhandlingapi.h`).
#[allow(unsafe_code)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateJobObjectW(lp_job_attributes: *const c_void, lp_name: *const u16) -> *mut c_void;
    fn SetInformationJobObject(
        h_job: *mut c_void,
        job_object_information_class: u32,
        lp_job_object_information: *const c_void,
        cb_job_object_information_length: u32,
    ) -> i32;
    fn AssignProcessToJobObject(h_job: *mut c_void, h_process: *mut c_void) -> i32;
    fn TerminateJobObject(h_job: *mut c_void, u_exit_code: u32) -> i32;
    fn CloseHandle(h_object: *mut c_void) -> i32;
    fn OpenProcess(
        dw_desired_access: u32,
        b_inherit_handle: i32,
        dw_process_id: u32,
    ) -> *mut c_void;
    fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
    fn GetLastError() -> u32;
}

/// RAII guard for a Win32 process handle opened via `OpenProcess`.
struct ProcessHandle(*mut c_void);

#[allow(unsafe_code)]
impl Drop for ProcessHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a valid, exclusively owned handle returned by
            // `OpenProcess` and is closed exactly once here on drop.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// RAII guard for an anonymous Win32 Job Object configured with
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
pub(crate) struct JobHandle(*mut c_void);

impl JobHandle {
    /// Creates an anonymous Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` enabled.
    #[allow(unsafe_code)]
    pub(crate) fn create_kill_on_close() -> io::Result<Self> {
        // SAFETY: Passing null pointers creates an anonymous Job Object with
        // default security attributes per Win32 `CreateJobObjectW` documentation.
        let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        // Immediately wrap in `Self` so `CloseHandle` runs if `SetInformationJobObject` fails.
        let handle = Self(raw);

        let mut info = JobObjectExtendedLimitInformation::default();
        info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        let info_len = u32::try_from(size_of::<JobObjectExtendedLimitInformation>())
            .map_err(|_| io::Error::other("job limit struct size overflow"))?;

        // SAFETY: `handle.0` is a valid Job Object handle, `info` is an
        // initialized `#[repr(C)]` `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` matching
        // `JobObjectExtendedLimitInformation` (class 9), and `info_len` is its exact byte size.
        let ok = unsafe {
            SetInformationJobObject(
                handle.0,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                (&raw const info).cast::<c_void>(),
                info_len,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(handle)
    }

    /// Assigns a child process handle to this Job Object.
    #[allow(unsafe_code)]
    pub(crate) fn assign_process(&self, process_handle: RawHandle) -> io::Result<()> {
        if process_handle.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot assign null process handle to job object",
            ));
        }
        // SAFETY: `self.0` is a valid Job Object handle owned by `self`, and
        // `process_handle` is a live process handle obtained from `Child::as_raw_handle()`.
        let ok = unsafe { AssignProcessToJobObject(self.0, process_handle) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Terminates every process currently assigned to this Job Object.
    #[allow(unsafe_code)]
    pub(crate) fn terminate(&self, exit_code: u32) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a valid Job Object handle owned by `self`.
            unsafe {
                let _ = TerminateJobObject(self.0, exit_code);
            }
        }
    }
}

#[allow(unsafe_code)]
impl Drop for JobHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a valid, exclusively owned Job Object handle
            // returned by `CreateJobObjectW` and is closed exactly once here on drop.
            // Because `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` is set, closing the last
            // handle terminates all remaining processes in the job tree.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Checks whether a Windows process ID is currently alive.
#[allow(unsafe_code)]
pub(crate) fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }

    // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` is safe for any
    // non-zero `pid`; it returns either a valid handle or NULL on error.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        // SAFETY: `GetLastError` reads the calling thread's last-error code set by `OpenProcess`.
        let err = unsafe { GetLastError() };
        return err == ERROR_ACCESS_DENIED;
    }

    let handle = ProcessHandle(raw);
    let mut exit_code: u32 = 0;

    // SAFETY: `handle.0` is a valid non-null process handle with
    // `PROCESS_QUERY_LIMITED_INFORMATION`, and `&raw mut exit_code` points to valid `u32` storage.
    let ok = unsafe { GetExitCodeProcess(handle.0, &raw mut exit_code) };
    ok != 0 && exit_code == STILL_ACTIVE
}
