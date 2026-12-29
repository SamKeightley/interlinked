//! Windows Win32 Job Object, dynamic `userenv.dll` `ZeroNetAppContainer` token isolation,
//! and process liveness helpers.
//!
//! All `unsafe` Win32 FFI calls are quarantined in this module and wrapped in
//! RAII handle guards so kernel handles, dynamic DLL modules, SIDs, and attribute lists
//! are always released on every exit path.

use std::ffi::{OsString, c_void};
use std::fs::File;
use std::io;
use std::mem::{size_of, transmute_copy};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::ptr;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use interlinked_core::CoreError;
use interlinked_core::config::SandboxMode;

use crate::env_scrub::{REDACTED_MARKER, is_sensitive_env_name};
use crate::net_isolation::{
    AppContainerSupport, NetworkMode, derive_zero_net_appcontainer_sid_name,
    is_windows_batch_program, resolve_windows_batch_shim, validate_windows_batch_shim,
};
use crate::{ExecRequest, ExecResult, join_pipe_reader, spawn_pipe_reader};

const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
const STILL_ACTIVE: u32 = 259;
const ERROR_ACCESS_DENIED: u32 = 5;
const HRESULT_ALREADY_EXISTS: i32 = 0x8007_00B7u32 as i32;

const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_IS_APP_CONTAINER_CLASS: u32 = 29;

const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

const HANDLE_FLAG_INHERIT: u32 = 0x0000_0001;
const STARTF_USESTDHANDLES: u32 = 0x0000_0100;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;

const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;
const PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: usize = 0x0002_0009;

const GENERIC_READ: u32 = 0x8000_0000;
const FILE_SHARE_READ: u32 = 0x0000_0001;
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
const OPEN_EXISTING: u32 = 3;
const INVALID_HANDLE_VALUE: *mut c_void = (-1isize) as *mut c_void;

/// NTSTATUS failure codes emitted by `ntdll!LdrpInitializeProcess` when an AppContainer token
/// lacks read/traverse DACL permissions on `lpCurrentDirectory` or a user-local DLL.
const STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
const STATUS_DLL_INIT_FAILED: i32 = 0xC000_0142u32 as i32;

/// Win32 `SECURITY_CAPABILITIES` (`winnt.h`) passed via
/// `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` (`0x0002_0009`).
///
/// Setting `capabilities = NULL` and `capability_count = 0` omits `internetClient`
/// (`S-1-15-3-1`), `internetClientServer` (`S-1-15-3-2`), and `privateNetworkClientServer`
/// (`S-1-15-3-3`), instructing Windows Filtering Platform (`afd.sys`) to block outbound
/// network sockets at the kernel boundary.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SecurityCapabilities {
    pub app_container_sid: *mut c_void,
    pub capabilities: *mut c_void,
    pub capability_count: u32,
    pub reserved: u32,
}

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

#[repr(C)]
struct SecurityAttributes {
    n_length: u32,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: i32,
}

#[repr(C)]
struct StartupInfoW {
    cb: u32,
    lp_reserved: *mut u16,
    lp_desktop: *mut u16,
    lp_title: *mut u16,
    dw_x: u32,
    dw_y: u32,
    dw_x_size: u32,
    dw_y_size: u32,
    dw_x_count_chars: u32,
    dw_y_count_chars: u32,
    dw_fill_attribute: u32,
    dw_flags: u32,
    w_show_window: u16,
    cb_reserved2: u16,
    lp_reserved2: *mut u8,
    h_std_input: *mut c_void,
    h_std_output: *mut c_void,
    h_std_error: *mut c_void,
}

#[repr(C)]
struct StartupInfoExW {
    startup_info: StartupInfoW,
    lp_attribute_list: *mut c_void,
}

#[repr(C)]
#[derive(Default)]
struct ProcessInformation {
    h_process: *mut c_void,
    h_thread: *mut c_void,
    dw_process_id: u32,
    dw_thread_id: u32,
}

#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<SecurityCapabilities>() == 24);
    assert!(size_of::<JobObjectBasicLimitInformation>() == 64);
    assert!(size_of::<IoCounters>() == 48);
    assert!(size_of::<JobObjectExtendedLimitInformation>() == 144);
    assert!(size_of::<StartupInfoW>() == 104);
    assert!(size_of::<StartupInfoExW>() == 112);
    assert!(size_of::<ProcessInformation>() == 24);
};

#[cfg(target_pointer_width = "32")]
const _: () = {
    assert!(size_of::<SecurityCapabilities>() == 16);
    assert!(size_of::<JobObjectBasicLimitInformation>() == 48);
    assert!(size_of::<IoCounters>() == 48);
    assert!(size_of::<JobObjectExtendedLimitInformation>() == 112);
};

// SAFETY: These declarations match the documented Windows `kernel32.dll` ABI
// (`jobapi2.h`, `processthreadsapi.h`, `handleapi.h`, `errhandlingapi.h`,
// `libloaderapi.h`, `namedpipeapi.h`, `fileapi.h`).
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
    fn GetCurrentProcess() -> *mut c_void;
    fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
    fn TerminateProcess(h_process: *mut c_void, u_exit_code: u32) -> i32;
    fn GetLastError() -> u32;
    fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
    fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
    fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
    fn CreatePipe(
        h_read_pipe: *mut *mut c_void,
        h_write_pipe: *mut *mut c_void,
        lp_pipe_attributes: *const c_void,
        n_size: u32,
    ) -> i32;
    fn SetHandleInformation(h_object: *mut c_void, dw_mask: u32, dw_flags: u32) -> i32;
    fn CreateFileW(
        lp_file_name: *const u16,
        dw_desired_access: u32,
        dw_share_mode: u32,
        lp_security_attributes: *const SecurityAttributes,
        dw_creation_disposition: u32,
        dw_flags_and_attributes: u32,
        h_template_file: *mut c_void,
    ) -> *mut c_void;
    fn InitializeProcThreadAttributeList(
        lp_attribute_list: *mut c_void,
        dw_attribute_count: u32,
        dw_flags: u32,
        lp_size: *mut usize,
    ) -> i32;
    fn UpdateProcThreadAttribute(
        lp_attribute_list: *mut c_void,
        dw_flags: u32,
        attribute: usize,
        lp_value: *const c_void,
        cb_size: usize,
        lp_previous_value: *mut c_void,
        lp_return_size: *const usize,
    ) -> i32;
    fn DeleteProcThreadAttributeList(lp_attribute_list: *mut c_void);
    fn CreateProcessW(
        lp_application_name: *const u16,
        lp_command_line: *mut u16,
        lp_process_attributes: *const c_void,
        lp_thread_attributes: *const c_void,
        b_inherit_handles: i32,
        dw_creation_flags: u32,
        lp_environment: *const c_void,
        lp_current_directory: *const u16,
        lp_startup_info: *const StartupInfoExW,
        lp_process_information: *mut ProcessInformation,
    ) -> i32;
}

type CreateAppContainerProfileFn = unsafe extern "system" fn(
    psz_app_container_name: *const u16,
    psz_display_name: *const u16,
    psz_description: *const u16,
    p_capabilities: *mut c_void,
    dw_capability_count: u32,
    pp_sid_app_container_sid: *mut *mut c_void,
) -> i32;

type DeriveAppContainerSidFn = unsafe extern "system" fn(
    psz_app_container_name: *const u16,
    ppsid_app_container_sid: *mut *mut c_void,
) -> i32;

type DeleteAppContainerProfileFn =
    unsafe extern "system" fn(psz_app_container_name: *const u16) -> i32;

type FreeSidFn = unsafe extern "system" fn(p_sid: *mut c_void) -> *mut c_void;

type OpenProcessTokenFn = unsafe extern "system" fn(
    process_handle: *mut c_void,
    desired_access: u32,
    token_handle: *mut *mut c_void,
) -> i32;

type GetTokenInformationFn = unsafe extern "system" fn(
    token_handle: *mut c_void,
    token_information_class: u32,
    token_information: *mut c_void,
    token_information_length: u32,
    return_length: *mut u32,
) -> i32;

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// RAII guard for a Win32 kernel handle closed via `CloseHandle`.
struct WinHandle(*mut c_void);

impl WinHandle {
    fn into_raw(mut self) -> *mut c_void {
        let raw = self.0;
        self.0 = ptr::null_mut();
        raw
    }
}

#[allow(unsafe_code)]
impl Drop for WinHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is an exclusively owned Win32 kernel handle closed once here.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// RAII guard for a dynamically loaded Win32 `HMODULE` (`LoadLibraryW` / `FreeLibrary`).
struct DynamicDll(*mut c_void);

impl DynamicDll {
    #[allow(unsafe_code)]
    fn load(dll_name: &str) -> io::Result<Self> {
        let wide = to_wide_null(dll_name);
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 DLL basename loaded via Win32 loader.
        let handle = unsafe { LoadLibraryW(wide.as_ptr()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }

    #[allow(unsafe_code)]
    fn resolve_raw(&self, symbol_nul: &[u8]) -> io::Result<*const c_void> {
        if !symbol_nul.ends_with(&[0]) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "GetProcAddress symbol must be NUL-terminated",
            ));
        }
        // SAFETY: `self.0` is a valid loaded `HMODULE`, and `symbol_nul` is NUL-terminated ASCII.
        let addr = unsafe { GetProcAddress(self.0, symbol_nul.as_ptr()) };
        if addr.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(addr)
    }
}

#[allow(unsafe_code)]
impl Drop for DynamicDll {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was returned by `LoadLibraryW` and is decremented once on drop.
            unsafe {
                let _ = FreeLibrary(self.0);
            }
        }
    }
}

#[allow(unsafe_code)]
unsafe fn cast_proc<T: Copy>(raw: *const c_void) -> T {
    // SAFETY: Caller guarantees `T` is a pointer-sized `unsafe extern "system" fn(...)`
    // matching the exact Win32 ABI of the resolved `FARPROC` address `raw`.
    unsafe { transmute_copy(&raw) }
}

/// Checks whether the current process is already executing inside a Windows AppContainer token
/// (e.g., nested sandboxed runners where nested AppContainer child creation is denied by NT).
#[allow(unsafe_code)]
pub(crate) fn is_current_process_in_appcontainer() -> bool {
    let Ok(advapi) = DynamicDll::load("advapi32.dll") else {
        return false;
    };
    let Ok(open_raw) = advapi.resolve_raw(b"OpenProcessToken\0") else {
        return false;
    };
    let Ok(info_raw) = advapi.resolve_raw(b"GetTokenInformation\0") else {
        return false;
    };

    // SAFETY: `open_raw` and `info_raw` are resolved from `advapi32.dll` with matching ABIs.
    let (open_tok, get_info): (OpenProcessTokenFn, GetTokenInformationFn) =
        unsafe { (cast_proc(open_raw), cast_proc(info_raw)) };

    let mut tok_raw: *mut c_void = ptr::null_mut();
    // SAFETY: `GetCurrentProcess()` returns the pseudo-handle for this process; `tok_raw`
    // receives a real token handle opened with `TOKEN_QUERY`.
    let opened = unsafe { open_tok(GetCurrentProcess(), TOKEN_QUERY, &raw mut tok_raw) };
    if opened == 0 || tok_raw.is_null() {
        return false;
    }
    let tok_guard = WinHandle(tok_raw);

    let mut is_ac: u32 = 0;
    let mut ret_len: u32 = 0;
    // SAFETY: `TokenIsAppContainer` (class 29) writes a `DWORD` (`u32`, 4 bytes) into `is_ac`.
    let ok = unsafe {
        get_info(
            tok_guard.0,
            TOKEN_IS_APP_CONTAINER_CLASS,
            (&raw mut is_ac).cast::<c_void>(),
            u32::try_from(size_of::<u32>()).unwrap_or(4),
            &raw mut ret_len,
        )
    };
    ok != 0 && is_ac != 0
}

/// Zero-capability Windows `AppContainer` profile provisioned dynamically via `userenv.dll`
/// and `advapi32.dll`.
///
/// Constructs a zero-capability [`SecurityCapabilities`] (`capabilities = NULL`,
/// `capability_count = 0`), omitting `WinCapabilityInternetClientSid` (`S-1-15-3-1`) so
/// Windows Filtering Platform blocks all outbound network sockets at the kernel boundary.
pub struct AppContainerZeroNetProfile {
    profile_name: String,
    psid: *mut c_void,
    delete_fn: DeleteAppContainerProfileFn,
    free_sid_fn: FreeSidFn,
    _userenv: DynamicDll,
    _advapi32: DynamicDll,
}

impl AppContainerZeroNetProfile {
    /// Provisions (or opens if already registered) a zero-capability `AppContainer` profile
    /// named `profile_name` using dynamically resolved `userenv.dll` and `advapi32.dll` symbols.
    #[allow(unsafe_code)]
    pub fn create_or_open(profile_name: &str) -> io::Result<Self> {
        if profile_name.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "AppContainer profile name must not be empty",
            ));
        }

        let userenv = DynamicDll::load("userenv.dll")?;
        let advapi32 = DynamicDll::load("advapi32.dll")?;

        let create_raw = userenv.resolve_raw(b"CreateAppContainerProfile\0")?;
        let derive_raw = userenv.resolve_raw(b"DeriveAppContainerSidFromAppContainerName\0")?;
        let delete_raw = userenv.resolve_raw(b"DeleteAppContainerProfile\0")?;
        let free_sid_raw = advapi32.resolve_raw(b"FreeSid\0")?;

        // SAFETY: All four symbols were resolved from `userenv.dll` and `advapi32.dll`
        // and match their documented `extern "system"` Win32 C ABIs.
        let (create_fn, derive_fn, delete_fn, free_sid_fn): (
            CreateAppContainerProfileFn,
            DeriveAppContainerSidFn,
            DeleteAppContainerProfileFn,
            FreeSidFn,
        ) = unsafe {
            (
                cast_proc(create_raw),
                cast_proc(derive_raw),
                cast_proc(delete_raw),
                cast_proc(free_sid_raw),
            )
        };

        let name_w = to_wide_null(profile_name);
        let display_w = to_wide_null("Interlinked ZeroNet Sandbox");
        let desc_w = to_wide_null("Interlinked zero-capability network-isolated AppContainer");
        let mut psid: *mut c_void = ptr::null_mut();

        // SAFETY: `name_w`, `display_w`, and `desc_w` are NUL-terminated UTF-16 strings;
        // `pCapabilities = NULL` and `dwCapabilityCount = 0` explicitly create a zero-capability
        // AppContainer profile; `psid` receives the allocated `PSID` on `S_OK` (`0`).
        let hr = unsafe {
            create_fn(
                name_w.as_ptr(),
                display_w.as_ptr(),
                desc_w.as_ptr(),
                ptr::null_mut(),
                0,
                &raw mut psid,
            )
        };

        if hr == HRESULT_ALREADY_EXISTS {
            // SAFETY: When the profile already exists, `DeriveAppContainerSidFromAppContainerName`
            // derives and allocates the matching `PSID` (freed via `FreeSid` on drop).
            let derive_hr = unsafe { derive_fn(name_w.as_ptr(), &raw mut psid) };
            if derive_hr < 0 || psid.is_null() {
                return Err(hresult_to_io_error(
                    derive_hr,
                    "DeriveAppContainerSidFromAppContainerName",
                ));
            }
        } else if hr < 0 || psid.is_null() {
            return Err(hresult_to_io_error(hr, "CreateAppContainerProfile"));
        }

        Ok(Self {
            profile_name: profile_name.to_string(),
            psid,
            delete_fn,
            free_sid_fn,
            _userenv: userenv,
            _advapi32: advapi32,
        })
    }

    /// Provisions or opens the deterministic workspace-scoped `ZeroNetAppContainer` profile
    /// derived via [`derive_zero_net_appcontainer_sid_name`].
    pub fn for_workspace(repo_root: &Path) -> io::Result<Self> {
        let name = derive_zero_net_appcontainer_sid_name(repo_root);
        Self::create_or_open(&name)
    }

    /// Returns the registered `AppContainer` profile name.
    #[must_use]
    pub fn profile_name(&self) -> &str {
        &self.profile_name
    }

    /// Constructs the zero-capability [`SecurityCapabilities`] descriptor for this profile
    /// (`capabilities = NULL`, `capability_count = 0`).
    #[must_use]
    pub const fn security_capabilities(&self) -> SecurityCapabilities {
        SecurityCapabilities {
            app_container_sid: self.psid,
            capabilities: ptr::null_mut(),
            capability_count: 0,
            reserved: 0,
        }
    }

    /// Releases the in-memory `PSID` and deletes the registered profile via `DeleteAppContainerProfile`.
    #[allow(unsafe_code)]
    pub fn delete_profile(mut self) -> io::Result<()> {
        if !self.psid.is_null() {
            // SAFETY: `self.psid` was allocated by `userenv.dll` and is freed once via `FreeSid`
            // before nulling out `self.psid` so `Drop` will not double-free.
            unsafe {
                let _ = (self.free_sid_fn)(self.psid);
            }
            self.psid = ptr::null_mut();
        }
        let name_w = to_wide_null(&self.profile_name);
        // SAFETY: `name_w` is a valid NUL-terminated UTF-16 profile name; `_userenv` remains
        // loaded for the duration of `self`.
        let hr = unsafe { (self.delete_fn)(name_w.as_ptr()) };
        if hr < 0 {
            return Err(hresult_to_io_error(hr, "DeleteAppContainerProfile"));
        }
        Ok(())
    }
}

#[allow(unsafe_code)]
impl Drop for AppContainerZeroNetProfile {
    fn drop(&mut self) {
        if !self.psid.is_null() {
            // SAFETY: `self.psid` was allocated by `CreateAppContainerProfile` or
            // `DeriveAppContainerSidFromAppContainerName` and must be released via `FreeSid`.
            unsafe {
                let _ = (self.free_sid_fn)(self.psid);
            }
            self.psid = ptr::null_mut();
        }
    }
}

fn hresult_to_io_error(hr: i32, api: &str) -> io::Error {
    let u = hr as u32;
    let kind = if u == 0x8007_0005 {
        io::ErrorKind::PermissionDenied
    } else {
        io::ErrorKind::Other
    };
    io::Error::new(kind, format!("{api} failed with HRESULT 0x{u:08X}"))
}

/// Probes whether the current Windows host & process token permit creating a zero-capability
/// `ZeroNetAppContainer` profile and attaching `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`.
pub(crate) fn probe_appcontainer_zero_net_support() -> AppContainerSupport {
    if is_current_process_in_appcontainer() {
        return AppContainerSupport::Unavailable {
            reason: "current process is executing inside a nested AppContainer token".to_string(),
        };
    }

    let probe_name = format!("interlinked.sandbox.probe.{}", std::process::id());
    let profile = match AppContainerZeroNetProfile::create_or_open(&probe_name) {
        Ok(p) => p,
        Err(err) => {
            return AppContainerSupport::Unavailable {
                reason: err.to_string(),
            };
        }
    };

    let mut sec_caps = profile.security_capabilities();
    let attr_res = ProcThreadAttrBuffer::with_security_only(&mut sec_caps);
    let _ = profile.delete_profile();

    match attr_res {
        Ok(_) => AppContainerSupport::Available,
        Err(err) => AppContainerSupport::Unavailable {
            reason: format!("ProcThreadAttributeList security capabilities rejected: {err}"),
        },
    }
}

/// RAII guard for an initialized Win32 `LPPROC_THREAD_ATTRIBUTE_LIST` buffer.
struct ProcThreadAttrBuffer {
    buf: Vec<u8>,
    initialized: bool,
}

impl ProcThreadAttrBuffer {
    #[allow(unsafe_code)]
    fn allocate(attribute_count: u32) -> io::Result<Self> {
        let mut required: usize = 0;
        // SAFETY: Passing `NULL` queries the exact buffer byte size in `required`.
        unsafe {
            let _ = InitializeProcThreadAttributeList(
                ptr::null_mut(),
                attribute_count,
                0,
                &raw mut required,
            );
        }
        if required == 0 {
            return Err(io::Error::last_os_error());
        }

        let mut buf = vec![0u8; required];
        // SAFETY: `buf` has `required` bytes as requested by the initial size probe.
        let ok = unsafe {
            InitializeProcThreadAttributeList(
                buf.as_mut_ptr().cast::<c_void>(),
                attribute_count,
                0,
                &raw mut required,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            buf,
            initialized: true,
        })
    }

    #[allow(unsafe_code)]
    fn with_security_only(sec_caps: &mut SecurityCapabilities) -> io::Result<Self> {
        let mut list = Self::allocate(1)?;
        // SAFETY: `list` is initialized for 1 attribute and `sec_caps` outlives this call.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                list.as_mut_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                (sec_caps as *const SecurityCapabilities).cast::<c_void>(),
                size_of::<SecurityCapabilities>(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(list)
    }

    #[allow(unsafe_code)]
    fn with_security_and_handles(
        sec_caps: &SecurityCapabilities,
        inheritable_handles: &[*mut c_void],
    ) -> io::Result<Self> {
        let mut list = Self::allocate(2)?;
        // SAFETY: `list` is initialized for 2 attributes; `sec_caps` and `inheritable_handles`
        // remain pinned at stable stack addresses by the caller until `CreateProcessW` returns.
        let ok_sec = unsafe {
            UpdateProcThreadAttribute(
                list.as_mut_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                (sec_caps as *const SecurityCapabilities).cast::<c_void>(),
                size_of::<SecurityCapabilities>(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if ok_sec == 0 {
            return Err(io::Error::last_os_error());
        }

        // SAFETY: `inheritable_handles` points to valid inheritable Win32 handles in this process.
        let ok_handles = unsafe {
            UpdateProcThreadAttribute(
                list.as_mut_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                inheritable_handles.as_ptr().cast::<c_void>(),
                std::mem::size_of_val(inheritable_handles),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if ok_handles == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(list)
    }

    fn as_mut_ptr(&mut self) -> *mut c_void {
        self.buf.as_mut_ptr().cast::<c_void>()
    }
}

#[allow(unsafe_code)]
impl Drop for ProcThreadAttrBuffer {
    fn drop(&mut self) {
        if self.initialized && !self.buf.is_empty() {
            // SAFETY: `self.buf` was initialized by `InitializeProcThreadAttributeList` and
            // is cleaned up once here before `Vec<u8>` memory is freed.
            unsafe {
                DeleteProcThreadAttributeList(self.buf.as_mut_ptr().cast::<c_void>());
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

    let handle = WinHandle(raw);
    let mut exit_code: u32 = 0;

    // SAFETY: `handle.0` is a valid non-null process handle with
    // `PROCESS_QUERY_LIMITED_INFORMATION`, and `&raw mut exit_code` points to valid `u32` storage.
    let ok = unsafe { GetExitCodeProcess(handle.0, &raw mut exit_code) };
    ok != 0 && exit_code == STILL_ACTIVE
}

/// Computes the Windows sandbox enforcement label for `(sandbox, net_mode, scrub_secrets)`
/// given detected [`AppContainerSupport`].
#[must_use]
pub(crate) fn enforcement_label_for_support(
    sandbox: SandboxMode,
    net_mode: NetworkMode,
    scrub_secrets: bool,
    support: &AppContainerSupport,
) -> &'static str {
    if sandbox == SandboxMode::Off {
        return "none";
    }
    if matches!(net_mode, NetworkMode::None) && support.is_available() {
        if scrub_secrets {
            "windows-appcontainer-zero-net+env-scrub"
        } else {
            "windows-appcontainer-zero-net"
        }
    } else if scrub_secrets {
        "windows-job-object+env-scrub"
    } else {
        "windows-job-object"
    }
}

/// Outcome of attempting execution inside a zero-capability Windows `AppContainer`.
pub(crate) enum ZeroNetAttempt {
    /// Process executed inside `windows-appcontainer-zero-net` with WFP network isolation.
    Executed(ExecResult),
    /// Host privileges or target directory DACL prevented `AppContainer` startup; caller
    /// should fall back gracefully to `windows-job-object`.
    FallbackToJobObject,
}

#[allow(unsafe_code)]
fn create_inheritable_pipe() -> io::Result<(File, WinHandle)> {
    let sa = SecurityAttributes {
        n_length: u32::try_from(size_of::<SecurityAttributes>()).unwrap_or(24),
        lp_security_descriptor: ptr::null_mut(),
        b_inherit_handle: 1,
    };
    let mut read_raw: *mut c_void = ptr::null_mut();
    let mut write_raw: *mut c_void = ptr::null_mut();
    // SAFETY: `sa` enables inheritance on both ends initially; we immediately clear
    // `HANDLE_FLAG_INHERIT` on the parent's `read_raw` end below.
    let ok = unsafe {
        CreatePipe(
            &raw mut read_raw,
            &raw mut write_raw,
            (&raw const sa).cast::<c_void>(),
            0,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let read_guard = WinHandle(read_raw);
    let write_guard = WinHandle(write_raw);

    // SAFETY: `read_guard.0` is a valid pipe handle; clearing `HANDLE_FLAG_INHERIT` ensures
    // the child never inherits the parent's read handle.
    let set_ok = unsafe { SetHandleInformation(read_guard.0, HANDLE_FLAG_INHERIT, 0) };
    if set_ok == 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `into_raw()` transfers exclusive ownership of `read_raw` to `std::fs::File`.
    let read_file = unsafe { File::from_raw_handle(read_guard.into_raw()) };
    Ok((read_file, write_guard))
}

#[allow(unsafe_code)]
fn open_inheritable_nul_stdin() -> io::Result<WinHandle> {
    let sa = SecurityAttributes {
        n_length: u32::try_from(size_of::<SecurityAttributes>()).unwrap_or(24),
        lp_security_descriptor: ptr::null_mut(),
        b_inherit_handle: 1,
    };
    let nul_w = to_wide_null("NUL");
    // SAFETY: Opens the Win32 `NUL` device for read-only child `stdin` inheritance.
    let raw = unsafe {
        CreateFileW(
            nul_w.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &raw const sa,
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(WinHandle(raw))
}

fn quote_msvcrt_arg(out: &mut String, arg: &str) {
    let needs_quotes = arg.is_empty()
        || arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"'));
    if !needs_quotes {
        out.push_str(arg);
        return;
    }
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
        } else if ch == '"' {
            for _ in 0..(backslashes * 2 + 1) {
                out.push('\\');
            }
            out.push('"');
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push('\\');
            }
            backslashes = 0;
            out.push(ch);
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
}

fn resolve_system_program_if_bare(program: &str) -> String {
    if program.contains('\\') || program.contains('/') || program.contains(':') {
        return program.to_string();
    }
    if let Some(sys_root) = std::env::var_os("SystemRoot") {
        let base = Path::new(&sys_root).join("System32");
        let direct = base.join(program);
        if direct.is_file() {
            return direct.to_string_lossy().into_owned();
        }
        let with_exe = base.join(format!("{program}.exe"));
        if with_exe.is_file() {
            return with_exe.to_string_lossy().into_owned();
        }
    }
    program.to_string()
}

fn build_win32_command_line(program: &str, args: &[String]) -> Vec<u16> {
    let (resolved_prog, resolved_args) = resolve_windows_batch_shim(program, args);
    let exe_path = resolve_system_program_if_bare(&resolved_prog);
    let mut line = String::new();
    quote_msvcrt_arg(&mut line, &exe_path);

    if is_windows_batch_program(program) && resolved_args.len() == 4 {
        for arg in &resolved_args[..3] {
            line.push(' ');
            quote_msvcrt_arg(&mut line, arg);
        }
        line.push(' ');
        line.push_str(&resolved_args[3]);
    } else {
        for arg in &resolved_args {
            line.push(' ');
            quote_msvcrt_arg(&mut line, arg);
        }
    }
    to_wide_null(&line)
}

fn build_scrubbed_unicode_env_block(scrub_secrets: bool) -> (Vec<u16>, usize) {
    let mut scrubbed_count = 0usize;
    let mut entries: Vec<(String, OsString, OsString)> = Vec::new();
    for (k, v) in std::env::vars_os() {
        if k.is_empty() {
            continue;
        }
        let val = if scrub_secrets && is_sensitive_env_name(&k) {
            scrubbed_count += 1;
            OsString::from(REDACTED_MARKER)
        } else {
            v
        };
        let sort_key = k.to_string_lossy().to_ascii_uppercase();
        entries.push((sort_key, k, val));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut block = Vec::new();
    for (_upper, k, v) in entries {
        block.extend(k.encode_wide().filter(|&u| u != 0));
        block.push(u16::from(b'='));
        block.extend(v.encode_wide().filter(|&u| u != 0));
        block.push(0);
    }
    block.push(0);
    (block, scrubbed_count)
}

#[allow(unsafe_code)]
fn wait_win32_process(
    proc_handle: *mut c_void,
    started: Instant,
    timeout_secs: u64,
) -> (i32, bool) {
    let deadline = (timeout_secs > 0).then(|| Duration::from_secs(timeout_secs));
    let poll = Duration::from_millis(10);
    loop {
        let mut code: u32 = 0;
        // SAFETY: `proc_handle` is a live child process handle returned by `CreateProcessW`.
        let ok = unsafe { GetExitCodeProcess(proc_handle, &raw mut code) };
        if ok == 0 {
            return (1, false);
        }
        if code != STILL_ACTIVE {
            return (code as i32, false);
        }
        if let Some(limit) = deadline {
            let elapsed = started.elapsed();
            if elapsed >= limit {
                return (124, true);
            }
            thread::sleep((limit.saturating_sub(elapsed)).min(poll));
        } else {
            thread::sleep(poll);
        }
    }
}

/// Global mutex serializing inheritable pipe handle creation + `CreateProcessW` so concurrent
/// threads spawning `ZeroNetAppContainer` children never race on inheritable handles or profile
/// registration.
static APPCONTAINER_SPAWN_LOCK: Mutex<()> = Mutex::new(());

/// Attempts to execute `req` inside a kernel-enforced zero-capability Windows `AppContainer`
/// (`Capabilities = NULL`, `CapabilityCount = 0`) paired with a kill-on-close Job Object.
///
/// Degrades gracefully ([`ZeroNetAttempt::FallbackToJobObject`]) when host privileges deny
/// `CreateAppContainerProfile` (nested sandboxed runners) or when the target executable/directory
/// DACL denies `AppContainerSid` access.
#[allow(unsafe_code)]
pub(crate) fn try_run_zero_net_appcontainer(
    req: &ExecRequest,
) -> Result<ZeroNetAttempt, CoreError> {
    validate_windows_batch_shim(&req.program, &req.args)
        .map_err(|msg| CoreError::Io(io::Error::new(io::ErrorKind::InvalidInput, msg)))?;

    if is_current_process_in_appcontainer() {
        return Ok(ZeroNetAttempt::FallbackToJobObject);
    }

    let spawn_guard = APPCONTAINER_SPAWN_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);

    let Ok(profile) = AppContainerZeroNetProfile::for_workspace(&req.cwd) else {
        return Ok(ZeroNetAttempt::FallbackToJobObject);
    };

    let job = JobHandle::create_kill_on_close().map_err(CoreError::Io)?;
    let nul_in = open_inheritable_nul_stdin().map_err(CoreError::Io)?;
    let (out_read, out_write) = create_inheritable_pipe().map_err(CoreError::Io)?;
    let (err_read, err_write) = create_inheritable_pipe().map_err(CoreError::Io)?;

    let sec_caps = profile.security_capabilities();
    let inheritable = [nul_in.0, out_write.0, err_write.0];
    let Ok(mut attr_list) =
        ProcThreadAttrBuffer::with_security_and_handles(&sec_caps, &inheritable)
    else {
        return Ok(ZeroNetAttempt::FallbackToJobObject);
    };

    let mut cmd_line = build_win32_command_line(&req.program, &req.args);
    let (env_block, scrubbed_env_count) = build_scrubbed_unicode_env_block(req.scrub_secrets);
    let mut cwd_w: Vec<u16> = req.cwd.as_os_str().encode_wide().collect();
    cwd_w.push(0);

    let startup_ex = StartupInfoExW {
        startup_info: StartupInfoW {
            cb: u32::try_from(size_of::<StartupInfoExW>()).unwrap_or(112),
            lp_reserved: ptr::null_mut(),
            lp_desktop: ptr::null_mut(),
            lp_title: ptr::null_mut(),
            dw_x: 0,
            dw_y: 0,
            dw_x_size: 0,
            dw_y_size: 0,
            dw_x_count_chars: 0,
            dw_y_count_chars: 0,
            dw_fill_attribute: 0,
            dw_flags: STARTF_USESTDHANDLES,
            w_show_window: 0,
            cb_reserved2: 0,
            lp_reserved2: ptr::null_mut(),
            h_std_input: nul_in.0,
            h_std_output: out_write.0,
            h_std_error: err_write.0,
        },
        lp_attribute_list: attr_list.as_mut_ptr(),
    };
    let mut proc_info = ProcessInformation::default();

    let started = Instant::now();
    // SAFETY: `cmd_line` is a mutable NUL-terminated UTF-16 command string, `env_block` is a
    // double-NUL-terminated UTF-16 environment block, `cwd_w` is NUL-terminated UTF-16,
    // `startup_ex.startup_info.cb == sizeof(STARTUPINFOEXW)`, and `sec_caps` + `inheritable`
    // remain valid on the stack through `CreateProcessW`.
    let spawned = unsafe {
        CreateProcessW(
            ptr::null(),
            cmd_line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
            env_block.as_ptr().cast::<c_void>(),
            cwd_w.as_ptr(),
            &raw const startup_ex,
            &raw mut proc_info,
        )
    };
    if spawned == 0 {
        return Ok(ZeroNetAttempt::FallbackToJobObject);
    }

    let proc_guard = WinHandle(proc_info.h_process);
    let thread_guard = WinHandle(proc_info.h_thread);
    drop(thread_guard);
    // Close child ends of stdio handles in parent so pipe readers observe EOF on child exit,
    // then release `APPCONTAINER_SPAWN_LOCK` before blocking on child execution.
    drop(nul_in);
    drop(out_write);
    drop(err_write);
    drop(attr_list);
    drop(profile);
    drop(spawn_guard);

    let _ = job.assign_process(proc_guard.0);

    let stdout_handle = spawn_pipe_reader(Some(out_read));
    let stderr_handle = spawn_pipe_reader(Some(err_read));

    let (exit_code, timed_out) = wait_win32_process(proc_guard.0, started, req.timeout_secs);
    if timed_out {
        job.terminate(124);
        // SAFETY: `proc_guard.0` is a valid child process handle owned by `proc_guard`.
        unsafe {
            let _ = TerminateProcess(proc_guard.0, 124);
        }
    }
    drop(job);

    let stdout_bytes = join_pipe_reader(stdout_handle);
    let stderr_bytes = join_pipe_reader(stderr_handle);

    // If NT loader aborted child initialization before `main()` due to `cwd` or DLL DACLs not
    // granting `AppContainerSid`, fall back cleanly to Job Object execution.
    if !timed_out
        && stdout_bytes.is_empty()
        && matches!(exit_code, STATUS_ACCESS_DENIED | STATUS_DLL_INIT_FAILED)
    {
        return Ok(ZeroNetAttempt::FallbackToJobObject);
    }

    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let mut stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();
    if timed_out {
        stderr.push_str(&format!("\nCommand timed out after {}s", req.timeout_secs));
    }
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let enforcement = enforcement_label_for_support(
        req.sandbox,
        NetworkMode::None,
        req.scrub_secrets,
        &AppContainerSupport::Available,
    )
    .to_string();

    Ok(ZeroNetAttempt::Executed(ExecResult {
        exit_code,
        stdout,
        stderr,
        timed_out,
        elapsed_ms,
        enforcement,
        scrubbed_env_count,
    }))
}

/// Builds a Windows [`Command`], wrapping `.cmd` and `.bat` targets cleanly via
/// [`resolve_windows_batch_shim`] (`cmd.exe /d /s /c ...`) while rejecting
/// `cmd.exe` metacharacter injection payloads (`CVE-2024-24576`).
pub(crate) fn build_command(
    program: &str,
    args: &[String],
    sandbox: SandboxMode,
    scrub_secrets: bool,
) -> io::Result<(Command, String)> {
    validate_windows_batch_shim(program, args)
        .map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;

    let (resolved_prog, resolved_args) = resolve_windows_batch_shim(program, args);
    let mut cmd = Command::new(&resolved_prog);
    if is_windows_batch_program(program) && resolved_args.len() == 4 {
        cmd.args(&resolved_args[..3]);
        cmd.raw_arg(&resolved_args[3]);
    } else {
        cmd.args(&resolved_args);
    }

    let unavailable = AppContainerSupport::Unavailable {
        reason: String::new(),
    };
    let enforcement =
        enforcement_label_for_support(sandbox, NetworkMode::Full, scrub_secrets, &unavailable);
    Ok((cmd, enforcement.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ExecRequest, NetworkMode, run_sandboxed_with_network};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempWorkspace(PathBuf);

    impl TempWorkspace {
        fn new(tag: &str) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "interlinked win sandbox {tag} {} {seq}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempWorkspace {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn executes_cmd_and_bat_shims_with_spaces_and_nul_stdio_inside_job_object() {
        let ws = TempWorkspace::new("batch shim");
        let cmd_script = ws.path().join("shim runner.cmd");
        fs::write(
            &cmd_script,
            "@echo off\r\necho hidden > \\\\.\\NUL\r\necho arg1=%~1\r\necho arg2=%~2\r\n",
        )
        .unwrap();

        let req = ExecRequest {
            program: cmd_script.to_string_lossy().into_owned(),
            args: vec!["hello world".to_string(), "--flag=ok".to_string()],
            cwd: ws.path().to_path_buf(),
            sandbox: SandboxMode::WorkspaceRw,
            timeout_secs: 10,
            scrub_secrets: true,
        };

        let res = run_sandboxed_with_network(&req, NetworkMode::LoopbackOnly).unwrap();
        assert_eq!(res.exit_code, 0, "stderr: {:?}", res.stderr);
        assert!(
            res.stdout.contains("arg1=hello world"),
            "stdout: {:?}",
            res.stdout
        );
        assert!(
            res.stdout.contains("arg2=--flag=ok"),
            "stdout: {:?}",
            res.stdout
        );
        assert!(!res.stdout.contains("hidden"));
        assert_eq!(res.enforcement, "windows-job-object+env-scrub");
    }

    #[test]
    fn rejects_batch_shim_metacharacter_injection_before_spawning() {
        let ws = TempWorkspace::new("batch inject");
        let bat_script = ws.path().join("safe.bat");
        fs::write(&bat_script, "@echo off\r\necho ok\r\n").unwrap();

        let req = ExecRequest {
            program: bat_script.to_string_lossy().into_owned(),
            args: vec!["clean & echo INJECTED".to_string()],
            cwd: ws.path().to_path_buf(),
            sandbox: SandboxMode::StrictNoNet,
            timeout_secs: 10,
            scrub_secrets: true,
        };

        let err = run_sandboxed_with_network(&req, NetworkMode::None)
            .expect_err("batch metacharacters must be rejected");
        assert!(
            err.to_string().contains("metacharacters"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn enforcement_labels_reflect_zero_net_appcontainer_and_graceful_fallback() {
        let avail = AppContainerSupport::Available;
        let denied = AppContainerSupport::Unavailable {
            reason: "nested sandbox".to_string(),
        };

        assert_eq!(
            enforcement_label_for_support(
                SandboxMode::StrictNoNet,
                NetworkMode::None,
                true,
                &avail
            ),
            "windows-appcontainer-zero-net+env-scrub"
        );
        assert_eq!(
            enforcement_label_for_support(
                SandboxMode::StrictNoNet,
                NetworkMode::None,
                false,
                &avail
            ),
            "windows-appcontainer-zero-net"
        );
        assert_eq!(
            enforcement_label_for_support(
                SandboxMode::StrictNoNet,
                NetworkMode::None,
                true,
                &denied
            ),
            "windows-job-object+env-scrub"
        );
        assert_eq!(
            enforcement_label_for_support(
                SandboxMode::WorkspaceRw,
                NetworkMode::LoopbackOnly,
                true,
                &avail
            ),
            "windows-job-object+env-scrub"
        );
        assert_eq!(
            enforcement_label_for_support(SandboxMode::Off, NetworkMode::None, true, &avail),
            "none"
        );
    }

    #[test]
    fn zero_net_appcontainer_profile_probe_and_execution_or_graceful_degradation() {
        let support = probe_appcontainer_zero_net_support();
        let sys32 = std::env::var_os("SystemRoot")
            .map(|r| PathBuf::from(r).join("System32"))
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32"));

        if support.is_available() {
            let profile_name = format!("interlinked.sandbox.unit.{}", std::process::id());
            let profile = AppContainerZeroNetProfile::create_or_open(&profile_name).unwrap();
            assert_eq!(profile.profile_name(), profile_name);
            let caps = profile.security_capabilities();
            assert!(!caps.app_container_sid.is_null());
            assert!(caps.capabilities.is_null());
            assert_eq!(caps.capability_count, 0);

            // Re-opening an existing profile exercises `DeriveAppContainerSidFromAppContainerName`.
            let reopened = AppContainerZeroNetProfile::create_or_open(&profile_name).unwrap();
            assert!(!reopened.security_capabilities().app_container_sid.is_null());
            drop(reopened);
            profile.delete_profile().unwrap();

            // Execute inside `C:\Windows\System32` (readable by `ALL APPLICATION PACKAGES`)
            // and verify `windows-appcontainer-zero-net` enforcement!
            let req = ExecRequest {
                program: "cmd.exe".to_string(),
                args: vec!["/C".to_string(), "echo zero-net-active".to_string()],
                cwd: sys32.clone(),
                sandbox: SandboxMode::StrictNoNet,
                timeout_secs: 10,
                scrub_secrets: true,
            };
            let res = run_sandboxed_with_network(&req, NetworkMode::None).unwrap();
            assert_eq!(res.exit_code, 0, "stderr: {:?}", res.stderr);
            assert!(res.stdout.contains("zero-net-active"));
            assert_eq!(res.enforcement, "windows-appcontainer-zero-net+env-scrub");

            // Kernel WFP / afd.sys must block network sockets inside zero-capability AppContainer!
            let net_probe = ExecRequest {
                program: "ping.exe".to_string(),
                args: vec![
                    "-n".to_string(),
                    "1".to_string(),
                    "-w".to_string(),
                    "200".to_string(),
                    "127.0.0.1".to_string(),
                ],
                cwd: sys32,
                sandbox: SandboxMode::StrictNoNet,
                timeout_secs: 10,
                scrub_secrets: true,
            };
            let net_res = run_sandboxed_with_network(&net_probe, NetworkMode::None).unwrap();
            assert_eq!(
                net_res.enforcement,
                "windows-appcontainer-zero-net+env-scrub"
            );
            assert_ne!(
                net_res.exit_code, 0,
                "outbound network probe must fail inside ZeroNetAppContainer: stdout={:?}",
                net_res.stdout
            );
        } else {
            // Nested sandboxed runner: must degrade cleanly to `windows-job-object+env-scrub`.
            let req = ExecRequest {
                program: "cmd.exe".to_string(),
                args: vec!["/C".to_string(), "echo fallback-active".to_string()],
                cwd: sys32,
                sandbox: SandboxMode::StrictNoNet,
                timeout_secs: 10,
                scrub_secrets: true,
            };
            let res = run_sandboxed_with_network(&req, NetworkMode::None).unwrap();
            assert_eq!(res.exit_code, 0);
            assert!(res.stdout.contains("fallback-active"));
            assert_eq!(res.enforcement, "windows-job-object+env-scrub");
        }
    }
}
