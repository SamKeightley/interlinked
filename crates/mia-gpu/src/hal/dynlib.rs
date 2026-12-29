//! Cross-platform zero-`*-sys` runtime shared-library loader ([`SharedLib`]) wrapping Win32
//! `LoadLibraryW` / `GetProcAddress` / `FreeLibrary` and POSIX `dlopen` / `dlsym` / `dlclose`,
//! plus headless-safe host graphics/font/windowing capability discovery ([`probe_host_graphics_hal`]).

use std::ffi::{CStr, CString, c_void};
use std::fmt;
use std::mem::{size_of, transmute_copy};
use std::ptr::NonNull;

use crate::rhi::BackendApi;

/// Error returned when opening or querying a runtime shared library via [`SharedLib`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DynLibError {
    InvalidName,
    LoadFailed { library: String, os_code: i32 },
    UnsupportedPlatform,
}

impl fmt::Display for DynLibError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName => {
                write!(
                    f,
                    "shared library or symbol name is empty or contains interior NUL"
                )
            }
            Self::LoadFailed { library, os_code } => {
                write!(
                    f,
                    "failed to dynamically load '{library}' (OS code {os_code})"
                )
            }
            Self::UnsupportedPlatform => {
                write!(
                    f,
                    "dynamic shared-library loading is unsupported on this target"
                )
            }
        }
    }
}

impl std::error::Error for DynLibError {}

#[cfg(windows)]
mod sys {
    use std::ffi::{CStr, c_char, c_void};
    use std::io;
    use std::ptr::NonNull;

    // SAFETY: Matches the documented Win32 `kernel32.dll` ABI (`libloaderapi.h`).
    #[allow(unsafe_code)]
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const c_char) -> *mut c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
    }

    pub(super) struct RawLibHandle(NonNull<c_void>);

    impl RawLibHandle {
        #[allow(unsafe_code)]
        pub(super) fn load(name: &str) -> Result<Self, i32> {
            let mut wide: Vec<u16> = name.encode_utf16().collect();
            wide.push(0);
            // SAFETY: `wide` is a valid NUL-terminated UTF-16 buffer containing no interior NULs
            // (checked by `SharedLib::load` before calling `sys::RawLibHandle::load`).
            let raw = unsafe { LoadLibraryW(wide.as_ptr()) };
            NonNull::new(raw)
                .map(Self)
                .ok_or_else(|| io::Error::last_os_error().raw_os_error().unwrap_or(-1))
        }

        #[allow(unsafe_code)]
        pub(super) fn symbol_addr(&self, sym: &CStr) -> Option<NonNull<c_void>> {
            // SAFETY: `self.0` is a live `HMODULE` returned by `LoadLibraryW` and `sym` is a valid
            // NUL-terminated ASCII/UTF-8 symbol name.
            let proc_ptr = unsafe { GetProcAddress(self.0.as_ptr(), sym.as_ptr()) };
            NonNull::new(proc_ptr)
        }
    }

    #[allow(unsafe_code)]
    impl Drop for RawLibHandle {
        fn drop(&mut self) {
            // SAFETY: `self.0` is an owned non-null `HMODULE` from `LoadLibraryW`, released once on drop.
            unsafe {
                let _ = FreeLibrary(self.0.as_ptr());
            }
        }
    }
}

#[cfg(unix)]
mod sys {
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    use std::ptr::NonNull;

    const RTLD_LAZY: c_int = 0x1;

    // SAFETY: Standard POSIX `dlopen`/`dlsym`/`dlclose` dynamic linker entrypoints (`<dlfcn.h>`).
    #[allow(unsafe_code)]
    #[cfg_attr(any(target_os = "linux", target_os = "android"), link(name = "dl"))]
    unsafe extern "C" {
        fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlclose(handle: *mut c_void) -> c_int;
    }

    pub(super) struct RawLibHandle(NonNull<c_void>);

    impl RawLibHandle {
        #[allow(unsafe_code)]
        pub(super) fn load(name: &str) -> Result<Self, i32> {
            let c_name = CString::new(name).map_err(|_| -2)?;
            // SAFETY: `c_name` is a valid NUL-terminated path/soname and `RTLD_LAZY` is a standard POSIX flag.
            let raw = unsafe { dlopen(c_name.as_ptr(), RTLD_LAZY) };
            NonNull::new(raw).map(Self).ok_or(-1)
        }

        #[allow(unsafe_code)]
        pub(super) fn symbol_addr(&self, sym: &CStr) -> Option<NonNull<c_void>> {
            // SAFETY: `self.0` is a valid handle returned by `dlopen` and `sym` is NUL-terminated.
            let proc_ptr = unsafe { dlsym(self.0.as_ptr(), sym.as_ptr()) };
            NonNull::new(proc_ptr)
        }
    }

    #[allow(unsafe_code)]
    impl Drop for RawLibHandle {
        fn drop(&mut self) {
            // SAFETY: `self.0` is an owned non-null `dlopen` handle, closed once on drop.
            unsafe {
                let _ = dlclose(self.0.as_ptr());
            }
        }
    }
}

#[cfg(not(any(windows, unix)))]
mod sys {
    use std::ffi::{CStr, c_void};
    use std::ptr::NonNull;

    pub(super) struct RawLibHandle;

    impl RawLibHandle {
        pub(super) fn load(_name: &str) -> Result<Self, i32> {
            Err(-1)
        }

        pub(super) fn symbol_addr(&self, _sym: &CStr) -> Option<NonNull<c_void>> {
            None
        }
    }
}

/// RAII dynamically loaded OS shared library (`HMODULE` on Win32, `void*` `dlopen` handle on Unix).
pub struct SharedLib {
    inner: sys::RawLibHandle,
    name: String,
}

// SAFETY: OS dynamic-linker module handles (`HMODULE` / `dlopen`) are process-wide reference-counted
// handles safe to transfer across threads; `FreeLibrary`/`dlclose` executes exclusively in `Drop`.
#[allow(unsafe_code)]
unsafe impl Send for SharedLib {}

// SAFETY: Symbol resolution (`GetProcAddress` / `dlsym`) on an immutable loaded module handle is thread-safe.
#[allow(unsafe_code)]
unsafe impl Sync for SharedLib {}

impl fmt::Debug for SharedLib {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SharedLib")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl SharedLib {
    /// Dynamically loads `name` via `LoadLibraryW` (Windows) or `dlopen` (Unix).
    ///
    /// # Errors
    /// Returns [`DynLibError`] if `name` is empty, contains a NUL byte, or cannot be opened by the OS loader.
    pub fn load(name: &str) -> Result<Self, DynLibError> {
        if name.is_empty() || name.as_bytes().contains(&0) {
            return Err(DynLibError::InvalidName);
        }
        if cfg!(not(any(windows, unix))) {
            return Err(DynLibError::UnsupportedPlatform);
        }
        let inner = sys::RawLibHandle::load(name).map_err(|os_code| DynLibError::LoadFailed {
            library: name.to_owned(),
            os_code,
        })?;
        Ok(Self {
            inner,
            name: name.to_owned(),
        })
    }

    /// Attempts to load the first available shared library from `candidates`.
    #[must_use]
    pub fn load_first(candidates: &[&str]) -> Option<Self> {
        candidates.iter().find_map(|name| Self::load(name).ok())
    }

    /// Name used to open this shared library.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Looks up `symbol` in the loaded library, returning its raw non-null symbol address.
    #[must_use]
    pub fn symbol_addr(&self, symbol: &str) -> Option<NonNull<c_void>> {
        if symbol.is_empty() {
            return None;
        }
        let c_sym = CString::new(symbol).ok()?;
        self.inner.symbol_addr(&c_sym)
    }

    /// Looks up a NUL-terminated [`CStr`] symbol in the loaded library without heap allocation.
    #[must_use]
    pub fn symbol_addr_cstr(&self, symbol: &CStr) -> Option<NonNull<c_void>> {
        if symbol.to_bytes().is_empty() {
            return None;
        }
        self.inner.symbol_addr(symbol)
    }

    /// Returns `true` when `symbol` resolves to a non-null export in this library.
    #[must_use]
    pub fn has_symbol(&self, symbol: &str) -> bool {
        self.symbol_addr(symbol).is_some()
    }

    /// Resolves `symbol` and casts its address to a typed FFI function pointer `F`.
    ///
    /// # Safety
    /// - `F` must be an `extern "system" fn(...)` or `extern "C" fn(...)` pointer type matching
    ///   the exact calling convention and parameter/return ABI of `symbol`.
    /// - The returned function pointer must not be invoked after this [`SharedLib`] is dropped.
    #[allow(unsafe_code)]
    #[must_use]
    pub unsafe fn load_fn<F: Copy>(&self, symbol: &str) -> Option<F> {
        if size_of::<F>() != size_of::<*mut c_void>() {
            return None;
        }
        let addr = self.symbol_addr(symbol)?.as_ptr();
        // SAFETY: Pointer width was verified equal to `size_of::<F>()`, and the caller upholds
        // that `F` is a function pointer matching the exported symbol's ABI and lifetime.
        Some(unsafe { transmute_copy::<*mut c_void, F>(&addr) })
    }
}

/// Diagnostic probe result for a single host OS graphics, font, or windowing shared library.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbedLibrary {
    pub tag: &'static str,
    pub library: &'static str,
    pub entry_symbol: &'static str,
    pub library_loaded: bool,
    pub symbol_resolved: bool,
}

impl ProbedLibrary {
    /// Returns `true` when both the shared library and its primary entrypoint resolved.
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        self.library_loaded && self.symbol_resolved
    }
}

/// Non-fatal capability matrix produced by [`probe_host_graphics_hal`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct HostHalReport {
    pub host_os: &'static str,
    pub preferred_backend: BackendApi,
    pub d3d12_available: bool,
    pub dxgi_available: bool,
    pub dwrite_available: bool,
    pub vulkan_available: bool,
    pub wayland_available: bool,
    pub x11_available: bool,
    pub metal_available: bool,
    pub coretext_available: bool,
    pub native_font_shaper_available: bool,
    pub probed_libraries: Vec<ProbedLibrary>,
}

impl HostHalReport {
    /// Returns `true` when a hardware GPU RHI loader (`DX12`, `Vulkan 1.3`, or `Metal 3`) is present.
    #[must_use]
    pub fn has_hardware_gpu_loader(&self) -> bool {
        self.preferred_backend != BackendApi::HeadlessCpu
    }
}

/// Probes host OS graphics, windowing, and typography shared libraries dynamically without
/// opening a window or failing in headless CI environments:
/// - **Windows:** `d3d12.dll`, `dxgi.dll`, `dwrite.dll`
/// - **Linux:** `libvulkan.so.1`, `libwayland-client.so.0`, `libX11.so.6`
/// - **macOS:** `Metal.framework`, `CoreText.framework`
#[must_use]
pub fn probe_host_graphics_hal() -> HostHalReport {
    let specs = platform_probe_specs();
    let mut results = Vec::with_capacity(specs.len());
    for &(tag, library, entry_symbol) in specs {
        results.push(probe_one_library(tag, library, entry_symbol));
    }
    evaluate_hal_report_from_probes(std::env::consts::OS, results)
}

fn probe_one_library(
    tag: &'static str,
    library: &'static str,
    entry_symbol: &'static str,
) -> ProbedLibrary {
    match SharedLib::load(library) {
        Ok(lib) => {
            let symbol_resolved = lib.has_symbol(entry_symbol);
            ProbedLibrary {
                tag,
                library,
                entry_symbol,
                library_loaded: true,
                symbol_resolved,
            }
        }
        Err(_) => ProbedLibrary {
            tag,
            library,
            entry_symbol,
            library_loaded: false,
            symbol_resolved: false,
        },
    }
}

const fn platform_probe_specs() -> &'static [(&'static str, &'static str, &'static str)] {
    #[cfg(windows)]
    {
        &[
            ("d3d12", "d3d12.dll", "D3D12CreateDevice"),
            ("dxgi", "dxgi.dll", "CreateDXGIFactory2"),
            ("dwrite", "dwrite.dll", "DWriteCreateFactory"),
        ]
    }
    #[cfg(target_os = "linux")]
    {
        &[
            ("vulkan", "libvulkan.so.1", "vkGetInstanceProcAddr"),
            ("wayland", "libwayland-client.so.0", "wl_display_connect"),
            ("x11", "libX11.so.6", "XOpenDisplay"),
        ]
    }
    #[cfg(target_os = "macos")]
    {
        &[
            (
                "metal",
                "/System/Library/Frameworks/Metal.framework/Metal",
                "MTLCreateSystemDefaultDevice",
            ),
            (
                "coretext",
                "/System/Library/Frameworks/CoreText.framework/CoreText",
                "CTFontCreateWithName",
            ),
        ]
    }
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        &[]
    }
}

/// Evaluates a [`HostHalReport`] deterministically from probed library entries, falling back to
/// [`BackendApi::HeadlessCpu`] whenever hardware graphics loaders are unavailable.
#[must_use]
pub fn evaluate_hal_report_from_probes(
    host_os: &'static str,
    probed_libraries: Vec<ProbedLibrary>,
) -> HostHalReport {
    let is_ready = |tag: &str| {
        probed_libraries
            .iter()
            .any(|entry| entry.tag == tag && entry.is_ready())
    };
    let d3d12_available = is_ready("d3d12");
    let dxgi_available = is_ready("dxgi");
    let dwrite_available = is_ready("dwrite");
    let vulkan_available = is_ready("vulkan");
    let wayland_available = is_ready("wayland");
    let x11_available = is_ready("x11");
    let metal_available = is_ready("metal");
    let coretext_available = is_ready("coretext");

    let preferred_backend = if d3d12_available && dxgi_available {
        BackendApi::DirectX12
    } else if vulkan_available {
        BackendApi::Vulkan13
    } else if metal_available {
        BackendApi::Metal3
    } else {
        BackendApi::HeadlessCpu
    };

    HostHalReport {
        host_os,
        preferred_backend,
        d3d12_available,
        dxgi_available,
        dwrite_available,
        vulkan_available,
        wayland_available,
        x11_available,
        metal_available,
        coretext_available,
        native_font_shaper_available: dwrite_available || coretext_available,
        probed_libraries,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_lib_rejects_invalid_and_missing_libraries_cleanly() {
        assert_eq!(SharedLib::load("").unwrap_err(), DynLibError::InvalidName);
        assert_eq!(
            SharedLib::load("bad\0lib.dll").unwrap_err(),
            DynLibError::InvalidName
        );
        assert!(matches!(
            SharedLib::load("mia_nonexistent_library_9f83a2c1.so"),
            Err(DynLibError::LoadFailed { .. } | DynLibError::UnsupportedPlatform)
        ));
    }

    #[test]
    #[cfg(windows)]
    #[allow(unsafe_code)]
    fn shared_lib_loads_kernel32_symbol_on_windows() {
        let lib = SharedLib::load("kernel32.dll").expect("load kernel32.dll");
        assert_eq!(lib.name(), "kernel32.dll");
        assert!(lib.has_symbol("GetCurrentProcessId"));
        assert!(!lib.has_symbol("MiaNonExistentWin32Symbol"));

        type GetCurrentProcessIdFn = unsafe extern "system" fn() -> u32;
        // SAFETY: `GetCurrentProcessId` in `kernel32.dll` takes no arguments and returns `DWORD` (`u32`).
        let pid = unsafe {
            let func: GetCurrentProcessIdFn = lib
                .load_fn("GetCurrentProcessId")
                .expect("resolve GetCurrentProcessId");
            func()
        };
        assert_eq!(pid, std::process::id());
    }

    #[test]
    fn probe_host_graphics_hal_never_fails_and_matches_platform_matrix() {
        let report = probe_host_graphics_hal();
        assert_eq!(report.host_os, std::env::consts::OS);
        #[cfg(windows)]
        assert_eq!(report.probed_libraries.len(), 3);
        #[cfg(target_os = "linux")]
        assert_eq!(report.probed_libraries.len(), 3);
        #[cfg(target_os = "macos")]
        assert_eq!(report.probed_libraries.len(), 2);

        // Verify deterministic backend selection across Windows, Linux, macOS, and headless CI.
        let headless = evaluate_hal_report_from_probes(
            "linux",
            vec![ProbedLibrary {
                tag: "vulkan",
                library: "libvulkan.so.1",
                entry_symbol: "vkGetInstanceProcAddr",
                library_loaded: false,
                symbol_resolved: false,
            }],
        );
        assert_eq!(headless.preferred_backend, BackendApi::HeadlessCpu);
        assert!(!headless.has_hardware_gpu_loader());

        let linux_vk = evaluate_hal_report_from_probes(
            "linux",
            vec![
                ProbedLibrary {
                    tag: "vulkan",
                    library: "libvulkan.so.1",
                    entry_symbol: "vkGetInstanceProcAddr",
                    library_loaded: true,
                    symbol_resolved: true,
                },
                ProbedLibrary {
                    tag: "wayland",
                    library: "libwayland-client.so.0",
                    entry_symbol: "wl_display_connect",
                    library_loaded: true,
                    symbol_resolved: true,
                },
            ],
        );
        assert_eq!(linux_vk.preferred_backend, BackendApi::Vulkan13);
        assert!(linux_vk.wayland_available);

        let mac_metal = evaluate_hal_report_from_probes(
            "macos",
            vec![
                ProbedLibrary {
                    tag: "metal",
                    library: "/System/Library/Frameworks/Metal.framework/Metal",
                    entry_symbol: "MTLCreateSystemDefaultDevice",
                    library_loaded: true,
                    symbol_resolved: true,
                },
                ProbedLibrary {
                    tag: "coretext",
                    library: "/System/Library/Frameworks/CoreText.framework/CoreText",
                    entry_symbol: "CTFontCreateWithName",
                    library_loaded: true,
                    symbol_resolved: true,
                },
            ],
        );
        assert_eq!(mac_metal.preferred_backend, BackendApi::Metal3);
        assert!(mac_metal.native_font_shaper_available);
    }
}
