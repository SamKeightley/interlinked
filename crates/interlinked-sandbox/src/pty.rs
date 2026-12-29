//! Quarantined OS Pseudo-Terminal (`ConPTY` / `posix_openpt`) HAL with Piped Fallback (`Track B.14`).
//!
//! - **Windows (`kernel32.dll`):** Dynamically resolves `CreatePseudoConsole`,
//!   `ResizePseudoConsole`, and `ClosePseudoConsole` via `GetModuleHandleW` + `GetProcAddress`,
//!   wrapping anonymous pipes and the `HPCON` handle inside RAII drop guards.
//! - **Unix (`macos` / `linux`):** Allocates a master/slave PTY pair via POSIX `posix_openpt`,
//!   `grantpt`, `unlockpt`, `ptsname`, and `ioctl(TIOCSWINSZ)`.
//! - **Graceful `ENOTTY` / Headless Fallback:** Reports [`PtyAllocation::PipedFallback`] whenever
//!   the host kernel lacks PTY allocation permissions so headless CI and containers never crash.

use std::io;

/// Terminal grid dimensions in character cells (`columns x rows`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PtySize {
    pub cols: u16,
    pub rows: u16,
}

impl Default for PtySize {
    fn default() -> Self {
        Self {
            cols: 120,
            rows: 36,
        }
    }
}

/// Active OS pseudo-terminal handle or graceful headless piped fallback.
pub enum PtyAllocation {
    /// Live kernel pseudo-terminal (`ConPTY` on Windows 10 1809+, `posix_openpt` on Unix).
    Native(NativePtySession),
    /// Headless / restricted-container piped stdio fallback (`ENOTTY` / `EPERM`).
    PipedFallback { reason: String, size: PtySize },
}

impl PtyAllocation {
    #[must_use]
    pub const fn is_native_pty(&self) -> bool {
        matches!(self, Self::Native(_))
    }

    /// Resizes the active PTY grid (no-op on piped fallback).
    pub fn resize(&mut self, new_size: PtySize) -> io::Result<()> {
        match self {
            Self::Native(sess) => sess.resize(new_size),
            Self::PipedFallback { size, .. } => {
                *size = new_size;
                Ok(())
            }
        }
    }
}

/// Allocates a native OS pseudo-terminal of `initial_size`, degrading cleanly to
/// [`PtyAllocation::PipedFallback`] if the OS rejects PTY creation.
#[must_use]
pub fn open_pty_with_fallback(initial_size: PtySize) -> PtyAllocation {
    let clamped = PtySize {
        cols: initial_size.cols.max(20),
        rows: initial_size.rows.max(5),
    };
    match NativePtySession::open(clamped) {
        Ok(sess) => PtyAllocation::Native(sess),
        Err(err) => PtyAllocation::PipedFallback {
            reason: err.to_string(),
            size: clamped,
        },
    }
}

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;
    use std::io;
    use std::ptr;

    use super::PtySize;

    type Hpcon = *mut c_void;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Coord {
        x: i16,
        y: i16,
    }

    type CreatePseudoConsoleFn =
        unsafe extern "system" fn(Coord, *mut c_void, *mut c_void, u32, *mut Hpcon) -> i32;
    type ResizePseudoConsoleFn = unsafe extern "system" fn(Hpcon, Coord) -> i32;
    type ClosePseudoConsoleFn = unsafe extern "system" fn(Hpcon);

    // SAFETY: Matches Windows `kernel32.dll` (`namedpipeapi.h`, `libloaderapi.h`, `handleapi.h`) ABI.
    #[allow(unsafe_code)]
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn CreatePipe(
            h_read_pipe: *mut *mut c_void,
            h_write_pipe: *mut *mut c_void,
            lp_pipe_attributes: *const c_void,
            n_size: u32,
        ) -> i32;
        fn GetModuleHandleW(lp_module_name: *const u16) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
        fn CloseHandle(h_object: *mut c_void) -> i32;
    }

    struct RawWinHandle(*mut c_void);

    #[allow(unsafe_code)]
    impl Drop for RawWinHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned Win32 pipe handle from `CreatePipe`.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    pub struct NativePtySession {
        hpcon: Hpcon,
        close_fn: ClosePseudoConsoleFn,
        resize_fn: ResizePseudoConsoleFn,
        _host_input_write: RawWinHandle,
        _host_output_read: RawWinHandle,
        size: PtySize,
    }

    // SAFETY: `HPCON` and anonymous Win32 pipe handles are process-global kernel handles safe to move across threads.
    #[allow(unsafe_code)]
    unsafe impl Send for NativePtySession {}

    impl NativePtySession {
        #[allow(unsafe_code)]
        pub(super) fn open(size: PtySize) -> io::Result<Self> {
            let k32_name: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
            // SAFETY: `k32_name` is NUL-terminated UTF-16; `kernel32.dll` is mapped in every Win32 process.
            let h_k32 = unsafe { GetModuleHandleW(k32_name.as_ptr()) };
            if h_k32.is_null() {
                return Err(io::Error::last_os_error());
            }

            // SAFETY: Symbol names are NUL-terminated ASCII byte strings; function pointers are
            // transmuted to their exact documented `wincon.h` `extern "system"` signatures after null check.
            let (create_fn, resize_fn, close_fn) = unsafe {
                let p_create = GetProcAddress(h_k32, b"CreatePseudoConsole\0".as_ptr());
                let p_resize = GetProcAddress(h_k32, b"ResizePseudoConsole\0".as_ptr());
                let p_close = GetProcAddress(h_k32, b"ClosePseudoConsole\0".as_ptr());
                if p_create.is_null() || p_resize.is_null() || p_close.is_null() {
                    return Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "ConPTY API unavailable on this Windows build",
                    ));
                }
                (
                    std::mem::transmute::<*const c_void, CreatePseudoConsoleFn>(p_create),
                    std::mem::transmute::<*const c_void, ResizePseudoConsoleFn>(p_resize),
                    std::mem::transmute::<*const c_void, ClosePseudoConsoleFn>(p_close),
                )
            };

            let (pty_in_read, host_in_write) = create_anon_pipe()?;
            let (host_out_read, pty_out_write) = create_anon_pipe()?;

            let coord = Coord {
                x: i16::try_from(size.cols).unwrap_or(120),
                y: i16::try_from(size.rows).unwrap_or(36),
            };
            let mut hpcon: Hpcon = ptr::null_mut();
            // SAFETY: Pipe handles are valid open handles; `hpcon` receives the pseudo-console handle.
            let hr = unsafe { create_fn(coord, pty_in_read.0, pty_out_write.0, 0, &raw mut hpcon) };
            if hr < 0 || hpcon.is_null() {
                return Err(io::Error::other(format!(
                    "CreatePseudoConsole failed with HRESULT 0x{hr:08x}"
                )));
            }

            Ok(Self {
                hpcon,
                close_fn,
                resize_fn,
                _host_input_write: host_in_write,
                _host_output_read: host_out_read,
                size,
            })
        }

        #[allow(unsafe_code)]
        pub(super) fn resize(&mut self, new_size: PtySize) -> io::Result<()> {
            let coord = Coord {
                x: i16::try_from(new_size.cols.max(20)).unwrap_or(120),
                y: i16::try_from(new_size.rows.max(5)).unwrap_or(36),
            };
            // SAFETY: `self.hpcon` is a live pseudo-console handle created by `CreatePseudoConsole`.
            let hr = unsafe { (self.resize_fn)(self.hpcon, coord) };
            if hr < 0 {
                return Err(io::Error::other(format!(
                    "ResizePseudoConsole failed with HRESULT 0x{hr:08x}"
                )));
            }
            self.size = new_size;
            Ok(())
        }

        #[must_use]
        pub const fn size(&self) -> PtySize {
            self.size
        }
    }

    #[allow(unsafe_code)]
    impl Drop for NativePtySession {
        fn drop(&mut self) {
            if !self.hpcon.is_null() {
                // SAFETY: `self.hpcon` is closed once here before `_host_output_read` drops.
                unsafe {
                    (self.close_fn)(self.hpcon);
                }
            }
        }
    }

    #[allow(unsafe_code)]
    fn create_anon_pipe() -> io::Result<(RawWinHandle, RawWinHandle)> {
        let mut r: *mut c_void = ptr::null_mut();
        let mut w: *mut c_void = ptr::null_mut();
        // SAFETY: `r` and `w` are valid output pointers; null attributes create default non-inherited pipes.
        let ok = unsafe { CreatePipe(&raw mut r, &raw mut w, ptr::null(), 0) };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((RawWinHandle(r), RawWinHandle(w)))
    }
}

#[cfg(unix)]
mod platform {
    use std::ffi::{c_int, c_ulong};
    use std::io;

    use super::PtySize;

    const O_RDWR: c_int = 0x0002;
    #[cfg(target_os = "linux")]
    const O_NOCTTY: c_int = 0x0100;
    #[cfg(target_os = "macos")]
    const O_NOCTTY: c_int = 0x20000;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    const O_NOCTTY: c_int = 0;

    #[cfg(target_os = "linux")]
    const TIOCSWINSZ: c_ulong = 0x5414;
    #[cfg(target_os = "macos")]
    const TIOCSWINSZ: c_ulong = 0x8008_7467;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    const TIOCSWINSZ: c_ulong = 0x5414;

    #[repr(C)]
    struct WinSize {
        ws_row: u16,
        ws_col: u16,
        ws_xpixel: u16,
        ws_ypixel: u16,
    }

    // SAFETY: Standard POSIX.1-2008 `stdlib.h` / `unistd.h` / `sys/ioctl.h` C ABI declarations.
    #[allow(unsafe_code)]
    unsafe extern "C" {
        fn posix_openpt(flags: c_int) -> c_int;
        fn grantpt(fd: c_int) -> c_int;
        fn unlockpt(fd: c_int) -> c_int;
        fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
        fn close(fd: c_int) -> c_int;
    }

    pub struct NativePtySession {
        master_fd: c_int,
        size: PtySize,
    }

    impl NativePtySession {
        #[allow(unsafe_code)]
        pub(super) fn open(size: PtySize) -> io::Result<Self> {
            // SAFETY: `posix_openpt` with `O_RDWR | O_NOCTTY` opens a fresh PTY master fd or returns -1.
            let fd = unsafe { posix_openpt(O_RDWR | O_NOCTTY) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut sess = Self {
                master_fd: fd,
                size,
            };
            // SAFETY: `fd` is a valid PTY master descriptor returned by `posix_openpt`.
            let ok = unsafe { grantpt(fd) == 0 && unlockpt(fd) == 0 };
            if !ok {
                return Err(io::Error::last_os_error());
            }
            sess.resize(size)?;
            Ok(sess)
        }

        #[allow(unsafe_code)]
        pub(super) fn resize(&mut self, new_size: PtySize) -> io::Result<()> {
            let ws = WinSize {
                ws_row: new_size.rows.max(5),
                ws_col: new_size.cols.max(20),
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            // SAFETY: `self.master_fd` is a live PTY master fd and `ws` matches `struct winsize`.
            let rc = unsafe { ioctl(self.master_fd, TIOCSWINSZ, &raw const ws) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            self.size = new_size;
            Ok(())
        }

        #[must_use]
        pub const fn size(&self) -> PtySize {
            self.size
        }
    }

    #[allow(unsafe_code)]
    impl Drop for NativePtySession {
        fn drop(&mut self) {
            if self.master_fd >= 0 {
                // SAFETY: `self.master_fd` is owned exclusively and closed once on drop.
                unsafe {
                    let _ = close(self.master_fd);
                }
            }
        }
    }
}

pub use platform::NativePtySession;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_native_pty_or_piped_fallback_and_resizes_cleanly() {
        let mut alloc = open_pty_with_fallback(PtySize {
            cols: 100,
            rows: 30,
        });
        if let PtyAllocation::Native(ref sess) = alloc {
            assert_eq!(
                sess.size(),
                PtySize {
                    cols: 100,
                    rows: 30
                }
            );
        }
        alloc
            .resize(PtySize {
                cols: 132,
                rows: 42,
            })
            .unwrap();
    }
}
