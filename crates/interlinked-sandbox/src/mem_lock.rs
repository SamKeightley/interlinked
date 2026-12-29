//! Page-isolated non-swappable physical RAM secret buffer (`IDB-01`).
//!
//! Locks secret key material into physical memory via `VirtualAlloc` + `VirtualLock` on Windows
//! and page-aligned allocation + `mlock` on Unix, wiping every byte through
//! `std::hint::black_box` and a `SeqCst` compiler fence *before* `VirtualUnlock` / `munlock`
//! on [`Drop`].

use std::fmt;
use std::io;
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;
use std::slice;
use std::sync::atomic::{Ordering, compiler_fence};

const DEFAULT_PAGE_SIZE: usize = 4096;

/// Page-isolated secret byte buffer locked in non-swappable physical RAM (`IDB-01`).
///
/// - On Windows (`#[cfg(windows)]`), allocates dedicated virtual pages via `VirtualAlloc`
///   and locks them with `VirtualLock`.
/// - On Unix (`#[cfg(unix)]`), allocates whole page-aligned pages (`getpagesize()`) so
///   no sibling allocation shares a locked page, and locks them with `mlock`.
/// - On [`Drop`], overwrites the entire locked allocation with `0u8` via
///   [`std::hint::black_box`] and a `SeqCst` compiler fence *before* unlocking and freeing.
pub struct LockedSecretBuffer {
    ptr: NonNull<u8>,
    len: usize,
    alloc_len: usize,
    page_align: usize,
}

// SAFETY: `LockedSecretBuffer` exclusively owns its page-isolated virtual memory allocation,
// and Win32 `VirtualUnlock`/`VirtualFree` as well as POSIX `munlock`/`dealloc` operate safely
// across threads within the same process address space.
#[allow(unsafe_code)]
unsafe impl Send for LockedSecretBuffer {}

// SAFETY: Shared `&LockedSecretBuffer` access only yields `&[u8]` over immutable bytes.
#[allow(unsafe_code)]
unsafe impl Sync for LockedSecretBuffer {}

impl LockedSecretBuffer {
    /// Allocates `len` zero-initialized bytes locked in non-swappable physical RAM.
    pub fn new_zeroed(len: usize) -> io::Result<Self> {
        let page_align = host_page_alignment();
        let alloc_len = round_up_to_page(len.max(1), page_align)?;
        let ptr = os_alloc_and_lock(alloc_len, page_align)?;
        Ok(Self {
            ptr,
            len,
            alloc_len,
            page_align,
        })
    }

    /// Allocates a non-swappable [`LockedSecretBuffer`] initialized with `secret`.
    pub fn from_slice(secret: &[u8]) -> io::Result<Self> {
        let mut locked = Self::new_zeroed(secret.len())?;
        locked.as_mut_slice().copy_from_slice(secret);
        Ok(locked)
    }

    /// Allocates a non-swappable [`LockedSecretBuffer`] initialized from a fixed-size array.
    pub fn from_array<const N: usize>(secret: &[u8; N]) -> io::Result<Self> {
        Self::from_slice(secret.as_slice())
    }

    /// Logical secret length in bytes.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when the logical length is `0`.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Total page-rounded physical byte capacity locked in RAM.
    #[must_use]
    pub const fn locked_capacity(&self) -> usize {
        self.alloc_len
    }

    /// Host page alignment used to isolate this buffer from other heap allocations.
    #[must_use]
    pub const fn page_alignment(&self) -> usize {
        self.page_align
    }

    /// Returns the locked secret bytes as an immutable slice.
    #[must_use]
    #[allow(unsafe_code)]
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: `self.ptr` points to a live, initialized allocation of `self.alloc_len >= self.len`
        // bytes exclusively owned by `self`.
        unsafe { slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    /// Returns the locked secret bytes as a mutable slice.
    #[allow(unsafe_code)]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: `self.ptr` points to a live, initialized allocation of `self.alloc_len >= self.len`
        // bytes mutably borrowed via `&mut self`.
        unsafe { slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    /// Wipes all locked bytes in-place to `0u8` via `std::hint::black_box` while keeping the pages locked.
    pub fn zeroize(&mut self) {
        zeroize_raw_region(self.ptr, self.alloc_len);
    }
}

impl Deref for LockedSecretBuffer {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.as_slice()
    }
}

impl DerefMut for LockedSecretBuffer {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.as_mut_slice()
    }
}

impl AsRef<[u8]> for LockedSecretBuffer {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl AsMut<[u8]> for LockedSecretBuffer {
    fn as_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

impl fmt::Debug for LockedSecretBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LockedSecretBuffer")
            .field("len", &self.len)
            .field("locked_capacity", &self.alloc_len)
            .field("data", &"[REDACTED]")
            .finish()
    }
}

impl Drop for LockedSecretBuffer {
    fn drop(&mut self) {
        zeroize_raw_region(self.ptr, self.alloc_len);
        let _ = os_unlock_and_free(self.ptr, self.alloc_len, self.page_align);
    }
}

fn round_up_to_page(raw_len: usize, page_align: usize) -> io::Result<usize> {
    let rem = raw_len % page_align;
    if rem == 0 {
        return Ok(raw_len);
    }
    raw_len
        .checked_add(page_align - rem)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "locked buffer size overflow"))
}

#[allow(unsafe_code)]
fn zeroize_raw_region(ptr: NonNull<u8>, alloc_len: usize) {
    // SAFETY: `ptr` points to a valid, exclusively owned region of `alloc_len` initialized bytes
    // that remains locked in physical RAM until after this wipe completes.
    let region = unsafe { slice::from_raw_parts_mut(ptr.as_ptr(), alloc_len) };
    for byte in region.iter_mut() {
        *byte = std::hint::black_box(0u8);
    }
    std::hint::black_box(region);
    compiler_fence(Ordering::SeqCst);
}

#[cfg(windows)]
const MEM_COMMIT: u32 = 0x0000_1000;
#[cfg(windows)]
const MEM_RESERVE: u32 = 0x0000_2000;
#[cfg(windows)]
const MEM_RELEASE: u32 = 0x0000_8000;
#[cfg(windows)]
const PAGE_READWRITE: u32 = 0x04;

// SAFETY: Matches the documented Win32 `kernel32.dll` virtual memory ABI (`memoryapi.h`).
#[cfg(windows)]
#[allow(unsafe_code)]
#[link(name = "kernel32")]
unsafe extern "system" {
    fn VirtualAlloc(
        lp_address: *mut std::ffi::c_void,
        dw_size: usize,
        fl_allocation_type: u32,
        fl_protect: u32,
    ) -> *mut std::ffi::c_void;
    fn VirtualFree(lp_address: *mut std::ffi::c_void, dw_size: usize, dw_free_type: u32) -> i32;
    fn VirtualLock(lp_address: *mut std::ffi::c_void, dw_size: usize) -> i32;
    fn VirtualUnlock(lp_address: *mut std::ffi::c_void, dw_size: usize) -> i32;
}

#[cfg(windows)]
const fn host_page_alignment() -> usize {
    DEFAULT_PAGE_SIZE
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn os_alloc_and_lock(alloc_len: usize, _page_align: usize) -> io::Result<NonNull<u8>> {
    // SAFETY: `null_mut()` requests a fresh page-isolated committed region of `alloc_len` zeroed bytes.
    let raw = unsafe {
        VirtualAlloc(
            std::ptr::null_mut(),
            alloc_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    let Some(nn) = NonNull::new(raw.cast::<u8>()) else {
        return Err(io::Error::last_os_error());
    };
    // SAFETY: `raw` is a valid committed virtual memory region of `alloc_len` bytes.
    let locked = unsafe { VirtualLock(raw, alloc_len) };
    if locked == 0 {
        let err = io::Error::last_os_error();
        // SAFETY: `raw` was returned by `VirtualAlloc`; `MEM_RELEASE` requires `dw_size == 0`.
        unsafe {
            let _ = VirtualFree(raw, 0, MEM_RELEASE);
        }
        return Err(err);
    }
    Ok(nn)
}

#[cfg(windows)]
#[allow(unsafe_code)]
fn os_unlock_and_free(ptr: NonNull<u8>, alloc_len: usize, _page_align: usize) -> bool {
    let raw = ptr.as_ptr().cast::<std::ffi::c_void>();
    // SAFETY: `raw` is a valid locked region of `alloc_len` bytes from `VirtualAlloc` + `VirtualLock`.
    let unlocked = unsafe { VirtualUnlock(raw, alloc_len) } != 0;
    // SAFETY: `raw` is exclusively owned and released once via `MEM_RELEASE` (`dw_size = 0`).
    let _ = unsafe { VirtualFree(raw, 0, MEM_RELEASE) };
    unlocked
}

// SAFETY: Matches standard POSIX `sys/mman.h` and `unistd.h` C ABI.
#[cfg(unix)]
#[allow(unsafe_code)]
unsafe extern "C" {
    fn mlock(addr: *const std::ffi::c_void, len: usize) -> std::ffi::c_int;
    fn munlock(addr: *const std::ffi::c_void, len: usize) -> std::ffi::c_int;
    fn getpagesize() -> std::ffi::c_int;
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn host_page_alignment() -> usize {
    // SAFETY: `getpagesize()` takes no arguments and returns the OS kernel page size in bytes.
    let raw = unsafe { getpagesize() };
    let base = usize::try_from(raw)
        .ok()
        .unwrap_or(DEFAULT_PAGE_SIZE)
        .max(DEFAULT_PAGE_SIZE);
    if base.is_power_of_two() {
        base
    } else {
        base.checked_next_power_of_two().unwrap_or(16_384)
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn os_alloc_and_lock(alloc_len: usize, page_align: usize) -> io::Result<NonNull<u8>> {
    let layout = std::alloc::Layout::from_size_align(alloc_len, page_align)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid page layout"))?;
    // SAFETY: `alloc_len >= page_align >= 4096` is non-zero and `layout` has power-of-two alignment.
    let raw = unsafe { std::alloc::alloc_zeroed(layout) };
    let Some(nn) = NonNull::new(raw) else {
        return Err(io::Error::new(
            io::ErrorKind::OutOfMemory,
            "failed to allocate page-aligned secret buffer",
        ));
    };
    // SAFETY: `raw` is aligned to `page_align` and owns `alloc_len` (an exact page multiple)
    // initialized bytes, so `[raw, raw + alloc_len)` spans whole, exclusively owned OS pages.
    let rc = unsafe { mlock(raw.cast::<std::ffi::c_void>(), alloc_len) };
    if rc != 0 {
        let err = io::Error::last_os_error();
        // SAFETY: `raw` was allocated above with this exact `layout`.
        unsafe {
            std::alloc::dealloc(raw, layout);
        }
        return Err(err);
    }
    Ok(nn)
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn os_unlock_and_free(ptr: NonNull<u8>, alloc_len: usize, page_align: usize) -> bool {
    let raw = ptr.as_ptr();
    // SAFETY: `raw` was locked with `mlock(raw, alloc_len)` on whole exclusively owned pages.
    let unlocked = unsafe { munlock(raw.cast::<std::ffi::c_void>(), alloc_len) } == 0;
    if let Ok(layout) = std::alloc::Layout::from_size_align(alloc_len, page_align) {
        // SAFETY: `raw` was allocated via `std::alloc::alloc_zeroed` with this exact `layout`.
        unsafe {
            std::alloc::dealloc(raw, layout);
        }
    }
    unlocked
}

#[cfg(not(any(windows, unix)))]
const fn host_page_alignment() -> usize {
    DEFAULT_PAGE_SIZE
}

#[cfg(not(any(windows, unix)))]
fn os_alloc_and_lock(_alloc_len: usize, _page_align: usize) -> io::Result<NonNull<u8>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "OS memory locking requires Windows VirtualLock or Unix mlock",
    ))
}

#[cfg(not(any(windows, unix)))]
fn os_unlock_and_free(_ptr: NonNull<u8>, _alloc_len: usize, _page_align: usize) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locks_reads_mutates_zeroizes_and_isolates_pages_across_buffers() {
        let key_a = [0xa5u8; 32];
        let key_b = [0x5au8; 48];

        let mut buf_a = LockedSecretBuffer::from_array(&key_a).unwrap();
        let mut buf_b = LockedSecretBuffer::from_slice(&key_b).unwrap();

        assert_eq!(buf_a.len(), 32);
        assert!(!buf_a.is_empty());
        assert!(buf_a.locked_capacity() >= DEFAULT_PAGE_SIZE);
        assert!(buf_a.page_alignment() >= DEFAULT_PAGE_SIZE);
        assert_eq!(&*buf_a, key_a.as_slice());
        assert_eq!(buf_b.as_ref(), key_b.as_slice());

        let dbg_str = format!("{buf_a:?}");
        assert!(dbg_str.contains("[REDACTED]"));
        assert!(!dbg_str.contains("165"));

        // Mutate and explicitly zeroize buf_a, then drop it; buf_b's page must remain locked
        buf_a[0] = 0xff;
        assert_eq!(buf_a[0], 0xff);
        buf_a.zeroize();
        assert_eq!(&*buf_a, &[0u8; 32]);
        drop(buf_a);

        // Verify buf_b is untouched and its OS page is still locked until its own unlock
        assert_eq!(&*buf_b, key_b.as_slice());
        buf_b.zeroize();
        assert_eq!(&*buf_b, &[0u8; 48]);

        let ptr_b = buf_b.ptr;
        let cap_b = buf_b.alloc_len;
        let align_b = buf_b.page_align;
        std::mem::forget(buf_b);
        assert!(
            os_unlock_and_free(ptr_b, cap_b, align_b),
            "sibling buffer drop must not unlock buf_b's isolated page"
        );
    }

    #[test]
    fn empty_locked_buffer_allocates_and_drops_cleanly() {
        let empty = LockedSecretBuffer::new_zeroed(0).unwrap();
        assert_eq!(empty.len(), 0);
        assert!(empty.is_empty());
        assert!(empty.as_slice().is_empty());
        assert!(empty.locked_capacity() >= DEFAULT_PAGE_SIZE);
    }
}
