//! Cross-platform OS memory page-locking (`VirtualLock` / `mlock`) for in-RAM secret protection.
//!
//! Prevents sensitive cryptographic seeds, session keys, and vault material from being evicted
//! to unencrypted swap files or hibernation images (`pagefile.sys` / Linux swap partitions),
//! paired with an RAII [`PageLockedSecretVec`] guard that zeroizes and unlocks pages on [`Drop`].

use std::ffi::c_void;
use std::fmt;
use std::hint::black_box;
use std::sync::atomic::{Ordering, compiler_fence};

#[cfg(windows)]
mod os_impl {
    use std::ffi::c_void;

    // SAFETY: Matches Windows `kernel32.dll` (`memoryapi.h`) C ABI for `VirtualLock`
    // and `VirtualUnlock`.
    #[allow(unsafe_code)]
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualLock(lp_address: *mut c_void, dw_size: usize) -> i32;
        fn VirtualUnlock(lp_address: *mut c_void, dw_size: usize) -> i32;
    }

    #[allow(unsafe_code)]
    pub(super) fn lock_pages(ptr: *const c_void, len: usize) -> bool {
        // SAFETY: Caller guarantees `ptr` points to a valid live allocation of `len > 0` bytes.
        // `VirtualLock` pins the overlapping virtual memory pages into the process working set
        // without mutating user bytes (`LPVOID` is mutable in Win32 headers but read-only in kernel).
        unsafe { VirtualLock(ptr.cast_mut(), len) != 0 }
    }

    #[allow(unsafe_code)]
    pub(super) fn unlock_pages(ptr: *const c_void, len: usize) -> bool {
        // SAFETY: Caller guarantees `ptr` points to a valid live allocation of `len > 0` bytes.
        // `VirtualUnlock` releases a working-set lock previously acquired via `VirtualLock`
        // (or cleanly returns 0 if the range is not currently locked).
        unsafe { VirtualUnlock(ptr.cast_mut(), len) != 0 }
    }
}

#[cfg(unix)]
mod os_impl {
    use std::ffi::{c_int, c_void};

    // SAFETY: Matches POSIX `sys/mman.h` libc ABI for `mlock(2)` and `munlock(2)`.
    #[allow(unsafe_code)]
    unsafe extern "C" {
        fn mlock(addr: *const c_void, len: usize) -> c_int;
        fn munlock(addr: *const c_void, len: usize) -> c_int;
    }

    #[allow(unsafe_code)]
    pub(super) fn lock_pages(ptr: *const c_void, len: usize) -> bool {
        // SAFETY: Caller guarantees `ptr` points to a valid live allocation of `len > 0` bytes.
        // `mlock` pins the pages containing `[ptr, ptr + len)` into physical RAM.
        unsafe { mlock(ptr, len) == 0 }
    }

    #[allow(unsafe_code)]
    pub(super) fn unlock_pages(ptr: *const c_void, len: usize) -> bool {
        // SAFETY: Caller guarantees `ptr` points to a valid live allocation of `len > 0` bytes.
        // `munlock` unpins the pages containing `[ptr, ptr + len)`.
        unsafe { munlock(ptr, len) == 0 }
    }
}

/// Locks the virtual memory pages backing `buf` into physical RAM so the OS pager does not
/// swap them out to disk (`VirtualLock` on Windows, `mlock` on Unix).
///
/// Returns `true` when `buf` is empty or the kernel page-lock request succeeded, and `false`
/// when the host OS quota (`RLIMIT_MEMLOCK` / working-set quota) denied the lock.
#[must_use]
pub fn lock_memory_pages(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }

    #[cfg(any(windows, unix))]
    {
        os_impl::lock_pages(buf.as_ptr().cast::<c_void>(), buf.len())
    }

    #[cfg(not(any(windows, unix)))]
    {
        let _ = c_void::from;
        false
    }
}

/// Unlocks virtual memory pages backing `buf` previously pinned by [`lock_memory_pages`]
/// (`VirtualUnlock` on Windows, `munlock` on Unix).
///
/// Returns `true` when `buf` is empty or the kernel unlock succeeded.
#[must_use]
pub fn unlock_memory_pages(buf: &[u8]) -> bool {
    if buf.is_empty() {
        return true;
    }

    #[cfg(any(windows, unix))]
    {
        os_impl::unlock_pages(buf.as_ptr().cast::<c_void>(), buf.len())
    }

    #[cfg(not(any(windows, unix)))]
    {
        false
    }
}

/// Wipes every byte of `buf` in place using `black_box` writes + a `SeqCst` compiler fence
/// so dead-store elimination cannot elide the scrub prior to deallocation.
pub fn zeroize_slice(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        *byte = black_box(0);
    }
    compiler_fence(Ordering::SeqCst);
}

/// Fixed-capacity RAII secret buffer whose backing heap allocation is page-locked on creation
/// and deterministically zeroized + unlocked on [`Drop`].
///
/// Stores a `Box<[u8]>` rather than a resizable `Vec<u8>` so the buffer address can never
/// silently reallocate away from the locked virtual address range.
pub struct PageLockedSecretVec {
    buf: Box<[u8]>,
    page_locked: bool,
}

impl PageLockedSecretVec {
    /// Takes ownership of `secret`, converts it into a non-reallocating boxed slice
    /// (zeroizing any spare capacity first if conversion reallocates), and attempts to
    /// lock its backing pages in RAM.
    #[must_use]
    pub fn new(mut secret: Vec<u8>) -> Self {
        let buf = if secret.len() == secret.capacity() {
            secret.into_boxed_slice()
        } else {
            let boxed: Box<[u8]> = secret.as_slice().into();
            zeroize_slice(&mut secret);
            boxed
        };
        let page_locked = lock_memory_pages(&buf);
        Self { buf, page_locked }
    }

    /// Copies `secret` into a freshly allocated page-locked buffer.
    #[must_use]
    pub fn from_slice(secret: &[u8]) -> Self {
        let buf: Box<[u8]> = secret.into();
        let page_locked = lock_memory_pages(&buf);
        Self { buf, page_locked }
    }

    /// Allocates a `len`-byte zero-initialized page-locked secret buffer.
    #[must_use]
    pub fn with_zeroed(len: usize) -> Self {
        Self::new(vec![0u8; len])
    }

    /// Borrows the locked secret bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Mutably borrows the locked secret bytes in place (preserving the locked allocation).
    #[must_use]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf
    }

    /// Number of bytes stored in this secret buffer.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns `true` when this buffer holds zero bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Returns `true` when the OS kernel honored [`lock_memory_pages`] for this buffer.
    #[must_use]
    pub const fn is_page_locked(&self) -> bool {
        self.page_locked
    }
}

impl AsRef<[u8]> for PageLockedSecretVec {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl fmt::Debug for PageLockedSecretVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PageLockedSecretVec")
            .field("len", &self.buf.len())
            .field("page_locked", &self.page_locked)
            .field("data", &"[REDACTED]")
            .finish()
    }
}

impl Drop for PageLockedSecretVec {
    fn drop(&mut self) {
        zeroize_slice(&mut self.buf);
        if self.page_locked && !self.buf.is_empty() {
            let _ = unlock_memory_pages(&self.buf);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_slices_report_success_without_os_error() {
        assert!(lock_memory_pages(&[]));
        assert!(unlock_memory_pages(&[]));
        let empty = PageLockedSecretVec::new(Vec::new());
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert!(empty.is_page_locked());
    }

    #[test]
    fn lock_and_unlock_memory_pages_roundtrip() {
        let mut page_buf = vec![0xA5u8; 4096];
        let locked = lock_memory_pages(&page_buf);
        #[cfg(windows)]
        assert!(locked, "VirtualLock should succeed for a 4 KiB buffer");
        if locked {
            page_buf[0] = 0x5A;
            assert_eq!(page_buf[0], 0x5A);
            assert!(unlock_memory_pages(&page_buf));
        }
    }

    #[test]
    fn page_locked_secret_vec_preserves_bytes_redacts_debug_and_zeroizes() {
        let mut raw = Vec::with_capacity(128);
        raw.extend_from_slice(b"top-secret-master-seed-material!");
        let mut secret = PageLockedSecretVec::new(raw);

        assert_eq!(secret.len(), 32);
        assert!(!secret.is_empty());
        assert_eq!(secret.as_slice(), b"top-secret-master-seed-material!");
        #[cfg(windows)]
        assert!(secret.is_page_locked());

        secret.as_mut_slice()[0] = b'T';
        assert_eq!(secret.as_ref()[0], b'T');

        let dbg_text = format!("{secret:?}");
        assert!(dbg_text.contains("[REDACTED]"));
        assert!(!dbg_text.contains("secret-master-seed"));

        let mut scrub_target = *b"ephemeral-key-bytes";
        zeroize_slice(&mut scrub_target);
        assert_eq!(scrub_target, [0u8; 19]);

        drop(secret);
    }

    #[test]
    fn from_slice_and_with_zeroed_constructors_work() {
        let zeroed = PageLockedSecretVec::with_zeroed(64);
        assert_eq!(zeroed.len(), 64);
        assert!(zeroed.as_slice().iter().all(|&b| b == 0));

        let copied = PageLockedSecretVec::from_slice(&[1, 2, 3, 4, 5]);
        assert_eq!(copied.as_slice(), &[1, 2, 3, 4, 5]);
    }
}
