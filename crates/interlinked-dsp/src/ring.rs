//! FilmCraft wait-free SPSC `AtomicU32` audio ring buffer.
//!
//! Zero locks, zero `Mutex` spins, zero audio-thread heap allocations, and
//! `#![forbid(unsafe_code)]` safe Rust throughout.

use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Wait-free single-producer / single-consumer audio ring storing `f32` samples as `AtomicU32`
/// bit patterns.
///
/// The backing capacity is always rounded up to a power of two so wraparound index arithmetic
/// reduces to a single bitmask without modulo branches.
#[derive(Debug)]
pub struct AudioRing {
    buf: Vec<AtomicU32>,
    mask: usize,
    read_pos: AtomicUsize,
    write_pos: AtomicUsize,
    missing_frames: AtomicU64,
}

impl AudioRing {
    /// Creates a new wait-free audio ring with capacity rounded up to the next power of two
    /// (at least 1 sample).
    #[must_use]
    pub fn new(min_capacity_samples: usize) -> Self {
        let cap = min_capacity_samples
            .max(1)
            .checked_next_power_of_two()
            .unwrap_or(1usize << (usize::BITS - 1));
        let mut buf = Vec::with_capacity(cap);
        buf.resize_with(cap, || AtomicU32::new(0));
        Self {
            buf,
            mask: cap - 1,
            read_pos: AtomicUsize::new(0),
            write_pos: AtomicUsize::new(0),
            missing_frames: AtomicU64::new(0),
        }
    }

    /// Returns the power-of-two sample capacity of this ring.
    #[inline]
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Returns the number of samples currently available to read.
    #[inline]
    #[must_use]
    pub fn available_read(&self) -> usize {
        let read = self.read_pos.load(Ordering::Acquire);
        let write = self.write_pos.load(Ordering::Acquire);
        write.wrapping_sub(read).min(self.capacity())
    }

    /// Returns the number of free sample slots currently available to write.
    #[inline]
    #[must_use]
    pub fn available_write(&self) -> usize {
        self.capacity().saturating_sub(self.available_read())
    }

    /// Pushes as many samples from `samples` as fit without blocking or allocating.
    ///
    /// Returns the number of samples written (`<= samples.len()`).
    pub fn push_slice(&self, samples: &[f32]) -> usize {
        let write = self.write_pos.load(Ordering::Relaxed);
        let read = self.read_pos.load(Ordering::Acquire);
        let used = write.wrapping_sub(read);
        let free = self.capacity().saturating_sub(used);
        let to_write = samples.len().min(free);

        for (offset, &sample) in samples.iter().take(to_write).enumerate() {
            let slot = write.wrapping_add(offset) & self.mask;
            self.buf[slot].store(sample.to_bits(), Ordering::Relaxed);
        }

        self.write_pos
            .store(write.wrapping_add(to_write), Ordering::Release);
        to_write
    }

    /// Pops up to `out.len()` samples into `out`.
    ///
    /// On underrun, the remaining tail of `out` is zero-filled with silence and
    /// `missing_frames` is incremented by the missing sample count so downstream
    /// A/V synchronization can preserve phase lock.
    ///
    /// Returns the number of real samples popped from the ring (`<= out.len()`).
    pub fn pop_slice_or_silence(&self, out: &mut [f32]) -> usize {
        let read = self.read_pos.load(Ordering::Relaxed);
        let write = self.write_pos.load(Ordering::Acquire);
        let avail = write.wrapping_sub(read);
        let to_read = out.len().min(avail);

        for (offset, dst) in out.iter_mut().take(to_read).enumerate() {
            let slot = read.wrapping_add(offset) & self.mask;
            *dst = f32::from_bits(self.buf[slot].load(Ordering::Relaxed));
        }

        self.read_pos
            .store(read.wrapping_add(to_read), Ordering::Release);

        if to_read < out.len() {
            out[to_read..].fill(0.0);
            let missing = (out.len() - to_read) as u64;
            self.missing_frames.fetch_add(missing, Ordering::Relaxed);
        }

        to_read
    }

    /// Atomically reads and resets the accumulated underrun sample count.
    #[inline]
    #[must_use]
    pub fn take_missing_frames(&self) -> u64 {
        self.missing_frames.swap(0, Ordering::AcqRel)
    }
}
