//! Persistent `2 x 4 MiB` CPU-mapped staging [`UploadRing`] synchronized by a 64-bit timeline
//! fence and generational 65,535-slot [`BindlessTable`].

#![forbid(unsafe_code)]

use crate::rhi::TextureHandle;

/// Number of persistent CPU-mapped upload slabs kept in flight simultaneously.
pub const FRAMES_IN_FLIGHT: usize = 2;

/// Byte capacity of each per-frame persistent upload slab (`4 MiB`).
pub const UPLOAD_SLAB_BYTES: usize = 4 * 1024 * 1024;

/// Maximum bindless texture descriptor slots (`0..65_535`; `u16::MAX` reserved as overflow sentinel).
pub const MAX_BINDLESS_TEXTURE_SLOTS: usize = 65_535;

/// Persistent `2 x 4 MiB` staging upload ring synchronized via a monotonic 64-bit timeline fence.
#[derive(Debug, Clone)]
pub struct UploadRing {
    slabs: [Vec<u8>; FRAMES_IN_FLIGHT],
    slab_cursors: [usize; FRAMES_IN_FLIGHT],
    slab_fences: [u64; FRAMES_IN_FLIGHT],
    active_slab: usize,
    active_slab_retired: bool,
    frame_open: bool,
    completed_fence: u64,
    next_signal_fence: u64,
}

impl Default for UploadRing {
    fn default() -> Self {
        Self::new()
    }
}

impl UploadRing {
    /// Canonical frames-in-flight slab count (`2`).
    pub const FRAMES_IN_FLIGHT: usize = FRAMES_IN_FLIGHT;
    /// Canonical byte size per slab (`4 MiB`).
    pub const SLAB_SIZE_BYTES: usize = UPLOAD_SLAB_BYTES;

    /// Allocates a `2 x 4 MiB` persistent upload ring starting at timeline fence `0`.
    #[must_use]
    pub fn new() -> Self {
        Self::with_slab_capacity(UPLOAD_SLAB_BYTES)
    }

    /// Allocates a `2 x slab_bytes` persistent upload ring (clamped to `>= 64` bytes).
    #[must_use]
    pub fn with_slab_capacity(slab_bytes: usize) -> Self {
        let cap = slab_bytes.max(64);
        Self {
            slabs: [vec![0u8; cap], vec![0u8; cap]],
            slab_cursors: [0; FRAMES_IN_FLIGHT],
            slab_fences: [0; FRAMES_IN_FLIGHT],
            active_slab: 0,
            active_slab_retired: true,
            frame_open: true,
            completed_fence: 0,
            next_signal_fence: 1,
        }
    }

    /// Opens the current frame's target slab if its previously signaled 64-bit timeline fence
    /// has been retired by `completed_fence`.
    ///
    /// If the GPU has not yet retired `active_slab` (`completed_fence < slab_fence`), the slab
    /// remains write-locked so [`Self::alloc_aligned`] safely returns `None` instead of
    /// corrupting in-flight DMA staging memory.
    pub fn begin_frame(&mut self, completed_fence: u64) {
        if completed_fence > self.completed_fence {
            self.completed_fence = completed_fence;
        }
        self.frame_open = true;
        if self.slab_fences[self.active_slab] <= self.completed_fence {
            self.slab_cursors[self.active_slab] = 0;
            self.active_slab_retired = true;
        } else {
            self.active_slab_retired = false;
        }
    }

    /// Stages `bytes` into the active persistent slab aligned up to `align` bytes,
    /// returning `Some((slab_index, aligned_byte_offset))` or `None` on unretired-slab
    /// backpressure, invalid alignment (`0`), or slab capacity overflow.
    pub fn alloc_aligned(&mut self, bytes: &[u8], align: usize) -> Option<(usize, u32)> {
        if !self.frame_open || !self.active_slab_retired || align == 0 {
            return None;
        }
        let slab_idx = self.active_slab;
        let cursor = self.slab_cursors[slab_idx];
        let aligned_offset = cursor.checked_next_multiple_of(align)?;
        let end_offset = aligned_offset.checked_add(bytes.len())?;
        let slab = &mut self.slabs[slab_idx];
        if end_offset > slab.len() {
            return None;
        }
        let offset_u32 = u32::try_from(aligned_offset).ok()?;
        if aligned_offset > cursor {
            slab[cursor..aligned_offset].fill(0);
        }
        slab[aligned_offset..end_offset].copy_from_slice(bytes);
        self.slab_cursors[slab_idx] = end_offset;
        Some((slab_idx, offset_u32))
    }

    /// Seals the active slab, tags it with the next monotonic 64-bit timeline fence value,
    /// wraps `active_slab` modulo `FRAMES_IN_FLIGHT`, and returns the signaled fence value.
    pub fn end_frame(&mut self) -> u64 {
        let fence = self.next_signal_fence;
        self.next_signal_fence = self.next_signal_fence.wrapping_add(1).max(1);
        if self.active_slab_retired {
            self.slab_fences[self.active_slab] = fence;
            self.active_slab = (self.active_slab + 1) % FRAMES_IN_FLIGHT;
        }
        self.frame_open = false;
        self.active_slab_retired = false;
        fence
    }

    /// Index of the current target slab (`0` or `1`).
    #[must_use]
    pub const fn active_slab_index(&self) -> usize {
        self.active_slab
    }

    /// Bytes staged so far in `slab_index`.
    #[must_use]
    pub fn slab_used_bytes(&self, slab_index: usize) -> usize {
        self.slab_cursors.get(slab_index).copied().unwrap_or(0)
    }

    /// Capacity in bytes of a single slab (`4 MiB` by default).
    #[must_use]
    pub fn slab_capacity_bytes(&self) -> usize {
        self.slabs[0].len()
    }

    /// Reads back staged bytes from `(slab_index, offset, len)` for GPU upload or verification.
    #[must_use]
    pub fn staged_slice(&self, slab_index: usize, offset: u32, len: usize) -> Option<&[u8]> {
        let slab = self.slabs.get(slab_index)?;
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(len)?;
        slab.get(start..end)
    }

    /// Highest completed timeline fence observed by [`Self::begin_frame`].
    #[must_use]
    pub const fn completed_fence(&self) -> u64 {
        self.completed_fence
    }
}

#[derive(Debug, Clone, Copy)]
struct BindlessSlotEntry {
    handle: Option<TextureHandle>,
    slot_generation: u32,
}

/// Global 16-bit bindless descriptor table (`0..65_535`) with generational free-list reuse
/// so glyph atlases, icons, and custom viewports never break instanced UI draws.
#[derive(Debug, Clone, Default)]
pub struct BindlessTable {
    entries: Vec<BindlessSlotEntry>,
    free_slots: Vec<u16>,
    active_count: usize,
}

impl BindlessTable {
    /// Maximum addressable texture descriptor slots (`65,535`).
    pub const MAX_SLOTS: usize = MAX_BINDLESS_TEXTURE_SLOTS;
    /// Sentinel returned when all `65,535` bindless descriptor slots are simultaneously live.
    pub const INVALID_SLOT: u16 = u16::MAX;

    /// Creates an empty generational bindless descriptor table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
            free_slots: Vec::new(),
            active_count: 0,
        }
    }

    /// Registers `handle` into a bindless descriptor slot (reusing freed slots first)
    /// and returns its `u16` shader `ResourceDescriptorHeap` index (`INVALID_SLOT` if full).
    pub fn register_texture(&mut self, handle: TextureHandle) -> u16 {
        if let Some(reused_slot) = self.free_slots.pop() {
            let idx = usize::from(reused_slot);
            if let Some(entry) = self.entries.get_mut(idx) {
                entry.handle = Some(handle);
                entry.slot_generation = entry.slot_generation.wrapping_add(1).max(1);
                self.active_count += 1;
                return reused_slot;
            }
        }
        if self.entries.len() >= MAX_BINDLESS_TEXTURE_SLOTS {
            return Self::INVALID_SLOT;
        }
        let Ok(slot) = u16::try_from(self.entries.len()) else {
            return Self::INVALID_SLOT;
        };
        self.entries.push(BindlessSlotEntry {
            handle: Some(handle),
            slot_generation: 1,
        });
        self.active_count += 1;
        slot
    }

    /// Looks up the currently bound [`TextureHandle`] at `slot`, returning `None` for
    /// unallocated, unregistered, or [`Self::INVALID_SLOT`] indices.
    #[must_use]
    pub fn lookup(&self, slot: u16) -> Option<TextureHandle> {
        if slot == Self::INVALID_SLOT {
            return None;
        }
        self.entries.get(usize::from(slot)).and_then(|e| e.handle)
    }

    /// Frees `slot` back to the generational free-list and returns its prior [`TextureHandle`].
    pub fn unregister_texture(&mut self, slot: u16) -> Option<TextureHandle> {
        if slot == Self::INVALID_SLOT {
            return None;
        }
        let entry = self.entries.get_mut(usize::from(slot))?;
        let removed = entry.handle.take()?;
        entry.slot_generation = entry.slot_generation.wrapping_add(1).max(1);
        self.free_slots.push(slot);
        self.active_count = self.active_count.saturating_sub(1);
        Some(removed)
    }

    /// Returns the monotonic reuse generation counter for `slot` (`0` if never allocated).
    #[must_use]
    pub fn slot_generation(&self, slot: u16) -> u32 {
        self.entries
            .get(usize::from(slot))
            .map_or(0, |e| e.slot_generation)
    }

    /// Number of currently bound texture descriptors.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.active_count
    }

    /// Returns `true` when zero textures are currently bound.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.active_count == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_ring_default_dimensions_alignment_and_overflow_guard() {
        let mut ring = UploadRing::new();
        assert_eq!(UploadRing::FRAMES_IN_FLIGHT, 2);
        assert_eq!(ring.slab_capacity_bytes(), 4 * 1024 * 1024);

        ring.begin_frame(0);
        assert_eq!(ring.alloc_aligned(b"bad", 0), None);

        let (s0, off0) = ring.alloc_aligned(&[0xAA; 19], 16).expect("first alloc");
        assert_eq!((s0, off0), (0, 0));

        // Next 256-byte aligned allocation must pad `[19..256]` with zeros and land at 256.
        let (s1, off1) = ring
            .alloc_aligned(&[0xBB; 80], 256)
            .expect("256B aligned alloc");
        assert_eq!((s1, off1), (0, 256));
        assert_eq!(ring.staged_slice(0, 19, 13), Some(&[0u8; 13][..]));
        assert_eq!(ring.staged_slice(0, 256, 4), Some(&[0xBB; 4][..]));
    }

    #[test]
    fn upload_ring_two_frame_timeline_fence_wraparound_and_backpressure() {
        let mut ring = UploadRing::with_slab_capacity(256);

        // Frame 1 stages into slab 0 and signals fence 1.
        ring.begin_frame(0);
        let a1 = ring.alloc_aligned(&[1u8; 80], 16);
        assert_eq!(a1, Some((0, 0)));
        assert_eq!(ring.alloc_aligned(&[9u8; 200], 16), None); // Overflow guard on slab 0!
        let fence1 = ring.end_frame();
        assert_eq!(fence1, 1);

        // Frame 2 stages into slab 1 while fence 1 is still in flight (`completed_fence == 0`).
        ring.begin_frame(0);
        let a2 = ring.alloc_aligned(&[2u8; 80], 16);
        assert_eq!(a2, Some((1, 0)));
        let fence2 = ring.end_frame();
        assert_eq!(fence2, 2);

        // Frame 3 wraps around to slab 0: while `completed_fence == 0 < fence1`, slab 0 is locked!
        ring.begin_frame(0);
        assert_eq!(ring.active_slab_index(), 0);
        assert_eq!(ring.alloc_aligned(&[3u8; 80], 16), None);
        // Existing Frame-1 bytes in slab 0 remain intact.
        assert_eq!(ring.staged_slice(0, 0, 4), Some(&[1u8; 4][..]));

        // Once GPU retires fence 1, slab 0 reclaims and resets cursor to 0!
        ring.begin_frame(fence1);
        let a3 = ring.alloc_aligned(&[3u8; 80], 16);
        assert_eq!(a3, Some((0, 0)));
        assert_eq!(ring.staged_slice(0, 0, 4), Some(&[3u8; 4][..]));
        let fence3 = ring.end_frame();
        assert_eq!(fence3, 3);

        // Slab 1 is still guarded by fence 2 until `completed_fence >= 2`.
        ring.begin_frame(fence1);
        assert_eq!(ring.alloc_aligned(&[4u8; 64], 16), None);
        ring.begin_frame(fence2);
        assert_eq!(ring.alloc_aligned(&[4u8; 64], 16), Some((1, 0)));
    }

    #[test]
    fn bindless_table_generational_free_list_and_65535_cap() {
        let mut table = BindlessTable::new();
        assert!(table.is_empty());
        assert_eq!(table.lookup(0), None);
        assert_eq!(table.lookup(BindlessTable::INVALID_SLOT), None);

        let tex_a = TextureHandle::new(10, 1);
        let tex_b = TextureHandle::new(20, 1);
        let tex_c = TextureHandle::new(30, 2);

        let slot_a = table.register_texture(tex_a);
        let slot_b = table.register_texture(tex_b);
        assert_eq!(slot_a, 0);
        assert_eq!(slot_b, 1);
        assert_eq!(table.len(), 2);
        assert_eq!(table.lookup(slot_a), Some(tex_a));
        assert_eq!(table.slot_generation(slot_a), 1);

        // Unregistering slot 0 bumps generation and recycles slot 0 on next register.
        assert_eq!(table.unregister_texture(slot_a), Some(tex_a));
        assert_eq!(table.lookup(slot_a), None);
        assert_eq!(table.slot_generation(slot_a), 2);

        let slot_c = table.register_texture(tex_c);
        assert_eq!(slot_c, 0);
        assert_eq!(table.lookup(slot_c), Some(tex_c));
        assert_eq!(table.slot_generation(slot_c), 3);

        // Fill up to 65,535 total active slots and verify clean INVALID_SLOT saturation.
        let mut full_table = BindlessTable::new();
        for i in 0..BindlessTable::MAX_SLOTS {
            let slot = full_table.register_texture(TextureHandle::new(i as u32, 1));
            assert_eq!(usize::from(slot), i);
        }
        assert_eq!(full_table.len(), 65_535);
        assert_eq!(
            full_table.register_texture(TextureHandle::new(99_999, 1)),
            BindlessTable::INVALID_SLOT
        );
    }
}
