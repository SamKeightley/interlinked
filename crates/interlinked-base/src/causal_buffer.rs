//! Operation-based split-segment CRDT [`CausalBuffer`], Biased-Radix [`PositionId`],
//! lazy [`CausalPin`], out-of-order [`VersionVector`] queue, and parity [`UndoCounterTree`].

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::ops::Range;

use crate::sum_tree::{Dimension, SeekBias, SumTree, Summary, TreeItem};
use crate::text_cord::TextCord;

// Compile-time verification that `CausalPin` stays within the 24-byte ceiling across all targets.
const _CAUSAL_PIN_SIZE_GUARD: [(); 1] = [(); (core::mem::size_of::<CausalPin>() <= 24) as usize];

/// Deterministic Lamport timestamp `(seq, replica_id)` providing total causal tie-breaking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct LamportStamp {
    pub seq: u32,
    pub replica_id: u16,
}

impl LamportStamp {
    /// Creates a new `LamportStamp`.
    #[inline]
    #[must_use]
    pub const fn new(seq: u32, replica_id: u16) -> Self {
        Self { seq, replica_id }
    }

    #[inline]
    const fn pack_u64(self) -> u64 {
        ((self.seq as u64) << 16) | (self.replica_id as u64)
    }
}

/// Biased-Radix CRDT tree position keeping sequential forward & backward edits at depth `<= 2`.
///
/// Stores up to `2` radix levels inline (`inline: [u64; 2]`) with zero heap allocation, spilling
/// deeper adversarial splits into `overflow: Vec<u64>`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PositionId {
    pub inline: [u64; 2],
    inline_tie: [u64; 2],
    inline_sub: [u32; 2],
    len: u8,
    pub overflow: Vec<u64>,
    overflow_tie: Vec<u64>,
    overflow_sub: Vec<u32>,
}

impl Default for PositionId {
    fn default() -> Self {
        Self::min_sentinel()
    }
}

impl PositionId {
    /// Virtual start-of-document lower sentinel (`[0]`).
    #[must_use]
    pub const fn min_sentinel() -> Self {
        Self {
            inline: [0, 0],
            inline_tie: [0, 0],
            inline_sub: [0, 0],
            len: 1,
            overflow: Vec::new(),
            overflow_tie: Vec::new(),
            overflow_sub: Vec::new(),
        }
    }

    /// Virtual end-of-document upper sentinel (`[u64::MAX]`).
    #[must_use]
    pub const fn max_sentinel() -> Self {
        Self {
            inline: [u64::MAX, 0],
            inline_tie: [u64::MAX, 0],
            inline_sub: [u32::MAX, 0],
            len: 1,
            overflow: Vec::new(),
            overflow_tie: Vec::new(),
            overflow_sub: Vec::new(),
        }
    }

    /// Number of radix levels in this `PositionId` (`<= 2` stays 100% inline with `0` heap allocs).
    #[inline]
    #[must_use]
    pub const fn depth(&self) -> usize {
        self.len as usize
    }

    #[inline]
    fn level_tuple(&self, depth_idx: usize) -> (u64, u64, u32) {
        if depth_idx >= self.depth() {
            (0, 0, 0)
        } else if depth_idx < 2 {
            (
                self.inline[depth_idx],
                self.inline_tie[depth_idx],
                self.inline_sub[depth_idx],
            )
        } else {
            let ov = depth_idx - 2;
            let w = self.overflow.get(ov).copied().unwrap_or(0);
            let t = self.overflow_tie.get(ov).copied().unwrap_or(0);
            let s = self.overflow_sub.get(ov).copied().unwrap_or(0);
            (w, t, s)
        }
    }

    fn push_level(&mut self, word: u64, tie: u64, sub: u32) {
        let idx = self.depth();
        if idx < 2 {
            self.inline[idx] = word;
            self.inline_tie[idx] = tie;
            self.inline_sub[idx] = sub;
        } else {
            self.overflow.push(word);
            self.overflow_tie.push(tie);
            self.overflow_sub.push(sub);
        }
        self.len = self.len.saturating_add(1);
    }

    /// Returns a derived `PositionId` with `delta` added to the final level's run sub-offset.
    #[must_use]
    pub fn with_sub_offset(&self, delta: u32) -> Self {
        if delta == 0 || self.len == 0 {
            return self.clone();
        }
        let mut out = self.clone();
        let last = out.depth() - 1;
        if last < 2 {
            out.inline_sub[last] = out.inline_sub[last].saturating_add(delta);
        } else if let Some(slot) = out.overflow_sub.get_mut(last - 2) {
            *slot = slot.saturating_add(delta);
        }
        out
    }

    /// Final level's intra-run byte sub-offset.
    #[inline]
    #[must_use]
    pub fn last_sub_offset(&self) -> u32 {
        if self.len == 0 {
            0
        } else {
            self.level_tuple(self.depth() - 1).2
        }
    }

    /// Allocates a new `PositionId` strictly between `left < right` using forward `gap >> 48`
    /// and backward backspace `right - 1` radix bias.
    #[must_use]
    pub fn allocate_between(left: &Self, right: &Self, stamp: LamportStamp) -> Self {
        let new_tie = stamp.pack_u64();
        let mut out = Self {
            inline: [0, 0],
            inline_tie: [0, 0],
            inline_sub: [0, 0],
            len: 0,
            overflow: Vec::new(),
            overflow_tie: Vec::new(),
            overflow_sub: Vec::new(),
        };
        let mut r_diverged = false;
        let mut d = 0usize;

        loop {
            let (lw, lt, ls) = left.level_tuple(d);
            let (rw, rt, rs) = if r_diverged || d >= right.depth() {
                (u64::MAX, u64::MAX, u32::MAX)
            } else {
                right.level_tuple(d)
            };

            let gap = rw.saturating_sub(lw);
            let step = gap >> 48;
            if step > 0 {
                out.push_level(lw + step, new_tie, 0);
                return out;
            }
            if gap > 1 {
                out.push_level(rw - 1, new_tie, 0);
                return out;
            }

            if (lw, lt, ls) < (rw, rt, rs) {
                r_diverged = true;
            }
            out.push_level(lw, lt, ls);
            d += 1;
        }
    }
}

impl Ord for PositionId {
    fn cmp(&self, other: &Self) -> Ordering {
        if self.len <= 2 && other.len <= 2 {
            let a0 = (self.inline[0], self.inline_tie[0], self.inline_sub[0]);
            let b0 = (other.inline[0], other.inline_tie[0], other.inline_sub[0]);
            return match a0.cmp(&b0) {
                Ordering::Equal => {
                    let a1 = if self.len == 2 {
                        (self.inline[1], self.inline_tie[1], self.inline_sub[1])
                    } else {
                        (0, 0, 0)
                    };
                    let b1 = if other.len == 2 {
                        (other.inline[1], other.inline_tie[1], other.inline_sub[1])
                    } else {
                        (0, 0, 0)
                    };
                    a1.cmp(&b1)
                }
                non_eq => non_eq,
            };
        }
        let max_d = self.depth().max(other.depth());
        for d in 0..max_d {
            let ord = self.level_tuple(d).cmp(&other.level_tuple(d));
            if ord != Ordering::Equal {
                return ord;
            }
        }
        Ordering::Equal
    }
}

impl PartialOrd for PositionId {
    #[inline]
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Lazy immutable CRDT anchor resolved on demand in `O(log F)` without eager offset shifts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CausalPin {
    pub buffer_id: u64,
    pub origin_seq: u32,
    pub origin_offset: u32,
    pub origin_replica: u16,
    pub bias_right: bool,
}

/// Causal vector clock tracking contiguous per-replica operation sequence watermarks.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VersionVector {
    watermarks: BTreeMap<u16, u32>,
}

impl VersionVector {
    /// Creates an empty `VersionVector`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Observed contiguous sequence watermark for `replica_id`.
    #[inline]
    #[must_use]
    pub fn observed(&self, replica_id: u16) -> u32 {
        self.watermarks.get(&replica_id).copied().unwrap_or(0)
    }

    fn next_for(&mut self, replica_id: u16) -> u32 {
        let entry = self.watermarks.entry(replica_id).or_insert(0);
        *entry = entry.saturating_add(1);
        *entry
    }

    fn snapshot_deps(&self) -> Vec<(u16, u32)> {
        self.watermarks.iter().map(|(&r, &seq)| (r, seq)).collect()
    }

    fn is_duplicate(&self, author: u16, author_vv_seq: u32) -> bool {
        self.observed(author) >= author_vv_seq
    }

    fn is_ready(&self, author: u16, author_vv_seq: u32, deps: &[(u16, u32)]) -> bool {
        if self.observed(author).saturating_add(1) != author_vv_seq {
            return false;
        }
        deps.iter()
            .all(|&(rep, req_seq)| self.observed(rep) >= req_seq)
    }

    fn mark_observed(&mut self, author: u16, author_vv_seq: u32) {
        let entry = self.watermarks.entry(author).or_insert(0);
        if author_vv_seq > *entry {
            *entry = author_vv_seq;
        }
    }
}

/// Contiguous byte range inside an origin `Insert` targeted by a CRDT `Delete`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OriginByteRange {
    pub origin: LamportStamp,
    pub offset_start: u32,
    pub offset_end: u32,
}

/// Network-replicable operation emitted and consumed by [`CausalBuffer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrdtOp {
    Insert {
        op_id: LamportStamp,
        author_vv_seq: u32,
        causal_deps: Vec<(u16, u32)>,
        base_pos: PositionId,
        text: String,
    },
    Delete {
        op_id: LamportStamp,
        author_vv_seq: u32,
        causal_deps: Vec<(u16, u32)>,
        targets: Vec<OriginByteRange>,
    },
    Undo {
        op_id: LamportStamp,
        author_vv_seq: u32,
        causal_deps: Vec<(u16, u32)>,
        target_edit: LamportStamp,
        counter: u32,
    },
}

impl CrdtOp {
    fn author_and_vv(&self) -> (u16, u32, &[(u16, u32)], u32) {
        match self {
            Self::Insert {
                op_id,
                author_vv_seq,
                causal_deps,
                ..
            }
            | Self::Delete {
                op_id,
                author_vv_seq,
                causal_deps,
                ..
            }
            | Self::Undo {
                op_id,
                author_vv_seq,
                causal_deps,
                ..
            } => (op_id.replica_id, *author_vv_seq, causal_deps, op_id.seq),
        }
    }
}

/// Commutative parity undo counter entry (`max_count % 2 == 1` => undone).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UndoCounterEntry {
    pub target_edit: LamportStamp,
    pub max_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UndoSummary {
    pub max_target: LamportStamp,
}

impl Summary for UndoSummary {
    fn add_summary(&mut self, other: &Self) {
        if other.max_target > self.max_target {
            self.max_target = other.max_target;
        }
    }
}

impl TreeItem for UndoCounterEntry {
    type Summary = UndoSummary;

    fn summary(&self) -> Self::Summary {
        UndoSummary {
            max_target: self.target_edit,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
struct UndoKeyDim(LamportStamp);

impl<'a> Dimension<'a, UndoSummary> for UndoKeyDim {
    fn from_summary(summary: &'a UndoSummary) -> Self {
        Self(summary.max_target)
    }

    fn add_assign(&mut self, other: &Self) {
        if other.0 > self.0 {
            self.0 = other.0;
        }
    }
}

/// Persistent CoW CRDT parity undo map (`count % 2 == 1` => undone, idempotent under concurrent undo).
#[derive(Debug, Clone, Default)]
pub struct UndoCounterTree {
    tree: SumTree<UndoCounterEntry>,
}

impl UndoCounterTree {
    /// Creates an empty `UndoCounterTree`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the effective maximum undo/redo counter for `target_edit` (`0` if untouched).
    #[must_use]
    pub fn count(&self, target_edit: LamportStamp) -> u32 {
        let res = self.tree.seek(&UndoKeyDim(target_edit), SeekBias::Left);
        match res.item {
            Some(entry) if entry.target_edit == target_edit => entry.max_count,
            _ => 0,
        }
    }

    /// Returns `true` iff `count(target_edit) % 2 == 1`.
    #[inline]
    #[must_use]
    pub fn is_undone(&self, target_edit: LamportStamp) -> bool {
        (self.count(target_edit) & 1) == 1
    }

    /// Merges `(target_edit, counter)` commutatively via `max(existing, counter)`.
    /// Returns `true` if the parity (`is_undone`) changed.
    pub fn merge_count(&mut self, target_edit: LamportStamp, counter: u32) -> bool {
        let old_undone = self.is_undone(target_edit);
        let (mut left, mid, right, _) =
            self.tree.split_at(&UndoKeyDim(target_edit), SeekBias::Left);

        match mid {
            Some(mut entry) if entry.target_edit == target_edit => {
                if counter > entry.max_count {
                    entry.max_count = counter;
                }
                left.push(entry);
            }
            Some(other_entry) => {
                left.push(UndoCounterEntry {
                    target_edit,
                    max_count: counter,
                });
                left.push(other_entry);
            }
            None => {
                left.push(UndoCounterEntry {
                    target_edit,
                    max_count: counter,
                });
            }
        }
        left.append(right);
        self.tree = left;
        self.is_undone(target_edit) != old_undone
    }
}

/// Split-segment CRDT span stored in `CausalBuffer`'s `SumTree<CausalSpan>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CausalSpan {
    pub origin: LamportStamp,
    pub origin_offset: u32,
    pub byte_len: u32,
    pub start_pos: PositionId,
    pub is_visible: bool,
    pub deleted_by: Vec<LamportStamp>,
    pub tomb_offset: Option<usize>,
}

impl CausalSpan {
    #[inline]
    fn end_pos_inclusive(&self) -> PositionId {
        self.start_pos
            .with_sub_offset(self.byte_len.saturating_sub(1))
    }

    fn split_at_rel(&self, rel: u32) -> (Self, Self) {
        let right_tomb = self.tomb_offset.map(|t| t + rel as usize);
        let left = Self {
            origin: self.origin,
            origin_offset: self.origin_offset,
            byte_len: rel,
            start_pos: self.start_pos.clone(),
            is_visible: self.is_visible,
            deleted_by: self.deleted_by.clone(),
            tomb_offset: self.tomb_offset,
        };
        let right = Self {
            origin: self.origin,
            origin_offset: self.origin_offset + rel,
            byte_len: self.byte_len - rel,
            start_pos: self.start_pos.with_sub_offset(rel),
            is_visible: self.is_visible,
            deleted_by: self.deleted_by.clone(),
            tomb_offset: right_tomb,
        };
        (left, right)
    }

    fn compute_visibility(&self, undo_tree: &UndoCounterTree) -> bool {
        if undo_tree.is_undone(self.origin) {
            return false;
        }
        self.deleted_by.iter().all(|&d| undo_tree.is_undone(d))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CausalSpanSummary {
    pub live_bytes: usize,
    pub tombstone_bytes: usize,
    pub max_end_pos: PositionId,
}

impl Summary for CausalSpanSummary {
    fn add_summary(&mut self, other: &Self) {
        self.live_bytes += other.live_bytes;
        self.tombstone_bytes += other.tombstone_bytes;
        if other.max_end_pos > self.max_end_pos {
            self.max_end_pos = other.max_end_pos.clone();
        }
    }
}

impl TreeItem for CausalSpan {
    type Summary = CausalSpanSummary;

    fn summary(&self) -> Self::Summary {
        let len = self.byte_len as usize;
        CausalSpanSummary {
            live_bytes: if self.is_visible { len } else { 0 },
            tombstone_bytes: if self.is_visible { 0 } else { len },
            max_end_pos: self.end_pos_inclusive(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
struct LiveByteDim(usize);

impl<'a> Dimension<'a, CausalSpanSummary> for LiveByteDim {
    fn from_summary(summary: &'a CausalSpanSummary) -> Self {
        Self(summary.live_bytes)
    }

    fn add_assign(&mut self, other: &Self) {
        self.0 += other.0;
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Default)]
struct MaxPosDim(PositionId);

impl<'a> Dimension<'a, CausalSpanSummary> for MaxPosDim {
    fn from_summary(summary: &'a CausalSpanSummary) -> Self {
        Self(summary.max_end_pos.clone())
    }

    fn add_assign(&mut self, other: &Self) {
        if other.0 > self.0 {
            self.0 = other.0.clone();
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OriginRecord {
    origin: LamportStamp,
    byte_len: u32,
    base_pos: PositionId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct OriginSummary {
    max_origin: LamportStamp,
}

impl Summary for OriginSummary {
    fn add_summary(&mut self, other: &Self) {
        if other.max_origin > self.max_origin {
            self.max_origin = other.max_origin;
        }
    }
}

impl TreeItem for OriginRecord {
    type Summary = OriginSummary;

    fn summary(&self) -> Self::Summary {
        OriginSummary {
            max_origin: self.origin,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
struct OriginDim(LamportStamp);

impl<'a> Dimension<'a, OriginSummary> for OriginDim {
    fn from_summary(summary: &'a OriginSummary) -> Self {
        Self(summary.max_origin)
    }

    fn add_assign(&mut self, other: &Self) {
        if other.0 > self.0 {
            self.0 = other.0;
        }
    }
}

/// Operation-based split-segment CRDT text buffer separating `live_cord` (zero tombstones)
/// from `tombstone_cord`.
#[derive(Debug, Clone)]
pub struct CausalBuffer {
    buffer_id: u64,
    replica_id: u16,
    lamport_clock: u32,
    live_cord: TextCord,
    tombstone_cord: TextCord,
    span_tree: SumTree<CausalSpan>,
    origin_index: SumTree<OriginRecord>,
    undo_tree: UndoCounterTree,
    version: VersionVector,
    pending_ops: Vec<CrdtOp>,
    outbound_ops: Vec<CrdtOp>,
    undo_stack: Vec<LamportStamp>,
    redo_stack: Vec<LamportStamp>,
    max_observed_pos_depth: usize,
}

impl CausalBuffer {
    /// Initializes a `CausalBuffer` with deterministic initial genesis text (replica `0`, seq `1`).
    #[must_use]
    pub fn new(buffer_id: u64, replica_id: u16, initial: &str) -> Self {
        let mut buf = Self {
            buffer_id,
            replica_id,
            lamport_clock: 0,
            live_cord: TextCord::new(),
            tombstone_cord: TextCord::new(),
            span_tree: SumTree::new(),
            origin_index: SumTree::new(),
            undo_tree: UndoCounterTree::new(),
            version: VersionVector::new(),
            pending_ops: Vec::new(),
            outbound_ops: Vec::new(),
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            max_observed_pos_depth: 1,
        };

        if !initial.is_empty() {
            let genesis_stamp = LamportStamp::new(1, 0);
            let base_pos = PositionId::allocate_between(
                &PositionId::min_sentinel(),
                &PositionId::max_sentinel(),
                genesis_stamp,
            );
            let byte_len = u32::try_from(initial.len()).unwrap_or(u32::MAX);
            buf.live_cord = TextCord::from_str(initial);
            buf.span_tree.push(CausalSpan {
                origin: genesis_stamp,
                origin_offset: 0,
                byte_len,
                start_pos: base_pos.clone(),
                is_visible: true,
                deleted_by: Vec::new(),
                tomb_offset: None,
            });
            buf.origin_index.push(OriginRecord {
                origin: genesis_stamp,
                byte_len,
                base_pos,
            });
            buf.lamport_clock = 1;
            buf.version.mark_observed(0, 1);
        }
        buf
    }

    /// Buffer identifier (`u64`).
    #[inline]
    #[must_use]
    pub const fn buffer_id(&self) -> u64 {
        self.buffer_id
    }

    /// Local CRDT replica identifier (`u16`).
    #[inline]
    #[must_use]
    pub const fn replica_id(&self) -> u16 {
        self.replica_id
    }

    /// Zero-tombstone visible [`TextCord`] reference (`O(1)`).
    #[inline]
    #[must_use]
    pub const fn cord(&self) -> &TextCord {
        &self.live_cord
    }

    /// Tombstoned/hidden text storage [`TextCord`] reference (`O(1)`).
    #[inline]
    #[must_use]
    pub const fn tombstone_cord(&self) -> &TextCord {
        &self.tombstone_cord
    }

    /// Reference to the causal [`UndoCounterTree`].
    #[inline]
    #[must_use]
    pub const fn undo_counter_tree(&self) -> &UndoCounterTree {
        &self.undo_tree
    }

    /// Current causal [`VersionVector`] of this buffer.
    #[inline]
    #[must_use]
    pub const fn version(&self) -> &VersionVector {
        &self.version
    }

    /// Maximum `PositionId` radix depth allocated or integrated by this buffer.
    #[inline]
    #[must_use]
    pub const fn max_position_depth(&self) -> usize {
        self.max_observed_pos_depth
    }

    /// Materializes the current live document as a `String`.
    #[must_use]
    pub fn text(&self) -> String {
        self.live_cord.to_string()
    }

    /// Speculatively branches this `CausalBuffer` in `O(1)` via CoW `Arc` roots.
    #[must_use]
    pub fn branch(&self) -> Self {
        let mut forked = self.clone();
        forked.replica_id = self.replica_id.wrapping_add(1).max(1);
        forked
    }

    /// Drains local [`CrdtOp`]s generated since the last drain for peer broadcast.
    pub fn drain_outbound_ops(&mut self) -> Vec<CrdtOp> {
        std::mem::take(&mut self.outbound_ops)
    }

    /// Inserts `text` at UTF-8 `byte_offset`, returning the assigned Lamport `seq`.
    pub fn insert(&mut self, byte_offset: usize, text: &str) -> u32 {
        if text.is_empty() {
            return self.lamport_clock;
        }
        let clamped = self.live_cord.snap_byte_to_char_boundary(byte_offset);
        self.lamport_clock = self.lamport_clock.saturating_add(1);
        let op_id = LamportStamp::new(self.lamport_clock, self.replica_id);
        let causal_deps = self.version.snapshot_deps();
        let author_vv_seq = self.version.next_for(self.replica_id);

        let (left_pos, right_pos) = self.neighbor_positions_at_live_byte(clamped);
        let base_pos = PositionId::allocate_between(&left_pos, &right_pos, op_id);
        self.max_observed_pos_depth = self.max_observed_pos_depth.max(base_pos.depth());

        self.integrate_insert(op_id, base_pos.clone(), text);
        self.undo_stack.push(op_id);
        self.redo_stack.clear();
        self.outbound_ops.push(CrdtOp::Insert {
            op_id,
            author_vv_seq,
            causal_deps,
            base_pos,
            text: text.to_owned(),
        });
        op_id.seq
    }

    /// Deletes live UTF-8 byte `range`, returning the assigned Lamport `seq`.
    pub fn delete(&mut self, range: Range<usize>) -> u32 {
        let start = self.live_cord.snap_byte_to_char_boundary(range.start);
        let end = self
            .live_cord
            .snap_byte_to_char_boundary(range.end)
            .max(start);
        if start == end {
            return self.lamport_clock;
        }

        self.lamport_clock = self.lamport_clock.saturating_add(1);
        let op_id = LamportStamp::new(self.lamport_clock, self.replica_id);
        let causal_deps = self.version.snapshot_deps();
        let author_vv_seq = self.version.next_for(self.replica_id);

        let targets = self.tombstone_live_range(start..end, op_id);
        self.undo_stack.push(op_id);
        self.redo_stack.clear();
        self.outbound_ops.push(CrdtOp::Delete {
            op_id,
            author_vv_seq,
            causal_deps,
            targets,
        });
        op_id.seq
    }

    /// Creates a lazy `CausalPin` at `byte_offset` with `bias_right` affinity.
    #[must_use]
    pub fn pin_at(&self, byte_offset: usize, bias_right: bool) -> CausalPin {
        let len = self.live_cord.len_bytes();
        let clamped = self
            .live_cord
            .snap_byte_to_char_boundary(byte_offset.min(len));

        if (len == 0 && !bias_right) || (clamped == 0 && !bias_right) {
            return CausalPin {
                buffer_id: self.buffer_id,
                origin_seq: 0,
                origin_offset: 0,
                origin_replica: 0,
                bias_right: false,
            };
        }
        if (len == 0 && bias_right) || (clamped == len && bias_right) {
            return CausalPin {
                buffer_id: self.buffer_id,
                origin_seq: 0,
                origin_offset: u32::MAX,
                origin_replica: 0,
                bias_right: true,
            };
        }

        let probe_byte = if bias_right { clamped } else { clamped - 1 };
        let res = self
            .span_tree
            .seek(&LiveByteDim(probe_byte), SeekBias::Right);
        if let Some(span) = res.item {
            let rel = (probe_byte.saturating_sub(res.prefix_dim.0)) as u32;
            return CausalPin {
                buffer_id: self.buffer_id,
                origin_seq: span.origin.seq,
                origin_offset: span.origin_offset + rel,
                origin_replica: span.origin.replica_id,
                bias_right,
            };
        }

        CausalPin {
            buffer_id: self.buffer_id,
            origin_seq: 0,
            origin_offset: u32::MAX,
            origin_replica: 0,
            bias_right: true,
        }
    }

    /// Resolves a lazy `CausalPin` into its current UTF-8 byte offset in `O(log F)`.
    #[must_use]
    pub fn resolve_pin(&self, pin: &CausalPin) -> usize {
        if pin.buffer_id != self.buffer_id {
            return 0;
        }
        if pin.origin_seq == 0 {
            return if pin.bias_right {
                self.live_cord.len_bytes()
            } else {
                0
            };
        }

        let origin = LamportStamp::new(pin.origin_seq, pin.origin_replica);
        let Some(orig_rec) = self.lookup_origin(origin) else {
            return 0;
        };
        let clamped_off = pin.origin_offset.min(orig_rec.byte_len.saturating_sub(1));
        let target_pos = orig_rec.base_pos.with_sub_offset(clamped_off);

        let res = self.span_tree.seek(&MaxPosDim(target_pos), SeekBias::Left);
        let Some(span) = res.item else {
            return self.live_cord.len_bytes();
        };
        if span.origin != origin || clamped_off < span.origin_offset {
            return res.prefix_summary.live_bytes;
        }
        if !span.is_visible {
            return res.prefix_summary.live_bytes;
        }
        let rel = (clamped_off - span.origin_offset) as usize;
        let live_byte = res.prefix_summary.live_bytes + rel;
        if pin.bias_right {
            live_byte.min(self.live_cord.len_bytes())
        } else {
            (live_byte + 1).min(self.live_cord.len_bytes())
        }
    }

    /// Undoes the most recent local edit via parity `UndoCounterTree`, returning `true` if applied.
    pub fn undo(&mut self) -> bool {
        while let Some(target_edit) = self.undo_stack.pop() {
            if !self.undo_tree.is_undone(target_edit) {
                let next_count = self.undo_tree.count(target_edit).saturating_add(1);
                self.emit_and_apply_undo_op(target_edit, next_count);
                self.redo_stack.push(target_edit);
                return true;
            }
        }
        false
    }

    /// Redoes the most recently undone edit via parity `UndoCounterTree`, returning `true` if applied.
    pub fn redo(&mut self) -> bool {
        while let Some(target_edit) = self.redo_stack.pop() {
            if self.undo_tree.is_undone(target_edit) {
                let next_count = self.undo_tree.count(target_edit).saturating_add(1);
                self.emit_and_apply_undo_op(target_edit, next_count);
                self.undo_stack.push(target_edit);
                return true;
            }
        }
        false
    }

    /// Applies or queues an inbound peer [`CrdtOp`] (buffering out-of-order arrivals in `VersionVector` queue).
    /// Returns the number of operations integrated during this call.
    pub fn apply_remote_op(&mut self, op: CrdtOp) -> usize {
        let (author, vv_seq, deps, op_seq) = op.author_and_vv();
        if self.version.is_duplicate(author, vv_seq) {
            return 0;
        }
        if !self.version.is_ready(author, vv_seq, deps) {
            self.pending_ops.push(op);
            return 0;
        }

        self.lamport_clock = self.lamport_clock.max(op_seq);
        self.version.mark_observed(author, vv_seq);
        self.execute_remote_op(op);
        let mut applied = 1usize;

        loop {
            let ready_idx = self.pending_ops.iter().position(|queued| {
                let (a, v, d, _) = queued.author_and_vv();
                self.version.is_duplicate(a, v) || self.version.is_ready(a, v, d)
            });
            let Some(idx) = ready_idx else {
                break;
            };
            let next_op = self.pending_ops.swap_remove(idx);
            let (a, v, _, s) = next_op.author_and_vv();
            if !self.version.is_duplicate(a, v) {
                self.lamport_clock = self.lamport_clock.max(s);
                self.version.mark_observed(a, v);
                self.execute_remote_op(next_op);
                applied += 1;
            }
        }
        applied
    }

    fn execute_remote_op(&mut self, op: CrdtOp) {
        match op {
            CrdtOp::Insert {
                op_id,
                base_pos,
                text,
                ..
            } => {
                self.max_observed_pos_depth = self.max_observed_pos_depth.max(base_pos.depth());
                self.integrate_insert(op_id, base_pos, &text);
            }
            CrdtOp::Delete { op_id, targets, .. } => {
                for target in targets {
                    self.integrate_delete_range(op_id, target);
                }
            }
            CrdtOp::Undo {
                target_edit,
                counter,
                ..
            } => {
                if self.undo_tree.merge_count(target_edit, counter) {
                    self.refresh_visibility_for_edit(target_edit);
                }
            }
        }
    }

    fn emit_and_apply_undo_op(&mut self, target_edit: LamportStamp, counter: u32) {
        self.lamport_clock = self.lamport_clock.saturating_add(1);
        let op_id = LamportStamp::new(self.lamport_clock, self.replica_id);
        let causal_deps = self.version.snapshot_deps();
        let author_vv_seq = self.version.next_for(self.replica_id);

        if self.undo_tree.merge_count(target_edit, counter) {
            self.refresh_visibility_for_edit(target_edit);
        }
        self.outbound_ops.push(CrdtOp::Undo {
            op_id,
            author_vv_seq,
            causal_deps,
            target_edit,
            counter,
        });
    }

    fn neighbor_positions_at_live_byte(&self, live_byte: usize) -> (PositionId, PositionId) {
        if self.span_tree.is_empty() {
            return (PositionId::min_sentinel(), PositionId::max_sentinel());
        }
        if live_byte == 0 {
            let right = self
                .span_tree
                .first()
                .map_or_else(PositionId::max_sentinel, |s| s.start_pos.clone());
            return (PositionId::min_sentinel(), right);
        }

        // Anchor left_pos to the visible byte immediately preceding `live_byte`, and right_pos
        // to the immediately following span/byte in `span_tree` (including adjacent tombstones!).
        let left_seek = self
            .span_tree
            .seek(&LiveByteDim(live_byte - 1), SeekBias::Right);
        let Some(left_span) = left_seek.item else {
            let left = self
                .span_tree
                .last()
                .map_or_else(PositionId::min_sentinel, |s| s.end_pos_inclusive());
            return (left, PositionId::max_sentinel());
        };

        let rel_in_left = (live_byte - 1 - left_seek.prefix_dim.0) as u32;
        let left_pos = left_span.start_pos.with_sub_offset(rel_in_left);
        if rel_in_left + 1 < left_span.byte_len {
            let right_pos = left_span.start_pos.with_sub_offset(rel_in_left + 1);
            return (left_pos, right_pos);
        }

        let right_pos = self
            .span_tree
            .get(left_seek.index + 1)
            .map_or_else(PositionId::max_sentinel, |s| s.start_pos.clone());
        (left_pos, right_pos)
    }

    fn integrate_insert(&mut self, origin: LamportStamp, base_pos: PositionId, text: &str) {
        if text.is_empty() {
            return;
        }
        let byte_len = u32::try_from(text.len()).unwrap_or(u32::MAX);
        self.insert_origin_record(OriginRecord {
            origin,
            byte_len,
            base_pos: base_pos.clone(),
        });

        let is_visible = !self.undo_tree.is_undone(origin);
        let tomb_offset = if is_visible {
            None
        } else {
            let t_off = self.tombstone_cord.len_bytes();
            self.tombstone_cord.insert(t_off, text);
            Some(t_off)
        };

        let new_span = CausalSpan {
            origin,
            origin_offset: 0,
            byte_len,
            start_pos: base_pos.clone(),
            is_visible,
            deleted_by: Vec::new(),
            tomb_offset,
        };

        if self.span_tree.is_empty() || base_pos > self.span_tree.summary().max_end_pos {
            let live_insert_at = self.span_tree.summary().live_bytes;
            self.span_tree.push(new_span);
            if is_visible {
                self.live_cord.insert(live_insert_at, text);
            }
            return;
        }

        let (mut left_tree, mid, right_tree, left_sum) = self
            .span_tree
            .split_at(&MaxPosDim(base_pos.clone()), SeekBias::Left);
        let live_insert_at = splice_inserted_span(
            &mut left_tree,
            mid,
            new_span,
            &base_pos,
            left_sum.live_bytes,
        );
        left_tree.append(right_tree);
        self.span_tree = left_tree;
        if is_visible {
            self.live_cord.insert(live_insert_at, text);
        }
    }

    fn tombstone_live_range(
        &mut self,
        range: Range<usize>,
        del_stamp: LamportStamp,
    ) -> Vec<OriginByteRange> {
        let deleted_text = self.live_cord.slice_to_string(range.clone());
        let base_tomb = self.tombstone_cord.len_bytes();
        self.tombstone_cord.insert(base_tomb, &deleted_text);
        self.live_cord.delete(range.clone());

        let (mut prefix, rest) = self.split_spans_at_live_byte(range.start);
        let (middle, suffix) =
            split_tree_at_live_byte_with_bias(&rest, range.end - range.start, SeekBias::Left);

        let mut targets = Vec::new();
        let mut tomb_cursor = base_tomb;
        for mut span in middle.iter().cloned() {
            if !span.is_visible {
                prefix.push(span);
                continue;
            }
            let s_len = span.byte_len as usize;
            if span.tomb_offset.is_none() {
                span.tomb_offset = Some(tomb_cursor);
            }
            tomb_cursor += s_len;
            add_unique_stamp(&mut span.deleted_by, del_stamp);
            span.is_visible = span.compute_visibility(&self.undo_tree);
            targets.push(OriginByteRange {
                origin: span.origin,
                offset_start: span.origin_offset,
                offset_end: span.origin_offset + span.byte_len,
            });
            prefix.push(span);
        }
        prefix.append(suffix);
        self.span_tree = prefix;
        targets
    }

    fn integrate_delete_range(&mut self, del_stamp: LamportStamp, target: OriginByteRange) {
        if target.offset_start >= target.offset_end {
            return;
        }
        let Some(orig_rec) = self.lookup_origin(target.origin) else {
            return;
        };
        let pos_start = orig_rec.base_pos.with_sub_offset(target.offset_start);
        let pos_end = orig_rec
            .base_pos
            .with_sub_offset(target.offset_end.saturating_sub(1));

        let mut rebuilt = SumTree::new();
        let mut live_cursor = 0usize;
        let snapshot_tree = self.span_tree.clone();

        for span in snapshot_tree.iter() {
            if span.origin != target.origin
                || span.end_pos_inclusive() < pos_start
                || span.start_pos > pos_end
            {
                if span.is_visible {
                    live_cursor += span.byte_len as usize;
                }
                rebuilt.push(span.clone());
                continue;
            }
            self.apply_delete_to_overlapping_span(
                span,
                del_stamp,
                target,
                &mut live_cursor,
                &mut rebuilt,
            );
        }
        self.span_tree = rebuilt;
    }

    fn apply_delete_to_overlapping_span(
        &mut self,
        span: &CausalSpan,
        del_stamp: LamportStamp,
        target: OriginByteRange,
        live_cursor: &mut usize,
        rebuilt: &mut SumTree<CausalSpan>,
    ) {
        let span_end_off = span.origin_offset + span.byte_len;
        let ov_start = target.offset_start.max(span.origin_offset);
        let ov_end = target.offset_end.min(span_end_off);

        let mut rem = span.clone();
        if ov_start > rem.origin_offset {
            let rel = ov_start - rem.origin_offset;
            let (head, tail) = rem.split_at_rel(rel);
            if head.is_visible {
                *live_cursor += head.byte_len as usize;
            }
            rebuilt.push(head);
            rem = tail;
        }

        let mid_len = ov_end - ov_start;
        let (mut mid, maybe_tail) = if mid_len < rem.byte_len {
            let (m, t) = rem.split_at_rel(mid_len);
            (m, Some(t))
        } else {
            (rem, None)
        };

        add_unique_stamp(&mut mid.deleted_by, del_stamp);
        let next_vis = mid.compute_visibility(&self.undo_tree);
        self.transition_span_visibility(&mut mid, next_vis, live_cursor);
        rebuilt.push(mid);

        if let Some(tail) = maybe_tail {
            if tail.is_visible {
                *live_cursor += tail.byte_len as usize;
            }
            rebuilt.push(tail);
        }
    }

    fn refresh_visibility_for_edit(&mut self, target_edit: LamportStamp) {
        let mut rebuilt = SumTree::new();
        let mut live_cursor = 0usize;
        let snapshot_tree = self.span_tree.clone();

        for mut span in snapshot_tree.iter().cloned() {
            let touches = span.origin == target_edit || span.deleted_by.contains(&target_edit);
            if touches {
                let next_vis = span.compute_visibility(&self.undo_tree);
                self.transition_span_visibility(&mut span, next_vis, &mut live_cursor);
            } else if span.is_visible {
                live_cursor += span.byte_len as usize;
            }
            rebuilt.push(span);
        }
        self.span_tree = rebuilt;
    }

    fn transition_span_visibility(
        &mut self,
        span: &mut CausalSpan,
        next_vis: bool,
        live_cursor: &mut usize,
    ) {
        let len = span.byte_len as usize;
        if span.is_visible && !next_vis {
            if span.tomb_offset.is_none() {
                let slice = self
                    .live_cord
                    .slice_to_string(*live_cursor..*live_cursor + len);
                let t_off = self.tombstone_cord.len_bytes();
                self.tombstone_cord.insert(t_off, &slice);
                span.tomb_offset = Some(t_off);
            }
            self.live_cord.delete(*live_cursor..*live_cursor + len);
            span.is_visible = false;
        } else if !span.is_visible && next_vis {
            if let Some(t_off) = span.tomb_offset {
                let restored = self.tombstone_cord.slice_to_string(t_off..t_off + len);
                self.live_cord.insert(*live_cursor, &restored);
                *live_cursor += len;
                span.is_visible = true;
            }
        } else if span.is_visible {
            *live_cursor += len;
        }
    }

    fn split_spans_at_live_byte(
        &self,
        live_byte: usize,
    ) -> (SumTree<CausalSpan>, SumTree<CausalSpan>) {
        split_tree_at_live_byte(&self.span_tree, live_byte)
    }

    fn insert_origin_record(&mut self, rec: OriginRecord) {
        if self.origin_index.is_empty() || rec.origin > self.origin_index.summary().max_origin {
            self.origin_index.push(rec);
            return;
        }
        let (mut left, mid, right, _) = self
            .origin_index
            .split_at(&OriginDim(rec.origin), SeekBias::Left);
        match mid {
            Some(existing) if existing.origin == rec.origin => {
                left.push(existing);
            }
            Some(existing) => {
                left.push(rec);
                left.push(existing);
            }
            None => left.push(rec),
        }
        left.append(right);
        self.origin_index = left;
    }

    fn lookup_origin(&self, origin: LamportStamp) -> Option<&OriginRecord> {
        let res = self.origin_index.seek(&OriginDim(origin), SeekBias::Left);
        res.item.filter(|rec| rec.origin == origin)
    }
}

fn split_tree_at_live_byte(
    tree: &SumTree<CausalSpan>,
    live_byte: usize,
) -> (SumTree<CausalSpan>, SumTree<CausalSpan>) {
    split_tree_at_live_byte_with_bias(tree, live_byte, SeekBias::Right)
}

fn split_tree_at_live_byte_with_bias(
    tree: &SumTree<CausalSpan>,
    live_byte: usize,
    bias: SeekBias,
) -> (SumTree<CausalSpan>, SumTree<CausalSpan>) {
    if live_byte == 0 {
        return (SumTree::new(), tree.clone());
    }
    let total_live = tree.summary().live_bytes;
    if live_byte > total_live || (bias == SeekBias::Right && live_byte == total_live) {
        return (tree.clone(), SumTree::new());
    }
    let (mut left, mid, mut right, left_sum) = tree.split_at(&LiveByteDim(live_byte), bias);
    if let Some(span) = mid {
        let rel = (live_byte.saturating_sub(left_sum.live_bytes)) as u32;
        if rel == 0 {
            let mut head = SumTree::from_item(span);
            head.append(right);
            right = head;
        } else if rel >= span.byte_len {
            left.push(span);
        } else {
            let (sl, sr) = span.split_at_rel(rel);
            left.push(sl);
            let mut head = SumTree::from_item(sr);
            head.append(right);
            right = head;
        }
    }
    (left, right)
}

fn splice_inserted_span(
    left_tree: &mut SumTree<CausalSpan>,
    mid: Option<CausalSpan>,
    new_span: CausalSpan,
    base_pos: &PositionId,
    mut live_insert_at: usize,
) -> usize {
    let Some(existing) = mid else {
        left_tree.push(new_span);
        return live_insert_at;
    };
    if *base_pos < existing.start_pos {
        left_tree.push(new_span);
        left_tree.push(existing);
    } else if *base_pos > existing.end_pos_inclusive() {
        if existing.is_visible {
            live_insert_at += existing.byte_len as usize;
        }
        left_tree.push(existing);
        left_tree.push(new_span);
    } else {
        let last_d = existing.start_pos.depth().saturating_sub(1);
        let split_sub = existing.start_pos.level_tuple(last_d).2;
        let base_sub_at_d = base_pos.level_tuple(last_d).2;
        let left_len = base_sub_at_d.saturating_sub(split_sub) + 1;
        let (ex_l, ex_r) = existing.split_at_rel(left_len);
        if ex_l.is_visible {
            live_insert_at += ex_l.byte_len as usize;
        }
        left_tree.push(ex_l);
        left_tree.push(new_span);
        left_tree.push(ex_r);
    }
    live_insert_at
}

fn add_unique_stamp(list: &mut Vec<LamportStamp>, stamp: LamportStamp) {
    if let Err(pos) = list.binary_search(&stamp) {
        list.insert(pos, stamp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn causal_pin_size_and_lazy_resolution_with_bias() {
        assert!(std::mem::size_of::<CausalPin>() <= 24);

        let mut buf = CausalBuffer::new(42, 1, "hello world");
        let pin_left = buf.pin_at(5, false);
        let pin_right = buf.pin_at(5, true);
        assert_eq!(buf.resolve_pin(&pin_left), 5);
        assert_eq!(buf.resolve_pin(&pin_right), 5);

        buf.insert(5, ", brave");
        assert_eq!(buf.text(), "hello, brave world");
        assert_eq!(buf.resolve_pin(&pin_left), 5);
        assert_eq!(buf.resolve_pin(&pin_right), 12);

        // Deleting across pin collapses cleanly to surviving deletion boundary.
        buf.delete(3..14);
        assert_eq!(buf.text(), "helorld");
        assert_eq!(buf.resolve_pin(&pin_left), 3);
        assert_eq!(buf.resolve_pin(&pin_right), 3);
    }

    #[test]
    fn biased_radix_10k_forward_and_2k_consecutive_backspaces_stay_depth_le_2() {
        let mut buf = CausalBuffer::new(1, 1, "");

        // 1. 10,000 sequential forward keystrokes!
        for _ in 0..10_000 {
            let eof = buf.cord().len_bytes();
            buf.insert(eof, "a");
        }
        assert_eq!(buf.cord().len_bytes(), 10_000);
        assert!(
            buf.max_position_depth() <= 2,
            "10k forward inserts exceeded depth 2: {}",
            buf.max_position_depth()
        );

        // 2. 2,000 consecutive backspace-and-retype cycles at the exact same tombstone boundary!
        for _ in 0..2_000 {
            let cur = buf.cord().len_bytes();
            buf.delete(cur - 1..cur);
            buf.insert(cur - 1, "b");
        }
        assert!(
            buf.max_position_depth() <= 2,
            "2k consecutive backspace-retype cycles exceeded depth 2: {}",
            buf.max_position_depth()
        );

        // 3. 2,000 consecutive pure backspaces followed by 2,000 consecutive backward prepends!
        for _ in 0..2_000 {
            let cur = buf.cord().len_bytes();
            buf.delete(cur - 1..cur);
        }
        assert_eq!(buf.cord().len_bytes(), 8_000);
        for _ in 0..2_000 {
            buf.insert(0, "z");
        }
        assert_eq!(buf.cord().len_bytes(), 10_000);
        assert!(
            buf.max_position_depth() <= 2,
            "2k backward prepends exceeded depth 2: {}",
            buf.max_position_depth()
        );
    }

    #[test]
    fn two_replicas_concurrent_out_of_order_inserts_deletes_and_undo_converge() {
        let mut rep_a = CausalBuffer::new(7, 1, "fn core() { base }");
        let mut rep_b = CausalBuffer::new(7, 2, "fn core() { base }");

        // Concurrent edits on A and B.
        rep_a.insert(12, "alpha + ");
        rep_a.delete(20..24); // deletes "base" on A -> "fn core() { alpha +  }"
        rep_a.insert(20, "x1");

        rep_b.insert(12, "beta * ");
        rep_b.insert(23, " + y2");
        rep_b.delete(0..3); // deletes "fn " on B

        let mut ops_a = rep_a.drain_outbound_ops();
        let mut ops_b = rep_b.drain_outbound_ops();

        // Deliver ops in deliberately scrambled out-of-order reverse order to test VersionVector queue!
        ops_a.reverse();
        ops_b.reverse();

        for op in ops_b {
            rep_a.apply_remote_op(op);
        }
        for op in ops_a {
            rep_b.apply_remote_op(op);
        }

        assert_eq!(rep_a.text(), rep_b.text());

        // Test commutative idempotent concurrent undo + branch() + redo()!
        let snapshot_before_undo = rep_a.branch();
        assert!(rep_a.undo());
        assert!(rep_b.undo());

        let undo_from_a = rep_a.drain_outbound_ops();
        let undo_from_b = rep_b.drain_outbound_ops();
        for op in undo_from_b {
            rep_a.apply_remote_op(op);
        }
        for op in undo_from_a {
            rep_b.apply_remote_op(op);
        }
        assert_eq!(rep_a.text(), rep_b.text());

        // Redo on both A and B and sync across replicas; verify snapshot branch remained isolated.
        assert!(rep_a.redo());
        assert!(rep_b.redo());
        for op in rep_a.drain_outbound_ops() {
            rep_b.apply_remote_op(op);
        }
        for op in rep_b.drain_outbound_ops() {
            rep_a.apply_remote_op(op);
        }
        assert_eq!(rep_a.text(), rep_b.text());
        assert_eq!(rep_a.text(), snapshot_before_undo.text());
    }

    #[test]
    fn delete_skips_trailing_and_interleaved_tombstones_preserving_tomb_offsets() {
        let mut buf = CausalBuffer::new(9, 1, "abcdef");
        // Create an interior tombstone ("cd") and a trailing tombstone ("f").
        buf.delete(2..4);
        buf.delete(3..4);
        assert_eq!(buf.text(), "abe");
        let _ = buf.drain_outbound_ops();

        // Delete across the interior tombstone ("b" and "e", straddling tombstoned "cd")
        // while trailing tombstone "f" sits right after live EOF.
        buf.delete(1..3);
        assert_eq!(buf.text(), "a");

        // Outbound delete targets must cover only the 2 newly deleted live bytes ("b" and "e"),
        // never re-targeting already-tombstoned "cd" or "f".
        let ops = buf.drain_outbound_ops();
        assert_eq!(ops.len(), 1);
        match &ops[0] {
            CrdtOp::Delete { targets, .. } => {
                let targeted_bytes: u32 =
                    targets.iter().map(|t| t.offset_end - t.offset_start).sum();
                assert_eq!(targeted_bytes, 2);
            }
            other => panic!("expected Delete op, got {other:?}"),
        }

        // Undo must restore "be" cleanly without tomb_offset corruption.
        assert!(buf.undo());
        assert_eq!(buf.text(), "abe");
    }
}
