//! 1-RTT Invertible Bloom Lookup Table (`IbltSketch`) and streaming Rateless IBLT (`RibltEncoder` / `RibltDecoder`).

use interlinked_crypto::siphash24;

use crate::ObjectId;

/// Number of independent SipHash-2-4 projections per `IbltSketch` entry.
pub const IBLT_K: usize = 3;

const CHECKSUM_K0: u64 = 0x4452_4f4e_474f_434b;
const CHECKSUM_K1: u64 = 0x4942_4c54_4841_5348;

const PROJ_SEEDS: [(u64, u64); IBLT_K] = [
    (0x736f_6d65_7073_6575, 0x646f_7261_6e64_6f6d),
    (0x6c79_6765_6e65_7261, 0x7465_6462_7974_6573),
    (0x1f83_d9ab_fb41_bd6b, 0x5be0_cd19_137e_2179),
];

const RIBLT_K0: u64 = 0x5249_424c_545f_5345;
const RIBLT_K1: u64 = 0x5155_454e_4345_5f31;

/// Linear-algebraic XOR/multiplicity accumulator cell for set reconciliation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct IbltCell {
    /// Signed multiplicity (`+1` for local insertions, `-1` for remote subtractions).
    pub count: i32,
    /// Bitwise XOR sum of 256-bit [`ObjectId`] keys mapped to this cell.
    pub key_sum: [u8; 32],
    /// Bitwise XOR sum of 64-bit SipHash-2-4 key checksums mapped to this cell.
    pub hash_sum: u64,
}

impl IbltCell {
    /// Returns `true` when the cell holds zero residual mass and zero XOR accumulators.
    #[inline]
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.count == 0 && self.key_sum == [0u8; 32] && self.hash_sum == 0
    }

    /// Returns `true` when the cell holds a single uncollided positive or negative key.
    #[inline]
    #[must_use]
    pub fn is_pure(&self) -> bool {
        (self.count == 1 || self.count == -1)
            && key_checksum(&ObjectId(self.key_sum)) == self.hash_sum
    }

    #[inline]
    fn apply(&mut self, id: &ObjectId, delta: i32) {
        self.count = self.count.wrapping_add(delta);
        xor_in_place(&mut self.key_sum, &id.0);
        self.hash_sum ^= key_checksum(id);
    }

    #[inline]
    fn subtract(&self, other: &Self) -> Self {
        let mut key_sum = self.key_sum;
        xor_in_place(&mut key_sum, &other.key_sum);
        Self {
            count: self.count.wrapping_sub(other.count),
            key_sum,
            hash_sum: self.hash_sum ^ other.hash_sum,
        }
    }
}

#[inline]
fn xor_in_place(dst: &mut [u8; 32], src: &[u8; 32]) {
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= s;
    }
}

#[inline]
fn key_checksum(id: &ObjectId) -> u64 {
    // Force bit 0 high so an empty cell with hash_sum == 0 never collides with an all-zero key.
    siphash24(CHECKSUM_K0, CHECKSUM_K1, &id.0) | 1
}

/// Computes `K = 3` pairwise-distinct cell indices in `0..num_cells` (`num_cells >= 3`).
#[inline]
fn cell_indices(id: &ObjectId, num_cells: usize) -> [usize; IBLT_K] {
    let idx0 = (siphash24(PROJ_SEEDS[0].0, PROJ_SEEDS[0].1, &id.0) as usize) % num_cells;

    let mut idx1 = (siphash24(PROJ_SEEDS[1].0, PROJ_SEEDS[1].1, &id.0) as usize) % num_cells;
    if idx1 == idx0 {
        idx1 = (idx1 + 1) % num_cells;
    }

    let mut idx2 = (siphash24(PROJ_SEEDS[2].0, PROJ_SEEDS[2].1, &id.0) as usize) % num_cells;
    while idx2 == idx0 || idx2 == idx1 {
        idx2 = (idx2 + 1) % num_cells;
    }

    [idx0, idx1, idx2]
}

/// Symmetric difference recovered by peeling an [`IbltSketch`] or streaming RIBLT session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IbltDiff {
    /// Object IDs present locally but absent on the remote peer (`Local \ Remote`).
    pub local_only: Vec<ObjectId>,
    /// Object IDs present on the remote peer but absent locally (`Remote \ Local`).
    pub remote_only: Vec<ObjectId>,
    /// `true` iff every cell zeroed out cleanly and 100% of the symmetric difference peeled.
    pub complete: bool,
}

/// Fixed-size 1-RTT Invertible Bloom Lookup Table over [`ObjectId`] sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IbltSketch {
    cells: Vec<IbltCell>,
}

impl IbltSketch {
    /// Allocates an empty sketch with at least [`IBLT_K`] (`3`) cells.
    #[must_use]
    pub fn new(cells: usize) -> Self {
        let count = cells.max(IBLT_K);
        Self {
            cells: vec![IbltCell::default(); count],
        }
    }

    /// Number of cells in this sketch.
    #[inline]
    #[must_use]
    pub fn cell_count(&self) -> usize {
        self.cells.len()
    }

    /// Underlying slice of [`IbltCell`] accumulators.
    #[inline]
    #[must_use]
    pub fn cells(&self) -> &[IbltCell] {
        &self.cells
    }

    /// Inserts `id` into all `K = 3` SipHash-2-4 projected cells.
    pub fn insert(&mut self, id: &ObjectId) {
        let indices = cell_indices(id, self.cells.len());
        for idx in indices {
            self.cells[idx].apply(id, 1);
        }
    }

    /// Removes `id` from all `K = 3` SipHash-2-4 projected cells.
    pub fn remove(&mut self, id: &ObjectId) {
        let indices = cell_indices(id, self.cells.len());
        for idx in indices {
            self.cells[idx].apply(id, -1);
        }
    }

    /// Subtracts `remote` from `self` and iteratively peels pure cells to recover `(Local \ Remote)`
    /// and `(Remote \ Local)` in 1 RTT.
    #[must_use]
    pub fn reconcile(&self, remote: &Self) -> IbltDiff {
        if self.cells.len() != remote.cells.len() {
            return IbltDiff {
                local_only: Vec::new(),
                remote_only: Vec::new(),
                complete: false,
            };
        }

        let mut diff: Vec<IbltCell> = self
            .cells
            .iter()
            .zip(remote.cells.iter())
            .map(|(a, b)| a.subtract(b))
            .collect();

        peel_fixed_table(&mut diff)
    }
}

fn peel_fixed_table(diff: &mut [IbltCell]) -> IbltDiff {
    let m = diff.len();
    let mut queue: Vec<usize> = (0..m).filter(|&i| diff[i].is_pure()).collect();
    let mut local_only = Vec::new();
    let mut remote_only = Vec::new();

    while let Some(idx) = queue.pop() {
        if !diff[idx].is_pure() {
            continue;
        }
        let sign = diff[idx].count;
        let id = ObjectId(diff[idx].key_sum);
        if sign > 0 {
            local_only.push(id);
        } else {
            remote_only.push(id);
        }

        for peer_idx in cell_indices(&id, m) {
            diff[peer_idx].apply(&id, -sign);
            if diff[peer_idx].is_pure() {
                queue.push(peer_idx);
            }
        }
    }

    local_only.sort_unstable();
    local_only.dedup();
    remote_only.sort_unstable();
    remote_only.dedup();
    let complete = diff.iter().all(IbltCell::is_zero);

    IbltDiff {
        local_only,
        remote_only,
        complete,
    }
}

// ============================================================================================== //
// Streaming Rateless IBLT (RIBLT) Coded-Symbol Encoder & Peeler
// ============================================================================================== //

/// Single streamed coded symbol emitted by [`RibltEncoder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RibltCodedSymbol {
    /// Monotonic 0-based coded symbol sequence index (`seq == 0` covers 100% of the set).
    pub seq: u64,
    /// Homomorphic accumulator cell for this coded window.
    pub cell: IbltCell,
}

/// Deterministic degree-decaying mapping predicate for Rateless IBLT coded symbol `seq`.
///
/// `seq == 0` includes every item (`p = 1.0`), serving as a universal homomorphic completeness
/// anchor; higher `seq` decay harmonic density `p(seq) = 1 / (1 + seq / 2)` so arbitrarily large
/// symmetric differences peel smoothly without pre-negotiating table size.
#[inline]
fn maps_to_riblt_symbol(id: &ObjectId, seq: u64) -> bool {
    if seq == 0 {
        return true;
    }
    let denom = 1u64.saturating_add(seq / 2);
    if denom <= 1 {
        return true;
    }
    let h = siphash24(RIBLT_K0 ^ seq.rotate_left(17), RIBLT_K1 ^ seq, &id.0);
    h.is_multiple_of(denom)
}

/// Streaming Rateless IBLT coded-symbol generator over a local [`ObjectId`] set.
#[derive(Debug, Clone)]
pub struct RibltEncoder {
    items: Vec<ObjectId>,
    next_seq: u64,
}

impl RibltEncoder {
    /// Initializes a rateless encoder over `items` (deduplicated internally).
    #[must_use]
    pub fn new(items: &[ObjectId]) -> Self {
        let mut sorted = items.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        Self {
            items: sorted,
            next_seq: 0,
        }
    }

    /// Emits the next coded symbol in the infinite rateless stream.
    pub fn emit_coded_symbol(&mut self) -> RibltCodedSymbol {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let mut cell = IbltCell::default();
        for id in &self.items {
            if maps_to_riblt_symbol(id, seq) {
                cell.apply(id, 1);
            }
        }
        RibltCodedSymbol { seq, cell }
    }
}

/// Streaming Rateless IBLT decoder & incremental peeler.
#[derive(Debug, Clone)]
pub struct RibltDecoder {
    local_items: Vec<ObjectId>,
    coded_diffs: Vec<(u64, IbltCell)>,
    discovered: Vec<(ObjectId, i32)>,
    has_zero_anchor: bool,
}

impl RibltDecoder {
    /// Initializes a rateless decoder holding the receiver's `local_items`.
    #[must_use]
    pub fn new(local_items: &[ObjectId]) -> Self {
        let mut sorted = local_items.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        Self {
            local_items: sorted,
            coded_diffs: Vec::new(),
            discovered: Vec::new(),
            has_zero_anchor: false,
        }
    }

    /// Ingests one remote coded symbol, subtracts local mass and already-peeled items,
    /// and cascades newly exposed pure cells across all received windows.
    pub fn ingest_remote_symbol(&mut self, remote: RibltCodedSymbol) {
        if remote.seq == 0 {
            self.has_zero_anchor = true;
        }

        let mut local_cell = IbltCell::default();
        for id in &self.local_items {
            if maps_to_riblt_symbol(id, remote.seq) {
                local_cell.apply(id, 1);
            }
        }
        let mut diff_cell = local_cell.subtract(&remote.cell);

        for &(ref id, sign) in &self.discovered {
            if maps_to_riblt_symbol(id, remote.seq) {
                diff_cell.apply(id, -sign);
            }
        }

        let new_idx = self.coded_diffs.len();
        self.coded_diffs.push((remote.seq, diff_cell));
        if self.coded_diffs[new_idx].1.is_pure() {
            self.cascade_peel(new_idx);
        }
    }

    fn cascade_peel(&mut self, start_idx: usize) {
        let mut queue = vec![start_idx];
        while let Some(idx) = queue.pop() {
            if !self.coded_diffs[idx].1.is_pure() {
                continue;
            }
            let sign = self.coded_diffs[idx].1.count;
            let id = ObjectId(self.coded_diffs[idx].1.key_sum);
            if self.discovered.iter().any(|(existing, _)| *existing == id) {
                continue;
            }
            self.discovered.push((id, sign));

            for (slot, (seq, cell)) in self.coded_diffs.iter_mut().enumerate() {
                if maps_to_riblt_symbol(&id, *seq) {
                    cell.apply(&id, -sign);
                    if cell.is_pure() {
                        queue.push(slot);
                    }
                }
            }
        }
    }

    /// Returns `true` once the universal `seq == 0` anchor and all received coded windows have
    /// peeled completely to zero.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.has_zero_anchor && self.coded_diffs.iter().all(|(_, c)| c.is_zero())
    }

    /// Finalizes the currently recovered symmetric difference into an [`IbltDiff`].
    #[must_use]
    pub fn snapshot_diff(&self) -> IbltDiff {
        let mut local_only = Vec::new();
        let mut remote_only = Vec::new();
        for &(id, sign) in &self.discovered {
            if sign > 0 {
                local_only.push(id);
            } else {
                remote_only.push(id);
            }
        }
        local_only.sort_unstable();
        remote_only.sort_unstable();
        IbltDiff {
            local_only,
            remote_only,
            complete: self.is_complete(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_id(tag: &str, idx: u32) -> ObjectId {
        ObjectId::from_bytes(format!("{tag}-{idx}").as_bytes())
    }

    #[test]
    fn iblt_1rtt_peels_symmetric_difference_completely() {
        let mut local = IbltSketch::new(256);
        let mut remote = IbltSketch::new(256);

        for i in 0..500 {
            let shared = make_id("shared", i);
            local.insert(&shared);
            remote.insert(&shared);
        }

        let expected_local: Vec<ObjectId> = (0..25).map(|i| make_id("local", i)).collect();
        let expected_remote: Vec<ObjectId> = (0..30).map(|i| make_id("remote", i)).collect();
        for id in &expected_local {
            local.insert(id);
        }
        for id in &expected_remote {
            remote.insert(id);
        }

        let mut sorted_local = expected_local;
        sorted_local.sort_unstable();
        let mut sorted_remote = expected_remote;
        sorted_remote.sort_unstable();

        let diff = local.reconcile(&remote);
        assert!(diff.complete);
        assert_eq!(diff.local_only, sorted_local);
        assert_eq!(diff.remote_only, sorted_remote);
    }

    #[test]
    fn iblt_reports_incomplete_when_saturated_or_mismatched() {
        let mut tiny_a = IbltSketch::new(4);
        let tiny_b = IbltSketch::new(4);
        for i in 0..40 {
            tiny_a.insert(&make_id("overflow", i));
        }
        let saturated = tiny_a.reconcile(&tiny_b);
        assert!(!saturated.complete);

        let mismatch = IbltSketch::new(8).reconcile(&IbltSketch::new(16));
        assert!(!mismatch.complete);
    }

    #[test]
    fn streaming_riblt_converges_to_100_percent_across_large_divergence() {
        let shared: Vec<ObjectId> = (0..300).map(|i| make_id("common", i)).collect();
        let mut only_a: Vec<ObjectId> = (0..45).map(|i| make_id("peer-a", i)).collect();
        let mut only_b: Vec<ObjectId> = (0..50).map(|i| make_id("peer-b", i)).collect();

        let mut set_a = shared.clone();
        set_a.extend_from_slice(&only_a);
        let mut set_b = shared;
        set_b.extend_from_slice(&only_b);

        // Identical sets converge on symbol 0 immediately!
        let mut identical_enc = RibltEncoder::new(&set_a);
        let mut identical_dec = RibltDecoder::new(&set_a);
        identical_dec.ingest_remote_symbol(identical_enc.emit_coded_symbol());
        assert!(identical_dec.is_complete());

        // Divergent sets (95 symmetric difference items) peel to 100% completion via streaming!
        let mut encoder_b = RibltEncoder::new(&set_b);
        let mut decoder_a = RibltDecoder::new(&set_a);
        for _ in 0..600 {
            decoder_a.ingest_remote_symbol(encoder_b.emit_coded_symbol());
            if decoder_a.is_complete() {
                break;
            }
        }

        let recovered = decoder_a.snapshot_diff();
        only_a.sort_unstable();
        only_b.sort_unstable();
        assert!(
            recovered.complete,
            "RIBLT failed to converge within stream budget"
        );
        assert_eq!(recovered.local_only, only_a);
        assert_eq!(recovered.remote_only, only_b);
    }
}
