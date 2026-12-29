//! Two-phase set reconciliation (`GossipSketchTracker`):
//! 1. Order-independent 64-bit homomorphic XOR `checkpoints_fp` / `ops_fp` heartbeat check (`0`
//!    idle sketch bandwidth when sets match).
//! 2. Per-link salted `256`-ID `siphash24` paged short-ID sketch diffing paired with
//!    `drongo_cas::IbltSketch` 1-RTT Invertible Bloom Lookup Table reconciliation.

use std::collections::BTreeSet;

use drongo_cas::{IbltDiff, IbltSketch, ObjectId};
use interlinked_crypto::{blake3_hash, siphash24};

use crate::MeshError;

/// Maximum 64-bit `siphash24` short IDs packed into one [`PagedSketch`] frame (`256`).
pub const SKETCH_PAGE_IDS: usize = 256;

/// Default eager gossip push fanout (`3` peers; remaining lazy peers reconcile via sketches).
pub const EAGER_GOSSIP_FANOUT: usize = 3;

const FP_CHECKPOINTS_K0: u64 = 0x4452_4f4e_474f_4350; // "DRONGOCP"
const FP_CHECKPOINTS_K1: u64 = 0x9e37_79b9_7f4a_7c15;
const FP_OPS_K0: u64 = 0x4452_4f4e_474f_4f50; // "DRONGOOP"
const FP_OPS_K1: u64 = 0xbf58_476d_1ce4_e5b9;

/// Compact 24-byte homomorphic heartbeat summary exchanged over `ChannelTag::SketchSync`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GossipHeartbeat {
    pub checkpoints_fp: u64,
    pub ops_fp: u64,
    pub checkpoint_count: u32,
    pub op_count: u32,
}

impl GossipHeartbeat {
    /// Serializes this heartbeat into 24 canonical little-endian bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[0..8].copy_from_slice(&self.checkpoints_fp.to_le_bytes());
        out[8..16].copy_from_slice(&self.ops_fp.to_le_bytes());
        out[16..20].copy_from_slice(&self.checkpoint_count.to_le_bytes());
        out[20..24].copy_from_slice(&self.op_count.to_le_bytes());
        out
    }

    /// Decodes a 24-byte heartbeat slice.
    pub fn decode(bytes: &[u8]) -> Result<Self, MeshError> {
        if bytes.len() != 24 {
            return Err(MeshError::MalformedFrame(
                "GossipHeartbeat must be 24 bytes",
            ));
        }
        let mut c_fp = [0u8; 8];
        c_fp.copy_from_slice(&bytes[0..8]);
        let mut o_fp = [0u8; 8];
        o_fp.copy_from_slice(&bytes[8..16]);
        let mut c_cnt = [0u8; 4];
        c_cnt.copy_from_slice(&bytes[16..20]);
        let mut o_cnt = [0u8; 4];
        o_cnt.copy_from_slice(&bytes[20..24]);
        Ok(Self {
            checkpoints_fp: u64::from_le_bytes(c_fp),
            ops_fp: u64::from_le_bytes(o_fp),
            checkpoint_count: u32::from_le_bytes(c_cnt),
            op_count: u32::from_le_bytes(o_cnt),
        })
    }
}

/// 256-ID paged salted `siphash24` short-ID sketch over either checkpoints (`is_ops == false`)
/// or live timeline/shadow ops (`is_ops == true`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PagedSketch {
    pub is_ops: bool,
    pub page_idx: u32,
    pub total_pages: u32,
    pub salt_nonce: u64,
    pub short_ids: Vec<u64>,
}

impl PagedSketch {
    /// Serializes this paged sketch for `ChannelTag::SketchSync`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let count = self.short_ids.len().min(SKETCH_PAGE_IDS);
        let mut out = Vec::with_capacity(21 + count * 8);
        out.push(u8::from(self.is_ops));
        out.extend_from_slice(&self.page_idx.to_le_bytes());
        out.extend_from_slice(&self.total_pages.to_le_bytes());
        out.extend_from_slice(&self.salt_nonce.to_le_bytes());
        out.extend_from_slice(&(count as u32).to_le_bytes());
        for &sid in self.short_ids.iter().take(count) {
            out.extend_from_slice(&sid.to_le_bytes());
        }
        out
    }

    /// Decodes a binary [`PagedSketch`], rejecting pages exceeding [`SKETCH_PAGE_IDS`] (`256`).
    pub fn decode(bytes: &[u8]) -> Result<Self, MeshError> {
        if bytes.len() < 21 {
            return Err(MeshError::MalformedFrame("truncated PagedSketch"));
        }
        let is_ops = match bytes[0] {
            0 => false,
            1 => true,
            _ => return Err(MeshError::MalformedFrame("invalid PagedSketch kind")),
        };
        let page_idx = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        let total_pages = u32::from_le_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);
        let mut nonce_b = [0u8; 8];
        nonce_b.copy_from_slice(&bytes[9..17]);
        let salt_nonce = u64::from_le_bytes(nonce_b);
        let count = u32::from_le_bytes([bytes[17], bytes[18], bytes[19], bytes[20]]) as usize;
        if count > SKETCH_PAGE_IDS || bytes.len() != 21 + count * 8 {
            return Err(MeshError::MalformedFrame(
                "invalid PagedSketch short_ids length",
            ));
        }

        let mut short_ids = Vec::with_capacity(count);
        for chunk in bytes[21..].as_chunks::<8>().0 {
            short_ids.push(u64::from_le_bytes(*chunk));
        }
        Ok(Self {
            is_ops,
            page_idx,
            total_pages,
            salt_nonce,
            short_ids,
        })
    }
}

/// Derives symmetric per-link SipHash-2-4 keys `(k0, k1)` from the unordered pair
/// `{peer_a, peer_b}` and `salt_nonce` so both link endpoints compute identical short IDs while
/// preventing cross-link collision precomputation.
#[must_use]
pub fn derive_link_siphash_keys(
    peer_a: &[u8; 32],
    peer_b: &[u8; 32],
    salt_nonce: u64,
) -> (u64, u64) {
    let (lo, hi) = if peer_a <= peer_b {
        (peer_a, peer_b)
    } else {
        (peer_b, peer_a)
    };
    let mut preimage = [0u8; 96];
    preimage[0..24].copy_from_slice(b"drongo.mesh.link_sip.v01");
    preimage[24..56].copy_from_slice(lo);
    preimage[56..88].copy_from_slice(hi);
    preimage[88..96].copy_from_slice(&salt_nonce.to_le_bytes());
    let digest = blake3_hash(&preimage);

    let mut b0 = [0u8; 8];
    let mut b1 = [0u8; 8];
    b0.copy_from_slice(&digest[0..8]);
    b1.copy_from_slice(&digest[8..16]);
    (u64::from_le_bytes(b0), u64::from_le_bytes(b1))
}

/// Computes the order-independent 64-bit XOR homomorphic fingerprint over `ids`.
#[must_use]
pub fn compute_homomorphic_fp(is_ops: bool, ids: impl IntoIterator<Item = ObjectId>) -> u64 {
    let (k0, k1) = if is_ops {
        (FP_OPS_K0, FP_OPS_K1)
    } else {
        (FP_CHECKPOINTS_K0, FP_CHECKPOINTS_K1)
    };
    let mut acc = 0u64;
    for id in ids {
        acc ^= siphash24(k0, k1, &id.0);
    }
    acc
}

/// Stateful node set-reconciliation tracker maintaining `O(1)` homomorphic XOR fingerprints,
/// 256-ID salted `siphash24` paged sketches, and `drongo_cas::IbltSketch` 1-RTT decoders.
#[derive(Debug, Clone)]
pub struct GossipSketchTracker {
    local_peer_id: [u8; 32],
    checkpoints: BTreeSet<ObjectId>,
    ops: BTreeSet<ObjectId>,
    checkpoints_fp: u64,
    ops_fp: u64,
    next_salt_nonce: u64,
}

impl GossipSketchTracker {
    /// Creates a new [`GossipSketchTracker`] for `local_peer_id`.
    #[must_use]
    pub const fn new(local_peer_id: [u8; 32]) -> Self {
        Self {
            local_peer_id,
            checkpoints: BTreeSet::new(),
            ops: BTreeSet::new(),
            checkpoints_fp: 0,
            ops_fp: 0,
            next_salt_nonce: 1,
        }
    }

    /// Inserts a checkpoint `ObjectId`, updating `checkpoints_fp` homomorphically in `O(1)`.
    pub fn insert_checkpoint(&mut self, id: ObjectId) -> bool {
        if self.checkpoints.insert(id) {
            self.checkpoints_fp ^= siphash24(FP_CHECKPOINTS_K0, FP_CHECKPOINTS_K1, &id.0);
            return true;
        }
        false
    }

    /// Removes a checkpoint `ObjectId`, updating `checkpoints_fp` homomorphically in `O(1)`.
    pub fn remove_checkpoint(&mut self, id: &ObjectId) -> bool {
        if self.checkpoints.remove(id) {
            self.checkpoints_fp ^= siphash24(FP_CHECKPOINTS_K0, FP_CHECKPOINTS_K1, &id.0);
            return true;
        }
        false
    }

    /// Inserts an uncommitted op/shadow `ObjectId`, updating `ops_fp` homomorphically in `O(1)`.
    pub fn insert_op(&mut self, id: ObjectId) -> bool {
        if self.ops.insert(id) {
            self.ops_fp ^= siphash24(FP_OPS_K0, FP_OPS_K1, &id.0);
            return true;
        }
        false
    }

    /// Removes an op/shadow `ObjectId`, updating `ops_fp` homomorphically in `O(1)`.
    pub fn remove_op(&mut self, id: &ObjectId) -> bool {
        if self.ops.remove(id) {
            self.ops_fp ^= siphash24(FP_OPS_K0, FP_OPS_K1, &id.0);
            return true;
        }
        false
    }

    /// Returns the instantaneous 24-byte homomorphic [`GossipHeartbeat`].
    #[must_use]
    pub fn heartbeat(&self) -> GossipHeartbeat {
        GossipHeartbeat {
            checkpoints_fp: self.checkpoints_fp,
            ops_fp: self.ops_fp,
            checkpoint_count: u32::try_from(self.checkpoints.len()).unwrap_or(u32::MAX),
            op_count: u32::try_from(self.ops.len()).unwrap_or(u32::MAX),
        }
    }

    /// Compares local state against `remote_hb`, returning `(checkpoints_need_sync, ops_need_sync)`.
    #[must_use]
    pub fn check_heartbeat(&self, remote_hb: &GossipHeartbeat) -> (bool, bool) {
        let local_hb = self.heartbeat();
        let cp_diff = local_hb.checkpoints_fp != remote_hb.checkpoints_fp
            || local_hb.checkpoint_count != remote_hb.checkpoint_count;
        let op_diff =
            local_hb.ops_fp != remote_hb.ops_fp || local_hb.op_count != remote_hb.op_count;
        (cp_diff, op_diff)
    }

    fn active_set(&self, is_ops: bool) -> &BTreeSet<ObjectId> {
        if is_ops { &self.ops } else { &self.checkpoints }
    }

    /// Emits the `page_idx`-th `256`-ID salted `siphash24` [`PagedSketch`] for `remote_peer_id`.
    #[must_use]
    pub fn build_paged_sketch(
        &mut self,
        remote_peer_id: &[u8; 32],
        is_ops: bool,
        page_idx: usize,
    ) -> PagedSketch {
        let salt_nonce = self.next_salt_nonce;
        self.next_salt_nonce = self.next_salt_nonce.wrapping_add(1);
        let (k0, k1) = derive_link_siphash_keys(&self.local_peer_id, remote_peer_id, salt_nonce);

        let set = self.active_set(is_ops);
        let total_pages = set.len().div_ceil(SKETCH_PAGE_IDS).max(1);
        let clamped_page = page_idx % total_pages;
        let start = clamped_page * SKETCH_PAGE_IDS;

        let short_ids: Vec<u64> = set
            .iter()
            .skip(start)
            .take(SKETCH_PAGE_IDS)
            .map(|id| siphash24(k0, k1, &id.0))
            .collect();

        PagedSketch {
            is_ops,
            page_idx: u32::try_from(clamped_page).unwrap_or(0),
            total_pages: u32::try_from(total_pages).unwrap_or(1),
            salt_nonce,
            short_ids,
        }
    }

    /// Computes which 64-bit short IDs in `incoming` are missing from the local `ObjectId` set.
    #[must_use]
    pub fn diff_incoming_sketch(
        &self,
        remote_peer_id: &[u8; 32],
        incoming: &PagedSketch,
    ) -> Vec<u64> {
        let (k0, k1) =
            derive_link_siphash_keys(&self.local_peer_id, remote_peer_id, incoming.salt_nonce);
        let known_short: BTreeSet<u64> = self
            .active_set(incoming.is_ops)
            .iter()
            .map(|id| siphash24(k0, k1, &id.0))
            .collect();

        incoming
            .short_ids
            .iter()
            .copied()
            .filter(|sid| !known_short.contains(sid))
            .collect()
    }

    /// Resolves a peer's requested missing `short_ids` back into full 32-byte [`ObjectId`]s.
    #[must_use]
    pub fn resolve_requested_short_ids(
        &self,
        remote_peer_id: &[u8; 32],
        is_ops: bool,
        salt_nonce: u64,
        requested_short_ids: &[u64],
    ) -> Vec<ObjectId> {
        let (k0, k1) = derive_link_siphash_keys(&self.local_peer_id, remote_peer_id, salt_nonce);
        let wanted: BTreeSet<u64> = requested_short_ids.iter().copied().collect();
        self.active_set(is_ops)
            .iter()
            .copied()
            .filter(|id| wanted.contains(&siphash24(k0, k1, &id.0)))
            .collect()
    }

    /// Builds a `drongo_cas::IbltSketch` with `cells` buckets over the active checkpoint or op set.
    #[must_use]
    pub fn build_iblt(&self, is_ops: bool, cells: usize) -> IbltSketch {
        let mut sketch = IbltSketch::new(cells);
        for id in self.active_set(is_ops) {
            sketch.insert(id);
        }
        sketch
    }

    /// Reconciles the local checkpoint or op set against `remote_iblt` in 1 RTT using
    /// `drongo_cas::IbltSketch::reconcile`.
    #[must_use]
    pub fn reconcile_iblt(&self, is_ops: bool, remote_iblt: &IbltSketch, cells: usize) -> IbltDiff {
        let local_iblt = self.build_iblt(is_ops, cells);
        local_iblt.reconcile(remote_iblt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn homomorphic_fingerprint_and_256_id_paged_sketch_plus_iblt_reconciliation() {
        let peer_a_id = [0x11u8; 32];
        let peer_b_id = [0x22u8; 32];
        let mut node_a = GossipSketchTracker::new(peer_a_id);
        let mut node_b = GossipSketchTracker::new(peer_b_id);

        // Insert 300 shared ops (> 1 page of 256!) in forward order on A and reverse order on B
        let shared: Vec<ObjectId> = (0..300u32)
            .map(|i| ObjectId::from_bytes(&i.to_le_bytes()))
            .collect();
        for &id in &shared {
            assert!(node_a.insert_op(id));
        }
        for &id in shared.iter().rev() {
            assert!(node_b.insert_op(id));
        }

        // Converged peers have identical homomorphic XOR fingerprints -> (false, false) (0 idle sync!)
        let hb_a = GossipHeartbeat::decode(&node_a.heartbeat().encode()).unwrap();
        let hb_b = node_b.heartbeat();
        assert_eq!(hb_a, hb_b);
        assert_eq!(node_a.check_heartbeat(&hb_b), (false, false));

        // Add 3 ops unique to A and 2 ops unique to B
        let mut only_a: Vec<ObjectId> = (1_000..1_003u32)
            .map(|i| ObjectId::from_bytes(&i.to_le_bytes()))
            .collect();
        let mut only_b: Vec<ObjectId> = (2_000..2_002u32)
            .map(|i| ObjectId::from_bytes(&i.to_le_bytes()))
            .collect();
        for &id in &only_a {
            node_a.insert_op(id);
        }
        for &id in &only_b {
            node_b.insert_op(id);
        }
        only_a.sort();
        only_b.sort();
        assert_eq!(node_a.check_heartbeat(&node_b.heartbeat()), (false, true));

        // 1. Paged 256-ID SipHash-2-4 sketch reconciliation across pages 0 and 1 discovers all 3 of only_a!
        let mut discovered_by_b = Vec::new();
        for page in 0..2 {
            let sketch = node_a.build_paged_sketch(&peer_b_id, true, page);
            assert!(sketch.short_ids.len() <= SKETCH_PAGE_IDS);
            let decoded_sketch = PagedSketch::decode(&sketch.encode()).unwrap();
            let missing_short = node_b.diff_incoming_sketch(&peer_a_id, &decoded_sketch);
            let resolved = node_a.resolve_requested_short_ids(
                &peer_b_id,
                true,
                decoded_sketch.salt_nonce,
                &missing_short,
            );
            discovered_by_b.extend(resolved);
        }
        discovered_by_b.sort();
        assert_eq!(discovered_by_b, only_a);

        // 2. Paired 1-RTT IbltSketch reconciliation discovers BOTH local_only and remote_only!
        let remote_iblt = node_b.build_iblt(true, 64);
        let mut diff = node_a.reconcile_iblt(true, &remote_iblt, 64);
        assert!(diff.complete);
        diff.local_only.sort();
        diff.remote_only.sort();
        assert_eq!(diff.local_only, only_a);
        assert_eq!(diff.remote_only, only_b);

        // Removal also preserves homomorphic XOR parity
        for id in &only_a {
            assert!(node_a.remove_op(id));
        }
        assert_eq!(
            node_a.heartbeat().ops_fp,
            compute_homomorphic_fp(true, shared)
        );
    }
}
