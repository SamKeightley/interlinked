//! Compact Structure-of-Arrays (SoA) CSR commit DAG with 16-bit big-endian prefix fanout,
//! `O(N)` incremental monotonic tip prepending, DAG-shape stash helper detection, and
//! `O(log |hidden|)` visible-to-raw row projection.

/// Length of the 16-bit big-endian OID prefix fanout table (`2^16 + 1`).
pub const FANOUT_LEN: usize = 65_537;

/// Compact Structure-of-Arrays CSR commit topology (`<= 60 MiB` at 2M commits).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitTopology {
    /// Contiguous commit OIDs indexed by topological row (`0` = newest tip).
    pub oids: Vec<[u8; 20]>,
    /// CSR row offsets into `parents` of length `oids.len() + 1`.
    pub parent_offsets: Vec<u32>,
    /// Flattened CSR parent row indices.
    pub parents: Vec<u32>,
    /// Row indices sorted lexicographically by `(oids[row], row)`.
    pub sorted_rows: Vec<u32>,
    /// Cumulative 16-bit big-endian OID prefix bounds into `sorted_rows`.
    pub fanout: Box<[u32; FANOUT_LEN]>,
}

impl Default for CommitTopology {
    fn default() -> Self {
        Self::from_commits(&[], &[])
    }
}

impl CommitTopology {
    /// Builds a compact SoA CSR commit topology from parallel `oids` and `parents` slices.
    #[must_use]
    pub fn from_commits(oids: &[[u8; 20]], parents: &[Vec<u32>]) -> Self {
        let count = oids.len();
        let mut parent_offsets = Vec::with_capacity(count + 1);
        let total_edges: usize = parents.iter().take(count).map(Vec::len).sum();
        let mut flat_parents = Vec::with_capacity(total_edges);

        parent_offsets.push(0);
        for row_idx in 0..count {
            if let Some(row_parents) = parents.get(row_idx) {
                flat_parents.extend_from_slice(row_parents);
            }
            let off = u32::try_from(flat_parents.len()).unwrap_or(u32::MAX);
            parent_offsets.push(off);
        }

        let mut sorted_rows: Vec<u32> = (0..count)
            .map(|idx| u32::try_from(idx).unwrap_or(u32::MAX))
            .collect();
        sorted_rows.sort_unstable_by(|&a, &b| {
            let oid_a = &oids[a as usize];
            let oid_b = &oids[b as usize];
            oid_a.cmp(oid_b).then_with(|| a.cmp(&b))
        });

        let fanout = build_fanout(oids, &sorted_rows);
        Self {
            oids: oids.to_vec(),
            parent_offsets,
            parents: flat_parents,
            sorted_rows,
            fanout,
        }
    }

    /// Returns the total number of commits in the topology.
    #[inline]
    #[must_use]
    pub fn commit_count(&self) -> usize {
        self.oids.len()
    }

    /// Returns the 20-byte OID at `row`, if `row` is within bounds.
    #[inline]
    #[must_use]
    pub fn oid_at(&self, row: u32) -> Option<&[u8; 20]> {
        self.oids.get(row as usize)
    }

    /// Returns the CSR slice of parent row indices for `row` (`&[]` if out of bounds).
    #[inline]
    #[must_use]
    pub fn parents_of(&self, row: u32) -> &[u32] {
        let idx = row as usize;
        let Some(&start) = self.parent_offsets.get(idx) else {
            return &[];
        };
        let Some(&end) = self.parent_offsets.get(idx + 1) else {
            return &[];
        };
        self.parents
            .get(start as usize..end as usize)
            .unwrap_or(&[])
    }

    /// Looks up the row index of `oid` in `O(log(N / 65536))` via the 16-bit prefix fanout.
    #[must_use]
    pub fn lookup_oid(&self, oid: &[u8; 20]) -> Option<u32> {
        let prefix = oid_prefix16(oid);
        let lo = self.fanout[prefix] as usize;
        let hi = self.fanout[prefix + 1] as usize;
        let bucket = self.sorted_rows.get(lo..hi)?;
        let pos = bucket
            .binary_search_by(|&row| self.oids[row as usize].cmp(oid))
            .ok()?;
        bucket.get(pos).copied()
    }

    /// Prepends `new_oids` (`0..k`) above existing commits in `O(N + k log k)` by shifting
    /// historical CSR row and edge ranks without re-sorting historical commits.
    ///
    /// Parent indices in `new_parents` are expressed in the new combined row space
    /// (`0..k` for newly prepended commits, `k..k + old_count` for shifted historical rows).
    pub fn prepend_monotonic_tips(&mut self, new_oids: &[[u8; 20]], new_parents: &[Vec<u32>]) {
        let k = new_oids.len();
        if k == 0 {
            return;
        }
        let row_shift = u32::try_from(k).unwrap_or(u32::MAX);

        let mut prepended_offsets = Vec::with_capacity(k + self.oids.len() + 1);
        let new_edge_count: usize = new_parents.iter().take(k).map(Vec::len).sum();
        let mut combined_parents = Vec::with_capacity(new_edge_count + self.parents.len());

        prepended_offsets.push(0);
        for idx in 0..k {
            if let Some(ps) = new_parents.get(idx) {
                combined_parents.extend_from_slice(ps);
            }
            let off = u32::try_from(combined_parents.len()).unwrap_or(u32::MAX);
            prepended_offsets.push(off);
        }

        let edge_shift = u32::try_from(combined_parents.len()).unwrap_or(u32::MAX);
        for &old_p in &self.parents {
            combined_parents.push(old_p.saturating_add(row_shift));
        }
        for &old_off in self.parent_offsets.iter().skip(1) {
            prepended_offsets.push(old_off.saturating_add(edge_shift));
        }

        let mut combined_oids = Vec::with_capacity(k + self.oids.len());
        combined_oids.extend_from_slice(new_oids);
        combined_oids.extend_from_slice(&self.oids);

        for slot in &mut self.sorted_rows {
            *slot = slot.saturating_add(row_shift);
        }
        let mut new_sorted: Vec<u32> = (0..k)
            .map(|idx| u32::try_from(idx).unwrap_or(u32::MAX))
            .collect();
        new_sorted.sort_unstable_by(|&a, &b| {
            let oid_a = &combined_oids[a as usize];
            let oid_b = &combined_oids[b as usize];
            oid_a.cmp(oid_b).then_with(|| a.cmp(&b))
        });

        let merged_sorted = merge_sorted_oid_rows(&combined_oids, &new_sorted, &self.sorted_rows);
        let fanout = build_fanout(&combined_oids, &merged_sorted);

        self.oids = combined_oids;
        self.parent_offsets = prepended_offsets;
        self.parents = combined_parents;
        self.sorted_rows = merged_sorted;
        self.fanout = fanout;
    }

    /// Detects hidden Git stash helper commits (`idx` and optional 3rd-parent `untracked`)
    /// purely from DAG parent topology without inflating commit messages.
    ///
    /// Returns a sorted, deduplicated list of hidden helper row indices suitable for
    /// [`Self::visible_to_raw`].
    #[must_use]
    pub fn prune_stash_helpers(&self) -> Vec<u32> {
        let count = self.oids.len();
        let mut in_degree = vec![0u32; count];
        for &p in &self.parents {
            if let Some(deg) = in_degree.get_mut(p as usize) {
                *deg = deg.saturating_add(1);
            }
        }

        let mut hidden = Vec::new();
        for row_usize in 0..count {
            let row = u32::try_from(row_usize).unwrap_or(u32::MAX);
            self.collect_row_stash_helpers(row, &in_degree, &mut hidden);
        }
        hidden.sort_unstable();
        hidden.dedup();
        hidden
    }

    /// Maps a visible commit index `vis_idx` to its raw topology row index in `O(log |hidden|)`
    /// via binary partition on monotonic displacement `d(k) = hidden[k] - k`.
    #[must_use]
    pub fn visible_to_raw(hidden: &[u32], vis_idx: u32) -> u32 {
        let mut lo = 0usize;
        let mut hi = hidden.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let k_u32 = u32::try_from(mid).unwrap_or(u32::MAX);
            let displacement = hidden[mid].saturating_sub(k_u32);
            if displacement <= vis_idx {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let shift = u32::try_from(lo).unwrap_or(u32::MAX);
        vis_idx.saturating_add(shift)
    }

    fn collect_row_stash_helpers(&self, row: u32, in_degree: &[u32], hidden: &mut Vec<u32>) {
        let ps = self.parents_of(row);
        if ps.len() != 2 && ps.len() != 3 {
            return;
        }
        let base = ps[0];
        let idx = ps[1];
        if !self.is_single_child_index_helper(row, base, idx, in_degree) {
            return;
        }
        if ps.len() == 2 {
            hidden.push(idx);
            return;
        }
        let untracked = ps[2];
        if self.is_single_child_untracked_helper(row, base, idx, untracked, in_degree) {
            hidden.push(idx);
            hidden.push(untracked);
        }
    }

    fn is_single_child_index_helper(
        &self,
        stash_row: u32,
        base: u32,
        idx: u32,
        in_degree: &[u32],
    ) -> bool {
        base != idx
            && idx != stash_row
            && in_degree.get(idx as usize) == Some(&1)
            && self.parents_of(idx) == [base]
    }

    fn is_single_child_untracked_helper(
        &self,
        stash_row: u32,
        base: u32,
        idx: u32,
        untracked: u32,
        in_degree: &[u32],
    ) -> bool {
        if untracked == stash_row || untracked == base || untracked == idx {
            return false;
        }
        if in_degree.get(untracked as usize) != Some(&1) {
            return false;
        }
        let ups = self.parents_of(untracked);
        ups.is_empty() || ups == [base]
    }
}

#[inline]
const fn oid_prefix16(oid: &[u8; 20]) -> usize {
    u16::from_be_bytes([oid[0], oid[1]]) as usize
}

fn allocate_fanout_box() -> Box<[u32; FANOUT_LEN]> {
    let boxed_slice = vec![0u32; FANOUT_LEN].into_boxed_slice();
    match Box::<[u32; FANOUT_LEN]>::try_from(boxed_slice) {
        Ok(arr) => arr,
        Err(_) => Box::new([0u32; FANOUT_LEN]),
    }
}

fn build_fanout(oids: &[[u8; 20]], sorted_rows: &[u32]) -> Box<[u32; FANOUT_LEN]> {
    let mut fanout = allocate_fanout_box();
    for &row in sorted_rows {
        let p = oid_prefix16(&oids[row as usize]);
        fanout[p + 1] = fanout[p + 1].saturating_add(1);
    }
    let mut acc = 0u32;
    for slot in fanout.iter_mut().skip(1) {
        acc = acc.saturating_add(*slot);
        *slot = acc;
    }
    fanout
}

fn merge_sorted_oid_rows(oids: &[[u8; 20]], left: &[u32], right: &[u32]) -> Vec<u32> {
    let mut merged = Vec::with_capacity(left.len() + right.len());
    let mut i = 0usize;
    let mut j = 0usize;
    while i < left.len() && j < right.len() {
        let ra = left[i];
        let rb = right[j];
        let ord = oids[ra as usize]
            .cmp(&oids[rb as usize])
            .then_with(|| ra.cmp(&rb));
        if ord != std::cmp::Ordering::Greater {
            merged.push(ra);
            i += 1;
        } else {
            merged.push(rb);
            j += 1;
        }
    }
    if i < left.len() {
        merged.extend_from_slice(&left[i..]);
    }
    if j < right.len() {
        merged.extend_from_slice(&right[j..]);
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_oid(prefix_hi: u8, prefix_lo: u8, seq: u8) -> [u8; 20] {
        let mut oid = [0u8; 20];
        oid[0] = prefix_hi;
        oid[1] = prefix_lo;
        oid[19] = seq;
        oid
    }

    #[test]
    fn lookup_oid_and_csr_parents_work_across_fanout_buckets() {
        let oids = vec![
            make_oid(0x00, 0x00, 1),
            make_oid(0x7f, 0xff, 2),
            make_oid(0x7f, 0xff, 1),
            make_oid(0xff, 0xff, 9),
        ];
        let parents = vec![vec![1, 2], vec![3], vec![3], vec![]];
        let topo = CommitTopology::from_commits(&oids, &parents);

        assert_eq!(topo.commit_count(), 4);
        assert_eq!(topo.parents_of(0), &[1, 2]);
        assert_eq!(topo.parents_of(3), &[]);
        assert_eq!(topo.parents_of(99), &[]);

        for (idx, oid) in oids.iter().enumerate() {
            assert_eq!(topo.lookup_oid(oid), Some(u32::try_from(idx).unwrap()));
        }
        assert_eq!(topo.lookup_oid(&make_oid(0x12, 0x34, 5)), None);
    }

    #[test]
    fn prepend_monotonic_tips_shifts_csr_ranks_and_merges_fanout() {
        let base_oids = vec![make_oid(0x20, 0x00, 2), make_oid(0x10, 0x00, 1)];
        let base_parents = vec![vec![1], vec![]];
        let mut topo = CommitTopology::from_commits(&base_oids, &base_parents);

        let new_oids = vec![make_oid(0x05, 0x00, 4), make_oid(0x20, 0x00, 3)];
        // Row 0 -> Row 1; Row 1 -> shifted old tip Row 2 (was 0).
        let new_parents = vec![vec![1], vec![2]];
        topo.prepend_monotonic_tips(&new_oids, &new_parents);

        assert_eq!(topo.commit_count(), 4);
        assert_eq!(topo.parents_of(0), &[1]);
        assert_eq!(topo.parents_of(1), &[2]);
        assert_eq!(topo.parents_of(2), &[3]);
        assert_eq!(topo.parents_of(3), &[]);

        assert_eq!(topo.lookup_oid(&new_oids[0]), Some(0));
        assert_eq!(topo.lookup_oid(&new_oids[1]), Some(1));
        assert_eq!(topo.lookup_oid(&base_oids[0]), Some(2));
        assert_eq!(topo.lookup_oid(&base_oids[1]), Some(3));
    }

    #[test]
    fn prune_stash_helpers_detects_two_and_three_parent_stashes_and_maps_visible_rows() {
        // Row 0: 3-parent stash W3 -> [base=5, idx=1, untracked=2]
        // Row 1: idx helper -> [5]
        // Row 2: untracked helper -> []
        // Row 3: 2-parent stash W2 -> [base=5, idx=4]
        // Row 4: idx helper -> [5]
        // Row 5: base commit -> [6]
        // Row 6: root commit -> []
        let oids: Vec<[u8; 20]> = (0..7u8).map(|i| make_oid(0xaa, i, i)).collect();
        let parents = vec![
            vec![5, 1, 2],
            vec![5],
            vec![],
            vec![5, 4],
            vec![5],
            vec![6],
            vec![],
        ];
        let topo = CommitTopology::from_commits(&oids, &parents);
        let hidden = topo.prune_stash_helpers();
        assert_eq!(hidden, vec![1, 2, 4]);

        // Visible rows should be [0, 3, 5, 6]
        assert_eq!(CommitTopology::visible_to_raw(&hidden, 0), 0);
        assert_eq!(CommitTopology::visible_to_raw(&hidden, 1), 3);
        assert_eq!(CommitTopology::visible_to_raw(&hidden, 2), 5);
        assert_eq!(CommitTopology::visible_to_raw(&hidden, 3), 6);
    }
}
