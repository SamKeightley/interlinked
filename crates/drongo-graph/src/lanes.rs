//! Stable-column subway-lane frontier allocator (`HOLE` slot reuse without diagonal shifting,
//! `plain_step` linear fast-path) and `1,024`-row dense `5-byte/col` [`LaneCheckpoints`].

use std::collections::BTreeSet;

use crate::topology::CommitTopology;

/// Sentinel target row indicating an unoccupied reusable column slot (`HOLE`).
pub const HOLE_TARGET: u32 = u32::MAX;

/// Row interval between dense `5-byte/col` frontier checkpoints.
pub const CHECKPOINT_STRIDE: u32 = 1_024;

/// Computed lane assignments for a single visible commit row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowLaneSlice {
    /// Topological commit row index.
    pub row: u32,
    /// Dense `(target_row, palette_color)` columns active across this row (`(HOLE_TARGET, 0)` for holes).
    pub active_cols: Vec<(u32, u8)>,
    /// Column index within `active_cols` where this row's commit node sits.
    pub commit_col: usize,
}

/// Dense `5-byte/col` (`4B` target + `1B` color) frontier snapshots recorded every `1,024` rows,
/// enabling `O(1)` viewport checkpoint seek + bounded `< 1,024`-row local forward replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaneCheckpoints {
    checkpoint_offsets: Vec<u32>,
    targets: Vec<u32>,
    colors: Vec<u8>,
    next_colors: Vec<u8>,
    total_rows: u32,
}

#[derive(Debug, Clone)]
struct Frontier {
    targets: Vec<u32>,
    colors: Vec<u8>,
    holes: BTreeSet<usize>,
    next_color: u8,
}

impl Frontier {
    fn new() -> Self {
        Self {
            targets: Vec::new(),
            colors: Vec::new(),
            holes: BTreeSet::new(),
            next_color: 1,
        }
    }

    fn from_checkpoint_slice(targets: &[u32], colors: &[u8], next_color: u8) -> Self {
        let mut holes = BTreeSet::new();
        for (col, &t) in targets.iter().enumerate() {
            if t == HOLE_TARGET {
                holes.insert(col);
            }
        }
        Self {
            targets: targets.to_vec(),
            colors: colors.to_vec(),
            holes,
            next_color: if next_color == 0 { 1 } else { next_color },
        }
    }

    fn alloc_color(&mut self) -> u8 {
        let color = self.next_color;
        self.next_color = if self.next_color >= 127 {
            1
        } else {
            self.next_color + 1
        };
        color
    }

    fn find_target_col(&self, target_row: u32) -> Option<usize> {
        self.targets.iter().position(|&t| t == target_row)
    }

    fn alloc_slot(&mut self, prefer: usize, target: u32, color: u8) -> usize {
        let hole = self
            .holes
            .range(prefer..)
            .next()
            .copied()
            .or_else(|| self.holes.iter().next().copied());
        if let Some(col) = hole {
            self.holes.remove(&col);
            self.targets[col] = target;
            self.colors[col] = color;
            col
        } else {
            let col = self.targets.len();
            self.targets.push(target);
            self.colors.push(color);
            col
        }
    }

    fn free_slot(&mut self, col: usize) {
        if col < self.targets.len() {
            self.targets[col] = HOLE_TARGET;
            self.colors[col] = 0;
            self.holes.insert(col);
        }
        self.trim_trailing_holes();
    }

    fn trim_trailing_holes(&mut self) {
        while self.targets.last() == Some(&HOLE_TARGET) {
            let last_idx = self.targets.len() - 1;
            self.targets.pop();
            self.colors.pop();
            self.holes.remove(&last_idx);
        }
    }

    fn snapshot_active_cols(&self) -> Vec<(u32, u8)> {
        self.targets
            .iter()
            .copied()
            .zip(self.colors.iter().copied())
            .collect()
    }

    /// Steps a single row `row`, optionally materializing its [`RowLaneSlice`].
    fn step_row(&mut self, topo: &CommitTopology, row: u32, emit: bool) -> Option<RowLaneSlice> {
        let raw_parents = topo.parents_of(row);
        let commit_count_u32 = u32::try_from(topo.commit_count()).unwrap_or(u32::MAX);

        if let Some(slice) = self.try_plain_step(row, raw_parents, commit_count_u32, emit) {
            return slice;
        }

        let (commit_col, commit_color) = match self.find_target_col(row) {
            Some(col) => (col, self.colors[col]),
            None => {
                let color = self.alloc_color();
                let col = self.alloc_slot(0, row, color);
                (col, color)
            }
        };

        let mut forward_parents = Vec::new();
        for &p in raw_parents {
            if p > row && p < commit_count_u32 && !forward_parents.contains(&p) {
                forward_parents.push(p);
            }
        }

        let free_commit_after =
            self.apply_parents_to_frontier(row, commit_col, commit_color, &forward_parents);

        let out = emit.then(|| RowLaneSlice {
            row,
            active_cols: self.snapshot_active_cols(),
            commit_col,
        });

        if free_commit_after {
            self.free_slot(commit_col);
        }
        out
    }

    /// Fast-path (~85–95% of commits): 1 incoming lane, 1 forward parent not already targeted.
    fn try_plain_step(
        &mut self,
        row: u32,
        raw_parents: &[u32],
        commit_count: u32,
        emit: bool,
    ) -> Option<Option<RowLaneSlice>> {
        if raw_parents.len() != 1 {
            return None;
        }
        let p0 = raw_parents[0];
        if p0 <= row || p0 >= commit_count {
            return None;
        }
        let commit_col = self.find_target_col(row)?;
        if self.find_target_col(p0).is_some() {
            return None;
        }
        self.targets[commit_col] = p0;
        let out = emit.then(|| RowLaneSlice {
            row,
            active_cols: self.snapshot_active_cols(),
            commit_col,
        });
        Some(out)
    }

    fn apply_parents_to_frontier(
        &mut self,
        row: u32,
        commit_col: usize,
        commit_color: u8,
        forward_parents: &[u32],
    ) -> bool {
        let Some((&first_parent, secondary)) = forward_parents.split_first() else {
            self.targets[commit_col] = row;
            self.colors[commit_col] = commit_color;
            return true;
        };

        let free_commit_after = self
            .find_target_col(first_parent)
            .is_some_and(|existing| existing != commit_col);
        self.targets[commit_col] = first_parent;
        self.colors[commit_col] = commit_color;

        for &sec_parent in secondary {
            if self.find_target_col(sec_parent).is_none() {
                let sec_color = self.alloc_color();
                let _ = self.alloc_slot(commit_col + 1, sec_parent, sec_color);
            }
        }
        free_commit_after
    }
}

impl LaneCheckpoints {
    /// Builds `1,024`-row dense `5-byte/col` frontier checkpoints across `topo`.
    #[must_use]
    pub fn build(topo: &CommitTopology) -> Self {
        let total = u32::try_from(topo.commit_count()).unwrap_or(u32::MAX);
        let cp_cap = (topo.commit_count() / (CHECKPOINT_STRIDE as usize)) + 2;
        let mut checkpoint_offsets = Vec::with_capacity(cp_cap);
        let mut targets = Vec::new();
        let mut colors = Vec::new();
        let mut next_colors = Vec::with_capacity(cp_cap);

        let mut frontier = Frontier::new();
        for row in 0..total {
            if row % CHECKPOINT_STRIDE == 0 {
                let off = u32::try_from(targets.len()).unwrap_or(u32::MAX);
                checkpoint_offsets.push(off);
                targets.extend_from_slice(&frontier.targets);
                colors.extend_from_slice(&frontier.colors);
                next_colors.push(frontier.next_color);
            }
            let _ = frontier.step_row(topo, row, false);
        }
        let end_off = u32::try_from(targets.len()).unwrap_or(u32::MAX);
        checkpoint_offsets.push(end_off);

        Self {
            checkpoint_offsets,
            targets,
            colors,
            next_colors,
            total_rows: total,
        }
    }

    /// Returns the number of stored `1,024`-row checkpoints.
    #[inline]
    #[must_use]
    pub fn checkpoint_count(&self) -> usize {
        self.next_colors.len()
    }

    /// Returns the total dense checkpoint column storage in bytes (`5 bytes/col`).
    #[inline]
    #[must_use]
    pub fn packed_column_bytes(&self) -> usize {
        self.targets.len() * 4 + self.colors.len()
    }

    /// Seeks in `O(1)` to the nearest `1,024`-row checkpoint at or before `start_row` and
    /// replays forward to compute [`RowLaneSlice`] layouts for `[start_row .. start_row + count)`.
    #[must_use]
    pub fn layout_range(
        &self,
        topo: &CommitTopology,
        start_row: u32,
        count: u32,
    ) -> Vec<RowLaneSlice> {
        let total = u32::try_from(topo.commit_count())
            .unwrap_or(u32::MAX)
            .min(self.total_rows);
        if count == 0 || start_row >= total {
            return Vec::new();
        }
        let end_row = start_row.saturating_add(count).min(total);
        let cp_idx = (start_row / CHECKPOINT_STRIDE) as usize;
        let cp_row = (start_row / CHECKPOINT_STRIDE) * CHECKPOINT_STRIDE;

        let mut frontier = self.restore_frontier(cp_idx);
        for row in cp_row..start_row {
            let _ = frontier.step_row(topo, row, false);
        }

        let mut out = Vec::with_capacity((end_row - start_row) as usize);
        for row in start_row..end_row {
            if let Some(slice) = frontier.step_row(topo, row, true) {
                out.push(slice);
            }
        }
        out
    }

    fn restore_frontier(&self, cp_idx: usize) -> Frontier {
        let Some(&start) = self.checkpoint_offsets.get(cp_idx) else {
            return Frontier::new();
        };
        let Some(&end) = self.checkpoint_offsets.get(cp_idx + 1) else {
            return Frontier::new();
        };
        let t_slice = self
            .targets
            .get(start as usize..end as usize)
            .unwrap_or(&[]);
        let c_slice = self.colors.get(start as usize..end as usize).unwrap_or(&[]);
        let next_color = self.next_colors.get(cp_idx).copied().unwrap_or(1);
        Frontier::from_checkpoint_slice(t_slice, c_slice, next_color)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oid_from_u32(idx: u32) -> [u8; 20] {
        let mut oid = [0u8; 20];
        oid[..4].copy_from_slice(&idx.to_be_bytes());
        oid
    }

    #[test]
    fn hole_slot_reuse_avoids_diagonal_neighbor_shifting() {
        // Row 0: main tip -> parent 4
        // Row 1: short branch A -> parent 2
        // Row 2: short branch A root -> [] (frees col 1 into HOLE while col 2 stays at col 2!)
        // Row 3: branch B tip -> parent 4 (col 2 stays at col 2, or reuses hole without shifting!)
        let oids: Vec<[u8; 20]> = (0..6).map(oid_from_u32).collect();
        // Make 3 concurrent lanes at row 0..1:
        // Row 0 merges [4, 2, 5] -> allocates col 0 (target 4), col 1 (target 2), col 2 (target 5)
        // Row 1: new tip -> parent 3 (col 3)
        // Row 2: root [] (col 1 terminates, leaving HOLE at col 1; col 2 MUST remain at col 2!)
        // Row 3: parent 5 (merges into col 2)
        // Row 4: parent 5
        // Row 5: root []
        let parents = vec![vec![4, 2, 5], vec![3], vec![], vec![5], vec![5], vec![]];
        let topo = CommitTopology::from_commits(&oids, &parents);
        let cp = LaneCheckpoints::build(&topo);
        let slices = cp.layout_range(&topo, 0, 6);

        assert_eq!(slices.len(), 6);
        // At row 0, target 5 was placed in col 2.
        assert_eq!(slices[0].active_cols[2].0, 5);
        // After row 2 terminates col 1, at row 3 target 5 MUST still sit at col 2 (no diagonal shift!).
        assert_eq!(slices[3].active_cols[1].0, HOLE_TARGET);
        assert_eq!(slices[3].active_cols[2].0, 5);
    }

    #[test]
    fn checkpoint_seek_matches_full_forward_pass_across_1024_boundary() {
        let total = 2_300u32;
        let oids: Vec<[u8; 20]> = (0..total).map(oid_from_u32).collect();
        let mut parents = Vec::with_capacity(total as usize);
        for r in 0..total {
            if r + 1 >= total {
                parents.push(vec![]);
            } else if r % 97 == 0 && r + 40 < total {
                parents.push(vec![r + 1, r + 40]);
            } else {
                parents.push(vec![r + 1]);
            }
        }
        let topo = CommitTopology::from_commits(&oids, &parents);
        let cp = LaneCheckpoints::build(&topo);

        assert_eq!(cp.checkpoint_count(), 3);
        assert_eq!(cp.packed_column_bytes() % 5, 0);

        let full = cp.layout_range(&topo, 0, total);
        let window_a = cp.layout_range(&topo, 1_024, 50);
        let window_b = cp.layout_range(&topo, 2_060, 80);

        assert_eq!(&full[1_024..1_074], window_a.as_slice());
        assert_eq!(&full[2_060..2_140], window_b.as_slice());
    }
}
