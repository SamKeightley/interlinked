//! GridCraft-inspired `RangeIntervalIndex` and iterative Tarjan `find_sccs()` cycle detector.

use std::collections::{BTreeMap, BTreeSet};

use crate::derived::CellId;

/// Inclusive 1D interval key on a logical axis (e.g., row/column/track/time axis).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RangeKey {
    pub axis: u32,
    pub start: u32,
    pub end: u32,
}

impl RangeKey {
    #[must_use]
    pub const fn new(axis: u32, a: u32, b: u32) -> Self {
        if a <= b {
            Self {
                axis,
                start: a,
                end: b,
            }
        } else {
            Self {
                axis,
                start: b,
                end: a,
            }
        }
    }

    #[must_use]
    pub fn overlaps_point(self, point: u32) -> bool {
        (self.start..=self.end).contains(&point)
    }

    #[must_use]
    pub const fn overlaps_range(self, start: u32, end: u32) -> bool {
        let (lo, hi) = if start <= end {
            (start, end)
        } else {
            (end, start)
        };
        self.start <= hi && lo <= self.end
    }
}

#[derive(Debug, Clone)]
struct AxisIntervals<V> {
    entries: Vec<(u32, u32, V)>,
    prefix_max_end: Vec<u32>,
}

impl<V> Default for AxisIntervals<V> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            prefix_max_end: Vec::new(),
        }
    }
}

impl<V: Copy + Ord> AxisIntervals<V> {
    fn rebuild_prefix_from(&mut self, start_idx: usize) {
        self.prefix_max_end.resize(self.entries.len(), 0);
        let mut running = start_idx
            .checked_sub(1)
            .and_then(|i| self.prefix_max_end.get(i).copied())
            .unwrap_or(0);
        for i in start_idx..self.entries.len() {
            running = running.max(self.entries[i].1);
            self.prefix_max_end[i] = running;
        }
    }

    fn insert(&mut self, start: u32, end: u32, value: V) {
        let item = (start, end, value);
        if let Err(pos) = self.entries.binary_search(&item) {
            self.entries.insert(pos, item);
            self.rebuild_prefix_from(pos);
        }
    }

    fn remove(&mut self, start: u32, end: u32, value: V) -> bool {
        let Ok(pos) = self.entries.binary_search(&(start, end, value)) else {
            return false;
        };
        self.entries.remove(pos);
        self.rebuild_prefix_from(pos);
        true
    }

    fn query_overlapping(&self, q_start: u32, q_end: u32) -> Vec<V> {
        let mut i = self.entries.partition_point(|&(s, _, _)| s <= q_end);
        let mut out = Vec::new();
        while i > 0 {
            let idx = i - 1;
            if self.prefix_max_end[idx] < q_start {
                break;
            }
            if self.entries[idx].1 >= q_start {
                out.push(self.entries[idx].2);
            }
            i = idx;
        }
        out.reverse();
        out
    }
}

/// GridCraft-inspired sorted interval table with prefix `max_end` array for
/// `O(log n + k)` range dependency invalidation without expanding point edges.
#[derive(Debug, Clone)]
pub struct RangeIntervalIndex<V = CellId> {
    axes: BTreeMap<u32, AxisIntervals<V>>,
    count: usize,
}

impl<V> Default for RangeIntervalIndex<V> {
    fn default() -> Self {
        Self {
            axes: BTreeMap::new(),
            count: 0,
        }
    }
}

impl<V: Copy + Ord> RangeIntervalIndex<V> {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, key: RangeKey, value: V) {
        let norm = RangeKey::new(key.axis, key.start, key.end);
        let axis = self.axes.entry(norm.axis).or_default();
        let before = axis.entries.len();
        axis.insert(norm.start, norm.end, value);
        if axis.entries.len() > before {
            self.count += 1;
        }
    }

    pub fn remove(&mut self, key: RangeKey, value: V) -> bool {
        let norm = RangeKey::new(key.axis, key.start, key.end);
        let Some(axis) = self.axes.get_mut(&norm.axis) else {
            return false;
        };
        let removed = axis.remove(norm.start, norm.end, value);
        if removed {
            self.count = self.count.saturating_sub(1);
            if axis.entries.is_empty() {
                self.axes.remove(&norm.axis);
            }
        }
        removed
    }

    #[must_use]
    pub fn query_overlapping(&self, axis: u32, start: u32, end: u32) -> Vec<V> {
        let Some(table) = self.axes.get(&axis) else {
            return Vec::new();
        };
        let (lo, hi) = if start <= end {
            (start, end)
        } else {
            (end, start)
        };
        table.query_overlapping(lo, hi)
    }

    #[must_use]
    pub fn query_point(&self, axis: u32, point: u32) -> Vec<V> {
        self.query_overlapping(axis, point, point)
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
}

/// Iterative Tarjan Strongly Connected Components detector (zero recursion, stack-safe).
#[must_use]
pub fn find_sccs(adjacency: &BTreeMap<CellId, Vec<CellId>>) -> Vec<Vec<CellId>> {
    let (nodes, adj) = build_dense_graph(adjacency);
    let mut state = TarjanState::new(nodes.len());
    for start in 0..nodes.len() {
        if state.index[start].is_none() {
            state.visit_iterative(start, &adj, &nodes);
        }
    }
    state.sccs
}

fn build_dense_graph(adjacency: &BTreeMap<CellId, Vec<CellId>>) -> (Vec<CellId>, Vec<Vec<usize>>) {
    let mut all_nodes = BTreeSet::new();
    for (&u, targets) in adjacency {
        all_nodes.insert(u);
        all_nodes.extend(targets.iter().copied());
    }
    let nodes: Vec<CellId> = all_nodes.into_iter().collect();
    let id_to_idx: BTreeMap<CellId, usize> =
        nodes.iter().enumerate().map(|(i, &id)| (id, i)).collect();
    let mut adj = vec![Vec::new(); nodes.len()];
    for (&u, targets) in adjacency {
        if let Some(&ui) = id_to_idx.get(&u) {
            for &v in targets {
                if let Some(&vi) = id_to_idx.get(&v) {
                    adj[ui].push(vi);
                }
            }
        }
    }
    (nodes, adj)
}

struct TarjanState {
    index: Vec<Option<u32>>,
    lowlink: Vec<u32>,
    on_stack: Vec<bool>,
    tarjan_stack: Vec<usize>,
    next_index: u32,
    sccs: Vec<Vec<CellId>>,
}

impl TarjanState {
    fn new(n: usize) -> Self {
        Self {
            index: vec![None; n],
            lowlink: vec![0; n],
            on_stack: vec![false; n],
            tarjan_stack: Vec::new(),
            next_index: 0,
            sccs: Vec::new(),
        }
    }

    fn enter_node(&mut self, v: usize) {
        self.index[v] = Some(self.next_index);
        self.lowlink[v] = self.next_index;
        self.next_index += 1;
        self.tarjan_stack.push(v);
        self.on_stack[v] = true;
    }

    fn pop_scc(&mut self, root: usize, nodes: &[CellId]) {
        let mut comp = Vec::new();
        while let Some(w) = self.tarjan_stack.pop() {
            self.on_stack[w] = false;
            comp.push(nodes[w]);
            if w == root {
                break;
            }
        }
        self.sccs.push(comp);
    }

    fn visit_iterative(&mut self, start: usize, adj: &[Vec<usize>], nodes: &[CellId]) {
        self.enter_node(start);
        let mut call_stack: Vec<(usize, usize)> = vec![(start, 0)];
        while let Some((v, ei)) = call_stack.last_mut() {
            let (v, edge_idx) = (*v, *ei);
            if edge_idx < adj[v].len() {
                *ei += 1;
                let w = adj[v][edge_idx];
                if self.index[w].is_none() {
                    self.enter_node(w);
                    call_stack.push((w, 0));
                } else if self.on_stack[w]
                    && let Some(w_idx) = self.index[w]
                {
                    self.lowlink[v] = self.lowlink[v].min(w_idx);
                }
            } else {
                call_stack.pop();
                if let Some(&(parent, _)) = call_stack.last() {
                    self.lowlink[parent] = self.lowlink[parent].min(self.lowlink[v]);
                }
                if self.index[v] == Some(self.lowlink[v]) {
                    self.pop_scc(v, nodes);
                }
            }
        }
    }
}
