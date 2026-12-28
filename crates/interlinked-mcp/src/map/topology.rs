//! Tarjan SCC cycle discovery, coupling hubs / shared kernels, and 2-core-peeled
//! Min-Fill / min-degree degeneracy treewidth upper bound.

use std::collections::{BTreeSet, VecDeque};

const HUB_KERNEL_FAN_THRESHOLD: usize = 5;
const MAX_EXACT_TREEWIDTH_NODES: usize = 512;
const BITSET_WORDS: usize = 8;

type BitSet512 = [u64; BITSET_WORDS];

#[derive(Debug, Clone, Copy)]
struct TarjanFrame {
    node: usize,
    edge_pos: usize,
}

/// Iterative zero-recursion Tarjan Strongly Connected Components returning all
/// non-trivial cycles (`len >= 2`) deterministically sorted.
pub(super) fn compute_tarjan_scc_cycles(
    paths: &[String],
    out_edges: &[Vec<usize>],
) -> Vec<Vec<String>> {
    let n = paths.len();
    let mut index: Vec<Option<usize>> = vec![None; n];
    let mut lowlink: Vec<usize> = vec![0; n];
    let mut on_stack: Vec<bool> = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::with_capacity(n);
    let mut call_stack: Vec<TarjanFrame> = Vec::with_capacity(n);
    let mut next_index = 0usize;
    let mut cycles: Vec<Vec<String>> = Vec::new();

    for start in 0..n {
        if index.get(start).copied().flatten().is_some() {
            continue;
        }
        enter_tarjan_node(
            start,
            &mut next_index,
            &mut index,
            &mut lowlink,
            &mut on_stack,
            &mut tarjan_stack,
            &mut call_stack,
        );
        drain_tarjan_dfs(
            paths,
            out_edges,
            &mut next_index,
            &mut index,
            &mut lowlink,
            &mut on_stack,
            &mut tarjan_stack,
            &mut call_stack,
            &mut cycles,
        );
    }

    cycles.sort();
    cycles
}

#[allow(clippy::too_many_arguments)]
fn drain_tarjan_dfs(
    paths: &[String],
    out_edges: &[Vec<usize>],
    next_index: &mut usize,
    index: &mut [Option<usize>],
    lowlink: &mut [usize],
    on_stack: &mut [bool],
    tarjan_stack: &mut Vec<usize>,
    call_stack: &mut Vec<TarjanFrame>,
    cycles: &mut Vec<Vec<String>>,
) {
    while let Some(top) = call_stack.last_mut() {
        let v = top.node;
        let next_neighbor = out_edges
            .get(v)
            .and_then(|edges| edges.get(top.edge_pos))
            .copied();

        if let Some(w) = next_neighbor {
            top.edge_pos += 1;
            if index.get(w).copied().flatten().is_none() {
                enter_tarjan_node(
                    w,
                    next_index,
                    index,
                    lowlink,
                    on_stack,
                    tarjan_stack,
                    call_stack,
                );
            } else if on_stack.get(w).copied().unwrap_or(false)
                && let (Some(low_v), Some(Some(idx_w))) =
                    (lowlink.get_mut(v), index.get(w).copied())
            {
                *low_v = (*low_v).min(idx_w);
            }
        } else {
            finish_tarjan_node(
                v,
                paths,
                index,
                lowlink,
                on_stack,
                tarjan_stack,
                call_stack,
                cycles,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_tarjan_node(
    v: usize,
    paths: &[String],
    index: &[Option<usize>],
    lowlink: &mut [usize],
    on_stack: &mut [bool],
    tarjan_stack: &mut Vec<usize>,
    call_stack: &mut Vec<TarjanFrame>,
    cycles: &mut Vec<Vec<String>>,
) {
    let _ = call_stack.pop();
    let low_v = lowlink.get(v).copied().unwrap_or(0);
    if let Some(parent) = call_stack.last()
        && let Some(low_p) = lowlink.get_mut(parent.node)
    {
        *low_p = (*low_p).min(low_v);
    }
    if index.get(v).copied().flatten() == Some(low_v) {
        let comp = pop_scc_component(v, paths, tarjan_stack, on_stack);
        if comp.len() >= 2 {
            cycles.push(comp);
        }
    }
}

fn enter_tarjan_node(
    node: usize,
    next_index: &mut usize,
    index: &mut [Option<usize>],
    lowlink: &mut [usize],
    on_stack: &mut [bool],
    tarjan_stack: &mut Vec<usize>,
    call_stack: &mut Vec<TarjanFrame>,
) {
    let cur = *next_index;
    *next_index += 1;
    if let Some(slot) = index.get_mut(node) {
        *slot = Some(cur);
    }
    if let Some(slot) = lowlink.get_mut(node) {
        *slot = cur;
    }
    if let Some(slot) = on_stack.get_mut(node) {
        *slot = true;
    }
    tarjan_stack.push(node);
    call_stack.push(TarjanFrame { node, edge_pos: 0 });
}

fn pop_scc_component(
    root: usize,
    paths: &[String],
    tarjan_stack: &mut Vec<usize>,
    on_stack: &mut [bool],
) -> Vec<String> {
    let mut comp = Vec::new();
    while let Some(w) = tarjan_stack.pop() {
        if let Some(slot) = on_stack.get_mut(w) {
            *slot = false;
        }
        if let Some(p) = paths.get(w) {
            comp.push(p.clone());
        }
        if w == root {
            break;
        }
    }
    comp.sort();
    comp
}

pub(super) fn compute_hubs_and_kernels(
    paths: &[String],
    out_edges: &[Vec<usize>],
) -> (Vec<String>, Vec<String>) {
    let n = paths.len();
    let mut fan_in = vec![0usize; n];
    for edges in out_edges {
        for &dst in edges {
            if let Some(slot) = fan_in.get_mut(dst) {
                *slot += 1;
            }
        }
    }

    let mut coupling_hubs = Vec::new();
    let mut shared_kernels = Vec::new();

    for (idx, path) in paths.iter().enumerate() {
        let fi = fan_in.get(idx).copied().unwrap_or(0);
        let fo = out_edges.get(idx).map_or(0, Vec::len);
        if fi >= HUB_KERNEL_FAN_THRESHOLD && fo >= HUB_KERNEL_FAN_THRESHOLD {
            coupling_hubs.push(path.clone());
        } else if fi >= HUB_KERNEL_FAN_THRESHOLD && fo == 0 {
            shared_kernels.push(path.clone());
        }
    }

    (coupling_hubs, shared_kernels)
}

/// Symmetrizes the dependency graph, iteratively peels degree `<= 1` vertices (exact
/// treewidth invariant reducing trees/forests to their 2-core), runs exact `BitSet512`
/// Min-Fill triangulation when `<= 512` 2-core vertices remain, and uses min-degree
/// degeneracy elimination if `> 512` vertices remain.
pub(super) fn compute_treewidth_upper_bound(out_edges: &[Vec<usize>]) -> usize {
    let n = out_edges.len();
    if n <= 1 {
        return 0;
    }

    let (mut adj, has_any_edge) = build_undirected_adj(out_edges);
    if !has_any_edge {
        return 0;
    }

    let alive = peel_two_core(&mut adj);
    let rem_nodes: Vec<usize> = (0..n).filter(|&v| alive[v]).collect();
    if rem_nodes.is_empty() {
        return 1;
    }

    if rem_nodes.len() > MAX_EXACT_TREEWIDTH_NODES {
        return min_degree_degeneracy(&mut adj, &alive).max(1);
    }

    min_fill_on_core(&adj, &rem_nodes).max(1)
}

fn build_undirected_adj(out_edges: &[Vec<usize>]) -> (Vec<BTreeSet<usize>>, bool) {
    let n = out_edges.len();
    let mut adj = vec![BTreeSet::new(); n];
    let mut has_edge = false;

    for (u, edges) in out_edges.iter().enumerate() {
        for &v in edges {
            if u != v && v < n {
                has_edge = true;
                adj[u].insert(v);
                adj[v].insert(u);
            }
        }
    }
    (adj, has_edge)
}

fn peel_two_core(adj: &mut [BTreeSet<usize>]) -> Vec<bool> {
    let n = adj.len();
    let mut alive = vec![true; n];
    let mut queue = VecDeque::new();

    for (v, nbrs) in adj.iter().enumerate() {
        if nbrs.len() <= 1 {
            queue.push_back(v);
        }
    }

    while let Some(v) = queue.pop_front() {
        if !alive[v] {
            continue;
        }
        alive[v] = false;
        let maybe_nbr = adj[v].iter().next().copied();
        adj[v].clear();
        if let Some(u) = maybe_nbr
            && alive[u]
        {
            adj[u].remove(&v);
            if adj[u].len() <= 1 {
                queue.push_back(u);
            }
        }
    }
    alive
}

fn min_degree_degeneracy(adj: &mut [BTreeSet<usize>], alive: &[bool]) -> usize {
    let n = adj.len();
    let mut active = alive.to_vec();
    let mut heap: BTreeSet<(usize, usize)> = BTreeSet::new();
    for v in 0..n {
        if active[v] {
            heap.insert((adj[v].len(), v));
        }
    }

    let mut width = 0usize;
    while let Some(&(deg, v)) = heap.iter().next() {
        heap.remove(&(deg, v));
        if !active[v] {
            continue;
        }
        active[v] = false;
        width = width.max(deg);
        let nbrs: Vec<usize> = adj[v].iter().copied().collect();
        adj[v].clear();
        for u in nbrs {
            if active[u] {
                let old_deg = adj[u].len();
                if adj[u].remove(&v) {
                    heap.remove(&(old_deg, u));
                    heap.insert((adj[u].len(), u));
                }
            }
        }
    }
    width
}

fn min_fill_on_core(orig_adj: &[BTreeSet<usize>], rem_nodes: &[usize]) -> usize {
    let m = rem_nodes.len();
    let max_orig = rem_nodes.iter().copied().max().unwrap_or(0);
    let mut orig_to_core = vec![usize::MAX; max_orig + 1];
    for (core_idx, &orig_v) in rem_nodes.iter().enumerate() {
        orig_to_core[orig_v] = core_idx;
    }

    let mut adj: Vec<BitSet512> = vec![[0u64; BITSET_WORDS]; m];
    for (core_u, &orig_u) in rem_nodes.iter().enumerate() {
        for &orig_v in &orig_adj[orig_u] {
            if let Some(&core_v) = orig_to_core.get(orig_v)
                && core_v < m
                && core_u != core_v
            {
                bitset_set(&mut adj[core_u], core_v);
                bitset_set(&mut adj[core_v], core_u);
            }
        }
    }

    let mut active = vec![true; m];
    let mut dirty = vec![true; m];
    let mut fills = vec![0usize; m];
    let mut max_width = 0usize;

    for _ in 0..m {
        let Some((best_v, best_deg)) =
            select_min_fill_vertex(&adj, &active, &mut dirty, &mut fills)
        else {
            break;
        };
        max_width = max_width.max(best_deg);
        eliminate_vertex(best_v, &mut adj, &mut active, &mut dirty);
    }
    max_width
}

fn select_min_fill_vertex(
    adj: &[BitSet512],
    active: &[bool],
    dirty: &mut [bool],
    fills: &mut [usize],
) -> Option<(usize, usize)> {
    let mut best: Option<(usize, usize, usize)> = None;

    for (v, &is_active) in active.iter().enumerate() {
        if !is_active {
            continue;
        }
        let deg = adj.get(v).map_or(0, bitset_count);
        if dirty.get(v).copied().unwrap_or(false) {
            let fill = compute_vertex_fill(v, adj, deg);
            if let Some(f_slot) = fills.get_mut(v) {
                *f_slot = fill;
            }
            if let Some(d_slot) = dirty.get_mut(v) {
                *d_slot = false;
            }
        }
        let fill = fills.get(v).copied().unwrap_or(0);
        let cand = (fill, deg, v);
        if best.is_none_or(|cur| cand < cur) {
            best = Some(cand);
            if fill == 0 && deg <= 1 {
                break;
            }
        }
    }

    best.map(|(_, deg, v)| (v, deg))
}

fn eliminate_vertex(v: usize, adj: &mut [BitSet512], active: &mut [bool], dirty: &mut [bool]) {
    let neighbors = adj.get(v).map(bitset_members).unwrap_or_default();
    if let Some(slot) = active.get_mut(v) {
        *slot = false;
    }
    if let Some(av) = adj.get_mut(v) {
        *av = [0u64; BITSET_WORDS];
    }

    for &u in &neighbors {
        if let Some(au) = adj.get_mut(u) {
            bitset_clear(au, v);
        }
        if let Some(d) = dirty.get_mut(u) {
            *d = true;
        }
    }

    for (i, &x) in neighbors.iter().enumerate() {
        for &y in neighbors.iter().skip(i + 1) {
            if !adj.get(x).is_some_and(|ax| bitset_test(ax, y)) {
                mark_common_neighbors_dirty(x, y, adj, dirty);
                if let Some(ax) = adj.get_mut(x) {
                    bitset_set(ax, y);
                }
                if let Some(ay) = adj.get_mut(y) {
                    bitset_set(ay, x);
                }
            }
        }
    }
}

fn mark_common_neighbors_dirty(x: usize, y: usize, adj: &[BitSet512], dirty: &mut [bool]) {
    let (Some(ax), Some(ay)) = (adj.get(x), adj.get(y)) else {
        return;
    };
    for word_idx in 0..BITSET_WORDS {
        let mut common = ax[word_idx] & ay[word_idx];
        while common != 0 {
            let bit = common.trailing_zeros() as usize;
            let w = word_idx * 64 + bit;
            if let Some(d) = dirty.get_mut(w) {
                *d = true;
            }
            common &= common - 1;
        }
    }
}

fn compute_vertex_fill(v: usize, adj: &[BitSet512], deg: usize) -> usize {
    if deg <= 1 {
        return 0;
    }
    let Some(av) = adj.get(v) else {
        return 0;
    };
    let mut twice_present = 0usize;
    for u in bitset_members(av) {
        if let Some(au) = adj.get(u) {
            twice_present += bitset_and_count(av, au);
        }
    }
    let total_pairs = deg * (deg - 1) / 2;
    total_pairs.saturating_sub(twice_present / 2)
}

fn bitset_set(bs: &mut BitSet512, idx: usize) {
    if let Some(word) = bs.get_mut(idx / 64) {
        *word |= 1u64 << (idx % 64);
    }
}

fn bitset_clear(bs: &mut BitSet512, idx: usize) {
    if let Some(word) = bs.get_mut(idx / 64) {
        *word &= !(1u64 << (idx % 64));
    }
}

fn bitset_test(bs: &BitSet512, idx: usize) -> bool {
    bs.get(idx / 64)
        .is_some_and(|&word| (word & (1u64 << (idx % 64))) != 0)
}

fn bitset_count(bs: &BitSet512) -> usize {
    bs.iter().map(|w| w.count_ones() as usize).sum()
}

fn bitset_and_count(a: &BitSet512, b: &BitSet512) -> usize {
    a.iter()
        .zip(b.iter())
        .map(|(&wa, &wb)| (wa & wb).count_ones() as usize)
        .sum()
}

fn bitset_members(bs: &BitSet512) -> Vec<usize> {
    let mut out = Vec::with_capacity(bitset_count(bs));
    for (word_idx, &word) in bs.iter().enumerate() {
        let mut rem = word;
        while rem != 0 {
            let bit = rem.trailing_zeros() as usize;
            out.push(word_idx * 64 + bit);
            rem &= rem - 1;
        }
    }
    out
}
