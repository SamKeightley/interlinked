//! Iterative Tarjan Strongly Connected Components (`SCC`) condensation over [`SymbolNode`]
//! call/type edges and foundation-first topological PR slice partitioner (`unbraid_dirty_edits`).

use std::collections::{BTreeMap, BTreeSet};

use drongo_syntax::{SymbolId, SymbolKind, SymbolNode};

/// Condenses call/type cycles among `nodes` via iterative Tarjan SCC and partitions dirty edits
/// into foundation-first topologically ordered PR slices (`callees` strictly precede `callers`,
/// mutual-recursion cycles stay condensed in one slice, and orthogonal components unbraid cleanly).
#[must_use]
pub fn unbraid_dirty_edits(nodes: &[SymbolNode]) -> Vec<Vec<SymbolId>> {
    if nodes.is_empty() {
        return Vec::new();
    }
    let adj = build_dependency_edges(nodes);
    let sccs = tarjan_scc(nodes.len(), &adj);
    let ordered_sccs = topo_sort_condensed_sccs(nodes.len(), &adj, &sccs);
    ordered_sccs
        .into_iter()
        .map(|scc| scc.into_iter().map(|idx| nodes[idx].id).collect())
        .collect()
}

/// Condenses SCCs and coalesces connected dependency chains up to `max_slice_loc` lines of source
/// while keeping disconnected weakly-connected edit components strictly separated.
#[must_use]
pub fn unbraid_with_loc_budget(nodes: &[SymbolNode], max_slice_loc: usize) -> Vec<Vec<SymbolId>> {
    if nodes.is_empty() {
        return Vec::new();
    }
    let budget = max_slice_loc.max(1);
    let adj = build_dependency_edges(nodes);
    let comp_ids = weakly_connected_components(nodes.len(), &adj);
    let sccs = tarjan_scc(nodes.len(), &adj);
    let ordered_sccs = topo_sort_condensed_sccs(nodes.len(), &adj, &sccs);

    let mut by_comp: BTreeMap<usize, Vec<Vec<usize>>> = BTreeMap::new();
    for scc in ordered_sccs {
        let cid = comp_ids[scc[0]];
        by_comp.entry(cid).or_default().push(scc);
    }

    let mut slices = Vec::new();
    for scc_list in by_comp.into_values() {
        pack_component_sccs(nodes, &scc_list, budget, &mut slices);
    }
    slices
}

fn pack_component_sccs(
    nodes: &[SymbolNode],
    scc_list: &[Vec<usize>],
    budget: usize,
    out: &mut Vec<Vec<SymbolId>>,
) {
    let mut current_ids = Vec::new();
    let mut current_loc = 0usize;

    for scc in scc_list {
        let scc_loc: usize = scc
            .iter()
            .map(|&idx| nodes[idx].raw_source.lines().count().max(1))
            .sum();
        if !current_ids.is_empty() && current_loc.saturating_add(scc_loc) > budget {
            out.push(std::mem::take(&mut current_ids));
            current_loc = 0;
        }
        current_ids.extend(scc.iter().map(|&idx| nodes[idx].id));
        current_loc = current_loc.saturating_add(scc_loc);
    }
    if !current_ids.is_empty() {
        out.push(current_ids);
    }
}

/// Builds directed dependency edges `caller -> callee` (and `member -> parent_type`).
fn build_dependency_edges(nodes: &[SymbolNode]) -> Vec<Vec<usize>> {
    let mut exact_map: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut bare_map: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut type_map: BTreeMap<String, Vec<usize>> = BTreeMap::new();

    for (idx, node) in nodes.iter().enumerate() {
        bare_map.entry(node.name.clone()).or_default().push(idx);
        exact_map.entry(node.name.clone()).or_default().push(idx);
        if let Some(ref scope) = node.parent_scope {
            exact_map
                .entry(format!("{scope}::{}", node.name))
                .or_default()
                .push(idx);
            exact_map
                .entry(format!("{scope}.{}", node.name))
                .or_default()
                .push(idx);
        }
        if is_nominal_type_kind(node.kind) {
            type_map.entry(node.name.clone()).or_default().push(idx);
        }
    }

    let mut adj = vec![Vec::new(); nodes.len()];
    for (idx, node) in nodes.iter().enumerate() {
        let mut deps = BTreeSet::new();
        if let Some(ref scope) = node.parent_scope
            && let Some(targets) = type_map.get(scope)
        {
            for &t in targets {
                if t != idx {
                    deps.insert(t);
                }
            }
        }
        for callee in &node.callees {
            resolve_callee_targets(callee, idx, &exact_map, &bare_map, &mut deps);
        }
        adj[idx] = deps.into_iter().collect();
    }
    adj
}

const fn is_nominal_type_kind(kind: SymbolKind) -> bool {
    matches!(
        kind,
        SymbolKind::Struct
            | SymbolKind::Enum
            | SymbolKind::Trait
            | SymbolKind::Interface
            | SymbolKind::Class
    )
}

fn resolve_callee_targets(
    callee: &str,
    caller_idx: usize,
    exact_map: &BTreeMap<String, Vec<usize>>,
    bare_map: &BTreeMap<String, Vec<usize>>,
    deps: &mut BTreeSet<usize>,
) {
    if let Some(targets) = exact_map.get(callee) {
        for &t in targets {
            if t != caller_idx {
                deps.insert(t);
            }
        }
        return;
    }
    let tail = callee
        .rsplit("::")
        .next()
        .unwrap_or(callee)
        .rsplit('.')
        .next()
        .unwrap_or(callee);
    if let Some(targets) = bare_map.get(tail) {
        for &t in targets {
            if t != caller_idx {
                deps.insert(t);
            }
        }
    }
}

struct TarjanFrame {
    v: usize,
    edge_idx: usize,
}

struct TarjanState {
    index_of: Vec<u32>,
    lowlink: Vec<u32>,
    on_stack: Vec<bool>,
    scc_stack: Vec<usize>,
    call_stack: Vec<TarjanFrame>,
    next_index: u32,
}

impl TarjanState {
    fn new(node_count: usize) -> Self {
        Self {
            index_of: vec![u32::MAX; node_count],
            lowlink: vec![0u32; node_count],
            on_stack: vec![false; node_count],
            scc_stack: Vec::new(),
            call_stack: Vec::new(),
            next_index: 0,
        }
    }

    fn enter(&mut self, v: usize) {
        self.index_of[v] = self.next_index;
        self.lowlink[v] = self.next_index;
        self.next_index = self.next_index.saturating_add(1);
        self.on_stack[v] = true;
        self.scc_stack.push(v);
        self.call_stack.push(TarjanFrame { v, edge_idx: 0 });
    }

    fn pop_component(&mut self, root: usize) -> Vec<usize> {
        let mut comp = Vec::new();
        while let Some(w) = self.scc_stack.pop() {
            self.on_stack[w] = false;
            comp.push(w);
            if w == root {
                break;
            }
        }
        comp.sort_unstable();
        comp
    }

    fn step_top(&mut self, adj: &[Vec<usize>], sccs: &mut Vec<Vec<usize>>) -> bool {
        let Some(top) = self.call_stack.last_mut() else {
            return false;
        };
        let v = top.v;
        if let Some(&w) = adj[v].get(top.edge_idx) {
            top.edge_idx += 1;
            self.visit_neighbor(v, w);
            return true;
        }
        self.finish_node(v, sccs);
        true
    }

    fn visit_neighbor(&mut self, v: usize, w: usize) {
        if self.index_of[w] == u32::MAX {
            self.enter(w);
        } else if self.on_stack[w] {
            self.lowlink[v] = self.lowlink[v].min(self.index_of[w]);
        }
    }

    fn finish_node(&mut self, v: usize, sccs: &mut Vec<Vec<usize>>) {
        self.call_stack.pop();
        if let Some(parent) = self.call_stack.last() {
            self.lowlink[parent.v] = self.lowlink[parent.v].min(self.lowlink[v]);
        }
        if self.lowlink[v] == self.index_of[v] {
            sccs.push(self.pop_component(v));
        }
    }
}

/// Iterative Tarjan SCC preventing stack overflow on deep monorepo call graphs.
fn tarjan_scc(node_count: usize, adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let mut st = TarjanState::new(node_count);
    let mut sccs: Vec<Vec<usize>> = Vec::new();

    for start in 0..node_count {
        if st.index_of[start] == u32::MAX {
            st.enter(start);
            while st.step_top(adj, &mut sccs) {}
        }
    }
    sccs
}

/// Orders condensed SCCs in foundation-first topological order (`callee` SCC before `caller` SCC),
/// breaking ties deterministically by earliest node index in `nodes`.
fn topo_sort_condensed_sccs(
    node_count: usize,
    adj: &[Vec<usize>],
    sccs: &[Vec<usize>],
) -> Vec<Vec<usize>> {
    let scc_count = sccs.len();
    let mut scc_of = vec![0usize; node_count];
    for (sid, comp) in sccs.iter().enumerate() {
        for &u in comp {
            scc_of[u] = sid;
        }
    }

    // Edge `caller -> callee` means `callee` must appear BEFORE `caller`:
    // build `dependents[callee_scc]` -> `caller_scc` and `remaining_deps[caller_scc]`.
    let mut dependents: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); scc_count];
    let mut remaining_deps = vec![0usize; scc_count];

    for (caller, callees) in adj.iter().enumerate() {
        let caller_scc = scc_of[caller];
        for &callee in callees {
            let callee_scc = scc_of[callee];
            if caller_scc != callee_scc && dependents[callee_scc].insert(caller_scc) {
                remaining_deps[caller_scc] += 1;
            }
        }
    }

    // Deterministic min-key ready queue keyed by `(min_node_idx_in_scc, scc_id)`.
    let mut ready: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (sid, &deg) in remaining_deps.iter().enumerate() {
        if deg == 0 {
            ready.insert((sccs[sid][0], sid));
        }
    }

    let mut ordered = Vec::with_capacity(scc_count);
    while let Some(&first_item) = ready.iter().next() {
        ready.remove(&first_item);
        let sid = first_item.1;
        ordered.push(sccs[sid].clone());
        for &dep_scc in &dependents[sid] {
            remaining_deps[dep_scc] -= 1;
            if remaining_deps[dep_scc] == 0 {
                ready.insert((sccs[dep_scc][0], dep_scc));
            }
        }
    }
    ordered
}

fn weakly_connected_components(node_count: usize, adj: &[Vec<usize>]) -> Vec<usize> {
    let mut undirected = vec![Vec::new(); node_count];
    for (u, nbrs) in adj.iter().enumerate() {
        for &v in nbrs {
            undirected[u].push(v);
            undirected[v].push(u);
        }
    }

    let mut comp_of = vec![usize::MAX; node_count];
    let mut stack = Vec::new();
    for start in 0..node_count {
        if comp_of[start] != usize::MAX {
            continue;
        }
        comp_of[start] = start;
        stack.push(start);
        while let Some(u) = stack.pop() {
            for &v in &undirected[u] {
                if comp_of[v] == usize::MAX {
                    comp_of[v] = start;
                    stack.push(v);
                }
            }
        }
    }
    comp_of
}

#[cfg(test)]
mod tests {
    use drongo_syntax::SymbolCaps;

    use super::*;

    fn sym_node(id: u128, name: &str, callees: &[&str], lines: usize) -> SymbolNode {
        let body: String = (0..lines).map(|i| format!("let x{i} = {i};\n")).collect();
        SymbolNode {
            id: SymbolId(id),
            kind: SymbolKind::Fn,
            name: name.to_string(),
            parent_scope: None,
            contract_hash: [0u8; 32],
            body_hash: [0u8; 32],
            trivia_hash: [0u8; 32],
            raw_source: body,
            trailing_trivia: String::new(),
            byte_range: (0, 10),
            caps: SymbolCaps::default(),
            callees: callees.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    #[test]
    fn condenses_mutual_recursion_scc_and_orders_callees_before_callers() {
        // top (1) -> even (2) <-> odd (3) -> leaf (4)
        // plus orthogonal independent feature (5)
        let nodes = vec![
            sym_node(1, "top_entry", &["is_even"], 4),
            sym_node(2, "is_even", &["is_odd", "base_leaf"], 4),
            sym_node(3, "is_odd", &["is_even"], 4),
            sym_node(4, "base_leaf", &[], 2),
            sym_node(5, "unrelated_ui", &[], 3),
        ];

        let slices = unbraid_dirty_edits(&nodes);
        assert_eq!(
            slices,
            vec![
                vec![SymbolId(4)],
                vec![SymbolId(2), SymbolId(3)],
                vec![SymbolId(1)],
                vec![SymbolId(5)],
            ]
        );
    }

    #[test]
    fn loc_budget_packer_keeps_orthogonal_components_unbraided() {
        let nodes = vec![
            sym_node(10, "api_handler", &["db_query"], 150),
            sym_node(11, "db_query", &[], 150),
            sym_node(12, "theme_color", &[], 20),
        ];
        // 150 + 150 > 250 so connected chain splits into 2 stacked slices [11] -> [10],
        // and orthogonal [12] stays in its own 3rd slice.
        let slices = unbraid_with_loc_budget(&nodes, 250);
        assert_eq!(
            slices,
            vec![vec![SymbolId(11)], vec![SymbolId(10)], vec![SymbolId(12)]]
        );
    }
}
