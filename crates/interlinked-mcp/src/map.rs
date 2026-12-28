//! Fast polyglot symbol extractor, deterministic PageRank repository map,
//! and change-impact / affected-test discovery.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use interlinked_core::json::JsonValue;

const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "dist",
    "build",
    "__pycache__",
    "templates",
];

const MAX_SOURCE_FILE_BYTES: u64 = 512 * 1024;
const PAGERANK_ITERATIONS: usize = 10;
const PAGERANK_DAMPING: f64 = 0.85;
const HUB_KERNEL_FAN_THRESHOLD: usize = 5;
const MAX_EXACT_TREEWIDTH_NODES: usize = 512;
const BITSET_WORDS: usize = 8;

type BitSet512 = [u64; BITSET_WORDS];

#[derive(Debug, Clone, PartialEq)]
pub struct FileSymbols {
    pub rel_path: String,
    pub symbols: Vec<String>,
    pub score: f64,
}

impl FileSymbols {
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert("relPath".to_string(), JsonValue::Str(self.rel_path.clone()));
        root.insert(
            "symbols".to_string(),
            JsonValue::Array(self.symbols.iter().cloned().map(JsonValue::Str).collect()),
        );
        root.insert(
            "score".to_string(),
            JsonValue::Float((self.score * 10_000.0).round() / 10_000.0),
        );
        JsonValue::Object(root)
    }
}

/// Architectural dependency graph topology diagnostics over non-test source modules.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RepoTopology {
    pub scc_cycles: Vec<Vec<String>>,
    pub coupling_hubs: Vec<String>,
    pub shared_kernels: Vec<String>,
    pub treewidth_upper_bound: usize,
}

impl RepoTopology {
    #[must_use]
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert(
            "sccCycles".to_string(),
            JsonValue::Array(
                self.scc_cycles
                    .iter()
                    .map(|comp| {
                        JsonValue::Array(comp.iter().cloned().map(JsonValue::Str).collect())
                    })
                    .collect(),
            ),
        );
        root.insert(
            "couplingHubs".to_string(),
            JsonValue::Array(
                self.coupling_hubs
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        root.insert(
            "sharedKernels".to_string(),
            JsonValue::Array(
                self.shared_kernels
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        root.insert(
            "treewidthUpperBound".to_string(),
            JsonValue::Int(i64::try_from(self.treewidth_upper_bound).unwrap_or(i64::MAX)),
        );
        JsonValue::Object(root)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImpactReport {
    pub changed: Vec<String>,
    pub dependents: Vec<String>,
    pub affected_tests: Vec<String>,
}

impl ImpactReport {
    pub fn to_json(&self) -> JsonValue {
        let mut root = BTreeMap::new();
        root.insert(
            "changed".to_string(),
            JsonValue::Array(self.changed.iter().cloned().map(JsonValue::Str).collect()),
        );
        root.insert(
            "dependents".to_string(),
            JsonValue::Array(
                self.dependents
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        root.insert(
            "affectedTests".to_string(),
            JsonValue::Array(
                self.affected_tests
                    .iter()
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        JsonValue::Object(root)
    }
}

struct ReferenceGraph {
    paths: Vec<String>,
    symbols_by_idx: Vec<Vec<String>>,
    out_edges: Vec<Vec<usize>>,
}

fn build_reference_graph(sources: &BTreeMap<String, String>) -> ReferenceGraph {
    let n = sources.len();
    let paths: Vec<String> = sources.keys().cloned().collect();
    let mut symbols_by_idx: Vec<Vec<String>> = Vec::with_capacity(n);
    let mut tokens_by_idx: Vec<BTreeSet<String>> = Vec::with_capacity(n);
    let mut ident_to_targets: BTreeMap<String, Vec<usize>> = BTreeMap::new();

    for (idx, rel_path) in paths.iter().enumerate() {
        let content = sources.get(rel_path).map(String::as_str).unwrap_or("");
        let symbols = extract_symbols(rel_path, content);
        let tokens = extract_identifier_tokens(content);

        if let Some(stem) = significant_stem(rel_path) {
            ident_to_targets.entry(stem).or_default().push(idx);
        }
        for sym in &symbols {
            if sym.len() >= 3 {
                ident_to_targets.entry(sym.clone()).or_default().push(idx);
            }
        }

        symbols_by_idx.push(symbols);
        tokens_by_idx.push(tokens);
    }

    let mut out_edges: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (src_idx, tokens) in tokens_by_idx.iter().enumerate() {
        let mut targets = BTreeSet::new();
        for tok in tokens {
            if let Some(owners) = ident_to_targets.get(tok) {
                for &dst_idx in owners {
                    if dst_idx != src_idx {
                        targets.insert(dst_idx);
                    }
                }
            }
        }
        if let Some(slot) = out_edges.get_mut(src_idx) {
            *slot = targets.into_iter().collect();
        }
    }

    ReferenceGraph {
        paths,
        symbols_by_idx,
        out_edges,
    }
}

/// Extracts polyglot symbols across `repo_root`, ranks files with deterministic
/// reference-graph PageRank (10 power iterations, damping 0.85), and returns the
/// top `max_files` files.
pub fn build_repo_map(repo_root: &Path, max_files: usize) -> Vec<FileSymbols> {
    if max_files == 0 {
        return Vec::new();
    }
    let sources = collect_source_files(repo_root);
    rank_sources(&sources, max_files)
}

/// Builds both the PageRank symbol map and non-test architectural `RepoTopology` in a single scan.
pub fn build_repo_map_with_topology(
    repo_root: &Path,
    max_files: usize,
) -> (Vec<FileSymbols>, RepoTopology) {
    let sources = collect_source_files(repo_root);
    let files = if max_files == 0 {
        Vec::new()
    } else {
        rank_sources(&sources, max_files)
    };
    let topology = analyze_topology_from_sources(&sources);
    (files, topology)
}

/// Analyzes architectural dependency topology (Tarjan SCC cycles, coupling hubs,
/// shared kernels, and Min-Fill treewidth upper bound) over non-test source modules.
pub fn analyze_repo_topology(repo_root: &Path) -> RepoTopology {
    let sources = collect_source_files(repo_root);
    analyze_topology_from_sources(&sources)
}

fn rank_sources(sources: &BTreeMap<String, String>, max_files: usize) -> Vec<FileSymbols> {
    if max_files == 0 || sources.is_empty() {
        return Vec::new();
    }
    let graph = build_reference_graph(sources);
    let scores = compute_pagerank(&graph.out_edges);

    let mut ranked: Vec<FileSymbols> = graph
        .paths
        .into_iter()
        .zip(graph.symbols_by_idx)
        .zip(scores)
        .map(|((rel_path, symbols), score)| FileSymbols {
            rel_path,
            symbols,
            score,
        })
        .collect();

    ranked.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.rel_path.cmp(&b.rel_path))
    });
    ranked.truncate(max_files);
    ranked
}

fn analyze_topology_from_sources(sources: &BTreeMap<String, String>) -> RepoTopology {
    let prod_sources: BTreeMap<String, String> = sources
        .iter()
        .filter(|(rel_path, _)| !is_test_path(rel_path))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    if prod_sources.is_empty() {
        return RepoTopology::default();
    }

    let graph = build_reference_graph(&prod_sources);
    let scc_cycles = compute_tarjan_scc_cycles(&graph.paths, &graph.out_edges);
    let (coupling_hubs, shared_kernels) = compute_hubs_and_kernels(&graph.paths, &graph.out_edges);
    let treewidth_upper_bound = compute_treewidth_upper_bound(&graph.out_edges);

    RepoTopology {
        scc_cycles,
        coupling_hubs,
        shared_kernels,
        treewidth_upper_bound,
    }
}

#[derive(Debug, Clone, Copy)]
struct TarjanFrame {
    node: usize,
    edge_pos: usize,
}

/// Iterative zero-recursion Tarjan Strongly Connected Components returning all
/// non-trivial cycles (`len >= 2`) deterministically sorted.
fn compute_tarjan_scc_cycles(paths: &[String], out_edges: &[Vec<usize>]) -> Vec<Vec<String>> {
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
                        &mut next_index,
                        &mut index,
                        &mut lowlink,
                        &mut on_stack,
                        &mut tarjan_stack,
                        &mut call_stack,
                    );
                } else if on_stack.get(w).copied().unwrap_or(false)
                    && let (Some(low_v), Some(Some(idx_w))) =
                        (lowlink.get_mut(v), index.get(w).copied())
                {
                    *low_v = (*low_v).min(idx_w);
                }
            } else {
                let _ = call_stack.pop();
                let low_v = lowlink.get(v).copied().unwrap_or(0);
                if let Some(parent) = call_stack.last()
                    && let Some(low_p) = lowlink.get_mut(parent.node)
                {
                    *low_p = (*low_p).min(low_v);
                }
                if index.get(v).copied().flatten() == Some(low_v) {
                    let comp = pop_scc_component(v, paths, &mut tarjan_stack, &mut on_stack);
                    if comp.len() >= 2 {
                        cycles.push(comp);
                    }
                }
            }
        }
    }

    cycles.sort();
    cycles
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

fn compute_hubs_and_kernels(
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

/// Symmetrizes the module dependency graph and computes a Min-Fill / Minimum-Degree
/// treewidth upper bound (`0` for empty/isolated, `1` for trees/forests, `2` for
/// series-parallel DAGs, higher for tangled cliques). Falls back to fast maximum
/// undirected degree when `n > 512`.
fn compute_treewidth_upper_bound(out_edges: &[Vec<usize>]) -> usize {
    let n = out_edges.len();
    if n <= 1 {
        return 0;
    }
    if n > MAX_EXACT_TREEWIDTH_NODES {
        return fast_degree_bound(out_edges);
    }

    let mut adj: Vec<BitSet512> = vec![[0u64; BITSET_WORDS]; n];
    for (u, edges) in out_edges.iter().enumerate() {
        for &v in edges {
            if u != v && v < n {
                if let Some(au) = adj.get_mut(u) {
                    bitset_set(au, v);
                }
                if let Some(av) = adj.get_mut(v) {
                    bitset_set(av, u);
                }
            }
        }
    }

    let mut active = vec![true; n];
    let mut dirty = vec![true; n];
    let mut fills = vec![0usize; n];
    let mut max_width = 0usize;

    for _ in 0..n {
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

fn fast_degree_bound(out_edges: &[Vec<usize>]) -> usize {
    let n = out_edges.len();
    let mut adj: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    for (u, edges) in out_edges.iter().enumerate() {
        for &v in edges {
            if u != v && v < n {
                if let Some(su) = adj.get_mut(u) {
                    su.insert(v);
                }
                if let Some(sv) = adj.get_mut(v) {
                    sv.insert(u);
                }
            }
        }
    }
    adj.iter().map(BTreeSet::len).max().unwrap_or(0)
}

fn select_min_fill_vertex(
    adj: &[BitSet512],
    active: &[bool],
    dirty: &mut [bool],
    fills: &mut [usize],
) -> Option<(usize, usize)> {
    let mut best: Option<(usize, usize, usize)> = None; // (fill, deg, v)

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
            if fill == 0 && deg == 0 {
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
            let already_edge = adj.get(x).is_some_and(|ax| bitset_test(ax, y));
            if !already_edge {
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

/// Computes files depending on `changed_files` and surfaces matching test files.
pub fn compute_impact(repo_root: &Path, changed_files: &[String]) -> ImpactReport {
    let sources = collect_source_files(repo_root);

    let mut changed_set = BTreeSet::new();
    for raw in changed_files {
        let norm = normalize_rel_path(raw);
        if !norm.is_empty() {
            changed_set.insert(norm);
        }
    }

    let mut target_stems: BTreeSet<String> = BTreeSet::new();
    let mut target_symbols: BTreeSet<String> = BTreeSet::new();
    let mut affected_tests: BTreeSet<String> = BTreeSet::new();

    for changed_path in &changed_set {
        if is_test_path(changed_path) {
            affected_tests.insert(changed_path.clone());
        }
        if let Some(stem) = significant_stem(changed_path) {
            target_stems.insert(stem);
        }
        if let Some(content) = sources.get(changed_path) {
            for sym in extract_symbols(changed_path, content) {
                if sym.len() >= 3 {
                    target_symbols.insert(sym);
                }
            }
        }
    }

    let mut dependents = BTreeSet::new();

    for (rel_path, content) in &sources {
        if changed_set.contains(rel_path) {
            continue;
        }
        let tokens = extract_identifier_tokens(content);
        let references_symbol = target_symbols.iter().any(|s| tokens.contains(s));
        let references_stem = target_stems.iter().any(|s| tokens.contains(s));
        let references_path = changed_set.iter().any(|c| content.contains(c.as_str()));

        if references_symbol || references_stem || references_path {
            dependents.insert(rel_path.clone());
            if is_test_path(rel_path) {
                affected_tests.insert(rel_path.clone());
            }
        } else if is_test_path(rel_path) {
            let lower_path = rel_path.to_ascii_lowercase();
            if target_stems
                .iter()
                .any(|stem| lower_path.contains(&stem.to_ascii_lowercase()))
            {
                affected_tests.insert(rel_path.clone());
            }
        }
    }

    ImpactReport {
        changed: changed_set.into_iter().collect(),
        dependents: dependents.into_iter().collect(),
        affected_tests: affected_tests.into_iter().collect(),
    }
}

fn compute_pagerank(out_edges: &[Vec<usize>]) -> Vec<f64> {
    let n = out_edges.len();
    if n == 0 {
        return Vec::new();
    }
    let nf = n as f64;
    let mut ranks = vec![1.0 / nf; n];

    for _ in 0..PAGERANK_ITERATIONS {
        let mut dangling = 0.0_f64;
        for (i, edges) in out_edges.iter().enumerate() {
            if edges.is_empty() {
                dangling += ranks[i];
            }
        }
        let base = (1.0 - PAGERANK_DAMPING) / nf + PAGERANK_DAMPING * dangling / nf;
        let mut next = vec![base; n];

        for (i, edges) in out_edges.iter().enumerate() {
            if !edges.is_empty() {
                let share = PAGERANK_DAMPING * ranks[i] / (edges.len() as f64);
                for &dst in edges {
                    next[dst] += share;
                }
            }
        }
        ranks = next;
    }

    ranks
}

fn collect_source_files(repo_root: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    walk_sources(repo_root, repo_root, &mut out);
    out
}

fn walk_sources(root: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };

    let mut sorted_paths: Vec<(String, PathBuf, bool)> = Vec::new();
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        sorted_paths.push((name, entry.path(), ft.is_dir()));
    }
    sorted_paths.sort_by(|a, b| a.0.cmp(&b.0));

    for (name, path, is_dir) in sorted_paths {
        if is_dir {
            if SKIP_DIRS.iter().any(|&skip| skip == name) {
                continue;
            }
            walk_sources(root, &path, out);
        } else if is_supported_source(&name) {
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            if meta.len() > MAX_SOURCE_FILE_BYTES {
                continue;
            }
            if let Ok(rel) = path.strip_prefix(root)
                && let Ok(text) = fs::read_to_string(&path)
            {
                let rel_posix = rel.to_string_lossy().replace('\\', "/");
                out.insert(rel_posix, text);
            }
        }
    }
}

fn is_supported_source(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    lower.ends_with(".rs")
        || lower.ends_with(".py")
        || lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".js")
        || lower.ends_with(".jsx")
        || lower.ends_with(".mjs")
        || lower.ends_with(".cjs")
        || lower.ends_with(".go")
        || lower.ends_with(".c")
        || lower.ends_with(".h")
        || lower.ends_with(".cpp")
        || lower.ends_with(".cc")
        || lower.ends_with(".cxx")
        || lower.ends_with(".hpp")
}

fn extract_symbols(rel_path: &str, content: &str) -> Vec<String> {
    let lower = rel_path.to_ascii_lowercase();
    let mut syms = Vec::new();
    let mut seen = BTreeSet::new();

    for line in content.lines() {
        let trimmed = line.trim();
        let extracted = if lower.ends_with(".rs") {
            extract_rust_symbol(trimmed)
        } else if lower.ends_with(".py") {
            extract_python_symbol(trimmed)
        } else if lower.ends_with(".ts")
            || lower.ends_with(".tsx")
            || lower.ends_with(".js")
            || lower.ends_with(".jsx")
            || lower.ends_with(".mjs")
            || lower.ends_with(".cjs")
        {
            extract_ts_js_symbol(trimmed)
        } else if lower.ends_with(".go") {
            extract_go_symbol(trimmed)
        } else if lower.ends_with(".c")
            || lower.ends_with(".h")
            || lower.ends_with(".cpp")
            || lower.ends_with(".cc")
            || lower.ends_with(".cxx")
            || lower.ends_with(".hpp")
        {
            extract_c_cpp_symbol(trimmed)
        } else {
            None
        };

        if let Some(name) = extracted
            && seen.insert(name.clone())
        {
            syms.push(name);
        }
    }
    syms
}

fn extract_rust_symbol(trimmed: &str) -> Option<String> {
    for prefix in [
        "pub fn ",
        "pub async fn ",
        "pub const fn ",
        "pub unsafe fn ",
        "pub struct ",
        "pub enum ",
        "pub trait ",
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return take_ident(rest);
        }
    }
    None
}

fn extract_python_symbol(trimmed: &str) -> Option<String> {
    for prefix in ["def ", "async def ", "class "] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return take_ident(rest);
        }
    }
    None
}

fn extract_ts_js_symbol(trimmed: &str) -> Option<String> {
    for prefix in [
        "export function ",
        "export async function ",
        "export default function ",
        "export class ",
        "export default class ",
        "export interface ",
        "export type ",
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return take_ident(rest);
        }
    }
    None
}

fn extract_go_symbol(trimmed: &str) -> Option<String> {
    if let Some(rest) = trimmed.strip_prefix("func ") {
        let rest = rest.trim_start();
        if let Some(after_recv) = rest.strip_prefix('(') {
            let close = after_recv.find(')')?;
            return take_ident(after_recv.get(close + 1..)?.trim_start());
        }
        return take_ident(rest);
    }
    if let Some(rest) = trimmed.strip_prefix("type ") {
        return take_ident(rest);
    }
    None
}

fn extract_c_cpp_symbol(trimmed: &str) -> Option<String> {
    if trimmed.starts_with('#') || trimmed.starts_with("//") || trimmed.starts_with("/*") {
        return None;
    }
    for prefix in ["struct ", "class ", "enum ", "enum class "] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return take_ident(rest);
        }
    }
    // Function definition/prototype heuristic: `<ret> <name>(...)` ending with `{`, `}`, or `;`
    if let Some(paren_idx) = trimmed.find('(')
        && trimmed
            .get(paren_idx + 1..)
            .is_some_and(|s| s.contains(')'))
        && (trimmed.ends_with('{') || trimmed.ends_with('}') || trimmed.ends_with(';'))
    {
        let before = trimmed.get(..paren_idx)?.trim_end();
        let candidate = before
            .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .next()?;
        let has_return_prefix = before
            .strip_suffix(candidate)
            .is_some_and(|prefix| !prefix.trim().is_empty() && !prefix.contains('='));
        if has_return_prefix
            && !candidate.is_empty()
            && !matches!(
                candidate,
                "if" | "for" | "while" | "switch" | "return" | "else" | "catch" | "sizeof"
            )
            && candidate
                .as_bytes()
                .first()
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        {
            return Some(candidate.to_string());
        }
    }
    None
}

fn take_ident(s: &str) -> Option<String> {
    let trimmed = s.trim_start();
    let end = trimmed
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(trimmed.len());
    let ident = trimmed.get(..end)?;
    if ident.is_empty() {
        return None;
    }
    let first = ident.as_bytes().first().copied()?;
    if first.is_ascii_alphabetic() || first == b'_' {
        Some(ident.to_string())
    } else {
        None
    }
}

fn extract_identifier_tokens(content: &str) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    let bytes = content.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if i - start >= 2
                && let Ok(tok) = std::str::from_utf8(&bytes[start..i])
            {
                set.insert(tok.to_string());
            }
        } else {
            i += 1;
        }
    }
    set
}

fn significant_stem(rel_path: &str) -> Option<String> {
    let stem = Path::new(rel_path).file_stem()?.to_str()?;
    let lower = stem.to_ascii_lowercase();
    if stem.len() < 3
        || matches!(
            lower.as_str(),
            "lib" | "mod" | "main" | "index" | "__init__" | "app" | "util" | "utils"
        )
    {
        return None;
    }
    Some(stem.to_string())
}

fn normalize_rel_path(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    replaced.trim_start_matches("./").to_string()
}

fn is_test_path(rel_posix: &str) -> bool {
    let lower = rel_posix.to_ascii_lowercase();
    if lower.starts_with("tests/") || lower.contains("/tests/") {
        return true;
    }
    let file_name = Path::new(&lower)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    file_name.starts_with("test_")
        || file_name.contains("_test.")
        || file_name.contains(".test.")
        || file_name.contains(".spec.")
        || file_name.contains("_spec.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(label: &str) -> Self {
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "interlinked-mcp-map-{label}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn pagerank_prioritizes_heavily_referenced_core_module() {
        let dir = TempDir::new("pagerank");
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::write(
            dir.path().join("src/engine.rs"),
            "pub struct CoreEngine {}\npub fn run_engine() {}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/alpha.rs"),
            "pub fn alpha() { let _ = CoreEngine {}; run_engine(); }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/beta.rs"),
            "pub fn beta() { run_engine(); }\n",
        )
        .unwrap();
        fs::write(dir.path().join("src/leaf.rs"), "pub fn lonely() {}\n").unwrap();

        let map = build_repo_map(dir.path(), 10);
        assert_eq!(map.len(), 4);
        assert_eq!(map[0].rel_path, "src/engine.rs");
        assert!(map[0].symbols.contains(&"CoreEngine".to_string()));
        assert!(map[0].symbols.contains(&"run_engine".to_string()));
        assert!(map[0].score > map[3].score);

        // Respects max_files limit
        assert_eq!(build_repo_map(dir.path(), 2).len(), 2);
    }

    #[test]
    fn extracts_polyglot_symbols_and_computes_impact_with_tests() {
        let dir = TempDir::new("impact");
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::create_dir_all(dir.path().join("tests")).unwrap();

        fs::write(
            dir.path().join("src/parser.py"),
            "class TokenParser:\n    pass\ndef parse_stream(x):\n    return x\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/client.ts"),
            "export interface ParseConfig {}\nexport function callParser() { return parse_stream(1); }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/server.go"),
            "type Server struct{}\nfunc (s *Server) Handle() {}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/native.c"),
            "struct Packet { int len; };\nint decode_packet(int x) { return x; }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("tests/test_parser.py"),
            "def test_ok():\n    assert TokenParser is not None\n",
        )
        .unwrap();

        let map = build_repo_map(dir.path(), 20);
        let by_path: BTreeMap<String, Vec<String>> =
            map.into_iter().map(|f| (f.rel_path, f.symbols)).collect();
        assert!(by_path["src/parser.py"].contains(&"TokenParser".to_string()));
        assert!(by_path["src/parser.py"].contains(&"parse_stream".to_string()));
        assert!(by_path["src/client.ts"].contains(&"ParseConfig".to_string()));
        assert!(by_path["src/client.ts"].contains(&"callParser".to_string()));
        assert!(by_path["src/server.go"].contains(&"Server".to_string()));
        assert!(by_path["src/server.go"].contains(&"Handle".to_string()));
        assert!(by_path["src/native.c"].contains(&"Packet".to_string()));
        assert!(by_path["src/native.c"].contains(&"decode_packet".to_string()));

        let impact = compute_impact(dir.path(), &["src/parser.py".to_string()]);
        assert_eq!(impact.changed, vec!["src/parser.py"]);
        assert!(impact.dependents.contains(&"src/client.ts".to_string()));
        assert!(
            impact
                .dependents
                .contains(&"tests/test_parser.py".to_string())
        );
        assert!(
            impact
                .affected_tests
                .contains(&"tests/test_parser.py".to_string())
        );
        assert!(impact.to_json().get("affectedTests").is_some());
    }

    #[test]
    fn topology_detects_tarjan_scc_cycles_hubs_shared_kernels_and_treewidth() {
        // 1. Isolated nodes -> treewidth 0
        let iso = TempDir::new("topo-iso");
        fs::create_dir_all(iso.path().join("src")).unwrap();
        fs::write(iso.path().join("src/one.rs"), "pub fn alpha_one() {}\n").unwrap();
        fs::write(iso.path().join("src/two.rs"), "pub fn beta_two() {}\n").unwrap();
        let iso_topo = analyze_repo_topology(iso.path());
        assert_eq!(iso_topo.treewidth_upper_bound, 0);
        assert!(iso_topo.scc_cycles.is_empty());

        // 2. Tree / Star graph with 5 callers -> shared kernel (fan_in >= 5, fan_out == 0), treewidth == 1
        let star = TempDir::new("topo-star");
        fs::create_dir_all(star.path().join("src")).unwrap();
        fs::write(
            star.path().join("src/kernel.rs"),
            "pub fn shared_primitive() {}\n",
        )
        .unwrap();
        for idx in 0..5 {
            fs::write(
                star.path().join(format!("src/caller_{idx}.rs")),
                format!("pub fn run_caller_{idx}() {{ shared_primitive(); }}\n"),
            )
            .unwrap();
        }
        let star_topo = analyze_repo_topology(star.path());
        assert_eq!(star_topo.treewidth_upper_bound, 1);
        assert!(star_topo.scc_cycles.is_empty());
        assert_eq!(star_topo.shared_kernels, vec!["src/kernel.rs".to_string()]);
        assert!(star_topo.coupling_hubs.is_empty());

        // 3. Series-parallel diamond + 2-cycle + test-path exclusion -> treewidth == 2, scc_cycles has prod cycle only
        let diamond = TempDir::new("topo-diamond");
        fs::create_dir_all(diamond.path().join("src")).unwrap();
        fs::create_dir_all(diamond.path().join("tests")).unwrap();
        fs::write(
            diamond.path().join("src/top.rs"),
            "pub fn top_entry() { left_step(); right_step(); }\n",
        )
        .unwrap();
        fs::write(
            diamond.path().join("src/left.rs"),
            "pub fn left_step() { right_step(); bottom_sink(); }\n",
        )
        .unwrap();
        fs::write(
            diamond.path().join("src/right.rs"),
            "pub fn right_step() { left_step(); bottom_sink(); }\n",
        )
        .unwrap();
        fs::write(
            diamond.path().join("src/bottom.rs"),
            "pub fn bottom_sink() {}\n",
        )
        .unwrap();
        // Test file referencing top_entry MUST NOT create a prod cycle even if top mentioned test symbol
        fs::write(
            diamond.path().join("tests/test_diamond.rs"),
            "pub fn test_cycle() { top_entry(); }\n",
        )
        .unwrap();

        let diamond_topo = analyze_repo_topology(diamond.path());
        assert_eq!(
            diamond_topo.scc_cycles,
            vec![vec!["src/left.rs".to_string(), "src/right.rs".to_string()]]
        );
        // Note: K4 minus (top, bottom) has chord (left, right), which is two triangles sharing an edge -> treewidth 2!
        assert_eq!(diamond_topo.treewidth_upper_bound, 2);

        // 4. Coupling hub (fan_in >= 5 && fan_out >= 5) + K4 clique (treewidth >= 3)
        let hub_dir = TempDir::new("topo-hub");
        fs::create_dir_all(hub_dir.path().join("src")).unwrap();
        for idx in 0..5 {
            fs::write(
                hub_dir.path().join(format!("src/dep_{idx}.rs")),
                format!("pub fn dep_fn_{idx}() {{}}\n"),
            )
            .unwrap();
            fs::write(
                hub_dir.path().join(format!("src/use_{idx}.rs")),
                format!("pub fn use_fn_{idx}() {{ central_god_hub(); }}\n"),
            )
            .unwrap();
        }
        fs::write(
            hub_dir.path().join("src/hub.rs"),
            "pub fn central_god_hub() { dep_fn_0(); dep_fn_1(); dep_fn_2(); dep_fn_3(); dep_fn_4(); }\n",
        )
        .unwrap();
        let hub_topo = analyze_repo_topology(hub_dir.path());
        assert_eq!(hub_topo.coupling_hubs, vec!["src/hub.rs".to_string()]);
        assert!(hub_topo.shared_kernels.is_empty());

        // K4 clique -> treewidth 3
        let clique = TempDir::new("topo-k4");
        fs::create_dir_all(clique.path().join("src")).unwrap();
        for (name, body) in [
            (
                "src/m1.rs",
                "pub fn fn_m1() { fn_m2(); fn_m3(); fn_m4(); }\n",
            ),
            (
                "src/m2.rs",
                "pub fn fn_m2() { fn_m1(); fn_m3(); fn_m4(); }\n",
            ),
            (
                "src/m3.rs",
                "pub fn fn_m3() { fn_m1(); fn_m2(); fn_m4(); }\n",
            ),
            (
                "src/m4.rs",
                "pub fn fn_m4() { fn_m1(); fn_m2(); fn_m3(); }\n",
            ),
        ] {
            fs::write(clique.path().join(name), body).unwrap();
        }
        let k4_topo = analyze_repo_topology(clique.path());
        assert_eq!(k4_topo.treewidth_upper_bound, 3);
        assert_eq!(k4_topo.scc_cycles.len(), 1);
        assert_eq!(k4_topo.scc_cycles[0].len(), 4);
    }
}
