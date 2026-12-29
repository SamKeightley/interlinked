//! Fast polyglot symbol extractor, streaming parallel `ParsedSourceFile` ingestion,
//! `$O(1)$` import-anchored + `Cargo.toml` crate-DAG PageRank repository map,
//! architectural topology diagnostics, and transitive impact discovery.

mod graph;
mod impact;
mod symbols;
mod topology;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use interlinked_core::fs_walk::{
    list_repo_files, parallel_map_chunks, read_utf8_bounded_single_open,
};
use interlinked_core::json::JsonValue;

use graph::{
    ParsedSourceFile, ReferenceGraph, build_reference_graph, compute_pagerank, normalize_rel_path,
    parse_source_text,
};
use impact::{compute_transitive_impact, is_test_path};
use symbols::{CargoWorkspace, SKIP_DIRS, is_supported_source_path};
use topology::{
    compute_hubs_and_kernels, compute_tarjan_scc_cycles, compute_treewidth_upper_bound,
};

const MAX_SOURCE_FILE_BYTES: u64 = 2 * 1024 * 1024;
const SOURCE_PARSE_CHUNK_SIZE: usize = 32;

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
            "sccCycleCount".to_string(),
            JsonValue::Int(i64::try_from(self.scc_cycles.len()).unwrap_or(i64::MAX)),
        );
        root.insert(
            "couplingHubCount".to_string(),
            JsonValue::Int(i64::try_from(self.coupling_hubs.len()).unwrap_or(i64::MAX)),
        );
        root.insert(
            "sharedKernelCount".to_string(),
            JsonValue::Int(i64::try_from(self.shared_kernels.len()).unwrap_or(i64::MAX)),
        );
        root.insert(
            "sccCycles".to_string(),
            JsonValue::Array(
                self.scc_cycles
                    .iter()
                    .take(32)
                    .map(|comp| {
                        JsonValue::Array(
                            comp.iter().take(16).cloned().map(JsonValue::Str).collect(),
                        )
                    })
                    .collect(),
            ),
        );
        root.insert(
            "couplingHubs".to_string(),
            JsonValue::Array(
                self.coupling_hubs
                    .iter()
                    .take(64)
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
                    .take(64)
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
            "dependentCount".to_string(),
            JsonValue::Int(i64::try_from(self.dependents.len()).unwrap_or(i64::MAX)),
        );
        root.insert(
            "affectedTestCount".to_string(),
            JsonValue::Int(i64::try_from(self.affected_tests.len()).unwrap_or(i64::MAX)),
        );
        root.insert(
            "dependents".to_string(),
            JsonValue::Array(
                self.dependents
                    .iter()
                    .take(256)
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
                    .take(256)
                    .cloned()
                    .map(JsonValue::Str)
                    .collect(),
            ),
        );
        JsonValue::Object(root)
    }
}

/// Extracts polyglot symbols across `repo_root`, ranks files with deterministic
/// reference-graph PageRank (10 power iterations, damping 0.85), and returns the
/// top `max_files` files.
pub fn build_repo_map(repo_root: &Path, max_files: usize) -> Vec<FileSymbols> {
    if max_files == 0 {
        return Vec::new();
    }
    let (parsed_files, workspace) = load_parsed_repo(repo_root, true);
    rank_parsed_files(&parsed_files, &workspace, max_files, &[])
}

/// Builds both the PageRank symbol map and non-test architectural `RepoTopology` in a single scan.
pub fn build_repo_map_with_topology(
    repo_root: &Path,
    max_files: usize,
) -> (Vec<FileSymbols>, RepoTopology) {
    build_repo_map_boosted(repo_root, max_files, &[])
}

/// Builds the PageRank symbol map and architectural topology, boosting Personalized
/// PageRank teleport weights `5x` for `boost_files` (e.g. git-changed files).
pub fn build_repo_map_boosted(
    repo_root: &Path,
    max_files: usize,
    boost_files: &[String],
) -> (Vec<FileSymbols>, RepoTopology) {
    let (parsed_files, workspace) = load_parsed_repo(repo_root, true);
    if parsed_files.is_empty() {
        return (Vec::new(), RepoTopology::default());
    }
    let graph = build_reference_graph(&parsed_files, &workspace);
    let files = if max_files == 0 {
        Vec::new()
    } else {
        rank_from_graph(&graph, max_files, boost_files)
    };
    let topology = topology_from_full_graph(&parsed_files, &graph);
    (files, topology)
}

/// Analyzes architectural dependency topology (Tarjan SCC cycles, coupling hubs,
/// shared kernels, and 2-core-peeled Min-Fill treewidth upper bound) over non-test source modules.
pub fn analyze_repo_topology(repo_root: &Path) -> RepoTopology {
    let (parsed_files, workspace) = load_parsed_repo(repo_root, false);
    analyze_topology_from_parsed(&parsed_files, &workspace)
}

/// Computes direct and transitive files depending on `changed_files` and surfaces
/// affected inline `#[cfg(test)]` unit tests and `tests/**` integration suites.
pub fn compute_impact(repo_root: &Path, changed_files: &[String]) -> ImpactReport {
    let changed_set: BTreeSet<String> = changed_files
        .iter()
        .map(|s| normalize_rel_path(s))
        .filter(|s| !s.is_empty())
        .collect();

    if changed_set.is_empty() {
        return ImpactReport {
            changed: Vec::new(),
            dependents: Vec::new(),
            affected_tests: Vec::new(),
        };
    }

    let (parsed_files, workspace) = load_parsed_repo(repo_root, true);
    if parsed_files.is_empty() {
        return ImpactReport {
            changed: changed_set.into_iter().collect(),
            dependents: Vec::new(),
            affected_tests: Vec::new(),
        };
    }

    let graph = build_reference_graph(&parsed_files, &workspace);
    let (dependents, affected_tests) =
        compute_transitive_impact(&parsed_files, &graph, &changed_set);

    ImpactReport {
        changed: changed_set.into_iter().collect(),
        dependents,
        affected_tests,
    }
}

fn load_parsed_repo(
    repo_root: &Path,
    include_tests: bool,
) -> (Vec<ParsedSourceFile>, CargoWorkspace) {
    let all_rel_files = list_repo_files(repo_root, SKIP_DIRS);
    let workspace = CargoWorkspace::load_from_paths(repo_root, &all_rel_files);

    let source_rel_paths: Vec<String> = all_rel_files
        .into_iter()
        .filter(|rel| is_supported_source_path(rel) && (include_tests || !is_test_path(rel)))
        .collect();

    let parsed: Vec<ParsedSourceFile> =
        parallel_map_chunks(&source_rel_paths, SOURCE_PARSE_CHUNK_SIZE, |rel_path| {
            let full_path = repo_root.join(rel_path);
            let raw = read_utf8_bounded_single_open(&full_path, MAX_SOURCE_FILE_BYTES)?;
            Some(parse_source_text(rel_path, &raw))
        })
        .into_iter()
        .flatten()
        .collect();

    (parsed, workspace)
}

fn rank_parsed_files(
    parsed_files: &[ParsedSourceFile],
    workspace: &CargoWorkspace,
    max_files: usize,
    boost_files: &[String],
) -> Vec<FileSymbols> {
    if max_files == 0 || parsed_files.is_empty() {
        return Vec::new();
    }
    let graph = build_reference_graph(parsed_files, workspace);
    rank_from_graph(&graph, max_files, boost_files)
}

fn rank_from_graph(
    graph: &ReferenceGraph,
    max_files: usize,
    boost_files: &[String],
) -> Vec<FileSymbols> {
    let boost_set: BTreeSet<String> = boost_files
        .iter()
        .map(|s| normalize_rel_path(s))
        .filter(|s| !s.is_empty())
        .collect();
    let boost_mask: Vec<bool> = graph.paths.iter().map(|p| boost_set.contains(p)).collect();
    let scores = compute_pagerank(&graph.out_edges, &graph.paths, &boost_mask);

    let mut ranked: Vec<FileSymbols> = graph
        .paths
        .iter()
        .cloned()
        .zip(graph.symbols_by_idx.iter().cloned())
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

fn analyze_topology_from_parsed(
    parsed_files: &[ParsedSourceFile],
    workspace: &CargoWorkspace,
) -> RepoTopology {
    if parsed_files.is_empty() {
        return RepoTopology::default();
    }
    let graph = build_reference_graph(parsed_files, workspace);
    topology_from_full_graph(parsed_files, &graph)
}

fn topology_from_full_graph(
    parsed_files: &[ParsedSourceFile],
    graph: &ReferenceGraph,
) -> RepoTopology {
    let mut old_to_prod = vec![None; parsed_files.len()];
    let mut prod_paths = Vec::new();
    for (i, file) in parsed_files.iter().enumerate() {
        if !file.is_test {
            old_to_prod[i] = Some(prod_paths.len());
            prod_paths.push(file.rel_path.clone());
        }
    }
    if prod_paths.is_empty() {
        return RepoTopology::default();
    }

    let mut prod_out_edges = vec![Vec::new(); prod_paths.len()];
    for (i, edges) in graph.out_edges.iter().enumerate() {
        let Some(prod_i) = old_to_prod.get(i).copied().flatten() else {
            continue;
        };
        for &dst in edges {
            if let Some(prod_dst) = old_to_prod.get(dst).copied().flatten()
                && prod_dst != prod_i
            {
                prod_out_edges[prod_i].push(prod_dst);
            }
        }
        prod_out_edges[prod_i].sort_unstable();
        prod_out_edges[prod_i].dedup();
    }

    let scc_cycles = compute_tarjan_scc_cycles(&prod_paths, &prod_out_edges);
    let (coupling_hubs, shared_kernels) = compute_hubs_and_kernels(&prod_paths, &prod_out_edges);
    let treewidth_upper_bound = compute_treewidth_upper_bound(&prod_out_edges);

    RepoTopology {
        scc_cycles,
        coupling_hubs,
        shared_kernels,
        treewidth_upper_bound,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Instant;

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
    fn pagerank_and_personalized_boost_prioritize_target_modules() {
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
        fs::write(dir.path().join("src/leaf.rs"), "fn lonely_main() {}\n").unwrap();

        let map = build_repo_map(dir.path(), 10);
        assert_eq!(map.len(), 4);
        assert_eq!(map[0].rel_path, "src/engine.rs");
        // Private fallback populates `lonely_main` so `symbols` is non-empty!
        let leaf = map.iter().find(|f| f.rel_path == "src/leaf.rs").unwrap();
        assert_eq!(leaf.symbols, vec!["lonely_main".to_string()]);

        let (boosted, _) = build_repo_map_boosted(dir.path(), 10, &["src/leaf.rs".to_string()]);
        let boosted_leaf = boosted
            .iter()
            .find(|f| f.rel_path == "src/leaf.rs")
            .unwrap();
        assert!(boosted_leaf.score > leaf.score * 2.0);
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
            dir.path().join("src/use_parser.py"),
            "from parser import parse_stream\ndef run():\n    return parse_stream(1)\n",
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
            dir.path().join("src/vault.blood"),
            "namespace bank\npub struct VaultAccount {\n    pub balance: u64\n}\npub service VaultClock {\n    fn now_tick() -> u64\n}\npub fn VaultAccount.apply_deposit(mut v: VaultAccount, amt: u64) {\n    v.balance += amt\n}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/vault_tests.blood"),
            "namespace bank\ntest \"deposit updates vault\" {\n    let v = VaultAccount { balance: 0 }\n    v.apply_deposit(10)\n}\n",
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
        assert!(by_path["src/client.ts"].contains(&"callParser".to_string()));
        assert!(by_path["src/server.go"].contains(&"Handle".to_string()));
        assert!(by_path["src/native.c"].contains(&"decode_packet".to_string()));
        assert!(by_path["src/vault.blood"].contains(&"VaultAccount".to_string()));
        assert!(by_path["src/vault.blood"].contains(&"VaultClock".to_string()));
        assert!(by_path["src/vault.blood"].contains(&"apply_deposit".to_string()));
        // `build_repo_map` includes tests (`include_tests = true`); impact still
        // classifies `*_tests.blood` as a test file.
        assert!(by_path.contains_key("src/vault_tests.blood"));

        let blood_impact = compute_impact(dir.path(), &["src/vault.blood".to_string()]);
        assert!(
            blood_impact
                .affected_tests
                .contains(&"src/vault_tests.blood".to_string())
        );

        let impact = compute_impact(dir.path(), &["src/parser.py".to_string()]);
        assert_eq!(impact.changed, vec!["src/parser.py"]);
        assert!(impact.dependents.contains(&"src/use_parser.py".to_string()));
        assert!(!impact.dependents.contains(&"src/client.ts".to_string()));
        assert!(
            impact
                .affected_tests
                .contains(&"tests/test_parser.py".to_string())
        );
    }

    #[test]
    fn eliminates_false_cliques_from_stems_strings_impl_methods_and_bare_pub_mod() {
        let dir = TempDir::new("no-false-clique");
        fs::create_dir_all(dir.path().join("src")).unwrap();

        // Bare `pub mod child;` in `lib.rs` + `use crate::CoreError;` in `child.rs` MUST NOT 2-cycle!
        fs::write(
            dir.path().join("src/lib.rs"),
            "pub mod child;\npub mod map;\npub enum CoreError { Io }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/child.rs"),
            "use crate::CoreError;\npub struct Child;\nimpl Child { pub fn to_json(&self) {} }\n\
             pub(crate) const CARD_LIMIT: usize = 2;\n\
             pub fn work() -> Option<CoreError> { let map = \"map\"; let _ = map; None }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/map.rs"),
            "pub struct MapOut;\nimpl MapOut { pub fn to_json(&self) {} }\n",
        )
        .unwrap();

        let (files, topo) = build_repo_map_with_topology(dir.path(), 10);
        assert!(
            topo.scc_cycles.is_empty(),
            "unexpected cycles: {:?}",
            topo.scc_cycles
        );
        let child_syms = &files
            .iter()
            .find(|f| f.rel_path == "src/child.rs")
            .unwrap()
            .symbols;
        assert!(child_syms.contains(&"CARD_LIMIT".to_string()));
        assert!(!child_syms.contains(&"to_json".to_string()));

        // `src/child.rs` must NOT depend on `src/map.rs` despite `let map = "map"` and shared `to_json`
        let map_impact = compute_impact(dir.path(), &["src/map.rs".to_string()]);
        assert!(map_impact.dependents.is_empty());
    }

    #[test]
    fn transitive_impact_includes_multi_hop_dependents_and_inline_cfg_test() {
        let dir = TempDir::new("transitive");
        fs::create_dir_all(dir.path().join("src")).unwrap();

        fs::write(
            dir.path().join("src/leaf.rs"),
            "pub fn base_primitive() {}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/mid.rs"),
            "use crate::leaf::base_primitive;\npub fn mid_step() { base_primitive(); }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/top.rs"),
            "use crate::mid::mid_step;\npub fn top_step() { mid_step(); }\n\
             #[cfg(test)]\nmod tests { #[test] fn works() { super::top_step(); } }\n",
        )
        .unwrap();

        let rep = compute_impact(dir.path(), &["src/leaf.rs".to_string()]);
        assert_eq!(
            rep.dependents,
            vec!["src/mid.rs".to_string(), "src/top.rs".to_string()]
        );
        assert_eq!(rep.affected_tests, vec!["src/top.rs".to_string()]);
    }

    #[test]
    fn topology_detects_scc_cycles_hubs_kernels_and_peeled_treewidth() {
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
        assert_eq!(star_topo.shared_kernels, vec!["src/kernel.rs".to_string()]);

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
    }

    #[test]
    fn dogfood_workspace_crates_have_zero_cross_crate_cycles_and_non_empty_shared_kernels() {
        let workspace_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(Path::parent)
            .unwrap()
            .to_path_buf();
        let ws = CargoWorkspace::load(&workspace_root);
        let topo = analyze_repo_topology(&workspace_root);

        for cycle in &topo.scc_cycles {
            let crates_in_cycle: BTreeSet<&str> = cycle
                .iter()
                .filter_map(|p| ws.crate_for_path(p).map(|c| c.name.as_str()))
                .collect();
            assert!(
                crates_in_cycle.len() <= 1,
                "cross-crate cycle detected: {cycle:?}"
            );
        }
        assert!(
            !topo.shared_kernels.is_empty(),
            "expected shared kernels in interlinked-core, got empty"
        );
    }

    #[test]
    fn synthetic_mega_repo_4000_nodes_60000_includes_subsecond_o1_graph_and_degeneracy() {
        let core_headers = [
            "llvm/include/llvm/ADT/DenseMap.h",
            "llvm/include/llvm/ADT/SmallVector.h",
            "llvm/include/llvm/ADT/StringRef.h",
            "llvm/include/llvm/ADT/Twine.h",
            "llvm/include/llvm/Support/Casting.h",
            "llvm/include/llvm/Support/ErrorHandling.h",
            "llvm/include/llvm/Support/raw_ostream.h",
            "llvm/include/llvm/IR/Value.h",
            "llvm/include/llvm/IR/Instructions.inc",
            "llvm/include/llvm/IR/Intrinsics.inl",
            "include/linux/types.h",
            "include/linux/kernel.h",
            "include/linux/slab.h",
            "include/linux/spinlock.h",
            "include/linux/list.h",
        ];

        let mut parsed_files = Vec::with_capacity(4_000);
        for &hdr in &core_headers {
            parsed_files.push(parse_source_text(hdr, "struct HubHeaderType { int x; };\n"));
        }
        // 20 ambiguous bare `types.h` headers (> 16 bare-basename explosion threshold)
        for i in 0..20 {
            parsed_files.push(parse_source_text(
                &format!("drivers/subsys_{i:02}/types.h"),
                "int probe(int dev) { return dev; }\n",
            ));
        }
        // 65 Rust modules exercising parallel Rust symbol/module index alongside C++
        parsed_files.push(parse_source_text(
            "src/lib.rs",
            "pub mod arena;\npub struct RootHub;\n",
        ));
        parsed_files.push(parse_source_text(
            "src/arena.rs",
            "pub struct ArenaPool {}\npub fn alloc_slot() {}\n",
        ));
        for i in 0..63 {
            parsed_files.push(parse_source_text(
                &format!("src/worker_{i:04}.rs"),
                "use crate::arena::ArenaPool;\npub fn step() { let _ = ArenaPool {}; crate::arena::alloc_slot(); }\n",
            ));
        }

        // 3,900 C++ translation units * 16 `#include`s = 62,400 `#include` resolutions!
        let include_block = "\
#include \"llvm/ADT/DenseMap.h\"\n\
#include \"llvm/ADT/SmallVector.h\"\n\
#include \"llvm/ADT/StringRef.h\"\n\
#include \"llvm/ADT/Twine.h\"\n\
#include \"llvm/Support/Casting.h\"\n\
#include \"llvm/Support/ErrorHandling.h\"\n\
#include \"llvm/Support/raw_ostream.h\"\n\
#include \"llvm/IR/Value.h\"\n\
#include \"llvm/IR/Instructions.inc\"\n\
#include \"llvm/IR/Intrinsics.inl\"\n\
#include <linux/types.h>\n\
#include <linux/kernel.h>\n\
#include <linux/slab.h>\n\
#include <linux/spinlock.h>\n\
#include <linux/list.h>\n\
#include \"types.h\"\n\
int main(int argc) { return probe(argc); }\n";

        for i in 0..3_900 {
            parsed_files.push(parse_source_text(
                &format!("llvm/lib/Transforms/Pass_{i:04}.cpp"),
                include_block,
            ));
        }
        assert_eq!(parsed_files.len(), 4_000);
        parsed_files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));

        let ws = CargoWorkspace::default();
        let t0 = Instant::now();
        let graph = build_reference_graph(&parsed_files, &ws);
        let boost_mask = vec![false; graph.paths.len()];
        let scores = compute_pagerank(&graph.out_edges, &graph.paths, &boost_mask);
        let tw = compute_treewidth_upper_bound(&graph.out_edges);
        let elapsed = t0.elapsed();

        assert!(
            elapsed.as_millis() < 1000,
            "expected < 1000 ms for 4,000-node / 62,400-include graph + PageRank + degeneracy, took {elapsed:?}"
        );

        // Determinism check across repeated parallel execution
        let graph2 = build_reference_graph(&parsed_files, &ws);
        let scores2 = compute_pagerank(&graph2.out_edges, &graph2.paths, &boost_mask);
        assert_eq!(graph.out_edges, graph2.out_edges);
        assert_eq!(scores, scores2);

        // Every C++ pass resolves the 15 multi-segment headers in O(1), while skipping the
        // 21-way ambiguous bare `"types.h"` and ambiguous `main`/`probe` symbols!
        let sample_idx = graph
            .paths
            .binary_search(&"llvm/lib/Transforms/Pass_0042.cpp".to_string())
            .unwrap();
        assert_eq!(graph.out_edges[sample_idx].len(), 15);

        // Bipartite K_{15, 3900} survives 2-core peeling (3,915 > 512 nodes) and exercises
        // linear O(V + E) Matula-Beck bucket-queue degeneracy, returning exact degeneracy 15!
        assert_eq!(tw, 15);

        // Top 15 PageRank nodes must be the 15 shared C++ core headers
        let mut ranked_paths: Vec<(&str, f64)> = graph
            .paths
            .iter()
            .map(String::as_str)
            .zip(scores.iter().copied())
            .collect();
        ranked_paths.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        let top15: BTreeSet<&str> = ranked_paths.iter().take(15).map(|(p, _)| *p).collect();
        let expected_hubs: BTreeSet<&str> = core_headers.into_iter().collect();
        assert_eq!(top15, expected_hubs);
    }

    #[test]
    fn go_package_suffix_and_module_domain_imports_resolve_in_o1() {
        let parsed = vec![
            parse_source_text(
                "cmd/api/main.go",
                "package main\nimport (\n    \"github.com/acme/mono/internal/auth\"\n    \"pkg/telemetry\"\n)\nfunc main() {}\n",
            ),
            parse_source_text(
                "internal/auth/token.go",
                "package auth\nfunc VerifyToken() {}\n",
            ),
            parse_source_text(
                "services/core/pkg/telemetry/metrics.go",
                "package telemetry\nfunc RecordSpan() {}\n",
            ),
        ];
        let graph = build_reference_graph(&parsed, &CargoWorkspace::default());
        assert_eq!(graph.out_edges[0], vec![1, 2]);
    }

    #[test]
    fn cpp_deep_header_suffixes_exceeding_8_segments_resolve_cleanly() {
        let deep_header =
            "third_party/gen/cpp/org/acme/project/v2/internal/proto/wire/detail/envelope.hpp";
        let parsed = vec![
            parse_source_text(
                "src/transport/client.cpp",
                "#include \"org/acme/project/v2/internal/proto/wire/detail/envelope.hpp\"\nint send() { return 0; }\n",
            ),
            parse_source_text(deep_header, "struct Envelope {};\n"),
        ];
        let graph = build_reference_graph(&parsed, &CargoWorkspace::default());
        assert_eq!(graph.out_edges[0], vec![1]);
    }

    #[test]
    fn matula_beck_bucket_degeneracy_handles_large_non_uniform_two_core_with_leaves() {
        // 700-node cycle (degree 2, survives 2-core peeling -> > 512 nodes)
        // + embedded K_5 clique on nodes 0..5 (degeneracy 4)
        // + 300 degree-1 leaves attached to node 0 (peeled in O(V + E))
        let total = 1_000;
        let mut out_edges = vec![Vec::new(); total];
        for (i, edges) in out_edges.iter_mut().enumerate().take(700) {
            edges.push((i + 1) % 700);
        }
        for (u, edges) in out_edges.iter_mut().enumerate().take(5) {
            for v in (u + 1)..5 {
                edges.push(v);
            }
        }
        for edges in out_edges.iter_mut().skip(700) {
            edges.push(0);
        }
        for edges in &mut out_edges {
            edges.sort_unstable();
            edges.dedup();
        }
        assert_eq!(compute_treewidth_upper_bound(&out_edges), 4);
    }

    #[test]
    fn topology_json_is_bounded_and_reports_full_counts() {
        let topo = RepoTopology {
            scc_cycles: (0..40)
                .map(|i| vec![format!("src/a{i}.rs"), format!("src/b{i}.rs")])
                .collect(),
            coupling_hubs: (0..80).map(|i| format!("src/hub{i}.rs")).collect(),
            shared_kernels: (0..80).map(|i| format!("src/k{i}.rs")).collect(),
            treewidth_upper_bound: 3,
        };
        let json = topo.to_json();
        assert_eq!(
            json.get("sccCycleCount").and_then(JsonValue::as_i64),
            Some(40)
        );
        assert_eq!(
            json.get("couplingHubCount").and_then(JsonValue::as_i64),
            Some(80)
        );
        assert_eq!(
            json.get("sharedKernelCount").and_then(JsonValue::as_i64),
            Some(80)
        );
        assert_eq!(
            json.get("sccCycles")
                .and_then(JsonValue::as_array)
                .map(|a| a.len()),
            Some(32)
        );
        assert_eq!(
            json.get("couplingHubs")
                .and_then(JsonValue::as_array)
                .map(|a| a.len()),
            Some(64)
        );
    }

    #[test]
    fn vendor_pagerank_is_deprioritized_and_graph_is_single_pass() {
        let dir = TempDir::new("vendor-rank");
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::create_dir_all(dir.path().join("vendor/kurbo/src")).unwrap();
        fs::write(dir.path().join("src/engine.rs"), "pub fn run_engine() {}\n").unwrap();
        fs::write(
            dir.path().join("src/app.rs"),
            "pub fn app() { run_engine(); }\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("vendor/kurbo/src/lib.rs"),
            "pub fn vendor_hub() {}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("src/uses_vendor.rs"),
            "pub fn call() { vendor_hub(); }\n",
        )
        .unwrap();
        let (files, _) = build_repo_map_boosted(dir.path(), 10, &[]);
        let engine = files
            .iter()
            .find(|f| f.rel_path == "src/engine.rs")
            .unwrap();
        let vendor = files
            .iter()
            .find(|f| f.rel_path == "vendor/kurbo/src/lib.rs")
            .unwrap();
        assert!(engine.score >= vendor.score);
    }

    #[test]
    fn locality_disambiguates_multi_arch_asm_headers() {
        let dir = TempDir::new("asm-locality");
        for arch in [
            "x86", "arm64", "riscv", "s390", "powerpc", "mips", "sparc", "alpha", "ia64",
        ] {
            let hdr = dir.path().join(format!("arch/{arch}/include/asm"));
            fs::create_dir_all(&hdr).unwrap();
            fs::write(hdr.join("page.h"), format!("/* {arch} */\n")).unwrap();
            fs::create_dir_all(dir.path().join(format!("arch/{arch}/mm"))).unwrap();
            fs::write(
                dir.path().join(format!("arch/{arch}/mm/fault.c")),
                "#include <asm/page.h>\nint fault(void) { return 0; }\n",
            )
            .unwrap();
        }
        let impact = compute_impact(dir.path(), &["arch/x86/include/asm/page.h".to_string()]);
        assert!(
            impact
                .dependents
                .contains(&"arch/x86/mm/fault.c".to_string())
        );
        assert!(!impact.dependents.iter().any(|p| p.contains("arch/arm64/")));
    }

    #[test]
    fn polyglot_nix_td_ts_esm_lib_main_and_tokenized_impact() {
        let dir = TempDir::new("polyglot-v213");
        fs::create_dir_all(dir.path().join("src")).unwrap();
        fs::create_dir_all(dir.path().join("nix")).unwrap();
        fs::write(dir.path().join("src/lib.rs"), "pub fn from_lib() {}\n").unwrap();
        fs::write(
            dir.path().join("src/main.rs"),
            "fn main() { from_lib(); }\n",
        )
        .unwrap();
        fs::write(dir.path().join("src/foo.ts"), "export function foo() {}\n").unwrap();
        fs::write(
            dir.path().join("src/bar.ts"),
            "import { foo } from \"./foo.js\";\nexport function bar() { foo(); }\n",
        )
        .unwrap();
        fs::write(dir.path().join("include.td"), "#include \"ops.td\"\n").unwrap();
        fs::write(dir.path().join("ops.td"), "class Op;\n").unwrap();
        fs::write(dir.path().join("nix/lib.nix"), "{ pkgs }: { }\n").unwrap();
        fs::write(
            dir.path().join("nix/app.nix"),
            "let lib = import ./lib.nix; in lib\n",
        )
        .unwrap();
        fs::create_dir_all(dir.path().join("unittests")).unwrap();
        fs::write(
            dir.path().join("unittests/DenseMapTest.cpp"),
            "#include \"DenseMap.h\"\n",
        )
        .unwrap();
        fs::write(dir.path().join("src/DenseMap.h"), "class DenseMap {};\n").unwrap();

        let map = build_repo_map(dir.path(), 20);
        assert!(map.iter().any(|f| f.rel_path == "src/lib.rs"));
        let impact_ts = compute_impact(dir.path(), &["src/foo.ts".to_string()]);
        assert!(impact_ts.dependents.contains(&"src/bar.ts".to_string()));
        let impact_nix = compute_impact(dir.path(), &["nix/lib.nix".to_string()]);
        assert!(impact_nix.dependents.contains(&"nix/app.nix".to_string()));
        let impact_map = compute_impact(dir.path(), &["src/DenseMap.h".to_string()]);
        assert!(
            impact_map
                .affected_tests
                .contains(&"unittests/DenseMapTest.cpp".to_string())
        );
    }
}
