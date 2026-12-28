//! Fast polyglot symbol extractor, import-anchored + `Cargo.toml` crate-DAG PageRank
//! repository map, architectural topology diagnostics, and transitive impact discovery.

mod graph;
mod symbols;
mod topology;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use interlinked_core::json::JsonValue;

use graph::{
    build_reference_graph, compute_pagerank, compute_transitive_impact, is_test_path,
    normalize_rel_path,
};
use symbols::{CargoWorkspace, SKIP_DIRS, is_c_cpp_path, is_ts_js_path};
use topology::{
    compute_hubs_and_kernels, compute_tarjan_scc_cycles, compute_treewidth_upper_bound,
};

const MAX_SOURCE_FILE_BYTES: u64 = 512 * 1024;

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

/// Extracts polyglot symbols across `repo_root`, ranks files with deterministic
/// reference-graph PageRank (10 power iterations, damping 0.85), and returns the
/// top `max_files` files.
pub fn build_repo_map(repo_root: &Path, max_files: usize) -> Vec<FileSymbols> {
    if max_files == 0 {
        return Vec::new();
    }
    let sources = collect_source_files(repo_root);
    let workspace = CargoWorkspace::load(repo_root);
    rank_sources(&sources, &workspace, max_files, &[])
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
    let sources = collect_source_files(repo_root);
    let workspace = CargoWorkspace::load(repo_root);
    let files = if max_files == 0 {
        Vec::new()
    } else {
        rank_sources(&sources, &workspace, max_files, boost_files)
    };
    let topology = analyze_topology_from_sources(&sources, &workspace);
    (files, topology)
}

/// Analyzes architectural dependency topology (Tarjan SCC cycles, coupling hubs,
/// shared kernels, and 2-core-peeled Min-Fill treewidth upper bound) over non-test source modules.
pub fn analyze_repo_topology(repo_root: &Path) -> RepoTopology {
    let sources = collect_source_files(repo_root);
    let workspace = CargoWorkspace::load(repo_root);
    analyze_topology_from_sources(&sources, &workspace)
}

/// Computes direct and transitive files depending on `changed_files` and surfaces
/// affected inline `#[cfg(test)]` unit tests and `tests/**` integration suites.
pub fn compute_impact(repo_root: &Path, changed_files: &[String]) -> ImpactReport {
    let sources = collect_source_files(repo_root);
    let workspace = CargoWorkspace::load(repo_root);

    let changed_set: BTreeSet<String> = changed_files
        .iter()
        .map(|s| normalize_rel_path(s))
        .filter(|s| !s.is_empty())
        .collect();

    if sources.is_empty() || changed_set.is_empty() {
        return ImpactReport {
            changed: changed_set.into_iter().collect(),
            dependents: Vec::new(),
            affected_tests: Vec::new(),
        };
    }

    let graph = build_reference_graph(&sources, &workspace);
    let (dependents, affected_tests) = compute_transitive_impact(&sources, &graph, &changed_set);

    ImpactReport {
        changed: changed_set.into_iter().collect(),
        dependents,
        affected_tests,
    }
}

fn rank_sources(
    sources: &BTreeMap<String, String>,
    workspace: &CargoWorkspace,
    max_files: usize,
    boost_files: &[String],
) -> Vec<FileSymbols> {
    if max_files == 0 || sources.is_empty() {
        return Vec::new();
    }
    let boost_set: BTreeSet<String> = boost_files
        .iter()
        .map(|s| normalize_rel_path(s))
        .filter(|s| !s.is_empty())
        .collect();

    let graph = build_reference_graph(sources, workspace);
    let boost_mask: Vec<bool> = graph.paths.iter().map(|p| boost_set.contains(p)).collect();
    let scores = compute_pagerank(&graph.out_edges, &boost_mask);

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

fn analyze_topology_from_sources(
    sources: &BTreeMap<String, String>,
    workspace: &CargoWorkspace,
) -> RepoTopology {
    let prod_sources: BTreeMap<String, String> = sources
        .iter()
        .filter(|(rel_path, _)| !is_test_path(rel_path))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    if prod_sources.is_empty() {
        return RepoTopology::default();
    }

    let graph = build_reference_graph(&prod_sources, workspace);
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
    for entry in entries.flatten() {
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
            if !SKIP_DIRS.contains(&name.as_str()) {
                walk_sources(root, &path, out);
            }
        } else if is_supported_source(&name) {
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            if meta.len() <= MAX_SOURCE_FILE_BYTES
                && let Ok(rel) = path.strip_prefix(root)
                && let Ok(text) = fs::read_to_string(&path)
            {
                out.insert(rel.to_string_lossy().replace('\\', "/"), text);
            }
        }
    }
}

fn is_supported_source(file_name: &str) -> bool {
    let lower = file_name.to_ascii_lowercase();
    lower.ends_with(".rs")
        || lower.ends_with(".py")
        || is_ts_js_path(&lower)
        || lower.ends_with(".go")
        || is_c_cpp_path(&lower)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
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
        assert!(by_path["src/client.ts"].contains(&"callParser".to_string()));
        assert!(by_path["src/server.go"].contains(&"Handle".to_string()));
        assert!(by_path["src/native.c"].contains(&"decode_packet".to_string()));

        let impact = compute_impact(dir.path(), &["src/parser.py".to_string()]);
        assert_eq!(impact.changed, vec!["src/parser.py"]);
        assert!(impact.dependents.contains(&"src/client.ts".to_string()));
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
}
