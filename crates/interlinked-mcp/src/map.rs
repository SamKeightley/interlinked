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
    let n = sources.len();
    if n == 0 {
        return Vec::new();
    }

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

    // Build deterministic outgoing reference adjacency lists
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
        out_edges[src_idx] = targets.into_iter().collect();
    }

    let scores = compute_pagerank(&out_edges);

    let mut ranked: Vec<FileSymbols> = paths
        .into_iter()
        .zip(symbols_by_idx)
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
}
