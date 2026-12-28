//! Streaming `ParsedSourceFile` extractor, `$O(1)$` import-anchored + `Cargo.toml`
//! crate-DAG-constrained polyglot reference graph, Personalized PageRank (`5x` boost),
//! and transitive reverse-BFS impact engine.

use std::borrow::Borrow;
use std::collections::HashMap;

use interlinked_core::fs_walk::parallel_map_chunks;
use interlinked_core::source_scan::{
    scrub_c_like_comments_and_strings, scrub_hash_comments_and_strings,
    scrub_rust_comments_and_strings,
};

use super::impact::is_test_path;
use super::symbols::{
    CargoWorkspace, RustSymbol, RustVis, extract_file_symbols, is_c_cpp_path, is_go_path,
    is_nix_path, is_python_path, is_rust_path, is_ts_js_path,
};

const PAGERANK_ITERATIONS: usize = 10;
const PAGERANK_DAMPING: f64 = 0.85;
const BOOST_TELEPORT_WEIGHT: f64 = 5.0;
const VENDOR_TELEPORT_WEIGHT: f64 = 0.15;
const EDGE_RESOLVE_CHUNK_SIZE: usize = 64;
const MAX_BARE_BASENAME_HEADER_MATCHES: usize = 16;
const MAX_AMBIGUOUS_HEADER_MATCHES: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum SourceLang {
    Rust,
    Python,
    TsJs,
    Go,
    CCpp,
    Nix,
    Other,
}

impl SourceLang {
    fn from_path(rel_path: &str) -> Self {
        if is_rust_path(rel_path) {
            Self::Rust
        } else if is_python_path(rel_path) {
            Self::Python
        } else if is_ts_js_path(rel_path) {
            Self::TsJs
        } else if is_go_path(rel_path) {
            Self::Go
        } else if is_c_cpp_path(rel_path) {
            Self::CCpp
        } else if is_nix_path(rel_path) {
            Self::Nix
        } else {
            Self::Other
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(super) enum ExtractedImports {
    #[default]
    None,
    Rust {
        chains: Vec<Vec<String>>,
    },
    Python {
        specs: Vec<String>,
    },
    TsJs {
        rel_specs: Vec<String>,
    },
    Go {
        packages: Vec<String>,
    },
    CCpp {
        headers: Vec<String>,
    },
    Nix {
        paths: Vec<String>,
    },
}

/// Compact pre-extracted metadata for a single source file (zero raw/scrubbed source retention).
#[derive(Debug, Clone)]
pub(super) struct ParsedSourceFile {
    pub(super) rel_path: String,
    pub(super) lang: SourceLang,
    pub(super) is_test: bool,
    pub(super) has_inline_rust_tests: bool,
    pub(super) display_symbols: Vec<String>,
    pub(super) rust_symbols: Vec<RustSymbol>,
    pub(super) imports: ExtractedImports,
    pub(super) embedded_rel_paths: Vec<String>,
    packed_tokens: Box<str>,
}

impl ParsedSourceFile {
    pub(super) fn tokens(&self) -> std::str::SplitAsciiWhitespace<'_> {
        self.packed_tokens.split_ascii_whitespace()
    }
}

pub(super) struct ReferenceGraph {
    pub(super) paths: Vec<String>,
    pub(super) symbols_by_idx: Vec<Vec<String>>,
    pub(super) crate_by_idx: Vec<Option<String>>,
    pub(super) out_edges: Vec<Vec<usize>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UniqueOwner {
    One(usize),
    Ambiguous,
}

struct RustFileMeta {
    is_rust: bool,
    is_test: bool,
    crate_key: String,
    mod_path: Option<Vec<String>>,
}

// ---------------------------------------------------------------------------
// Per-file streaming parser (drops `scrubbed` before returning)
// ---------------------------------------------------------------------------

pub(super) fn parse_source_text(rel_path: &str, raw: &str) -> ParsedSourceFile {
    let lang = SourceLang::from_path(rel_path);
    let is_test = is_test_path(rel_path);
    let is_rust = lang == SourceLang::Rust;

    let has_inline_rust_tests = is_rust && detect_inline_rust_tests(raw);
    let embedded_rel_paths = if is_rust {
        extract_rust_include_macro_paths(rel_path, raw)
    } else {
        Vec::new()
    };

    let imports = extract_language_imports(lang, raw);
    let scrubbed_storage;
    let active_src = match lang {
        SourceLang::Rust => {
            scrubbed_storage = scrub_rust_comments_and_strings(raw, !is_test);
            scrubbed_storage.as_str()
        }
        SourceLang::CCpp | SourceLang::TsJs | SourceLang::Go => {
            scrubbed_storage = scrub_c_like_comments_and_strings(raw);
            scrubbed_storage.as_str()
        }
        SourceLang::Python | SourceLang::Nix => {
            scrubbed_storage = scrub_hash_comments_and_strings(raw);
            scrubbed_storage.as_str()
        }
        SourceLang::Other => raw,
    };

    let extracted = extract_file_symbols(rel_path, active_src);
    let packed_tokens = extract_packed_identifier_tokens(lang, active_src);

    ParsedSourceFile {
        rel_path: rel_path.to_string(),
        lang,
        is_test,
        has_inline_rust_tests,
        display_symbols: extracted.display_symbols,
        rust_symbols: extracted.rust_symbols,
        imports,
        embedded_rel_paths,
        packed_tokens,
    }
}

fn detect_inline_rust_tests(raw: &str) -> bool {
    if !(raw.contains("#[cfg(test)]") || raw.contains("#[test]")) {
        return false;
    }
    let unscrubbed_cfg = scrub_rust_comments_and_strings(raw, false);
    unscrubbed_cfg.contains("#[cfg(test)]") || unscrubbed_cfg.contains("#[test]")
}

fn extract_language_imports(lang: SourceLang, content: &str) -> ExtractedImports {
    match lang {
        SourceLang::Rust => {
            let mut chains = extract_rust_use_chains(content);
            chains.extend(extract_rust_qualified_chains(content));
            chains.sort();
            chains.dedup();
            ExtractedImports::Rust { chains }
        }
        SourceLang::Python => ExtractedImports::Python {
            specs: extract_python_import_specs(content),
        },
        SourceLang::TsJs => ExtractedImports::TsJs {
            rel_specs: extract_ts_js_rel_specifiers(content),
        },
        SourceLang::Go => ExtractedImports::Go {
            packages: extract_go_import_packages(content),
        },
        SourceLang::CCpp => ExtractedImports::CCpp {
            headers: extract_c_cpp_include_headers(content),
        },
        SourceLang::Nix => ExtractedImports::Nix {
            paths: extract_nix_rel_paths(content),
        },
        SourceLang::Other => ExtractedImports::None,
    }
}

fn extract_rust_include_macro_paths(rel_path: &str, raw: &str) -> Vec<String> {
    if !raw.contains("include") {
        return Vec::new();
    }
    let parent_dir = posix_parent_dir(rel_path);
    let mut out = Vec::new();
    for needle in ["include_str!(", "include_bytes!(", "include!("] {
        let mut rest = raw;
        while let Some(pos) = rest.find(needle) {
            let after = &rest[pos + needle.len()..];
            if let Some(lit) = first_quoted_literal(after)
                && !lit.is_empty()
            {
                out.push(normalize_joined_posix(parent_dir, &lit));
            }
            rest = after;
        }
    }
    out.sort();
    out.dedup();
    out
}

fn extract_packed_identifier_tokens(lang: SourceLang, content: &str) -> Box<str> {
    let bytes = content.as_bytes();
    let mut slices: Vec<&str> = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            if i - start >= 3
                && let Some(tok) = content.get(start..i)
                && !is_common_language_keyword(lang, tok)
            {
                slices.push(tok);
            }
        } else {
            i += 1;
        }
    }

    if slices.is_empty() {
        return Box::default();
    }
    slices.sort_unstable();
    slices.dedup();

    let cap: usize = slices.iter().map(|s| s.len() + 1).sum();
    let mut packed = String::with_capacity(cap);
    for (idx, tok) in slices.iter().enumerate() {
        if idx > 0 {
            packed.push(' ');
        }
        packed.push_str(tok);
    }
    packed.into_boxed_str()
}

// ---------------------------------------------------------------------------
// `$O(1)$` Polyglot + Rust Reference Graph Construction
// ---------------------------------------------------------------------------

pub(super) fn build_reference_graph<P>(files: &[P], workspace: &CargoWorkspace) -> ReferenceGraph
where
    P: Borrow<ParsedSourceFile> + Sync,
{
    let n = files.len();
    let mut paths = Vec::with_capacity(n);
    let mut symbols_by_idx = Vec::with_capacity(n);
    let mut crate_by_idx = Vec::with_capacity(n);
    let mut rust_metas = Vec::with_capacity(n);

    for item in files {
        let f = item.borrow();
        let is_rust = f.lang == SourceLang::Rust;
        let crate_info = workspace.crate_for_path(&f.rel_path);
        let crate_name = crate_info.map(|c| c.name.clone());
        let crate_dir = crate_info.map_or("", |c| c.rel_dir.as_str());
        let mod_path = if is_rust {
            if workspace.crates.is_empty() {
                compute_cargoless_rust_mod_path(&f.rel_path)
            } else {
                compute_rust_mod_path(&f.rel_path, crate_dir)
            }
        } else {
            None
        };

        paths.push(f.rel_path.clone());
        symbols_by_idx.push(f.display_symbols.clone());
        crate_by_idx.push(crate_name.clone());
        rust_metas.push(RustFileMeta {
            is_rust,
            is_test: f.is_test,
            crate_key: crate_name.unwrap_or_default(),
            mod_path,
        });
    }

    let out_edges = resolve_all_out_edges(files, &paths, &rust_metas, workspace);

    ReferenceGraph {
        paths,
        symbols_by_idx,
        crate_by_idx,
        out_edges,
    }
}

fn resolve_all_out_edges<P>(
    files: &[P],
    paths: &[String],
    rust_metas: &[RustFileMeta],
    workspace: &CargoWorkspace,
) -> Vec<Vec<usize>>
where
    P: Borrow<ParsedSourceFile> + Sync,
{
    let n = files.len();
    if n == 0 {
        return Vec::new();
    }

    let path_to_idx: HashMap<&str, usize> = paths
        .iter()
        .enumerate()
        .map(|(i, p)| (p.as_str(), i))
        .collect();
    let c_header_suffix_index = build_c_header_suffix_index(paths);
    let go_pkg_index = build_go_pkg_dir_index(paths);
    let polyglot_sym_owners = build_polyglot_unique_owners(files);
    let rust_index = RustIndex::build(files, rust_metas, workspace);

    let poly_ctx = PolyglotIndex {
        paths,
        path_to_idx: &path_to_idx,
        c_header_suffix_index: &c_header_suffix_index,
        go_pkg_index: &go_pkg_index,
        polyglot_sym_owners: &polyglot_sym_owners,
    };

    let node_indices: Vec<usize> = (0..n).collect();
    parallel_map_chunks(&node_indices, EDGE_RESOLVE_CHUNK_SIZE, |&src_idx| {
        let f = files[src_idx].borrow();
        if rust_metas[src_idx].is_rust {
            resolve_rust_file_edges(src_idx, f, rust_metas, &rust_index, workspace)
        } else {
            resolve_polyglot_file_edges(src_idx, f, &poly_ctx)
        }
    })
}

fn build_c_header_suffix_index(paths: &[String]) -> HashMap<&str, Vec<usize>> {
    let mut index: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, p) in paths.iter().enumerate() {
        if !is_c_cpp_path(p) {
            continue;
        }
        let clean = p.trim_start_matches('/');
        if clean.is_empty() {
            continue;
        }
        for (slash_pos, _) in clean.rmatch_indices('/') {
            if let Some(suffix) = clean.get(slash_pos + 1..)
                && !suffix.is_empty()
            {
                index.entry(suffix).or_default().push(idx);
            }
        }
        index.entry(clean).or_default().push(idx);
    }
    index
}

struct GoPkgIndex<'a> {
    by_suffix: HashMap<&'a str, Vec<usize>>,
    by_exact_dir: HashMap<&'a str, Vec<usize>>,
}

fn build_go_pkg_dir_index(paths: &[String]) -> GoPkgIndex<'_> {
    let mut by_suffix: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut by_exact_dir: HashMap<&str, Vec<usize>> = HashMap::new();

    for (idx, p) in paths.iter().enumerate() {
        if !is_go_path(p) {
            continue;
        }
        let parent = posix_parent_dir(p.trim_start_matches('/'));
        if parent.is_empty() {
            continue;
        }
        by_exact_dir.entry(parent).or_default().push(idx);
        for (slash_pos, _) in parent.rmatch_indices('/') {
            if let Some(suffix) = parent.get(slash_pos + 1..)
                && !suffix.is_empty()
            {
                by_suffix.entry(suffix).or_default().push(idx);
            }
        }
        by_suffix.entry(parent).or_default().push(idx);
    }

    GoPkgIndex {
        by_suffix,
        by_exact_dir,
    }
}

fn build_polyglot_unique_owners<P>(files: &[P]) -> HashMap<(SourceLang, &str), UniqueOwner>
where
    P: Borrow<ParsedSourceFile>,
{
    let mut owners: HashMap<(SourceLang, &str), UniqueOwner> = HashMap::new();
    for (idx, item) in files.iter().enumerate() {
        let f = item.borrow();
        if f.lang == SourceLang::Rust {
            continue;
        }
        for sym in &f.display_symbols {
            if sym.len() < 3 {
                continue;
            }
            let key = (f.lang, sym.as_str());
            match owners.get_mut(&key) {
                None => {
                    owners.insert(key, UniqueOwner::One(idx));
                }
                Some(slot) => {
                    if *slot != UniqueOwner::One(idx) {
                        *slot = UniqueOwner::Ambiguous;
                    }
                }
            }
        }
    }
    owners
}

// ---------------------------------------------------------------------------
// Rust crate + module + visibility-scoped `$O(1)$` symbol resolution
// ---------------------------------------------------------------------------

struct RustIndex<'a> {
    has_cargo_crates: bool,
    /// `(crate_key, mod_path)` -> file index
    mod_files: HashMap<(String, Vec<String>), usize>,
    /// `(crate_key, symbol_name)` -> `Vec<(file_idx, RustVis)>`
    crate_symbols: HashMap<(&'a str, &'a str), Vec<(usize, RustVis)>>,
}

impl<'a> RustIndex<'a> {
    fn build<P>(files: &'a [P], metas: &'a [RustFileMeta], workspace: &CargoWorkspace) -> Self
    where
        P: Borrow<ParsedSourceFile>,
    {
        let has_cargo_crates = !workspace.crates.is_empty();
        let mut mod_files: HashMap<(String, Vec<String>), usize> = HashMap::new();
        let mut crate_symbols: HashMap<(&'a str, &'a str), Vec<(usize, RustVis)>> = HashMap::new();

        for (idx, meta) in metas.iter().enumerate() {
            if !meta.is_rust {
                continue;
            }
            let ckey = meta.crate_key.as_str();
            if let Some(ref mp) = meta.mod_path {
                let key = (meta.crate_key.clone(), mp.clone());
                if mp.is_empty()
                    && let Some(&existing) = mod_files.get(&key)
                {
                    let existing_file: &ParsedSourceFile = files[existing].borrow();
                    let new_file: &ParsedSourceFile = files[idx].borrow();
                    let existing_path = existing_file.rel_path.as_str();
                    let new_path = new_file.rel_path.as_str();
                    if existing_path.ends_with("lib.rs") && new_path.ends_with("main.rs") {
                        continue;
                    }
                }
                mod_files.insert(key, idx);
            }
            if !meta.is_test {
                let f = files[idx].borrow();
                for sym in &f.rust_symbols {
                    if sym.name.len() >= 3 {
                        crate_symbols
                            .entry((ckey, sym.name.as_str()))
                            .or_default()
                            .push((idx, sym.vis));
                    }
                }
            }
        }

        Self {
            has_cargo_crates,
            mod_files,
            crate_symbols,
        }
    }
}

fn compute_cargoless_rust_mod_path(rel_path: &str) -> Option<Vec<String>> {
    let local = if let Some(rest) = rel_path.strip_prefix("rust/kernel/") {
        rest
    } else if let Some(rest) = rel_path.strip_prefix("rust/") {
        rest
    } else {
        rel_path
    };
    compute_rust_mod_path(local, "")
}

fn compute_rust_mod_path(rel_path: &str, crate_dir: &str) -> Option<Vec<String>> {
    let local = if crate_dir.is_empty() {
        rel_path
    } else {
        rel_path.strip_prefix(crate_dir)?.strip_prefix('/')?
    };
    let under_src = local.strip_prefix("src/").unwrap_or(local);
    if under_src.starts_with("tests/") || under_src == "build.rs" {
        return None;
    }
    if under_src == "lib.rs" || under_src == "main.rs" {
        return Some(Vec::new());
    }
    let no_ext = under_src.strip_suffix(".rs")?;
    let mut segs: Vec<String> = no_ext.split('/').map(str::to_string).collect();
    if segs.last().map(String::as_str) == Some("mod") {
        let _ = segs.pop();
    }
    Some(segs)
}

fn resolve_rust_file_edges(
    src_idx: usize,
    file: &ParsedSourceFile,
    metas: &[RustFileMeta],
    idx_map: &RustIndex<'_>,
    workspace: &CargoWorkspace,
) -> Vec<usize> {
    let meta = &metas[src_idx];
    let src_ckey = meta.crate_key.as_str();
    let mut targets = Vec::new();
    let mut imported_ext_crates: Vec<String> = Vec::new();

    if let ExtractedImports::Rust { ref chains } = file.imports {
        for chain in chains {
            resolve_rust_chain(
                src_ckey,
                meta,
                chain,
                metas,
                idx_map,
                workspace,
                &mut imported_ext_crates,
                &mut targets,
            );
        }
    }

    if idx_map.has_cargo_crates {
        for tok in file.tokens() {
            if tok != src_ckey
                && workspace.crates.contains_key(tok)
                && workspace.is_dep_allowed(src_ckey, tok, meta.is_test)
                && !imported_ext_crates.iter().any(|c| c == tok)
            {
                imported_ext_crates.push(tok.to_string());
            }
        }
    }

    for tok in file.tokens() {
        if let Some(unique_owner) = find_unique_visible_rust_symbol_owner(
            src_idx,
            src_ckey,
            meta,
            tok,
            &imported_ext_crates,
            metas,
            idx_map,
        ) {
            targets.push(unique_owner);
        }
    }

    finalize_out_edges(src_idx, targets)
}

#[allow(clippy::too_many_arguments)]
fn resolve_rust_chain(
    src_ckey: &str,
    src_meta: &RustFileMeta,
    chain: &[String],
    metas: &[RustFileMeta],
    idx_map: &RustIndex<'_>,
    workspace: &CargoWorkspace,
    imported_ext_crates: &mut Vec<String>,
    targets: &mut Vec<usize>,
) {
    let Some(first) = chain.first().map(String::as_str) else {
        return;
    };

    if first == "crate" {
        resolve_in_crate_from_base(src_ckey, &[], &chain[1..], false, metas, idx_map, targets);
        return;
    }

    if first == "self" || first == "super" {
        let Some(ref cur_mp) = src_meta.mod_path else {
            return;
        };
        let mut base = cur_mp.clone();
        let mut pos = 0usize;
        while let Some(seg) = chain.get(pos).map(String::as_str) {
            if seg == "self" {
                pos += 1;
            } else if seg == "super" {
                let _ = base.pop();
                pos += 1;
            } else {
                break;
            }
        }
        resolve_in_crate_from_base(
            src_ckey,
            &base,
            &chain[pos..],
            false,
            metas,
            idx_map,
            targets,
        );
        return;
    }

    if idx_map.has_cargo_crates && first != src_ckey && workspace.crates.contains_key(first) {
        if !workspace.is_dep_allowed(src_ckey, first, src_meta.is_test) {
            return;
        }
        if !imported_ext_crates.iter().any(|c| c == first) {
            imported_ext_crates.push(first.to_string());
        }
        resolve_in_crate_from_base(first, &[], &chain[1..], true, metas, idx_map, targets);
        return;
    }

    resolve_relative_or_root_mod_chain(
        src_ckey,
        src_meta,
        first,
        &chain[1..],
        metas,
        idx_map,
        targets,
    );
}

fn resolve_relative_or_root_mod_chain(
    src_ckey: &str,
    src_meta: &RustFileMeta,
    first: &str,
    rem: &[String],
    metas: &[RustFileMeta],
    idx_map: &RustIndex<'_>,
    targets: &mut Vec<usize>,
) {
    if let Some(ref cur_mp) = src_meta.mod_path {
        let mut child_mp = cur_mp.clone();
        child_mp.push(first.to_string());
        if idx_map
            .mod_files
            .contains_key(&(src_ckey.to_string(), child_mp.clone()))
        {
            resolve_in_crate_from_base(src_ckey, &child_mp, rem, false, metas, idx_map, targets);
            return;
        }
    }
    let root_child = vec![first.to_string()];
    if idx_map
        .mod_files
        .contains_key(&(src_ckey.to_string(), root_child.clone()))
    {
        resolve_in_crate_from_base(src_ckey, &root_child, rem, false, metas, idx_map, targets);
    }
}

fn resolve_in_crate_from_base(
    target_ckey: &str,
    base_mp: &[String],
    rem: &[String],
    require_pub: bool,
    metas: &[RustFileMeta],
    idx_map: &RustIndex<'_>,
    targets: &mut Vec<usize>,
) {
    let mut best_mp = base_mp.to_vec();
    let mut matched_mod = idx_map
        .mod_files
        .get(&(target_ckey.to_string(), best_mp.clone()))
        .copied();
    let mut consumed = 0usize;

    for seg in rem {
        let mut probe = best_mp.clone();
        probe.push(seg.clone());
        if let Some(&f_idx) = idx_map
            .mod_files
            .get(&(target_ckey.to_string(), probe.clone()))
        {
            best_mp = probe;
            matched_mod = Some(f_idx);
            consumed += 1;
        } else {
            break;
        }
    }

    if let Some(mod_file_idx) = matched_mod
        && (!best_mp.is_empty() || rem.is_empty())
    {
        targets.push(mod_file_idx);
    }

    let Some(sym_seg) = rem.get(consumed) else {
        return;
    };
    if sym_seg == "*" {
        if let Some(mod_file_idx) = matched_mod {
            targets.push(mod_file_idx);
        }
        return;
    }
    if let Some(owners) = idx_map.crate_symbols.get(&(target_ckey, sym_seg.as_str())) {
        for &(owner_idx, vis) in owners {
            if require_pub && vis != RustVis::Pub {
                continue;
            }
            let in_subtree = metas
                .get(owner_idx)
                .and_then(|m| m.mod_path.as_ref())
                .is_some_and(|mp| mp.starts_with(&best_mp));
            if in_subtree {
                targets.push(owner_idx);
            }
        }
        return;
    }
    if best_mp.is_empty()
        && let Some(root_idx) = matched_mod
    {
        targets.push(root_idx);
    }
}

fn find_unique_visible_rust_symbol_owner(
    src_idx: usize,
    src_ckey: &str,
    src_meta: &RustFileMeta,
    sym_name: &str,
    imported_ext_crates: &[String],
    metas: &[RustFileMeta],
    idx_map: &RustIndex<'_>,
) -> Option<usize> {
    let mut found: Option<usize> = None;

    if let Some(same_owners) = idx_map.crate_symbols.get(&(src_ckey, sym_name)) {
        for &(dst_idx, vis) in same_owners {
            if dst_idx == src_idx {
                continue;
            }
            let visible = match vis {
                RustVis::Pub | RustVis::PubRestricted => true,
                RustVis::Private => {
                    is_descendant_module(&src_meta.mod_path, &metas[dst_idx].mod_path)
                }
            };
            if visible && !record_candidate_owner(&mut found, dst_idx) {
                return None;
            }
        }
    }

    for ext_crate in imported_ext_crates {
        if let Some(ext_owners) = idx_map.crate_symbols.get(&(ext_crate.as_str(), sym_name)) {
            for &(dst_idx, vis) in ext_owners {
                if vis == RustVis::Pub && !record_candidate_owner(&mut found, dst_idx) {
                    return None;
                }
            }
        }
    }
    found
}

fn record_candidate_owner(found: &mut Option<usize>, candidate: usize) -> bool {
    match *found {
        None => {
            *found = Some(candidate);
            true
        }
        Some(existing) => existing == candidate,
    }
}

fn is_descendant_module(child: &Option<Vec<String>>, ancestor: &Option<Vec<String>>) -> bool {
    let (Some(c), Some(a)) = (child, ancestor) else {
        return false;
    };
    c.len() > a.len() && c.starts_with(a)
}

fn extract_rust_use_chains(scrubbed: &str) -> Vec<Vec<String>> {
    let bytes = scrubbed.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if is_ident_byte(bytes[i]) {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            if &scrubbed[start..i] == "use"
                && bytes.get(i).is_some_and(u8::is_ascii_whitespace)
                && let Some(semi_rel) = scrubbed.get(i..).and_then(|s| s.find(';'))
            {
                let stmt = scrubbed.get(i..i + semi_rel).unwrap_or("").trim();
                expand_use_tree(&[], stmt, &mut out);
                i += semi_rel + 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

fn expand_use_tree(prefix: &[String], tree: &str, out: &mut Vec<Vec<String>>) {
    let trimmed = tree.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Some((open_brace, close_brace)) = find_outer_braces(trimmed) {
        let head = trimmed[..open_brace].trim().trim_end_matches("::");
        let mut next_prefix = prefix.to_vec();
        for seg in head.split("::").map(str::trim).filter(|s| !s.is_empty()) {
            next_prefix.push(seg.to_string());
        }
        let inner = &trimmed[open_brace + 1..close_brace];
        for part in split_top_level_commas(inner) {
            expand_use_tree(&next_prefix, part, out);
        }
        return;
    }

    let before_as = trimmed.split(" as ").next().unwrap_or(trimmed).trim();
    let mut full = prefix.to_vec();
    for seg in before_as
        .split("::")
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "self")
    {
        full.push(seg.to_string());
    }
    if !full.is_empty() {
        out.push(full);
    }
}

fn find_outer_braces(s: &str) -> Option<(usize, usize)> {
    let open = s.find('{')?;
    let close = s.rfind('}')?;
    (close > open).then_some((open, close))
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, b) in s.bytes().enumerate() {
        match b {
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                out.push(&s[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    out.push(&s[start..]);
    out
}

fn extract_rust_qualified_chains(scrubbed: &str) -> Vec<Vec<String>> {
    let bytes = scrubbed.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            i += 1;
            continue;
        }
        let mut chain = Vec::new();
        loop {
            let start = i;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            if start == i {
                break;
            }
            chain.push(scrubbed[start..i].to_string());
            if bytes.get(i..i + 2) == Some(b"::")
                && bytes
                    .get(i + 2)
                    .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
            {
                i += 2;
            } else {
                break;
            }
        }
        if chain.len() >= 2 {
            out.push(chain);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Polyglot (Python, TS/JS, Go, C/C++) import extraction + `$O(1)$` resolution
// ---------------------------------------------------------------------------

struct PolyglotIndex<'a> {
    paths: &'a [String],
    path_to_idx: &'a HashMap<&'a str, usize>,
    c_header_suffix_index: &'a HashMap<&'a str, Vec<usize>>,
    go_pkg_index: &'a GoPkgIndex<'a>,
    polyglot_sym_owners: &'a HashMap<(SourceLang, &'a str), UniqueOwner>,
}

fn extract_python_import_specs(content: &str) -> Vec<String> {
    let mut specs = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        let mod_spec = if let Some(rest) = trimmed.strip_prefix("from ") {
            rest.split_whitespace().next()
        } else if let Some(rest) = trimmed.strip_prefix("import ") {
            rest.split([',', ' ']).next()
        } else {
            None
        };
        if let Some(spec) = mod_spec
            && !spec.is_empty()
        {
            specs.push(spec.to_string());
        }
    }
    specs.sort();
    specs.dedup();
    specs
}

fn extract_ts_js_rel_specifiers(content: &str) -> Vec<String> {
    let mut specs = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        let found = if let Some((_, after_from)) = trimmed.split_once(" from ") {
            first_quoted_literal(after_from)
        } else if trimmed.starts_with("import ")
            || trimmed.contains("require(")
            || trimmed.contains("import(")
        {
            first_quoted_literal(trimmed)
        } else {
            None
        };
        if let Some(s) = found
            && s.starts_with('.')
        {
            specs.push(s);
        }
    }
    specs.sort();
    specs.dedup();
    specs
}

fn extract_go_import_packages(content: &str) -> Vec<String> {
    let mut pkgs = Vec::new();
    let mut in_block = false;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("import (") {
            in_block = true;
            continue;
        }
        if in_block && trimmed.starts_with(')') {
            in_block = false;
            continue;
        }
        if (in_block || trimmed.starts_with("import "))
            && let Some(pkg) = first_quoted_literal(trimmed)
            && !pkg.is_empty()
        {
            pkgs.push(pkg);
        }
    }
    pkgs.sort();
    pkgs.dedup();
    pkgs
}

fn extract_c_cpp_include_headers(content: &str) -> Vec<String> {
    let mut headers = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim_start();
        let Some(after_hash) = trimmed.strip_prefix('#') else {
            continue;
        };
        let after_hash = after_hash.trim_start();
        let Some(rest) = after_hash.strip_prefix("include") else {
            continue;
        };
        let rest = rest.strip_prefix("_next").unwrap_or(rest).trim_start();
        let header = if rest.starts_with('"') || rest.starts_with('\'') {
            first_quoted_literal(rest)
        } else {
            rest.strip_prefix('<')
                .and_then(|s| s.split_once('>'))
                .map(|(h, _)| h.trim().to_string())
        };
        if let Some(hdr) = header
            && !hdr.is_empty()
        {
            headers.push(hdr);
        }
    }
    headers.sort();
    headers.dedup();
    headers
}

fn resolve_polyglot_file_edges(
    src_idx: usize,
    file: &ParsedSourceFile,
    ctx: &PolyglotIndex<'_>,
) -> Vec<usize> {
    let mut targets = Vec::new();
    let parent_dir = posix_parent_dir(&file.rel_path);

    match file.imports {
        ExtractedImports::Python { ref specs } => {
            resolve_python_imports(parent_dir, specs, ctx.path_to_idx, &mut targets);
        }
        ExtractedImports::TsJs { ref rel_specs } => {
            resolve_ts_js_imports(parent_dir, rel_specs, ctx.path_to_idx, &mut targets);
        }
        ExtractedImports::Go { ref packages } => {
            resolve_go_imports(packages, ctx.go_pkg_index, &mut targets);
        }
        ExtractedImports::CCpp { ref headers } => {
            resolve_c_cpp_includes(
                parent_dir,
                headers,
                ctx.paths,
                ctx.path_to_idx,
                ctx.c_header_suffix_index,
                &mut targets,
            );
        }
        ExtractedImports::Nix { ref paths } => {
            resolve_nix_imports(parent_dir, paths, ctx.path_to_idx, &mut targets);
        }
        ExtractedImports::Rust { .. } | ExtractedImports::None => {}
    }

    for tok in file.tokens() {
        if let Some(&UniqueOwner::One(owner_idx)) = ctx.polyglot_sym_owners.get(&(file.lang, tok))
            && owner_idx != src_idx
        {
            targets.push(owner_idx);
        }
    }

    finalize_out_edges(src_idx, targets)
}

fn resolve_python_imports(
    parent_dir: &str,
    specs: &[String],
    path_to_idx: &HashMap<&str, usize>,
    targets: &mut Vec<usize>,
) {
    for spec in specs {
        let dots = spec.bytes().take_while(|&b| b == b'.').count();
        let tail = spec[dots..].replace('.', "/");
        if dots > 0 {
            let mut base = parent_dir;
            for _ in 1..dots {
                base = posix_parent_dir(base);
            }
            let joined = join_rel(base, &tail);
            try_insert_py_candidates(&joined, path_to_idx, targets);
        } else if !tail.is_empty() {
            try_insert_py_candidates(&tail, path_to_idx, targets);
            try_insert_py_candidates(&format!("src/{tail}"), path_to_idx, targets);
        }
    }
}

fn try_insert_py_candidates(
    stem_path: &str,
    path_to_idx: &HashMap<&str, usize>,
    targets: &mut Vec<usize>,
) {
    for cand in [
        format!("{stem_path}.py"),
        format!("{stem_path}/__init__.py"),
    ] {
        if let Some(&idx) = path_to_idx.get(cand.as_str()) {
            targets.push(idx);
        }
    }
}

fn resolve_ts_js_imports(
    parent_dir: &str,
    rel_specs: &[String],
    path_to_idx: &HashMap<&str, usize>,
    targets: &mut Vec<usize>,
) {
    const EXTS: &[&str] = &[
        "",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".mts",
        ".cts",
        "/index.ts",
        "/index.tsx",
        "/index.js",
        "/index.mjs",
        "/index.mts",
        "/index.cts",
    ];
    for spec in rel_specs {
        let resolved = normalize_joined_posix(parent_dir, spec);
        for ext in EXTS {
            let cand = format!("{resolved}{ext}");
            if let Some(&idx) = path_to_idx.get(cand.as_str()) {
                targets.push(idx);
            }
        }
        if let Some(stem) = strip_js_esm_suffix(&resolved) {
            for ext in [".ts", ".tsx", ".mts", ".cts"] {
                let cand = format!("{stem}{ext}");
                if let Some(&idx) = path_to_idx.get(cand.as_str()) {
                    targets.push(idx);
                }
            }
        }
    }
}

fn strip_js_esm_suffix(path: &str) -> Option<&str> {
    path.strip_suffix(".js")
        .or_else(|| path.strip_suffix(".jsx"))
        .or_else(|| path.strip_suffix(".mjs"))
        .or_else(|| path.strip_suffix(".cjs"))
}

fn extract_nix_rel_paths(content: &str) -> Vec<String> {
    let bytes = content.as_bytes();
    let mut paths = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let starts = (bytes[i] == b'.' && bytes.get(i + 1) == Some(&b'/'))
            || (bytes[i] == b'.'
                && bytes.get(i + 1) == Some(&b'.')
                && bytes.get(i + 2) == Some(&b'/'));
        if starts {
            let prev_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            if prev_ok {
                let start = i;
                i += if bytes[i + 1] == b'/' { 2 } else { 3 };
                while i < bytes.len()
                    && (is_ident_byte(bytes[i]) || matches!(bytes[i], b'/' | b'.' | b'-' | b'+'))
                {
                    i += 1;
                }
                if let Some(tok) = content.get(start..i)
                    && tok.len() > 2
                {
                    paths.push(tok.to_string());
                }
                continue;
            }
        }
        i += 1;
    }
    paths.sort();
    paths.dedup();
    paths
}

fn resolve_nix_imports(
    parent_dir: &str,
    rel_paths: &[String],
    path_to_idx: &HashMap<&str, usize>,
    targets: &mut Vec<usize>,
) {
    for spec in rel_paths {
        let resolved = normalize_joined_posix(parent_dir, spec);
        for cand in [
            resolved.clone(),
            format!("{resolved}.nix"),
            format!("{resolved}/default.nix"),
        ] {
            if let Some(&idx) = path_to_idx.get(cand.as_str()) {
                targets.push(idx);
            }
        }
    }
}

fn resolve_go_imports(
    packages: &[String],
    go_pkg_index: &GoPkgIndex<'_>,
    targets: &mut Vec<usize>,
) {
    for pkg in packages {
        let clean = trim_leading_rel_slashes(pkg);
        if clean.is_empty() {
            continue;
        }
        if let Some(matches) = go_pkg_index.by_suffix.get(clean) {
            targets.extend(matches.iter().copied());
            continue;
        }
        // Fallback for `module domain.tld/org/repo/<rel_dir>` imports
        let first_seg = clean.split('/').next().unwrap_or("");
        if first_seg.contains('.') {
            for (slash_pos, _) in clean.match_indices('/') {
                if let Some(sub_dir) = clean.get(slash_pos + 1..)
                    && let Some(matches) = go_pkg_index.by_exact_dir.get(sub_dir)
                {
                    targets.extend(matches.iter().copied());
                    break;
                }
            }
        }
    }
}

fn resolve_c_cpp_includes(
    parent_dir: &str,
    headers: &[String],
    paths: &[String],
    path_to_idx: &HashMap<&str, usize>,
    c_header_suffix_index: &HashMap<&str, Vec<usize>>,
    targets: &mut Vec<usize>,
) {
    for hdr in headers {
        let rel_cand = normalize_joined_posix(parent_dir, hdr);
        if let Some(&idx) = path_to_idx.get(rel_cand.as_str()) {
            targets.push(idx);
            continue;
        }
        let owned;
        let slash_norm = if hdr.contains('\\') {
            owned = hdr.replace('\\', "/");
            owned.as_str()
        } else {
            hdr.as_str()
        };
        let clean_hdr = trim_leading_rel_slashes(slash_norm);
        if clean_hdr.is_empty() {
            continue;
        }
        let collapsed;
        let lookup_key = if clean_hdr.contains("/./") || clean_hdr.contains("/../") {
            collapsed = normalize_joined_posix("", clean_hdr);
            collapsed.as_str()
        } else {
            clean_hdr
        };
        if let Some(matches) = c_header_suffix_index.get(lookup_key) {
            let is_bare_basename = !lookup_key.contains('/');
            let ambiguous = if is_bare_basename {
                matches.len() > MAX_BARE_BASENAME_HEADER_MATCHES
            } else {
                matches.len() > MAX_AMBIGUOUS_HEADER_MATCHES
            };
            if !ambiguous {
                targets.extend(matches.iter().copied());
                continue;
            }
            if let Some(local) = locality_header_matches(parent_dir, matches, paths)
                && (1..=MAX_AMBIGUOUS_HEADER_MATCHES).contains(&local.len())
            {
                targets.extend(local);
            }
        }
    }
}

fn locality_header_matches(
    parent_dir: &str,
    matches: &[usize],
    paths: &[String],
) -> Option<Vec<usize>> {
    let prefixes = locality_prefixes(parent_dir);
    for prefix in prefixes {
        let local: Vec<usize> = matches
            .iter()
            .copied()
            .filter(|&idx| {
                paths
                    .get(idx)
                    .is_some_and(|p| p == &prefix || p.starts_with(&format!("{prefix}/")))
            })
            .collect();
        if (1..=MAX_AMBIGUOUS_HEADER_MATCHES).contains(&local.len()) {
            return Some(local);
        }
    }
    None
}

fn locality_prefixes(parent_dir: &str) -> Vec<String> {
    let segs: Vec<&str> = parent_dir.split('/').filter(|s| !s.is_empty()).collect();
    let mut out = Vec::new();
    if segs.len() >= 3 {
        out.push(segs[..3].join("/"));
    }
    if segs.len() >= 2 {
        out.push(segs[..2].join("/"));
    }
    out
}

fn trim_leading_rel_slashes(mut s: &str) -> &str {
    loop {
        if let Some(rest) = s.strip_prefix("./") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix("../") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix('/') {
            s = rest;
        } else {
            return s;
        }
    }
}

fn finalize_out_edges(src_idx: usize, mut targets: Vec<usize>) -> Vec<usize> {
    if targets.is_empty() {
        return targets;
    }
    targets.sort_unstable();
    targets.dedup();
    if let Ok(self_pos) = targets.binary_search(&src_idx) {
        targets.remove(self_pos);
    }
    targets
}

fn first_quoted_literal(s: &str) -> Option<String> {
    for (idx, ch) in s.char_indices() {
        if ch == '"' || ch == '\'' {
            let rest = s.get(idx + 1..)?;
            let end = rest.find(ch)?;
            return rest.get(..end).map(str::to_string);
        }
    }
    None
}

fn posix_parent_dir(rel_posix: &str) -> &str {
    rel_posix.rsplit_once('/').map_or("", |(dir, _)| dir)
}

fn join_rel(base: &str, tail: &str) -> String {
    if base.is_empty() {
        tail.to_string()
    } else if tail.is_empty() {
        base.to_string()
    } else {
        format!("{base}/{tail}")
    }
}

fn normalize_joined_posix(base: &str, rel: &str) -> String {
    let mut parts: Vec<&str> = base
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    let clean_rel;
    let rel_posix = if rel.contains('\\') {
        clean_rel = rel.replace('\\', "/");
        clean_rel.as_str()
    } else {
        rel
    };
    for seg in rel_posix.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = parts.pop();
            }
            other => parts.push(other),
        }
    }
    parts.join("/")
}

// ---------------------------------------------------------------------------
// Personalized PageRank & Transitive Impact Discovery
// ---------------------------------------------------------------------------

pub(super) fn compute_pagerank(
    out_edges: &[Vec<usize>],
    paths: &[String],
    boosted: &[bool],
) -> Vec<f64> {
    let n = out_edges.len();
    if n == 0 {
        return Vec::new();
    }

    let raw_weights: Vec<f64> = (0..n)
        .map(|i| {
            if boosted.get(i).copied().unwrap_or(false) {
                BOOST_TELEPORT_WEIGHT
            } else if paths.get(i).is_some_and(|p| is_vendored_path(p)) {
                VENDOR_TELEPORT_WEIGHT
            } else {
                1.0
            }
        })
        .collect();
    let total_weight: f64 = raw_weights.iter().sum();
    let teleport: Vec<f64> = raw_weights.into_iter().map(|w| w / total_weight).collect();

    let nf = n as f64;
    let mut ranks = vec![1.0 / nf; n];

    for _ in 0..PAGERANK_ITERATIONS {
        let mut dangling = 0.0_f64;
        for (i, edges) in out_edges.iter().enumerate() {
            if edges.is_empty() {
                dangling += ranks[i];
            }
        }
        let teleport_mass = (1.0 - PAGERANK_DAMPING) + PAGERANK_DAMPING * dangling;
        let mut next: Vec<f64> = teleport.iter().map(|&v| teleport_mass * v).collect();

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

fn is_vendored_path(rel_posix: &str) -> bool {
    let lower = rel_posix.to_ascii_lowercase();
    lower.starts_with("vendor/")
        || lower.contains("/vendor/")
        || lower.starts_with("third_party/")
        || lower.contains("/third_party/")
        || lower.starts_with("third-party/")
        || lower.contains("/third-party/")
        || lower.starts_with("external/")
        || lower.contains("/external/")
}

pub(super) fn normalize_rel_path(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    replaced.trim_start_matches("./").to_string()
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_common_language_keyword(lang: SourceLang, tok: &str) -> bool {
    match lang {
        SourceLang::Rust => is_common_rust_keyword(tok),
        SourceLang::CCpp => is_common_c_cpp_keyword(tok),
        SourceLang::Python => is_common_python_keyword(tok),
        SourceLang::TsJs => is_common_ts_js_keyword(tok),
        SourceLang::Go => is_common_go_keyword(tok),
        SourceLang::Nix | SourceLang::Other => false,
    }
}

fn is_common_rust_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "let"
            | "mut"
            | "pub"
            | "use"
            | "mod"
            | "impl"
            | "for"
            | "while"
            | "loop"
            | "match"
            | "return"
            | "else"
            | "true"
            | "false"
            | "self"
            | "Self"
            | "super"
            | "crate"
            | "where"
            | "struct"
            | "enum"
            | "trait"
            | "type"
            | "const"
            | "static"
            | "async"
            | "await"
            | "move"
            | "dyn"
            | "ref"
            | "unsafe"
            | "extern"
            | "union"
            | "break"
            | "continue"
            | "Some"
            | "None"
            | "Result"
            | "Option"
            | "String"
            | "Vec"
            | "Box"
            | "usize"
            | "isize"
            | "bool"
            | "char"
            | "str"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "f32"
            | "f64"
    )
}

fn is_common_c_cpp_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "int"
            | "void"
            | "char"
            | "bool"
            | "long"
            | "short"
            | "float"
            | "double"
            | "unsigned"
            | "signed"
            | "const"
            | "static"
            | "extern"
            | "inline"
            | "struct"
            | "enum"
            | "union"
            | "typedef"
            | "sizeof"
            | "return"
            | "else"
            | "for"
            | "while"
            | "switch"
            | "case"
            | "default"
            | "break"
            | "continue"
            | "goto"
            | "auto"
            | "volatile"
            | "register"
            | "restrict"
            | "class"
            | "namespace"
            | "template"
            | "typename"
            | "public"
            | "private"
            | "protected"
            | "virtual"
            | "override"
            | "final"
            | "explicit"
            | "friend"
            | "operator"
            | "this"
            | "true"
            | "false"
            | "nullptr"
            | "NULL"
            | "new"
            | "delete"
            | "try"
            | "catch"
            | "throw"
            | "noexcept"
            | "constexpr"
            | "using"
            | "size_t"
            | "ssize_t"
            | "uint8_t"
            | "uint16_t"
            | "uint32_t"
            | "uint64_t"
            | "int8_t"
            | "int16_t"
            | "int32_t"
            | "int64_t"
            | "uintptr_t"
    )
}

fn is_common_python_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "def"
            | "class"
            | "from"
            | "import"
            | "return"
            | "else"
            | "elif"
            | "for"
            | "while"
            | "break"
            | "continue"
            | "pass"
            | "raise"
            | "yield"
            | "with"
            | "try"
            | "except"
            | "finally"
            | "assert"
            | "lambda"
            | "global"
            | "nonlocal"
            | "async"
            | "await"
            | "True"
            | "False"
            | "None"
            | "self"
            | "cls"
            | "and"
            | "not"
            | "del"
    )
}

fn is_common_ts_js_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "const"
            | "let"
            | "var"
            | "function"
            | "class"
            | "export"
            | "import"
            | "from"
            | "default"
            | "return"
            | "else"
            | "for"
            | "while"
            | "switch"
            | "case"
            | "break"
            | "continue"
            | "try"
            | "catch"
            | "finally"
            | "throw"
            | "new"
            | "this"
            | "super"
            | "extends"
            | "implements"
            | "interface"
            | "type"
            | "enum"
            | "async"
            | "await"
            | "true"
            | "false"
            | "null"
            | "undefined"
            | "void"
            | "typeof"
            | "instanceof"
            | "readonly"
            | "public"
            | "private"
            | "protected"
            | "static"
            | "string"
            | "number"
            | "boolean"
            | "any"
            | "unknown"
            | "never"
    )
}

fn is_common_go_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "func"
            | "package"
            | "import"
            | "type"
            | "struct"
            | "interface"
            | "var"
            | "const"
            | "return"
            | "else"
            | "for"
            | "range"
            | "switch"
            | "case"
            | "default"
            | "break"
            | "continue"
            | "fallthrough"
            | "defer"
            | "chan"
            | "select"
            | "map"
            | "nil"
            | "true"
            | "false"
            | "string"
            | "int"
            | "int32"
            | "int64"
            | "uint"
            | "uint32"
            | "uint64"
            | "byte"
            | "bool"
            | "error"
    )
}
