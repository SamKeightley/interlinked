//! Import-anchored + `Cargo.toml` crate-DAG-constrained polyglot reference graph,
//! Personalized PageRank (`5x` boost), and transitive reverse-BFS impact engine.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Component, Path};

use interlinked_core::source_scan::scrub_rust_comments_and_strings;

use super::symbols::{
    CargoWorkspace, RustSymbol, RustVis, extract_file_symbols, is_c_cpp_path, is_ts_js_path,
};

const PAGERANK_ITERATIONS: usize = 10;
const PAGERANK_DAMPING: f64 = 0.85;
const BOOST_TELEPORT_WEIGHT: f64 = 5.0;

pub(super) struct ReferenceGraph {
    pub(super) paths: Vec<String>,
    pub(super) symbols_by_idx: Vec<Vec<String>>,
    pub(super) crate_by_idx: Vec<Option<String>>,
    pub(super) out_edges: Vec<Vec<usize>>,
}

struct FileMeta {
    is_rust: bool,
    is_test: bool,
    crate_name: Option<String>,
    mod_path: Option<Vec<String>>,
    scrubbed: String,
    tokens: BTreeSet<String>,
    rust_symbols: Vec<RustSymbol>,
}

pub(super) fn build_reference_graph(
    sources: &BTreeMap<String, String>,
    workspace: &CargoWorkspace,
) -> ReferenceGraph {
    let n = sources.len();
    let paths: Vec<String> = sources.keys().cloned().collect();
    let path_to_idx: BTreeMap<&str, usize> = paths
        .iter()
        .enumerate()
        .map(|(i, p)| (p.as_str(), i))
        .collect();

    let mut symbols_by_idx = Vec::with_capacity(n);
    let mut crate_by_idx = Vec::with_capacity(n);
    let mut metas = Vec::with_capacity(n);
    let mut polyglot_sym_owners: BTreeMap<String, Vec<usize>> = BTreeMap::new();

    for (idx, rel_path) in paths.iter().enumerate() {
        let raw = sources.get(rel_path).map(String::as_str).unwrap_or("");
        let lower = rel_path.to_ascii_lowercase();
        let is_rust = lower.ends_with(".rs");
        let is_test = is_test_path(rel_path);
        let crate_info = workspace.crate_for_path(rel_path);
        let crate_name = crate_info.map(|c| c.name.clone());
        let crate_dir = crate_info.map_or("", |c| c.rel_dir.as_str());

        let scrubbed = if is_rust {
            scrub_rust_comments_and_strings(raw, !is_test)
        } else {
            raw.to_string()
        };
        let extracted = extract_file_symbols(rel_path, &scrubbed);
        let tokens = extract_identifier_tokens(&scrubbed);
        let mod_path = if is_rust {
            compute_rust_mod_path(rel_path, crate_dir)
        } else {
            None
        };

        if !is_rust {
            for sym in &extracted.display_symbols {
                if sym.len() >= 3 {
                    polyglot_sym_owners
                        .entry(sym.clone())
                        .or_default()
                        .push(idx);
                }
            }
        }

        symbols_by_idx.push(extracted.display_symbols);
        crate_by_idx.push(crate_name.clone());
        metas.push(FileMeta {
            is_rust,
            is_test,
            crate_name,
            mod_path,
            scrubbed,
            tokens,
            rust_symbols: extracted.rust_symbols,
        });
    }

    let rust_index = RustIndex::build(&metas, workspace);
    let mut out_edges = Vec::with_capacity(n);

    for src_idx in 0..n {
        let targets = if metas[src_idx].is_rust {
            resolve_rust_file_edges(src_idx, &metas, &rust_index, workspace)
        } else {
            resolve_polyglot_file_edges(
                src_idx,
                &paths[src_idx],
                &metas[src_idx],
                &paths,
                &path_to_idx,
                &polyglot_sym_owners,
            )
        };
        out_edges.push(targets);
    }

    ReferenceGraph {
        paths,
        symbols_by_idx,
        crate_by_idx,
        out_edges,
    }
}

// ---------------------------------------------------------------------------
// Rust crate + module + visibility-scoped symbol resolution
// ---------------------------------------------------------------------------

struct RustIndex {
    has_cargo_crates: bool,
    /// `(crate_key, mod_path)` -> file index
    mod_files: BTreeMap<(String, Vec<String>), usize>,
    /// `(crate_key, symbol_name)` -> `Vec<(file_idx, RustVis)>`
    crate_symbols: BTreeMap<(String, String), Vec<(usize, RustVis)>>,
}

impl RustIndex {
    fn build(metas: &[FileMeta], workspace: &CargoWorkspace) -> Self {
        let has_cargo_crates = !workspace.crates.is_empty();
        let mut mod_files = BTreeMap::new();
        let mut crate_symbols: BTreeMap<(String, String), Vec<(usize, RustVis)>> = BTreeMap::new();

        for (idx, meta) in metas.iter().enumerate() {
            if !meta.is_rust {
                continue;
            }
            let ckey = effective_crate_key(&meta.crate_name);
            if let Some(ref mp) = meta.mod_path {
                mod_files.insert((ckey.clone(), mp.clone()), idx);
            }
            if !meta.is_test {
                for sym in &meta.rust_symbols {
                    if sym.name.len() >= 3 {
                        crate_symbols
                            .entry((ckey.clone(), sym.name.clone()))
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

fn effective_crate_key(crate_name: &Option<String>) -> String {
    crate_name.clone().unwrap_or_default()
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
    metas: &[FileMeta],
    idx_map: &RustIndex,
    workspace: &CargoWorkspace,
) -> Vec<usize> {
    let meta = &metas[src_idx];
    let src_ckey = effective_crate_key(&meta.crate_name);
    let mut targets = BTreeSet::new();
    let mut imported_ext_crates = BTreeSet::new();

    let mut chains = extract_rust_use_chains(&meta.scrubbed);
    chains.extend(extract_rust_qualified_chains(&meta.scrubbed));

    for chain in &chains {
        resolve_rust_chain(
            src_idx,
            &src_ckey,
            meta,
            chain,
            metas,
            idx_map,
            workspace,
            &mut imported_ext_crates,
            &mut targets,
        );
    }

    // Also detect bare `extern crate foo;` or crate-name mentions for allowed Cargo deps
    if idx_map.has_cargo_crates {
        for tok in &meta.tokens {
            if tok != &src_ckey
                && workspace.crates.contains_key(tok)
                && workspace.is_dep_allowed(&src_ckey, tok, meta.is_test)
            {
                imported_ext_crates.insert(tok.clone());
            }
        }
    }

    // Scoped unique (`owners.len() == 1`) top-level symbol edges within same crate or imported crates
    for tok in &meta.tokens {
        if tok.len() < 3 || is_common_rust_keyword(tok) {
            continue;
        }
        let owners = collect_visible_symbol_owners(
            src_idx,
            &src_ckey,
            meta,
            tok,
            &imported_ext_crates,
            metas,
            idx_map,
        );
        if owners.len() == 1 {
            targets.insert(owners[0]);
        }
    }

    targets.remove(&src_idx);
    targets.into_iter().collect()
}

#[allow(clippy::too_many_arguments)]
fn resolve_rust_chain(
    src_idx: usize,
    src_ckey: &str,
    src_meta: &FileMeta,
    chain: &[String],
    metas: &[FileMeta],
    idx_map: &RustIndex,
    workspace: &CargoWorkspace,
    imported_ext_crates: &mut BTreeSet<String>,
    targets: &mut BTreeSet<usize>,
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
        imported_ext_crates.insert(first.to_string());
        resolve_in_crate_from_base(first, &[], &chain[1..], true, metas, idx_map, targets);
        return;
    }

    // Child module (`mod foo; use foo::bar;` or `foo::bar()`) or crate-root module
    if let Some(ref cur_mp) = src_meta.mod_path {
        let mut child_mp = cur_mp.clone();
        child_mp.push(first.to_string());
        if idx_map
            .mod_files
            .contains_key(&(src_ckey.to_string(), child_mp.clone()))
        {
            resolve_in_crate_from_base(
                src_ckey,
                &child_mp,
                &chain[1..],
                false,
                metas,
                idx_map,
                targets,
            );
            return;
        }
    }
    let root_child = vec![first.to_string()];
    if idx_map
        .mod_files
        .contains_key(&(src_ckey.to_string(), root_child.clone()))
    {
        resolve_in_crate_from_base(
            src_ckey,
            &root_child,
            &chain[1..],
            false,
            metas,
            idx_map,
            targets,
        );
    }
    let _ = src_idx;
}

fn resolve_in_crate_from_base(
    target_ckey: &str,
    base_mp: &[String],
    rem: &[String],
    require_pub: bool,
    metas: &[FileMeta],
    idx_map: &RustIndex,
    targets: &mut BTreeSet<usize>,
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
        targets.insert(mod_file_idx);
    }

    if let Some(sym_seg) = rem.get(consumed) {
        if sym_seg == "*" {
            if let Some(mod_file_idx) = matched_mod {
                targets.insert(mod_file_idx);
            }
            return;
        }
        if let Some(owners) = idx_map
            .crate_symbols
            .get(&(target_ckey.to_string(), sym_seg.clone()))
        {
            for &(owner_idx, vis) in owners {
                if require_pub && vis != RustVis::Pub {
                    continue;
                }
                let in_subtree = metas
                    .get(owner_idx)
                    .and_then(|m| m.mod_path.as_ref())
                    .is_some_and(|mp| mp.starts_with(&best_mp));
                if in_subtree {
                    targets.insert(owner_idx);
                }
            }
            return;
        }
        if best_mp.is_empty()
            && let Some(root_idx) = matched_mod
        {
            targets.insert(root_idx);
        }
    }
}

fn collect_visible_symbol_owners(
    src_idx: usize,
    src_ckey: &str,
    src_meta: &FileMeta,
    sym_name: &str,
    imported_ext_crates: &BTreeSet<String>,
    metas: &[FileMeta],
    idx_map: &RustIndex,
) -> Vec<usize> {
    let mut out = Vec::new();

    if let Some(same_owners) = idx_map
        .crate_symbols
        .get(&(src_ckey.to_string(), sym_name.to_string()))
    {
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
            if visible && !out.contains(&dst_idx) {
                out.push(dst_idx);
            }
        }
    }

    for ext_crate in imported_ext_crates {
        if let Some(ext_owners) = idx_map
            .crate_symbols
            .get(&(ext_crate.clone(), sym_name.to_string()))
        {
            for &(dst_idx, vis) in ext_owners {
                if vis == RustVis::Pub && !out.contains(&dst_idx) {
                    out.push(dst_idx);
                }
            }
        }
    }
    out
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
// Polyglot (Python, TS/JS, Go, C/C++) import + unique symbol edges
// ---------------------------------------------------------------------------

fn resolve_polyglot_file_edges(
    src_idx: usize,
    rel_path: &str,
    meta: &FileMeta,
    all_paths: &[String],
    path_to_idx: &BTreeMap<&str, usize>,
    polyglot_sym_owners: &BTreeMap<String, Vec<usize>>,
) -> Vec<usize> {
    let mut targets = BTreeSet::new();
    let lower = rel_path.to_ascii_lowercase();
    let parent_dir = Path::new(rel_path)
        .parent()
        .and_then(|p| p.to_str())
        .unwrap_or("");

    if lower.ends_with(".py") {
        resolve_python_imports(parent_dir, &meta.scrubbed, path_to_idx, &mut targets);
    } else if is_ts_js_path(&lower) {
        resolve_ts_js_imports(parent_dir, &meta.scrubbed, path_to_idx, &mut targets);
    } else if lower.ends_with(".go") {
        resolve_go_imports(&meta.scrubbed, all_paths, &mut targets);
    } else if is_c_cpp_path(&lower) {
        resolve_c_cpp_includes(
            parent_dir,
            &meta.scrubbed,
            all_paths,
            path_to_idx,
            &mut targets,
        );
    }

    for tok in &meta.tokens {
        if let Some(owners) = polyglot_sym_owners.get(tok)
            && owners.len() == 1
            && owners[0] != src_idx
        {
            targets.insert(owners[0]);
        }
    }

    targets.remove(&src_idx);
    targets.into_iter().collect()
}

fn resolve_python_imports(
    parent_dir: &str,
    content: &str,
    path_to_idx: &BTreeMap<&str, usize>,
    targets: &mut BTreeSet<usize>,
) {
    for line in content.lines() {
        let trimmed = line.trim();
        let mod_spec = if let Some(rest) = trimmed.strip_prefix("from ") {
            rest.split_whitespace().next()
        } else if let Some(rest) = trimmed.strip_prefix("import ") {
            rest.split([',', ' ']).next()
        } else {
            None
        };
        let Some(spec) = mod_spec else {
            continue;
        };
        let dots = spec.bytes().take_while(|&b| b == b'.').count();
        let tail = spec[dots..].replace('.', "/");
        if dots > 0 {
            let mut base = parent_dir.to_string();
            for _ in 1..dots {
                base = Path::new(&base)
                    .parent()
                    .and_then(|p| p.to_str())
                    .unwrap_or("")
                    .to_string();
            }
            let joined = join_rel(&base, &tail);
            try_insert_py_candidates(&joined, path_to_idx, targets);
        } else if !tail.is_empty() {
            try_insert_py_candidates(&tail, path_to_idx, targets);
            try_insert_py_candidates(&format!("src/{tail}"), path_to_idx, targets);
        }
    }
}

fn try_insert_py_candidates(
    stem_path: &str,
    path_to_idx: &BTreeMap<&str, usize>,
    targets: &mut BTreeSet<usize>,
) {
    for cand in [
        format!("{stem_path}.py"),
        format!("{stem_path}/__init__.py"),
    ] {
        if let Some(&idx) = path_to_idx.get(cand.as_str()) {
            targets.insert(idx);
        }
    }
}

fn resolve_ts_js_imports(
    parent_dir: &str,
    content: &str,
    path_to_idx: &BTreeMap<&str, usize>,
    targets: &mut BTreeSet<usize>,
) {
    for spec in extract_ts_js_specifiers(content) {
        if !spec.starts_with('.') {
            continue;
        }
        let resolved = normalize_joined_posix(parent_dir, &spec);
        const EXTS: &[&str] = &[
            "",
            ".ts",
            ".tsx",
            ".js",
            ".jsx",
            ".mjs",
            ".cjs",
            "/index.ts",
            "/index.tsx",
            "/index.js",
            "/index.mjs",
        ];
        for ext in EXTS {
            let cand = format!("{resolved}{ext}");
            if let Some(&idx) = path_to_idx.get(cand.as_str()) {
                targets.insert(idx);
            }
        }
    }
}

fn extract_ts_js_specifiers(content: &str) -> Vec<String> {
    let mut specs = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some((_, after_from)) = trimmed.split_once(" from ")
            && let Some(s) = first_quoted_literal(after_from)
        {
            specs.push(s);
        } else if (trimmed.starts_with("import ")
            || trimmed.contains("require(")
            || trimmed.contains("import("))
            && let Some(s) = first_quoted_literal(trimmed)
        {
            specs.push(s);
        }
    }
    specs
}

fn resolve_go_imports(content: &str, all_paths: &[String], targets: &mut BTreeSet<usize>) {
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
        {
            let suffix = format!("/{pkg}/");
            let prefix = format!("{pkg}/");
            for (idx, p) in all_paths.iter().enumerate() {
                if p.ends_with(".go") && (p.starts_with(&prefix) || p.contains(&suffix)) {
                    targets.insert(idx);
                }
            }
        }
    }
}

fn resolve_c_cpp_includes(
    parent_dir: &str,
    content: &str,
    all_paths: &[String],
    path_to_idx: &BTreeMap<&str, usize>,
    targets: &mut BTreeSet<usize>,
) {
    for line in content.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("#include") else {
            continue;
        };
        let rest = rest.trim();
        let header = if let Some(q) = first_quoted_literal(rest) {
            Some(q)
        } else {
            rest.strip_prefix('<')
                .and_then(|s| s.split_once('>'))
                .map(|(h, _)| h.to_string())
        };
        let Some(hdr) = header else {
            continue;
        };
        let rel_cand = normalize_joined_posix(parent_dir, &hdr);
        if let Some(&idx) = path_to_idx.get(rel_cand.as_str()) {
            targets.insert(idx);
            continue;
        }
        let slash_hdr = format!("/{hdr}");
        for (idx, p) in all_paths.iter().enumerate() {
            if p == &hdr || p.ends_with(&slash_hdr) {
                targets.insert(idx);
            }
        }
    }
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
    let mut parts: Vec<String> = base
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .map(str::to_string)
        .collect();
    for comp in Path::new(&rel.replace('\\', "/")).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = parts.pop();
            }
            Component::Normal(seg) => parts.push(seg.to_string_lossy().into_owned()),
            Component::RootDir | Component::Prefix(_) => {}
        }
    }
    parts.join("/")
}

// ---------------------------------------------------------------------------
// Personalized PageRank & Transitive Impact Discovery
// ---------------------------------------------------------------------------

pub(super) fn compute_pagerank(out_edges: &[Vec<usize>], boosted: &[bool]) -> Vec<f64> {
    let n = out_edges.len();
    if n == 0 {
        return Vec::new();
    }

    let raw_weights: Vec<f64> = (0..n)
        .map(|i| {
            if boosted.get(i).copied().unwrap_or(false) {
                BOOST_TELEPORT_WEIGHT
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

pub(super) fn compute_transitive_impact(
    raw_sources: &BTreeMap<String, String>,
    graph: &ReferenceGraph,
    changed_set: &BTreeSet<String>,
) -> (Vec<String>, Vec<String>) {
    let n = graph.paths.len();
    let path_to_idx: BTreeMap<&str, usize> = graph
        .paths
        .iter()
        .enumerate()
        .map(|(i, p)| (p.as_str(), i))
        .collect();

    let mut rev_edges = vec![Vec::new(); n];
    for (u, edges) in graph.out_edges.iter().enumerate() {
        for &v in edges {
            if let Some(slot) = rev_edges.get_mut(v) {
                slot.push(u);
            }
        }
    }

    let mut visited_deps = BTreeSet::new();
    let mut queue = VecDeque::new();

    for changed_path in changed_set {
        if let Some(&c_idx) = path_to_idx.get(changed_path.as_str()) {
            for &dep_idx in &rev_edges[c_idx] {
                if !changed_set.contains(&graph.paths[dep_idx]) && visited_deps.insert(dep_idx) {
                    queue.push_back(dep_idx);
                }
            }
        }
        if changed_path.len() >= 4 {
            for (u_idx, u_path) in graph.paths.iter().enumerate() {
                if !changed_set.contains(u_path)
                    && raw_sources
                        .get(u_path)
                        .is_some_and(|txt| txt.contains(changed_path.as_str()))
                    && visited_deps.insert(u_idx)
                {
                    queue.push_back(u_idx);
                }
            }
        }
    }

    while let Some(curr) = queue.pop_front() {
        for &dep_idx in &rev_edges[curr] {
            if !changed_set.contains(&graph.paths[dep_idx]) && visited_deps.insert(dep_idx) {
                queue.push_back(dep_idx);
            }
        }
    }

    collect_dependents_and_tests(raw_sources, graph, changed_set, &mut visited_deps)
}

fn collect_dependents_and_tests(
    raw_sources: &BTreeMap<String, String>,
    graph: &ReferenceGraph,
    changed_set: &BTreeSet<String>,
    visited_deps: &mut BTreeSet<usize>,
) -> (Vec<String>, Vec<String>) {
    let mut affected_crates = BTreeSet::new();
    let mut affected_stems = BTreeSet::new();
    let mut affected_tests = BTreeSet::new();

    for changed_path in changed_set {
        record_affected_metadata(
            changed_path,
            raw_sources,
            graph,
            &mut affected_crates,
            &mut affected_stems,
            &mut affected_tests,
        );
    }
    for &dep_idx in visited_deps.iter() {
        let dep_path = &graph.paths[dep_idx];
        record_affected_metadata(
            dep_path,
            raw_sources,
            graph,
            &mut affected_crates,
            &mut affected_stems,
            &mut affected_tests,
        );
    }

    // Surface `tests/**` files belonging to affected Cargo crates or matching affected module stems
    for (idx, rel_path) in graph.paths.iter().enumerate() {
        if !is_test_path(rel_path) {
            continue;
        }
        let crate_hit = graph
            .crate_by_idx
            .get(idx)
            .and_then(|c| c.as_ref())
            .is_some_and(|c| affected_crates.contains(c));
        let lower_path = rel_path.to_ascii_lowercase();
        let stem_hit = affected_stems.iter().any(|s| lower_path.contains(s));
        if crate_hit || stem_hit {
            affected_tests.insert(rel_path.clone());
            if !changed_set.contains(rel_path) {
                visited_deps.insert(idx);
            }
        }
    }

    let dependents: Vec<String> = visited_deps
        .iter()
        .map(|&idx| graph.paths[idx].clone())
        .collect();
    (dependents, affected_tests.into_iter().collect())
}

fn record_affected_metadata(
    rel_path: &str,
    raw_sources: &BTreeMap<String, String>,
    graph: &ReferenceGraph,
    affected_crates: &mut BTreeSet<String>,
    affected_stems: &mut BTreeSet<String>,
    affected_tests: &mut BTreeSet<String>,
) {
    if is_test_path(rel_path)
        || (rel_path.to_ascii_lowercase().ends_with(".rs")
            && raw_sources
                .get(rel_path)
                .is_some_and(|raw| has_inline_rust_tests(raw)))
    {
        affected_tests.insert(rel_path.to_string());
    }

    if let Ok(idx) = graph.paths.binary_search_by(|p| p.as_str().cmp(rel_path))
        && let Some(Some(cname)) = graph.crate_by_idx.get(idx)
    {
        affected_crates.insert(cname.clone());
    }

    if let Some(stem) = Path::new(rel_path).file_stem().and_then(|s| s.to_str()) {
        let lower = stem.to_ascii_lowercase();
        if lower.len() >= 3
            && !matches!(
                lower.as_str(),
                "lib" | "mod" | "main" | "index" | "__init__"
            )
        {
            affected_stems.insert(lower);
        }
    }
}

fn has_inline_rust_tests(raw_src: &str) -> bool {
    if !raw_src.contains("test") {
        return false;
    }
    let comments_scrubbed = scrub_rust_comments_and_strings(raw_src, false);
    comments_scrubbed.contains("#[cfg(test)]") || comments_scrubbed.contains("#[test]")
}

pub(super) fn is_test_path(rel_posix: &str) -> bool {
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

pub(super) fn normalize_rel_path(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    replaced.trim_start_matches("./").to_string()
}

fn extract_identifier_tokens(content: &str) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    let bytes = content.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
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

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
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
            | "u32"
            | "u64"
            | "i32"
            | "i64"
            | "f64"
    )
}
