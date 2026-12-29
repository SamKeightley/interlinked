//! Transitive reverse-BFS impact discovery and test-path classification.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;

use super::graph::{ParsedSourceFile, ReferenceGraph};

pub(super) fn compute_transitive_impact(
    parsed_files: &[ParsedSourceFile],
    graph: &ReferenceGraph,
    changed_set: &BTreeSet<String>,
) -> (Vec<String>, Vec<String>) {
    let n = graph.paths.len();
    let path_to_idx: HashMap<&str, usize> = graph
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
        for (u_idx, pf) in parsed_files.iter().enumerate() {
            if !pf.embedded_rel_paths.is_empty()
                && !changed_set.contains(&pf.rel_path)
                && pf.embedded_rel_paths.iter().any(|p| p == changed_path)
                && visited_deps.insert(u_idx)
            {
                queue.push_back(u_idx);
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

    collect_dependents_and_tests(
        parsed_files,
        graph,
        &path_to_idx,
        changed_set,
        &mut visited_deps,
    )
}

fn collect_dependents_and_tests(
    parsed_files: &[ParsedSourceFile],
    graph: &ReferenceGraph,
    path_to_idx: &HashMap<&str, usize>,
    changed_set: &BTreeSet<String>,
    visited_deps: &mut BTreeSet<usize>,
) -> (Vec<String>, Vec<String>) {
    let mut affected_crates = BTreeSet::new();
    let mut affected_stems = HashSet::new();
    let mut affected_tests = BTreeSet::new();

    for changed_path in changed_set {
        record_affected_metadata(
            changed_path,
            parsed_files,
            graph,
            path_to_idx,
            &mut affected_crates,
            &mut affected_stems,
            &mut affected_tests,
        );
    }
    for &dep_idx in visited_deps.iter() {
        let dep_path = &graph.paths[dep_idx];
        record_affected_metadata(
            dep_path,
            parsed_files,
            graph,
            path_to_idx,
            &mut affected_crates,
            &mut affected_stems,
            &mut affected_tests,
        );
    }

    for (idx, rel_path) in graph.paths.iter().enumerate() {
        if !is_test_path(rel_path) {
            continue;
        }
        let crate_hit = graph
            .crate_by_idx
            .get(idx)
            .and_then(|c| c.as_ref())
            .is_some_and(|c| affected_crates.contains(c));
        let stem_hit = test_stem_matches(rel_path, &affected_stems);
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
    parsed_files: &[ParsedSourceFile],
    graph: &ReferenceGraph,
    path_to_idx: &HashMap<&str, usize>,
    affected_crates: &mut BTreeSet<String>,
    affected_stems: &mut HashSet<String>,
    affected_tests: &mut BTreeSet<String>,
) {
    let idx_opt = path_to_idx.get(rel_path).copied();
    let has_inline_tests = idx_opt
        .and_then(|i| parsed_files.get(i))
        .is_some_and(|pf| pf.has_inline_rust_tests);

    if is_test_path(rel_path) || has_inline_tests {
        affected_tests.insert(rel_path.to_string());
    }

    if let Some(Some(cname)) = idx_opt.and_then(|i| graph.crate_by_idx.get(i)) {
        affected_crates.insert(cname.clone());
    }

    if let Some(stem) = Path::new(rel_path).file_stem().and_then(|s| s.to_str()) {
        let lower = stem.to_ascii_lowercase();
        if is_usable_stem(&lower) {
            affected_stems.insert(lower);
        }
    }
}

fn is_usable_stem(lower: &str) -> bool {
    lower.len() >= 3
        && !matches!(
            lower,
            "lib"
                | "mod"
                | "main"
                | "index"
                | "__init__"
                | "test"
                | "tests"
                | "testing"
                | "spec"
                | "specs"
                | "bench"
                | "err"
                | "error"
                | "util"
                | "utils"
                | "common"
                | "types"
                | "base"
                | "core"
                | "config"
                | "helper"
                | "helpers"
        )
}

fn test_stem_matches(rel_path: &str, affected_stems: &HashSet<String>) -> bool {
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    let stem = Path::new(file_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(file_name);
    let tokens = tokenize_stem(stem);
    if tokens.iter().any(|t| affected_stems.contains(t)) {
        return true;
    }
    tokens
        .windows(2)
        .any(|pair| affected_stems.contains(&format!("{}{}", pair[0], pair[1])))
}

fn tokenize_stem(stem: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = stem.chars().collect();
    for (i, ch) in chars.iter().copied().enumerate() {
        if ch == '_' || ch == '-' || ch == '.' {
            if !current.is_empty() {
                tokens.push(current.to_ascii_lowercase());
                current.clear();
            }
            continue;
        }
        if ch.is_ascii_uppercase()
            && !current.is_empty()
            && chars
                .get(i.saturating_sub(1))
                .is_some_and(|prev| prev.is_ascii_lowercase() || prev.is_ascii_digit())
        {
            tokens.push(current.to_ascii_lowercase());
            current.clear();
        }
        current.push(ch);
    }
    if !current.is_empty() {
        tokens.push(current.to_ascii_lowercase());
    }
    tokens
}

pub(super) fn is_test_path(rel_posix: &str) -> bool {
    if has_test_dir_segment(rel_posix) {
        return true;
    }
    let file_name = rel_posix.rsplit('/').next().unwrap_or(rel_posix);
    if has_case_sensitive_test_suffix(file_name) {
        return true;
    }
    let lower = file_name.to_ascii_lowercase();
    lower == "tests.rs"
        || lower == "tests.blood"
        || lower.starts_with("test_")
        || lower.contains("_tests.")
        || lower.contains("_test.")
        || lower.contains("_test_")
        || lower.contains(".test.")
        || lower.contains(".spec.")
        || lower.contains("_spec.")
}

fn has_test_dir_segment(rel_posix: &str) -> bool {
    let lower = rel_posix.to_ascii_lowercase();
    const DIRS: &[&str] = &["tests/", "test/", "unittests/", "selftests/", "__tests__/"];
    DIRS.iter()
        .any(|dir| lower.starts_with(dir) || lower.contains(&format!("/{dir}")))
}

fn has_case_sensitive_test_suffix(file_name: &str) -> bool {
    const SUFFIXES: &[&str] = &[
        "Test.cpp",
        "Tests.cpp",
        "Test.cc",
        "Tests.cc",
        "Test.cxx",
        "Test.rs",
    ];
    SUFFIXES.iter().any(|suf| file_name.ends_with(suf))
}
