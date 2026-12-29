//! Polyglot & brace-depth/visibility-aware Rust symbol extraction and `Cargo.toml` crate-DAG loader.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[cfg(test)]
use interlinked_core::fs_walk::list_repo_files;
use interlinked_core::fs_walk::read_utf8_bounded_single_open;

const MAX_CARGO_TOML_BYTES: u64 = 512 * 1024;

pub(super) const SKIP_DIRS: &[&str] = &[
    ".git",
    "target",
    "node_modules",
    ".venv",
    "dist",
    "build",
    "rustdoc",
    ".next",
    ".nuxt",
    ".svelte-kit",
    ".astro",
    ".turbo",
    ".wrangler",
    "coverage",
    "__pycache__",
    "templates",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RustVis {
    Pub,
    PubRestricted,
    Private,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RustSymbol {
    pub(super) name: String,
    pub(super) vis: RustVis,
}

#[derive(Debug, Clone, Default)]
pub(super) struct ExtractedFileSymbols {
    pub(super) display_symbols: Vec<String>,
    pub(super) rust_symbols: Vec<RustSymbol>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct CargoCrateInfo {
    pub(super) name: String,
    pub(super) rel_dir: String,
    pub(super) prod_deps: BTreeSet<String>,
    pub(super) dev_deps: BTreeSet<String>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct CargoWorkspace {
    /// Keyed by normalized crate name (`-` -> `_`).
    pub(super) crates: BTreeMap<String, CargoCrateInfo>,
    /// Sorted by `rel_dir.len()` descending for longest-prefix file ownership lookup.
    by_dir_desc: Vec<(String, String)>,
}

impl CargoWorkspace {
    #[cfg(test)]
    pub(super) fn load(repo_root: &Path) -> Self {
        let all_rel_files = list_repo_files(repo_root, SKIP_DIRS);
        Self::load_from_paths(repo_root, &all_rel_files)
    }

    pub(super) fn load_from_paths(repo_root: &Path, all_rel_files: &[String]) -> Self {
        let mut crates = BTreeMap::new();
        for rel_path in all_rel_files {
            let rel_dir = if rel_path == "Cargo.toml" {
                Some("")
            } else {
                rel_path.strip_suffix("/Cargo.toml")
            };
            let Some(dir) = rel_dir else {
                continue;
            };
            let full_path = repo_root.join(rel_path);
            if let Some(raw) = read_utf8_bounded_single_open(&full_path, MAX_CARGO_TOML_BYTES)
                && let Some(info) = parse_cargo_toml(dir, &raw)
            {
                crates.insert(info.name.clone(), info);
            }
        }

        let mut by_dir_desc: Vec<(String, String)> = crates
            .values()
            .map(|c| (c.rel_dir.clone(), c.name.clone()))
            .collect();
        by_dir_desc.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));

        Self {
            crates,
            by_dir_desc,
        }
    }

    pub(super) fn crate_for_path(&self, rel_posix: &str) -> Option<&CargoCrateInfo> {
        for (dir, name) in &self.by_dir_desc {
            if dir.is_empty() {
                return if is_rust_path(rel_posix) {
                    self.crates.get(name)
                } else {
                    None
                };
            }
            if rel_posix
                .strip_prefix(dir.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
            {
                return self.crates.get(name);
            }
        }
        None
    }

    pub(super) fn is_dep_allowed(&self, src_crate: &str, dst_crate: &str, allow_dev: bool) -> bool {
        if src_crate == dst_crate {
            return true;
        }
        let Some(info) = self.crates.get(src_crate) else {
            return false;
        };
        info.prod_deps.contains(dst_crate) || (allow_dev && info.dev_deps.contains(dst_crate))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TomlSection {
    Other,
    Package,
    ProdDeps,
    DevDeps,
}

fn parse_cargo_toml(rel_dir: &str, raw: &str) -> Option<CargoCrateInfo> {
    let mut pkg_name: Option<String> = None;
    let mut prod_deps = BTreeSet::new();
    let mut dev_deps = BTreeSet::new();
    let mut section = TomlSection::Other;
    let mut inline_depth = 0usize;

    for raw_line in raw.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if inline_depth > 0 {
            update_inline_depth(line, &mut inline_depth);
            continue;
        }
        if let Some(hdr) = parse_section_header(line) {
            section = classify_toml_section(hdr, &mut prod_deps, &mut dev_deps);
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        update_inline_depth(rhs, &mut inline_depth);
        let key = lhs.trim();
        let val = rhs.trim();

        match section {
            TomlSection::Package if key == "name" => {
                if let Some(unquoted) = unquote_toml_str(val) {
                    pkg_name = Some(normalize_crate_ident(unquoted));
                }
            }
            TomlSection::ProdDeps => record_dep_entry(key, val, &mut prod_deps),
            TomlSection::DevDeps => record_dep_entry(key, val, &mut dev_deps),
            _ => {}
        }
    }

    pkg_name.map(|name| CargoCrateInfo {
        name,
        rel_dir: rel_dir.to_string(),
        prod_deps,
        dev_deps,
    })
}

fn parse_section_header(line: &str) -> Option<&str> {
    if line.starts_with("[[") {
        return line
            .strip_prefix("[[")
            .and_then(|s| s.strip_suffix("]]"))
            .map(str::trim);
    }
    line.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .map(str::trim)
}

fn classify_toml_section(
    hdr: &str,
    prod_deps: &mut BTreeSet<String>,
    dev_deps: &mut BTreeSet<String>,
) -> TomlSection {
    if hdr == "package" {
        return TomlSection::Package;
    }
    if hdr == "dependencies" || hdr == "build-dependencies" {
        return TomlSection::ProdDeps;
    }
    if hdr == "dev-dependencies" {
        return TomlSection::DevDeps;
    }
    if let Some(dep) = hdr
        .strip_prefix("dependencies.")
        .or_else(|| hdr.strip_prefix("build-dependencies."))
    {
        let dep_key = dep.split('.').next().unwrap_or(dep).trim_matches('"');
        if !dep_key.is_empty() {
            prod_deps.insert(normalize_crate_ident(dep_key));
        }
        return TomlSection::Other;
    }
    if let Some(dep) = hdr.strip_prefix("dev-dependencies.") {
        let dep_key = dep.split('.').next().unwrap_or(dep).trim_matches('"');
        if !dep_key.is_empty() {
            dev_deps.insert(normalize_crate_ident(dep_key));
        }
        return TomlSection::Other;
    }
    if hdr.starts_with("target.") {
        if hdr.ends_with(".dependencies") || hdr.ends_with(".build-dependencies") {
            return TomlSection::ProdDeps;
        }
        if hdr.ends_with(".dev-dependencies") {
            return TomlSection::DevDeps;
        }
    }
    TomlSection::Other
}

fn record_dep_entry(key: &str, rhs: &str, deps: &mut BTreeSet<String>) {
    let base_key = key
        .split('.')
        .next()
        .unwrap_or(key)
        .trim()
        .trim_matches('"');
    if !base_key.is_empty() {
        deps.insert(normalize_crate_ident(base_key));
    }
    if let Some(pkg_pos) = rhs.find("package")
        && let Some(after_eq) = rhs.get(pkg_pos..).and_then(|s| s.split_once('='))
        && let Some(real_pkg) = unquote_toml_str(after_eq.1.trim())
    {
        deps.insert(normalize_crate_ident(real_pkg));
    }
}

fn update_inline_depth(s: &str, depth: &mut usize) {
    let mut in_str = false;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if in_str {
            if bytes[i] == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
        } else {
            match bytes[i] {
                b'"' => in_str = true,
                b'{' | b'[' => *depth += 1,
                b'}' | b']' => *depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        i += 1;
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_str = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if in_str {
            if bytes[i] == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if bytes[i] == b'"' {
                in_str = false;
            }
        } else if bytes[i] == b'"' {
            in_str = true;
        } else if bytes[i] == b'#' {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn unquote_toml_str(val: &str) -> Option<&str> {
    let trimmed = val.trim();
    let quote = *trimmed.as_bytes().first()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let rest = trimmed.get(1..)?;
    let end = rest.find(char::from(quote))?;
    rest.get(..end)
}

fn normalize_crate_ident(raw: &str) -> String {
    raw.trim().replace('-', "_")
}

// ---------------------------------------------------------------------------
// Zero-allocation extension predicates
// ---------------------------------------------------------------------------

fn path_ext(path: &str) -> Option<&str> {
    let file_name = path.rsplit('/').next().unwrap_or(path);
    let (_, ext) = file_name.rsplit_once('.')?;
    Some(ext)
}

pub(super) fn is_rust_path(path: &str) -> bool {
    path_ext(path).is_some_and(|e| e.eq_ignore_ascii_case("rs"))
}

pub(super) fn is_python_path(path: &str) -> bool {
    path_ext(path).is_some_and(|e| e.eq_ignore_ascii_case("py"))
}

pub(super) fn is_go_path(path: &str) -> bool {
    path_ext(path).is_some_and(|e| e.eq_ignore_ascii_case("go"))
}

pub(super) fn is_ts_js_path(path: &str) -> bool {
    path_ext(path).is_some_and(|e| {
        e.eq_ignore_ascii_case("ts")
            || e.eq_ignore_ascii_case("tsx")
            || e.eq_ignore_ascii_case("js")
            || e.eq_ignore_ascii_case("jsx")
            || e.eq_ignore_ascii_case("mjs")
            || e.eq_ignore_ascii_case("cjs")
            || e.eq_ignore_ascii_case("mts")
            || e.eq_ignore_ascii_case("cts")
    })
}

pub(super) fn is_c_cpp_path(path: &str) -> bool {
    path_ext(path).is_some_and(|e| {
        e.eq_ignore_ascii_case("c")
            || e.eq_ignore_ascii_case("h")
            || e.eq_ignore_ascii_case("cpp")
            || e.eq_ignore_ascii_case("cc")
            || e.eq_ignore_ascii_case("cxx")
            || e.eq_ignore_ascii_case("hpp")
            || e.eq_ignore_ascii_case("hh")
            || e.eq_ignore_ascii_case("hxx")
            || e.eq_ignore_ascii_case("inc")
            || e.eq_ignore_ascii_case("inl")
            || e.eq_ignore_ascii_case("def")
            || e.eq_ignore_ascii_case("td")
    })
}

pub(super) fn is_blood_path(path: &str) -> bool {
    path_ext(path).is_some_and(|e| e.eq_ignore_ascii_case("blood"))
}

pub(super) fn is_nix_path(path: &str) -> bool {
    path_ext(path).is_some_and(|e| e.eq_ignore_ascii_case("nix"))
}

pub(super) fn is_shader_or_idl_path(path: &str) -> bool {
    path_ext(path).is_some_and(|e| {
        e.eq_ignore_ascii_case("wgsl")
            || e.eq_ignore_ascii_case("metal")
            || e.eq_ignore_ascii_case("wit")
    })
}

pub(super) fn is_supported_source_path(path: &str) -> bool {
    is_rust_path(path)
        || is_blood_path(path)
        || is_python_path(path)
        || is_ts_js_path(path)
        || is_go_path(path)
        || is_c_cpp_path(path)
        || is_nix_path(path)
        || is_shader_or_idl_path(path)
}

// ---------------------------------------------------------------------------
// Brace-depth & visibility-aware Rust top-level symbol extractor + polyglot
// ---------------------------------------------------------------------------

pub(super) fn extract_file_symbols(
    rel_path: &str,
    content_or_scrubbed: &str,
) -> ExtractedFileSymbols {
    if is_rust_path(rel_path) {
        return extract_rust_top_level_symbols(content_or_scrubbed);
    }

    let is_py = is_python_path(rel_path);
    let is_blood = !is_py && is_blood_path(rel_path);
    let is_ts = !is_py && !is_blood && is_ts_js_path(rel_path);
    let is_go = !is_py && !is_blood && !is_ts && is_go_path(rel_path);
    let is_c = !is_py && !is_blood && !is_ts && !is_go && is_c_cpp_path(rel_path);
    let is_nix = !is_py && !is_blood && !is_ts && !is_go && !is_c && is_nix_path(rel_path);
    let is_shader = !is_py
        && !is_blood
        && !is_ts
        && !is_go
        && !is_c
        && !is_nix
        && is_shader_or_idl_path(rel_path);

    let mut display = Vec::new();
    let mut seen = BTreeSet::new();
    for line in content_or_scrubbed.lines() {
        let trimmed = line.trim();
        let sym = if is_py {
            extract_python_symbol(trimmed)
        } else if is_blood {
            extract_blood_symbol(trimmed)
        } else if is_ts {
            extract_ts_js_symbol(trimmed)
        } else if is_go {
            extract_go_symbol(trimmed)
        } else if is_c {
            extract_c_cpp_symbol(trimmed)
        } else if is_nix {
            extract_nix_symbol(trimmed)
        } else if is_shader {
            extract_shader_or_idl_symbol(trimmed)
        } else {
            None
        };
        if let Some(name) = sym
            && seen.insert(name.clone())
        {
            display.push(name);
        }
    }

    ExtractedFileSymbols {
        display_symbols: display,
        rust_symbols: Vec::new(),
    }
}

/// Extracts top-level (`brace_depth == 0`) Rust items across all visibilities from
/// comment/string-scrubbed Rust source, ignoring `depth >= 1` `impl` and `extern` blocks.
fn extract_rust_top_level_symbols(scrubbed: &str) -> ExtractedFileSymbols {
    let bytes = scrubbed.as_bytes();
    let mut cursor = 0usize;
    let mut rust_symbols: Vec<RustSymbol> = Vec::new();
    let mut seen_all = BTreeSet::new();
    let mut has_macro_export = false;

    while cursor < bytes.len() {
        skip_ws(bytes, &mut cursor);
        if cursor >= bytes.len() {
            break;
        }
        if bytes[cursor] == b'#' && bytes.get(cursor + 1) == Some(&b'[') {
            let attr_start = cursor + 2;
            cursor = skip_balanced_delim(bytes, cursor + 1, b'[', b']');
            if let Some(inner) = scrubbed.get(attr_start..cursor.saturating_sub(1))
                && inner.contains("macro_export")
            {
                has_macro_export = true;
            }
            continue;
        }

        let vis = parse_rust_visibility(scrubbed, bytes, &mut cursor);
        skip_rust_qualifiers(scrubbed, bytes, &mut cursor);

        if let Some(sym) =
            try_parse_top_level_item(scrubbed, bytes, &mut cursor, vis, has_macro_export)
            && seen_all.insert(sym.name.clone())
        {
            rust_symbols.push(sym);
        }
        has_macro_export = false;
        skip_to_end_of_top_level_item(bytes, &mut cursor);
    }

    let mut display_symbols: Vec<String> = rust_symbols
        .iter()
        .filter(|s| matches!(s.vis, RustVis::Pub | RustVis::PubRestricted))
        .map(|s| s.name.clone())
        .collect();

    if display_symbols.is_empty() {
        display_symbols = rust_symbols.iter().map(|s| s.name.clone()).collect();
    }

    ExtractedFileSymbols {
        display_symbols,
        rust_symbols,
    }
}

fn parse_rust_visibility(src: &str, bytes: &[u8], cursor: &mut usize) -> RustVis {
    skip_ws(bytes, cursor);
    let Some((kw, next_pos)) = peek_ident(src, bytes, *cursor) else {
        return RustVis::Private;
    };
    if kw != "pub" {
        return RustVis::Private;
    }
    *cursor = next_pos;
    skip_ws(bytes, cursor);
    if bytes.get(*cursor) != Some(&b'(') {
        return RustVis::Pub;
    }
    let inner_start = *cursor + 1;
    let close_end = skip_balanced_delim(bytes, *cursor, b'(', b')');
    let inner = src
        .get(inner_start..close_end.saturating_sub(1))
        .unwrap_or("")
        .trim();
    *cursor = close_end;
    if inner == "self" {
        RustVis::Private
    } else {
        RustVis::PubRestricted
    }
}

fn skip_rust_qualifiers(src: &str, bytes: &[u8], cursor: &mut usize) {
    loop {
        skip_ws(bytes, cursor);
        let Some((kw, next_pos)) = peek_ident(src, bytes, *cursor) else {
            break;
        };
        match kw {
            "async" | "unsafe" | "extern" | "default" => {
                *cursor = next_pos;
            }
            "const" => {
                let mut probe = next_pos;
                skip_ws(bytes, &mut probe);
                if let Some((after_const, _)) = peek_ident(src, bytes, probe)
                    && matches!(after_const, "fn" | "async" | "unsafe" | "extern")
                {
                    *cursor = next_pos;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
}

fn try_parse_top_level_item(
    src: &str,
    bytes: &[u8],
    cursor: &mut usize,
    vis: RustVis,
    has_macro_export: bool,
) -> Option<RustSymbol> {
    skip_ws(bytes, cursor);
    let (kw, after_kw) = peek_ident(src, bytes, *cursor)?;
    match kw {
        "fn" | "struct" | "enum" | "trait" | "type" | "union" | "const" => {
            *cursor = after_kw;
            skip_ws(bytes, cursor);
            let (name, after_name) = peek_ident(src, bytes, *cursor)?;
            *cursor = after_name;
            (name != "_").then(|| RustSymbol {
                name: name.to_string(),
                vis,
            })
        }
        "static" => {
            *cursor = after_kw;
            skip_ws(bytes, cursor);
            let (first, after_first) = peek_ident(src, bytes, *cursor)?;
            *cursor = after_first;
            let name = if first == "mut" {
                skip_ws(bytes, cursor);
                let (real, after_real) = peek_ident(src, bytes, *cursor)?;
                *cursor = after_real;
                real
            } else {
                first
            };
            (name != "_").then(|| RustSymbol {
                name: name.to_string(),
                vis,
            })
        }
        "macro_rules" => {
            *cursor = after_kw;
            skip_ws(bytes, cursor);
            if bytes.get(*cursor) != Some(&b'!') {
                return None;
            }
            *cursor += 1;
            skip_ws(bytes, cursor);
            let (name, after_name) = peek_ident(src, bytes, *cursor)?;
            *cursor = after_name;
            let macro_vis = if has_macro_export {
                RustVis::Pub
            } else {
                RustVis::PubRestricted
            };
            Some(RustSymbol {
                name: name.to_string(),
                vis: macro_vis,
            })
        }
        _ => None,
    }
}

fn skip_to_end_of_top_level_item(bytes: &[u8], cursor: &mut usize) {
    let mut brace_depth = 0usize;
    let mut saw_block = false;
    let mut seen_eq = false;

    while *cursor < bytes.len() {
        match bytes[*cursor] {
            b'=' if brace_depth == 0 => {
                seen_eq = true;
                *cursor += 1;
            }
            b'{' => {
                brace_depth += 1;
                saw_block = true;
                *cursor += 1;
            }
            b'}' => {
                brace_depth = brace_depth.saturating_sub(1);
                *cursor += 1;
                if brace_depth == 0 && saw_block && !seen_eq {
                    return;
                }
            }
            b';' if brace_depth == 0 => {
                *cursor += 1;
                return;
            }
            _ => {
                *cursor += 1;
            }
        }
    }
}

fn skip_balanced_delim(bytes: &[u8], start: usize, open: u8, close: u8) -> usize {
    let mut depth = 0usize;
    let mut i = start;
    while i < bytes.len() {
        if bytes[i] == open {
            depth += 1;
        } else if bytes[i] == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    bytes.len()
}

fn skip_ws(bytes: &[u8], cursor: &mut usize) {
    while bytes.get(*cursor).is_some_and(u8::is_ascii_whitespace) {
        *cursor += 1;
    }
}

fn peek_ident<'a>(src: &'a str, bytes: &[u8], start: usize) -> Option<(&'a str, usize)> {
    let first = *bytes.get(start)?;
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return None;
    }
    let mut end = start + 1;
    while bytes
        .get(end)
        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        end += 1;
    }
    src.get(start..end).map(|s| (s, end))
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
        "export const ",
        "export enum ",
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
    if trimmed.starts_with("static ") {
        return None;
    }
    for prefix in ["struct ", "class ", "enum ", "enum class "] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return take_ident(rest);
        }
    }
    let paren_idx = trimmed.find('(')?;
    if !trimmed.get(paren_idx + 1..)?.contains(')')
        || !(trimmed.ends_with('{') || trimmed.ends_with('}') || trimmed.ends_with(';'))
    {
        return None;
    }
    let before = trimmed.get(..paren_idx)?.trim_end();
    let candidate = before
        .rsplit(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .next()?;
    let has_return_prefix = before
        .strip_suffix(candidate)
        .is_some_and(|prefix| !prefix.trim().is_empty() && !prefix.contains('='));
    let valid = has_return_prefix
        && !candidate.is_empty()
        && !matches!(
            candidate,
            "if" | "for" | "while" | "switch" | "return" | "else" | "catch" | "sizeof"
        )
        && candidate
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_');
    valid.then(|| candidate.to_string())
}

fn extract_blood_symbol(trimmed: &str) -> Option<String> {
    if trimmed.starts_with("//") || trimmed.starts_with('@') {
        return None;
    }
    let mut rest = trimmed;
    while let Some(after) = rest
        .strip_prefix("pub ")
        .or_else(|| rest.strip_prefix("priv "))
        .or_else(|| rest.strip_prefix("linear "))
        .or_else(|| rest.strip_prefix("shareable "))
        .or_else(|| rest.strip_prefix("extern "))
    {
        rest = after.trim_start();
    }
    for kw in [
        "fn ", "struct ", "enum ", "trait ", "service ", "layer ", "bundle ", "type ", "const ",
    ] {
        if let Some(after_kw) = rest.strip_prefix(kw) {
            let after_kw = after_kw.trim_start();
            if kw == "fn "
                && let Some((recv, method)) = after_kw.split_once('.')
                && take_ident(recv).is_some_and(|id| id == recv)
                && let Some(m) = take_ident(method)
            {
                return Some(m);
            }
            return take_ident(after_kw);
        }
    }
    None
}

fn extract_nix_symbol(trimmed: &str) -> Option<String> {
    if trimmed.starts_with('#') || trimmed.starts_with('{') || trimmed.starts_with('}') {
        return None;
    }
    let (name, rest) = trimmed.split_once('=')?;
    let name = name.trim();
    if name.is_empty() || name.contains('.') || name.contains(' ') {
        return None;
    }
    if !rest.contains(';') && !rest.contains('{') {
        return None;
    }
    take_ident(name)
}

fn extract_shader_or_idl_symbol(trimmed: &str) -> Option<String> {
    for prefix in ["fn ", "struct ", "interface ", "world "] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return take_ident(rest);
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
    let first = *ident.as_bytes().first()?;
    (first.is_ascii_alphabetic() || first == b'_').then(|| ident.to_string())
}
