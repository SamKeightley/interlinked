//! Polyglot structural declaration scanner across Rust, TypeScript/JS, Python, Go, C/C++, Zig,
//! SQL, and Blood.

pub use crate::analyze::extract_contract_feature_tokens;
use crate::analyze::{build_green_tree, build_parsed_file};
use crate::green::{GreenNode, TokenKind};
use crate::lexer::{Language, LexSpan, lex_spans};
use crate::{ParsedFile, SymbolKind};

/// Raw monotonic byte span of an extracted declaration prior to hash/capability analysis.
#[derive(Debug, Clone)]
pub struct RawDecl {
    pub kind: SymbolKind,
    pub name: String,
    pub parent_scope: Option<String>,
    pub start: usize,
    pub sig_end: usize,
    pub end: usize,
}

/// Builds both the lossless [`GreenNode`] CST and projected [`ParsedFile`] for `(path_hint, src)`.
#[must_use]
pub fn parse_source_with_green(path_hint: &str, src: &str) -> (GreenNode, ParsedFile) {
    let lang = Language::detect(path_hint, src);
    let tokens = lex_spans(lang, src);
    let raw_decls = extract_declarations(lang, src, &tokens);
    let sanitized = sanitize_monotonic_decls(src.len(), raw_decls);

    let green_root = build_green_tree(src, &tokens, &sanitized);
    let parsed = build_parsed_file(path_hint, src, &tokens, &sanitized);
    (green_root, parsed)
}

fn extract_declarations(lang: Language, src: &str, tokens: &[LexSpan]) -> Vec<RawDecl> {
    match lang {
        Language::Python => extract_python_decls(src, tokens),
        Language::Sql => extract_sql_decls(src, tokens),
        _ => extract_brace_decls(lang, src, tokens),
    }
}

fn sanitize_monotonic_decls(src_len: usize, decls: Vec<RawDecl>) -> Vec<RawDecl> {
    let mut clean = Vec::with_capacity(decls.len());
    let mut cursor = 0usize;
    for mut d in decls {
        if d.start < cursor || d.end <= d.start || d.end > src_len {
            continue;
        }
        d.sig_end = d.sig_end.clamp(d.start, d.end);
        cursor = d.end;
        clean.push(d);
    }
    clean
}

// ============================================================================================== //
// Python Token-Aligned Indentation Declaration Scanner
// ============================================================================================== //

struct PyLogicalLine {
    indent: usize,
    tok_start: usize,
    tok_end: usize,
}

fn measure_indent_columns(ws: &str) -> usize {
    let mut cols = 0usize;
    for b in ws.bytes() {
        if b == b' ' {
            cols += 1;
        } else if b == b'\t' {
            cols += 4;
        }
    }
    cols
}

fn build_python_logical_lines(src: &str, tokens: &[LexSpan]) -> Vec<PyLogicalLine> {
    let mut lines = Vec::new();
    let mut idx = 0usize;

    while idx < tokens.len() {
        let mut indent = 0usize;
        if tokens[idx].kind == TokenKind::Whitespace {
            indent = measure_indent_columns(tokens[idx].slice(src));
            idx += 1;
        }
        let first_code = idx;
        let mut last_code = idx;
        let mut paren_depth = 0i32;

        while idx < tokens.len() {
            let tok = tokens[idx];
            if tok.kind == TokenKind::Newline && paren_depth == 0 {
                idx += 1;
                break;
            }
            if !tok.kind.is_trivia() {
                match tok.slice(src) {
                    "(" | "[" | "{" => paren_depth += 1,
                    ")" | "]" | "}" => paren_depth = (paren_depth - 1).max(0),
                    _ => {}
                }
                last_code = idx + 1;
            }
            idx += 1;
        }

        if last_code > first_code {
            lines.push(PyLogicalLine {
                indent,
                tok_start: first_code,
                tok_end: last_code,
            });
        }
    }
    lines
}

fn find_py_logical_block_end(
    lines: &[PyLogicalLine],
    start_idx: usize,
    base_indent: usize,
) -> usize {
    let mut k = start_idx + 1;
    while k < lines.len() && lines[k].indent > base_indent {
        k += 1;
    }
    k
}

fn py_line_header_colon_end(src: &str, tokens: &[LexSpan], line: &PyLogicalLine) -> usize {
    let mut paren_depth = 0i32;
    for tok in &tokens[line.tok_start..line.tok_end] {
        if tok.kind.is_trivia() {
            continue;
        }
        match tok.slice(src) {
            "(" | "[" => paren_depth += 1,
            ")" | "]" => paren_depth = (paren_depth - 1).max(0),
            ":" if paren_depth == 0 => return tok.end,
            _ => {}
        }
    }
    tokens[line.tok_end - 1].end
}

fn py_line_def_name(src: &str, tokens: &[LexSpan], line: &PyLogicalLine) -> Option<String> {
    let mut cur = line.tok_start;
    if tokens[cur].slice(src) == "async" {
        cur = next_non_trivia_in_range(tokens, cur + 1, line.tok_end)?;
    }
    if tokens[cur].slice(src) != "def" {
        return None;
    }
    let name_idx = next_non_trivia_in_range(tokens, cur + 1, line.tok_end)?;
    (tokens[name_idx].kind == TokenKind::Ident).then(|| tokens[name_idx].slice(src).to_owned())
}

fn py_line_kw_name(
    src: &str,
    tokens: &[LexSpan],
    line: &PyLogicalLine,
    kw: &str,
) -> Option<String> {
    if tokens[line.tok_start].slice(src) != kw {
        return None;
    }
    let name_idx = next_non_trivia_in_range(tokens, line.tok_start + 1, line.tok_end)?;
    (tokens[name_idx].kind == TokenKind::Ident).then(|| tokens[name_idx].slice(src).to_owned())
}

fn next_non_trivia_in_range(tokens: &[LexSpan], mut idx: usize, end: usize) -> Option<usize> {
    while idx < end {
        if !tokens[idx].kind.is_trivia() {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

struct PyScanState {
    decls: Vec<RawDecl>,
    class_stack: Vec<(usize, String)>,
    pending_decorator_byte: Option<usize>,
}

impl PyScanState {
    fn new() -> Self {
        Self {
            decls: Vec::new(),
            class_stack: Vec::new(),
            pending_decorator_byte: None,
        }
    }

    fn pop_dedented(&mut self, indent: usize) {
        while let Some(&(c_indent, _)) = self.class_stack.last() {
            if indent <= c_indent {
                self.class_stack.pop();
            } else {
                break;
            }
        }
    }

    fn step_line(
        &mut self,
        src: &str,
        tokens: &[LexSpan],
        lines: &[PyLogicalLine],
        idx: usize,
    ) -> usize {
        let line = &lines[idx];
        self.pop_dedented(line.indent);

        if tokens[line.tok_start].slice(src) == "@" {
            self.pending_decorator_byte
                .get_or_insert(tokens[line.tok_start].start);
            return idx + 1;
        }

        let item_start = self
            .pending_decorator_byte
            .take()
            .unwrap_or(tokens[line.tok_start].start);

        if let Some(name) = py_line_kw_name(src, tokens, line, "class") {
            return self.emit_py_class(src, tokens, lines, idx, name, item_start);
        }
        let parent_scope = self.class_stack.last().map(|(_, name)| name.clone());
        if let Some(name) = py_line_def_name(src, tokens, line) {
            let block_end = find_py_logical_block_end(lines, idx, line.indent);
            let end = tokens[lines[block_end - 1].tok_end - 1].end;
            let sig_end = py_line_header_colon_end(src, tokens, line);
            self.decls.push(RawDecl {
                kind: SymbolKind::Fn,
                name,
                parent_scope,
                start: item_start,
                sig_end,
                end,
            });
            return block_end;
        }
        if line.indent == 0
            && let Some(name) = py_line_kw_name(src, tokens, line, "type")
        {
            let end = tokens[line.tok_end - 1].end;
            self.decls.push(RawDecl {
                kind: SymbolKind::TypeAlias,
                name,
                parent_scope: None,
                start: item_start,
                sig_end: end,
                end,
            });
        }
        idx + 1
    }

    fn emit_py_class(
        &mut self,
        src: &str,
        tokens: &[LexSpan],
        lines: &[PyLogicalLine],
        idx: usize,
        name: String,
        item_start: usize,
    ) -> usize {
        let parent_scope = self.class_stack.last().map(|(_, s)| s.clone());
        let line = &lines[idx];
        let block_end = find_py_logical_block_end(lines, idx, line.indent);
        let has_methods =
            (idx + 1..block_end).any(|k| py_line_def_name(src, tokens, &lines[k]).is_some());
        let hdr_end = py_line_header_colon_end(src, tokens, line);
        if has_methods {
            self.decls.push(RawDecl {
                kind: SymbolKind::Class,
                name: name.clone(),
                parent_scope,
                start: item_start,
                sig_end: hdr_end,
                end: hdr_end,
            });
            self.class_stack.push((line.indent, name));
            return idx + 1;
        }
        let end = tokens[lines[block_end - 1].tok_end - 1].end;
        self.decls.push(RawDecl {
            kind: SymbolKind::Class,
            name,
            parent_scope,
            start: item_start,
            sig_end: hdr_end,
            end,
        });
        block_end
    }
}

fn extract_python_decls(src: &str, tokens: &[LexSpan]) -> Vec<RawDecl> {
    let lines = build_python_logical_lines(src, tokens);
    let mut state = PyScanState::new();
    let mut idx = 0usize;
    while idx < lines.len() {
        idx = state.step_line(src, tokens, &lines, idx);
    }
    state.decls
}

// ============================================================================================== //
// SQL Statement Declaration Scanner
// ============================================================================================== //

fn extract_sql_decls(src: &str, tokens: &[LexSpan]) -> Vec<RawDecl> {
    let non_trivia: Vec<LexSpan> = tokens
        .iter()
        .copied()
        .filter(|t| !t.kind.is_trivia())
        .collect();
    let mut decls = Vec::new();
    let mut idx = 0usize;

    while idx < non_trivia.len() {
        let stmt_start_idx = idx;
        while idx < non_trivia.len() && non_trivia[idx].slice(src) != ";" {
            idx += 1;
        }
        let stmt_end_byte = if idx < non_trivia.len() {
            let semi_end = non_trivia[idx].end;
            idx += 1;
            semi_end
        } else {
            non_trivia[non_trivia.len() - 1].end
        };

        let stmt_tokens = &non_trivia[stmt_start_idx..idx.min(non_trivia.len())];
        if let Some((kind, name)) = classify_sql_statement(src, stmt_tokens) {
            let start = stmt_tokens[0].start;
            decls.push(RawDecl {
                kind,
                name,
                parent_scope: None,
                start,
                sig_end: stmt_end_byte,
                end: stmt_end_byte,
            });
        }
    }
    decls
}

fn classify_sql_statement(src: &str, stmt: &[LexSpan]) -> Option<(SymbolKind, String)> {
    if stmt.len() < 3 {
        return None;
    }
    let first = stmt[0].slice(src).to_ascii_uppercase();
    if !matches!(first.as_str(), "CREATE" | "ALTER" | "DROP") {
        return None;
    }

    let mut pos = 1usize;
    while pos < stmt.len() {
        let kw = stmt[pos].slice(src).to_ascii_uppercase();
        if matches!(
            kw.as_str(),
            "OR" | "REPLACE" | "TEMP" | "TEMPORARY" | "UNIQUE" | "MATERIALIZED"
        ) {
            pos += 1;
        } else {
            break;
        }
    }
    let obj_kw = stmt.get(pos)?.slice(src).to_ascii_uppercase();
    let kind = match obj_kw.as_str() {
        "FUNCTION" | "PROCEDURE" => SymbolKind::Fn,
        "TABLE" | "VIEW" | "INDEX" | "TRIGGER" | "SCHEMA" | "TYPE" | "SEQUENCE" | "DOMAIN" => {
            SymbolKind::SqlDdl
        }
        _ => return None,
    };

    pos += 1;
    while pos < stmt.len() {
        let upper = stmt[pos].slice(src).to_ascii_uppercase();
        if matches!(upper.as_str(), "IF" | "NOT" | "EXISTS") {
            pos += 1;
        } else {
            break;
        }
    }
    let mut name_tok = stmt.get(pos)?.slice(src);
    if stmt.get(pos + 1).map(|t| t.slice(src)) == Some(".")
        && let Some(sub) = stmt.get(pos + 2)
    {
        name_tok = sub.slice(src);
    }
    let cleaned = name_tok.trim_matches(['"', '`', '\'']).to_owned();
    (!cleaned.is_empty()).then_some((kind, cleaned))
}

// ============================================================================================== //
// Brace & Semicolon Polyglot Declaration Scanner (Rust, TS/JS, Go, C/C++, Zig, Blood)
// ============================================================================================== //

struct MatchedHeader {
    kind: SymbolKind,
    name: String,
    explicit_parent: Option<String>,
    is_container: bool,
}

struct BraceScanState {
    decls: Vec<RawDecl>,
    scope_stack: Vec<(i32, String)>,
    brace_depth: i32,
    attr_start: Option<usize>,
}

impl BraceScanState {
    fn new() -> Self {
        Self {
            decls: Vec::new(),
            scope_stack: Vec::new(),
            brace_depth: 0,
            attr_start: None,
        }
    }

    fn close_brace(&mut self) {
        while let Some(&(d, _)) = self.scope_stack.last() {
            if self.brace_depth <= d {
                self.scope_stack.pop();
            } else {
                break;
            }
        }
        self.brace_depth = (self.brace_depth - 1).max(0);
        self.attr_start = None;
    }

    fn try_consume_attr(
        &mut self,
        lang: Language,
        src: &str,
        nt: &[LexSpan],
        idx: usize,
    ) -> Option<usize> {
        let tok_str = nt[idx].slice(src);
        if tok_str == "#" && nt.get(idx + 1).map(|t| t.slice(src)) == Some("[") {
            self.attr_start.get_or_insert(nt[idx].start);
            return Some(skip_balanced(nt, src, idx + 1, "[", "]"));
        }
        if tok_str == "@" && lang == Language::TypeScript {
            self.attr_start.get_or_insert(nt[idx].start);
            return Some(skip_decorator(nt, src, idx + 1));
        }
        None
    }

    fn try_consume_decl(
        &mut self,
        lang: Language,
        src: &str,
        nt: &[LexSpan],
        idx: usize,
    ) -> Option<usize> {
        let active_target = self.scope_stack.last().map_or(0, |&(d, _)| d);
        if self.brace_depth != active_target {
            return None;
        }
        let (hdr, after_hdr_idx) = match_brace_header(lang, src, nt, idx, self.brace_depth > 0)?;
        let start = self.attr_start.take().unwrap_or(nt[idx].start);
        let parent_scope = hdr
            .explicit_parent
            .or_else(|| self.scope_stack.last().map(|(_, s)| s.clone()));
        let (open_brace_idx, end_idx, sig_end_byte) =
            locate_item_bounds(src, nt, idx, after_hdr_idx);

        if hdr.is_container
            && let Some(ob_idx) = open_brace_idx
            && container_has_inner_members(lang, src, nt, ob_idx + 1, end_idx)
        {
            let brace_end_byte = nt[ob_idx].end;
            self.decls.push(RawDecl {
                kind: hdr.kind,
                name: hdr.name.clone(),
                parent_scope,
                start,
                sig_end: brace_end_byte,
                end: brace_end_byte,
            });
            self.brace_depth += 1;
            self.scope_stack.push((self.brace_depth, hdr.name));
            return Some(ob_idx + 1);
        }

        self.decls.push(RawDecl {
            kind: hdr.kind,
            name: hdr.name,
            parent_scope,
            start,
            sig_end: sig_end_byte,
            end: nt[end_idx].end,
        });
        Some(end_idx + 1)
    }
}

fn extract_brace_decls(lang: Language, src: &str, tokens: &[LexSpan]) -> Vec<RawDecl> {
    let nt: Vec<LexSpan> = tokens
        .iter()
        .copied()
        .filter(|t| !t.kind.is_trivia())
        .collect();
    let mut state = BraceScanState::new();
    let mut idx = 0usize;

    while idx < nt.len() {
        let tok_str = nt[idx].slice(src);
        if tok_str == "{" {
            state.brace_depth += 1;
            state.attr_start = None;
            idx += 1;
        } else if tok_str == "}" {
            state.close_brace();
            idx += 1;
        } else if let Some(next_idx) = state.try_consume_attr(lang, src, &nt, idx) {
            idx = next_idx;
        } else if let Some(next_idx) = state.try_consume_decl(lang, src, &nt, idx) {
            idx = next_idx;
        } else {
            if tok_str == ";" {
                state.attr_start = None;
            }
            idx += 1;
        }
    }

    state.decls
}

pub(crate) fn skip_balanced(
    nt: &[LexSpan],
    src: &str,
    start_idx: usize,
    open: &str,
    close: &str,
) -> usize {
    let mut depth = 0i32;
    let mut i = start_idx;
    while i < nt.len() {
        let s = nt[i].slice(src);
        if s == open {
            depth += 1;
        } else if s == close {
            depth -= 1;
            if depth <= 0 {
                return i + 1;
            }
        }
        i += 1;
    }
    nt.len()
}

fn skip_decorator(nt: &[LexSpan], src: &str, mut idx: usize) -> usize {
    if idx < nt.len() && nt[idx].kind == TokenKind::Ident {
        idx += 1;
    }
    if nt.get(idx).map(|t| t.slice(src)) == Some("(") {
        return skip_balanced(nt, src, idx, "(", ")");
    }
    idx
}

fn is_single_modifier_token(lang: Language, src: &str, nt: &[LexSpan], idx: usize) -> bool {
    let s = nt[idx].slice(src);
    if matches!(
        s,
        "pub"
            | "export"
            | "default"
            | "async"
            | "unsafe"
            | "inline"
            | "abstract"
            | "declare"
            | "public"
            | "private"
            | "protected"
            | "virtual"
            | "constexpr"
    ) {
        return true;
    }
    if s == "const" && matches!(nt.get(idx + 1).map(|t| t.slice(src)), Some("fn" | "enum")) {
        return true;
    }
    s == "static" && lang == Language::TypeScript
}

fn skip_modifiers(lang: Language, src: &str, nt: &[LexSpan], mut idx: usize) -> usize {
    while idx < nt.len() {
        let s = nt[idx].slice(src);
        if s == "pub" && nt.get(idx + 1).map(|t| t.slice(src)) == Some("(") {
            idx = skip_balanced(nt, src, idx + 1, "(", ")");
        } else if s == "extern" {
            idx += 1;
            if nt.get(idx).map(|t| t.kind) == Some(TokenKind::StringLit) {
                idx += 1;
            }
        } else if is_single_modifier_token(lang, src, nt, idx) {
            idx += 1;
        } else {
            break;
        }
    }
    idx
}

fn match_brace_header(
    lang: Language,
    src: &str,
    nt: &[LexSpan],
    start_idx: usize,
    in_class_or_impl: bool,
) -> Option<(MatchedHeader, usize)> {
    if lang == Language::Cpp
        && nt[start_idx].slice(src) == "#"
        && nt.get(start_idx + 1).map(|t| t.slice(src)) == Some("define")
        && let Some(name_tok) = nt.get(start_idx + 2)
        && name_tok.kind == TokenKind::Ident
    {
        return Some((
            MatchedHeader {
                kind: SymbolKind::Const,
                name: name_tok.slice(src).to_owned(),
                explicit_parent: None,
                is_container: false,
            },
            start_idx + 3,
        ));
    }

    let kw_idx = skip_modifiers(lang, src, nt, start_idx);
    let kw = nt.get(kw_idx)?.slice(src);

    match kw {
        "fn" | "function" => parse_fn_header(src, nt, kw_idx + 1),
        "func" => parse_go_func_header(src, nt, kw_idx + 1),
        "struct" => parse_simple_named(src, nt, kw_idx + 1, SymbolKind::Struct, false),
        "enum" => parse_enum_header(src, nt, kw_idx + 1),
        "trait" => parse_simple_named(src, nt, kw_idx + 1, SymbolKind::Trait, false),
        "effect" if lang == Language::Blood => {
            parse_simple_named(src, nt, kw_idx + 1, SymbolKind::Interface, false)
        }
        "handler" if lang == Language::Blood => {
            parse_simple_named(src, nt, kw_idx + 1, SymbolKind::Impl, false)
        }
        "interface" => parse_simple_named(src, nt, kw_idx + 1, SymbolKind::Interface, false),
        "class" => parse_simple_named(src, nt, kw_idx + 1, SymbolKind::Class, true),
        "impl" => parse_rust_impl_header(src, nt, kw_idx + 1),
        "mod" | "namespace" | "package" => {
            parse_simple_named(src, nt, kw_idx + 1, SymbolKind::Module, true)
        }
        "type" => parse_type_keyword_header(lang, src, nt, kw_idx + 1),
        "const" | "static" => parse_const_keyword_header(lang, src, nt, kw_idx + 1),
        "using" if lang == Language::Cpp => parse_cpp_using_header(src, nt, kw_idx + 1),
        _ => try_parse_implicit_fn_or_method(lang, src, nt, kw_idx, in_class_or_impl),
    }
}

fn parse_fn_header(src: &str, nt: &[LexSpan], mut idx: usize) -> Option<(MatchedHeader, usize)> {
    if nt.get(idx).map(|t| t.slice(src)) == Some("*") {
        idx += 1;
    }
    let tok = nt.get(idx)?;
    (tok.kind == TokenKind::Ident).then(|| {
        (
            MatchedHeader {
                kind: SymbolKind::Fn,
                name: tok.slice(src).to_owned(),
                explicit_parent: None,
                is_container: false,
            },
            idx + 1,
        )
    })
}

fn parse_go_func_header(
    src: &str,
    nt: &[LexSpan],
    mut idx: usize,
) -> Option<(MatchedHeader, usize)> {
    let mut recv_type = None;
    if nt.get(idx).map(|t| t.slice(src)) == Some("(") {
        let close = skip_balanced(nt, src, idx, "(", ")");
        for k in (idx + 1..close.saturating_sub(1)).rev() {
            if nt[k].kind == TokenKind::Ident {
                recv_type = Some(nt[k].slice(src).to_owned());
                break;
            }
        }
        idx = close;
    }
    let tok = nt.get(idx)?;
    (tok.kind == TokenKind::Ident).then(|| {
        (
            MatchedHeader {
                kind: SymbolKind::Fn,
                name: tok.slice(src).to_owned(),
                explicit_parent: recv_type,
                is_container: false,
            },
            idx + 1,
        )
    })
}

fn parse_simple_named(
    src: &str,
    nt: &[LexSpan],
    idx: usize,
    kind: SymbolKind,
    is_container: bool,
) -> Option<(MatchedHeader, usize)> {
    let tok = nt.get(idx)?;
    (tok.kind == TokenKind::Ident).then(|| {
        (
            MatchedHeader {
                kind,
                name: tok.slice(src).to_owned(),
                explicit_parent: None,
                is_container,
            },
            idx + 1,
        )
    })
}

fn parse_enum_header(src: &str, nt: &[LexSpan], mut idx: usize) -> Option<(MatchedHeader, usize)> {
    if nt.get(idx).map(|t| t.slice(src)) == Some("class") {
        idx += 1;
    }
    parse_simple_named(src, nt, idx, SymbolKind::Enum, false)
}

fn parse_rust_impl_header(
    src: &str,
    nt: &[LexSpan],
    mut idx: usize,
) -> Option<(MatchedHeader, usize)> {
    if nt.get(idx).map(|t| t.slice(src)) == Some("<") {
        idx = skip_balanced(nt, src, idx, "<", ">");
    }
    let (target, scan) = scan_impl_target_ident(src, nt, idx)?;
    Some((
        MatchedHeader {
            kind: SymbolKind::Impl,
            name: target,
            explicit_parent: None,
            is_container: true,
        },
        scan,
    ))
}

fn scan_impl_target_ident(src: &str, nt: &[LexSpan], start: usize) -> Option<(String, usize)> {
    let mut scan = start;
    let mut first_ident: Option<String> = None;
    let mut after_for_ident: Option<String> = None;
    let mut saw_for = false;
    let mut angle_depth = 0i32;

    while scan < nt.len() {
        let s = nt[scan].slice(src);
        if s == "{" || (s == "where" && angle_depth == 0) {
            break;
        }
        match s {
            "<" => angle_depth += 1,
            ">" => angle_depth = (angle_depth - 1).max(0),
            "for" if angle_depth == 0 => saw_for = true,
            _ if angle_depth == 0 && nt[scan].kind == TokenKind::Ident => {
                if saw_for {
                    after_for_ident = Some(s.to_owned());
                } else {
                    first_ident = Some(s.to_owned());
                }
            }
            _ => {}
        }
        scan += 1;
    }
    after_for_ident.or(first_ident).map(|name| (name, scan))
}

fn parse_type_keyword_header(
    lang: Language,
    src: &str,
    nt: &[LexSpan],
    idx: usize,
) -> Option<(MatchedHeader, usize)> {
    let tok = nt.get(idx)?;
    if tok.kind != TokenKind::Ident {
        return None;
    }
    let name = tok.slice(src).to_owned();
    let next_kw = nt.get(idx + 1).map(|t| t.slice(src));
    let kind = if lang == Language::Go && next_kw == Some("struct") {
        SymbolKind::Struct
    } else if lang == Language::Go && next_kw == Some("interface") {
        SymbolKind::Interface
    } else {
        SymbolKind::TypeAlias
    };
    Some((
        MatchedHeader {
            kind,
            name,
            explicit_parent: None,
            is_container: false,
        },
        idx + 1,
    ))
}

fn parse_const_keyword_header(
    lang: Language,
    src: &str,
    nt: &[LexSpan],
    mut idx: usize,
) -> Option<(MatchedHeader, usize)> {
    if nt.get(idx).map(|t| t.slice(src)) == Some("mut") {
        idx += 1;
    }
    let tok = nt.get(idx)?;
    if tok.kind != TokenKind::Ident {
        return None;
    }
    let name = tok.slice(src).to_owned();
    let mut kind = SymbolKind::Const;

    if nt.get(idx + 1).map(|t| t.slice(src)) == Some("=") {
        let rhs = nt.get(idx + 2).map(|t| t.slice(src));
        if lang == Language::Zig && matches!(rhs, Some("struct" | "union")) {
            kind = SymbolKind::Struct;
        } else if lang == Language::Zig && rhs == Some("enum") {
            kind = SymbolKind::Enum;
        } else if lang == Language::TypeScript && is_ts_arrow_fn(src, nt, idx + 2) {
            kind = SymbolKind::Fn;
        }
    }

    Some((
        MatchedHeader {
            kind,
            name,
            explicit_parent: None,
            is_container: false,
        },
        idx + 1,
    ))
}

fn is_ts_arrow_fn(src: &str, nt: &[LexSpan], mut idx: usize) -> bool {
    if nt.get(idx).map(|t| t.slice(src)) == Some("async") {
        idx += 1;
    }
    if nt.get(idx).map(|t| t.slice(src)) == Some("<") {
        idx = skip_balanced(nt, src, idx, "<", ">");
    }
    if nt.get(idx).map(|t| t.slice(src)) != Some("(") {
        return false;
    }
    let mut after = skip_balanced(nt, src, idx, "(", ")");
    if nt.get(after).map(|t| t.slice(src)) == Some(":") {
        while after < nt.len() && !matches!(nt[after].slice(src), "=>" | ";" | "{") {
            after += 1;
        }
    }
    nt.get(after).map(|t| t.slice(src)) == Some("=>")
}

fn parse_cpp_using_header(src: &str, nt: &[LexSpan], idx: usize) -> Option<(MatchedHeader, usize)> {
    let tok = nt.get(idx)?;
    if tok.kind == TokenKind::Ident && nt.get(idx + 1).map(|t| t.slice(src)) == Some("=") {
        return Some((
            MatchedHeader {
                kind: SymbolKind::TypeAlias,
                name: tok.slice(src).to_owned(),
                explicit_parent: None,
                is_container: false,
            },
            idx + 2,
        ));
    }
    None
}

fn try_parse_implicit_fn_or_method(
    lang: Language,
    src: &str,
    nt: &[LexSpan],
    idx: usize,
    in_class_or_impl: bool,
) -> Option<(MatchedHeader, usize)> {
    if lang == Language::TypeScript && in_class_or_impl {
        let mut cur = idx;
        if matches!(nt.get(cur).map(|t| t.slice(src)), Some("get" | "set"))
            && nt.get(cur + 1).map(|t| t.kind) == Some(TokenKind::Ident)
        {
            cur += 1;
        }
        let name_tok = nt.get(cur)?;
        let mut after_name = cur + 1;
        if nt.get(after_name).map(|t| t.slice(src)) == Some("<") {
            after_name = skip_balanced(nt, src, after_name, "<", ">");
        }
        if name_tok.kind == TokenKind::Ident
            && !is_control_keyword(name_tok.slice(src))
            && nt.get(after_name).map(|t| t.slice(src)) == Some("(")
        {
            return Some((
                MatchedHeader {
                    kind: SymbolKind::Fn,
                    name: name_tok.slice(src).to_owned(),
                    explicit_parent: None,
                    is_container: false,
                },
                after_name,
            ));
        }
    }

    if lang == Language::Cpp {
        return try_parse_cpp_function(src, nt, idx);
    }
    None
}

fn find_cpp_open_paren(src: &str, nt: &[LexSpan], idx: usize) -> Option<usize> {
    let mut scan = idx;
    while scan < nt.len() && scan - idx <= 12 {
        let s = nt[scan].slice(src);
        if s == "(" {
            return (scan > idx).then_some(scan);
        }
        if matches!(s, ";" | "{" | "}" | "=") {
            return None;
        }
        scan += 1;
    }
    None
}

fn has_cpp_body_brace(src: &str, nt: &[LexSpan], mut idx: usize) -> bool {
    while let Some(tok) = nt.get(idx) {
        if matches!(tok.slice(src), "const" | "noexcept" | "override" | "final") {
            idx += 1;
        } else {
            break;
        }
    }
    nt.get(idx).map(|t| t.slice(src)) == Some("{")
}

fn try_parse_cpp_function(src: &str, nt: &[LexSpan], idx: usize) -> Option<(MatchedHeader, usize)> {
    let first = nt.get(idx)?;
    if first.kind != TokenKind::Ident || is_control_keyword(first.slice(src)) {
        return None;
    }
    let p_idx = find_cpp_open_paren(src, nt, idx)?;
    let name_tok = nt[p_idx - 1];
    if name_tok.kind != TokenKind::Ident || is_control_keyword(name_tok.slice(src)) {
        return None;
    }
    let after_parens = skip_balanced(nt, src, p_idx, "(", ")");
    if !has_cpp_body_brace(src, nt, after_parens) {
        return None;
    }

    let explicit_parent = (p_idx >= 3 && nt[p_idx - 2].slice(src) == "::")
        .then(|| {
            let cls = nt[p_idx - 3];
            (cls.kind == TokenKind::Ident).then(|| cls.slice(src).to_owned())
        })
        .flatten();

    Some((
        MatchedHeader {
            kind: SymbolKind::Fn,
            name: name_tok.slice(src).to_owned(),
            explicit_parent,
            is_container: false,
        },
        p_idx,
    ))
}

fn locate_item_bounds(
    src: &str,
    nt: &[LexSpan],
    decl_start_idx: usize,
    after_hdr_idx: usize,
) -> (Option<usize>, usize, usize) {
    if nt[decl_start_idx].slice(src) == "#"
        && nt.get(decl_start_idx + 1).map(|t| t.slice(src)) == Some("define")
    {
        let line_end = find_line_end_token(src, nt, decl_start_idx);
        return (None, line_end, nt[line_end].end);
    }

    let mut paren_depth = 0i32;
    let mut eq_byte: Option<usize> = None;
    let mut i = after_hdr_idx;

    while i < nt.len() {
        let s = nt[i].slice(src);
        match s {
            "(" | "[" => paren_depth += 1,
            ")" | "]" => paren_depth = (paren_depth - 1).max(0),
            "=" if paren_depth == 0 && eq_byte.is_none() => {
                eq_byte = Some(nt[i].start);
            }
            ";" if paren_depth == 0 => {
                let sig_end = eq_byte.unwrap_or(nt[i].end);
                return (None, i, sig_end);
            }
            "{" if paren_depth == 0 && !is_blood_effect_clause(src, nt, i) => {
                let close_brace_idx = find_matching_brace(src, nt, i);
                let mut end_idx = close_brace_idx;
                if nt.get(end_idx + 1).map(|t| t.slice(src)) == Some(";") {
                    end_idx += 1;
                }
                return (Some(i), end_idx, nt[i].start);
            }
            _ => {}
        }
        i += 1;
    }

    let last = nt.len() - 1;
    (None, last, eq_byte.unwrap_or(nt[last].end))
}

fn is_blood_effect_clause(src: &str, nt: &[LexSpan], brace_idx: usize) -> bool {
    brace_idx > 0 && nt[brace_idx - 1].slice(src) == "/"
}

fn find_matching_brace(src: &str, nt: &[LexSpan], open_idx: usize) -> usize {
    let mut depth = 0i32;
    let mut i = open_idx;
    while i < nt.len() {
        let s = nt[i].slice(src);
        if s == "{" {
            depth += 1;
        } else if s == "}" {
            depth -= 1;
            if depth <= 0 {
                return i;
            }
        }
        i += 1;
    }
    nt.len() - 1
}

fn find_line_end_token(src: &str, nt: &[LexSpan], start_idx: usize) -> usize {
    let mut last = start_idx;
    while last + 1 < nt.len() {
        let between = &src[nt[last].end..nt[last + 1].start];
        if between.contains('\n') && !between.trim_end().ends_with('\\') {
            break;
        }
        last += 1;
    }
    last
}

fn container_has_inner_members(
    lang: Language,
    src: &str,
    nt: &[LexSpan],
    inner_start: usize,
    close_idx: usize,
) -> bool {
    let mut depth = 0i32;
    let mut i = inner_start;
    while i < close_idx && i < nt.len() {
        let s = nt[i].slice(src);
        if s == "{" {
            depth += 1;
        } else if s == "}" {
            depth -= 1;
            if depth < 0 {
                break;
            }
        } else if depth == 0 && match_brace_header(lang, src, nt, i, true).is_some() {
            return true;
        }
        i += 1;
    }
    false
}

pub(crate) fn is_control_keyword(s: &str) -> bool {
    matches!(
        s,
        "if" | "else"
            | "match"
            | "while"
            | "for"
            | "loop"
            | "return"
            | "break"
            | "continue"
            | "switch"
            | "case"
            | "catch"
            | "sizeof"
            | "alignof"
            | "typeof"
            | "new"
            | "delete"
            | "self"
            | "Self"
            | "super"
            | "where"
            | "in"
            | "Some"
            | "None"
            | "Ok"
            | "Err"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reconstruct;

    #[test]
    fn unconditional_drg01_byte_exact_roundtrip_across_all_8_languages_and_broken_inputs() {
        let corpora: &[(&str, &str)] = &[
            ("empty.rs", ""),
            (
                "comment_only.rs",
                "//! crate docs\r\n/* nested /* block */ comment */\r\n",
            ),
            (
                "unicode_rust.rs",
                "#![forbid(unsafe_code)]\n\n#[frozen_wire]\npub struct Frame<'a> {\n    pub label: &'a str, // 🦀🔥\n}\n\npub fn decode<'a>(buf: &'a [u8]) -> Option<Frame<'a>> {\n    helper_parse::<u32>(buf)\n}\n",
            ),
            (
                "service.ts",
                "export interface User {\n  id: string;\n}\n\nexport class AuthService {\n  async verify(u: User): Promise<boolean> {\n    return checkToken(u.id);\n  }\n}\n\nexport const makeGuest = (id: string) => ({ id });\n",
            ),
            (
                "pipeline.py",
                "# Python pipeline\nclass TaxEngine:\n    \"\"\"\ndef fake_in_docstring():\n    pass\n\"\"\"\n    @cached\n    def compute(self, amt: int) -> int:\n        return round_cents(amt)\n\nasync def run_batch(items):\n    return [ process(x) for x in items ]\n",
            ),
            (
                "router.go",
                "package router\n\ntype Server struct {\n\tport int\n}\n\nfunc (s *Server) Handle(path string) error {\n\treturn dispatch(path)\n}\n",
            ),
            (
                "codec.cpp",
                "#define MAX_BUF 1024\n\nclass Decoder {\npublic:\n    int step(int x) {\n        return clamp_val(x);\n    }\n};\n\nint Decoder::reset(int code) {\n    return init_state(code);\n}\n",
            ),
            (
                "arena.zig",
                "pub const Header = struct {\n    len: u32,\n};\n\npub fn allocSlot(n: usize) usize {\n    return alignForward(n);\n}\n",
            ),
            (
                "schema.sql",
                "-- Migration 01\nCREATE TABLE IF NOT EXISTS public.ledger_entries (\n    id BIGINT PRIMARY KEY,\n    note TEXT DEFAULT 'it''s fine'\n);\n\nCREATE INDEX idx_ledger_id ON ledger_entries (id);\n",
            ),
            (
                "effects.blood",
                "pub effect Console {\n    fn print(msg: str);\n}\n\npub fn greet(name: str) -> i32 / { Console } {\n    emit_line(name);\n    0\n}\n",
            ),
            (
                "broken_mid_keystroke.rs",
                "pub fn intact() -> u32 { 1 }\r\n\r\npub fn half_typed(x: &str, y: /* unclosed comment 🦀",
            ),
            (
                "stray_braces_and_unclosed_quote.ts",
                "}}} export function broken(a: number) { const s = 'unterminated\n return helper(a); ",
            ),
        ];

        for &(path, src) in corpora {
            let (green, parsed) = parse_source_with_green(path, src);
            assert_eq!(
                green.reconstruct_text(),
                src,
                "GreenNode roundtrip mismatch on {path}"
            );
            assert_eq!(
                reconstruct(&parsed),
                src,
                "ParsedFile reconstruct mismatch on {path}"
            );
            assert_eq!(parsed.total_bytes, src.len());
            assert_eq!(parsed.total_utf16, src.encode_utf16().count());
        }
    }
}
