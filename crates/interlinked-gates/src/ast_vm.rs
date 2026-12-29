//! Closed, non-Turing-complete Stage-3 `.ast` gate VM (`MAX_PREDICATES = 16`, zero loops).
//!
//! Evaluates graduated zero-token deterministic AST predicates in `< 1 ms` with automatic
//! `QuarantinedStaleAnchor` quarantine whenever an anchored `(SymbolId, ContractHash)`
//! drifts in the live symbol table.

use std::collections::BTreeMap;

use interlinked_core::pattern::GlobMatcher;
use interlinked_core::source_scan::{
    scrub_c_like_comments_and_strings, scrub_hash_comments_and_strings,
    scrub_rust_comments_and_strings,
};

use crate::typestate::{is_test_path, normalize_rel_path};

/// Hard ceiling on predicates per [`AstGateRule`], guaranteeing bounded loop-free evaluation.
pub const MAX_PREDICATES: usize = 16;

/// Compiled Stage-3 `.ast` gate rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstGateRule {
    pub rule_id: [u8; 16],
    pub primitive_code: u16,
    pub scope_path_glob: String,
    pub anchor_contracts: Vec<(u128, [u8; 32])>,
    pub predicates: Vec<AstPredicate>,
    pub diagnostic_template: String,
}

impl AstGateRule {
    /// Encodes an ASCII/UTF-8 rule identifier into a zero-padded 16-byte `rule_id`.
    #[must_use]
    pub fn encode_rule_id(raw: &str) -> [u8; 16] {
        let mut out = [0u8; 16];
        let bytes = raw.as_bytes();
        let n = bytes.len().min(out.len());
        out[..n].copy_from_slice(&bytes[..n]);
        out
    }

    /// Formats `rule_id` as a trimmed printable string without trailing NUL bytes.
    #[must_use]
    pub fn rule_id_str(&self) -> String {
        let end = self
            .rule_id
            .iter()
            .rposition(|&b| b != 0)
            .map_or(0, |idx| idx + 1);
        String::from_utf8_lossy(&self.rule_id[..end]).into_owned()
    }
}

/// Bounded Stage-3 predicate vocabulary (zero back-edges or arbitrary loops).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AstPredicate {
    ForbidCallIdent(String),
    ForbidSyntaxToken(String),
    MaxPositionalParams(u8),
    RequireSanitizerBeforeSink { sink: String, sanitizer: String },
}

/// Deterministic outcome returned by [`evaluate_ast_gate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AstGateOutcome {
    Pass,
    QuarantinedStaleAnchor,
    Violated { diagnostic: String, line: usize },
}

/// Evaluates a single Stage-3 [`AstGateRule`] against `(rel_path, code)` and `live_contracts`.
#[must_use]
pub fn evaluate_ast_gate(
    rule: &AstGateRule,
    rel_path: &str,
    code: &str,
    live_contracts: &BTreeMap<u128, [u8; 32]>,
) -> AstGateOutcome {
    if has_stale_anchor(&rule.anchor_contracts, live_contracts) {
        return AstGateOutcome::QuarantinedStaleAnchor;
    }

    match matches_rule_scope(&rule.scope_path_glob, rel_path) {
        Ok(false) => return AstGateOutcome::Pass,
        Ok(true) => {}
        Err(msg) => {
            return AstGateOutcome::Violated {
                diagnostic: msg,
                line: 1,
            };
        }
    }

    if rule.predicates.len() > MAX_PREDICATES {
        return AstGateOutcome::Violated {
            diagnostic: format!(
                "Rule '{}' has {} predicates (exceeds MAX_PREDICATES = {MAX_PREDICATES})",
                rule.rule_id_str(),
                rule.predicates.len()
            ),
            line: 1,
        };
    }

    let scrubbed = scrub_source_preserving_lines(rel_path, code);
    let line_starts = compute_line_starts(&scrubbed);

    for predicate in rule.predicates.iter().take(MAX_PREDICATES) {
        if let Some(line) = evaluate_predicate(predicate, &scrubbed, &line_starts) {
            let diagnostic = render_diagnostic(rule, predicate, rel_path, line);
            return AstGateOutcome::Violated { diagnostic, line };
        }
    }

    AstGateOutcome::Pass
}

fn has_stale_anchor(
    anchors: &[(u128, [u8; 32])],
    live_contracts: &BTreeMap<u128, [u8; 32]>,
) -> bool {
    anchors
        .iter()
        .any(|(sym_id, expected)| live_contracts.get(sym_id) != Some(expected))
}

fn matches_rule_scope(scope_glob: &str, rel_path: &str) -> Result<bool, String> {
    let trimmed = scope_glob.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed == "**" {
        return Ok(true);
    }
    let norm = normalize_rel_path(rel_path);
    if norm.is_empty() {
        return Ok(false);
    }
    let matcher = GlobMatcher::compile(trimmed)
        .map_err(|err| format!("Malformed AST gate scope_path_glob '{trimmed}': {err}"))?;
    Ok(matcher.is_match(&norm))
}

pub(crate) fn scrub_source_preserving_lines(rel_path: &str, code: &str) -> String {
    let norm = normalize_rel_path(rel_path);
    let ext = norm
        .rsplit('/')
        .next()
        .and_then(|name| name.rsplit_once('.'))
        .map(|(_, e)| e.to_ascii_lowercase())
        .unwrap_or_default();

    match ext.as_str() {
        "rs" => scrub_rust_comments_and_strings(code, !is_test_path(&norm)),
        "py" | "sh" | "bash" | "zsh" | "toml" | "yaml" | "yml" => {
            scrub_hash_comments_and_strings(code)
        }
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "c" | "cc" | "cpp" | "h" | "hpp" | "go"
        | "zig" | "java" => scrub_c_like_comments_and_strings(code),
        _ => scrub_rust_comments_and_strings(code, false),
    }
}

pub(crate) fn compute_line_starts(src: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in src.bytes().enumerate() {
        if b == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

pub(crate) fn offset_to_line(line_starts: &[usize], byte_offset: usize) -> usize {
    match line_starts.binary_search(&byte_offset) {
        Ok(idx) => idx + 1,
        Err(ins) => ins.max(1),
    }
}

fn evaluate_predicate(
    predicate: &AstPredicate,
    scrubbed: &str,
    line_starts: &[usize],
) -> Option<usize> {
    match predicate {
        AstPredicate::ForbidCallIdent(ident) => find_forbidden_call(scrubbed, line_starts, ident),
        AstPredicate::ForbidSyntaxToken(token) => {
            find_forbidden_syntax_token(scrubbed, line_starts, token)
        }
        AstPredicate::MaxPositionalParams(max_params) => {
            find_excess_positional_params(scrubbed, line_starts, *max_params)
        }
        AstPredicate::RequireSanitizerBeforeSink { sink, sanitizer } => {
            find_unsanitized_sink(scrubbed, line_starts, sink, sanitizer)
        }
    }
}

fn render_diagnostic(
    rule: &AstGateRule,
    predicate: &AstPredicate,
    rel_path: &str,
    line: usize,
) -> String {
    let tpl = rule.diagnostic_template.trim();
    if tpl.is_empty() {
        return default_predicate_diagnostic(&rule.rule_id_str(), predicate);
    }
    if !tpl.contains('{') {
        return tpl.to_string();
    }
    tpl.replace("{rule_id}", &rule.rule_id_str())
        .replace("{path}", rel_path)
        .replace("{line}", &line.to_string())
}

fn default_predicate_diagnostic(rule_id: &str, predicate: &AstPredicate) -> String {
    match predicate {
        AstPredicate::ForbidCallIdent(ident) => {
            format!("[{rule_id}] forbidden call '{ident}'")
        }
        AstPredicate::ForbidSyntaxToken(tok) => {
            format!("[{rule_id}] forbidden syntax token '{tok}'")
        }
        AstPredicate::MaxPositionalParams(max) => {
            format!("[{rule_id}] function exceeds max positional params ({max})")
        }
        AstPredicate::RequireSanitizerBeforeSink { sink, sanitizer } => {
            format!("[{rule_id}] sink '{sink}' requires prior sanitizer '{sanitizer}'")
        }
    }
}

pub(crate) fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn find_forbidden_call(scrubbed: &str, line_starts: &[usize], raw_ident: &str) -> Option<usize> {
    let ident = raw_ident.trim();
    if ident.is_empty() {
        return None;
    }
    let bytes = scrubbed.as_bytes();
    let needle = ident.as_bytes();
    let is_macro = ident.ends_with('!');
    let starts_with_ident = is_ident_byte(needle[0]);

    let mut search_from = 0usize;
    while let Some(rel_idx) = scrubbed.get(search_from..)?.find(ident) {
        let pos = search_from + rel_idx;
        let boundary_ok = !starts_with_ident || pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let after = pos + needle.len();
        if boundary_ok && is_call_invocation_tail(bytes, after, is_macro) {
            return Some(offset_to_line(line_starts, pos));
        }
        search_from = pos + 1;
    }

    if let Some((qualifier, method)) = ident.rsplit_once("::") {
        return find_turbofish_qualified_call(scrubbed, line_starts, qualifier, method);
    }
    None
}

fn find_turbofish_qualified_call(
    scrubbed: &str,
    line_starts: &[usize],
    qualifier: &str,
    method: &str,
) -> Option<usize> {
    let prefix = format!("{qualifier}::<");
    let bytes = scrubbed.as_bytes();
    let starts_ident = qualifier.bytes().next().is_some_and(is_ident_byte);
    let mut search_from = 0usize;

    while let Some(rel_idx) = scrubbed.get(search_from..)?.find(&prefix) {
        let pos = search_from + rel_idx;
        let boundary_ok = !starts_ident || pos == 0 || !is_ident_byte(bytes[pos - 1]);
        if boundary_ok
            && let Some(after_angle) = skip_balanced_angles(bytes, pos + qualifier.len() + 2)
            && bytes.get(after_angle..after_angle + 2) == Some(b"::")
        {
            let m_start = after_angle + 2;
            let m_end = m_start + method.len();
            if scrubbed.get(m_start..m_end) == Some(method)
                && is_call_invocation_tail(bytes, m_end, method.ends_with('!'))
            {
                return Some(offset_to_line(line_starts, pos));
            }
        }
        search_from = pos + 1;
    }
    None
}

fn is_call_invocation_tail(bytes: &[u8], mut idx: usize, is_macro: bool) -> bool {
    if !is_macro && idx < bytes.len() && is_ident_byte(bytes[idx]) {
        return false;
    }
    idx = skip_ascii_ws(bytes, idx);
    if !is_macro
        && bytes.get(idx..idx + 3) == Some(b"::<")
        && let Some(after_turbo) = skip_balanced_angles(bytes, idx + 2)
    {
        idx = skip_ascii_ws(bytes, after_turbo);
    }
    let Some(&next) = bytes.get(idx) else {
        return false;
    };
    if is_macro {
        matches!(next, b'(' | b'[' | b'{')
    } else {
        next == b'('
    }
}

fn skip_ascii_ws(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    idx
}

fn skip_balanced_angles(bytes: &[u8], start_lt: usize) -> Option<usize> {
    if bytes.get(start_lt) != Some(&b'<') {
        return None;
    }
    let mut depth = 0usize;
    let mut i = start_lt;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => depth += 1,
            b'>' if is_arrow_gt(bytes, i) => {}
            b'>' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            b';' | b'{' | b'}' => return None,
            _ => {}
        }
        i += 1;
    }
    None
}

fn is_arrow_gt(bytes: &[u8], idx: usize) -> bool {
    idx > 0 && matches!(bytes[idx - 1], b'-' | b'=')
}

fn find_forbidden_syntax_token(
    scrubbed: &str,
    line_starts: &[usize],
    raw_token: &str,
) -> Option<usize> {
    let token = raw_token.trim();
    if token.is_empty() {
        return None;
    }
    let bytes = scrubbed.as_bytes();
    let needle = token.as_bytes();
    let check_left = is_ident_byte(needle[0]);
    let check_right = is_ident_byte(needle[needle.len() - 1]);

    let mut search_from = 0usize;
    while let Some(rel_idx) = scrubbed.get(search_from..)?.find(token) {
        let pos = search_from + rel_idx;
        let end = pos + needle.len();
        let left_ok = !check_left || pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let right_ok = !check_right || end >= bytes.len() || !is_ident_byte(bytes[end]);
        let op_ok = operator_boundary_ok(token, bytes, pos, end);
        if left_ok && right_ok && op_ok {
            return Some(offset_to_line(line_starts, pos));
        }
        search_from = pos + 1;
    }
    None
}

fn operator_boundary_ok(token: &str, bytes: &[u8], pos: usize, end: usize) -> bool {
    if token == "=" {
        let prev = pos.checked_sub(1).and_then(|i| bytes.get(i).copied());
        let next = bytes.get(end).copied();
        return !matches!(prev, Some(b'=' | b'!' | b'<' | b'>'))
            && !matches!(next, Some(b'=' | b'>'));
    }
    if token == "==" {
        let prev = pos.checked_sub(1).and_then(|i| bytes.get(i).copied());
        let next = bytes.get(end).copied();
        return prev != Some(b'=') && next != Some(b'=');
    }
    true
}

fn find_excess_positional_params(
    scrubbed: &str,
    line_starts: &[usize],
    max_params: u8,
) -> Option<usize> {
    let bytes = scrubbed.as_bytes();
    let limit = usize::from(max_params);
    let mut i = 0usize;

    while i < bytes.len() {
        if !is_ident_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let kw_start = i;
        while i < bytes.len() && is_ident_byte(bytes[i]) {
            i += 1;
        }
        let kw = &scrubbed[kw_start..i];
        if matches!(kw, "fn" | "function" | "def" | "func")
            && let Some(param_count) = parse_fn_positional_param_count(scrubbed, bytes, i)
            && param_count > limit
        {
            return Some(offset_to_line(line_starts, kw_start));
        }
    }
    None
}

fn parse_fn_positional_param_count(scrubbed: &str, bytes: &[u8], after_kw: usize) -> Option<usize> {
    let mut idx = skip_ascii_ws(bytes, after_kw);
    // Go receiver `func (s *Server) Handle(...)`
    if bytes.get(idx) == Some(&b'(') {
        let after_recv = find_matching_paren(bytes, idx)?;
        let probe = skip_ascii_ws(bytes, after_recv);
        if probe < bytes.len() && is_ident_byte(bytes[probe]) {
            idx = probe;
        }
    }
    // Function identifier
    if idx >= bytes.len() || !is_ident_byte(bytes[idx]) {
        return None;
    }
    while idx < bytes.len() && is_ident_byte(bytes[idx]) {
        idx += 1;
    }
    idx = skip_ascii_ws(bytes, idx);
    // Optional generic type parameters `<T, U>`
    if bytes.get(idx) == Some(&b'<') {
        idx = skip_balanced_angles(bytes, idx)?;
        idx = skip_ascii_ws(bytes, idx);
    }
    if bytes.get(idx) != Some(&b'(') {
        return None;
    }
    let close_paren = find_matching_paren(bytes, idx)?;
    let inner = scrubbed.get(idx + 1..close_paren - 1)?;
    Some(count_positional_params(inner))
}

pub(crate) fn find_matching_paren(bytes: &[u8], open_paren: usize) -> Option<usize> {
    if bytes.get(open_paren) != Some(&b'(') {
        return None;
    }
    let mut depth = 0usize;
    let mut i = open_paren;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

#[derive(Default)]
struct DelimDepths {
    paren: usize,
    angle: usize,
    bracket: usize,
    brace: usize,
}

impl DelimDepths {
    fn step_is_top_comma(&mut self, bytes: &[u8], idx: usize) -> bool {
        match bytes[idx] {
            b'(' => self.paren += 1,
            b')' => self.paren = self.paren.saturating_sub(1),
            b'<' => self.angle += 1,
            b'>' if !is_arrow_gt(bytes, idx) => self.angle = self.angle.saturating_sub(1),
            b'[' => self.bracket += 1,
            b']' => self.bracket = self.bracket.saturating_sub(1),
            b'{' => self.brace += 1,
            b'}' => self.brace = self.brace.saturating_sub(1),
            b',' if self.is_top_level() => return true,
            _ => {}
        }
        false
    }

    const fn is_top_level(&self) -> bool {
        self.paren == 0 && self.angle == 0 && self.bracket == 0 && self.brace == 0
    }
}

fn count_positional_params(inner: &str) -> usize {
    let bytes = inner.as_bytes();
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut depths = DelimDepths::default();

    for idx in 0..bytes.len() {
        if depths.step_is_top_comma(bytes, idx) {
            items.push(&inner[start..idx]);
            start = idx + 1;
        }
    }
    items.push(&inner[start..]);

    items
        .into_iter()
        .enumerate()
        .filter(|(idx, seg)| {
            let trimmed = seg.trim();
            !trimmed.is_empty() && !(*idx == 0 && is_receiver_param(trimmed))
        })
        .count()
}

fn is_receiver_param(trimmed: &str) -> bool {
    matches!(trimmed, "self" | "mut self" | "&self" | "&mut self" | "cls")
        || trimmed.starts_with("self:")
        || trimmed.starts_with("mut self:")
        || (trimmed.starts_with("&'")
            && (trimmed.ends_with(" self") || trimmed.ends_with(" mut self")))
}

fn find_unsanitized_sink(
    scrubbed: &str,
    line_starts: &[usize],
    raw_sink: &str,
    raw_sanitizer: &str,
) -> Option<usize> {
    let sink = raw_sink.trim();
    let sanitizer = raw_sanitizer.trim();
    if sink.is_empty() || sanitizer.is_empty() {
        return None;
    }

    let scopes = collect_validation_scopes(scrubbed);
    for (scope_start, scope_end) in scopes {
        let Some(slice) = scrubbed.get(scope_start..scope_end) else {
            continue;
        };
        if let Some(rel_violation) = find_unsanitized_sink_in_slice(slice, sink, sanitizer) {
            return Some(offset_to_line(line_starts, scope_start + rel_violation));
        }
    }
    None
}

fn collect_validation_scopes(scrubbed: &str) -> Vec<(usize, usize)> {
    let fn_spans = extract_brace_function_bodies(scrubbed);
    if fn_spans.is_empty() {
        vec![(0, scrubbed.len())]
    } else {
        fn_spans
    }
}

pub(crate) fn extract_brace_function_bodies(scrubbed: &str) -> Vec<(usize, usize)> {
    let bytes = scrubbed.as_bytes();
    let mut spans = Vec::new();
    let mut i = 0usize;

    while i < bytes.len() {
        if !is_ident_byte(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_ident_byte(bytes[i]) {
            i += 1;
        }
        let kw = &scrubbed[start..i];
        if matches!(kw, "fn" | "function" | "func")
            && let Some((body_open, body_close)) = find_fn_brace_body(bytes, i)
        {
            spans.push((body_open, body_close));
            i = body_close;
        }
    }
    spans
}

fn find_fn_brace_body(bytes: &[u8], mut idx: usize) -> Option<(usize, usize)> {
    let mut paren_depth = 0usize;
    while idx < bytes.len() {
        match bytes[idx] {
            b'(' => paren_depth += 1,
            b')' => paren_depth = paren_depth.saturating_sub(1),
            b';' if paren_depth == 0 => return None,
            b'{' if paren_depth == 0 => {
                let close = find_matching_brace(bytes, idx)?;
                return Some((idx, close));
            }
            _ => {}
        }
        idx += 1;
    }
    None
}

pub(crate) fn find_matching_brace(bytes: &[u8], open_brace: usize) -> Option<usize> {
    if bytes.get(open_brace) != Some(&b'{') {
        return None;
    }
    let mut depth = 0usize;
    let mut i = open_brace;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn find_unsanitized_sink_in_slice(slice: &str, sink: &str, sanitizer: &str) -> Option<usize> {
    let sink_positions = find_ident_occurrences(slice, sink);
    if sink_positions.is_empty() {
        return None;
    }
    let san_positions = find_ident_occurrences(slice, sanitizer);
    let bytes = slice.as_bytes();

    for sink_pos in sink_positions {
        let sanitized_prior = san_positions.iter().any(|&sp| sp < sink_pos);
        if sanitized_prior {
            continue;
        }
        let sanitized_inline =
            call_arg_span_after(bytes, sink_pos + sink.len()).is_some_and(|(arg_s, arg_e)| {
                san_positions.iter().any(|&sp| sp >= arg_s && sp < arg_e)
            });
        if !sanitized_inline {
            return Some(sink_pos);
        }
    }
    None
}

fn find_ident_occurrences(slice: &str, target: &str) -> Vec<usize> {
    let bytes = slice.as_bytes();
    let needle = target.as_bytes();
    let check_left = needle.first().copied().is_some_and(is_ident_byte);
    let check_right = needle.last().copied().is_some_and(is_ident_byte);
    let mut out = Vec::new();
    let mut search_from = 0usize;

    while let Some(rel) = slice.get(search_from..).and_then(|s| s.find(target)) {
        let pos = search_from + rel;
        let end = pos + needle.len();
        let left_ok = !check_left || pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let right_ok = !check_right || end >= bytes.len() || !is_ident_byte(bytes[end]);
        if left_ok && right_ok {
            out.push(pos);
        }
        search_from = pos + 1;
    }
    out
}

fn call_arg_span_after(bytes: &[u8], after_ident: usize) -> Option<(usize, usize)> {
    let open = skip_ascii_ws(bytes, after_ident);
    let close = find_matching_paren(bytes, open)?;
    Some((open, close))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_rule(scope: &str, predicates: Vec<AstPredicate>, tpl: &str) -> AstGateRule {
        AstGateRule {
            rule_id: AstGateRule::encode_rule_id("GATE-TEST-0001"),
            primitive_code: 0x1200,
            scope_path_glob: scope.to_string(),
            anchor_contracts: Vec::new(),
            predicates,
            diagnostic_template: tpl.to_string(),
        }
    }

    #[test]
    fn quarantines_stale_or_missing_anchor_contracts() {
        let sym_id: u128 = 0x1234_5678_9abc_def0;
        let pinned_hash = [0x42_u8; 32];
        let mut rule = base_rule(
            "crates/mesh/**",
            vec![AstPredicate::ForbidCallIdent("Vec::new".to_string())],
            "no alloc in hotpath",
        );
        rule.anchor_contracts.push((sym_id, pinned_hash));

        // Missing symbol in live_contracts -> QuarantinedStaleAnchor
        let empty_live = BTreeMap::new();
        assert_eq!(
            evaluate_ast_gate(
                &rule,
                "crates/mesh/src/lib.rs",
                "fn f() { let _ = Vec::new(); }",
                &empty_live
            ),
            AstGateOutcome::QuarantinedStaleAnchor
        );

        // Drifted ContractHash -> QuarantinedStaleAnchor
        let mut drifted_live = BTreeMap::new();
        drifted_live.insert(sym_id, [0x99_u8; 32]);
        assert_eq!(
            evaluate_ast_gate(
                &rule,
                "crates/mesh/src/lib.rs",
                "fn f() { let _ = Vec::new(); }",
                &drifted_live
            ),
            AstGateOutcome::QuarantinedStaleAnchor
        );

        // Matching live ContractHash -> evaluates normally and flags violation
        let mut matching_live = BTreeMap::new();
        matching_live.insert(sym_id, pinned_hash);
        assert_eq!(
            evaluate_ast_gate(
                &rule,
                "crates/mesh/src/lib.rs",
                "fn f() {\n    let _v: Vec<u8> = Vec::new();\n}\n",
                &matching_live
            ),
            AstGateOutcome::Violated {
                diagnostic: "no alloc in hotpath".to_string(),
                line: 2,
            }
        );
    }

    #[test]
    fn respects_scope_glob_and_ignores_comments_and_strings() {
        let rule = base_rule(
            "crates/rt/**",
            vec![
                AstPredicate::ForbidCallIdent("Vec::new".to_string()),
                AstPredicate::ForbidSyntaxToken("unsafe".to_string()),
            ],
            "RT purity violation at {path}:{line}",
        );
        let live = BTreeMap::new();

        // Out-of-scope file passes even if containing banned call
        assert_eq!(
            evaluate_ast_gate(
                &rule,
                "crates/cli/src/main.rs",
                "fn main() { let _ = Vec::new(); }",
                &live
            ),
            AstGateOutcome::Pass
        );

        // Comments, strings, and substrings like `unsafe_flag` must NOT false-positive
        let clean_code = "\
// Do not call Vec::new() or use unsafe blocks here
pub fn run() {
    let msg = \"Vec::new() and unsafe inside string\";
    let unsafe_flag = false;
    let _ = (msg, unsafe_flag);
}
";
        assert_eq!(
            evaluate_ast_gate(&rule, "crates/rt/src/loop.rs", clean_code, &live),
            AstGateOutcome::Pass
        );

        // Real turbofish `Vec::<u8>::new()` and `unsafe` block trigger on exact lines
        let bad_turbo = "pub fn run() {\n    let _v = Vec::<u8>::new();\n}\n";
        assert_eq!(
            evaluate_ast_gate(&rule, "crates/rt/src/loop.rs", bad_turbo, &live),
            AstGateOutcome::Violated {
                diagnostic: "RT purity violation at crates/rt/src/loop.rs:2".to_string(),
                line: 2,
            }
        );
    }

    #[test]
    fn max_positional_params_handles_generics_receivers_and_nested_types() {
        let rule = base_rule(
            "src/**",
            vec![AstPredicate::MaxPositionalParams(3)],
            "too many positional params",
        );
        let live = BTreeMap::new();

        let ok_code = "\
pub fn transform<T: Into<(u8, u8)>, F: Fn(i32) -> bool>(
    &mut self,
    pair: (i32, i32),
    pred: F,
    limit: usize,
) -> bool {
    let _ = (pair, pred, limit);
    true
}
";
        assert_eq!(
            evaluate_ast_gate(&rule, "src/api.rs", ok_code, &live),
            AstGateOutcome::Pass
        );

        let violation_code = "\
pub fn ok_one(a: i32) -> i32 { a }

pub fn overloaded(a: i32, b: i32, c: i32, d: i32) -> i32 {
    a + b + c + d
}
";
        assert_eq!(
            evaluate_ast_gate(&rule, "src/api.rs", violation_code, &live),
            AstGateOutcome::Violated {
                diagnostic: "too many positional params".to_string(),
                line: 3,
            }
        );
    }

    #[test]
    fn require_sanitizer_before_sink_enforces_per_function_scope() {
        let rule = base_rule(
            "src/**",
            vec![AstPredicate::RequireSanitizerBeforeSink {
                sink: "execute_sql".to_string(),
                sanitizer: "sanitize_query".to_string(),
            }],
            "unsanitized SQL sink",
        );
        let live = BTreeMap::new();

        // Both prior statement sanitization and inline `sink(sanitizer(x))` pass
        let safe_code = "\
pub fn run_a(raw: &str) {
    let clean = sanitize_query(raw);
    execute_sql(&clean);
}

pub fn run_b(raw: &str) {
    execute_sql(&sanitize_query(raw));
}
";
        assert_eq!(
            evaluate_ast_gate(&rule, "src/db.rs", safe_code, &live),
            AstGateOutcome::Pass
        );

        // Sanitizer in function A does NOT excuse unsanitized sink in function B
        let cross_fn_bad = "\
pub fn good(raw: &str) {
    let clean = sanitize_query(raw);
    execute_sql(&clean);
}

pub fn bad(raw: &str) {
    execute_sql(raw);
}
";
        assert_eq!(
            evaluate_ast_gate(&rule, "src/db.rs", cross_fn_bad, &live),
            AstGateOutcome::Violated {
                diagnostic: "unsanitized SQL sink".to_string(),
                line: 7,
            }
        );
    }

    #[test]
    fn rejects_rules_exceeding_max_predicates_cap() {
        let predicates = (0..=MAX_PREDICATES)
            .map(|i| AstPredicate::ForbidCallIdent(format!("bad_fn_{i}")))
            .collect();
        let rule = base_rule("src/**", predicates, "cap test");
        let outcome = evaluate_ast_gate(&rule, "src/lib.rs", "pub fn clean() {}", &BTreeMap::new());
        assert!(matches!(outcome, AstGateOutcome::Violated { line: 1, .. }));
    }
}
