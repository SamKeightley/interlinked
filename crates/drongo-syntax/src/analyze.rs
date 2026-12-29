//! Green CST assembly, `$SELF` De Bruijn `body_hash`, `contract_hash`, `trivia_hash`,
//! `SymbolCaps` detection, and outgoing `callees` extraction.

use std::collections::BTreeSet;

use interlinked_crypto::blake3_hash;

use crate::green::{
    GreenElement, GreenKind, GreenNode, GreenToken, TokenKind, measure_utf16_and_newlines,
};
use crate::lexer::{Language, LexSpan, lex_spans};
use crate::parser::{RawDecl, is_control_keyword, skip_balanced};
use crate::{ParsedFile, SymbolCaps, SymbolId, SymbolKind, SymbolNode};

/// Assembles a lossless [`GreenNode`] tree covering `0..src.len()` over `tokens` and `decls`.
#[must_use]
pub fn build_green_tree(src: &str, tokens: &[LexSpan], decls: &[RawDecl]) -> GreenNode {
    if decls.is_empty() {
        let children = tokens
            .iter()
            .map(|t| GreenElement::Token(GreenToken::new(t.kind, t.slice(src))))
            .collect();
        return GreenNode::new(GreenKind::SourceFile, children);
    }

    let mut root_children = Vec::with_capacity(decls.len() * 2 + 1);
    let mut tok_idx = 0usize;

    for decl in decls {
        push_trivia_range(src, tokens, &mut tok_idx, decl.start, &mut root_children);

        let mut sig_elems = Vec::new();
        while tok_idx < tokens.len() && tokens[tok_idx].end <= decl.sig_end {
            let t = tokens[tok_idx];
            sig_elems.push(GreenElement::Token(GreenToken::new(t.kind, t.slice(src))));
            tok_idx += 1;
        }

        let mut body_elems = Vec::new();
        while tok_idx < tokens.len() && tokens[tok_idx].end <= decl.end {
            let t = tokens[tok_idx];
            body_elems.push(GreenElement::Token(GreenToken::new(t.kind, t.slice(src))));
            tok_idx += 1;
        }

        let mut item_children = Vec::with_capacity(2);
        if !sig_elems.is_empty() {
            item_children.push(GreenElement::Node(GreenNode::new(
                GreenKind::Signature,
                sig_elems,
            )));
        }
        if !body_elems.is_empty() {
            item_children.push(GreenElement::Node(GreenNode::new(
                GreenKind::Body,
                body_elems,
            )));
        }
        root_children.push(GreenElement::Node(GreenNode::new(
            GreenKind::SymbolItem,
            item_children,
        )));
    }

    push_trivia_range(src, tokens, &mut tok_idx, src.len(), &mut root_children);
    GreenNode::new(GreenKind::SourceFile, root_children)
}

fn push_trivia_range(
    src: &str,
    tokens: &[LexSpan],
    tok_idx: &mut usize,
    limit_byte: usize,
    out: &mut Vec<GreenElement>,
) {
    let mut elems = Vec::new();
    while *tok_idx < tokens.len() && tokens[*tok_idx].end <= limit_byte {
        let t = tokens[*tok_idx];
        elems.push(GreenElement::Token(GreenToken::new(t.kind, t.slice(src))));
        *tok_idx += 1;
    }
    if !elems.is_empty() {
        out.push(GreenElement::Node(GreenNode::new(GreenKind::Trivia, elems)));
    }
}

/// Projects monotonic declaration spans into a lossless [`ParsedFile`] with computed BLAKE3 hashes,
/// capability flags, and outgoing call edges.
#[must_use]
pub fn build_parsed_file(
    path_hint: &str,
    src: &str,
    tokens: &[LexSpan],
    decls: &[RawDecl],
) -> ParsedFile {
    let lang = Language::detect(path_hint, src);
    let (utf16_units, _) = measure_utf16_and_newlines(src);
    let total_lines = if src.is_empty() {
        0
    } else {
        src.lines().count()
    };

    if decls.is_empty() {
        return ParsedFile {
            leading_trivia: src.to_owned(),
            symbols: Vec::new(),
            total_bytes: src.len(),
            total_utf16: utf16_units as usize,
            total_lines,
        };
    }

    let leading_trivia = src[..decls[0].start].to_owned();
    let file_forbids_unsafe = leading_trivia.contains("forbid(unsafe_code)");
    let mut used_ids = BTreeSet::new();
    let mut symbols = Vec::with_capacity(decls.len());

    for (idx, decl) in decls.iter().enumerate() {
        let next_start = decls.get(idx + 1).map_or(src.len(), |d| d.start);
        let raw_source = src[decl.start..decl.end].to_owned();
        let trailing_trivia = src[decl.end..next_start].to_owned();

        let id = allocate_unique_symbol_id(path_hint, decl, &mut used_ids);
        let (sig_tokens, body_tokens, trivia_pieces) =
            slice_decl_tokens(src, tokens, decl, &trailing_trivia);

        let contract_hash = compute_contract_hash(src, &sig_tokens);
        let body_hash = compute_self_normalized_body_hash(src, &body_tokens, &decl.name);
        let trivia_hash = compute_trivia_hash(&trivia_pieces);
        let caps = detect_symbol_caps(
            lang,
            src,
            decl,
            &raw_source,
            &sig_tokens,
            file_forbids_unsafe,
        );
        let callees = extract_outgoing_callees(src, &body_tokens, &decl.name);

        symbols.push(SymbolNode {
            id,
            kind: decl.kind,
            name: decl.name.clone(),
            parent_scope: decl.parent_scope.clone(),
            contract_hash,
            body_hash,
            trivia_hash,
            raw_source,
            trailing_trivia,
            byte_range: (decl.start, decl.end),
            caps,
            callees,
        });
    }

    ParsedFile {
        leading_trivia,
        symbols,
        total_bytes: src.len(),
        total_utf16: utf16_units as usize,
        total_lines,
    }
}

fn allocate_unique_symbol_id(
    path_hint: &str,
    decl: &RawDecl,
    used: &mut BTreeSet<SymbolId>,
) -> SymbolId {
    let base_name = match &decl.parent_scope {
        Some(parent) => format!("{parent}::{}", decl.name),
        None => decl.name.clone(),
    };
    let candidate = SymbolId::from_seed(path_hint, decl.kind, &base_name);
    if used.insert(candidate) {
        return candidate;
    }
    let mut ordinal = 2u32;
    loop {
        let disambiguated =
            SymbolId::from_seed(path_hint, decl.kind, &format!("{base_name}#{ordinal}"));
        if used.insert(disambiguated) {
            return disambiguated;
        }
        ordinal = ordinal.saturating_add(1);
    }
}

fn slice_decl_tokens<'a>(
    src: &'a str,
    tokens: &[LexSpan],
    decl: &RawDecl,
    trailing_trivia: &'a str,
) -> (Vec<LexSpan>, Vec<LexSpan>, Vec<&'a str>) {
    let start_idx = tokens.partition_point(|t| t.end <= decl.start);
    let mut sig = Vec::new();
    let mut body = Vec::new();
    let mut trivia = Vec::new();

    for &tok in &tokens[start_idx..] {
        if tok.start >= decl.end {
            break;
        }
        if tok.kind.is_trivia() {
            trivia.push(tok.slice(src));
        } else if tok.end <= decl.sig_end {
            sig.push(tok);
        } else {
            body.push(tok);
        }
    }
    if !trailing_trivia.is_empty() {
        trivia.push(trailing_trivia);
    }
    (sig, body, trivia)
}

fn compute_contract_hash(src: &str, sig_tokens: &[LexSpan]) -> [u8; 32] {
    let mut acc = Vec::with_capacity(sig_tokens.len() * 8 + 24);
    acc.extend_from_slice(b"DRONGO.CONTRACT.V1\0");
    for tok in sig_tokens {
        let s = tok.slice(src);
        acc.extend_from_slice(&(s.len() as u32).to_le_bytes());
        acc.extend_from_slice(s.as_bytes());
    }
    blake3_hash(&acc)
}

fn compute_self_normalized_body_hash(
    src: &str,
    body_tokens: &[LexSpan],
    symbol_name: &str,
) -> [u8; 32] {
    let mut acc = Vec::with_capacity(body_tokens.len() * 8 + 24);
    acc.extend_from_slice(b"DRONGO.BODY.V1\0");
    for tok in body_tokens {
        let raw = tok.slice(src);
        let canonical = if tok.kind == TokenKind::Ident && raw == symbol_name {
            "$SELF"
        } else {
            raw
        };
        acc.extend_from_slice(&(canonical.len() as u32).to_le_bytes());
        acc.extend_from_slice(canonical.as_bytes());
    }
    blake3_hash(&acc)
}

fn compute_trivia_hash(trivia_pieces: &[&str]) -> [u8; 32] {
    let mut acc = Vec::from(&b"DRONGO.TRIVIA.V1\0"[..]);
    for piece in trivia_pieces {
        acc.extend_from_slice(&(piece.len() as u32).to_le_bytes());
        acc.extend_from_slice(piece.as_bytes());
    }
    blake3_hash(&acc)
}

fn detect_symbol_caps(
    lang: Language,
    src: &str,
    decl: &RawDecl,
    raw_source: &str,
    sig_tokens: &[LexSpan],
    file_forbids_unsafe: bool,
) -> SymbolCaps {
    let mut bits = 0u32;

    if raw_source.contains("frozen_wire")
        || raw_source.contains("FROZEN_WIRE")
        || raw_source.contains("WIRE-FROZEN")
        || raw_source.contains("STORAGE-FROZEN")
    {
        bits |= SymbolCaps::FROZEN_WIRE;
    }

    if (file_forbids_unsafe
        || raw_source.contains("forbid(unsafe_code)")
        || raw_source.contains("FORBID_UNSAFE"))
        && !raw_source.contains("allow(unsafe_code)")
    {
        bits |= SymbolCaps::FORBID_UNSAFE;
    }

    if raw_source.contains("gated_doctrine")
        || raw_source.contains("GATED_DOCTRINE")
        || raw_source.contains("ABI-FROZEN")
    {
        bits |= SymbolCaps::GATED_DOCTRINE;
    }

    if is_public_abi(lang, src, decl, raw_source, sig_tokens) {
        bits |= SymbolCaps::PUBLIC_ABI;
    }

    SymbolCaps(bits)
}

fn is_public_abi(
    lang: Language,
    src: &str,
    decl: &RawDecl,
    raw_source: &str,
    sig_tokens: &[LexSpan],
) -> bool {
    if raw_source.contains("PUBLIC_ABI") || raw_source.contains("no_mangle") {
        return true;
    }
    match lang {
        Language::Go => decl
            .name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_uppercase()),
        Language::Sql => decl.kind == SymbolKind::SqlDdl,
        Language::Python => !decl.name.starts_with('_'),
        _ => sig_tokens.iter().enumerate().any(|(i, tok)| {
            let s = tok.slice(src);
            s == "export"
                || s == "public"
                || (s == "pub" && sig_tokens.get(i + 1).map(|n| n.slice(src)) != Some("("))
        }),
    }
}

fn extract_outgoing_callees(src: &str, body_tokens: &[LexSpan], self_name: &str) -> Vec<String> {
    let mut set = BTreeSet::new();
    for (idx, tok) in body_tokens.iter().enumerate() {
        if tok.kind != TokenKind::Ident {
            continue;
        }
        let name = tok.slice(src);
        if name == self_name || is_control_keyword(name) {
            continue;
        }
        if is_call_site(src, body_tokens, idx) {
            set.insert(name.to_owned());
        }
    }
    set.into_iter().collect()
}

fn is_call_site(src: &str, body: &[LexSpan], ident_idx: usize) -> bool {
    let Some(next) = body.get(ident_idx + 1).map(|t| t.slice(src)) else {
        return false;
    };
    if next == "(" {
        return true;
    }
    if next == "::" && body.get(ident_idx + 2).map(|t| t.slice(src)) == Some("<") {
        let after_gen = skip_balanced(body, src, ident_idx + 2, "<", ">");
        return body.get(after_gen).map(|t| t.slice(src)) == Some("(");
    }
    false
}

/// Extracts meaningful contract tokens (excluding punctuation and the symbol's own identifier)
/// for Pass-3 Jaccard similarity matching.
#[must_use]
pub fn extract_contract_feature_tokens(node: &SymbolNode) -> Vec<String> {
    let spans = lex_spans(Language::Unknown, &node.raw_source);
    let mut out = Vec::new();
    for span in spans {
        if span.kind.is_trivia() {
            continue;
        }
        let text = span.slice(&node.raw_source);
        if text == "{" || text == ";" {
            break;
        }
        if matches!(span.kind, TokenKind::Ident | TokenKind::Number) && text != node.name {
            out.push(text.to_owned());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use crate::{SymbolCaps, parse_source};

    #[test]
    fn self_debruijn_body_hash_caps_and_callees() {
        let v1 = r#"
#[frozen_wire]
#[forbid(unsafe_code)]
pub fn calc_tax(amount: i64) -> i64 {
    // recursive tax step
    if amount <= 0 {
        return 0;
    }
    round_unit(amount) + calc_tax(amount - 100)
}
"#;
        let v2_renamed_and_reformatted = r#"
pub fn compute_gst(amount: i64) -> i64 {
    if amount <= 0 { return 0; }
    /* different comment & layout */
    round_unit(amount)
        + compute_gst(amount - 100)
}
"#;
        let p1 = parse_source("src/tax.rs", v1);
        let p2 = parse_source("src/billing/gst.rs", v2_renamed_and_reformatted);
        assert_eq!(p1.symbols.len(), 1);
        assert_eq!(p2.symbols.len(), 1);

        let s1 = &p1.symbols[0];
        let s2 = &p2.symbols[0];
        assert_eq!(
            s1.body_hash, s2.body_hash,
            "$SELF body_hash must survive rename & fmt"
        );
        assert_ne!(s1.trivia_hash, s2.trivia_hash);
        assert!(s1.caps.contains(SymbolCaps::FROZEN_WIRE));
        assert!(s1.caps.contains(SymbolCaps::FORBID_UNSAFE));
        assert!(s1.caps.contains(SymbolCaps::PUBLIC_ABI));
        assert_eq!(s1.callees, vec!["round_unit".to_owned()]);
    }
}
