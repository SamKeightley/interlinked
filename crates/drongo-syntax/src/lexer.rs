//! Polyglot lossless single-pass tokenizer across Rust, TypeScript/JS, Python, Go, C/C++, Zig,
//! SQL, and Blood.

use crate::green::TokenKind;
pub use crate::parser::{extract_contract_feature_tokens, parse_source_with_green};

/// Supported polyglot source language families.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    Rust,
    TypeScript,
    Python,
    Go,
    Cpp,
    Zig,
    Sql,
    Blood,
    Unknown,
}

impl Language {
    /// Resolves language from `path_hint` extension, falling back to lightweight keyword sniffing.
    #[must_use]
    pub fn detect(path_hint: &str, src: &str) -> Self {
        let lower = path_hint.to_ascii_lowercase();
        let ext = lower.rsplit('.').next().unwrap_or("");
        if lower.contains('.') {
            match ext {
                "rs" => return Self::Rust,
                "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => return Self::TypeScript,
                "py" | "pyi" => return Self::Python,
                "go" => return Self::Go,
                "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" => return Self::Cpp,
                "zig" => return Self::Zig,
                "sql" => return Self::Sql,
                "blood" | "bld" => return Self::Blood,
                _ => {}
            }
        }
        sniff_language(src)
    }
}

fn sniff_language(src: &str) -> Language {
    let trimmed = src.trim_start();
    if trimmed.starts_with("CREATE ")
        || trimmed.starts_with("create ")
        || trimmed.starts_with("ALTER TABLE")
    {
        return Language::Sql;
    }
    if trimmed.starts_with("def ") || trimmed.contains("\ndef ") {
        return Language::Python;
    }
    if trimmed.starts_with("package ") && src.contains("func ") {
        return Language::Go;
    }
    if src.contains("effect ") && src.contains("handler ") {
        return Language::Blood;
    }
    if src.contains("pub const ") && src.contains("@import(") {
        return Language::Zig;
    }
    if src.contains("export function ") || src.contains("export interface ") {
        return Language::TypeScript;
    }
    if src.contains("fn ") || src.contains("impl ") || src.contains("pub struct ") {
        return Language::Rust;
    }
    Language::Unknown
}

/// Byte-offset span of a single lossless lexical token inside `src`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LexSpan {
    pub kind: TokenKind,
    pub start: usize,
    pub end: usize,
}

impl LexSpan {
    /// Returns the exact UTF-8 slice of `src` spanned by this token.
    #[inline]
    #[must_use]
    pub fn slice<'a>(&self, src: &'a str) -> &'a str {
        &src[self.start..self.end]
    }
}

/// Tokenizes 100% of `src` into contiguous non-overlapping [`LexSpan`]s (`concat == src`).
#[must_use]
pub fn lex_spans(lang: Language, src: &str) -> Vec<LexSpan> {
    let bytes = src.as_bytes();
    let mut out = Vec::with_capacity(src.len() / 4 + 1);
    let mut pos = 0usize;

    while pos < bytes.len() {
        let (kind, next_pos) = scan_one_token(lang, bytes, src, pos);
        out.push(LexSpan {
            kind,
            start: pos,
            end: next_pos,
        });
        pos = next_pos;
    }
    out
}

fn scan_one_token(lang: Language, bytes: &[u8], src: &str, pos: usize) -> (TokenKind, usize) {
    let b = bytes[pos];
    if b == b'\n' {
        return (TokenKind::Newline, pos + 1);
    }
    if b == b'\r' && bytes.get(pos + 1) == Some(&b'\n') {
        return (TokenKind::Newline, pos + 2);
    }
    if b.is_ascii_whitespace() {
        return (TokenKind::Whitespace, scan_ascii_ws(bytes, pos));
    }
    if let Some(res) = try_scan_comment(lang, bytes, pos) {
        return res;
    }
    if let Some(res) = try_scan_string(lang, bytes, src, pos) {
        return res;
    }
    if is_ident_start_byte(b) {
        return (TokenKind::Ident, scan_ident(src, pos));
    }
    if b.is_ascii_digit() {
        return (TokenKind::Number, scan_number(bytes, pos));
    }
    if b.is_ascii_punctuation() {
        return (TokenKind::Punct, scan_punct(bytes, pos));
    }
    scan_unicode_token(src, pos)
}

fn scan_ascii_ws(bytes: &[u8], mut pos: usize) -> usize {
    while let Some(&b) = bytes.get(pos) {
        if b == b'\n'
            || (b == b'\r' && bytes.get(pos + 1) == Some(&b'\n'))
            || !b.is_ascii_whitespace()
        {
            break;
        }
        pos += 1;
    }
    pos
}

fn scan_to_eol(bytes: &[u8], mut pos: usize) -> usize {
    while let Some(&b) = bytes.get(pos) {
        if b == b'\n' || (b == b'\r' && bytes.get(pos + 1) == Some(&b'\n')) {
            break;
        }
        pos += 1;
    }
    pos
}

fn try_scan_comment(lang: Language, bytes: &[u8], pos: usize) -> Option<(TokenKind, usize)> {
    let b0 = bytes[pos];
    let b1 = bytes.get(pos + 1).copied();

    if lang == Language::Sql && b0 == b'-' && b1 == Some(b'-') {
        return Some((TokenKind::LineComment, scan_to_eol(bytes, pos + 2)));
    }
    if lang == Language::Python && b0 == b'#' {
        return Some((TokenKind::LineComment, scan_to_eol(bytes, pos + 1)));
    }
    if b0 == b'/' && b1 == Some(b'/') && !matches!(lang, Language::Python | Language::Sql) {
        return Some((TokenKind::LineComment, scan_to_eol(bytes, pos + 2)));
    }
    if b0 == b'/' && b1 == Some(b'*') && !matches!(lang, Language::Python | Language::Zig) {
        let nested = matches!(lang, Language::Rust | Language::Blood);
        return Some((
            TokenKind::BlockComment,
            scan_block_comment(bytes, pos + 2, nested),
        ));
    }
    None
}

fn scan_block_comment(bytes: &[u8], mut pos: usize, allow_nested: bool) -> usize {
    let mut depth = 1usize;
    while pos < bytes.len() {
        if allow_nested && bytes[pos] == b'/' && bytes.get(pos + 1) == Some(&b'*') {
            depth += 1;
            pos += 2;
        } else if bytes[pos] == b'*' && bytes.get(pos + 1) == Some(&b'/') {
            depth -= 1;
            pos += 2;
            if depth == 0 {
                return pos;
            }
        } else {
            pos += 1;
        }
    }
    bytes.len()
}

fn try_scan_string(
    lang: Language,
    bytes: &[u8],
    src: &str,
    pos: usize,
) -> Option<(TokenKind, usize)> {
    if matches!(lang, Language::Rust | Language::Blood)
        && let Some(end) = try_scan_rust_raw_string(bytes, pos)
    {
        return Some((TokenKind::StringLit, end));
    }
    if lang == Language::Python
        && let Some(end) = try_scan_python_prefixed_or_triple(bytes, pos)
    {
        return Some((TokenKind::StringLit, end));
    }
    if lang == Language::Zig && bytes[pos] == b'\\' && bytes.get(pos + 1) == Some(&b'\\') {
        return Some((TokenKind::StringLit, scan_to_eol(bytes, pos + 2)));
    }

    match bytes[pos] {
        b'"' => Some((
            TokenKind::StringLit,
            scan_quoted_string(bytes, pos + 1, b'"', lang != Language::Sql),
        )),
        b'`' if matches!(lang, Language::TypeScript | Language::Go | Language::Sql) => Some((
            TokenKind::StringLit,
            scan_quoted_string(bytes, pos + 1, b'`', lang == Language::TypeScript),
        )),
        b'\'' => scan_single_quote(lang, bytes, src, pos),
        _ => None,
    }
}

fn try_scan_rust_raw_string(bytes: &[u8], pos: usize) -> Option<usize> {
    let mut cur = pos;
    if bytes.get(cur) == Some(&b'b') && bytes.get(cur + 1) == Some(&b'r') {
        cur += 2;
    } else if bytes.get(cur) == Some(&b'r') {
        cur += 1;
    } else {
        return None;
    }
    let mut hashes = 0usize;
    while bytes.get(cur) == Some(&b'#') {
        hashes += 1;
        cur += 1;
    }
    if bytes.get(cur) != Some(&b'"') {
        return None;
    }
    cur += 1;
    while cur < bytes.len() {
        if bytes[cur] == b'"' {
            let close_end = cur + 1 + hashes;
            if close_end <= bytes.len() && bytes[cur + 1..close_end].iter().all(|&b| b == b'#') {
                return Some(close_end);
            }
        }
        cur += 1;
    }
    Some(bytes.len())
}

fn try_scan_python_prefixed_or_triple(bytes: &[u8], pos: usize) -> Option<usize> {
    let mut cur = pos;
    while cur - pos < 2
        && let Some(&b) = bytes.get(cur)
        && matches!(b | 0x20, b'r' | b'f' | b'b' | b'u')
    {
        cur += 1;
    }
    let q = *bytes.get(cur)?;
    if q != b'"' && q != b'\'' {
        return None;
    }
    if bytes.get(cur + 1) == Some(&q) && bytes.get(cur + 2) == Some(&q) {
        return Some(scan_triple_quote(bytes, cur + 3, q));
    }
    if cur > pos {
        return Some(scan_quoted_string(bytes, cur + 1, q, true));
    }
    None
}

fn scan_triple_quote(bytes: &[u8], mut pos: usize, q: u8) -> usize {
    while pos < bytes.len() {
        if bytes[pos] == b'\\' {
            pos = (pos + 2).min(bytes.len());
        } else if bytes[pos] == q
            && bytes.get(pos + 1) == Some(&q)
            && bytes.get(pos + 2) == Some(&q)
        {
            return pos + 3;
        } else {
            pos += 1;
        }
    }
    bytes.len()
}

fn scan_quoted_string(bytes: &[u8], mut pos: usize, quote: u8, backslash_escape: bool) -> usize {
    while pos < bytes.len() {
        let b = bytes[pos];
        if backslash_escape && b == b'\\' {
            pos = (pos + 2).min(bytes.len());
        } else if b == quote {
            if !backslash_escape && bytes.get(pos + 1) == Some(&quote) {
                pos += 2;
            } else {
                return pos + 1;
            }
        } else {
            pos += 1;
        }
    }
    bytes.len()
}

fn scan_single_quote(
    lang: Language,
    bytes: &[u8],
    src: &str,
    pos: usize,
) -> Option<(TokenKind, usize)> {
    if matches!(lang, Language::Rust | Language::Blood) {
        if let Some(end) = try_scan_rust_char_lit(bytes, src, pos) {
            return Some((TokenKind::StringLit, end));
        }
        return Some((TokenKind::Punct, pos + 1)); // Lifetime `'a` tick
    }
    if lang == Language::Sql {
        return Some((
            TokenKind::StringLit,
            scan_quoted_string(bytes, pos + 1, b'\'', false),
        ));
    }
    Some((
        TokenKind::StringLit,
        scan_line_bounded_quote(bytes, pos + 1, b'\''),
    ))
}

fn try_scan_rust_char_lit(bytes: &[u8], src: &str, pos: usize) -> Option<usize> {
    let after = pos + 1;
    let first = *bytes.get(after)?;
    if first == b'\\' {
        let mut cur = after + 1;
        while cur < bytes.len() && cur - after <= 12 && bytes[cur] != b'\n' {
            if bytes[cur] == b'\'' {
                return Some(cur + 1);
            }
            cur += 1;
        }
        return None;
    }
    if first == b'\'' || first == b'\n' || first == b'\r' {
        return None;
    }
    let ch = src[after..].chars().next()?;
    let close = after + ch.len_utf8();
    (bytes.get(close) == Some(&b'\'')).then_some(close + 1)
}

fn scan_line_bounded_quote(bytes: &[u8], mut pos: usize, quote: u8) -> usize {
    while pos < bytes.len() {
        let b = bytes[pos];
        if b == b'\\' {
            pos = (pos + 2).min(bytes.len());
        } else if b == quote {
            return pos + 1;
        } else if b == b'\n' {
            return pos;
        } else {
            pos += 1;
        }
    }
    bytes.len()
}

#[inline]
const fn is_ident_start_byte(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'$'
}

fn scan_ident(src: &str, pos: usize) -> usize {
    let mut end = pos;
    for ch in src[pos..].chars() {
        if ch.is_alphanumeric() || ch == '_' || ch == '$' {
            end += ch.len_utf8();
        } else {
            break;
        }
    }
    end
}

fn scan_number(bytes: &[u8], mut pos: usize) -> usize {
    while let Some(&b) = bytes.get(pos) {
        if b.is_ascii_alphanumeric()
            || b == b'_'
            || (b == b'.' && bytes.get(pos + 1) != Some(&b'.'))
        {
            pos += 1;
        } else {
            break;
        }
    }
    pos
}

fn scan_punct(bytes: &[u8], pos: usize) -> usize {
    if let Some(&b1) = bytes.get(pos + 1) {
        let pair = [bytes[pos], b1];
        if matches!(
            &pair,
            b"->" | b"=>" | b"::" | b"<=" | b">=" | b"==" | b"!=" | b"&&" | b"||" | b"<<" | b">>"
        ) {
            return pos + 2;
        }
    }
    pos + 1
}

fn scan_unicode_token(src: &str, pos: usize) -> (TokenKind, usize) {
    let Some(ch) = src[pos..].chars().next() else {
        return (TokenKind::Unknown, pos + 1);
    };
    if ch.is_whitespace() {
        return (TokenKind::Whitespace, pos + ch.len_utf8());
    }
    if ch.is_alphabetic() {
        return (TokenKind::Ident, scan_ident(src, pos));
    }
    (TokenKind::Unknown, pos + ch.len_utf8())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lossless_lexing_handles_rust_lifetimes_raw_strings_and_nested_comments() {
        let src = "fn f<'a>(c: char) -> &'a str { let x = '🦀'; /* a /* b */ c */ r#\"hello \"world\"\"# }";
        let spans = lex_spans(Language::Rust, src);
        let joined: String = spans.iter().map(|s| s.slice(src)).collect();
        assert_eq!(joined, src);
        assert!(
            spans
                .iter()
                .any(|s| s.kind == TokenKind::StringLit && s.slice(src) == "'🦀'")
        );
        assert!(spans.iter().any(|s| s.kind == TokenKind::BlockComment));
    }
}
