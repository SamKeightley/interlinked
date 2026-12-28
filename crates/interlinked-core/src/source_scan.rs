//! Line-preserving Rust lexical scrubber for comments, strings, char literals, and `#[cfg(test)]`.

/// Replaces Rust `//` line comments, nested `/* ... */` block comments, `"..."` strings,
/// `r#"..."#` raw strings, and char literals (`'a'`, differentiating lifetimes `'a`) with spaces
/// while preserving `\n` line counts. When `strip_cfg_test` is `true`, also blanks out
/// `#[cfg(test)]` and `#[test]` items/blocks cleanly by tracking `{}` brace depth.
#[must_use]
pub fn scrub_rust_comments_and_strings(src: &str, strip_cfg_test: bool) -> String {
    let bytes = src.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut pending_cfg_test = false;
    let mut sig_delim_depth = 0usize;
    let mut cfg_brace_depth = 0usize;

    while i < len {
        let b = bytes[i];

        if let Some(end) = try_find_comment_or_literal_end(src, bytes, i) {
            if let Some(slice) = src.get(i..end) {
                push_spaces_preserving_newlines(slice, &mut out);
            }
            i = end;
            continue;
        }

        // `#[cfg(test)]` / `#[test]` attribute detection
        if strip_cfg_test
            && cfg_brace_depth == 0
            && b == b'#'
            && bytes.get(i + 1) == Some(&b'[')
            && let Some(end) = find_attribute_end(bytes, i + 2)
            && let Some(inner) = src.get(i + 2..end - 1)
        {
            if is_test_only_attribute(inner) {
                pending_cfg_test = true;
                sig_delim_depth = 0;
            }
            if pending_cfg_test {
                if let Some(slice) = src.get(i..end) {
                    push_spaces_preserving_newlines(slice, &mut out);
                }
                i = end;
                continue;
            }
        }

        let Some(ch) = src.get(i..).and_then(|s| s.chars().next()) else {
            break;
        };

        if pending_cfg_test {
            advance_pending_cfg_test(
                b,
                &mut pending_cfg_test,
                &mut sig_delim_depth,
                &mut cfg_brace_depth,
            );
            out.push(if ch == '\n' { '\n' } else { ' ' });
            i += ch.len_utf8();
            continue;
        }

        if cfg_brace_depth > 0 {
            if b == b'{' {
                cfg_brace_depth += 1;
            } else if b == b'}' {
                cfg_brace_depth -= 1;
            }
            out.push(if ch == '\n' { '\n' } else { ' ' });
            i += ch.len_utf8();
            continue;
        }

        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn try_find_comment_or_literal_end(src: &str, bytes: &[u8], i: usize) -> Option<usize> {
    let b = *bytes.get(i)?;
    if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
        return Some(find_line_comment_end(bytes, i + 2));
    }
    if b == b'/' && bytes.get(i + 1) == Some(&b'*') {
        return Some(find_block_comment_end(bytes, i + 2));
    }
    if let Some(end) = try_match_raw_string(bytes, i) {
        return Some(end);
    }
    let prev_not_ident = i == 0 || !is_ident_byte(bytes[i - 1]);
    if matches!(b, b'b' | b'c') && prev_not_ident && bytes.get(i + 1) == Some(&b'"') {
        return Some(find_quoted_string_end(bytes, i + 2));
    }
    if b == b'"' {
        return Some(find_quoted_string_end(bytes, i + 1));
    }
    if b == b'b' && prev_not_ident && bytes.get(i + 1) == Some(&b'\'') {
        return try_match_char_literal(src, i + 1);
    }
    if b == b'\'' {
        return try_match_char_literal(src, i);
    }
    None
}

fn advance_pending_cfg_test(
    b: u8,
    pending_cfg_test: &mut bool,
    sig_delim_depth: &mut usize,
    cfg_brace_depth: &mut usize,
) {
    match b {
        b'(' | b'[' => *sig_delim_depth += 1,
        b')' | b']' => *sig_delim_depth = sig_delim_depth.saturating_sub(1),
        b'{' if *sig_delim_depth == 0 => {
            *pending_cfg_test = false;
            *cfg_brace_depth = 1;
        }
        b';' if *sig_delim_depth == 0 => {
            *pending_cfg_test = false;
        }
        _ => {}
    }
}

fn push_spaces_preserving_newlines(slice: &str, out: &mut String) {
    for ch in slice.chars() {
        out.push(if ch == '\n' { '\n' } else { ' ' });
    }
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn find_line_comment_end(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn find_block_comment_end(bytes: &[u8], mut i: usize) -> usize {
    let mut depth = 1usize;
    while i < bytes.len() && depth > 0 {
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            depth += 1;
            i += 2;
        } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
            depth -= 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    i
}

fn try_match_raw_string(bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && is_ident_byte(bytes[start - 1]) {
        return None;
    }
    let mut idx = start;
    if matches!(bytes[idx], b'b' | b'c') && bytes.get(idx + 1) == Some(&b'r') {
        idx += 2;
    } else if bytes[idx] == b'r' {
        idx += 1;
    } else {
        return None;
    }

    let mut hashes = 0usize;
    while bytes.get(idx) == Some(&b'#') {
        hashes += 1;
        idx += 1;
    }
    if bytes.get(idx) != Some(&b'"') {
        return None;
    }
    idx += 1;

    while idx < bytes.len() {
        if bytes[idx] == b'"' {
            let matched = (0..hashes)
                .take_while(|&off| bytes.get(idx + 1 + off) == Some(&b'#'))
                .count();
            if matched == hashes {
                return Some(idx + 1 + hashes);
            }
        }
        idx += 1;
    }
    Some(bytes.len())
}

fn find_quoted_string_end(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'"' {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn try_match_char_literal(src: &str, start: usize) -> Option<usize> {
    let rest = src.get(start + 1..)?;
    if let Some(after_slash) = rest.strip_prefix('\\') {
        let mut chars = after_slash.char_indices();
        let (_, first) = chars.next()?;
        if first == '\n' || first == '\r' {
            return None;
        }
        for (offset, ch) in chars {
            if ch == '\'' {
                return Some(start + 2 + offset + 1);
            }
            if ch == '\n' || ch == '\r' || offset > 12 {
                return None;
            }
        }
        return None;
    }

    let mut chars = rest.chars();
    let ch = chars.next()?;
    if ch == '\'' || ch == '\n' || ch == '\r' {
        return None;
    }
    if chars.next() == Some('\'') {
        Some(start + 1 + ch.len_utf8() + 1)
    } else {
        None
    }
}

fn find_attribute_end(bytes: &[u8], mut i: usize) -> Option<usize> {
    let mut depth = 1usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => i = find_quoted_string_end(bytes, i + 1),
            b'[' => {
                depth += 1;
                i += 1;
            }
            b']' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => i += 1,
        }
    }
    None
}

fn is_test_only_attribute(inner: &str) -> bool {
    let compact: String = inner.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    compact == "cfg(test)"
        || compact == "test"
        || compact.ends_with("::test")
        || compact.starts_with("cfg(all(test,")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_comments_strings_raw_strings_and_char_literals_preserving_lifetimes_and_lines() {
        let src = "\
pub fn parse<'a>(input: &'a str) -> &'a str { // unsafe .unwrap()
    /* outer /* nested .unwrap() */ still comment */
    let s = \"hidden .unwrap() \\\"quoted\\\" \";
    let raw = r#\"multi-line
.unwrap() inside raw string
\"#;
    let c1 = '}';
    let c2 = '\\'';
    let c3 = '🚀';
    input
}
";
        let scrubbed = scrub_rust_comments_and_strings(src, false);
        assert_eq!(
            scrubbed.split('\n').count(),
            src.split('\n').count(),
            "line count must stay identical"
        );
        assert!(!scrubbed.contains(".unwrap()"));
        assert!(!scrubbed.contains("unsafe"));
        assert!(scrubbed.contains("pub fn parse<'a>(input: &'a str) -> &'a str"));
    }

    #[test]
    fn strips_cfg_test_blocks_and_items_while_preserving_subsequent_prod_code() {
        let src = "\
pub fn before() -> i32 { 1 }

#[cfg(test)]
mod ext_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    fn helper(buf: &[u8; 4]) {
        let tricky = \"}}}\";
        let brace = '}';
        // }
        let _ = buf.first().unwrap();
    }
}

pub fn after_prod() -> i32 {
    Some(42).unwrap()
}
";
        let keep_tests = scrub_rust_comments_and_strings(src, false);
        assert_eq!(keep_tests.matches(".unwrap()").count(), 2);

        let prod_only = scrub_rust_comments_and_strings(src, true);
        assert_eq!(prod_only.split('\n').count(), src.split('\n').count());
        assert_eq!(prod_only.matches(".unwrap()").count(), 1);
        assert!(prod_only.contains("pub fn before()"));
        assert!(prod_only.contains("pub fn after_prod()"));
        assert!(!prod_only.contains("ext_tests"));
    }
}
